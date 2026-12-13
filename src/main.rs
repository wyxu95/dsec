//! dsec: encrypt a file with a key that only an SSH agent holding a given
//! Ed25519 key can derive.
//!
//! The file header carries a random challenge. The agent signs it as an
//! SSHSIG message (namespace "dsec"); Ed25519 signatures are deterministic,
//! so the same key and challenge always give the same signature.
//! K = HKDF-SHA256(salt = challenge, ikm = signature), and the body is
//! XChaCha20-Poly1305 under K with the header as associated data.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

const MAGIC: &str = "dsec-v1";
const NAMESPACE: &[u8] = b"dsec";
const KDF_INFO: &[u8] = b"dsec-v1 file key";
const KEY_TYPE: &str = "ssh-ed25519";

const USAGE: &str = "usage: dsec encrypt -k PUBKEY_FILE [-o OUT] < PLAINTEXT
       dsec decrypt FILE
The agent at SSH_AUTH_SOCK must hold the Ed25519 key.";

type Result<T> = std::result::Result<T, String>;

fn main() {
    if let Err(e) = run() {
        eprintln!("dsec: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("encrypt") => {
            let (mut key, mut out) = (None, None);
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-k" => key = it.next().cloned(),
                    "-o" => out = it.next().cloned(),
                    _ => return Err(USAGE.into()),
                }
            }
            let key = key.ok_or(USAGE)?;
            let pubkey = std::fs::read_to_string(&key).map_err(|e| format!("read {key}: {e}"))?;
            let key_blob = parse_pubkey(&pubkey)?;
            let mut plain = Zeroizing::new(Vec::new());
            io::stdin().read_to_end(&mut plain).map_err(|e| format!("read stdin: {e}"))?;
            let text = encrypt(&mut Agent::from_env()?, &key_blob, &plain)?;
            match out {
                Some(p) => std::fs::write(&p, text).map_err(|e| format!("write {p}: {e}")),
                None => io::stdout().write_all(text.as_bytes()).map_err(|e| format!("write stdout: {e}")),
            }
        }
        Some("decrypt") if args.len() == 2 => {
            let file = &args[1];
            let text = std::fs::read_to_string(file).map_err(|e| format!("read {file}: {e}"))?;
            let plain = decrypt(&mut Agent::from_env()?, &text)?;
            io::stdout().write_all(&plain).map_err(|e| format!("write stdout: {e}"))
        }
        _ => Err(USAGE.into()),
    }
}

trait Signer {
    /// Sign `data` with the key whose public blob is `key_blob`; return the
    /// raw 64-byte Ed25519 signature.
    fn sign(&mut self, key_blob: &[u8], data: &[u8]) -> Result<Vec<u8>>;
}

struct Agent(UnixStream);

impl Agent {
    fn from_env() -> Result<Agent> {
        let path = std::env::var_os("SSH_AUTH_SOCK").ok_or("SSH_AUTH_SOCK is not set: no SSH agent")?;
        Agent::connect(&path)
    }

    fn connect(path: impl AsRef<std::path::Path>) -> Result<Agent> {
        let path = path.as_ref();
        let stream = UnixStream::connect(path).map_err(|e| format!("connect to SSH agent {}: {e}", path.display()))?;
        // Leave time to approve a 1Password prompt, but do not hang when the agent
        // behind the socket is unavailable (for example a bridge to Windows).
        stream.set_read_timeout(Some(AGENT_TIMEOUT)).map_err(|e| format!("set agent timeout: {e}"))?;
        stream.set_write_timeout(Some(AGENT_TIMEOUT)).map_err(|e| format!("set agent timeout: {e}"))?;
        Ok(Agent(stream))
    }
}

const AGENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

impl Signer for Agent {
    fn sign(&mut self, key_blob: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let mut body = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut body, key_blob);
        put_string(&mut body, data);
        body.extend(0u32.to_be_bytes()); // flags
        let mut msg = (body.len() as u32).to_be_bytes().to_vec();
        msg.extend(body);
        let io_err = |e: io::Error| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                format!("SSH agent did not answer within {}s", AGENT_TIMEOUT.as_secs())
            }
            io::ErrorKind::UnexpectedEof => "SSH agent closed the connection without answering".into(),
            _ => format!("talk to SSH agent: {e}"),
        };
        self.0.write_all(&msg).map_err(io_err)?;
        let mut len = [0u8; 4];
        self.0.read_exact(&mut len).map_err(io_err)?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > 1 << 20 {
            return Err(format!("bad SSH agent reply length {len}"));
        }
        let mut resp = vec![0u8; len];
        self.0.read_exact(&mut resp).map_err(io_err)?;
        match resp[0] {
            SSH_AGENT_SIGN_RESPONSE => {
                let mut r = &resp[1..];
                let mut sig = get_string(&mut r)?;
                let kind = get_string(&mut sig)?;
                let raw = get_string(&mut sig)?;
                if kind != KEY_TYPE.as_bytes() || raw.len() != 64 {
                    return Err("SSH agent returned a signature that is not Ed25519".into());
                }
                Ok(raw.to_vec())
            }
            SSH_AGENT_FAILURE => Err("SSH agent refused to sign (key not in agent, or approval denied)".into()),
            t => Err(format!("unexpected SSH agent reply type {t}")),
        }
    }
}

fn put_string(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend((s.len() as u32).to_be_bytes());
    buf.extend(s);
}

fn get_string<'a>(r: &mut &'a [u8]) -> Result<&'a [u8]> {
    let short = || "truncated SSH message".to_string();
    let (len, rest) = r.split_first_chunk::<4>().ok_or_else(short)?;
    let len = u32::from_be_bytes(*len) as usize;
    if rest.len() < len {
        return Err(short());
    }
    let (s, rest) = rest.split_at(len);
    *r = rest;
    Ok(s)
}

/// Public key blob from an OpenSSH public key line ("ssh-ed25519 AAAA... comment").
fn parse_pubkey(line: &str) -> Result<Vec<u8>> {
    let mut fields = line.split_whitespace();
    if fields.next() != Some(KEY_TYPE) {
        return Err(format!("not an {KEY_TYPE} public key"));
    }
    let blob = B64
        .decode(fields.next().ok_or("public key has no key data")?)
        .map_err(|e| format!("bad public key data: {e}"))?;
    let mut r = blob.as_slice();
    if get_string(&mut r)? != KEY_TYPE.as_bytes() || get_string(&mut r)?.len() != 32 {
        return Err(format!("public key data is not {KEY_TYPE}"));
    }
    Ok(blob)
}

fn fingerprint(key_blob: &[u8]) -> String {
    let b64 = B64.encode(Sha256::digest(key_blob));
    format!("SHA256:{}", b64.trim_end_matches('='))
}

/// The data an SSHSIG signature covers (PROTOCOL.sshsig), as `ssh-keygen -Y sign` builds it.
fn sshsig_data(message: &[u8]) -> Vec<u8> {
    let mut d = b"SSHSIG".to_vec();
    put_string(&mut d, NAMESPACE);
    put_string(&mut d, b""); // reserved
    put_string(&mut d, b"sha512");
    put_string(&mut d, &Sha512::digest(message));
    d
}

fn derive_key(signer: &mut impl Signer, key_blob: &[u8], challenge: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let sig = signer
        .sign(key_blob, &sshsig_data(challenge))
        .map_err(|e| format!("{e} [key {}]", fingerprint(key_blob)))?;
    let sig = Zeroizing::new(sig);
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(challenge), &sig)
        .expand(KDF_INFO, k.as_mut())
        .map_err(|_| "key derivation failed")?;
    Ok(k)
}

fn encrypt(signer: &mut impl Signer, key_blob: &[u8], plain: &[u8]) -> Result<String> {
    let mut challenge = [0u8; 32];
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut challenge).map_err(|e| format!("random: {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| format!("random: {e}"))?;
    let header = format!(
        "{MAGIC}\nkey {KEY_TYPE} {}\nchallenge {}\nnonce {}\n---\n",
        B64.encode(key_blob),
        B64.encode(challenge),
        B64.encode(nonce)
    );
    let k = derive_key(signer, key_blob, &challenge)?;
    let ct = XChaCha20Poly1305::new(k.as_ref().into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: header.as_bytes() })
        .map_err(|_| "encryption failed")?;
    let mut out = header;
    for chunk in B64.encode(ct).as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    Ok(out)
}

fn decrypt(signer: &mut impl Signer, text: &str) -> Result<Zeroizing<Vec<u8>>> {
    const SEP: &str = "\n---\n";
    let end = text.find(SEP).ok_or("not a dsec file (no header end)")? + SEP.len();
    let (header, body) = text.split_at(end);
    let mut lines = header.lines();
    if lines.next() != Some(MAGIC) {
        return Err(format!("not a {MAGIC} file"));
    }
    let mut field = |name: &str| -> Result<Vec<u8>> {
        let value = lines
            .next()
            .and_then(|l| l.strip_prefix(name))
            .and_then(|l| l.strip_prefix(' '))
            .ok_or(format!("bad dsec header: expected '{name}' line"))?;
        B64.decode(value).map_err(|e| format!("bad dsec header '{name}': {e}"))
    };
    let key_blob = field(&format!("key {KEY_TYPE}"))?;
    let challenge = field("challenge")?;
    let nonce = field("nonce")?;
    if nonce.len() != 24 {
        return Err("bad dsec header: nonce is not 24 bytes".into());
    }
    let ct = B64
        .decode(body.split_whitespace().collect::<String>())
        .map_err(|e| format!("bad dsec body: {e}"))?;
    let k = derive_key(signer, &key_blob, &challenge)?;
    XChaCha20Poly1305::new(k.as_ref().into())
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: header.as_bytes() })
        .map(Zeroizing::new)
        .map_err(|_| "decryption failed: the file was modified or encrypted for another key".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    /// Deterministic stand-in for an agent: "signs" by hashing.
    struct FakeSigner(&'static [u8]);

    impl Signer for FakeSigner {
        fn sign(&mut self, key_blob: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            Ok(Sha512::new().chain_update(self.0).chain_update(key_blob).chain_update(data).finalize().to_vec())
        }
    }

    const BLOB: &[u8] = b"key-blob";

    #[test]
    fn round_trip() {
        let text = encrypt(&mut FakeSigner(b"a"), BLOB, b"export A=1\n").unwrap();
        assert_eq!(&*decrypt(&mut FakeSigner(b"a"), &text).unwrap(), b"export A=1\n");
    }

    #[test]
    fn each_encryption_uses_a_new_challenge() {
        let a = encrypt(&mut FakeSigner(b"a"), BLOB, b"x").unwrap();
        let b = encrypt(&mut FakeSigner(b"a"), BLOB, b"x").unwrap();
        assert_ne!(a.lines().nth(2), b.lines().nth(2));
    }

    #[test]
    fn other_key_fails() {
        let text = encrypt(&mut FakeSigner(b"a"), BLOB, b"x").unwrap();
        assert!(decrypt(&mut FakeSigner(b"b"), &text).is_err());
    }

    #[test]
    fn modified_header_or_body_fails() {
        let text = encrypt(&mut FakeSigner(b"a"), BLOB, b"secret value").unwrap();
        let header_end = text.find("\n---\n").unwrap();
        // Change the stored nonce's last base64 char, then a body char.
        let nonce_line = text.lines().nth(3).unwrap();
        let mut forged_nonce = nonce_line.to_string();
        forged_nonce.replace_range(10..11, if &nonce_line[10..11] == "A" { "B" } else { "A" });
        let forged = text.replacen(nonce_line, &forged_nonce, 1);
        assert!(decrypt(&mut FakeSigner(b"a"), &forged).is_err());
        let pos = header_end + 6;
        let mut body_forged = text.clone();
        let c = if &text[pos..pos + 1] == "A" { "B" } else { "A" };
        body_forged.replace_range(pos..pos + 1, c);
        assert!(decrypt(&mut FakeSigner(b"a"), &body_forged).is_err());
    }

    #[test]
    fn rejects_non_ed25519_pubkey() {
        assert!(parse_pubkey("ssh-rsa AAAAB3NzaC1yc2E= x").is_err());
    }

    /// Against a real ssh-agent: our signature equals the one inside
    /// `ssh-keygen -Y sign -n dsec`, and the agent is deterministic.
    #[test]
    fn real_agent_matches_ssh_keygen() {
        let dir = std::env::temp_dir().join(format!("dsec-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("agent.sock");
        let key = dir.join("k");
        let mut agent = Command::new("ssh-agent").arg("-D").arg("-a").arg(&sock).stdout(Stdio::null()).spawn().unwrap();
        let ok = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key).status().unwrap();
        assert!(ok.success());
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let ok = Command::new("ssh-add").arg("-q").arg(&key).env("SSH_AUTH_SOCK", &sock).status().unwrap();
        assert!(ok.success());

        let pubkey = std::fs::read_to_string(dir.join("k.pub")).unwrap();
        let blob = parse_pubkey(&pubkey).unwrap();
        let message = b"dsec-v1";
        let ours = Agent::connect(&sock).unwrap().sign(&blob, &sshsig_data(message)).unwrap();
        let again = Agent::connect(&sock).unwrap().sign(&blob, &sshsig_data(message)).unwrap();
        assert_eq!(ours, again);

        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "dsec", "-q", "-f"])
            .arg(dir.join("k.pub"))
            .env("SSH_AUTH_SOCK", &sock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(message).unwrap();
        let armored = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        let b64: String = armored.lines().filter(|l| !l.starts_with("-----")).collect();
        let sshsig = B64.decode(b64).unwrap();
        // "SSHSIG" u32 version, then string pubkey, namespace, reserved, hash_alg, signature.
        let mut r = &sshsig[10..];
        for _ in 0..4 {
            get_string(&mut r).unwrap();
        }
        let mut sig = get_string(&mut r).unwrap();
        get_string(&mut sig).unwrap();
        assert_eq!(get_string(&mut sig).unwrap(), ours.as_slice());

        let text = encrypt(&mut Agent::connect(&sock).unwrap(), &blob, b"export B=2\n").unwrap();
        assert_eq!(&*decrypt(&mut Agent::connect(&sock).unwrap(), &text).unwrap(), b"export B=2\n");

        agent.kill().unwrap();
        let _ = agent.wait();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
