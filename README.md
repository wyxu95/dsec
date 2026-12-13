# dsec

`dsec` encrypts a file so that only an SSH agent holding a given Ed25519 key
can decrypt it. The key stays in the agent (for example 1Password's SSH agent,
or an agent forwarded over SSH), so no key file is stored on disk.

```sh
dsec encrypt -k ~/.ssh/id_ed25519.pub -o secrets.env.dsec < secrets.env
dsec decrypt secrets.env.dsec          # plaintext to stdout
```

Both commands use the agent at `SSH_AUTH_SOCK`.

## How it works

Each encryption writes a fresh random 32-byte challenge into the file header.
The agent signs it as an SSHSIG message with namespace `dsec`, the same data
`ssh-keygen -Y sign -n dsec` signs. Ed25519 signatures are deterministic, so
the same key and challenge always give the same signature:

```
K          = HKDF-SHA256(salt = challenge, ikm = signature, info = "dsec-v1 file key")
ciphertext = XChaCha20-Poly1305(K, nonce, plaintext, associated data = header)
```

The file is text:

```
dsec-v1
key ssh-ed25519 <public key blob, base64>
challenge <base64>
nonce <base64>
---
<ciphertext, base64>
```

The header is authenticated, so a changed key, challenge or nonce makes
decryption fail. Every re-encryption picks a new challenge and therefore a
new K.

## Build

```sh
cargo test
cargo build --release --target aarch64-unknown-linux-musl   # static, linked with rust-lld
```

Tagging `v*` publishes `dsec-<target>` binaries for macOS (arm64, x86_64) and
Linux musl (x86_64, aarch64) as a GitHub release.
