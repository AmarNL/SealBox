# SealBox

> **Status:** Early Scaffold / Planning

Simple, cross-platform encrypted archive & folder sealer for USB drives, NAS shares, and cloud-agnostic offline backups.

## Planned Features

- Authenticated encryption (Argon2id key derivation + AES-256-GCM / ChaCha20-Poly1305)
- Password and/or hardware keyfile support
- Built-in SHA-256 manifest & integrity verification
- Portable single-command seal & unseal across Windows, macOS, and Linux
