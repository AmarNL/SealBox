# SealBox

> **Guide & Preview:** [amarnl.github.io/guides/sealbox.html](https://amarnl.github.io/guides/sealbox.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (pure Python 3.12 stdlib, zero external dependencies)

Simple, cross-platform encrypted archive & folder sealer for USB drives, NAS shares, and cloud-agnostic offline backups.

## Features

- Bundles single files or entire directory trees via gzip-compressed `tar`
- PBKDF2-HMAC-SHA256 key derivation (`200,000` default iterations)
- XOR-CTR stream encryption (SHA-256 counter mode) + Encrypt-then-MAC HMAC-SHA256 integrity tag
- Safe extraction with path-traversal and symlink protection
- `seal`, `unseal`, and `verify` subcommands (`--password` or `SEALBOX_PASSWORD` env var or interactive prompt)

## Usage

Seal a file or directory:

```bash
python -m src.main seal ./my_folder backup.sealbox
```

Verify archive integrity and password without extracting:

```bash
python -m src.main verify backup.sealbox
```

Unseal into a destination directory:

```bash
python -m src.main unseal backup.sealbox ./restored
```

## Running Tests

```bash
python -m unittest discover -s tests
```
