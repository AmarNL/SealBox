"""SealBox — Local authenticated encrypted archive & folder sealer CLI."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import io
import os
import struct
import sys
import tarfile
from pathlib import Path

__version__ = "0.1.0"

MAGIC = b"SEALBOX1"
SALT_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 32
DEFAULT_ITERATIONS = 200_000
HEADER_PREFIX_SIZE = len(MAGIC) + 4 + SALT_SIZE + NONCE_SIZE


def derive_keys(password: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    """Derive 32-byte encryption key and 32-byte MAC key via PBKDF2-HMAC-SHA256."""
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=64,
    )
    return derived[:32], derived[32:]


def xor_ctr_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt data using SHA-256 in counter mode."""
    out = bytearray(len(data))
    block_count = (len(data) + 31) // 32
    offset = 0
    for counter in range(block_count):
        keystream = hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        chunk = data[offset : offset + 32]
        for idx, byte in enumerate(chunk):
            out[offset + idx] = byte ^ keystream[idx]
        offset += len(chunk)
    return bytes(out)


def _pack_tar_gz(source: Path) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        tf.add(source, arcname=source.name)
    return buf.getvalue()


def _safe_extract_tar_gz(tar_bytes: bytes, dest_dir: Path) -> list[str]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    extracted: list[str] = []

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise ValueError(f"Unsafe archive member path: {member.name}")
            target = (dest_resolved / member_path).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise ValueError(f"Path traversal detected in archive: {member.name}")
            if member.issym() or member.islnk():
                raise ValueError(f"Symlinks/hardlinks are not permitted in SealBox archives: {member.name}")

        tf.extractall(path=dest_resolved, members=members, filter="data")
        extracted = [m.name for m in members]

    return extracted


def seal_path(
    source: Path,
    output: Path,
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
) -> tuple[int, str]:
    """Bundle and encrypt a file or directory into an authenticated SealBox archive."""
    if not source.exists():
        raise FileNotFoundError(f"Source path not found: {source}")
    if not password:
        raise ValueError("Password must not be empty.")

    plaintext = _pack_tar_gz(source)
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    enc_key, mac_key = derive_keys(password, salt, iterations)
    ciphertext = xor_ctr_crypt(enc_key, nonce, plaintext)

    header = MAGIC + struct.pack(">I", iterations) + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    blob = header + ciphertext + tag

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(blob)
    return len(blob), hashlib.sha256(blob).hexdigest()


def _verify_and_decrypt(archive: Path, password: str) -> bytes:
    if not archive.is_file():
        raise FileNotFoundError(f"Archive not found: {archive}")
    blob = archive.read_bytes()
    if len(blob) < HEADER_PREFIX_SIZE + TAG_SIZE:
        raise ValueError("Archive is too small or corrupted.")
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid SealBox archive header.")

    iterations = struct.unpack(">I", blob[len(MAGIC) : len(MAGIC) + 4])[0]
    if iterations < 1:
        raise ValueError("Invalid KDF iteration count.")

    salt_start = len(MAGIC) + 4
    nonce_start = salt_start + SALT_SIZE
    salt = blob[salt_start:nonce_start]
    nonce = blob[nonce_start:HEADER_PREFIX_SIZE]
    ciphertext = blob[HEADER_PREFIX_SIZE:-TAG_SIZE]
    tag = blob[-TAG_SIZE:]

    enc_key, mac_key = derive_keys(password, salt, iterations)
    expected_tag = hmac.new(mac_key, blob[:-TAG_SIZE], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Authentication failed: wrong password or tampered archive.")

    return xor_ctr_crypt(enc_key, nonce, ciphertext)


def verify_archive(archive: Path, password: str) -> str:
    """Verify archive HMAC tag and password without extracting files."""
    _verify_and_decrypt(archive, password)
    return hashlib.sha256(archive.read_bytes()).hexdigest()


def unseal_archive(archive: Path, dest_dir: Path, password: str) -> list[str]:
    """Authenticate, decrypt, and extract a SealBox archive into dest_dir."""
    plaintext = _verify_and_decrypt(archive, password)
    return _safe_extract_tar_gz(plaintext, dest_dir)


def _resolve_password(cli_password: str | None, confirm: bool = False) -> str:
    if cli_password is not None:
        return cli_password
    env_pw = os.environ.get("SEALBOX_PASSWORD")
    if env_pw:
        return env_pw
    pw = getpass.getpass("Password: ")
    if confirm:
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            raise ValueError("Passwords do not match.")
    return pw


def cmd_seal(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password, confirm=True)
        size_bytes, digest = seal_path(
            source=Path(args.source),
            output=Path(args.output),
            password=password,
            iterations=args.iterations,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Sealed '{args.source}' -> '{args.output}' ({size_bytes} bytes)")
    print(f"Archive SHA-256: {digest}")
    return 0


def cmd_unseal(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password, confirm=False)
        members = unseal_archive(
            archive=Path(args.archive),
            dest_dir=Path(args.dest),
            password=password,
        )
    except (FileNotFoundError, ValueError, tarfile.TarError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Unsealed {len(members)} item(s) into '{args.dest}'.")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password, confirm=False)
        digest = verify_archive(archive=Path(args.archive), password=password)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"OK: '{args.archive}' authenticated (SHA-256: {digest}).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sealbox",
        description="SealBox — authenticated local encrypted archive & folder sealer.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    seal_p = subparsers.add_parser("seal", help="Bundle and encrypt a file or directory.")
    seal_p.add_argument("source", help="Source file or directory to seal.")
    seal_p.add_argument("output", help="Output .sealbox archive path.")
    seal_p.add_argument("-p", "--password", default=None, help="Encryption password (or SEALBOX_PASSWORD env).")
    seal_p.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"PBKDF2-HMAC-SHA256 iterations (default: {DEFAULT_ITERATIONS}).",
    )
    seal_p.set_defaults(func=cmd_seal)

    unseal_p = subparsers.add_parser("unseal", help="Verify, decrypt, and extract a SealBox archive.")
    unseal_p.add_argument("archive", help="Path to .sealbox archive.")
    unseal_p.add_argument("dest", nargs="?", default=".", help="Destination directory (default: current directory).")
    unseal_p.add_argument("-p", "--password", default=None, help="Decryption password (or SEALBOX_PASSWORD env).")
    unseal_p.set_defaults(func=cmd_unseal)

    verify_p = subparsers.add_parser("verify", help="Verify archive integrity and password without extracting.")
    verify_p.add_argument("archive", help="Path to .sealbox archive.")
    verify_p.add_argument("-p", "--password", default=None, help="Archive password (or SEALBOX_PASSWORD env).")
    verify_p.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
