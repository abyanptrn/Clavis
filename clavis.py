#!/usr/bin/env python3
"""Clavis - AES-256-GCM encryptor/decryptor CLI.

Format data terenkripsi: salt (16B) | nonce (12B) | ciphertext + tag (16B)
Kunci diturunkan dari password memakai scrypt.
"""
import base64
import binascii
import getpass
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SALT_LEN, NONCE_LEN, EXT = 16, 12, ".enc"


def derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())


def encrypt(data: bytes, password: str) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    return salt + nonce + AESGCM(derive_key(password, salt)).encrypt(nonce, data, None)


def decrypt(blob: bytes, password: str) -> bytes:
    if len(blob) < SALT_LEN + NONCE_LEN + 16:
        raise ValueError("Data terenkripsi tidak valid.")
    salt, nonce, ct = (blob[:SALT_LEN], blob[SALT_LEN:SALT_LEN + NONCE_LEN],
                       blob[SALT_LEN + NONCE_LEN:])
    try:
        return AESGCM(derive_key(password, salt)).decrypt(nonce, ct, None)
    except InvalidTag:
        raise ValueError("Password salah atau data rusak.") from None


def choose(title: str, options: dict[str, str]) -> str:
    print(f"\n{title}")
    for key, label in options.items():
        print(f"  [{key}] {label}")
    while (choice := input("Pilihan: ").strip()) not in options:
        print("Pilihan tidak valid.")
    return choice


def ask_password(confirm: bool) -> str:
    while True:
        pw = getpass.getpass("Password: ")
        if not pw:
            print("Password tidak boleh kosong.")
        elif not confirm or pw == getpass.getpass("Ulangi password: "):
            return pw
        else:
            print("Password tidak cocok.")


def output_path(src: Path, encrypting: bool) -> Path:
    if encrypting:
        return src.with_name(src.name + EXT)
    return src.with_suffix("") if src.suffix == EXT else src.with_name(src.name + ".dec")


def process_text(encrypting: bool, password: str) -> None:
    text = input("Masukkan teks: ").strip()
    if encrypting:
        print("\nHasil (base64):\n" + base64.b64encode(encrypt(text.encode(), password)).decode())
    else:
        blob = base64.b64decode(text, validate=True)
        print("\nHasil:\n" + decrypt(blob, password).decode())


def process_file(encrypting: bool, password: str) -> None:
    src = Path(input("Path file: ").strip().strip("\"'")).expanduser()
    if not src.is_file():
        raise FileNotFoundError(f"File tidak ditemukan: {src}")
    dst = output_path(src, encrypting)
    if dst.exists() and input(f"{dst} sudah ada. Timpa? (y/N): ").lower() != "y":
        print("Dibatalkan.")
        return
    data = src.read_bytes()
    dst.write_bytes(encrypt(data, password) if encrypting else decrypt(data, password))
    print(f"\nBerhasil! Disimpan di: {dst}")


def main() -> None:
    print("=" * 40)
    print("  CLAVIS - AES-256 Encryptor / Decryptor")
    print("=" * 40)
    encrypting = choose("Pilih mode:", {"1": "Encrypt", "2": "Decrypt"}) == "1"
    source = choose("Pilih sumber input:", {"1": "Teks langsung", "2": "File"})
    password = ask_password(confirm=encrypting)
    try:
        (process_text if source == "1" else process_file)(encrypting, password)
    except (ValueError, binascii.Error, UnicodeDecodeError) as e:
        print(f"\nError: {e if isinstance(e, ValueError) else 'Input tidak valid / password salah.'}")
    except OSError as e:
        print(f"\nError: {e}")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nKeluar.")