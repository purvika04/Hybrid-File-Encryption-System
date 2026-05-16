"""
main.py — CLI Entry Point

Usage:
  python main.py keygen --out keys/
  python main.py encrypt <file> --pub keys/public.pem --out <file>.henc
  python main.py decrypt <file>.henc --priv keys/private.pem --out recovered_<file>
"""

import argparse
import os
import sys

# Add current dir to path
sys.path.insert(0, os.path.dirname(__file__))

from rsa_wrapper import generate_keypair
from pipeline    import encrypt_file, decrypt_file


def cmd_keygen(args):
    os.makedirs(args.out, exist_ok=True)
    print(f"[*] Generating RSA-{args.bits} key pair...")
    priv, pub = generate_keypair(args.bits)
    priv_path = os.path.join(args.out, "private.pem")
    pub_path  = os.path.join(args.out, "public.pem")
    with open(priv_path, "wb") as f: f.write(priv)
    with open(pub_path,  "wb") as f: f.write(pub)
    print(f"[+] Private key → {priv_path}")
    print(f"[+] Public key  → {pub_path}")
    print("[!] Keep private.pem secret. Share public.pem freely.")


def cmd_encrypt(args):
    with open(args.file, "rb") as f:
        plaintext = f.read()
    with open(args.pub, "rb") as f:
        public_pem = f.read()

    print(f"[*] Encrypting '{args.file}' ({len(plaintext):,} bytes)...")
    bundle, timings = encrypt_file(plaintext, public_pem)

    with open(args.out, "wb") as f:
        f.write(bundle)

    print(f"[+] Encrypted  → {args.out} ({len(bundle):,} bytes)")
    print(f"\n--- Pipeline Timings ---")
    print(f"  SHA-256 hash:      {timings['sha256_ms']} ms")
    print(f"  Huffman compress:  {timings['huffman_ms']} ms  "
          f"({timings['original_size']:,} → {timings['compressed_size']:,} bytes, "
          f"ratio {timings['compression_ratio']}x)")
    print(f"  Chunk scheduler:   {timings['chunker_ms']} ms  "
          f"({timings['num_chunks']} chunks × {timings['chunk_size']:,} bytes)")
    print(f"  AES-256-CBC:       {timings['aes_ms']} ms")
    print(f"  RSA-2048 wrap:     {timings['rsa_ms']} ms")
    print(f"  Total:             {timings['total_ms']} ms")


def cmd_decrypt(args):
    with open(args.file, "rb") as f:
        bundle = f.read()
    with open(args.priv, "rb") as f:
        private_pem = f.read()

    print(f"[*] Decrypting '{args.file}'...")
    try:
        plaintext, timings = decrypt_file(bundle, private_pem)
    except ValueError as e:
        print(f"[!] ERROR: {e}")
        sys.exit(1)

    with open(args.out, "wb") as f:
        f.write(plaintext)

    print(f"[+] Decrypted  → {args.out} ({timings['plaintext_size']:,} bytes)")
    print(f"\n--- Pipeline Timings ---")
    print(f"  RSA-2048 unwrap:   {timings['rsa_ms']} ms")
    print(f"  AES-256-CBC:       {timings['aes_ms']} ms")
    print(f"  Huffman decomp:    {timings['huffman_ms']} ms")
    print(f"  SHA-256 verify:    {timings['sha256_ms']} ms  ✓ Integrity OK")
    print(f"  Total:             {timings['total_ms']} ms")


def main():
    parser = argparse.ArgumentParser(
        description="Hybrid File Encryption System — DAA Project"
    )
    sub = parser.add_subparsers(dest="command")

    # keygen
    kg = sub.add_parser("keygen", help="Generate RSA key pair")
    kg.add_argument("--bits", type=int, default=2048)
    kg.add_argument("--out",  default="keys/")

    # encrypt
    enc = sub.add_parser("encrypt", help="Encrypt a file")
    enc.add_argument("file")
    enc.add_argument("--pub", required=True, help="Path to public.pem")
    enc.add_argument("--out", required=True, help="Output .henc file path")

    # decrypt
    dec = sub.add_parser("decrypt", help="Decrypt a .henc file")
    dec.add_argument("file")
    dec.add_argument("--priv", required=True, help="Path to private.pem")
    dec.add_argument("--out",  required=True, help="Output file path")

    args = parser.parse_args()
    if args.command == "keygen":    cmd_keygen(args)
    elif args.command == "encrypt": cmd_encrypt(args)
    elif args.command == "decrypt": cmd_decrypt(args)
    else: parser.print_help()


if __name__ == "__main__":
    main()