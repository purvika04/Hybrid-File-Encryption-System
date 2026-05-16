"""
aes_wrapper.py — AES-256-CBC Symmetric Encryption
Complexity: O(n) — linear in plaintext length
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

KEY_SIZE   = 32   # 256 bits
BLOCK_SIZE = 16   # 128-bit AES block


def generate_key() -> bytes:
    """Generate a cryptographically random 256-bit AES key"""
    return get_random_bytes(KEY_SIZE)


def generate_iv() -> bytes:
    """Generate a random 128-bit Initialization Vector"""
    return get_random_bytes(BLOCK_SIZE)


def encrypt_chunk(data: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Encrypt a chunk using AES-256-CBC.
    CBC mode chains blocks: each ciphertext block depends on all previous plaintext.
    Complexity: O(n) — 14 rounds per 16-byte block
    """
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, BLOCK_SIZE))


def decrypt_chunk(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt a chunk using AES-256-CBC.
    Complexity: O(n)
    """
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)


def encrypt_all_chunks(chunks: list[bytes], key: bytes, iv: bytes) -> list[bytes]:
    """Encrypt all chunks with same key; each chunk gets a derived IV"""
    encrypted = []
    for i, chunk in enumerate(chunks):
        # Derive a unique IV per chunk by XORing chunk index into last 4 bytes
        chunk_iv = bytearray(iv)
        for j in range(4):
            chunk_iv[-(j+1)] ^= (i >> (j * 8)) & 0xFF
        encrypted.append(encrypt_chunk(chunk, key, bytes(chunk_iv)))
    return encrypted


def decrypt_all_chunks(enc_chunks: list[bytes], key: bytes, iv: bytes) -> list[bytes]:
    """Decrypt all chunks, reversing per-chunk IV derivation"""
    decrypted = []
    for i, chunk in enumerate(enc_chunks):
        chunk_iv = bytearray(iv)
        for j in range(4):
            chunk_iv[-(j+1)] ^= (i >> (j * 8)) & 0xFF
        decrypted.append(decrypt_chunk(chunk, key, bytes(chunk_iv)))
    return decrypted