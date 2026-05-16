"""
rsa_wrapper.py — RSA-2048 Asymmetric Key Exchange
Complexity: O(k^3) keygen, O(k^2) encrypt/decrypt, k = key bits
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP


KEY_BITS = 2048


def generate_keypair(bits: int = KEY_BITS):
    """
    Generate RSA key pair using two large primes p, q.
    Uses Miller-Rabin primality testing internally.
    Complexity: O(k^3) — dominated by prime generation
    Returns: (private_key_pem, public_key_pem) as bytes
    """
    key = RSA.generate(bits)
    private_pem = key.export_key()
    public_pem  = key.publickey().export_key()
    return private_pem, public_pem


def encrypt_key(aes_key: bytes, public_pem: bytes) -> bytes:
    """
    Encrypt AES session key with RSA public key (OAEP padding).
    Only encrypts 32 bytes — fast regardless of file size.
    Complexity: O(k^2)
    """
    pub = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(pub)
    return cipher.encrypt(aes_key)


def decrypt_key(encrypted_key: bytes, private_pem: bytes) -> bytes:
    """
    Decrypt AES session key with RSA private key.
    Complexity: O(k^2)
    """
    priv = RSA.import_key(private_pem)
    cipher = PKCS1_OAEP.new(priv)
    return cipher.decrypt(encrypted_key)