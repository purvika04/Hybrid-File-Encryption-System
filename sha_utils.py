"""
sha_utils.py — SHA-256 Integrity Verification
Complexity: O(n) — 64 rounds per 512-bit block (Merkle-Damgard construction)
"""

import hashlib
import hmac


def compute_hash(data: bytes) -> bytes:
    """Compute SHA-256 digest of data — O(n)"""
    return hashlib.sha256(data).digest()


def verify_hash(data: bytes, expected: bytes) -> bool:
    """Verify integrity by comparing SHA-256 digests"""
    return hmac.compare_digest(compute_hash(data), expected)