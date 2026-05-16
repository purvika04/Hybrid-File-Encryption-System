"""
pipeline.py — Full Encrypt / Decrypt Pipeline

Encrypt: Input → SHA-256 → Huffman → Chunk → AES-256-CBC → RSA wrap → Bundle
Decrypt: Bundle → RSA unwrap → AES-256-CBC → Rejoin → Huffman → Verify SHA-256
"""

from huffman    import encode, decode, serialize_codebook, deserialize_codebook
from chunker    import greedy_chunk_size, split_chunks, join_chunks
from aes_wrapper import generate_key, generate_iv, encrypt_all_chunks, decrypt_all_chunks
from rsa_wrapper import encrypt_key, decrypt_key
from sha_utils import compute_hash, verify_hash
from bundle      import pack, unpack
import time


def encrypt_file(plaintext: bytes, public_pem: bytes) -> tuple[bytes, dict]:
    """
    Full encryption pipeline.
    Returns: (bundle_bytes, timing_info)
    """
    timings = {}
    t0 = time.perf_counter()

    # Step 1: SHA-256 hash of plaintext
    plaintext_hash = compute_hash(plaintext)
    timings["sha256_ms"] = round((time.perf_counter() - t0) * 1000, 2)

    # Step 2: Huffman compression (greedy)
    t1 = time.perf_counter()
    compressed, codebook = encode(plaintext)
    timings["huffman_ms"] = round((time.perf_counter() - t1) * 1000, 2)
    timings["original_size"]    = len(plaintext)
    timings["compressed_size"]  = len(compressed)
    timings["compression_ratio"] = round(len(plaintext) / max(len(compressed), 1), 3)

    # Step 3: Greedy chunk scheduling
    t2 = time.perf_counter()
    chunk_size = greedy_chunk_size(len(compressed))
    chunks = split_chunks(compressed, chunk_size)
    timings["chunker_ms"]   = round((time.perf_counter() - t2) * 1000, 2)
    timings["num_chunks"]   = len(chunks)
    timings["chunk_size"]   = chunk_size

    # Step 4: AES-256-CBC encryption
    t3 = time.perf_counter()
    aes_key = generate_key()
    iv      = generate_iv()
    enc_chunks = encrypt_all_chunks(chunks, aes_key, iv)
    timings["aes_ms"] = round((time.perf_counter() - t3) * 1000, 2)

    # Step 5: RSA-2048 key wrapping
    t4 = time.perf_counter()
    enc_key = encrypt_key(aes_key, public_pem)
    timings["rsa_ms"] = round((time.perf_counter() - t4) * 1000, 2)

    # Step 6: Pack bundle
    codebook_bytes = serialize_codebook(codebook)
    bundle = pack(enc_key, iv, enc_chunks, codebook_bytes, plaintext_hash)
    timings["total_ms"]     = round((time.perf_counter() - t0) * 1000, 2)
    timings["bundle_size"]  = len(bundle)

    return bundle, timings


def decrypt_file(bundle_bytes: bytes, private_pem: bytes) -> tuple[bytes, dict]:
    """
    Full decryption pipeline.
    Returns: (plaintext, timing_info)
    Raises: ValueError if integrity check fails
    """
    timings = {}
    t0 = time.perf_counter()

    # Unpack bundle
    components = unpack(bundle_bytes)

    # Step 1: RSA-2048 key unwrapping
    t1 = time.perf_counter()
    aes_key = decrypt_key(components["enc_key"], private_pem)
    timings["rsa_ms"] = round((time.perf_counter() - t1) * 1000, 2)

    # Step 2: AES-256-CBC decryption
    t2 = time.perf_counter()
    dec_chunks = decrypt_all_chunks(components["enc_chunks"], aes_key, components["iv"])
    timings["aes_ms"] = round((time.perf_counter() - t2) * 1000, 2)

    # Step 3: Rejoin chunks
    compressed = join_chunks(dec_chunks)

    # Step 4: Huffman decompression
    t3 = time.perf_counter()
    codebook = deserialize_codebook(components["codebook_bytes"])
    plaintext = decode(compressed, codebook)
    timings["huffman_ms"] = round((time.perf_counter() - t3) * 1000, 2)

    # Step 5: Integrity verification (SHA-256)
    t4 = time.perf_counter()
    if not verify_hash(plaintext, components["plaintext_hash"]):
        raise ValueError("Integrity check FAILED — file may have been tampered with!")
    timings["sha256_ms"] = round((time.perf_counter() - t4) * 1000, 2)

    timings["total_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    timings["plaintext_size"] = len(plaintext)

    return plaintext, timings