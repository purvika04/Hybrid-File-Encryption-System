"""
bundle.py — .henc File Format Packer / Unpacker

Binary layout:
  [4]   Magic header b'HENC'
  [4]   RSA-encrypted key length (big-endian uint32)
  [N]   RSA-encrypted AES session key
  [16]  AES Initialization Vector
  [4]   Number of encrypted chunks (big-endian uint32)
  [4*M] Each chunk's byte length (big-endian uint32)
  [...]  Encrypted chunk data
  [4]   Codebook length (big-endian uint32)
  [C]   Serialized Huffman codebook (JSON)
  [32]  SHA-256 hash of original plaintext
"""

import struct

MAGIC = b"HENC"


def pack(enc_key: bytes, iv: bytes, enc_chunks: list[bytes],
         codebook_bytes: bytes, plaintext_hash: bytes) -> bytes:
    """Pack all components into a single .henc bundle"""
    out = bytearray()

    # Magic
    out += MAGIC

    # RSA-encrypted key
    out += struct.pack(">I", len(enc_key))
    out += enc_key

    # IV
    out += iv  # always 16 bytes

    # Chunks
    out += struct.pack(">I", len(enc_chunks))
    for chunk in enc_chunks:
        out += struct.pack(">I", len(chunk))
    for chunk in enc_chunks:
        out += chunk

    # Codebook
    out += struct.pack(">I", len(codebook_bytes))
    out += codebook_bytes

    # Plaintext hash
    out += plaintext_hash  # always 32 bytes

    return bytes(out)


def unpack(bundle: bytes) -> dict:
    """Unpack a .henc bundle into its components"""
    pos = 0

    # Validate magic
    magic = bundle[pos:pos+4]; pos += 4
    if magic != MAGIC:
        raise ValueError("Invalid .henc file: bad magic header")

    # RSA-encrypted key
    key_len = struct.unpack(">I", bundle[pos:pos+4])[0]; pos += 4
    enc_key = bundle[pos:pos+key_len]; pos += key_len

    # IV
    iv = bundle[pos:pos+16]; pos += 16

    # Chunks
    num_chunks = struct.unpack(">I", bundle[pos:pos+4])[0]; pos += 4
    chunk_lens = []
    for _ in range(num_chunks):
        chunk_lens.append(struct.unpack(">I", bundle[pos:pos+4])[0]); pos += 4
    enc_chunks = []
    for cl in chunk_lens:
        enc_chunks.append(bundle[pos:pos+cl]); pos += cl

    # Codebook
    cb_len = struct.unpack(">I", bundle[pos:pos+4])[0]; pos += 4
    codebook_bytes = bundle[pos:pos+cb_len]; pos += cb_len

    # Hash
    plaintext_hash = bundle[pos:pos+32]; pos += 32

    return {
        "enc_key":        enc_key,
        "iv":             iv,
        "enc_chunks":     enc_chunks,
        "codebook_bytes": codebook_bytes,
        "plaintext_hash": plaintext_hash,
    }