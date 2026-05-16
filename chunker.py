"""
chunker.py — Greedy Chunk Scheduler
Splits data into optimal chunks for AES block processing.
Complexity: O(1) for greedy heuristic, O(n·W) for DP variant
"""

import math

DEFAULT_CHUNK = 64 * 1024   # 64 KB default


def greedy_chunk_size(data_len: int, max_memory_bytes: int = 256 * 1024 * 1024) -> int:
    """
    Greedy algorithm: pick chunk size that minimises padding waste
    while fitting in available memory budget.
    
    Greedy choice: largest power-of-2 chunk size ≤ memory/4
    and ≤ data_len, aligned to AES block size (16 bytes).
    Complexity: O(1)
    """
    budget = max_memory_bytes // 4
    # Largest power of 2 ≤ budget
    chunk = 2 ** int(math.log2(budget)) if budget > 0 else DEFAULT_CHUNK
    # Cap at data length
    chunk = min(chunk, data_len if data_len > 0 else DEFAULT_CHUNK)
    # Align to 16 bytes (AES block)
    chunk = max(16, (chunk // 16) * 16)
    return chunk


def split_chunks(data: bytes, chunk_size: int = None) -> list[bytes]:
    """Split data into chunks of given size"""
    if chunk_size is None:
        chunk_size = greedy_chunk_size(len(data))
    return [data[i:i+chunk_size] for i in range(0, len(data), chunk_size)]


def join_chunks(chunks: list[bytes]) -> bytes:
    """Rejoin chunks into original data"""
    return b"".join(chunks)