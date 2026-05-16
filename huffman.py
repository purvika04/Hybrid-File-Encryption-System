"""
huffman.py — Huffman Coding (Greedy Paradigm)
Complexity: O(n log k) where n = input size, k = unique symbols (≤256)
"""

import heapq
import json
from collections import Counter


class HuffNode:
    def __init__(self, char, freq):
        self.char = char
        self.freq = freq
        self.left = None
        self.right = None

    def __lt__(self, other):
        return self.freq < other.freq


def build_tree(data: bytes) -> HuffNode:
    """Build Huffman tree from byte frequency — O(k log k)"""
    freq = Counter(data)
    heap = [HuffNode(c, f) for c, f in freq.items()]
    heapq.heapify(heap)

    # Edge case: single unique byte
    if len(heap) == 1:
        node = heapq.heappop(heap)
        root = HuffNode(None, node.freq)
        root.left = node
        heapq.heappush(heap, root)

    while len(heap) > 1:
        l = heapq.heappop(heap)
        r = heapq.heappop(heap)
        merged = HuffNode(None, l.freq + r.freq)
        merged.left = l
        merged.right = r
        heapq.heappush(heap, merged)

    return heap[0]


def build_codebook(node: HuffNode, prefix="", codebook=None) -> dict:
    """Generate symbol→bitstring mapping — O(k)"""
    if codebook is None:
        codebook = {}
    if node is None:
        return codebook
    if node.char is not None:
        codebook[node.char] = prefix or "0"
    else:
        build_codebook(node.left,  prefix + "0", codebook)
        build_codebook(node.right, prefix + "1", codebook)
    return codebook


def encode(data: bytes) -> tuple[bytes, dict]:
    """
    Compress bytes using Huffman coding.
    Returns: (compressed_bytes, codebook_dict)
    Complexity: O(n log k)
    """
    if not data:
        return b"", {}

    tree = build_tree(data)
    codebook = build_codebook(tree)

    # Encode data to bitstring
    bitstring = "".join(codebook[byte] for byte in data)

    # Pad bitstring to multiple of 8
    padding = (8 - len(bitstring) % 8) % 8
    bitstring += "0" * padding

    # Convert bitstring to bytes
    compressed = bytearray()
    compressed.append(padding)  # store padding length as first byte
    for i in range(0, len(bitstring), 8):
        compressed.append(int(bitstring[i:i+8], 2))

    return bytes(compressed), codebook


def decode(compressed: bytes, codebook: dict) -> bytes:
    """
    Decompress bytes using stored codebook.
    Complexity: O(n)
    """
    if not compressed or not codebook:
        return b""

    # Reverse codebook: bitstring → byte
    reverse = {v: k for k, v in codebook.items()}

    padding = compressed[0]
    bitstring = ""
    for byte in compressed[1:]:
        bitstring += f"{byte:08b}"
    if padding:
        bitstring = bitstring[:-padding]

    result = bytearray()
    current = ""
    for bit in bitstring:
        current += bit
        if current in reverse:
            result.append(reverse[current])
            current = ""

    return bytes(result)


def serialize_codebook(codebook: dict) -> bytes:
    """Serialize codebook to bytes for storage in bundle"""
    serializable = {str(k): v for k, v in codebook.items()}
    return json.dumps(serializable).encode()


def deserialize_codebook(data: bytes) -> dict:
    """Deserialize codebook from bytes"""
    raw = json.loads(data.decode())
    return {int(k): v for k, v in raw.items()}