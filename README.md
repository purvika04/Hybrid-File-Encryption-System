# 🔐 Hybrid File Encryption System

A college project implementing a **hybrid file encryption system** combining AES-256-CBC (symmetric) and RSA-2048 (asymmetric) encryption, enhanced with Huffman coding for compression and SHA-256 for integrity verification.

> **Course:** Design and Analysis of Algorithms (DAA)

---

## 📌 Features

- **RSA-2048** key generation and session key wrapping (OAEP padding)
- **AES-256-CBC** symmetric encryption for file data
- **Huffman Coding** (greedy algorithm) for pre-encryption compression
- **Greedy Chunk Scheduler** for memory-efficient processing
- **SHA-256** integrity verification post-decryption
- **Flask Web UI** with drag-and-drop file upload
- **CLI Interface** for terminal-based usage

---

## 🔄 Encryption Pipeline

```
Input File
   │
   ▼
SHA-256 Hash (integrity snapshot)
   │
   ▼
Huffman Compress (O(n log k))
   │
   ▼
Greedy Chunk Split (O(1))
   │
   ▼
AES-256-CBC Encrypt each chunk (O(n))
   │
   ▼
RSA-2048 Wrap AES session key (OAEP)
   │
   ▼
Bundle → .henc file
```

Decryption reverses the pipeline and verifies the SHA-256 hash at the end.

---

## 📁 Project Structure

```
daa/
├── app.py              # Flask web interface
├── main.py             # CLI entry point
├── pipeline.py         # Full encrypt/decrypt orchestration
├── aes_wrapper.py      # AES-256-CBC symmetric encryption
├── rsa_wrapper.py      # RSA-2048 key gen & key wrapping
├── huffman.py          # Huffman coding (compression)
├── chunker.py          # Greedy chunk scheduler
├── sha_utils.py        # SHA-256 integrity hashing
├── bundle.py           # .henc binary format packer/unpacker
├── index.html          # Frontend UI
├── templates/          # Flask template folder
│   └── index.html
├── requirements.txt
└── .gitignore
```

---

## 🚀 Getting Started

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Web Interface
```bash
python3 app.py
```
Open [http://localhost:5001](http://localhost:5001) in your browser.

### 3. CLI Usage
```bash
# Generate RSA key pair
python3 main.py keygen --bits 2048 --out keys/

# Encrypt a file
python3 main.py encrypt --file secret.txt --pubkey keys/public.pem --out secret.henc

# Decrypt a file
python3 main.py decrypt --file secret.henc --privkey keys/private.pem --out recovered.txt
```

---

## 🧠 Algorithm Complexities

| Component | Algorithm | Complexity |
|-----------|-----------|------------|
| SHA-256 | Merkle–Damgård | O(n) |
| Huffman Coding | Greedy (min-heap) | O(n log k) |
| Chunk Scheduling | Greedy heuristic | O(1) |
| AES-256-CBC | Block cipher | O(n) |
| RSA Key Wrap | OAEP encryption | O(k³) |

---

## 📦 .henc File Format

```
[4 bytes]  Magic header: "HENC"
[4 bytes]  RSA-encrypted key length
[N bytes]  RSA-encrypted AES session key
[16 bytes] AES Initialization Vector (IV)
[4 bytes]  Number of chunks
[4×M bytes] Each chunk's byte length
[...bytes] Encrypted chunk data
[4 bytes]  Codebook length
[C bytes]  Serialized Huffman codebook (JSON)
[32 bytes] SHA-256 hash of original plaintext
```

---

## 🛠️ Tech Stack

- **Python 3.10+**
- **Flask** — Web framework
- **pycryptodome** — RSA & AES cryptographic operations
- **hashlib / hmac** — SHA-256 integrity verification

---

## ⚠️ Disclaimer

This project is for **educational purposes only**. Do not use it to encrypt sensitive production data.
# Hybrid-File-Encryption-System
