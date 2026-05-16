"""
app.py — Flask Web Interface for Hybrid File Encryption System
Run: python app.py
Open: http://localhost:5000
"""

import os
import sys
import uuid
import tempfile
from flask import Flask, request, jsonify, send_file, render_template

sys.path.insert(0, os.path.dirname(__file__))

from rsa_wrapper import generate_keypair
from pipeline    import encrypt_file, decrypt_file

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB limit

UPLOAD_FOLDER = tempfile.mkdtemp()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/keygen", methods=["POST"])
def api_keygen():
    data = request.get_json()
    bits = int(data.get("bits", 2048))
    try:
        priv, pub = generate_keypair(bits)
        return jsonify({
            "private_key": priv.decode(),
            "public_key":  pub.decode(),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    if "public_key" not in request.form:
        return jsonify({"error": "No public key provided"}), 400

    file       = request.files["file"]
    public_pem = request.form["public_key"].encode()
    plaintext  = file.read()

    try:
        bundle, timings = encrypt_file(plaintext, public_pem)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    # Save bundle to temp file
    fname = f"{uuid.uuid4().hex}.henc"
    fpath = os.path.join(UPLOAD_FOLDER, fname)
    with open(fpath, "wb") as f:
        f.write(bundle)

    return jsonify({
        "download_id": fname,
        "original_filename": file.filename,
        "timings": timings,
    })


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    if "private_key" not in request.form:
        return jsonify({"error": "No private key provided"}), 400

    file        = request.files["file"]
    private_pem = request.form["private_key"].encode()
    bundle      = file.read()

    try:
        plaintext, timings = decrypt_file(bundle, private_pem)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    fname = f"{uuid.uuid4().hex}_decrypted"
    fpath = os.path.join(UPLOAD_FOLDER, fname)
    with open(fpath, "wb") as f:
        f.write(plaintext)

    orig_name = file.filename.replace(".henc", "") or "decrypted_file"
    return jsonify({
        "download_id": fname,
        "original_filename": orig_name,
        "timings": timings,
    })


@app.route("/api/download/<file_id>")
def api_download(file_id):
    # Security: prevent path traversal, only allow safe filenames
    if ".." in file_id or "/" in file_id or "\\" in file_id:
        return "Forbidden", 403
    fpath = os.path.join(UPLOAD_FOLDER, file_id)
    # Ensure resolved path is inside UPLOAD_FOLDER
    if not os.path.realpath(fpath).startswith(os.path.realpath(UPLOAD_FOLDER)):
        return "Forbidden", 403
    if not os.path.exists(fpath):
        return "Not found", 404
    name = request.args.get("name", file_id)
    return send_file(fpath, as_attachment=True, download_name=name)


if __name__ == "__main__":
    print("Starting Hybrid Encryption System...")
    print("Open http://localhost:5001")
    app.run(debug=True, port=5001)