import os
import time
import io
import numpy as np
from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename
from PyPDF2 import PdfReader, PdfWriter
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from PIL import Image

app = Flask(__name__)
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# AES key for images (16 bytes)
KEY = b'Sixteen byte key'

# ---------------- AES Image Encryption ----------------
def encrypt_file(input_path, output_path, key):
    cipher = AES.new(key, AES.MODE_CBC)
    with open(input_path, "rb") as f:
        data = f.read()
    ct_bytes = cipher.encrypt(pad(data, AES.block_size))
    with open(output_path, "wb") as f:
        f.write(cipher.iv + ct_bytes)

def decrypt_file(input_path, output_path, key):
    with open(input_path, "rb") as f:
        iv = f.read(16)
        ct = f.read()
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    with open(output_path, "wb") as f:
        f.write(pt)

# ---------------- DNA Image Encryption ----------------
dna_map = ["A","C","G","T"]

def byte_to_dna(byte):
    dna = ""
    for i in range(4):
        dna += dna_map[(byte >> (i*2)) & 3]
    return dna

def dna_to_byte(dna):
    byte = 0
    for i in range(4):
        val = dna_map.index(dna[i])
        byte |= (val << (i*2))
    return byte

def seed_prng(seed):
    h = 2166136261
    for ch in seed:
        h ^= ord(ch)
        h = (h * 16777619) & 0xFFFFFFFF

    def rng():
        nonlocal h
        h ^= (h << 13) & 0xFFFFFFFF
        h ^= (h >> 17)
        h ^= (h << 5) & 0xFFFFFFFF
        return h & 0xFF
    return rng

def dna_encrypt(img_array, password):
    rng = seed_prng(password)
    flat = img_array.flatten()
    encrypted = np.zeros_like(flat)

    for i, val in enumerate(flat):
        keystream = rng()
        dna = byte_to_dna(val)
        dna_enc = ""
        for j in range(4):
            v = dna_map.index(dna[j])
            v = (v ^ ((keystream >> (j*2)) & 3)) & 3
            dna_enc += dna_map[v]
        encrypted[i] = dna_to_byte(dna_enc)

    return encrypted.reshape(img_array.shape)

def dna_decrypt(img_array, password):
    # decryption is same as encryption (XOR is symmetric)
    return dna_encrypt(img_array, password)

# ---------------- Routes ----------------
@app.route("/")
def home():
    return render_template("index.html")

# PDF Encrypt
@app.route("/encrypt", methods=["POST"])
def encrypt_pdf():
    file = request.files["pdf"]
    password = request.form["password"]
    if not file or not password:
        return "Missing file or password", 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file.save(filepath)

    reader = PdfReader(filepath)
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.encrypt(password)

    encrypted_path = os.path.join(UPLOAD_FOLDER, f"encrypted_{int(time.time())}_{filename}")
    with open(encrypted_path, "wb") as f:
        writer.write(f)
    return send_file(encrypted_path, as_attachment=True)

# PDF Decrypt
@app.route("/decrypt", methods=["POST"])
def decrypt_pdf():
    file = request.files["pdf"]
    password = request.form["password"]
    if not file or not password:
        return "Missing file or password", 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file.save(filepath)

    reader = PdfReader(filepath)
    if not reader.is_encrypted:
        return "PDF is not encrypted!", 400

    decrypt_status = reader.decrypt(password)
    if decrypt_status == 0:
        return "Wrong password!", 401

    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)

    decrypted_path = os.path.join(UPLOAD_FOLDER, f"decrypted_{int(time.time())}_{filename}")
    with open(decrypted_path, "wb") as f:
        writer.write(f)
    return send_file(decrypted_path, as_attachment=True)

# AES Image Encrypt
@app.route("/encrypt_image", methods=["POST"])
def encrypt_image_route():
    file = request.files["image"]
    if not file:
        return "No file uploaded", 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file.save(filepath)

    encrypted_path = os.path.join(UPLOAD_FOLDER, f"encrypted_{int(time.time())}_{filename}")
    encrypt_file(filepath, encrypted_path, KEY)
    return send_file(encrypted_path, as_attachment=True)

# AES Image Decrypt
@app.route("/decrypt_image", methods=["POST"])
def decrypt_image_route():
    file = request.files["image"]
    if not file:
        return "No file uploaded", 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file.save(filepath)

    decrypted_path = os.path.join(UPLOAD_FOLDER, f"decrypted_{int(time.time())}_{filename}")
    decrypt_file(filepath, decrypted_path, KEY)
    return send_file(decrypted_path, as_attachment=True)

# DNA Image Encrypt
@app.route("/dna_image_encrypt", methods=["POST"])
def dna_image_encrypt_route():
    file = request.files["image"]
    password = request.form["password"]
    if not file or not password:
        return "Missing file or password", 400

    img = Image.open(file).convert("RGB")
    img_array = np.array(img)

    enc_array = dna_encrypt(img_array, password)
    enc_img = Image.fromarray(enc_array)

    buf = io.BytesIO()
    enc_img.save(buf, format="PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png", as_attachment=True, download_name="dna_encrypted.png")

# DNA Image Decrypt
@app.route("/dna_image_decrypt", methods=["POST"])
def dna_image_decrypt_route():
    file = request.files["image"]
    password = request.form["password"]
    if not file or not password:
        return "Missing file or password", 400

    img = Image.open(file).convert("RGB")
    img_array = np.array(img)

    dec_array = dna_decrypt(img_array, password)
    dec_img = Image.fromarray(dec_array)

    buf = io.BytesIO()
    dec_img.save(buf, format="PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png", as_attachment=True, download_name="dna_decrypted.png")

# ---------------- Run App ----------------
if __name__ == "__main__":
    app.run(debug=True)
