from flask import Flask, render_template, request, send_file
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from Crypto.Hash import SHA256
import base64

app = Flask(__name__)

def derive_key(user_key, key_size):
    hash_obj = SHA256.new(user_key.encode())
    full_key = hash_obj.digest()
    return full_key[:key_size // 8]

def encrypt(plaintext, key, mode):
    iv = get_random_bytes(16)

    if mode == "ECB":
        cipher = AES.new(key, AES.MODE_ECB)
        ciphertext = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
        return base64.b64encode(ciphertext).decode()

    elif mode == "CBC":
        cipher = AES.new(key, AES.MODE_CBC, iv)
        ciphertext = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
        return base64.b64encode(iv + ciphertext).decode()

    elif mode == "CFB":
        cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
        ciphertext = cipher.encrypt(plaintext.encode())
        return base64.b64encode(iv + ciphertext).decode()

def decrypt(ciphertext, key, mode):
    raw = base64.b64decode(ciphertext)

    if mode == "ECB":
        cipher = AES.new(key, AES.MODE_ECB)
        return unpad(cipher.decrypt(raw), AES.block_size).decode()

    elif mode == "CBC":
        iv = raw[:16]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(raw[16:]), AES.block_size).decode()

    elif mode == "CFB":
        iv = raw[:16]
        cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
        return cipher.decrypt(raw[16:]).decode()

@app.route("/", methods=["GET", "POST"])
def index():
    result = ""
    text = ""

    if request.method == "POST":
        text = request.form.get("text", "")
        user_key = request.form.get("key", "")
        mode = request.form.get("mode", "")
        key_length = int(request.form.get("key_length", 128))
        operation = request.form.get("operation", "")

        uploaded_file = request.files.get("file")
        if uploaded_file and uploaded_file.filename.endswith(".txt"):
            text = uploaded_file.read().decode("utf-8")

        if not user_key:
            result = "Error: Key cannot be empty."
        else:
            key = derive_key(user_key, key_length)

            try:
                if operation == "Encrypt":
                    result = encrypt(text, key, mode)
                    with open("encrypted.txt", "w") as f:
                        f.write(result)

                elif operation == "Decrypt":
                    result = decrypt(text, key, mode)

            except Exception as e:
                result = "Error: " + str(e)

    return render_template("index.html", result=result, text=text)

@app.route("/download", methods=["POST"])
def download():
    return send_file("encrypted.txt", as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)
