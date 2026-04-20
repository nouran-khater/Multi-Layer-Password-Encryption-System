import hashlib
from Crypto.Cipher import DES, AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
import binascii
import json
import os
import tkinter as tk
from tkinter import messagebox

# RSA Keys
KEY_FILE_PRIVATE = "private.pem"
KEY_FILE_PUBLIC = "public.pem"
FILENAME = "users.json"


def load_or_generate_keys():
    if os.path.exists(KEY_FILE_PRIVATE) and os.path.exists(KEY_FILE_PUBLIC):
        with open(KEY_FILE_PRIVATE, "rb") as f:
            private_key = RSA.import_key(f.read())
        with open(KEY_FILE_PUBLIC, "rb") as f:
            public_key = RSA.import_key(f.read())
    else:
        key_pair = RSA.generate(2048)
        private_key = key_pair
        public_key = key_pair.publickey()

        with open(KEY_FILE_PRIVATE, "wb") as f:
            f.write(private_key.export_key())
        with open(KEY_FILE_PUBLIC, "wb") as f:
            f.write(public_key.export_key())

    return private_key, public_key


rsa_private_key, rsa_public_key = load_or_generate_keys()
cipher_rsa_encryptor = PKCS1_OAEP.new(rsa_public_key)
cipher_rsa_decryptor = PKCS1_OAEP.new(rsa_private_key)

# Password Process
def process_password(password):
    # SHA-512
    sha_hash = hashlib.sha512(password.encode()).digest()

    # DES
    des_key = b'8byteKey'
    cipher_des = DES.new(des_key, DES.MODE_ECB)
    des_padded = pad(sha_hash, DES.block_size)
    des_encrypted = cipher_des.encrypt(des_padded)

    #AES
    aes_key = b'16byteKey1234567'
    cipher_aes = AES.new(aes_key, AES.MODE_ECB)
    aes_padded = pad(des_encrypted, AES.block_size)
    aes_encrypted = cipher_aes.encrypt(aes_padded)

    return aes_encrypted


# Register
def register_action():
    user = entry_user.get()
    pw = entry_pass.get()

    if not user or not pw:
        messagebox.showwarning("Error", "Please fill all fields")
        return

    users_data = []
    if os.path.exists(FILENAME):
        with open(FILENAME, "r") as file:
            try:
                users_data = json.load(file)
            except json.JSONDecodeError:
                users_data = []

    for u in users_data:
        if u["username"] == user:
            messagebox.showerror("Error", "Username already exists!")
            return

    # SHA → DES → AES
    aes_result = process_password(pw)

    # RSA Encryption
    rsa_encrypted = cipher_rsa_encryptor.encrypt(aes_result)
    password_hex = binascii.hexlify(rsa_encrypted).decode()

    new_user = {
        "username": user,
        "encrypted_password": password_hex
    }

    users_data.append(new_user)

    with open(FILENAME, "w") as file:
        json.dump(users_data, file, indent=4)

    messagebox.showinfo(
        "Success",
        "User Registered Successfully!\n"
    )

    entry_user.delete(0, tk.END)
    entry_pass.delete(0, tk.END)


# Login
def login_action():
    user = entry_user.get()
    pw = entry_pass.get()

    if not os.path.exists(FILENAME):
        messagebox.showerror("Error", "No users registered yet.")
        return

    stored_hex = None
    with open(FILENAME, "r") as file:
        try:
            users_data = json.load(file)
            for u in users_data:
                if u["username"] == user:
                    stored_hex = u["encrypted_password"]
                    break
        except json.JSONDecodeError:
            messagebox.showerror("Error", "Failed to read user data.")
            return

    if stored_hex is None:
        messagebox.showerror("Error", "User not found!")
        return

    try:
        # RSA Decryption
        stored_rsa = binascii.unhexlify(stored_hex)
        stored_aes = cipher_rsa_decryptor.decrypt(stored_rsa)

        current_aes = process_password(pw)

        if current_aes == stored_aes:
            messagebox.showinfo("Success", "Login Successful! Access Granted ✓")
        else:
            messagebox.showerror("Failed", "Wrong Password ✗")

    except Exception as e:
        messagebox.showerror("Error", f"Authentication Failed: {str(e)}")


# Interface
root = tk.Tk()
root.title("Multi-Layer Password Authentication")
root.geometry("420x360")

label_title = tk.Label(
    root,
    text="Secure Password Authentication System",
    font=("Arial", 15, "bold")
)
label_title.pack(pady=20)

frame = tk.Frame(root)
frame.pack(pady=10)

tk.Label(frame, text="Username:", font=("Arial", 12)).grid(row=0, column=0, padx=10, pady=10)
entry_user = tk.Entry(frame, font=("Arial", 12))
entry_user.grid(row=0, column=1, padx=10, pady=10)

tk.Label(frame, text="Password:", font=("Arial", 12)).grid(row=1, column=0, padx=10, pady=10)
entry_pass = tk.Entry(frame, font=("Arial", 12), show="*")
entry_pass.grid(row=1, column=1, padx=10, pady=10)

btn_frame = tk.Frame(root)
btn_frame.pack(pady=30)

btn_reg = tk.Button(
    btn_frame,
    text="Register",
    font=("Arial", 12, "bold"),
    bg="#4CAF50",
    fg="white",
    width=12,
    command=register_action
)
btn_reg.grid(row=0, column=0, padx=15)

btn_log = tk.Button(
    btn_frame,
    text="Login",
    font=("Arial", 12, "bold"),
    bg="#2196F3",
    fg="white",
    width=12,
    command=login_action
)
btn_log.grid(row=0, column=1, padx=15)

note = tk.Label(
    root,
    text="Encryption: SHA-512 → DES → AES → RSA",
    font=("Arial", 9),
    fg="#555"
)
note.pack(pady=10)

root.mainloop()