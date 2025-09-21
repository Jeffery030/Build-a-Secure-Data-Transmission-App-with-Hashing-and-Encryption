import hashlib
import sys
from pathlib import Path
from typing import Tuple
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64

# --- Utilities ---
def sha256_str(s: str) -> str:
    """Return the SHA256 hash of a string."""
    return hashlib.sha256(s.encode('utf-8')).hexdigest()

def ensure_dir(path: Path):
    """Ensure a directory exists."""
    if not path.exists():
        path.mkdir(parents=True)
        print(f"Created directory: {path}")

# --- User Database ---
USERS = {
    "admin": {"password": sha256_str("adminpass"), "role": "admin"},
    "user": {"password": sha256_str("userpass"), "role": "user"}
}

# --- Login ---
def login() -> Tuple[str, str]:
    """Prompt for username and password, return role if valid."""
    username = input("Username: ")
    password = input("Password: ")  # <-- visible input
    if username in USERS and sha256_str(password) == USERS[username]["password"]:
        print("Login successful")
        return username, USERS[username]["role"]
    else:
        print("Invalid credentials")
        sys.exit(1)

# --- SHA-256 Hash ---
def make_hash():
    text = input("Enter text to hash (leave empty to hash a file): ")
    if text.strip() != "":
        h = hashlib.sha256(text.encode()).hexdigest()
        print("SHA-256:", h)
    else:
        filename = input("Enter file name: ")
        try:
            with open(filename, "rb") as f:
                data = f.read()
                h = hashlib.sha256(data).hexdigest()
            print("SHA-256:", h)
        except FileNotFoundError:
            print("File not found.")

# --- Caesar Cipher ---
def caesar_cipher():
    text = input("Enter text: ")
    shift = int(input("Enter shift number: "))
    mode = input("Encrypt (e) or Decrypt (d)? ")

    result = ""
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            if mode.lower() == "e":
                result += chr((ord(ch) - base + shift) % 26 + base)
            else:
                result += chr((ord(ch) - base - shift) % 26 + base)
        else:
            result += ch
    print("Result:", result)

# --- AES Encryption / Decryption with Integrity ---
def pad(data: bytes) -> bytes:
    """Pad data to 16 bytes (AES block size)."""
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len

def unpad(data: bytes) -> bytes:
    """Remove PKCS#7 padding."""
    pad_len = data[-1]
    return data[:-pad_len]

def aes_encrypt_decrypt():
    choice = input("Encrypt (e) or Decrypt (d)? ")

    if choice.lower() == "e":
        mode = input("Encrypt a (m)essage or (f)ile? ").lower()

        if mode == "m":
            plaintext = input("Enter message to encrypt: ").encode()
        elif mode == "f":
            filename = input("Enter file path: ")
            path = Path(filename)
            if not path.exists():
                print("File not found.")
                return
            plaintext = path.read_bytes()
        else:
            print("Invalid choice.")
            return

        key = get_random_bytes(16)  # 128-bit key
        cipher = AES.new(key, AES.MODE_CBC)
        ciphertext = cipher.encrypt(pad(plaintext))

        # Integrity: hash original data
        h = hashlib.sha256(plaintext).hexdigest()

        print("\n--- Encryption Result ---")
        print("Key (base64):", base64.b64encode(key).decode())
        print("IV (base64):", base64.b64encode(cipher.iv).decode())
        print("Ciphertext (base64):", base64.b64encode(ciphertext).decode())
        print("Hash (SHA-256):", h)

    else:
        key = base64.b64decode(input("Enter base64 key: "))
        iv = base64.b64decode(input("Enter base64 IV: "))
        ciphertext = base64.b64decode(input("Enter base64 ciphertext: "))
        given_hash = input("Enter original SHA-256 hash: ")

        cipher = AES.new(key, AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(ciphertext))

        # Verify integrity
        new_hash = hashlib.sha256(plaintext).hexdigest()

        print("\n--- Decryption Result ---")
        try:
            # Try to decode as text
            print("Plaintext (decoded):", plaintext.decode())
        except UnicodeDecodeError:
            # If binary (file), show preview only
            print("Plaintext (binary preview):", plaintext[:64], "...")

        if new_hash == given_hash:
            print("Integrity check: ✅ PASSED")
        else:
            print("Integrity check: ❌ FAILED")

# --- Simulated Digital Signature ---
SECRET_KEY = "mysecretkey"  # pretend private key

def digital_signature():
    choice = input("Sign (s) or Verify (v)? ")
    if choice.lower() == "s":
        message = input("Enter message to sign: ")
        sig = hashlib.sha256((message + SECRET_KEY).encode()).hexdigest()
        print("Message:", message)
        print("Signature:", sig)
    else:
        message = input("Enter message to verify: ")
        given_sig = input("Enter signature: ")
        sig = hashlib.sha256((message + SECRET_KEY).encode()).hexdigest()
        if sig == given_sig:
            print("Signature is VALID")
        else:
            print("Signature is NOT valid")

# --- Main Program ---
if __name__ == "__main__":
    username, role = login()
    print(f"Welcome, {username}! Role: {role}")

    # create per-user directory
    data_dir = Path(f"./data/{username}")
    ensure_dir(data_dir)

    while True:
        print("\n--- Crypto Toolkit ---")
        print("1. SHA-256 Hash")
        print("2. Caesar Cipher")
        print("3. AES Encrypt/Decrypt")
        if role == "admin":
            print("4. Digital Signature (Simulated)")
            print("5. Quit")
        else:
            print("4. Quit")

        choice = input("Choose: ")

        if choice == "1":
            make_hash()
        elif choice == "2":
            caesar_cipher()
        elif choice == "3":
            aes_encrypt_decrypt()
        elif choice == "4" and role == "admin":
            digital_signature()
        elif (choice == "4" and role != "admin") or (choice == "5" and role == "admin"):
            if role == "admin":
                print(f"\nPeace out, nerd overlord  ({username})")
            else:
                print(f"\nPeace out, nerd  ({username})")
            break
        else:
            print("Invalid choice or not allowed for your role.")
