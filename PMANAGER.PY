import os
import json
import base64
import random
import string
import sys
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet

VAULT_FILE = "vault.json"
SALT_FILE = "salt.key"

def generate_salt():
    if not os.path.exists(SALT_FILE):
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
    else:
        with open(SALT_FILE, "rb") as f:
            salt = f.read()
    return salt

def derive_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return key

def encrypt_data(data, key):
    fernet = Fernet(key)
    return fernet.encrypt(data.encode()).decode()

def decrypt_data(encrypted_data, key):
    fernet = Fernet(key)
    try:
        return fernet.decrypt(encrypted_data.encode()).decode()
    except Exception:
        return None

def load_vault():
    if os.path.exists(VAULT_FILE):
        with open(VAULT_FILE, "r") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return {}
    return {}

def save_vault(vault):
    with open(VAULT_FILE, "w") as f:
        json.dump(vault, f, indent=4)

def setup_master_password(salt):
    print("Welcome! Let's set up your secure Password Manager.")
    while True:
        mp1 = input("Create a Master Password: ").strip()
        if len(mp1) < 6:
            print("Master password must be at least 6 characters long.\n")
            continue
        mp2 = input("Confirm Master Password: ").strip()
        if mp1 == mp2:
            key = derive_key(mp1, salt)
            encrypted_verification = encrypt_data("verification_token", key)
            
            vault = {
                "verification": encrypted_verification,
                "entries": {}
            }
            save_vault(vault)
            print("Setup successful! Remember your master password.\n")
            return key
        else:
            print("Passwords do not match. Try again.\n")

def login(salt):
    vault = load_vault()
    if not vault or "verification" not in vault:
        return setup_master_password(salt)

    attempts = 3
    while attempts > 0:
        mp = input("Enter Master Password: ").strip()
        key = derive_key(mp, salt)
        decrypted = decrypt_data(vault["verification"], key)
        
        if decrypted == "verification_token":
            print("Access Granted!\n")
            return key
        else:
            attempts -= 1
            print(f"Incorrect Master Password. {attempts} attempts remaining.\n")
            
    print("Too many failed attempts. Exiting.")
    sys.exit()

def generate_strong_password(length=16):
    all_chars = string.ascii_letters + string.digits + string.punctuation
    password = [
        random.choice(string.ascii_lowercase),
        random.choice(string.ascii_uppercase),
        random.choice(string.digits),
        random.choice(string.punctuation)
    ]
    password += [random.choice(all_chars) for _ in range(length - 4)]
    random.shuffle(password)
    return "".join(password)

def main():
    salt = generate_salt()
    key = login(salt)

    while True:
        print("=== PASSWORD MANAGER MENU ===")
        print("1. Add New Password")
        print("2. Retrieve Password")
        print("3. List Saved Sites")
        print("4. Generate Strong Password")
        print("5. Exit")
        
        choice = input("Select an option (1-5): ").strip()
        print("-" * 30)

        vault = load_vault()

        if choice == "1":
            site = input("Enter website/service name: ").strip().lower()
            if not site:
                print("Website name cannot be empty.\n")
                continue
            username = input("Enter username/email: ").strip()
            
            choice_gen = input("Generate random password? (y/n): ").strip().lower()
            if choice_gen == 'y':
                password = generate_strong_password()
                print(f"Generated Password: {password}")
            else:
                password = input("Enter password: ").strip()

            if not username or not password:
                print("Username and Password cannot be empty.\n")
                continue

            encrypted_password = encrypt_data(password, key)
            
            vault["entries"][site] = {
                "username": username,
                "password": encrypted_password
            }
            save_vault(vault)
            print(f"Successfully saved credentials for {site}!\n")

        elif choice == "2":
            site = input("Enter website name to retrieve: ").strip().lower()
            if site in vault.get("entries", {}):
                entry = vault["entries"][site]
                decrypted_password = decrypt_data(entry["password"], key)
                print(f"\nWebsite: {site}")
                print(f"Username: {entry['username']}")
                print(f"Password: {decrypted_password}\n")
            else:
                print("No credentials found for that website.\n")

        elif choice == "3":
            entries = vault.get("entries", {})
            if entries:
                print("\nSaved Websites/Services:")
                for index, site in enumerate(entries.keys(), 1):
                    print(f"{index}. {site} (User: {entries[site]['username']})")
                print()
            else:
                print("No websites saved yet.\n")

        elif choice == "4":
            try:
                length = int(input("Enter password length (default 16): ").strip() or 16)
            except ValueError:
                length = 16
            print(f"Strong Password: {generate_strong_password(length)}\n")

        elif choice == "5":
            print("Vault locked. Goodbye!")
            break
        else:
            print("Invalid selection. Try again.\n")

if __name__ == "__main__":
    main()