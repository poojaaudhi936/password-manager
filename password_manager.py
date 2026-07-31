"""
Secure Password Manager (CLI)
-----------------------------
A command-line password manager that encrypts all stored credentials
using a master password. Built with Python's cryptography library
(Fernet symmetric encryption + PBKDF2 key derivation).

Author: Poojashree
"""

import os
import json
import base64
import getpass
import secrets
import string

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
SALT_FILE = os.path.join(DATA_DIR, "salt.bin")
VAULT_FILE = os.path.join(DATA_DIR, "vault.enc")

PBKDF2_ITERATIONS = 390_000


class PasswordManager:
    """Handles encryption, decryption, and CRUD operations on the vault."""

    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.fernet = None
        self.vault = {}  # {site: {"username": ..., "password": ...}}

    # ---------- Key / Encryption helpers ----------

    def _derive_key(self, master_password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        )
        key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
        return key

    def _get_salt(self) -> bytes:
        if os.path.exists(SALT_FILE):
            with open(SALT_FILE, "rb") as f:
                return f.read()
        salt = secrets.token_bytes(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
        return salt

    def unlock(self, master_password: str) -> bool:
        """Derive key from master password and try to load the vault."""
        salt = self._get_salt()
        key = self._derive_key(master_password, salt)
        self.fernet = Fernet(key)

        if not os.path.exists(VAULT_FILE):
            self.vault = {}
            self._save_vault()
            return True

        with open(VAULT_FILE, "rb") as f:
            encrypted = f.read()

        if not encrypted:
            self.vault = {}
            return True

        try:
            decrypted = self.fernet.decrypt(encrypted)
            self.vault = json.loads(decrypted.decode())
            return True
        except InvalidToken:
            return False

    def _save_vault(self):
        data = json.dumps(self.vault).encode()
        encrypted = self.fernet.encrypt(data)
        with open(VAULT_FILE, "wb") as f:
            f.write(encrypted)

    # ---------- CRUD operations ----------

    def add_entry(self, site: str, username: str, password: str):
        self.vault[site] = {"username": username, "password": password}
        self._save_vault()

    def get_entry(self, site: str):
        return self.vault.get(site)

    def delete_entry(self, site: str) -> bool:
        if site in self.vault:
            del self.vault[site]
            self._save_vault()
            return True
        return False

    def list_sites(self):
        return sorted(self.vault.keys())

    @staticmethod
    def generate_password(length: int = 16) -> str:
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
        return "".join(secrets.choice(alphabet) for _ in range(length))


# ---------------------- CLI ----------------------

def print_banner():
    print("=" * 45)
    print("      🔐  SECURE PASSWORD MANAGER  🔐")
    print("=" * 45)


def print_menu():
    print("\n1. Add new password")
    print("2. View a password")
    print("3. List all saved sites")
    print("4. Delete a password")
    print("5. Generate a strong password")
    print("6. Exit")


def main():
    print_banner()
    pm = PasswordManager()

    is_first_run = not os.path.exists(VAULT_FILE)
    if is_first_run:
        print("\nNo vault found. Let's create a master password.")
        while True:
            pw1 = getpass.getpass("Create master password: ")
            pw2 = getpass.getpass("Confirm master password: ")
            if pw1 == pw2 and len(pw1) >= 4:
                master_password = pw1
                break
            print("Passwords didn't match or too short. Try again.")
    else:
        master_password = getpass.getpass("Enter master password: ")

    if not pm.unlock(master_password):
        print("❌ Incorrect master password. Access denied.")
        return

    print("✅ Vault unlocked successfully.\n")

    while True:
        print_menu()
        choice = input("Choose an option (1-6): ").strip()

        if choice == "1":
            site = input("Site/App name: ").strip()
            username = input("Username/Email: ").strip()
            gen = input("Auto-generate a strong password? (y/n): ").strip().lower()
            if gen == "y":
                password = pm.generate_password()
                print(f"Generated password: {password}")
            else:
                password = getpass.getpass("Password: ")
            pm.add_entry(site, username, password)
            print(f"✅ Saved credentials for '{site}'.")

        elif choice == "2":
            site = input("Site/App name to retrieve: ").strip()
            entry = pm.get_entry(site)
            if entry:
                print(f"\nSite: {site}")
                print(f"Username: {entry['username']}")
                print(f"Password: {entry['password']}")
            else:
                print("❌ No entry found for that site.")

        elif choice == "3":
            sites = pm.list_sites()
            if sites:
                print("\nSaved sites:")
                for s in sites:
                    print(f"  - {s}")
            else:
                print("Vault is empty.")

        elif choice == "4":
            site = input("Site/App name to delete: ").strip()
            if pm.delete_entry(site):
                print(f"🗑️  Deleted entry for '{site}'.")
            else:
                print("❌ No entry found for that site.")

        elif choice == "5":
            length = input("Password length (default 16): ").strip()
            length = int(length) if length.isdigit() else 16
            print(f"Generated password: {pm.generate_password(length)}")

        elif choice == "6":
            print("Goodbye! Your vault is safely encrypted. 🔒")
            break

        else:
            print("Invalid choice. Please select 1-6.")


if __name__ == "__main__":
    main()
