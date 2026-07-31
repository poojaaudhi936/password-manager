# 🔐 Secure Password Manager (CLI)

A command-line password manager built in Python that securely stores your
website credentials using **military-grade encryption**. Instead of saving
passwords in plain text, every entry is encrypted with a key derived from
your own master password — so even if someone gets the data file, they
can't read it without your master password.

## Features

- **Master password protection** — one password unlocks your entire vault
- **Strong encryption** — uses `Fernet` (AES-128) symmetric encryption from the `cryptography` library
- **Secure key derivation** — master password is never stored; a `PBKDF2-HMAC-SHA256` key (390,000 iterations) is derived from it each time
- **Add / View / List / Delete** credentials for any site or app
- **Built-in strong password generator** (customizable length)
- **Persistent encrypted storage** — data survives between runs, saved locally in `data/vault.enc`

## Tech Stack

- Python 3
- [`cryptography`](https://pypi.org/project/cryptography/) library (Fernet + PBKDF2HMAC)
- Standard library: `json`, `getpass`, `secrets`, `os`

## How It Works

1. On first run, you create a master password.
2. A random salt is generated and saved locally (`data/salt.bin`).
3. Your master password + salt are run through PBKDF2 to derive a secure encryption key.
4. All your credentials are stored as JSON, encrypted with that key, and saved to `data/vault.enc`.
5. On every future run, you must re-enter your master password to unlock and decrypt the vault.

If someone enters the wrong master password, decryption fails and access is denied — no credentials are ever exposed.

## Installation

```bash
git clone https://github.com/poojaaudhi936/password-manager.git
cd password-manager
pip install -r requirements.txt
```

## Usage

```bash
python password_manager.py
```

Follow the on-screen menu to add, view, list, delete, or generate passwords.

```
1. Add new password
2. View a password
3. List all saved sites
4. Delete a password
5. Generate a strong password
6. Exit
```

## Project Structure

```
password-manager/
├── password_manager.py   # Main application
├── requirements.txt       # Dependencies
├── README.md
└── data/                  # Auto-created; stores encrypted vault + salt (gitignored)
```

## Future Improvements

- Add password strength checker
- Export/import encrypted backups
- GUI version using Tkinter or PyQt

## Author

**Poojashree** — Final Year B.E. CSE Student, Vivekanandha College of Technology for Women
