# BLACKVAULT

Encrypt. Store. Break.

BlackVault is a local security toolkit with two main features:

- An AES-GCM password vault protected by an Argon2id-derived master key.
- Educational hash cracking utilities for authorized password recovery and security research.

## Features

### Password Vault

- AES-256-GCM authenticated encryption.
- Argon2id key derivation.
- One random vault salt stored in the encrypted vault header.
- Master password is not persisted by the application.
- Commands unlock the vault only for the lifetime of the current CLI process.
- Clipboard copy support with auto-clear when `pyperclip` is available.

### Hash Cracker

- MD5, SHA-1 and SHA-256 detection and hashing.
- Wordlist attack support.
- Brute-force attack support with input validation and maximum length guard.
- Basic benchmarking.

## Installation

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
```

## Usage

Run without installing:

```bash
python run.py --help
```

Or install in editable mode:

```bash
pip install -e .
blackvault --help
```

### Vault

```bash
blackvault vault init
blackvault vault add -s github.com -u user@example.com
blackvault vault list
blackvault vault get <credential-id>
blackvault vault delete <credential-id>
blackvault vault stats
blackvault vault generate --length 20
```

Each vault command that reads or writes encrypted data asks for the master password unless `--master-password` is supplied:

```bash
blackvault vault list --master-password "your-master-password"
```

Passing passwords in command-line arguments can expose them through shell history or process listings. Prefer interactive prompts for real use.

### Crack

```bash
blackvault crack detect 5f4dcc3b5aa765d61d8327deb882cf99
blackvault crack wordlist --hash <hash> --wordlist wordlists/sample.txt
blackvault crack brute --hash <hash> --min 4 --max 6 --charset alphanum
blackvault crack benchmark
blackvault crack hash "mypassword" --algorithm sha256
```

## Testing

```bash
python -m pytest tests -q
```

## Security Notes

- This project is not audited.
- Keep backups of your vault file.
- Use a long, unique master password.
- Prefer interactive password prompts over command-line password flags.
- Use hash cracking features only on systems and data you are authorized to test.

## Project Structure

```text
core/
  crypto.py      AES-GCM and Argon2id helpers
  vault.py       Password vault persistence and operations
  cracker.py     Hash detection, wordlist and brute-force utilities
  utils.py       CLI formatting and safe logging helpers
cli/
  main.py        Click command definitions
  commands.py    Command handlers
config/
  settings.py    User settings management
tests/
  test_crypto.py
  test_vault_integration.py
```

## Disclaimer

For educational and authorized use only. Do not use this project to access systems or data without permission.
