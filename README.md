# CryptoChat — Simple End-to-End Encrypted Terminal Chat

A clean, minimal **End-to-End Encrypted Chat** project in Python (~4 files) built for **CS436 Cryptography**.

## Files

- `crypto.py` — Salted PBKDF2 password hashing, from-scratch **RSA** key generation & key wrapping, from-scratch **AES-128-CBC + HMAC-SHA256**, and **Vigenère** classical mode.
- `server.py` — Zero-knowledge TCP relay server (stores only salted password hashes & RSA public keys; relays ciphertext without seeing plaintext).
- `client.py` — Interactive Rich CLI client (`register`/`login`, `/connect <user>`, `/mode aes|vigenere`, `/users`, `/quit`).
- `demo.py` — One-command demo running Alice ↔ Server ↔ Bob in one terminal.
- `test_crypto.py` — Unit & end-to-end tests (including FIPS-197 AES-128 test vector).
- `STUDY_GUIDE.md` — Oral exam & section review covering all 12 course algorithms.

---

## How to Run

```bash
cd /home/diab/Documents/Selected_topics/CryptoChat
```

### Option 1: One-Terminal Demo (Fastest)

```bash
python3 demo.py
```

### Option 2: Live Multi-Terminal Chat

- **Terminal 1 (Server):** `python3 server.py`
- **Terminal 2 (Alice):** `python3 client.py`
- **Terminal 3 (Bob):** `python3 client.py`

Inside the client:

1. Register/Login as `alice` and `bob`.
2. In Alice's terminal, run `/connect bob` to exchange an AES-128 session key encrypted with Bob's RSA public key.
3. Type messages normally (encrypted with **AES-128-CBC + HMAC**), or switch with `/mode vigenere` to compare with classical encryption.

### Option 3: Run Tests

```bash
python3 -m pytest -v
```
