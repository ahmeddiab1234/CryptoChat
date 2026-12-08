import base64
import hashlib
import hmac
import math
import secrets


def hash_password(password: str, iterations: int = 100_000) -> dict:
    """Hash a password with a random 16-byte salt (never store plaintext)."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {"salt": salt.hex(), "hash": dk.hex(), "iterations": iterations}


def verify_password(password: str, record: dict) -> bool:
    """Verify a login password against a stored {salt, hash, iterations} record."""
    salt = bytes.fromhex(record["salt"])
    expected = bytes.fromhex(record["hash"])
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, record["iterations"])
    return hmac.compare_digest(candidate, expected)


def _mod_inverse(a: int, m: int) -> int:
    """Extended Euclidean Algorithm to find a^-1 mod m."""
    old_r, r = a % m, m
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError("Modular inverse does not exist.")
    return old_s % m


def _is_prime(n: int, rounds: int = 25) -> bool:
    """Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(p):
            return p


def generate_rsa_keypair(bits: int = 512) -> tuple[tuple[int, int], tuple[int, int]]:
    """Generate RSA public_key=(e, n) and private_key=(d, n)."""
    e = 65537
    while True:
        p = _gen_prime(bits // 2)
        q = _gen_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = _mod_inverse(e, phi)
            return (e, n), (d, n)


def rsa_wrap_key(aes_key: bytes, pub_key: tuple[int, int]) -> str:
    """Encrypt a 16-byte AES key with recipient's RSA public key (e, n)."""
    e, n = pub_key
    m = int.from_bytes(aes_key, "big")
    c = pow(m, e, n)
    return hex(c)


def rsa_unwrap_key(wrapped_hex: str, priv_key: tuple[int, int]) -> bytes:
    """Decrypt a 16-byte AES key with our RSA private key (d, n)."""
    d, n = priv_key
    c = int(wrapped_hex, 16)
    m = pow(c, d, n)
    return m.to_bytes(16, "big")



_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_INV_SBOX = tuple(sorted(range(256), key=lambda i: _SBOX[i]))
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _key_expansion(key: bytes) -> list[list[int]]:
    w = [[key[4 * i + j] for j in range(4)] for i in range(4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[b] for b in (temp[1], temp[2], temp[3], temp[0])]
            temp[0] ^= _RCON[i // 4]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(w[4 * r : 4 * r + 4], []) for r in range(11)]


def _shift_rows(s: list[int], inv: bool = False) -> None:
    if not inv:
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
    else:
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]


def _mix_columns(s: list[int], inv: bool = False) -> None:
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        if not inv:
            s[i] = _xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3
            s[i + 1] = a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3
            s[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3
            s[i + 3] = _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)
        else:
            s[i] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
            s[i + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
            s[i + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
            s[i + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)


def _add_round_key(s: list[int], rk: list[int]) -> None:
    for i in range(16):
        s[i] ^= rk[i]


def aes_encrypt_block(block: bytes, rks: list[list[int]]) -> bytes:
    s = list(block)
    _add_round_key(s, rks[0])
    for r in range(1, 10):
        s = [_SBOX[b] for b in s]
        _shift_rows(s)
        _mix_columns(s)
        _add_round_key(s, rks[r])
    s = [_SBOX[b] for b in s]
    _shift_rows(s)
    _add_round_key(s, rks[10])
    return bytes(s)


def aes_decrypt_block(block: bytes, rks: list[list[int]]) -> bytes:
    s = list(block)
    _add_round_key(s, rks[10])
    for r in range(9, 0, -1):
        _shift_rows(s, inv=True)
        s = [_INV_SBOX[b] for b in s]
        _add_round_key(s, rks[r])
        _mix_columns(s, inv=True)
    _shift_rows(s, inv=True)
    s = [_INV_SBOX[b] for b in s]
    _add_round_key(s, rks[0])
    return bytes(s)


def aes_encrypt(plaintext: str, key: bytes) -> dict:
    """Encrypt text with AES-128-CBC (random IV + PKCS#7) + HMAC-SHA256."""
    raw = plaintext.encode("utf-8")
    pad_len = 16 - (len(raw) % 16)
    padded = raw + bytes([pad_len] * pad_len)

    iv = secrets.token_bytes(16)
    rks = _key_expansion(key)
    ct = bytearray()
    prev = iv
    for i in range(0, len(padded), 16):
        xored = bytes(a ^ b for a, b in zip(padded[i : i + 16], prev))
        block = aes_encrypt_block(xored, rks)
        ct.extend(block)
        prev = block

    mac = hmac.new(key, iv + bytes(ct), hashlib.sha256).hexdigest()
    return {
        "cipher": "aes",
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(bytes(ct)).decode("ascii"),
        "hmac": mac,
    }


def aes_decrypt(packet: dict, key: bytes) -> str:
    """Verify HMAC-SHA256, then decrypt AES-128-CBC and strip PKCS#7 padding."""
    iv = base64.b64decode(packet["iv"])
    ct = base64.b64decode(packet["ct"])
    expected_mac = hmac.new(key, iv + ct, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_mac, packet["hmac"]):
        raise ValueError("HMAC check failed: message was tampered with!")

    rks = _key_expansion(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(ct), 16):
        block = ct[i : i + 16]
        dec = aes_decrypt_block(block, rks)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = block

    pad_len = out[-1]
    if not (1 <= pad_len <= 16) or out[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding.")
    return bytes(out[:-pad_len]).decode("utf-8")



def vigenere_encrypt(text: str, key: bytes) -> dict:
    keyword = "".join(chr(ord("A") + (b % 26)) for b in key)
    out = []
    idx = 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(keyword[idx % len(keyword)]) - ord("A")
            out.append(chr(((ord(ch) - base + shift) % 26) + base))
            idx += 1
        else:
            out.append(ch)
    ct_str = "".join(out)
    return {"cipher": "vigenere", "iv": "", "ct": ct_str, "hmac": ""}


def vigenere_decrypt(packet: dict, key: bytes) -> str:
    keyword = "".join(chr(ord("A") + (b % 26)) for b in key)
    out = []
    idx = 0
    for ch in packet["ct"]:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(keyword[idx % len(keyword)]) - ord("A")
            out.append(chr(((ord(ch) - base - shift) % 26) + base))
            idx += 1
        else:
            out.append(ch)
    return "".join(out)

