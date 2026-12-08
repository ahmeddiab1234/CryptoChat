
import time
from pathlib import Path

import pytest

from client import ChatClient
from crypto import (
    _key_expansion,
    aes_decrypt,
    aes_encrypt,
    aes_encrypt_block,
    generate_rsa_keypair,
    hash_password,
    rsa_unwrap_key,
    rsa_wrap_key,
    verify_password,
    vigenere_decrypt,
    vigenere_encrypt,
)
from server import ChatServer


def test_password_hashing() -> None:
    rec1 = hash_password("MyPass123", iterations=1000)
    rec2 = hash_password("MyPass123", iterations=1000)
    assert rec1["salt"] != rec2["salt"]
    assert verify_password("MyPass123", rec1) is True
    assert verify_password("WrongPass", rec1) is False


def test_rsa_key_wrap() -> None:
    pub, priv = generate_rsa_keypair(bits=512)
    aes_key = b"0123456789abcdef"
    wrapped = rsa_wrap_key(aes_key, pub)
    assert rsa_unwrap_key(wrapped, priv) == aes_key


def test_aes_fips197_and_cbc_tamper() -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    assert aes_encrypt_block(pt, _key_expansion(key)) == bytes.fromhex("3925841d02dc09fbdc118597196a0b32")

    pkt = aes_encrypt("Secret Chat Message!", key)
    assert aes_decrypt(pkt, key) == "Secret Chat Message!"

    pkt["ct"] = "AAAA" + pkt["ct"][4:]
    with pytest.raises(ValueError, match="HMAC"):
        aes_decrypt(pkt, key)


def test_vigenere_roundtrip() -> None:
    key = b"0123456789abcdef"
    pkt = vigenere_encrypt("Hello CryptoChat!", key)
    assert vigenere_decrypt(pkt, key) == "Hello CryptoChat!"


def test_end_to_end_chat(tmp_path: Path) -> None:
    srv = ChatServer(port=0, db_file=str(tmp_path / "users.json"))
    srv.start(blocking=False)
    alice = ChatClient(port=srv.port)
    bob = ChatClient(port=srv.port)
    try:
        alice.connect()
        bob.connect()
        assert alice.authenticate("register", "alice", "PassA123")
        assert bob.authenticate("register", "bob", "PassB123")

        key = alice.connect_peer("bob")
        deadline = time.time() + 2.0
        while "alice" not in bob.session_keys and time.time() < deadline:
            time.sleep(0.02)
        assert bob.session_keys["alice"] == key

        alice.send_message("bob", "Hi Bob via AES!", mode="aes")
        alice.send_message("bob", "Hi Bob via Vigenere!", mode="vigenere")
        deadline = time.time() + 2.0
        while len(bob.inbox) < 2 and time.time() < deadline:
            time.sleep(0.02)
        assert [m[2] for m in bob.inbox] == ["Hi Bob via AES!", "Hi Bob via Vigenere!"]
    finally:
        alice.close()
        bob.close()
        srv.stop()

