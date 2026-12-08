
import tempfile
import time
from pathlib import Path

from rich.console import Console
from rich.panel import Panel

from client import ChatClient
from crypto import aes_decrypt
from server import ChatServer


def run_demo() -> None:
    console = Console()
    console.print(
        Panel.fit(
            "[bold cyan]CryptoChat Simple Demo[/bold cyan]\n"
            "1. Salted PBKDF2 Password Hashing\n"
            "2. RSA Key Exchange (wrapping 128-bit AES key)\n"
            "3. AES-128-CBC & Vigenere Encrypted Messages\n"
            "4. HMAC-SHA256 Tamper Detection",
            border_style="cyan",
        )
    )

    with tempfile.TemporaryDirectory() as tmp:
        srv = ChatServer(port=0, db_file=str(Path(tmp) / "users.json"))
        srv.start(blocking=False)
        alice = ChatClient(port=srv.port)
        bob = ChatClient(port=srv.port)

        try:
            alice.connect()
            bob.connect()

            assert alice.authenticate("register", "alice", "AlicePass123")
            assert bob.authenticate("register", "bob", "BobPass123")
            console.print(f"[green]Stored DB record for alice:[/green] {srv.users['alice']['password']}")

            aes_key = alice.connect_peer("bob")
            time.sleep(0.1)
            console.print(f"[blue]RSA Handshake ok! Shared AES key match:[/blue] {bob.session_keys['alice'] == aes_key}")

            pkt_aes = alice.send_message("bob", "Hello Bob! Encrypted with AES-128-CBC.", mode="aes")
            pkt_vig = alice.send_message("bob", "Hello Bob! Classical Vigenere mode.", mode="vigenere")
            time.sleep(0.1)

            for sender, cipher, pt in bob.inbox:
                console.print(f"[cyan]{cipher.upper():8s}[/cyan] | Bob decrypted from {sender}: [green]{pt}[/green]")

            # Show tamper rejection
            tampered = dict(pkt_aes)
            tampered["ct"] = "AAAA" + tampered["ct"][4:]
            try:
                aes_decrypt(tampered, bob.session_keys["alice"])
            except ValueError as err:
                console.print(f"[red]Tamper Blocked:[/red] {err}")
            _ = pkt_vig
        finally:
            alice.close()
            bob.close()
            srv.stop()


if __name__ == "__main__":
    run_demo()

