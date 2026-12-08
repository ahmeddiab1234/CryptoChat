
import json
import secrets
import socket
import threading

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

from crypto import (
    aes_decrypt,
    aes_encrypt,
    generate_rsa_keypair,
    rsa_unwrap_key,
    rsa_wrap_key,
    vigenere_decrypt,
    vigenere_encrypt,
)


class ChatClient:
    """Connects to ChatServer, exchanges an AES key via RSA, and chats end-to-end encrypted."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5555) -> None:
        self.host = host
        self.port = port
        self.rsa_pub, self.rsa_priv = generate_rsa_keypair(bits=512)
        self.username: str | None = None
        self.mode: str = "aes"  # "aes" or "vigenere"
        self.peer: str | None = None
        self.session_keys: dict[str, bytes] = {}
        self.inbox: list[tuple[str, str, str]] = []  # (sender, cipher, plaintext)

        self.sock: socket.socket | None = None
        self.running = False
        self._auth_event = threading.Event()
        self._auth_result: dict = {}
        self._pub_event = threading.Event()
        self._pub_result = None
        self._users_event = threading.Event()
        self._users: list[str] = []
        self.on_message = None

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))
        self.running = True
        threading.Thread(target=self._recv_loop, daemon=True).start()

    def close(self) -> None:
        self.running = False
        if self.sock:
            self.sock.close()

    def _send(self, data: dict) -> None:
        assert self.sock is not None
        self.sock.sendall((json.dumps(data) + "\n").encode("utf-8"))

    def authenticate(self, action: str, user: str, password: str) -> bool:
        self._auth_event.clear()
        self._send({"type": action, "user": user, "password": password, "rsa_pub": list(self.rsa_pub)})
        self._auth_event.wait(10.0)
        if self._auth_result.get("ok"):
            self.username = user
            return True
        return False

    def connect_peer(self, target: str) -> bytes:
        """Fetch target's RSA public key, generate a random AES-128 key, and send it wrapped."""
        self._pub_event.clear()
        self._send({"type": "pubkey", "target": target})
        self._pub_event.wait(5.0)
        if not self._pub_result:
            raise ValueError(f"User '{target}' not found.")

        aes_key = secrets.token_bytes(16)
        wrapped = rsa_wrap_key(aes_key, tuple(self._pub_result))
        self._send({"type": "handshake", "to": target, "wrapped_key": wrapped})
        self.session_keys[target] = aes_key
        self.peer = target
        return aes_key

    def send_message(self, target: str, text: str, mode: str | None = None) -> dict:
        key = self.session_keys.get(target)
        if not key:
            raise ValueError(f"No session key with '{target}'. Use /connect {target} first.")
        cipher = mode or self.mode
        packet = aes_encrypt(text, key) if cipher == "aes" else vigenere_encrypt(text, key)
        packet.update({"type": "chat", "to": target})
        self._send(packet)
        return packet

    def _recv_loop(self) -> None:
        assert self.sock is not None
        reader = self.sock.makefile("r", encoding="utf-8")
        try:
            for line in reader:
                msg = json.loads(line)
                t = msg.get("type")
                if t == "auth":
                    self._auth_result = msg
                    self._auth_event.set()
                elif t == "users":
                    self._users = msg["users"]
                    self._users_event.set()
                elif t == "pubkey":
                    self._pub_result = msg["rsa_pub"]
                    self._pub_event.set()
                elif t == "handshake":
                    sender = msg["from"]
                    self.session_keys[sender] = rsa_unwrap_key(msg["wrapped_key"], self.rsa_priv)
                    self.peer = self.peer or sender
                    if self.on_message:
                        self.on_message(f"[green]RSA Handshake complete with '{sender}'![/green]")
                elif t == "chat":
                    sender = msg["from"]
                    key = self.session_keys.get(sender)
                    if not key:
                        continue
                    pt = aes_decrypt(msg, key) if msg["cipher"] == "aes" else vigenere_decrypt(msg, key)
                    self.inbox.append((sender, msg["cipher"], pt))
                    if self.on_message:
                        self.on_message(f"[bold magenta]{sender}[/bold magenta] [{msg['cipher'].upper()}]: {pt}")
                elif t == "error" and self.on_message:
                    self.on_message(f"[red]{msg['msg']}[/red]")
        except (OSError, json.JSONDecodeError):
            pass


def main() -> None:
    console = Console()
    console.print(Panel.fit("[bold cyan]CryptoChat Client[/bold cyan]\nRSA-512 + AES-128-CBC + PBKDF2 Auth", border_style="cyan"))
    client = ChatClient()
    client.on_message = lambda text: console.print(f"\n{text}")
    client.connect()

    try:
        while True:
            action = Prompt.ask("Action", choices=["register", "login"], default="register")
            user = Prompt.ask("Username").strip()
            pwd = Prompt.ask("Password", password=True)
            if client.authenticate(action, user, pwd):
                console.print(f"[green]Welcome, {user}![/green]")
                break
            console.print(f"[red]{client._auth_result.get('msg', 'Auth failed')}[/red]")

        console.print("Commands: [cyan]/users[/cyan], [cyan]/connect <user>[/cyan], [cyan]/mode aes|vigenere[/cyan], [cyan]/quit[/cyan]")
        while True:
            line = console.input(f"[cyan]{client.username}[/cyan]->[yellow]{client.peer or 'none'}[/yellow] [{client.mode}]> ").strip()
            if not line:
                continue
            if line == "/quit":
                break
            if line == "/users":
                client._users_event.clear()
                client._send({"type": "users"})
                client._users_event.wait(2.0)
                console.print(f"Online: {', '.join(client._users) or '(none)'}")
            elif line.startswith("/connect "):
                try:
                    client.connect_peer(line.split(maxsplit=1)[1].strip())
                    console.print(f"[green]Sent RSA-encrypted AES session key to {client.peer}![/green]")
                except Exception as exc:
                    console.print(f"[red]{exc}[/red]")
            elif line.startswith("/mode "):
                m = line.split(maxsplit=1)[1].strip().lower()
                if m in ("aes", "vigenere"):
                    client.mode = m
                    console.print(f"Switched cipher to [bold]{m.upper()}[/bold]")
                else:
                    console.print("[red]Choose 'aes' or 'vigenere'[/red]")
            elif not client.peer:
                console.print("[yellow]Use /connect <username> first.[/yellow]")
            else:
                client.send_message(client.peer, line)
    finally:
        client.close()


if __name__ == "__main__":
    main()
