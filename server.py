
import json
import socket
import threading
from pathlib import Path

from crypto import hash_password, verify_password


def send_json(sock: socket.socket, data: dict) -> None:
    sock.sendall((json.dumps(data) + "\n").encode("utf-8"))


class ChatServer:
    """Relays RSA key exchanges and encrypted messages without ever seeing plaintext."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5555, db_file: str = "users.json") -> None:
        self.host = host
        self.port = port
        self.db_path = Path(db_file)
        self.users: dict = json.loads(self.db_path.read_text()) if self.db_path.exists() else {}
        self.online: dict[str, socket.socket] = {}
        self.lock = threading.Lock()
        self.sock: socket.socket | None = None
        self.running = False

    def _save_users(self) -> None:
        self.db_path.write_text(json.dumps(self.users, indent=2))

    def start(self, blocking: bool = True) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.running = True
        print(f"[SERVER] Listening on {self.host}:{self.port} (Zero-Knowledge Relay)")
        if blocking:
            self._accept_loop()
        else:
            threading.Thread(target=self._accept_loop, daemon=True).start()

    def stop(self) -> None:
        self.running = False
        if self.sock:
            self.sock.close()
        with self.lock:
            for s in self.online.values():
                try:
                    s.close()
                except OSError:
                    pass
            self.online.clear()

    def _accept_loop(self) -> None:
        assert self.sock is not None
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(None)
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        username = None
        reader = conn.makefile("r", encoding="utf-8")
        try:
            for line in reader:
                msg = json.loads(line)
                t = msg.get("type")

                if t == "register":
                    u, pwd, pub = msg["user"], msg["password"], msg["rsa_pub"]
                    with self.lock:
                        if u in self.users:
                            send_json(conn, {"type": "auth", "ok": False, "msg": "User already exists."})
                        else:
                            self.users[u] = {"password": hash_password(pwd), "rsa_pub": pub}
                            self._save_users()
                            self.online[u] = conn
                            username = u
                            print(f"[REGISTER] {u} -> stored salted PBKDF2 hash")
                            send_json(conn, {"type": "auth", "ok": True, "msg": "Registered!"})

                elif t == "login":
                    u, pwd, pub = msg["user"], msg["password"], msg["rsa_pub"]
                    with self.lock:
                        rec = self.users.get(u)
                        if rec and verify_password(pwd, rec["password"]):
                            rec["rsa_pub"] = pub
                            self._save_users()
                            self.online[u] = conn
                            username = u
                            print(f"[LOGIN] {u} -> password verified")
                            send_json(conn, {"type": "auth", "ok": True, "msg": "Logged in!"})
                        else:
                            send_json(conn, {"type": "auth", "ok": False, "msg": "Invalid credentials."})

                elif t == "users":
                    with self.lock:
                        send_json(conn, {"type": "users", "users": sorted(self.online.keys())})

                elif t == "pubkey":
                    with self.lock:
                        rec = self.users.get(msg["target"])
                        pub = rec["rsa_pub"] if rec else None
                    send_json(conn, {"type": "pubkey", "target": msg["target"], "rsa_pub": pub})

                elif t in ("handshake", "chat") and username:
                    target = msg["to"]
                    msg["from"] = username
                    with self.lock:
                        target_sock = self.online.get(target)
                    if target_sock:
                        if t == "handshake":
                            print(f"[RELAY RSA] {username} -> {target} (encrypted AES key)")
                        else:
                            print(f"[RELAY {msg['cipher'].upper()}] {username} -> {target} | ct={msg['ct'][:24]}...")
                        send_json(target_sock, msg)
                    else:
                        send_json(conn, {"type": "error", "msg": f"'{target}' is offline."})
        except (OSError, json.JSONDecodeError):
            pass
        finally:
            if username:
                with self.lock:
                    if self.online.get(username) is conn:
                        del self.online[username]
                print(f"[DISCONNECT] {username}")
            conn.close()


if __name__ == "__main__":
    srv = ChatServer()
    try:
        srv.start(blocking=True)
    except KeyboardInterrupt:
        print("\nServer stopped.")
        srv.stop()

