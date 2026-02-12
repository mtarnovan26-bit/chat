#!/usr/bin/env python3
import argparse
import asyncio
import json
import ssl
import time
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

MAX_CLIENTS = 4
MAX_LINE_BYTES = 2048          # hard cap per line read from network
MAX_MESSAGE_CHARS = 500        # hard cap on message text
HELLO_TIMEOUT_S = 10
MSG_RATE_MAX = 6               # max messages
MSG_RATE_WINDOW_S = 2.0        # per this many seconds

def jdump(obj) -> bytes:
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")

def clean_username(name: str) -> Optional[str]:
    name = name.strip()
    if not (1 <= len(name) <= 16):
        return None
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
    if any(c not in allowed for c in name):
        return None
    return name

@dataclass
class Client:
    username: str
    writer: asyncio.StreamWriter
    addr: str
    last_msgs: list = field(default_factory=list)  # timestamps

class ChatServer:
    def __init__(self):
        self.clients: Dict[asyncio.StreamWriter, Client] = {}
        self.lock = asyncio.Lock()

    async def send(self, writer: asyncio.StreamWriter, obj: dict):
        try:
            writer.write(jdump(obj))
            await writer.drain()
        except Exception:
            pass

    async def broadcast(self, obj: dict, exclude: Optional[asyncio.StreamWriter] = None):
        async with self.lock:
            writers = list(self.clients.keys())
        for w in writers:
            if w is exclude:
                continue
            await self.send(w, obj)

    async def disconnect(self, writer: asyncio.StreamWriter, reason: str = ""):
        client = None
        async with self.lock:
            client = self.clients.pop(writer, None)
        if client:
            await self.broadcast({"type": "system", "text": f"{client.username} left. {reason}".strip()})
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        addr = f"{peer[0]}:{peer[1]}" if peer else "unknown"

        # Cap connections early
        async with self.lock:
            if len(self.clients) >= MAX_CLIENTS:
                await self.send(writer, {"type": "error", "text": "Server full (max 4 clients)."})
                writer.close()
                await writer.wait_closed()
                return

        # Require hello quickly
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=HELLO_TIMEOUT_S)
        except asyncio.TimeoutError:
            await self.send(writer, {"type": "error", "text": "Timeout waiting for hello."})
            writer.close()
            await writer.wait_closed()
            return

        if not line or len(line) > MAX_LINE_BYTES:
            await self.send(writer, {"type": "error", "text": "Bad hello."})
            writer.close()
            await writer.wait_closed()
            return

        try:
            hello = json.loads(line.decode("utf-8", errors="replace"))
        except Exception:
            await self.send(writer, {"type": "error", "text": "Hello must be JSON."})
            writer.close()
            await writer.wait_closed()
            return

        if hello.get("type") != "hello" or "username" not in hello:
            await self.send(writer, {"type": "error", "text": "Hello format: {type:'hello', username:'...'}"})
            writer.close()
            await writer.wait_closed()
            return

        username = clean_username(str(hello["username"]))
        if not username:
            await self.send(writer, {"type": "error", "text": "Invalid username (1-16, [A-Za-z0-9_-])."})
            writer.close()
            await writer.wait_closed()
            return

        # Enforce unique usernames
        async with self.lock:
            if any(c.username.lower() == username.lower() for c in self.clients.values()):
                await self.send(writer, {"type": "error", "text": "Username already taken."})
                writer.close()
                await writer.wait_closed()
                return
            self.clients[writer] = Client(username=username, writer=writer, addr=addr)

        await self.send(writer, {"type": "system", "text": f"Welcome, {username}! Type /who or /quit."})
        await self.broadcast({"type": "system", "text": f"{username} joined."}, exclude=writer)

        # Main loop
        while True:
            try:
                line = await reader.readline()
            except Exception:
                break

            if not line:
                break
            if len(line) > MAX_LINE_BYTES:
                await self.send(writer, {"type": "error", "text": "Message too long."})
                continue

            try:
                msg = json.loads(line.decode("utf-8", errors="replace"))
            except Exception:
                await self.send(writer, {"type": "error", "text": "Messages must be JSON lines."})
                continue

            mtype = msg.get("type")
            client = None
            async with self.lock:
                client = self.clients.get(writer)

            if not client:
                break

            # Simple rate limit
            now = time.time()
            client.last_msgs = [t for t in client.last_msgs if now - t <= MSG_RATE_WINDOW_S]
            if mtype == "msg":
                if len(client.last_msgs) >= MSG_RATE_MAX:
                    await self.send(writer, {"type": "error", "text": "Slow down (rate limit)."})
                    continue
                client.last_msgs.append(now)

                text = str(msg.get("text", "")).strip()
                if not text:
                    continue
                if len(text) > MAX_MESSAGE_CHARS:
                    await self.send(writer, {"type": "error", "text": f"Max {MAX_MESSAGE_CHARS} chars."})
                    continue

                await self.broadcast({"type": "msg", "from": client.username, "text": text})

            elif mtype == "cmd":
                cmd = str(msg.get("name", "")).strip().lower()
                if cmd == "who":
                    async with self.lock:
                        users = [c.username for c in self.clients.values()]
                    await self.send(writer, {"type": "system", "text": "Online: " + ", ".join(users)})
                elif cmd == "quit":
                    await self.send(writer, {"type": "system", "text": "Bye!"})
                    break
                else:
                    await self.send(writer, {"type": "error", "text": "Unknown command."})
            else:
                await self.send(writer, {"type": "error", "text": "Unknown message type."})

        await self.disconnect(writer)

def make_ssl_context(cert: str, key: str, ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # Prefer modern ciphers; TLS 1.3 ciphers are handled automatically by OpenSSL
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    ctx.verify_mode = ssl.CERT_REQUIRED        # <-- mTLS: require client cert
    ctx.load_verify_locations(cafile=ca)
    return ctx

async def main():
    ap = argparse.ArgumentParser(description="LAN CLI Chat Server (mTLS, max 4 clients)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5555)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--ca", required=True)
    args = ap.parse_args()

    srv = ChatServer()
    ssl_ctx = make_ssl_context(args.cert, args.key, args.ca)

    server = await asyncio.start_server(srv.handle, host=args.host, port=args.port, ssl=ssl_ctx)
    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
    print(f"Server listening on {addrs} (max {MAX_CLIENTS} clients)")

    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nServer stopped.")
