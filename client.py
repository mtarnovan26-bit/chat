#!/usr/bin/env python3
import argparse
import asyncio
import json
import os
import re
import ssl
import sys
import time
import threading

MAX_LINE_BYTES = 4096
MAX_OUT_CHARS = 2000

CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

def sanitize(s: str, max_len: int = MAX_OUT_CHARS) -> str:
    s = CONTROL_CHARS.sub("", s)
    s = s.replace("\x1b", "")  # strip ESC to avoid terminal escape injection
    if len(s) > max_len:
        s = s[:max_len] + "…"
    return s

def ts() -> str:
    return time.strftime("%H:%M:%S")

def jdump(obj) -> bytes:
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")

def enable_windows_vt() -> bool:
    """Try to enable ANSI escape processing in Windows console. Returns True if likely enabled."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        STD_OUTPUT_HANDLE = -11
        h = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
        mode = ctypes.c_uint()
        if kernel32.GetConsoleMode(h, ctypes.byref(mode)) == 0:
            return False
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        new_mode = mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        return kernel32.SetConsoleMode(h, new_mode) != 0
    except Exception:
        return False

class UI:
    def __init__(self, username: str):
        self.username = username
        self.prompt = f"{username}> "
        self.buf = ""
        self.lock = threading.Lock()
        self.vt = enable_windows_vt()

    def _c(self, code: str, text: str) -> str:
        if not self.vt:
            return text
        return f"\x1b[{code}m{text}\x1b[0m"

    def _clear_current_input_line(self):
        # carriage return + overwrite with spaces + carriage return
        total_len = len(self.prompt) + len(self.buf)
        sys.stdout.write("\r" + (" " * total_len) + "\r")
        sys.stdout.flush()

    def redraw_prompt(self):
        sys.stdout.write(self.prompt + self.buf)
        sys.stdout.flush()

    def print_line(self, kind: str, text: str, from_user: str | None = None):
        text = sanitize(text)
        if from_user is not None:
            from_user = sanitize(from_user, 32)

        with self.lock:
            # remove the current input line, print message, then redraw prompt+buffer
            self._clear_current_input_line()

            if kind == "msg":
                line = (
                    f"{self._c('90', '['+ts()+']')} "
                    f"{self._c('92', from_user or '?')}: {text}"
                )
            elif kind == "system":
                line = f"{self._c('90', '['+ts()+']')} {self._c('96', '•')} {self._c('96', text)}"
            elif kind == "error":
                line = f"{self._c('90', '['+ts()+']')} {self._c('91', 'error:')} {self._c('91', text)}"
            else:
                line = f"{self._c('90', '['+ts()+']')} {text}"

            sys.stdout.write(line + "\n")
            self.redraw_prompt()

    def banner(self, host: str, port: int):
        with self.lock:
            sys.stdout.write("\n")
            sys.stdout.write(self._c("107;30", " LAN Chat ") + " ")
            sys.stdout.write(self._c("92", self.username) + " ")
            sys.stdout.write(self._c("90", f"@ {host}:{port}") + "\n")
            sys.stdout.write(self._c("90", "Commands: /who  /quit  /help  /clear") + "\n\n")
            sys.stdout.flush()

    def read_line(self) -> str:
        """Windows-friendly line editor (no external libs)."""
        # On non-Windows, fall back to stdin readline
        if os.name != "nt":
            return sys.stdin.readline()

        import msvcrt

        with self.lock:
            self.buf = ""
            self.redraw_prompt()

        while True:
            ch = msvcrt.getwch()

            # Special keys start with '\x00' or '\xe0' then another char
            if ch in ("\x00", "\xe0"):
                _ = msvcrt.getwch()
                continue

            # Enter
            if ch in ("\r", "\n"):
                with self.lock:
                    line = self.buf
                    self.buf = ""
                    # erase the prompt+typed text from the console
                    self._clear_current_input_line()
                    # redraw an empty prompt so user can keep typing immediately
                    self.redraw_prompt()
                return line + "\n"

            # Ctrl+C
            if ch == "\x03":
                raise KeyboardInterrupt

            # Backspace
            if ch == "\b":
                with self.lock:
                    if self.buf:
                        self.buf = self.buf[:-1]
                        # erase last char on screen
                        sys.stdout.write("\b \b")
                        sys.stdout.flush()
                continue

            # Ignore other control chars
            if ord(ch) < 32:
                continue

            # Normal character
            with self.lock:
                self.buf += ch
                sys.stdout.write(ch)
                sys.stdout.flush()

def make_ssl_context(ca: str, cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    ctx.load_cert_chain(certfile=cert, keyfile=key)  # client cert for mTLS
    return ctx

async def receiver(reader: asyncio.StreamReader, ui: UI):
    while True:
        line = await reader.readline()
        if not line:
            ui.print_line("error", "Disconnected from server.")
            return
        if len(line) > MAX_LINE_BYTES:
            ui.print_line("error", "Incoming line too large.")
            continue

        try:
            msg = json.loads(line.decode("utf-8", errors="replace"))
        except Exception:
            ui.print_line("error", "Bad server message (not JSON).")
            continue

        t = msg.get("type")
        if t == "msg":
            ui.print_line("msg", str(msg.get("text", "")), from_user=str(msg.get("from", "?")))
        elif t == "system":
            ui.print_line("system", str(msg.get("text", "")))
        elif t == "error":
            ui.print_line("error", str(msg.get("text", "")))
        else:
            ui.print_line("system", f"Unknown message: {sanitize(str(msg))}")

async def main():
    ap = argparse.ArgumentParser(description="LAN CLI Chat Client (mTLS) - no dependencies")
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=5555)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--username", required=True)
    args = ap.parse_args()

    ui = UI(args.username)

    ssl_ctx = make_ssl_context(args.ca, args.cert, args.key)
    reader, writer = await asyncio.open_connection(
        args.host, args.port, ssl=ssl_ctx, server_hostname=args.host
    )

    writer.write(jdump({"type": "hello", "username": args.username}))
    await writer.drain()

    ui.banner(args.host, args.port)

    recv_task = asyncio.create_task(receiver(reader, ui))

    try:
        while not recv_task.done():
            line = await asyncio.to_thread(ui.read_line)
            if not line:
                continue
            line = line.rstrip("\n").strip()
            if not line:
                continue

            if line.startswith("/"):
                cmd = line[1:].strip().lower()
                if cmd in ("quit", "exit"):
                    writer.write(jdump({"type": "cmd", "name": "quit"}))
                    await writer.drain()
                    break
                elif cmd == "who":
                    writer.write(jdump({"type": "cmd", "name": "who"}))
                    await writer.drain()
                elif cmd == "help":
                    ui.print_line("system", "Commands: /who /quit /help /clear")
                elif cmd == "clear":
                    with ui.lock:
                        os.system("cls" if os.name == "nt" else "clear")
                        ui.banner(args.host, args.port)
                else:
                    ui.print_line("error", "Unknown command. Use /help.")
            else:
                writer.write(jdump({"type": "msg", "text": line}))
                await writer.drain()

    except KeyboardInterrupt:
        try:
            writer.write(jdump({"type": "cmd", "name": "quit"}))
            await writer.drain()
        except Exception:
            pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

        if not recv_task.done():
            recv_task.cancel()

if __name__ == "__main__":
    asyncio.run(main())
