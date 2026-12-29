"""The chat prompt of ``punchy chat``.

One plain column: ``you> ...`` and ``peer> ...`` lines, and the line being typed under them,
which starts with ``> ``. When a message arrives while you type, your line is erased, the
message is printed, and your line is drawn again below it, so the two never mix. Keys are read
one at a time, so the terminal never limits the length of a line. Ctrl-C ends the chat.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
import threading
from typing import Any, TextIO

PROMPT = "> "
CTRL_C = "\x03"
ENTER = "\n"
BACKSPACE = "\b"
CLEAR = "\x15"


def width(out: TextIO) -> int:
    try:
        return max(20, os.get_terminal_size(out.fileno()).columns)
    except (OSError, ValueError, AttributeError):
        return max(20, shutil.get_terminal_size().columns)


def enable_vt() -> None:
    """Let the Windows console understand cursor movement codes."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


class KeyReader:
    """Reads the keyboard in a daemon thread and hands each key to ``on_key`` on the loop.

    Keys become: printable text, ENTER, BACKSPACE, CLEAR (Ctrl-U) or CTRL_C.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop, on_key: Any) -> None:
        self.loop = loop
        self.on_key = on_key
        self._saved: Any = None
        self._fd = -1

    def start(self) -> None:
        if sys.platform != "win32":
            import termios

            self._fd = sys.stdin.fileno()
            self._saved = termios.tcgetattr(self._fd)
            new = termios.tcgetattr(self._fd)
            new[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG)
            new[6][termios.VMIN] = 1
            new[6][termios.VTIME] = 0
            termios.tcsetattr(self._fd, termios.TCSADRAIN, new)
        threading.Thread(target=self._run, name="punchy-keys", daemon=True).start()

    def stop(self) -> None:
        if self._saved is not None and sys.platform != "win32":
            import termios

            termios.tcsetattr(self._fd, termios.TCSADRAIN, self._saved)
            self._saved = None

    def _emit(self, key: str) -> None:
        try:
            self.loop.call_soon_threadsafe(self.on_key, key)
        except RuntimeError:  # loop closed
            pass

    def _run(self) -> None:
        if sys.platform == "win32":
            self._run_windows()
        else:
            self._run_posix()

    def _run_windows(self) -> None:
        if sys.platform != "win32":
            return
        import msvcrt

        while True:
            c = msvcrt.getwch()
            if c in ("\x00", "\xe0"):  # arrows, function keys: skip the second half
                msvcrt.getwch()
                continue
            self._emit(self._map(c))

    def _run_posix(self) -> None:
        pending = b""
        while True:
            try:
                chunk = os.read(self._fd, 65536)
            except OSError:
                return
            if not chunk:
                return
            data = pending + chunk
            # keep a split UTF-8 character for the next read
            cut = len(data)
            while cut > 0 and len(data) - cut < 4 and (data[cut - 1] & 0xC0) == 0x80:
                cut -= 1
            if cut > 0 and data[cut - 1] >= 0xC0:
                cut -= 1
            else:
                cut = len(data)
            text, pending = data[:cut].decode(errors="replace"), data[cut:]
            skip = 0
            for c in text:
                if skip:  # rest of an escape sequence (arrow keys)
                    skip -= 1
                    if c.isalpha() or c == "~":
                        skip = 0
                    continue
                if c == "\x1b":
                    skip = 8
                    continue
                self._emit(self._map(c))

    @staticmethod
    def _map(c: str) -> str:
        if c in ("\r", "\n"):
            return ENTER
        if c in ("\x08", "\x7f"):
            return BACKSPACE
        if c == "\x15":
            return CLEAR
        if c == "\x03":
            return CTRL_C
        if c == "\t":
            return " "
        if c < " ":
            return ""
        return c


class ChatView:
    """Prints messages above the line being typed."""

    def __init__(self, out: TextIO | None = None) -> None:
        self.out = out or sys.stdout
        self.buf = ""
        self.shown = False  # whether the typed line is on screen

    def hide(self) -> None:
        """Erase the typed line (all rows it wraps onto); the cursor ends at its start."""
        if not self.shown:
            return
        up = max(1, -(-(len(PROMPT) + len(self.buf)) // width(self.out))) - 1
        self.out.write("\r" + (f"\x1b[{up}A" if up else "") + "\x1b[J")
        self.shown = False

    def show(self) -> None:
        if not self.shown:
            self.out.write(PROMPT + self.buf)
            self.shown = True
        self.out.flush()

    def line(self, text: str) -> None:
        self.hide()
        self.out.write(text + "\n")
        self.show()

    def message(self, text: str, mine: bool) -> None:
        who = "you> " if mine else "peer> "
        for part in text.split("\n"):
            self.line(who + part)

    def set_input(self, text: str) -> None:
        self.hide()
        self.buf = text
        self.show()

    def close(self) -> None:
        self.hide()
        self.out.flush()


async def run(link: Any, speed_report: Any) -> int:
    """Chat over ``link`` until Ctrl-C or the peer leaves. ``speed_report`` serves /top."""
    loop = asyncio.get_running_loop()
    enable_vt()
    view = ChatView()
    done = asyncio.Event()
    sends: asyncio.Queue[str] = asyncio.Queue()

    def on_key(key: str) -> None:
        if done.is_set():
            return
        if key == CTRL_C:
            done.set()
        elif key == ENTER:
            text = view.buf
            if text.strip():
                view.set_input("")
                sends.put_nowait(text)
        elif key == BACKSPACE:
            if view.buf:
                view.set_input(view.buf[:-1])
        elif key == CLEAR:
            view.set_input("")
        elif key:
            view.set_input(view.buf + key)

    async def receive() -> None:
        async for msg in link:
            view.message(msg.decode(errors="replace"), mine=False)
        view.line("the other side left the chat")
        done.set()

    async def send() -> None:
        while True:
            text = await sends.get()
            if text.strip() == "/top":
                view.hide()
                for line in await speed_report(link):
                    view.out.write(line + "\n")
                view.show()
                continue
            await link.send(text.encode())
            view.message(text, mine=True)

    keys = KeyReader(loop, on_key)
    keys.start()
    view.show()
    tasks = [asyncio.create_task(receive()), asyncio.create_task(send())]
    try:
        await done.wait()
    finally:
        keys.stop()
        view.close()
        for t in tasks:
            t.cancel()
    return 130
