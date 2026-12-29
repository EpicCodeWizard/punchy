"""The offer prompt reads lines longer than the terminal's canonical limit (1024 bytes on macOS)."""

from __future__ import annotations

import io
import os
import sys
import threading
import time

import pytest

from punchy.cli import read_long_line


def test_pipe_reads_normally() -> None:
    assert read_long_line(io.StringIO("abc\nrest")) == "abc\n"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_terminal_line_longer_than_max_canon(capsys: pytest.CaptureFixture[str]) -> None:
    import pty

    master, slave = pty.openpty()
    offer = "pno1" + "AbCd0123" * 1000  # 8004 bytes, past macOS's 1024 and Linux's 4096

    def type_it() -> None:
        time.sleep(0.3)  # after read_long_line has left canonical mode
        data = (offer[:100] + "xyz\x7f\x7f\x7f" + offer[100:] + "\r").encode()
        for i in range(0, len(data), 512):
            os.write(master, data[i : i + 512])

    t = threading.Thread(target=type_it)
    t.start()
    with os.fdopen(slave, "r", closefd=True) as tty:
        assert tty.isatty()
        line = read_long_line(tty)
    t.join()
    os.close(master)
    assert line == offer + "\n"
    assert capsys.readouterr().out.endswith("\n")
