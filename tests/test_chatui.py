"""The chat prompt keeps the typed line below incoming messages."""

from __future__ import annotations

import io

from punchy.chatui import ChatView


class Out(io.StringIO):
    def fileno(self) -> int:
        raise OSError


def test_incoming_message_goes_above_the_typed_line() -> None:
    out = Out()
    view = ChatView(out)
    view.show()
    view.set_input("hel")
    view.message("hi there", mine=False)
    view.set_input("")
    view.message("yo", mine=True)
    view.close()
    text = out.getvalue()
    assert "peer> hi there\n> hel" in text
    assert "you> yo\n> " in text
    assert text.endswith("\r\x1b[J")
