#!/usr/bin/env python3
"""Untrusted terminal text sanitizer shared by agent/chat.py and agent/tui.py.

Defends against:
  * ANSI CSI / OSC / DCS / SOS / PM / APC / 2-byte ESC terminal injection
  * C0 control bytes (< 0x20 except \n and \t), lone \r (line-overwrite spoofing)
  * DEL (0x7f) and C1 control range (0x80-0x9f)
  * Unicode BiDi directional override characters (U+202A-U+202E, U+2066-U+2069,
    U+200E-U+200F, U+061C) that can visually spoof URLs/commands in approval bars

NOTE for Rich/Textual callers: ALWAYS render sanitized untrusted strings via
`rich.text.Text(sanitize_untrusted(s))` or `markup=False` so `[link=...]` or
`[bold red]` inside target output can never inject Rich markup or OSC 8 links.
"""
import re

_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_DCS = re.compile(r"\x1b[PX^_].*?(?:\x1b\\|\x07)", re.DOTALL)
_ANSI_ESC2 = re.compile(r"\x1b[@-Z\\-_]")

_BIDI_CHARS = frozenset({
    "\u061c",
    "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
})


def sanitize_untrusted(text: str | None) -> str:
    """Two-stage sanitizer: strip full escape sequences, then drop remaining
    control/C1/BiDi characters."""
    s = str(text or "")
    # Stage 1: strip full escape sequences cleanly (removes parameter debris too)
    s = _ANSI_OSC.sub("", s)
    s = _ANSI_DCS.sub("", s)
    s = _ANSI_CSI.sub("", s)
    s = _ANSI_ESC2.sub("", s)
    # Stage 2: normalize CRLF, then strip C0/lone CR/DEL/C1/BiDi
    s = s.replace("\r\n", "\n")
    out = []
    for ch in s:
        if ch in _BIDI_CHARS:
            continue
        if ch in ("\n", "\t"):
            out.append(ch)
            continue
        code = ord(ch)
        if 0x20 <= code < 0x7F or code > 0x9F:
            out.append(ch)
    return "".join(out)
