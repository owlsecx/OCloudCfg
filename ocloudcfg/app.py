from __future__ import annotations

def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag
