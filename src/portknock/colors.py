# --------------------------------------------------------------------------- #
# Colors
# --------------------------------------------------------------------------- #
from enum import StrEnum


class Color(StrEnum):
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[0;33m"
    BLUE = "\033[0;34m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


class Painter:
    """Applies ANSI colours, or nothing when colours are disabled."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def __call__(self, text: object, color: Color) -> str:
        if not self.enabled:
            return str(text)
        return f"{color.value}{text}{Color.RESET.value}"
