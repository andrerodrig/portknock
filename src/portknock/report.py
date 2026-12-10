# --------------------------------------------------------------------------- #
# Presentation
# --------------------------------------------------------------------------- #
import sys

from portknock.colors import Color, Painter
from portknock.knock_check import HostResult, PortState, Verdict


class ConsoleReporter:
    SEPARATOR = "=" * 62

    _STATE_COLORS = {
        PortState.OPEN: Color.GREEN,
        PortState.CLOSED: Color.RED,
        PortState.FILTERED: Color.YELLOW,
    }

    def __init__(self, painter: Painter) -> None:
        self.paint = painter

    def _state(self, state: PortState) -> str:
        return self.paint(state.value.upper(), self._STATE_COLORS[state])

    def host_started(self, target: str) -> None:
        print(self.SEPARATOR)
        marker = self.paint("[*]", Color.BLUE)
        print(f"{marker} Target: {self.paint(target, Color.BOLD)}")

    def port_state(self, port: int, label: str, state: PortState) -> None:
        print(f"    [-] Port {port} {label} knock: {self._state(state)}")

    def knock_started(self) -> None:
        print("    [-] Sending knock:", end="", flush=True)

    def knock_sent(self, port: int) -> None:
        print(f" {port}", end="", flush=True)

    def knock_finished(self) -> None:
        print(f"  ({self.paint('ok', Color.GREEN)})")

    def verdict(self, result: HostResult, backdoor_port: int) -> None:
        if result.verdict is Verdict.INFECTED:
            print(
                self.paint(
                    f"    [!!!] INFECTED: port {backdoor_port} only opened "
                    "AFTER the secret knock.",
                    Color.RED,
                )
            )
            print(self.paint("          Port-knocking backdoor confirmed.", Color.RED))
        elif result.verdict is Verdict.SUSPICIOUS:
            print(
                self.paint(
                    f"    [?] Port {backdoor_port} was already open before the knock.",
                    Color.YELLOW,
                )
            )
            print(
                self.paint(
                    "        Might be a legitimate service - investigate manually.",
                    Color.YELLOW,
                )
            )
        else:
            message = "    [OK] No sign of the backdoor on this host."
            print(self.paint(message, Color.GREEN))

    def finished(self) -> None:
        print(self.SEPARATOR)

    def error(self, message: str) -> None:
        print(self.paint(f"[!] {message}", Color.RED), file=sys.stderr)
