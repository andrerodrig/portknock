from collections.abc import Callable

import pytest

from portknock.colors import Painter
from portknock.knock_check import PortState
from portknock.report import ConsoleReporter


class FakeProber:
    """Stands in for hping3 and records every probe.

    The backdoor port answers `before` on its first probe and `after` on its
    second (around the knock). Every other port is FILTERED.
    """

    def __init__(self, backdoor_port: int, before: PortState, after: PortState) -> None:
        self.backdoor_port = backdoor_port
        self._answers = [before, after]
        self.calls: list[tuple[str, int]] = []

    def probe(self, target: str, port: int) -> PortState:
        self.calls.append((target, port))
        if port == self.backdoor_port:
            return self._answers.pop(0)
        return PortState.FILTERED


@pytest.fixture
def reporter() -> ConsoleReporter:
    return ConsoleReporter(Painter(enabled=False))


@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Skips the real delay between knocks and records what was asked for."""
    slept: list[float] = []
    monkeypatch.setattr("portknock.workflow.time.sleep", slept.append)
    return slept


FakeProberFactory = Callable[[int, PortState, PortState], FakeProber]


@pytest.fixture
def make_prober() -> FakeProberFactory:
    return FakeProber
