import pytest

from portknock.colors import Color, Painter
from portknock.knock_check import HostResult, PortState
from portknock.report import ConsoleReporter


def test_painter_disabled_returns_plain_text() -> None:
    assert Painter(enabled=False)("hi", Color.RED) == "hi"
    assert Painter(enabled=False)(42, Color.RED) == "42"


def test_painter_enabled_wraps_in_ansi_codes() -> None:
    assert Painter()("hi", Color.RED) == "\033[0;31mhi\033[0m"


def test_color_is_a_plain_string() -> None:
    assert str(Color.GREEN) == "\033[0;32m"
    assert f"{Color.RESET}" == "\033[0m"


def test_host_started(
    reporter: ConsoleReporter, capsys: pytest.CaptureFixture[str]
) -> None:
    reporter.host_started("10.0.0.1")
    assert capsys.readouterr().out == f"{'=' * 62}\n[*] Target: 10.0.0.1\n"


def test_host_started_with_colors(capsys: pytest.CaptureFixture[str]) -> None:
    ConsoleReporter(Painter()).host_started("10.0.0.1")
    out = capsys.readouterr().out
    assert f"{Color.BLUE}[*]{Color.RESET}" in out
    assert f"{Color.BOLD}10.0.0.1{Color.RESET}" in out


def test_port_state(
    reporter: ConsoleReporter, capsys: pytest.CaptureFixture[str]
) -> None:
    reporter.port_state(1337, "before", PortState.CLOSED)
    assert capsys.readouterr().out == "    [-] Port 1337 before knock: CLOSED\n"


def test_knock_line(
    reporter: ConsoleReporter, capsys: pytest.CaptureFixture[str]
) -> None:
    reporter.knock_started()
    for port in (13, 37):
        reporter.knock_sent(port)
    reporter.knock_finished()
    assert capsys.readouterr().out == "    [-] Sending knock: 13 37  (ok)\n"


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        (PortState.CLOSED, PortState.OPEN, "INFECTED: port 1337 only opened AFTER"),
        (PortState.OPEN, PortState.OPEN, "Port 1337 was already open before the knock"),
        (PortState.CLOSED, PortState.CLOSED, "[OK] No sign of the backdoor"),
    ],
)
def test_verdict_messages(
    reporter: ConsoleReporter,
    capsys: pytest.CaptureFixture[str],
    before: PortState,
    after: PortState,
    expected: str,
) -> None:
    reporter.verdict(HostResult("10.0.0.1", before, after), 1337)
    assert expected in capsys.readouterr().out


def test_error_goes_to_stderr(
    reporter: ConsoleReporter, capsys: pytest.CaptureFixture[str]
) -> None:
    reporter.error("boom")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "[!] boom\n"
