import argparse
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from portknock import cli
from portknock.knock_check import Hping3Prober, PortState

# --------------------------------------------------------------------------- #
# parse_port_list
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("13,37,30000,3000", (13, 37, 30000, 3000)),
        ("1337", (1337,)),
        ("1, 2 ,3", (1, 2, 3)),
        ("1,2,", (1, 2)),
        ("1,65535", (1, 65535)),
    ],
)
def test_parse_port_list(value: str, expected: tuple[int, ...]) -> None:
    assert cli.parse_port_list(value) == expected


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("a,b", "invalid port list"),
        ("1;2", "invalid port list"),
        ("", "ports must be 1-65535"),
        (",", "ports must be 1-65535"),
        ("0,1", "ports must be 1-65535"),
        ("65536", "ports must be 1-65535"),
        ("-1", "ports must be 1-65535"),
    ],
)
def test_parse_port_list_rejects(value: str, message: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError, match=message):
        cli.parse_port_list(value)


def test_parse_port_list_chains_the_value_error() -> None:
    with pytest.raises(argparse.ArgumentTypeError) as info:
        cli.parse_port_list("x")
    assert isinstance(info.value.__cause__, ValueError)


# --------------------------------------------------------------------------- #
# build_parser
# --------------------------------------------------------------------------- #


def test_parser_defaults() -> None:
    args = cli.build_parser().parse_args(["10.0.0.1"])
    assert args.target == "10.0.0.1"
    assert args.file is None
    assert args.knock == (13, 37, 30000, 3000)
    assert args.backdoor_port == 1337
    assert args.delay == 1000
    assert args.no_color is False


def test_parser_options() -> None:
    args = cli.build_parser().parse_args(
        ["-f", "ips.txt", "-k", "1,2", "-b", "22", "-d", "5", "--no-color"]
    )
    assert args.target is None
    assert args.file == Path("ips.txt")
    assert (args.knock, args.backdoor_port, args.delay) == ((1, 2), 22, 5)
    assert args.no_color is True


@pytest.mark.parametrize(
    "argv",
    [
        [],  # neither target nor file
        ["10.0.0.1", "-f", "ips.txt"],  # both
        ["10.0.0.1", "-k", "nope"],  # bad knock list
    ],
)
def test_parser_rejects(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as info:
        cli.build_parser().parse_args(argv)
    assert info.value.code == 2


# --------------------------------------------------------------------------- #
# read_targets
# --------------------------------------------------------------------------- #


def test_read_targets_skips_blanks_and_comments(tmp_path: Path) -> None:
    path = tmp_path / "ips.txt"
    path.write_text("# lab hosts\n10.0.0.1\n\n  10.0.0.2  \n   \n#10.0.0.3\n")
    assert list(cli.read_targets(path)) == ["10.0.0.1", "10.0.0.2"]


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #


States = dict[str, tuple[PortState, PortState]]
RunMain = Callable[[list[str], States], int]


@pytest.fixture
def run_main(monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]) -> RunMain:
    """Runs main() as root with hping3 present, answering from `states`.

    `states` maps each target to its backdoor port state (before, after).
    """

    def run(argv: list[str], states: States) -> int:
        answers = {target: list(pair) for target, pair in states.items()}

        def probe(self: Hping3Prober, target: str, port: int) -> PortState:
            if port == 1337:
                return answers[target].pop(0)
            return PortState.FILTERED

        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(Hping3Prober, "is_available", classmethod(lambda cls: True))
        monkeypatch.setattr(Hping3Prober, "probe", probe)
        monkeypatch.setattr("sys.argv", ["portknock", *argv])
        return cli.main()

    return run


CLEAN = (PortState.CLOSED, PortState.CLOSED)
SUSPICIOUS = (PortState.OPEN, PortState.OPEN)
INFECTED = (PortState.CLOSED, PortState.OPEN)


@pytest.mark.parametrize(
    ("states", "code"), [(CLEAN, 0), (SUSPICIOUS, 1), (INFECTED, 2)]
)
def test_main_exit_code_is_the_verdict(
    run_main: RunMain, states: tuple[PortState, PortState], code: int
) -> None:
    assert run_main(["10.0.0.1"], {"10.0.0.1": states}) == code


def test_main_file_exits_with_worst_verdict(
    run_main: RunMain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "ips.txt"
    path.write_text("10.0.0.1\n10.0.0.2\n10.0.0.3\n")
    states = {"10.0.0.1": SUSPICIOUS, "10.0.0.2": INFECTED, "10.0.0.3": CLEAN}

    assert run_main(["-f", str(path)], states) == 2

    out = capsys.readouterr().out
    for target in states:
        assert f"Target: {target}" in out
    assert "\033[" not in out  # captured stdout is not a TTY: no colours


def test_main_missing_file(
    run_main: RunMain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_main(["-f", str(tmp_path / "missing.txt")], {}) == 1
    assert "cannot read targets file" in capsys.readouterr().err


def test_main_requires_root(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr("sys.argv", ["portknock", "10.0.0.1"])
    assert cli.main() == 1
    assert "needs root" in capsys.readouterr().err


def test_main_requires_hping3(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(Hping3Prober, "is_available", classmethod(lambda cls: False))
    monkeypatch.setattr("sys.argv", ["portknock", "10.0.0.1"])
    assert cli.main() == 1
    assert "hping3 not found" in capsys.readouterr().err


def test_main_ctrl_c(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupt(self: Hping3Prober, target: str, port: int) -> PortState:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(Hping3Prober, "is_available", classmethod(lambda cls: True))
    monkeypatch.setattr(Hping3Prober, "probe", interrupt)
    monkeypatch.setattr("sys.argv", ["portknock", "10.0.0.1"])

    assert cli.main() == 130
    captured = capsys.readouterr()
    assert "Interrupted by user" in captured.err
    assert captured.out.endswith("=" * 62 + "\n")  # closing separator still printed
