import subprocess
from typing import Any

import pytest

from portknock.knock_check import (
    HostResult,
    Hping3Prober,
    PortState,
    Verdict,
    classify,
)

OPEN, CLOSED, FILTERED = PortState.OPEN, PortState.CLOSED, PortState.FILTERED


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        (CLOSED, OPEN, Verdict.INFECTED),
        (FILTERED, OPEN, Verdict.INFECTED),
        (OPEN, OPEN, Verdict.SUSPICIOUS),
        (CLOSED, CLOSED, Verdict.CLEAN),
        (FILTERED, FILTERED, Verdict.CLEAN),
        (OPEN, CLOSED, Verdict.CLEAN),
        (CLOSED, FILTERED, Verdict.CLEAN),
    ],
)
def test_classify(before: PortState, after: PortState, expected: Verdict) -> None:
    assert classify(before, after) is expected


def test_host_result_computes_verdict() -> None:
    result = HostResult("10.0.0.1", CLOSED, OPEN)
    assert result.verdict is Verdict.INFECTED


def test_verdict_values_are_exit_codes() -> None:
    assert (int(Verdict.CLEAN), int(Verdict.SUSPICIOUS), int(Verdict.INFECTED)) == (
        0,
        1,
        2,
    )
    assert max(Verdict.CLEAN, Verdict.INFECTED, Verdict.SUSPICIOUS) is Verdict.INFECTED


def _fake_run(
    stdout: str, stderr: str = "", calls: list[list[str]] | None = None
) -> Any:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if calls is not None:
            calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr=stderr)

    return run


@pytest.mark.parametrize(
    ("stdout", "stderr", "expected"),
    [
        ("len=46 ip=10.0.0.1 ttl=64 DF id=0 sport=1337 flags=SA seq=0", "", OPEN),
        ("len=46 ip=10.0.0.1 ttl=64 DF id=0 sport=1337 flags=RA seq=0", "", CLOSED),
        ("", "--- hping statistic ---\n1 packets tramitted, 0 received", FILTERED),
        ("", "flags=SA", OPEN),  # hping3 may print replies on stderr
    ],
)
def test_probe_reads_tcp_flags(
    monkeypatch: pytest.MonkeyPatch, stdout: str, stderr: str, expected: PortState
) -> None:
    monkeypatch.setattr(subprocess, "run", _fake_run(stdout, stderr))
    assert Hping3Prober().probe("10.0.0.1", 1337) is expected


def test_probe_builds_hping3_command(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(subprocess, "run", _fake_run("", calls=calls))

    Hping3Prober(timeout_ms=250).probe("10.0.0.1", 1337)

    assert calls == [
        ["hping3", "-S", "-c", "1", "-p", "1337", "-w", "250", "-n", "10.0.0.1"]
    ]


@pytest.mark.parametrize(
    ("found", "expected"), [("/usr/sbin/hping3", True), (None, False)]
)
def test_is_available(
    monkeypatch: pytest.MonkeyPatch, found: str | None, expected: bool
) -> None:
    monkeypatch.setattr("portknock.knock_check.shutil.which", lambda _: found)
    assert Hping3Prober.is_available() is expected
