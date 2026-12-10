#!/usr/bin/env python3
"""
knock_check.py - Detect the port-knocking backdoor.

Reproduced behaviour:
    SYN -> 13 -> 37 -> 30000 -> 3000   (secret knock sequence)
    SYN -> 1337                        (backdoor port)
    If 1337 answers SYN/ACK ONLY after the knock  =>  INFECTED

Requires: hping3 and root privileges.

Usage:
    sudo ./knock_check.py 192.168.0.10
    sudo ./knock_check.py -f targets.txt
    sudo ./knock_check.py 192.168.0.10 -k 13,37,30000,3000 -b 1337 -d 1000

Design:
    - Strategy  : `PortProber` abstracts how a SYN is sent (hping3 today,
                  scapy/raw sockets tomorrow) without touching the logic.
    - Service   : `BackdoorDetector` holds the detection workflow.
    - Presenter : `ConsoleReporter` owns every print/colour, so the
                  detector stays free of I/O and is easy to test.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Protocol


# --------------------------------------------------------------------------- #
# Domain model
# --------------------------------------------------------------------------- #
class PortState(Enum):
    OPEN = "open"  # SYN/ACK
    CLOSED = "closed"  # RST/ACK
    FILTERED = "filtered"  # no answer


class Verdict(IntEnum):
    """Value doubles as the process exit code (higher = worse)."""

    CLEAN = 0
    SUSPICIOUS = 1
    INFECTED = 2


@dataclass
class HostResult:
    target: str
    before: PortState
    after: PortState
    verdict: Verdict = field(init=False)

    def __post_init__(self) -> None:
        self.verdict = classify(self.before, self.after)


def classify(before: PortState, after: PortState) -> Verdict:
    if after is PortState.OPEN and before is not PortState.OPEN:
        return Verdict.INFECTED
    if after is PortState.OPEN and before is PortState.OPEN:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


# --------------------------------------------------------------------------- #
# Probing strategy
# --------------------------------------------------------------------------- #
class PortProber(Protocol):
    def probe(self, target: str, port: int) -> PortState: ...


class Hping3Prober:
    """Sends a single SYN with hping3 and interprets the TCP flags."""

    BINARY = "hping3"

    def __init__(self, timeout_ms: int = 512) -> None:
        self.timeout_ms = timeout_ms

    @classmethod
    def is_available(cls) -> bool:
        return shutil.which(cls.BINARY) is not None

    def probe(self, target: str, port: int) -> PortState:
        cmd = [
            self.BINARY,
            "-S",  # SYN flag
            "-c", "1",  # one packet
            "-p", str(port),
            "-w", str(self.timeout_ms),
            "-n",  # numeric output, no DNS
            target,
        ]  # fmt: skip
        result = subprocess.run(cmd, capture_output=True, text=True)
        output = result.stdout + result.stderr

        if "flags=SA" in output:
            return PortState.OPEN
        if "flags=RA" in output:
            return PortState.CLOSED
        return PortState.FILTERED
