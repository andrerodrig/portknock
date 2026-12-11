# --------------------------------------------------------------------------- #
# CLI (installed as the `portknock` command)
# --------------------------------------------------------------------------- #
import argparse
import os
import sys
from collections.abc import Iterable
from pathlib import Path

from portknock.colors import Painter
from portknock.config import (
    DEFAULT_BACKDOOR_PORT,
    DEFAULT_DELAY_MS,
    DEFAULT_KNOCK_SEQUENCE,
    KnockConfig,
)
from portknock.exceptions import ArgumentTypeError
from portknock.knock_check import Hping3Prober, Verdict
from portknock.report import ConsoleReporter
from portknock.workflow import BackdoorDetector


def parse_port_list(value: str) -> tuple[int, ...]:
    try:
        ports = tuple(int(p) for p in value.split(",") if p.strip())
    except ValueError as exc:
        raise ArgumentTypeError(f"invalid port list: {value!r}") from exc
    if not ports or not all(0 < p < 65536 for p in ports):
        raise ArgumentTypeError(f"ports must be 1-65535: {value!r}")
    return ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check hosts for the port-knocking backdoor (needs root + hping3)."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("target", nargs="?", help="target IP address")
    source.add_argument("-f", "--file", type=Path, help="file with one IP per line")
    parser.add_argument(
        "-k",
        "--knock",
        type=parse_port_list,
        default=DEFAULT_KNOCK_SEQUENCE,
        help="knock sequence, comma separated (default: %(default)s)",
    )
    parser.add_argument(
        "-b",
        "--backdoor-port",
        type=int,
        default=DEFAULT_BACKDOOR_PORT,
        help="backdoor port (default: %(default)s)",
    )
    parser.add_argument(
        "-d",
        "--delay",
        type=int,
        default=DEFAULT_DELAY_MS,
        help="delay between knocks in ms (default: %(default)s)",
    )
    parser.add_argument("--no-color", action="store_true", help="disable colours")
    return parser


def read_targets(path: Path) -> Iterable[str]:
    """Yields IPs from a file, skipping blank lines and # comments."""
    with path.open() as handle:
        for line in handle:
            ip = line.strip()
            if ip and not ip.startswith("#"):
                yield ip


def main() -> int:
    args = build_parser().parse_args()
    use_color = sys.stdout.isatty() and not args.no_color
    reporter = ConsoleReporter(Painter(enabled=use_color))

    if os.geteuid() != 0:
        reporter.error("hping3 needs root. Run with sudo.")
        return 1
    if not Hping3Prober.is_available():
        reporter.error("hping3 not found. Install it: sudo apt install hping3")
        return 1

    config = KnockConfig(args.knock, args.backdoor_port, args.delay)
    detector = BackdoorDetector(config, Hping3Prober(), reporter)

    try:
        targets = list(read_targets(args.file)) if args.file else [args.target]
    except OSError as exc:
        reporter.error(f"cannot read targets file: {exc}")
        return 1

    worst = Verdict.CLEAN
    try:
        for target in targets:
            worst = max(worst, detector.check(target).verdict)
    except KeyboardInterrupt:
        print()
        reporter.error("Interrupted by user.")
        return 130
    finally:
        reporter.finished()

    return int(worst)


if __name__ == "__main__":
    sys.exit(main())
