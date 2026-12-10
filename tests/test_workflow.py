from conftest import FakeProberFactory

from portknock.config import KnockConfig
from portknock.knock_check import PortState, Verdict
from portknock.report import ConsoleReporter
from portknock.workflow import BackdoorDetector


def test_config_defaults() -> None:
    config = KnockConfig()
    assert config.knock_sequence == (13, 37, 30000, 3000)
    assert config.backdoor_port == 1337
    assert config.delay_seconds == 1.0


def test_check_probes_backdoor_around_the_knock(
    reporter: ConsoleReporter, make_prober: FakeProberFactory, no_sleep: list[float]
) -> None:
    config = KnockConfig(knock_sequence=(1, 2, 3), backdoor_port=9999, delay_ms=250)
    prober = make_prober(9999, PortState.CLOSED, PortState.OPEN)

    result = BackdoorDetector(config, prober, reporter).check("10.0.0.1")

    assert prober.calls == [("10.0.0.1", p) for p in (9999, 1, 2, 3, 9999)]
    assert no_sleep == [0.25, 0.25, 0.25]
    assert result.target == "10.0.0.1"
    assert (result.before, result.after) == (PortState.CLOSED, PortState.OPEN)
    assert result.verdict is Verdict.INFECTED


def test_check_clean_host(
    reporter: ConsoleReporter, make_prober: FakeProberFactory, no_sleep: list[float]
) -> None:
    prober = make_prober(1337, PortState.CLOSED, PortState.CLOSED)
    result = BackdoorDetector(KnockConfig(), prober, reporter).check("10.0.0.2")
    assert result.verdict is Verdict.CLEAN
