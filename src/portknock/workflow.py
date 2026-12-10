# --------------------------------------------------------------------------- #
# Detection workflow
# --------------------------------------------------------------------------- #
import time

from portknock.config import KnockConfig
from portknock.knock_check import HostResult, PortProber
from portknock.report import ConsoleReporter


class BackdoorDetector:
    def __init__(self, config: KnockConfig, prober: PortProber,
                 reporter: ConsoleReporter) -> None:
        self.config = config
        self.prober = prober
        self.reporter = reporter

    def check(self, target: str) -> HostResult:
        port = self.config.backdoor_port
        self.reporter.host_started(target)

        before = self.prober.probe(target, port)
        self.reporter.port_state(port, "before", before)

        self._knock(target)

        after = self.prober.probe(target, port)
        self.reporter.port_state(port, "after", after)

        result = HostResult(target, before, after)
        self.reporter.verdict(result, port)
        return result

    def _knock(self, target: str) -> None:
        self.reporter.knock_started()
        for port in self.config.knock_sequence:
            self.reporter.knock_sent(port)
            self.prober.probe(target, port)
            time.sleep(self.config.delay_seconds)
        self.reporter.knock_finished()
