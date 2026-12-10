from dataclasses import dataclass


DEFAULT_KNOCK_SEQUENCE = (13, 37, 30000, 3000)
DEFAULT_BACKDOOR_PORT = 1337
DEFAULT_DELAY_MS = 1000


@dataclass(frozen=True)
class KnockConfig:
    """Backdoor parameters (change via CLI if the lab sequence changes)."""

    knock_sequence: tuple[int, ...] = DEFAULT_KNOCK_SEQUENCE
    backdoor_port: int = DEFAULT_BACKDOOR_PORT
    delay_ms: int = DEFAULT_DELAY_MS

    @property
    def delay_seconds(self) -> float:
        return self.delay_ms / 1000
