"""Immutable DTOs for M13 PCAP preparation and import lifecycle."""

from dataclasses import dataclass
from enum import StrEnum


class PcapFormat(StrEnum):
    """Format confirmed by the source adapter's parsed metadata."""

    PCAP = "pcap"
    PCAPNG = "pcapng"
    UNKNOWN = "unknown"


class PcapImportState(StrEnum):
    """Observable states of one bounded PCAP import operation."""

    IDLE = "idle"
    PREPARING = "preparing"
    READY = "ready"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    STOPPED = "stopped"


class PcapProgressKind(StrEnum):
    """Whether a confirmed percentage is available to the page."""

    INDETERMINATE = "indeterminate"
    PERCENT = "percent"


@dataclass(frozen=True, slots=True)
class PcapPreparation:
    """Confirmed source metadata obtained during a preparation-only open."""

    path: str
    format: PcapFormat
    description: str
    file_bytes: int
    file_sha256: str

    def __post_init__(self) -> None:
        """Validate metadata without making assumptions about packet totals."""
        if not self.path:
            raise ValueError("Путь PCAP не может быть пустым")
        if not self.description:
            raise ValueError("Описание PCAP не может быть пустым")
        if self.file_bytes < 0:
            raise ValueError("Размер PCAP не может быть отрицательным")
        if len(self.file_sha256) != 64:
            raise ValueError("SHA-256 PCAP обязан содержать 64 hex-символа")


@dataclass(frozen=True, slots=True)
class PcapImportSnapshot:
    """Immutable lifecycle/status projection for PCAP Analyzer."""

    state: PcapImportState
    path: str | None = None
    session_id: str | None = None
    preparation: PcapPreparation | None = None
    packets_processed: int | None = None
    progress_kind: PcapProgressKind = PcapProgressKind.INDETERMINATE
    progress_percent: int | None = None
    persistence_confirmed: bool = False
    error_message: str | None = None

    def __post_init__(self) -> None:
        """Reject impossible lifecycle and progress combinations."""
        if self.path is None and self.preparation is not None:
            raise ValueError("Preparation PCAP требует path")
        if self.preparation is not None and self.path != self.preparation.path:
            raise ValueError("Preparation PCAP относится к другому path")
        if self.session_id is not None and not self.path:
            raise ValueError("Session PCAP требует path")
        if self.packets_processed is not None and self.packets_processed < 0:
            raise ValueError("Число обработанных пакетов не может быть отрицательным")
        if self.progress_kind is PcapProgressKind.INDETERMINATE:
            if self.progress_percent is not None:
                raise ValueError("Indeterminate progress не может иметь percentage")
        elif self.progress_percent is None or not 0 <= self.progress_percent <= 100:
            raise ValueError("Percent progress обязан быть в диапазоне 0–100")
        if self.error_message is not None and not self.error_message:
            raise ValueError("Сообщение ошибки PCAP не может быть пустым")
