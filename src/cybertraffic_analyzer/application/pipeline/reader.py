"""Поток-читатель конвейера захвата: источник → Q1 (план §5.3, постановка §4).

Читатель делает ровно три вещи: вызывает ``read_batch`` у порта-источника,
доставляет полученные кадры в ограниченную очередь Q1 и передаёт рабочие
счётчики рабочему потоку. Никакой агрегации, декодирования и записи здесь нет
— это и есть причина, по которой чтение не блокируется медленным разбором.

Ключевое свойство — **ни один полученный кадр не исчезает молча**. Каждый кадр
батча оканчивает один из трёх исходов (план §13.6): принят в Q1
(``frames_read``), списан из-за полноты Q1 (``frames_dropped_queue``, только
live) или не передан из-за остановки (``frames_not_delivered`` в отчёте
читателя). Сумма трёх чисел равна числу кадров, вернувшихся источником, —
проверяется тестами.

Политика переполнения Q1 различается по роду источника, потому что цена
ожидания разная: файл никуда не денется и ждёт сколько угодно, а в live кольцо
драйвера перезаписывается, поэтому непринятые кадры батча списываются одной
учтённой пачкой (план §5.3 п. 3).

Из источника читает только этот поток; ``close`` вызывается ровно один раз при
завершении — штатном, по отмене или по отказу.
"""

from __future__ import annotations

import threading
import time
from typing import Final

from cybertraffic_analyzer.application.dto.network_dto import PipelineConfig
from cybertraffic_analyzer.application.pipeline.queueing import (
    DeliveryOutcome,
    FrameQueue,
    KeepGoing,
    ReaderReport,
    ReportQueue,
    StopCause,
    StopRequest,
    deliver_batch,
    deliver_close,
    publish_report,
)
from cybertraffic_analyzer.application.ports import AnalysisLogger, PacketSourcePort
from cybertraffic_analyzer.domain.exceptions import CaptureError
from cybertraffic_analyzer.domain.network.entities.capture import SourceKind

_MS_PER_SECOND: Final = 1000.0
"""Перевод миллисекунд конфигурации в секунды аргумента ``timeout_s``."""


def _always_true() -> bool:
    """Возвращает «участок ниже по потоку жив», когда проверять нечем.

    Returns:
        Всегда ``True``.
    """
    return True


class PacketReader:
    """Поток-читатель: батчи источника → Q1, с отчётом о своих счётчиках.

    Запускается явным :meth:`start` (поток-демон с именем ``cta-reader-*``),
    завершается сам на конце источника, по флагу отмены :class:`StopRequest`
    или при отказе источника. Порядок финала зафиксирован планом §13.6 шаг 2:
    дочитать текущий ``read_batch`` → закрыть источник → опубликовать отчёт →
    поставить маркер конца в Q1.

    Источник обязан быть открыт до :meth:`start` (ошибки формата PCAP относятся
    к запуску сессии, а не к конвейеру), поэтому здесь он только читается и
    закрывается.
    """

    def __init__(
        self,
        *,
        session_id: str,
        source: PacketSourcePort,
        frames: FrameQueue,
        reports: ReportQueue,
        config: PipelineConfig,
        stop: StopRequest,
        logger: AnalysisLogger,
        downstream_alive: KeepGoing | None = None,
    ) -> None:
        """Инициализирует читатель одной сессии.

        Args:
            session_id: идентификатор сессии; непустой — входит в имя потока.
            source: порт-источник, уже открытый вызывающим.
            frames: ограниченная очередь Q1.
            reports: одноразовый ящик отчётов для рабочего потока.
            config: конфигурация конвейера (размер батча, таймаут чтения,
                таймаут завершения).
            stop: общий флаг отмены конвейера.
            logger: порт журналирования.
            downstream_alive: предикат живости рабочего потока; ``None`` —
                считать живым (в тестах и при одиночном запуске).

        Raises:
            ValueError: ``session_id`` пуст.
        """
        if not session_id:
            raise ValueError("Идентификатор сессии читателя не может быть пустым")
        self._session_id = session_id
        self._source = source
        self._frames = frames
        self._reports = reports
        self._config = config
        self._stop = stop
        self._logger = logger
        self._downstream_alive: KeepGoing = downstream_alive or _always_true
        self._thread: threading.Thread | None = None
        self._source_closed = False
        self._sentinel_deadline = float("inf")
        self._delivered = 0
        self._dropped = 0
        self._not_delivered = 0

    @property
    def session_id(self) -> str:
        """Возвращает идентификатор сессии читателя."""
        return self._session_id

    @property
    def frames_not_delivered(self) -> int:
        """Возвращает число кадров, не переданных в Q1 из-за остановки.

        Нужен конвейеру для отчёта об останове: поток-читатель отчитывается в
        ящик отчётов до маркера конца, но остановка по таймауту может наступить
        раньше, чем рабочий успеет этот отчёт прочитать. Без прямого счётчика
        брошенные при остановке кадры остались бы только в журнале.
        """
        return self._not_delivered

    def start(self) -> None:
        """Запускает поток-читатель.

        Raises:
            RuntimeError: читатель уже запускали — поток ``Thread`` не
                перезапускается, а второй читатель той же сессии означал бы
                двойное чтение источника.
        """
        if self._thread is not None:
            raise RuntimeError(f"Читатель сессии {self._session_id} уже запущен")
        thread = threading.Thread(
            target=self._run,
            name=f"cta-reader-{self._session_id}",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def is_running(self) -> bool:
        """Проверяет, работает ли поток-читатель.

        Returns:
            ``True``, если поток запущен и ещё не завершён.
        """
        return self._thread is not None and self._thread.is_alive()

    def wait_done(self, timeout_s: float | None = None) -> bool:
        """Ждёт завершения потока-читателя.

        Ожидание нужно для детерминированных тестов и для протокола остановки;
        без запуска читателя завершение считается наступившим.

        Args:
            timeout_s: максимальное ожидание; ``None`` — сколько потребуется.

        Returns:
            ``True``, если читатель завершён (или не запускался).
        """
        thread = self._thread
        if thread is None:
            return True
        thread.join(timeout_s)
        return not thread.is_alive()

    def _run(self) -> None:
        """Тело потока: цикл чтения, затем защищённый финал.

        Любое неучтённое исключение портит только эту сессию: оно переводит её
        в отказ, а финал (закрытие источника, отчёт, маркер конца) выполняется
        в любом случае — иначе рабочий поток остался бы ждать маркер вечно.
        """
        try:
            cause, detail = self._read_loop()
        except Exception as exc:
            # Поток не имеет права умереть молча: без финала рабочий ждал бы маркер конца вечно.
            self._logger.error(
                "Читатель завершился непредвиденной ошибкой",
                session=self._session_id,
                error=str(exc),
            )
            cause, detail = StopCause.SOURCE_FAILED, str(exc)
        self._finish(cause, detail)

    def _read_loop(self) -> tuple[StopCause, str | None]:
        """Читает батчи до конца источника, отмены или отказа.

        Короткая (в том числе пустая) партия при ``eof=False`` — это штатный
        таймаут live-чтения, а не ошибка: цикл просто повторяет вызов.

        Returns:
            Пару «причина завершения, подробности».
        """
        timeout_s = self._config.read_timeout_ms / _MS_PER_SECOND
        drop_on_full = self._source.capabilities().kind is not SourceKind.FILE
        while True:
            if not self._may_read():
                return self._stop_reason()
            try:
                batch = self._source.read_batch(self._config.read_batch_frames, timeout_s)
            except CaptureError as exc:
                self._logger.error(
                    "Источник кадров отказал",
                    session=self._session_id,
                    error=str(exc),
                )
                return StopCause.SOURCE_FAILED, str(exc)
            if not batch.frames:
                if batch.eof:
                    return StopCause.SOURCE_EXHAUSTED, None
                continue
            self._accumulate(
                deliver_batch(
                    batch.frames,
                    self._frames,
                    timeout_s=timeout_s,
                    drop_on_full=drop_on_full,
                    keep_going=self._may_read,
                )
            )
            if self._not_delivered:
                return self._stop_reason()
            if batch.eof:
                return StopCause.SOURCE_EXHAUSTED, None

    def _accumulate(self, outcome: DeliveryOutcome) -> None:
        """Складывает исход батча в накопительные счётчики читателя.

        Args:
            outcome: разбор батча по исходам доставки.
        """
        self._delivered += outcome.accepted
        self._dropped += outcome.dropped
        self._not_delivered += outcome.abandoned

    def _may_read(self) -> bool:
        """Проверяет, можно ли читать и доставлять дальше.

        Остановка по флагу и гибель рабочего потока запрещают и чтение, и
        доставку: висящий в полной Q1 читатель — это и есть deadlock, которого
        план требует избежать (постановка §4).

        Returns:
            ``True``, если чтение продолжается.
        """
        return not self._stop.stopped() and self._downstream_alive()

    def _stop_reason(self) -> tuple[StopCause, str | None]:
        """Возвращает зафиксированную причину отмены либо отказ по умолчанию.

        Returns:
            Пару «причина, подробности».
        """
        reason = self._stop.reason()
        if reason is not None:
            return reason
        return StopCause.CANCELLED, None

    def _finish(self, cause: StopCause, detail: str | None) -> None:
        """Закрывает источник, публикует отчёт и сообщает Q1 о конце.

        Порядок жёсткий (план §13.6 шаг 2): отчёт публикуется строго до маркера
        конца, иначе рабочий, увидев маркер, мог бы собрать финальный снимок без
        счётчиков читателя.

        Args:
            cause: причина завершения цикла чтения.
            detail: русские подробности причины либо ``None``.
        """
        stats = self._source.statistics()
        self._close_source()
        report = ReaderReport(
            frames_delivered=self._delivered,
            frames_dropped_queue=self._dropped,
            frames_not_delivered=self._not_delivered,
            frames_received=stats.frames_received,
            frames_dropped_driver=stats.frames_dropped_driver,
            cause=cause,
            detail=detail,
        )
        try:
            publish_report(self._reports, report)
        finally:
            self._announce_end()
        self._logger.info(
            "Читатель завершён",
            session=self._session_id,
            cause=cause.value,
            delivered=self._delivered,
            dropped_queue=self._dropped,
            not_delivered=self._not_delivered,
        )

    def _close_source(self) -> None:
        """Закрывает источник ровно один раз; отказ только протоколируется.

        Порт декларирует идемпотентность ``close``, но повторный вызов из
        конвейера всё равно исключён флагом: закрытие — внешний видимый эффект.
        Отказ закрытия не превращает успешно прочитанную сессию в отказ — он
        фиксируется в журнале, потому что данные уже учтены.
        """
        if self._source_closed:
            return
        self._source_closed = True
        try:
            self._source.close()
        except CaptureError as exc:
            self._logger.warning(
                "Источник закрылся с ошибкой",
                session=self._session_id,
                error=str(exc),
            )

    def _announce_end(self) -> None:
        """Ставит маркер конца в Q1, пока жив рабочий поток.

        Маркер ставится и при отмене: рабочий обязан увидеть конец,-drain'ить
        Q1 и корректно завершиться. Но ожидание ограничено
        ``shutdown_timeout_ms``: мёртвому или зависшему downstream маркер
        никогда не нужен, а вечное ожидание противоречит требованию отсутствия
        deadlock. Если маркер не встал, рабочий узнаёт о завершении из флага
        отмены — это фиксируется в журнале, а не выдаётся за успех.
        """
        self._sentinel_deadline = (
            time.monotonic() + self._config.shutdown_timeout_ms / _MS_PER_SECOND
        )
        if not deliver_close(
            self._frames,
            timeout_s=self._config.read_timeout_ms / _MS_PER_SECOND,
            keep_going=self._final_pass_allowed,
        ):
            self._logger.warning(
                "Маркер конца не поставлен в очередь кадров — рабочий завершится по флагу отмены",
                session=self._session_id,
            )

    def _final_pass_allowed(self) -> bool:
        """Проверяет, есть ли смысл ждать места под маркер конца.

        Returns:
            ``True``, пока рабочий жив и бюджет ожидания не исчерпан.
        """
        return self._downstream_alive() and time.monotonic() < self._sentinel_deadline
