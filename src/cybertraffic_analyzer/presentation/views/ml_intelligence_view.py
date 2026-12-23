"""Панель ML-детектора в «Лаборатории алгоритмов» (МЛ-движок, §9 ТЗ).

Показывает только настоящие данные: статус загрузки модели, режим и порог,
происхождение датасета и меток, метрики тестового сплита, важность
признаков и задержки. Метрик нет — честно показывается «Не оценено»;
модель без боевой разметки помечается «Экспериментальная». Отдельного
демо-экрана нет: панель — шестая вкладка лаборатории.

Источник один — ``QueryMlModelStatusUseCase``; файловый ввод-вывод и
scikit-learn в presentation не появляются.
"""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFormLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from cybertraffic_analyzer.application.dto.ml_dto import MlModelStatus
from cybertraffic_analyzer.application.use_cases.query_ml_model_status import (
    QueryMlModelStatusUseCase,
)
from cybertraffic_analyzer.presentation.styles.theme import SPACING, font_size

_TITLE = "ML-детектор (Random Forest)"
_DESCRIPTION = (
    "Состояние модели, настоящие метрики обучения и задержки предсказания. "
    "Метрики получены на тестовом сплите; без боевой разметки модель остаётся "
    "экспериментальной."
)
_NOT_ASSESSED = "Не оценено"
_NO_SOURCE = "Статус модели недоступен: сценарий не подключён"
_LOAD_FAILED = "Не загружена — детектирование идёт правилами"
_LOAD_OK = "Загружена"
_METRIC_DECIMALS = 4
_IMPORTANCE_DECIMALS = 3


def _metric(value: float | None) -> str:
    """Форматирует метрику; отсутствующая остаётся «Не оценено»."""
    if value is None:
        return _NOT_ASSESSED
    return f"{value:.{_METRIC_DECIMALS}f}"


def _unit(value: float | None, suffix: str) -> str:
    """Форматирует величину с единицей; отсутствующая — «Не оценено»."""
    if value is None:
        return _NOT_ASSESSED
    return f"{value:.{_IMPORTANCE_DECIMALS}f} {suffix}"


def _dataset_text(status: MlModelStatus) -> str:
    """Собирает строку источника датасета или «Не оценено»."""
    if status.n_samples is None:
        return _NOT_ASSESSED
    real = status.real_sessions if status.real_sessions is not None else 0
    synthetic = status.synthetic_sessions if status.synthetic_sessions is not None else 0
    return f"{real} реальных сессий + {synthetic} синтетических, {status.n_samples} образцов"


def _provenance_text(status: MlModelStatus) -> str:
    """Собирает происхождение меток: заметку и распределение по меткам."""
    parts = [status.label_provenance_note] if status.label_provenance_note else []
    if status.label_counts:
        counts = ", ".join(f"{name}: {count}" for name, count in status.label_counts)
        parts.append(f"Распределение меток — {counts}")
    return " ".join(parts) if parts else _NOT_ASSESSED


def _matrix_text(status: MlModelStatus) -> str:
    """Собирает матрицу ошибок построчно или «Не оценено»."""
    if not status.confusion_matrix:
        return _NOT_ASSESSED
    rows = ["[" + ", ".join(str(cell) for cell in row) + "]" for row in status.confusion_matrix]
    return " / ".join(rows)


def _importance_text(status: MlModelStatus) -> str:
    """Собирает важность признаков по убыванию или «Не оценено»."""
    if not status.feature_importances:
        return _NOT_ASSESSED
    ordered = sorted(status.feature_importances, key=lambda pair: pair[1], reverse=True)
    return "\n".join(f"{name} {value:.{_IMPORTANCE_DECIMALS}f}" for name, value in ordered)


class MlIntelligenceView(QWidget):
    """Вкладка статуса ML-детектора с настоящими метриками обучения."""

    def __init__(
        self,
        status_query: QueryMlModelStatusUseCase | None = None,
        parent: QWidget | None = None,
    ) -> None:
        """Создаёт панель и заполняет её текущим статусом модели.

        Args:
            status_query: use case статуса модели; ``None`` — сценарий не
                подключён и панель честно это показывает.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._status_query = status_query

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(int(SPACING["xl"]))

        header = QWidget(self)
        box = QVBoxLayout(header)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(int(SPACING["xs"]))
        title = QLabel(_TITLE, header)
        title.setObjectName("SectionTitle")
        title.setStyleSheet(f"font-size: {font_size('size_xl')};")
        description = QLabel(_DESCRIPTION, header)
        description.setObjectName("MutedText")
        description.setWordWrap(True)
        box.addWidget(title)
        box.addWidget(description)
        layout.addWidget(header)

        body = QWidget(self)
        self._form = QFormLayout(body)
        self._form.setContentsMargins(0, 0, 0, 0)
        self._algorithm = self._add_row("Алгоритм")
        self._version = self._add_row("Версия модели")
        self._load_state = self._add_row("Статус загрузки")
        self._mode = self._add_row("Режим детектирования")
        self._experimental = self._add_row("Квалификация модели")
        self._features = self._add_row("Признаки")
        self._dataset = self._add_row("Источник датасета")
        self._provenance = self._add_row("Происхождение меток", wrap=True)
        self._precision = self._add_row("Precision (weighted)")
        self._recall = self._add_row("Recall (weighted)")
        self._f1_macro = self._add_row("F1 Macro")
        self._f1_weighted = self._add_row("F1 Weighted")
        self._matrix = self._add_row("Confusion Matrix", wrap=True)
        self._importances = self._add_row("Feature Importance", wrap=True)
        self._training = self._add_row("Training Time")
        self._inference = self._add_row("Inference Time")

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setWidget(body)
        layout.addWidget(scroll)
        layout.addStretch(1)

        self.refresh()

    def _add_row(self, caption: str, *, wrap: bool = False) -> QLabel:
        """Добавляет строку формы и возвращает её значение."""
        value = QLabel("—", self)
        value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if wrap:
            value.setWordWrap(True)
        self._form.addRow(caption, value)
        return value

    def refresh(self) -> None:
        """Перечитывает статус модели и обновляет все поля панели."""
        if self._status_query is None:
            self._show_unavailable(_NO_SOURCE)
            return
        try:
            status = self._status_query.execute()
        except Exception as error:
            self._show_unavailable(f"Статус модели недоступен: {error}")
            return
        self._render(status)

    def _show_unavailable(self, message: str) -> None:
        """Заполняет панель одним честным сообщением."""
        for field in (
            self._algorithm,
            self._version,
            self._load_state,
            self._mode,
            self._experimental,
            self._features,
            self._dataset,
            self._provenance,
            self._precision,
            self._recall,
            self._f1_macro,
            self._f1_weighted,
            self._matrix,
            self._importances,
            self._training,
            self._inference,
        ):
            field.setText(_NOT_ASSESSED)
        self._load_state.setText(message)

    def _render(self, status: MlModelStatus) -> None:
        """Отображает настоящие значения статуса модели."""
        self._algorithm.setText(status.algorithm or _NOT_ASSESSED)
        self._version.setText(status.model_version or _NOT_ASSESSED)
        self._load_state.setText(_LOAD_OK if status.loaded else _LOAD_FAILED)
        self._mode.setText(f"{status.detection_mode}, порог {status.threshold_percent}%")
        if not status.metadata_found:
            self._experimental.setText("Неизвестно: журнал метаданных отсутствует")
        else:
            self._experimental.setText(
                "Экспериментальная" if status.experimental else "Не экспериментальная"
            )
        if status.n_features:
            names = ", ".join(status.feature_names) if status.feature_names else ""
            self._features.setText(f"{status.n_features}" + (f": {names}" if names else ""))
        else:
            self._features.setText(_NOT_ASSESSED)
        self._dataset.setText(_dataset_text(status))
        self._provenance.setText(_provenance_text(status))
        self._precision.setText(_metric(status.precision))
        self._recall.setText(_metric(status.recall))
        self._f1_macro.setText(_metric(status.f1_macro))
        self._f1_weighted.setText(_metric(status.f1_weighted))
        self._matrix.setText(_matrix_text(status))
        self._importances.setText(_importance_text(status))
        self._training.setText(_unit(status.training_seconds, "с"))
        self._inference.setText(_unit(status.inference_ms_per_sample, "мс/образец"))
