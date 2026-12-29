"""Карточка одного показателя (контракт §7).

Используется главной панелью для итогов сессии и разделами анализа для значений
результата. Компонент не вычисляет ничего: значение приходит строкой из
контроллера или view.
"""

from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QBoxLayout, QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget

from cybertraffic_analyzer.presentation.styles.theme import SPACING

#: Пустое значение карточки до первого анализа.
EMPTY_VALUE = "—"


class ResultCard(QFrame):
    """Панель «подпись — значение» одного показателя."""

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        """Создаёт карточку с фиксированной подписью и пустым значением.

        Args:
            title: подпись показателя.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self.setProperty("cardKind", "metric")
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["md"]), int(SPACING["sm"]), int(SPACING["md"]), int(SPACING["md"])
        )
        layout.setSpacing(int(SPACING["xs"]))

        self._title = QLabel(title, self)
        self._title.setObjectName("FieldLabel")
        self._title.setWordWrap(True)
        self._value = QLabel(EMPTY_VALUE, self)
        self._value.setObjectName("MetricValue")
        self._value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        layout.addWidget(self._title)
        layout.addWidget(self._value)

    def set_value(self, value: str) -> None:
        """Показывает значение показателя.

        Args:
            value: готовый текст значения.
        """
        self._value.setText(value)

    def set_alert(self, level: str | None) -> None:
        """Emphasize a non-zero security metric without changing its value."""
        self.setProperty("alertLevel", level or "none")
        style = self.style()
        style.unpolish(self)
        style.polish(self)

    @property
    def value_label(self) -> QLabel:
        """Return the value label for presentation pages that retain a live map."""
        return self._value

    @property
    def value(self) -> str:
        """Возвращает текущий текст значения.

        Returns:
            Показанный текст значения.
        """
        current: str = self._value.text()
        return current

    @property
    def title(self) -> str:
        """Возвращает подпись показателя.

        Returns:
            Показанный текст подписи.
        """
        current: str = self._title.text()
        return current


def render_metric_cards(layout: QBoxLayout, pairs: Sequence[tuple[str, str]]) -> list[ResultCard]:
    """Перестраивает ряд карточек по парам «подпись — значение».

    Подписи приходят из контроллера, поэтому виджет не повторяет их строки и не
    может с ними разойтись.

    Args:
        layout: раскладка, в которой лежат карточки.
        pairs: пары «подпись — значение».

    Returns:
        Созданные карточки в порядке пар.
    """
    while layout.count():
        item = layout.takeAt(0)
        if item is None:
            continue
        widget = item.widget()
        if widget is not None:
            widget.setParent(None)
            widget.deleteLater()

    cards: list[ResultCard] = []
    for title, value in pairs:
        card = ResultCard(title)
        card.set_value(value)
        layout.addWidget(card)
        cards.append(card)
    return cards
