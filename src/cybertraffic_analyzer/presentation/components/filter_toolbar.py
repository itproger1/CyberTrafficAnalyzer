"""Reusable presentation-only text filter toolbar."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QLineEdit, QPushButton, QWidget


@dataclass(frozen=True, slots=True)
class FilterState:
    """Immutable text-filter projection emitted by the toolbar."""

    text: str = ""


class FilterToolbar(QWidget):
    """Emit filter input without knowing a controller or query use case."""

    filter_changed = Signal(object)
    submitted = Signal(object)
    cleared = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        """Create the text field and explicit apply/clear actions."""
        super().__init__(parent)
        self._field = QLineEdit(self)
        self._field.setPlaceholderText("Фильтр")
        apply_button = QPushButton("Применить", self)
        clear_button = QPushButton("Очистить", self)

        layout = QHBoxLayout(self)
        layout.addWidget(self._field, 1)
        layout.addWidget(apply_button)
        layout.addWidget(clear_button)

        self._field.textChanged.connect(self._on_text_changed)
        apply_button.clicked.connect(self.submit)
        clear_button.clicked.connect(self.clear)

    @property
    def state(self) -> FilterState:
        """Return the current immutable filter state."""
        return FilterState(self._field.text())

    def set_text(self, text: str) -> None:
        """Set the field text without invoking application logic."""
        self._field.setText(text)

    def submit(self) -> None:
        """Emit the current state as an explicit submission."""
        self.submitted.emit(self.state)

    def clear(self) -> None:
        """Clear the field and notify listeners."""
        self._field.clear()
        self.cleared.emit()

    def _on_text_changed(self, _text: str) -> None:
        """Publish every edit as an immutable filter state."""
        self.filter_changed.emit(self.state)
