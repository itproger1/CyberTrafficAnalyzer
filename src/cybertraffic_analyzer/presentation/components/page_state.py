"""Immutable states shared by M13 query-backed pages."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Generic, TypeVar, cast

_T = TypeVar("_T")


class PageStatus(StrEnum):
    """States a query-backed page can expose."""

    LOADING = "loading"
    READY = "ready"
    EMPTY = "empty"
    ERROR = "error"
    STALE = "stale"


@dataclass(frozen=True, slots=True)
class PageState(Generic[_T]):
    """Immutable page state; value is never mutated by the component."""

    status: PageStatus
    value: _T | None = None
    error_message: str = ""
    generation: int = 0

    def __post_init__(self) -> None:
        """Validate the state contract."""
        if self.generation < 0:
            raise ValueError("Поколение состояния страницы не может быть отрицательным")
        if self.status is PageStatus.ERROR and not self.error_message:
            raise ValueError("Состояние ошибки страницы обязано содержать сообщение")
        if self.status in (PageStatus.READY, PageStatus.STALE) and self.value is None:
            raise ValueError("Готовое или устаревшее состояние обязано содержать данные")

    @classmethod
    def loading(cls, generation: int = 0) -> PageState[_T]:
        """Create a loading state."""
        return cls(PageStatus.LOADING, generation=generation)

    @classmethod
    def ready(cls, value: _T, generation: int = 0) -> PageState[_T]:
        """Create a successful state with a non-empty value."""
        return cls(PageStatus.READY, value=value, generation=generation)

    @classmethod
    def empty(cls, generation: int = 0) -> PageState[_T]:
        """Create a successful empty-page state."""
        return cls(PageStatus.EMPTY, value=cast(_T, ()), generation=generation)

    @classmethod
    def error(cls, message: str, generation: int = 0) -> PageState[_T]:
        """Create an error state with a user-facing message."""
        if not message:
            raise ValueError("Сообщение ошибки страницы не может быть пустым")
        return cls(PageStatus.ERROR, error_message=message, generation=generation)

    @classmethod
    def stale(
        cls,
        value: _T,
        generation: int = 0,
        *,
        error_message: str = "",
    ) -> PageState[_T]:
        """Create a stale state retaining the last valid value."""
        return cls(
            PageStatus.STALE,
            value=value,
            error_message=error_message,
            generation=generation,
        )

    def as_empty(self, generation: int | None = None) -> PageState[_T]:
        """Return an empty state while preserving the generic type contract."""
        return PageState.empty(self.generation if generation is None else generation)
