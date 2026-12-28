"""Сверка всех объявлений номера версии приложения между собой.

Номер версии объявлен в четырёх местах: источник времени выполнения,
метаданные пакета, ресурс EXE и публикуемые документы. Расхождение любого из
них — дефект релиза, поэтому оно проверяется исполняемым тестом, а не
договорённостью.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import cybertraffic_analyzer

ROOT = Path(__file__).resolve().parents[2]


def _pyproject_version() -> str:
    """Версия из метаданных пакета."""
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def _exe_resource_values() -> dict[str, str]:
    """Значения версии из ресурса EXE (``packaging/version_info.txt``)."""
    text = (ROOT / "packaging" / "version_info.txt").read_text(encoding="utf-8")
    values = dict(re.findall(r"StringStruct\('(\w+)', '([^']*)'\)", text))
    for key in ("filevers", "prodvers"):
        match = re.search(rf"{key}=\((\d+), (\d+), (\d+), \d+\)", text)
        assert match is not None, f"ресурс EXE не содержит {key}"
        values[key] = ".".join(match.groups()[:3])
    return values


def test_runtime_version_matches_package_metadata() -> None:
    """Источник времени выполнения и метаданные пакета не расходятся."""
    assert cybertraffic_analyzer.__version__ == _pyproject_version()


def test_runtime_version_matches_exe_resource() -> None:
    """Ресурс EXE показывает ту же версию, что и приложение."""
    values = _exe_resource_values()
    version = cybertraffic_analyzer.__version__
    for key in ("FileVersion", "ProductVersion", "filevers", "prodvers"):
        assert values[key] == version, key


def test_version_is_semver() -> None:
    """Формат версии остаётся сравнимым для тега и установщика."""
    assert re.fullmatch(r"\d+\.\d+\.\d+", cybertraffic_analyzer.__version__)


def test_documents_announce_the_runtime_version() -> None:
    """Публикуемые документы называют фактическую, а не прошлую версию."""
    version = cybertraffic_analyzer.__version__
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    notes = (ROOT / "docs" / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    assert f"Version {version}" in readme
    assert f"## {version} " in notes
