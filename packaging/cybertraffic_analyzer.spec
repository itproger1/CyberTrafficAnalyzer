"""PyInstaller onedir build for CyberTraffic Analyzer on Windows x64."""

from pathlib import Path

PROJECT_ROOT = Path(SPECPATH).parent
SRC_ROOT = PROJECT_ROOT / "src"

analysis = Analysis(
    [str(PROJECT_ROOT / "packaging" / "windows_entrypoint.py")],
    pathex=[str(SRC_ROOT), str(PROJECT_ROOT / "packaging")],
    binaries=[],
    # PyInstaller's PySide6 hook supplies the required Qt plugins and DLLs.
    # Collecting every package data file would copy documentation and unused
    # translations into the distribution.
    datas=[],
    hiddenimports=[
        "scapy.arch.windows",
        "scapy.arch.libpcap",
        "scapy.libs.winpcapy",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter"],
    noarchive=False,
)

pyz = PYZ(analysis.pure)

executable = EXE(
    pyz,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="CyberTrafficAnalyzer",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch="x64",
    version=str(PROJECT_ROOT / "packaging" / "version_info.txt"),
    uac_admin=False,
)

coll = COLLECT(
    executable,
    analysis.binaries,
    analysis.datas,
    analysis.zipfiles,
    strip=False,
    upx=False,
    name="CyberTrafficAnalyzer",
)
