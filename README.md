# CyberTraffic Analyzer

Version 1.2.0 — see [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md).

CyberTraffic Analyzer is a Windows desktop application for local network-traffic
analysis. It imports PCAP/PCAPNG files, can use Scapy/Npcap for optional live
capture, persists analysis facts in SQLite, and presents flows, protocols,
analytics and security-rule results in a PySide6 interface.

It is an educational and engineering analysis tool, not a replacement for an
enterprise IDS/IPS, packet broker, SIEM or incident-response platform. It does
not require a server, cloud account or application API token.

## Capabilities

- PCAP and PCAPNG import with file metadata and SHA-256 verification.
- Flow, protocol, packet and byte projections backed by SQLite.
- Analytics, threat-detection rules and security-incident review.
- Optional live capture through Scapy on Windows with truthful Npcap and
  permission diagnostics.
- CSV/JSON export and bounded pipeline shutdown with explicit persistence state.
- An isolated Algorithm Laboratory for array, matrix and Unicode-string analysis.
- Russian-localized dark desktop UI with explicit unavailable, empty and error
  states.

## Windows installation

Download the latest installer from [GitHub Releases](../../releases), verify the
`SHA256SUMS.txt` file, and run `CyberTrafficAnalyzer-Setup-<version>.exe`.
Python is not required: the installer contains the Python runtime, PySide6,
Scapy and the application distribution.

Supported targets:

- Windows 10 x64
- Windows 11 x64

The installed application stores its SQLite database, lock file, logs and
exports under `%LOCALAPPDATA%\\CyberTraffic Analyzer`. Uninstalling the program
does not silently remove that user data.

See [the Windows installation guide](docs/INSTALL_WINDOWS.md) for details.

## PCAP import and live capture

PCAP/PCAPNG import works without Npcap. Select a capture file in **PCAP
Analyzer** and wait for the persistence-confirmed completion state.

Live capture is optional and is not bundled with the installer. Windows live
capture requires [Npcap](https://npcap.com) with `wpcap.dll`; the application
reports when the driver or required permissions are unavailable. Do not assume
that live capture is available on a clean Windows machine until Npcap has been
installed and verified in **Settings**.

## Development setup

Requirements: Python 3.11+, Windows or Linux, and a working graphical
subsystem for interactive GUI runs.

```powershell
python -m venv .venv
.venv\\Scripts\\python.exe -m pip install -r requirements.txt
.venv\\Scripts\\python.exe -m pip install pytest-cov ruff mypy PyInstaller
.venv\\Scripts\\python.exe run.py
```

Run quality gates from the repository root:

```powershell
.venv\\Scripts\\python.exe -m pytest -q --cov=cybertraffic_analyzer
.venv\\Scripts\\python.exe -m ruff check src tests scripts packaging
.venv\\Scripts\\python.exe -m ruff format --check src tests scripts packaging
.venv\\Scripts\\python.exe -m mypy --cache-dir .mypy_ci_cache src
```

## Windows build

The release build is an onedir PyInstaller distribution followed by an Inno
Setup installer:

```powershell
.venv\\Scripts\\python.exe -m PyInstaller --noconfirm --clean packaging\\cybertraffic_analyzer.spec
& "C:\\Program Files\\Inno Setup 7\\ISCC.exe" packaging\\installer.iss
```

The frozen executable has a bounded packaging smoke test for maintainers:

```powershell
dist\\CyberTrafficAnalyzer\\CyberTrafficAnalyzer.exe \`
  --smoke-test data\\samples\\protocols\\pcapng-example.pcapng
```

The smoke test imports a real capture through the composition root and returns
non-zero if persistence is not confirmed. It is not needed for normal users.

GitHub Actions runs tests, Ruff, strict Mypy, the PyInstaller build, the smoke
test, checksum generation and release publication for version tags.

## Architecture

The project follows Clean Architecture and Ports & Adapters:

```text
presentation ──► application ◄── infrastructure
                    ▲
                    │
                  domain        bootstrap = composition root
```

- `domain`: immutable entities and pure rules.
- `application`: use cases, DTOs, ports and the bounded processing pipeline.
- `infrastructure`: SQLite, Scapy/Npcap adapters, logging and exporters.
- `presentation`: PySide6 shell, views, controllers and theme.
- `bootstrap`: dependency composition and lifecycle ownership.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/PROCESSING_PIPELINE.md](docs/PROCESSING_PIPELINE.md) and
[docs/ALGORITHMS.md](docs/ALGORITHMS.md).

## Privacy and security

Packet captures can contain IP addresses, hostnames and payloads. Import only
traffic that you are authorized to process. Local databases, logs, exports,
lock files, caches and virtual environments are excluded from publication by
`.gitignore`; no local database is included in the Windows distribution.

Read [docs/SECURITY.md](docs/SECURITY.md) before sharing captures or filing an
issue.

## License

CyberTraffic Analyzer is released under the [MIT License](LICENSE). The license
choice is consistent with the project metadata (`SPDX: MIT`) and the canonical
OSI MIT text.
