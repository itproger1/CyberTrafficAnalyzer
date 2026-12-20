# Windows installation

## Supported systems

- Windows 10 x64
- Windows 11 x64

The installer contains the Python runtime, PySide6, Scapy and the application
code. Python is not required on the target machine.

## Install

1. Download `CyberTrafficAnalyzer-Setup-1.0.0.exe` from the GitHub Release.
2. Verify its SHA-256 checksum against `SHA256SUMS.txt`.
3. Run the installer and choose whether to create a desktop shortcut.
4. Start **CyberTraffic Analyzer** from the Start Menu or desktop.

The application stores user data under:

```text
%LOCALAPPDATA%\CyberTraffic Analyzer
```

That directory contains the SQLite database, application lock, exports and log
file. It is outside the installation directory, so uninstalling the program
does not silently remove user data.

## PCAP/PCAPNG import

Use PCAP Analyzer to select a `.pcap`, `.cap` or `.pcapng` file. File import
does not require Npcap.

## Live capture

Live capture on Windows requires a separately installed Npcap driver providing
`wpcap.dll`. The application does not bundle or silently install Npcap. Install
Npcap from [npcap.com](https://npcap.com), restart the application, and review
the driver and interface diagnostics in Settings. Capture permissions depend on
the Npcap configuration and the Windows account.

## Uninstall and upgrades

Use **Apps & features** or the generated uninstaller. The install directory is
removed; `%LOCALAPPDATA%\CyberTraffic Analyzer` is preserved so upgrades and
uninstalls do not delete analysis history or exports automatically.
