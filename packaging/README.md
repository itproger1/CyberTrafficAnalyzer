# Windows packaging

The supported Windows distribution is an **onedir PyInstaller build** followed
by an Inno Setup installer.

From the repository root on a Windows x64 machine:

```powershell
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean packaging\cybertraffic_analyzer.spec
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" packaging\installer.iss
Get-FileHash release\CyberTrafficAnalyzer-Setup-1.0.0.exe -Algorithm SHA256
```

The built executable also accepts `--smoke-test <capture-path>` for the release
pipeline. This imports one PCAP/PCAPNG through the real composition root and
returns a non-zero exit code if persistence is not confirmed; it is not needed
for normal users.

The frozen application writes its database, lock file, exports and log file to
`%LOCALAPPDATA%\CyberTraffic Analyzer` unless an explicit `CTA_*` environment
override is supplied. No repository data or local database is bundled.

Live capture is intentionally not claimed as available on a clean Windows
machine. It requires Npcap with `wpcap.dll`, and the application reports the
driver/permission state in Settings. PCAP/PCAPNG file import is independent of
Npcap.
