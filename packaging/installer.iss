; Inno Setup installer for CyberTraffic Analyzer.

#define MyAppName "CyberTraffic Analyzer"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "CyberTraffic Analyzer contributors"
#define MyAppExeName "CyberTrafficAnalyzer.exe"

#ifndef MyDistDir
#define MyDistDir "..\dist\CyberTrafficAnalyzer"
#endif
#ifndef MyOutputDir
#define MyOutputDir "..\release"
#endif

[Setup]
AppId={{4A11A60F-1C5A-4C12-B0CC-A77C9B54A4E7}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\CyberTraffic Analyzer
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir={#MyOutputDir}
OutputBaseFilename=CyberTrafficAnalyzer-Setup-{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
Uninstallable=yes
UninstallDisplayName={#MyAppName}

[Files]
Source: "{#MyDistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\CyberTraffic Analyzer"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\CyberTraffic Analyzer"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch CyberTraffic Analyzer"; Flags: nowait postinstall skipifsilent
