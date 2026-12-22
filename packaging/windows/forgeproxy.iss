#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif

[Setup]
AppId={{9B7E3C62-8A4D-4F1B-9C5E-2D7A6F8E1B40}
AppName=ForgeProxy
AppVersion={#AppVersion}
AppPublisher=ForgeProxy Contributors
DefaultDirName={autopf}\ForgeProxy
DefaultGroupName=ForgeProxy
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=forgeproxy-windows-x86_64-setup
SetupIconFile=forgeproxy.ico
UninstallDisplayIcon={app}\forgeproxy.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequiredOverridesAllowed=dialog
ChangesAssociations=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\..\target\release\forgeproxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\ForgeProxy\ForgeProxy"; Filename: "{app}\forgeproxy.exe"
Name: "{autodesktop}\ForgeProxy"; Filename: "{app}\forgeproxy.exe"; Tasks: desktopicon

[Registry]
; Associate .forge project files with ForgeProxy (per-user or all-users via HKA).
Root: HKA; Subkey: "Software\Classes\.forge"; ValueType: string; ValueName: ""; ValueData: "ForgeProxy.Project"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.forge"; ValueType: string; ValueName: "Content Type"; ValueData: "application/x-forgeproxy-project"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\ForgeProxy.Project"; ValueType: string; ValueName: ""; ValueData: "ForgeProxy Project"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\ForgeProxy.Project\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\forgeproxy.exe,0"
Root: HKA; Subkey: "Software\Classes\ForgeProxy.Project\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\forgeproxy.exe"" ""%1"""
Root: HKA; Subkey: "Software\Classes\Applications\forgeproxy.exe\SupportedTypes"; ValueType: string; ValueName: ".forge"; ValueData: ""; Flags: uninsdeletekey

[Run]
Filename: "{app}\forgeproxy.exe"; Description: "{cm:LaunchProgram,ForgeProxy}"; Flags: nowait postinstall skipifsilent
