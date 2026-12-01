; KeeperWindows NSIS Fallback Installer Script
; Requires NSIS 3.x (Unicode) and standard built-in headers only.

Unicode True
ManifestDPIAware true

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifndef PRODUCT_NAME
  !define PRODUCT_NAME "Keeper"
!endif
!ifndef PRODUCT_PUBLISHER
  !define PRODUCT_PUBLISHER "Keeper"
!endif
!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "0.1.0"
!endif
!ifndef PRODUCT_URL
  !define PRODUCT_URL "https://github.com/NathanJMF/KeeperWindows"
!endif
!ifndef BIN_DIR
  !define BIN_DIR "..\..\target\staging\Release\bin"
!endif
!ifndef SKILL_DIR
  !define SKILL_DIR "..\..\target\staging\Release\skills"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "..\..\target\packages\KeeperSetup-Release-x64.exe"
!endif
!ifndef WFP_SERVICE_START
  ; Supported values: "auto" (delayed auto-start, default) or "demand" (manual start)
  !define WFP_SERVICE_START "auto"
!endif

!define SERVICE_NAME "KeeperWfpHelper"
!define SERVICE_DISPLAY_NAME "Keeper WFP Sandbox Helper"
!define RUNNER_SERVICE_NAME "KeeperRunner"
!define RUNNER_SERVICE_DISPLAY_NAME "Keeper Isolated MCP Runner"
!define RUNNER_SERVICE_SID "S-1-5-80-676917887-2544083614-2925613176-352222489-2823171897"
!define UNINST_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
!define INSTALL_REG_KEY "Software\Keeper\Installer"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\Keeper"
InstallDirRegKey HKLM "${INSTALL_REG_KEY}" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

Var OwnerSid
Var PathScope

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "Keeper requires 64-bit Windows 10 or Windows 11 (x64)."
    Abort
  ${EndIf}
  SetRegView 64

  ; Optional CLI parameters:
  ;   /OWNERSID=S-1-5-21-...
  ;   /PATHSCOPE=machine|user
  ${GetParameters} $0
  ${GetOptions} $0 "/OWNERSID=" $OwnerSid
  ${If} $OwnerSid == ""
    ; Resolve interactive desktop/explorer user SID first (handles UAC split-admin elevation from a standard account),
    ; falling back to Win32_ComputerSystem.UserName, then current WindowsIdentity SID, then LocalService SID.
    nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$sid = $$null; try { $$expl = Get-CimInstance Win32_Process -Filter \"Name=''explorer.exe''\" -ErrorAction Stop; foreach ($$p in $$expl) { $$r = Invoke-CimMethod -InputObject $$p -MethodName GetOwnerSid -ErrorAction SilentlyContinue; if ($$r -and $$r.Sid -match ''^S-1-5-21-'') { $$sid = $$r.Sid; break } } } catch {}; if (-not $$sid) { try { $$u = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName; if ($$u) { $$s = ([System.Security.Principal.NTAccount]$$u).Translate([System.Security.Principal.SecurityIdentifier]).Value; if ($$s -match ''^S-1-5-21-'') { $$sid = $$s } } } catch {} }; if (-not $$sid) { $$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value }; [Console]::Write($$sid)"'
    Pop $1
    Pop $2
    ${If} $1 == "0"
    ${AndIf} $2 != ""
      StrCpy $OwnerSid $2
    ${Else}
      StrCpy $OwnerSid "S-1-5-19"
    ${EndIf}
  ${EndIf}

  ${GetOptions} $0 "/PATHSCOPE=" $PathScope
  ${If} $PathScope != "user"
    StrCpy $PathScope "machine"
  ${EndIf}
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

Section "Keeper Core Binaries" SecCore
  SectionIn RO
  SetShellVarContext all

  ; Gracefully stop any running Keeper processes or helper services before replacing files
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop ${SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop ${RUNNER_SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$procs = Get-Process -Name keeper -ErrorAction SilentlyContinue; if ($$procs) { $$procs | ForEach-Object { $$_.CloseMainWindow() | Out-Null }; Start-Sleep -Milliseconds 1500; Get-Process -Name keeper -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM keeper.exe /T'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM keeper-vault-worker.exe /IM keeper-html-worker.exe /IM keeper-runner.exe /IM keeper-connect.exe /IM keeper-prompt.exe'
  Pop $0

  SetOutPath "$INSTDIR"
  File "${BIN_DIR}\keeper.exe"
  File "${BIN_DIR}\keeper-vault-worker.exe"
  File "${BIN_DIR}\keeper-html-worker.exe"
  File "${BIN_DIR}\keeper-prompt.exe"
  File "${BIN_DIR}\keeper-service.exe"
  File "${BIN_DIR}\keeper-agent.exe"
  File "${BIN_DIR}\keepassxc-agent.exe"
  File "${BIN_DIR}\keeper-runner.exe"
  File "${BIN_DIR}\keeper-connect.exe"

  ; Install Keeper Windows agent skill at C:\Program Files\Keeper\skills\SKILL.md
  SetOutPath "$INSTDIR\skills"
  File "${SKILL_DIR}\SKILL.md"
  SetOutPath "$INSTDIR"

  ; Also install keeper-prompt.exe at C:\ProgramData\Keeper\bin\keeper-prompt.exe for AppContainer sandbox lookups
  SetOutPath "$COMMONAPPDATA\Keeper\bin"
  File "${BIN_DIR}\keeper-prompt.exe"
  CreateDirectory "$COMMONAPPDATA\Keeper\runner-profiles"
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "function Harden-Tree($$p, $$isRoot) { $$it = Get-Item -LiteralPath $$p -Force -ErrorAction Stop; if (($$it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 1 }; & \"$SYSDIR\takeown.exe\" /F $$p /A 2>$$null | Out-Null; & \"$SYSDIR\icacls.exe\" $$p /grant \"*S-1-5-32-544:F\" /Q 2>$$null | Out-Null; & \"$SYSDIR\icacls.exe\" $$p /reset /Q | Out-Null; if ($$LASTEXITCODE -ne 0) { exit $$LASTEXITCODE }; if ($$isRoot) { & \"$SYSDIR\icacls.exe\" $$p /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\" \"*S-1-5-32-545:(OI)(CI)RX\" \"*S-1-15-2-1:(OI)(CI)RX\" | Out-Null; if ($$LASTEXITCODE -ne 0) { exit $$LASTEXITCODE } }; & \"$SYSDIR\icacls.exe\" $$p /setowner \"*S-1-5-32-544\" /Q | Out-Null; if ($$LASTEXITCODE -ne 0) { exit $$LASTEXITCODE }; if ($$it.PSIsContainer) { Get-ChildItem -LiteralPath $$p -Force -ErrorAction Stop | ForEach-Object { if ($$isRoot -and ($$_.Name -ieq \"runner-profiles\")) { if (($$_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 1 } } else { Harden-Tree $$_.FullName $$false } } } }; $$root = \"$COMMONAPPDATA\Keeper\"; if ((Split-Path -Leaf $$root) -ine \"Keeper\") { exit 1 }; Harden-Tree $$root $$true; exit 0"'
  Pop $0
  ${If} $0 != "0"
    Abort "Failed to harden $COMMONAPPDATA\Keeper ownership and ACLs (exit code $0)."
  ${EndIf}
  SetOutPath "$INSTDIR"

  ; Register Start Menu shortcut for Keeper
  CreateDirectory "$SMPROGRAMS\Keeper"
  CreateShortcut "$SMPROGRAMS\Keeper\Keeper.lnk" "$INSTDIR\keeper.exe" "" "$INSTDIR\keeper.exe" 0 "" "" "Launch Keeper secure credential broker and vault workspace"
  CreateShortcut "$SMPROGRAMS\Keeper\Uninstall Keeper.lnk" "$INSTDIR\uninstall.exe"

  ; Register KeeperWfpHelper Windows Service (LocalSystem / SERVICE_WIN32_OWN_PROCESS)
  nsExec::ExecToLog '"$SYSDIR\sc.exe" query ${SERVICE_NAME}'
  Pop $0
  ${If} $0 == "0"
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete ${SERVICE_NAME}'
    Pop $0
    Sleep 500
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" create ${SERVICE_NAME} binPath= "\"$INSTDIR\keeper-service.exe\" --service KeeperWfpHelper --owner-sid $OwnerSid" type= own start= ${WFP_SERVICE_START} DisplayName= "${SERVICE_DISPLAY_NAME}"'
  Pop $0
  ${If} $0 != "0"
    Abort "Failed to register ${SERVICE_NAME} Windows Service (sc.exe exit code $0)."
  ${EndIf}

  ${If} ${WFP_SERVICE_START} == "auto"
    nsExec::ExecToLog '"$SYSDIR\sc.exe" config ${SERVICE_NAME} start= delayed-auto'
    Pop $0
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" description ${SERVICE_NAME} "Manages bounded dynamic Windows Filtering Platform (WFP) ALE loopback isolation rules for Keeper sandboxed networked commands."'
  Pop $0

  nsExec::ExecToLog '"$SYSDIR\sc.exe" start ${SERVICE_NAME}'
  Pop $0
  ${If} $0 != "0"
    Abort "Failed to start ${SERVICE_NAME} Windows Service (sc.exe exit code $0)."
  ${EndIf}

  ; Register KeeperRunner OS-isolated MCP Windows Service (NT SERVICE\KeeperRunner)
  nsExec::ExecToLog '"$SYSDIR\sc.exe" query ${RUNNER_SERVICE_NAME}'
  Pop $0
  ${If} $0 == "0"
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete ${RUNNER_SERVICE_NAME}'
    Pop $0
    Sleep 500
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" create ${RUNNER_SERVICE_NAME} binPath= "\"$INSTDIR\keeper-runner.exe\" --service ${RUNNER_SERVICE_NAME} --owner-sid $OwnerSid --project-profiles \"$COMMONAPPDATA\Keeper\runner-profiles\" --connection-profiles" type= own start= auto obj= "NT SERVICE\${RUNNER_SERVICE_NAME}" DisplayName= "${RUNNER_SERVICE_DISPLAY_NAME}"'
  Pop $0
  ${If} $0 != "0"
    Abort "Failed to register ${RUNNER_SERVICE_NAME} Windows Service (sc.exe exit code $0)."
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" sidtype ${RUNNER_SERVICE_NAME} unrestricted'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "function Harden-Tree($$p, $$isRoot) { $$it = Get-Item -LiteralPath $$p -Force -ErrorAction Stop; if (($$it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 1 }; & \"$SYSDIR\takeown.exe\" /F $$p /A 2>$$null | Out-Null; & \"$SYSDIR\icacls.exe\" $$p /grant \"*S-1-5-32-544:F\" /Q 2>$$null | Out-Null; & \"$SYSDIR\icacls.exe\" $$p /reset /Q | Out-Null; if ($$LASTEXITCODE -ne 0) { exit $$LASTEXITCODE }; if ($$isRoot) { & \"$SYSDIR\icacls.exe\" $$p /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\" \"*${RUNNER_SERVICE_SID}:(OI)(CI)F\" | Out-Null; if ($$LASTEXITCODE -ne 0) { exit $$LASTEXITCODE } }; & \"$SYSDIR\icacls.exe\" $$p /setowner \"*S-1-5-32-544\" /Q | Out-Null; if ($$LASTEXITCODE -ne 0) { exit $$LASTEXITCODE }; if ($$it.PSIsContainer) { Get-ChildItem -LiteralPath $$p -Force -ErrorAction Stop | ForEach-Object { Harden-Tree $$_.FullName $$false } } }; $$root = \"$COMMONAPPDATA\Keeper\runner-profiles\"; if ((Split-Path -Leaf $$root) -ine \"runner-profiles\") { exit 1 }; Harden-Tree $$root $$true; exit 0"'
  Pop $0
  ${If} $0 != "0"
    Abort "Failed to harden $COMMONAPPDATA\Keeper\runner-profiles ownership and ACLs (exit code $0)."
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description ${RUNNER_SERVICE_NAME} "OS-isolated MCP runner service storing per-profile Keeper bearer tokens under NT SERVICE\KeeperRunner."'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start ${RUNNER_SERVICE_NAME}'
  Pop $0
  ${If} $0 != "0"
    Abort "Failed to start ${RUNNER_SERVICE_NAME} Windows Service (sc.exe exit code $0)."
  ${EndIf}

  ; Add $INSTDIR to Machine or User PATH via .NET Environment API (avoids NSIS 1024-char string truncation)
  ${If} $PathScope == "user"
    nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$target = \"$INSTDIR\".TrimEnd(\"\\\"); $$cur = [Environment]::GetEnvironmentVariable(\"Path\", \"User\"); $$parts = @(); if ($$cur) { $$parts = $$cur -split \";\" | Where-Object { $$_ -and ($$_.TrimEnd(\"\\\") -ine $$target) } }; [Environment]::SetEnvironmentVariable(\"Path\", (($$parts + $$target) -join \";\"), \"User\")"'
  ${Else}
    nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$target = \"$INSTDIR\".TrimEnd(\"\\\"); $$cur = [Environment]::GetEnvironmentVariable(\"Path\", \"Machine\"); $$parts = @(); if ($$cur) { $$parts = $$cur -split \";\" | Where-Object { $$_ -and ($$_.TrimEnd(\"\\\") -ine $$target) } }; [Environment]::SetEnvironmentVariable(\"Path\", (($$parts + $$target) -join \";\"), \"Machine\")"'
  ${EndIf}
  Pop $0
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=2000

  ; Persist install metadata and Windows Add/Remove Programs uninstaller entries
  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${INSTALL_REG_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${INSTALL_REG_KEY}" "PathScope" "$PathScope"
  WriteRegStr HKLM "${INSTALL_REG_KEY}" "OwnerSid" "$OwnerSid"

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  WriteRegStr HKLM "${UNINST_REG_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKLM "${UNINST_REG_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${UNINST_REG_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${UNINST_REG_KEY}" "URLInfoAbout" "${PRODUCT_URL}"
  WriteRegStr HKLM "${UNINST_REG_KEY}" "HelpLink" "${PRODUCT_URL}"
  WriteRegStr HKLM "${UNINST_REG_KEY}" "DisplayIcon" "$INSTDIR\keeper.exe,0"
  WriteRegStr HKLM "${UNINST_REG_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_REG_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_REG_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_REG_KEY}" "EstimatedSize" $0
  WriteRegDWORD HKLM "${UNINST_REG_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_REG_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all

  ; Gracefully stop and remove Keeper Windows Services and processes
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop ${SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete ${SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop ${RUNNER_SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete ${RUNNER_SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$procs = Get-Process -Name keeper -ErrorAction SilentlyContinue; if ($$procs) { $$procs | ForEach-Object { $$_.CloseMainWindow() | Out-Null }; Start-Sleep -Milliseconds 1500; Get-Process -Name keeper -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM keeper.exe /T'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM keeper-vault-worker.exe /IM keeper-html-worker.exe /IM keeper-runner.exe /IM keeper-connect.exe /IM keeper-prompt.exe'
  Pop $0

  ; Remove $INSTDIR from both Machine and User PATH cleanly
  ReadRegStr $PathScope HKLM "${INSTALL_REG_KEY}" "PathScope"
  ${If} $PathScope == "user"
    nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$target = \"$INSTDIR\".TrimEnd(\"\\\"); $$cur = [Environment]::GetEnvironmentVariable(\"Path\", \"User\"); if ($$cur) { $$next = ($$cur -split \";\" | Where-Object { $$_ -and ($$_.TrimEnd(\"\\\") -ine $$target) }) -join \";\"; [Environment]::SetEnvironmentVariable(\"Path\", $$next, \"User\") }"'
  ${Else}
    nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$target = \"$INSTDIR\".TrimEnd(\"\\\"); $$cur = [Environment]::GetEnvironmentVariable(\"Path\", \"Machine\"); if ($$cur) { $$next = ($$cur -split \";\" | Where-Object { $$_ -and ($$_.TrimEnd(\"\\\") -ine $$target) }) -join \";\"; [Environment]::SetEnvironmentVariable(\"Path\", $$next, \"Machine\") }"'
  ${EndIf}
  Pop $0
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=2000

  ; Remove Start Menu shortcuts
  Delete "$SMPROGRAMS\Keeper\Keeper.lnk"
  Delete "$SMPROGRAMS\Keeper\Uninstall Keeper.lnk"
  RMDir "$SMPROGRAMS\Keeper"

  ; Remove installed binaries and skills
  Delete "$INSTDIR\skills\SKILL.md"
  RMDir "$INSTDIR\skills"
  Delete "$INSTDIR\keeper.exe"
  Delete "$INSTDIR\keeper-vault-worker.exe"
  Delete "$INSTDIR\keeper-html-worker.exe"
  Delete "$INSTDIR\keeper-prompt.exe"
  Delete "$INSTDIR\keeper-service.exe"
  Delete "$INSTDIR\keeper-agent.exe"
  Delete "$INSTDIR\keepassxc-agent.exe"
  Delete "$INSTDIR\keeper-runner.exe"
  Delete "$INSTDIR\keeper-connect.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; Completely remove $COMMONAPPDATA\Keeper including NT SERVICE\KeeperRunner-owned token files
  ; using reparse-safe direct .NET deletion (never Remove-Item -Recurse)
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "function Remove-TreeSafe($$p) { $$it = Get-Item -LiteralPath $$p -Force -ErrorAction SilentlyContinue; if (-not $$it) { return }; if (($$it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { try { if ($$it.PSIsContainer) { [IO.Directory]::Delete($$p, $$false) } else { [IO.File]::Delete($$p) } } catch {}; return }; & \"$SYSDIR\takeown.exe\" /F $$p /A 2>$$null | Out-Null; & \"$SYSDIR\icacls.exe\" $$p /setowner \"*S-1-5-32-544\" /Q 2>$$null | Out-Null; & \"$SYSDIR\icacls.exe\" $$p /grant \"*S-1-5-32-544:F\" /Q 2>$$null | Out-Null; if ($$it.PSIsContainer) { Get-ChildItem -LiteralPath $$p -Force -ErrorAction SilentlyContinue | ForEach-Object { Remove-TreeSafe $$_.FullName }; try { [IO.Directory]::Delete($$p, $$false) } catch {} } else { try { [IO.File]::SetAttributes($$p, [IO.FileAttributes]::Normal) } catch {}; try { [IO.File]::Delete($$p) } catch {} } }; $$pd = \"$COMMONAPPDATA\Keeper\"; if ($$pd -and ((Split-Path -Leaf $$pd) -ieq \"Keeper\") -and (Test-Path -LiteralPath $$pd)) { Remove-TreeSafe $$pd }"'
  Pop $0

  ; Remove registry keys
  DeleteRegKey HKLM "${UNINST_REG_KEY}"
  DeleteRegKey HKLM "${INSTALL_REG_KEY}"
  DeleteRegKey /ifempty HKLM "Software\Keeper"
SectionEnd
