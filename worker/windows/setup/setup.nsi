; NSIS is the elevated bootstrap. The native wizard receives no arbitrary
; command line arguments, only the path of this EXE, whose name says where the
; settings are, and that of vernimp-setup.json beside it. It runs the same
; policy-checked enrolment as the ZIP.
; With /S, setup is unattended: no window, no prompt, the exit code is the
; result. The raw parameters go to a file in the new protected folder and
; Unattended.ps1 parses them against a fixed list. They never reach a
; command line. The enrollment code is read only from /CODEFILE=.
Unicode true
RequestExecutionLevel admin
ManifestDPIAware true
Name "VERNIMP Windows agent ${VERSION}"
Icon "installer.ico"
OutFile "${OUTPUT}"
SilentInstall silent
; Not lzma: that module of NSIS is under the Common Public License, which does
; not go together with the AGPL.
SetCompressor /SOLID zlib
SetDateSave off
CRCCheck force
VIProductVersion "0.0.0.0"
VIAddVersionKey "ProductName" "VERNIMP Windows agent"
VIAddVersionKey "FileDescription" "VERNIMP Windows agent setup"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright 2026 the VERNIMP authors"
!include x64.nsh
!include "Arguments.nsh"

Var Arguments
Var Unattended

!macro Payload
  File "/oname=vernimp-agent.exe" "${AGENT}"
  File "../../../web/brand/icon-192.png"
  File "Wizard.ps1"
  File "Wizard.xaml"
  File "Steps.ps1"
  File "Unattended.ps1"
  File "../Install-Worker.ps1"
  File "../Bootstrap-Worker.ps1"
  File "../Windows.ps1"
  File "../RolesDirectory.ps1"
  File "../RolesRemote.ps1"
  File "../Services.ps1"
  File "../ServiceTargets.ps1"
  File "../Clock.ps1"
  File "../Wire.ps1"
  File "../State.ps1"
  File "../Agent.ps1"
  File "../TlsValidation.cs"
  File "../Secrets.cs"
  File "../HttpSys.cs"
  File "../WindowsTargets.cs"
  File "../Start-Worker.ps1"
  File "../Status-Worker.ps1"
  File "../Clear-WorkerHold.ps1"
  File "../Uninstall-Worker.ps1"
  File "../Dns.ps1"
  File "../Adcs.ps1"
!macroend

Section
  ${GetParameters} $Arguments
  !insertmacro VernimpDetectUnattended $Arguments $Unattended
  ${If} $Unattended == 0
  ${AndIf} $Arguments != ""
    MessageBox MB_ICONSTOP "Run VERNIMP setup without options to open the wizard. For unattended setup, add /S and the options in the Windows agent guide."
    SetErrorLevel 10
    Quit
  ${EndIf}
  ${IfNot} ${IsNativeAMD64}
    ${If} $Unattended == 1
      SetErrorLevel 11
      Quit
    ${EndIf}
    MessageBox MB_ICONSTOP "VERNIMP Windows agent setup requires x64 Windows."
    SetErrorLevel 1
    Quit
  ${EndIf}
  ; Ignore /D and the caller's temp folder. Atomically create a new private
  ; directory. Refuse an existing name, including a reparse point.
  System::Call 'ole32::CoCreateGuid(g .r0) i.r1'
  StrCmp $1 0 0 cannotStage
  StrCpy $INSTDIR "$PROGRAMFILES64\VERNIMP Setup $0"
  System::Call 'advapi32::ConvertStringSecurityDescriptorToSecurityDescriptorW(w "O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", i 1, *p .r1, p 0) i.r0'
  StrCmp $0 0 cannotStage
  ; SECURITY_ATTRIBUTES for the 32-bit NSIS bootstrap.
  System::Call '*(i 12, p r1, i 0) p.r2'
  StrCmp $2 0 cannotStage
  System::Call 'kernel32::CreateDirectoryW(w "$INSTDIR", p r2) i.r0'
  System::Free $2
  System::Call 'kernel32::LocalFree(p r1)'
  StrCmp $0 0 cannotStage
  ClearErrors
  SetOutPath "$INSTDIR"
  IfErrors failed
  !insertmacro Payload
  IfErrors failed
  ; Forward only these two paths, never caller arguments. Read-SetupName in Steps.ps1
  ; reads the name of this EXE. The content of the file is untrusted data.
  StrCpy $R1 ' -Program "$EXEPATH"'
  IfFileExists "$EXEDIR\vernimp-setup.json" 0 +2
  StrCpy $R1 '$R1 -SetupFile "$EXEDIR\vernimp-setup.json"'
  StrCmp $Unattended 1 unattended
  ; Start the WPF host without allocating a console. The wizard owns the UI.
  nsExec::Exec '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -STA -File "$INSTDIR\Wizard.ps1"$R1'
  Pop $0
  StrCmp $0 "error" failed
  StrCmp $0 "timeout" failed
  ; The wizard handles its own errors (2) and cancellation (1602).
  StrCmp $0 0 cleanup
  StrCmp $0 2 cleanup
  StrCmp $0 1602 cleanup
failed:
  StrCmp $Unattended 1 +2
  MessageBox MB_ICONSTOP "Setup could not start or was interrupted. Check Windows PowerShell 5.1 script policy and .NET Framework 4.8. Check Agents before trying again."
  StrCpy $0 1
  Goto cleanup
unattended:
  ; The parameters as data in the new protected folder, UTF-16LE.
  !insertmacro VernimpWriteArguments $Arguments "$INSTDIR\arguments.txt"
  IfErrors failed
  ; nsExec starts PowerShell without a console window and returns its exit code.
  nsExec::Exec '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -File "$INSTDIR\Unattended.ps1" -ArgumentFile "$INSTDIR\arguments.txt"$R1'
  Pop $0
  StrCmp $0 "error" failed
  StrCmp $0 "timeout" failed
cleanup:
  SetOutPath "$WINDIR"
  ; Only files in the newly created private directory, never a subtree.
  Delete "$INSTDIR\*.*"
  RMDir "$INSTDIR"
  SetErrorLevel $0
  Quit
cannotStage:
  StrCmp $Unattended 1 +2
  MessageBox MB_ICONSTOP "Could not create a protected setup folder in Program Files."
  SetErrorLevel 1
SectionEnd
