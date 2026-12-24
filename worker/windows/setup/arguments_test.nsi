; Test harness for Arguments.nsh, run without elevation and without the
; installer payload. It writes the parameters it received to out\arguments.txt
; beside itself, and exits 1 for unattended, 0 for the wizard path or 2 when the
; file cannot be written (make out\arguments.txt a directory to test it). Build it
; with the same makensis as setup.nsi (-DOUTPUT=<exe>) and feed out\arguments.txt
; to Unattended.ps1's Read-SetupArgumentFile and ConvertFrom-SetupArguments.
Unicode true
RequestExecutionLevel user
SilentInstall silent
CRCCheck force
OutFile "${OUTPUT}"
!include "Arguments.nsh"

Var Arguments
Var Unattended

Section
  ${GetParameters} $Arguments
  !insertmacro VernimpDetectUnattended $Arguments $Unattended
  CreateDirectory "$EXEDIR\out"
  !insertmacro VernimpWriteArguments $Arguments "$EXEDIR\out\arguments.txt"
  IfErrors 0 +3
  SetErrorLevel 2
  Quit
  SetErrorLevel $Unattended
SectionEnd
