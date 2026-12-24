; Unattended setup parameters, shared by setup.nsi and arguments_test.nsi.
; Detection only: /S as a word of its own, outside quotes, sets the result to 1.
; Every parameter is parsed again, strictly, by Unattended.ps1. GetOptions would
; take /SERVER for /S.
!include FileFunc.nsh
!include LogicLib.nsh

!macro VernimpDetectUnattended ARGUMENTS RESULT
  StrCpy ${RESULT} 0
  StrCpy $R1 -1 ; the place
  StrCpy $R2 0  ; inside quotes
  ${Do}
    IntOp $R1 $R1 + 1
    StrCpy $R0 " ${ARGUMENTS} " 4 $R1
    StrCpy $R3 $R0 1
    ${If} $R3 == '"'
      IntOp $R2 $R2 ^ 1
    ${EndIf}
    ${If} $R2 == 0
    ${AndIf} $R0 S== " /S "
      StrCpy ${RESULT} 1
    ${EndIf}
  ${LoopUntil} $R0 == ""
!macroend

; Writes the raw parameters as UTF-16LE data. Leaves the error flag set on
; failure. IfErrors clears the flag it tests, so it is set again explicitly.
!macro VernimpWriteArguments ARGUMENTS PATH
  ClearErrors
  FileOpen $R0 "${PATH}" w
  IfErrors 0 +3
  SetErrors
  Goto +3
  FileWriteUTF16LE $R0 ${ARGUMENTS}
  FileClose $R0
!macroend
