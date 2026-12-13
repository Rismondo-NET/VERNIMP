; Unattended setup parameters, shared by setup.nsi and arguments_test.nsi.
; Detection only: /S exactly, outside quotes, sets the result to 1. Every
; parameter is parsed again, strictly, by Unattended.ps1.
!include FileFunc.nsh
!include LogicLib.nsh

!macro VernimpDetectUnattended ARGUMENTS RESULT
  StrCpy ${RESULT} 0
  ClearErrors
  ${GetOptionsS} ${ARGUMENTS} "/S" $R0
  ${IfNot} ${Errors}
  ${AndIf} $R0 == ""
    StrCpy ${RESULT} 1
  ${EndIf}
  ClearErrors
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
