Unicode True
RequestExecutionLevel admin
ManifestDPIAware True
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"
Name "WinDSCP"
OutFile "..\dist\windscp-${VERSION}-${ARCH}-Setup.exe"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "WinDSCP"
VIAddVersionKey "FileDescription" "WinDSCP Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "WinDSCP contributors"
ShowInstDetails show
Page instfiles

Var Action
Var LegacyBundle
Var LogPath
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall"

Function .onInit
    ${IfNot} ${IsNativeAMD64}
        MessageBox MB_ICONSTOP|MB_OK "WinDSCP requires x64 Windows." /SD IDOK
        SetErrorLevel 1633
        Quit
    ${EndIf}
    SetShellVarContext all
    SetRegView 64
    StrCpy $Action "/i"
    StrCpy $LogPath "$TEMP\WinDSCP-${VERSION}.log"
    ${GetParameters} $0
    ${GetOptions} $0 "/quiet" $1
    ${IfNot} ${Errors}
        SetSilent silent
    ${EndIf}
    ${GetOptions} $0 "/uninstall" $1
    ${IfNot} ${Errors}
        StrCpy $Action "/x"
    ${EndIf}
    ${GetOptions} $0 "/log " $1
    ${IfNot} ${Errors}
        StrCpy $LogPath "$1"
    ${EndIf}
    IfSilent ready
    MessageBox MB_ICONQUESTION|MB_OKCANCEL "Continue with WinDSCP ${VERSION} setup for all users?" IDOK ready
    SetErrorLevel 1602
    Quit
    ready:
FunctionEnd

; Previous releases registered a separate Burn bundle. Only retire its
; machine-wide registration after a successful MSI major upgrade.
Function FindLegacyBundle
    StrCpy $LegacyBundle ""
    StrCpy $0 0
    loop:
        EnumRegKey $1 HKLM "${ARP}" $0
        StrCmp $1 "" done
        IntOp $0 $0 + 1
        ReadRegStr $2 HKLM "${ARP}\$1" "DisplayName"
        StrCmp $2 "windscp" 0 loop
        ReadRegStr $2 HKLM "${ARP}\$1" "Publisher"
        StrCmp $2 "windscp" 0 loop
        ReadRegStr $2 HKLM "${ARP}\$1" "DisplayVersion"
        ReadRegStr $3 HKLM "${ARP}\$1" "BundleCachePath"
        StrCmp $3 "$APPDATA\Package Cache\$1\windscp-$2-x64-Setup.exe" 0 loop
        IfFileExists "$3" 0 loop
        StrCpy $LegacyBundle "$3"
    done:
FunctionEnd

Section
    ; Windows Installer owns service registration, PATH, rollback and uninstall.
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File /oname=WinDSCP.msi "..\target\installer\WinDSCP.msi"
    ${If} $Action == "/i"
        Call FindLegacyBundle
        DetailPrint "Installing WinDSCP and its Windows service..."
    ${Else}
        DetailPrint "Uninstalling WinDSCP..."
    ${EndIf}
    ClearErrors
    ExecWait '"$SYSDIR\msiexec.exe" $Action "$PLUGINSDIR\WinDSCP.msi" /qn /norestart /L*v "$LogPath"' $0
    ${If} ${Errors}
        StrCpy $0 1603
    ${EndIf}
    ${If} $0 != 0
    ${AndIf} $0 != 3010
        SetErrorLevel $0
        MessageBox MB_ICONSTOP|MB_OK "Windows Installer error $0. See $LogPath" /SD IDOK
        Abort
    ${EndIf}
    SetErrorLevel $0
    ${If} $LegacyBundle != ""
        ClearErrors
        ExecWait '"$LegacyBundle" /uninstall /quiet /norestart' $1
        ${If} ${Errors}
        ${OrIf} $1 != 0
            DetailPrint "Could not remove the previous bundle registration."
            SetErrorLevel 1603
            Abort
        ${EndIf}
    ${EndIf}
SectionEnd
