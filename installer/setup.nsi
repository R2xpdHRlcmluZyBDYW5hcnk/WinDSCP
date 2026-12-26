Unicode True
RequestExecutionLevel admin
ManifestDPIAware True
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"
!include "MUI2.nsh"
Name "WinDSCP"
OutFile "..\dist\windscp-${VERSION}-${ARCH}-Setup.exe"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "WinDSCP"
VIAddVersionKey "FileDescription" "WinDSCP Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "WinDSCP contributors"
ShowInstDetails show

Var Action
Var LegacyBundle
Var LogPath
Var WelcomeTitle
Var WelcomeText
Var FinishTitle
Var FinishText
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall"

!define MUI_ABORTWARNING
!define MUI_ICON "${NSISDIR}\Contrib\Graphics\Icons\nsis3-install.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP "${NSISDIR}\Contrib\Graphics\Wizard\nsis3-metro.bmp"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "${NSISDIR}\Contrib\Graphics\Header\nsis3-metro.bmp"
!define MUI_PAGE_CUSTOMFUNCTION_PRE WelcomePre
!define MUI_WELCOMEPAGE_TITLE "$WelcomeTitle"
!define MUI_WELCOMEPAGE_TEXT "$WelcomeText"
!insertmacro MUI_PAGE_WELCOME
!define MUI_PAGE_CUSTOMFUNCTION_PRE LicensePre
!define MUI_LICENSEPAGE_BUTTON "$(^InstallBtn)"
!define MUI_LICENSEPAGE_TEXT_BOTTOM "$_CLICK"
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!define MUI_PAGE_CUSTOMFUNCTION_SHOW ProgressShow
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_NOREBOOTSUPPORT
!define MUI_FINISHPAGE_TITLE "$FinishTitle"
!define MUI_FINISHPAGE_TEXT "$FinishText"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"
SetFont /LANG=${LANG_SIMPCHINESE} "Microsoft YaHei UI" 9

LangString Welcome ${LANG_ENGLISH} "Welcome to WinDSCP ${VERSION} Setup"
LangString Welcome ${LANG_SIMPCHINESE} "欢迎安装 WinDSCP ${VERSION}"
LangString Intro ${LANG_ENGLISH} "WinDSCP marks outgoing network traffic by application or service.$\r$\n$\r$\nSetup installs the command-line tool and an automatic Windows service for all users. Your existing rules will be kept."
LangString Intro ${LANG_SIMPCHINESE} "WinDSCP 按应用或服务为出站流量设置 DSCP 标记。$\r$\n$\r$\n安装程序将为所有用户安装命令行工具和自动启动的 Windows 服务，并保留已有规则。"
LangString Installing ${LANG_ENGLISH} "Installing WinDSCP and its Windows service..."
LangString Installing ${LANG_SIMPCHINESE} "正在安装 WinDSCP 和 Windows 服务…"
LangString Installed ${LANG_ENGLISH} "WinDSCP is installed"
LangString Installed ${LANG_SIMPCHINESE} "WinDSCP 安装完成"
LangString ReadyInfo ${LANG_ENGLISH} "The WinDSCP service starts automatically.$\r$\n$\r$\nRun the following command in a new terminal to check the service and see matching processes.$\r$\n$\r$\nwindscp status"
LangString ReadyInfo ${LANG_SIMPCHINESE} "WinDSCP 服务会自动启动。$\r$\n$\r$\n在新终端运行以下命令，查看服务状态和匹配的进程。$\r$\n$\r$\nwindscp status"
LangString RemoveTitle ${LANG_ENGLISH} "Uninstall WinDSCP"
LangString RemoveTitle ${LANG_SIMPCHINESE} "卸载 WinDSCP"
LangString RemoveInfo ${LANG_ENGLISH} "This removes the WinDSCP service and command-line tool for all users. Your rules will be kept."
LangString RemoveInfo ${LANG_SIMPCHINESE} "将为所有用户卸载 WinDSCP 服务和命令行工具，并保留已有规则。"
LangString Removing ${LANG_ENGLISH} "Removing WinDSCP and its Windows service..."
LangString Removing ${LANG_SIMPCHINESE} "正在卸载 WinDSCP 和 Windows 服务…"
LangString Removed ${LANG_ENGLISH} "WinDSCP has been removed"
LangString Removed ${LANG_SIMPCHINESE} "WinDSCP 卸载完成"
LangString RulesKept ${LANG_ENGLISH} "Your rules are saved for the next installation."
LangString RulesKept ${LANG_SIMPCHINESE} "已保留你的规则，下次安装时将继续使用。"
LangString RestartInfo ${LANG_ENGLISH} "Restart Windows when convenient to finish this operation."
LangString RestartInfo ${LANG_SIMPCHINESE} "请在方便时重启 Windows 以完成操作。"
LangString WrongArch ${LANG_ENGLISH} "WinDSCP requires x64 Windows."
LangString WrongArch ${LANG_SIMPCHINESE} "WinDSCP 需要 x64 版 Windows。"
LangString InstallError ${LANG_ENGLISH} "Windows Installer returned error $0. See the log for details.$\r$\n$LogPath"
LangString InstallError ${LANG_SIMPCHINESE} "Windows Installer 返回错误 $0。请查看安装日志。$\r$\n$LogPath"
LangString LegacyError ${LANG_ENGLISH} "Could not remove the previous installer registration."
LangString LegacyError ${LANG_SIMPCHINESE} "未能移除旧版安装程序的注册信息。"

Function LicensePre
    ${If} $Action == "/x"
        Abort
    ${EndIf}
FunctionEnd

Function ProgressShow
    ${If} $Action == "/x"
        !insertmacro MUI_HEADER_TEXT "$(RemoveTitle)" "$(Removing)"
    ${EndIf}
FunctionEnd

Function .onInit
    ${IfNot} ${IsNativeAMD64}
        MessageBox MB_ICONSTOP|MB_OK "$(WrongArch)" /SD IDOK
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
FunctionEnd

Function WelcomePre
    ${If} $Action == "/x"
        StrCpy $WelcomeTitle "$(RemoveTitle)"
        StrCpy $WelcomeText "$(RemoveInfo)"
        StrCpy $FinishTitle "$(Removed)"
        StrCpy $FinishText "$(RulesKept)"
    ${Else}
        StrCpy $WelcomeTitle "$(Welcome)"
        StrCpy $WelcomeText "$(Intro)"
        StrCpy $FinishTitle "$(Installed)"
        StrCpy $FinishText "$(ReadyInfo)"
    ${EndIf}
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
    ; Show file paths and command lines in the log, keeping the status line readable.
    SetDetailsPrint listonly
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File /oname=WinDSCP.msi "..\target\installer\WinDSCP.msi"
    SetDetailsPrint both
    ${If} $Action == "/i"
        Call FindLegacyBundle
        DetailPrint "$(Installing)"
    ${Else}
        DetailPrint "$(Removing)"
    ${EndIf}
    SetDetailsPrint listonly
    ClearErrors
    ExecWait '"$SYSDIR\msiexec.exe" $Action "$PLUGINSDIR\WinDSCP.msi" /qn /norestart /L*v "$LogPath"' $0
    ${If} ${Errors}
        StrCpy $0 1603
    ${EndIf}
    ${If} $0 != 0
    ${AndIf} $0 != 3010
        SetErrorLevel $0
        MessageBox MB_ICONSTOP|MB_OK "$(InstallError)" /SD IDOK
        Abort
    ${EndIf}
    ${If} $0 == 3010
        StrCpy $FinishText "$(RestartInfo)"
    ${EndIf}
    SetErrorLevel $0
    ${If} $LegacyBundle != ""
        ClearErrors
        ExecWait '"$LegacyBundle" /uninstall /quiet /norestart' $1
        ${If} ${Errors}
        ${OrIf} $1 != 0
            DetailPrint "$(LegacyError)"
            MessageBox MB_ICONSTOP|MB_OK "$(LegacyError)" /SD IDOK
            SetErrorLevel 1603
            Abort
        ${EndIf}
    ${EndIf}
    SetDetailsPrint both
SectionEnd
