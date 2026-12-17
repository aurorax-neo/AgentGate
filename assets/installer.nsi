!include "MUI2.nsh"

Name "AgentGate"
OutFile "AgentGate-setup.exe"
InstallDir "$PROGRAMFILES64\AgentGate"
RequestExecutionLevel admin
Unicode True

!define MUI_ICON "AppIcon.ico"
!define MUI_UNICON "AppIcon.ico"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

!macro GracefulCloseAndCheckLock PREFIX
  ; 仅向 GUI 托盘宿主窗口投递 WM_CLOSE (0x0010) 触发优雅退出，绝不无差别强杀 IDE 后台无头 AgentGate.exe mcp 会话（修复 [MED-07]）
  StrCpy $R0 0
${PREFIX}_wait_gui:
  FindWindow $0 "AgentGateTrayHostClass" ""
  IntCmp $0 0 ${PREFIX}_check_lock
  SendMessage $0 0x0010 0 0 /TIMEOUT=1000
  Sleep 250
  IntOp $R0 $R0 + 1
  IntCmp $R0 12 ${PREFIX}_check_lock ${PREFIX}_wait_gui ${PREFIX}_check_lock
${PREFIX}_check_lock:
  IfFileExists "$INSTDIR\AgentGate.exe" 0 ${PREFIX}_ready
  ClearErrors
  FileOpen $1 "$INSTDIR\AgentGate.exe" a
  IfErrors ${PREFIX}_locked
  FileClose $1
  Goto ${PREFIX}_ready
${PREFIX}_locked:
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "检测到 AgentGate（或 IDE 正在使用的后台 MCP 会话）仍占用安装目录中的 AgentGate.exe。$\r$\n请先暂停相关 MCP 会话或退出 AgentGate 后点击「重试」，或点击「取消」中止操作。" /SD IDCANCEL IDRETRY ${PREFIX}_wait_gui
  Abort
${PREFIX}_ready:
!macroend

Section "Install"
  SetShellVarContext all
  !insertmacro GracefulCloseAndCheckLock "install"

  SetOutPath "$INSTDIR"
  File "AgentGate.exe"
  File "AppIcon.ico"
  File "..\README.md"
  File "..\LICENSE"

  CreateDirectory "$SMPROGRAMS\AgentGate"
  CreateShortcut "$SMPROGRAMS\AgentGate\AgentGate.lnk" "$INSTDIR\AgentGate.exe" "" "$INSTDIR\AppIcon.ico"
  CreateShortcut "$DESKTOP\AgentGate.lnk" "$INSTDIR\AgentGate.exe" "" "$INSTDIR\AppIcon.ico"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  !insertmacro GracefulCloseAndCheckLock "uninstall"

  ; 清理当前提权上下文及公共目录快捷方式；若曾以标准用户开启过自启动，可在卸载前先于应用内关闭开关
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "AgentGate"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "AgentGate"
  Delete "$INSTDIR\AgentGate.exe"
  Delete "$INSTDIR\AppIcon.ico"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$SMPROGRAMS\AgentGate\AgentGate.lnk"
  RMDir "$SMPROGRAMS\AgentGate"
  Delete "$DESKTOP\AgentGate.lnk"
  RMDir "$INSTDIR"
SectionEnd
