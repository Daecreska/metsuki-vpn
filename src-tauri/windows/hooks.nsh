!macro NSIS_HOOK_POSTINSTALL
  Delete "$DESKTOP\${PRODUCTNAME}.lnk"
  IfFileExists "$INSTDIR\sutemi.ico" _sutemi_use_ico _sutemi_use_exe
  _sutemi_use_ico:
    CreateShortCut "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "" "$INSTDIR\sutemi.ico" 0
    Goto _sutemi_shortcut_done
  _sutemi_use_exe:
    CreateShortCut "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "" "$INSTDIR\${MAINBINARYNAME}.exe" 0
  _sutemi_shortcut_done:
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0x0000, i 0, i 0)'
  IfFileExists "$WINDIR\System32\ie4uinit.exe" 0 _sutemi_no_ie4uinit
    Exec '"$WINDIR\System32\ie4uinit.exe" -show'
  _sutemi_no_ie4uinit:
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  Delete "$DESKTOP\${PRODUCTNAME}.lnk"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0x0000, i 0, i 0)'
!macroend
