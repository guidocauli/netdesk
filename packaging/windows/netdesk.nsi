; NetDesk - Guido Cauli <guido.cauli@gmail.com>
; Programma di installazione per Windows (NSIS 3, Unicode).
; Si costruisce con build_installers.sh, che passa:
;   /DVERSION=0.5.0-dev /DVERSION4=0.5.0.0 /DSRCDIR=cartella con netdesk.exe,
;   netdesk-gui.exe, README.md, netdesk.ico  /DOUTFILE=percorso del setup

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifndef VERSION
  !error "manca /DVERSION"
!endif

!define APPNAME "NetDesk"
!define PUBLISHER "Guido Cauli"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetDesk"
!define MULTIUSER_EXECUTIONLEVEL Highest
!define MULTIUSER_MUI
!define MULTIUSER_INSTALLMODE_COMMANDLINE
!define MULTIUSER_INSTALLMODE_DEFAULT_CURRENTUSER
!define MULTIUSER_INSTALLMODE_INSTDIR "NetDesk"
!define MULTIUSER_USE_PROGRAMFILES64
!include MultiUser.nsh
!include MUI2.nsh
!include x64.nsh

Name "${APPNAME} ${VERSION}"
OutFile "${OUTFILE}"
BrandingText "${APPNAME} ${VERSION} - ${PUBLISHER} <guido.cauli@gmail.com>"

VIProductVersion "${VERSION4}"
VIAddVersionKey /LANG=1040 "ProductName" "${APPNAME}"
VIAddVersionKey /LANG=1040 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1040 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1040 "FileDescription" "Installazione di ${APPNAME}"
VIAddVersionKey /LANG=1040 "CompanyName" "${PUBLISHER}"
VIAddVersionKey /LANG=1040 "LegalCopyright" "${PUBLISHER} <guido.cauli@gmail.com>"

!define MUI_ICON "${SRCDIR}\netdesk.ico"
!define MUI_UNICON "${SRCDIR}\netdesk.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\netdesk-gui.exe"
!define MUI_FINISHPAGE_RUN_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!insertmacro MULTIUSER_PAGE_INSTALLMODE
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Italian"
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "NetDesk richiede Windows a 64 bit."
    Abort
  ${EndIf}
  !insertmacro MULTIUSER_INIT
FunctionEnd

Function un.onInit
  !insertmacro MULTIUSER_UNINIT
FunctionEnd

Section "NetDesk" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "${SRCDIR}\netdesk-gui.exe"
  File "${SRCDIR}\netdesk.exe"
  File "${SRCDIR}\README.md"
  File "${SRCDIR}\netdesk.ico"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateDirectory "$SMPROGRAMS\NetDesk"
  CreateShortcut "$SMPROGRAMS\NetDesk\NetDesk.lnk" "$INSTDIR\netdesk-gui.exe" "" "$INSTDIR\netdesk.ico"
  CreateShortcut "$SMPROGRAMS\NetDesk\Disinstalla NetDesk.lnk" "$INSTDIR\uninstall.exe"

  ; Voce in "App installate": SHCTX è HKCU o HKLM secondo la modalità scelta.
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr SHCTX "${UNINSTKEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\netdesk.ico"
  WriteRegStr SHCTX "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr SHCTX "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe" /$MultiUser.InstallMode'
  WriteRegStr SHCTX "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /$MultiUser.InstallMode /S'
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoRepair" 1
SectionEnd

Section "Riga di comando nel menu Start" SecCLI
  ; Un prompt con la cartella di NetDesk nel PATH della sola finestra:
  ; il PATH di sistema e dell'utente non viene toccato.
  CreateShortcut "$SMPROGRAMS\NetDesk\NetDesk (riga di comando).lnk" "$SYSDIR\cmd.exe" \
    '/k "set PATH=$INSTDIR;%PATH% && netdesk.exe help"' "$INSTDIR\netdesk.ico"
SectionEnd

Section /o "Icona sul desktop" SecDesktop
  CreateShortcut "$DESKTOP\NetDesk.lnk" "$INSTDIR\netdesk-gui.exe" "" "$INSTDIR\netdesk.ico"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "Interfaccia grafica (netdesk-gui) e riga di comando (netdesk)."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCLI} "Collegamento a un prompt pronto per usare netdesk, senza modificare il PATH."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Collegamento a NetDesk sul desktop."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  Delete "$INSTDIR\netdesk-gui.exe"
  Delete "$INSTDIR\netdesk.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\netdesk.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\NetDesk\NetDesk.lnk"
  Delete "$SMPROGRAMS\NetDesk\NetDesk (riga di comando).lnk"
  Delete "$SMPROGRAMS\NetDesk\Disinstalla NetDesk.lnk"
  RMDir "$SMPROGRAMS\NetDesk"
  Delete "$DESKTOP\NetDesk.lnk"
  DeleteRegKey SHCTX "${UNINSTKEY}"
  ; Configurazione, credenziali e database dell'utente restano (cartella NetDesk in %APPDATA%).
SectionEnd
