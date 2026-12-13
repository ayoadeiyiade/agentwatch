; Lets the bait services accept connections from the local network without
; Windows asking on first launch. Removed again on uninstall.
!macro customInstall
  nsExec::Exec 'netsh advfirewall firewall delete rule name="AgentWatch"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="AgentWatch" dir=in action=allow program="$INSTDIR\${APP_EXECUTABLE_FILENAME}" enable=yes profile=private,domain,public'
!macroend

!macro customUnInstall
  nsExec::Exec 'netsh advfirewall firewall delete rule name="AgentWatch"'
!macroend
