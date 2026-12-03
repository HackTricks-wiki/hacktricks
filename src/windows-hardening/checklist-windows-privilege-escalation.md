# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Checkliste – lokale Rechteausweitung unter Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Bestes Tool zum Auffinden lokaler Windows-Rechteausweitungsvektoren:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Systeminformationen](windows-local-privilege-escalation/index.html#system-info)

- [ ] [**Systeminformationen**](windows-local-privilege-escalation/index.html#system-info) abrufen
- [ ] Nach **Kernel** -[**Exploits mithilfe von Skripten**](windows-local-privilege-escalation/index.html#version-exploits) suchen
- [ ] Mit **Google nach** Kernel-**Exploits** suchen
- [ ] Mit **searchsploit nach** Kernel-**Exploits** suchen
- [ ] Interessante Informationen in [**Umgebungsvariablen**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Passwörter im [**PowerShell-Verlauf**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Interessante Informationen in den [**Interneteinstellungen**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Laufwerke**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**WSUS-Exploit**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Automatische Updater von Drittanbieter-Agenten / IPC-Missbrauch**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Aufzählung von Protokollierung/AV](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Einstellungen für [**Überwachung** ](windows-local-privilege-escalation/index.html#audit-settings)und [**WEF** ](windows-local-privilege-escalation/index.html#wef)prüfen
- [ ] [**LAPS**](windows-local-privilege-escalation/index.html#laps) prüfen
- [ ] Prüfen, ob [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)aktiv ist
- [ ] [**LSA-Schutz**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Credential Guard**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Zwischengespeicherte Anmeldedaten**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Prüfen, ob ein [**AV**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md) vorhanden ist
- [ ] [**AppLocker-Richtlinie**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Admin-Schutz / stille Erhöhung über UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Übertragung der Barrierefreiheitsregistrierung für den sicheren Desktop (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Benutzerrechte**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] [**Aktuelle** Benutzer**rechte**](windows-local-privilege-escalation/index.html#users-and-groups) überprüfen
- [ ] Bist du [**Mitglied einer privilegierten Gruppe**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Prüfen, ob diese [Rechte im aktuellen Token vorhanden sind](windows-local-privilege-escalation/access-tokens.md), auch wenn sie als **Deaktiviert** angezeigt werden: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Ein deaktiviertes Recht kann nur aktiviert werden, wenn es bereits im Token enthalten ist.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) als Berechtigung zur Volume-Wartung prüfen. Dies allein begründet keinen Lesezugriff auf ein Raw-Volume; für das Öffnen eines Datenträgers oder Volumes gelten außerdem separate Zugriffsanforderungen.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Benutzersitzungen**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] [ **Benutzerverzeichnisse**](windows-local-privilege-escalation/index.html#home-folders) überprüfen (Zugriff?)
- [ ] [**Passwortrichtlinie**](windows-local-privilege-escalation/index.html#password-policy) überprüfen
- [ ] Was befindet sich[ **in der Zwischenablage**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Netzwerk](windows-local-privilege-escalation/index.html#network)

- [ ] **Aktuelle** [**Netzwerk** **Informationen**](windows-local-privilege-escalation/index.html#network) überprüfen
- [ ] **Verborgene lokale Dienste überprüfen** , die von außen eingeschränkt sind

### <span class="translation-source-anchor" id="running-processes"></span>[Laufende Prozesse](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Prozess-Binärdateien [**Datei- und Ordnerberechtigungen**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Passwortsuche im Arbeitsspeicher**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Unsichere GUI-Apps**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Anmeldedaten mit **interessanten Prozessen** mithilfe von `ProcDump.exe` stehlen? (Firefox, Chrome usw. …)

### <span class="translation-source-anchor" id="services"></span>[Dienste](windows-local-privilege-escalation/index.html#services)

- [ ] [Kannst du **einen beliebigen Dienst ändern**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Können Sie die von einem beliebigen **Dienst** **ausgeführte** **Binärdatei** **ändern** ?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Können Sie die **Registrierung** eines beliebigen **Dienstes** **ändern** ?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Können Sie eine **nicht in Anführungszeichen gesetzte Dienst-Binärdatei** im **Pfad** ausnutzen?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Diensttrigger: privilegierte Dienste auflisten und auslösen](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Anwendungen**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Schreib** [**berechtigungen für installierte Anwendungen**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Autostartanwendungen**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Verwundbare** [**Treiber**](windows-local-privilege-escalation/index.html#drivers)

### [DLL-Hijacking](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Können Sie in einen beliebigen Ordner innerhalb von PATH **schreiben**?
- [ ] Gibt es eine bekannte Dienst-Binärdatei, die versucht, eine nicht vorhandene DLL zu **laden**?
- [ ] Können Sie in einen beliebigen **Binärdateiordner** **schreiben** ?

### <span class="translation-source-anchor" id="network-1"></span>[Netzwerk](windows-local-privilege-escalation/index.html#network)

- [ ] Das Netzwerk untersuchen (Freigaben, Schnittstellen, Routen, Nachbarn, ...)
- [ ] Netzwerkdienste, die auf localhost (127.0.0.1) lauschen, besonders beachten

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windows-Anmeldeinformationen](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)-Anmeldeinformationen
- [ ] [**Windows-Tresor**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault)-Anmeldeinformationen, die Sie verwenden könnten?
- [ ] Interessante [**DPAPI-Anmeldeinformationen**?](windows-local-privilege-escalation/index.html#dpapi)
- [ ] Passwörter gespeicherter [**WLAN-Netzwerke**?](windows-local-privilege-escalation/index.html#wifi)
- [ ] Interessante Informationen zu [**gespeicherten RDP-Verbindungen**?](windows-local-privilege-escalation/index.html#saved-rdp-connections)
- [ ] Passwörter in [**zuletzt ausgeführten Befehlen**?](windows-local-privilege-escalation/index.html#recently-run-commands)
- [ ] Passwörter im [**Anmeldeinformations-Manager für Remotedesktop**?](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)
- [ ] Ist [**AppCmd.exe** vorhanden](windows-local-privilege-escalation/index.html#appcmd-exe)? Anmeldeinformationen?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? DLL-Side-Loading?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Dateien und Registrierung (Anmeldedaten)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Anmeldedaten**](windows-local-privilege-escalation/index.html#putty-creds) **und** [**SSH-Hostschlüssel**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**SSH-Schlüssel in der Registrierung**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Passwörter in [**unbeaufsichtigten Installationsdateien**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Gibt es ein Backup von [**SAM und SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Wenn ein lesbarer Handle für ein Raw-Volume unabhängig davon zugänglich ist, prüfen Sie mögliche Offenlegung von `SAM`, `SYSTEM`, DPAPI-Material und `MachineKeys`; leiten Sie diesen Zugriff nicht allein aus **SeManageVolumePrivilege** ab.<sup>[[5]](#references)</sup>
- [ ] [**Cloud-Anmeldedaten**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] Datei [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Zwischengespeichertes GPP-Passwort**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Passwort in der [**IIS-Webkonfigurationsdatei**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Interessante Informationen in [**Web** **Protokollen**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Möchten Sie den Benutzer [**nach Anmeldedaten fragen**](windows-local-privilege-escalation/index.html#ask-for-credentials)?
- [ ] Interessante [**Dateien im Papierkorb**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Weitere [**Registrierungsschlüssel mit Anmeldedaten**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] In [**Browserdaten**](windows-local-privilege-escalation/index.html#browsers-history) (Datenbanken, Verlauf, Lesezeichen, ...)?
- [ ] [**Allgemeine Passwortsuche**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) in Dateien und Registrierung
- [ ] [**Tools**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) zur automatischen Passwortsuche

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Durchgesickerte Handles](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Haben Sie Zugriff auf ein Handle eines von einem Administrator ausgeführten Prozesses?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Identitätswechsel durch Pipe-Clients](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Prüfen Sie, ob Sie dies ausnutzen können



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Project Zero – Umgehung des Administrator-Schutzes durch Ausnutzung des UI-Zugriffs](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec – RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft – Berechtigungen](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft – Berechtigungen in einem Token ändern](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft – CreateFile für physische Datenträger und Volumes](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft – Berechtigungen in einem Dateisystem verwalten](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
