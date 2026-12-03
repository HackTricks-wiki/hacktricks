# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Lista kontrolna — eskalacja uprawnień w systemie Windows lokalnie

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Najlepsze narzędzie do wyszukiwania wektorów lokalnej eskalacji uprawnień w systemie Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Informacje o systemie](windows-local-privilege-escalation/index.html#system-info)

- [ ] Uzyskaj [**informacje o systemie**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Wyszukaj **jądro systemu** [**pod kątem exploitów za pomocą skryptów**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Użyj **Google, aby wyszukać** **exploity** na jądro systemu
- [ ] Użyj **searchsploit, aby wyszukać** **exploity** na jądro systemu
- [ ] Ciekawe informacje w [**zmiennych środowiskowych**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Hasła w [**historii programu PowerShell**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Ciekawe informacje w [**ustawieniach internetowych**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Dyski**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**Exploit WSUS**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Automatyczne aktualizatory agentów innych firm / nadużycia IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**Zawsze instaluj z podwyższonymi uprawnieniami**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Rozpoznanie logowania/antywirusa](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Sprawdź ustawienia [**audytu** ](windows-local-privilege-escalation/index.html#audit-settings)i [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Sprawdź [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Sprawdź, czy [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)jest aktywny
- [ ] [**Ochrona LSA**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Ochrona poświadczeń**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Poświadczenia w pamięci podręcznej**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Sprawdź, czy działa jakiś [**antywirus**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**Zasady AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Ochrona administratora / cicha eskalacja uprawnień UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Propagacja rejestru ułatwień dostępu Secure Desktop (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Uprawnienia użytkownika**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Sprawdź [**uprawnienia** **bieżącego użytkownika**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Czy [**należysz do grupy o podwyższonych uprawnieniach**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Sprawdź, czy te [uprawnienia znajdują się w bieżącym tokenie](windows-local-privilege-escalation/access-tokens.md), nawet jeśli są oznaczone jako **Wyłączone**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Wyłączone uprawnienie można włączyć tylko wtedy, gdy jest już obecne w tokenie.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Sprawdź [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) jako uprawnienie do konserwacji woluminów. Samo w sobie nie zapewnia dostępu do odczytu surowego woluminu; otwieranie dysku lub woluminu podlega również odrębnym wymaganiom dotyczącym dostępu.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Sesje użytkowników**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Sprawdź[ **katalogi domowe użytkowników**](windows-local-privilege-escalation/index.html#home-folders) (dostęp?)
- [ ] Sprawdź [**zasady dotyczące haseł**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Co znajduje się[ **w schowku**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Sieć](windows-local-privilege-escalation/index.html#network)

- [ ] Sprawdź **bieżące** [**informacje** **sieciowe**](windows-local-privilege-escalation/index.html#network)
- [ ] Sprawdź **ukryte usługi lokalne** niedostępne z zewnątrz

### <span class="translation-source-anchor" id="running-processes"></span>[Uruchomione procesy](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Uprawnienia do plików i folderów [**plików binarnych procesów**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Wyszukiwanie haseł w pamięci**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Niezabezpieczone aplikacje GUI**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Wykradnij dane uwierzytelniające z **interesujących procesów** za pomocą `ProcDump.exe`? (Firefox, Chrome itp.)

### <span class="translation-source-anchor" id="services"></span>[Usługi](windows-local-privilege-escalation/index.html#services)

- [ ] [Czy możesz **zmodyfikować dowolną usługę**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Czy możesz **zmodyfikować** **plik binarny** **uruchamiany** przez dowolną **usługę**?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Czy możesz **zmodyfikować** **rejestr** dowolnej **usługi**?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Czy możesz wykorzystać **nieujętą w cudzysłowy ścieżkę** do pliku binarnego **usługi**?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Wyzwalacze usług: wyliczanie i uruchamianie usług uprzywilejowanych](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Aplikacje**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Uprawnienia do zapisu** [**w zainstalowanych aplikacjach**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Aplikacje uruchamiane przy starcie**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Podatne na ataki** [**sterowniki**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Przechwytywanie bibliotek DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Czy możesz **zapisywać w dowolnym folderze ze zmiennej PATH**?
- [ ] Czy istnieje znany plik binarny usługi, który **próbuje załadować nieistniejącą bibliotekę DLL**?
- [ ] Czy możesz **zapisywać** w dowolnym **folderze z plikami binarnymi**?

### <span class="translation-source-anchor" id="network-1"></span>[Sieć](windows-local-privilege-escalation/index.html#network)

- [ ] Wylicz zasoby sieciowe (udziały, interfejsy, trasy, sąsiadów itd.)
- [ ] Zwróć szczególną uwagę na usługi sieciowe nasłuchujące na localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Poświadczenia systemu Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)— poświadczenia
- [ ] [**Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) — poświadczenia, których możesz użyć?
- [ ] Ciekawe [**poświadczenia DPAPI**](windows-local-privilege-escalation/index.html#dpapi)?
- [ ] Hasła do zapisanych [**sieci Wi-Fi**](windows-local-privilege-escalation/index.html#wifi)?
- [ ] Ciekawe informacje w [**zapisanych połączeniach RDP**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Hasła w [**ostatnio uruchamianych poleceniach**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Hasła w [**Menedżerze poświadczeń pulpitu zdalnego**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] Czy istnieje [**AppCmd.exe** ? ](windows-local-privilege-escalation/index.html#appcmd-exe)Poświadczenia?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? Ładowanie boczne bibliotek DLL?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Pliki i rejestr (poświadczenia)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Poświadczenia**](windows-local-privilege-escalation/index.html#putty-creds) **i** [**Klucze hostów SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Klucze SSH w rejestrze**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Hasła w [**plikach nienadzorowanej instalacji**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Czy są jakieś kopie zapasowe [**SAM i SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Jeśli niezależnie przyznano dostęp do uchwytu woluminu w trybie surowym umożliwiający odczyt, oceń potencjalne ujawnienie `SAM`, `SYSTEM`, materiałów DPAPI i `MachineKeys`; nie zakładaj takiego dostępu wyłącznie na podstawie **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Poświadczenia w chmurze**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] Plik [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Hasło GPP z pamięci podręcznej**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Hasło w [**pliku konfiguracji internetowych usług informacyjnych (IIS)**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Interesujące informacje w [**dziennikach** **serwera WWW**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Czy chcesz [**poprosić użytkownika o poświadczenia**](windows-local-privilege-escalation/index.html#ask-for-credentials)?
- [ ] Interesujące [**pliki w Koszu**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Inne [**wpisy rejestru zawierające poświadczenia**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] [**Dane przeglądarki**](windows-local-privilege-escalation/index.html#browsers-history) (bazy danych, historia, zakładki, ...)?
- [ ] [**Ogólne wyszukiwanie haseł**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) w plikach i rejestrze
- [ ] [**Narzędzia**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) do automatycznego wyszukiwania haseł

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Ujawnione uchwyty](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Czy masz dostęp do uchwytu dowolnego procesu uruchomionego przez administratora?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Podszywanie się pod klienta potoku](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Sprawdź, czy możesz to wykorzystać



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Project Zero — omijanie ochrony administratora przez nadużycie dostępu do interfejsu użytkownika](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec — RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft — uprawnienia](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft — zmienianie uprawnień w tokenie](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft — CreateFile dla dysków fizycznych i woluminów](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft — zarządzanie uprawnieniami w systemie plików](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
