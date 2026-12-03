# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Kontrolna lista – lokalna eskalacija privilegija u Windowsu

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Најбољи алат за проналажење вектора локалне ескалације привилегија у Windows-у:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Informacije o sistemu](windows-local-privilege-escalation/index.html#system-info)

- [ ] Pribavite [**informacije o sistemu**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Potražite **eksploite za** [**kernel pomoću skripti**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Pretražite **Google** i potražite **eksploite** za kernel
- [ ] Upotrebite **searchsploit za pretragu** **eksploita** za kernel
- [ ] Ima li zanimljivih informacija u [**promenljivama okruženja**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Ima li lozinki u [**istoriji PowerShell-a**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Ima li zanimljivih informacija u [**internet podešavanjima**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Diskovi**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**WSUS eksploat**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Automatski ažurivači agenata trećih strana / zloupotreba IPC-a**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Popisivanje evidencija/antivirusnih programa](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Proverite podešavanja [**revizije** ](windows-local-privilege-escalation/index.html#audit-settings)i [**WEF-a** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Proverite [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Proverite da li je [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)aktivan
- [ ] [**LSA zaštita**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Заштита акредитива**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Keširani akreditivi**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Proverite da li postoji neki [**antivirus**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**AppLocker smernice**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Zaštita administratora / nečujno podizanje privilegija pomoću UIAccess-a**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Propagacija registra pristupačnosti bezbedne radne površine (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Korisničke privilegije**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Proverite [**privilegije** **trenutnog korisnika**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Da li ste [**član neke privilegovane grupe**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Proverite da li su ove [privilegije prisutne u trenutnom tokenu](windows-local-privilege-escalation/access-tokens.md), čak i ako su prikazane kao **Onemogućene**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Onemogućena privilegija može da se omogući samo ako je već prisutna u tokenu.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Proverite da li imate [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md), pravo na održavanje volumena. Samo po sebi, ovo ne omogućava pristup za čitanje sirovog volumena; za otvaranje diska ili volumena važe i zasebni zahtevi za pristup.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Korisničke sesije**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Proverite[ **korisničke matične direktorijume**](windows-local-privilege-escalation/index.html#home-folders) (pristup?)
- [ ] Proverite [**politiku lozinki**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Šta se[ **nalazi u ostavi**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Мрежа](windows-local-privilege-escalation/index.html#network)

- [ ] Proverite **trenutne** [**mrežne** **informacije**](windows-local-privilege-escalation/index.html#network)
- [ ] Proverite **skrivene lokalne servise** kojima je pristup spolja ograničen

### <span class="translation-source-anchor" id="running-processes"></span>[Pokrenuti procesi](windows-local-privilege-escalation/index.html#running-processes)

- [ ] [**Dozvole za datoteke i fascikle**](windows-local-privilege-escalation/index.html#file-and-folder-permissions) binarnih datoteka procesa
- [ ] [**Pronalaženje lozinki u memoriji**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Nezaštićene GUI aplikacije**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Ukradite akreditive pomoću **zanimljivih procesa** preko `ProcDump.exe`? (Firefox, Chrome itd.)

### <span class="translation-source-anchor" id="services"></span>[Сервиси](windows-local-privilege-escalation/index.html#services)

- [ ] [Možete li da **izmenite neki servis**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Можете ли да **измените** **бинарну датотеку** коју **извршава** било која **услуга**?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Можете ли да **измените** **регистар** било које **услуге**?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Можете ли да искористите било коју **путању** до бинарне датотеке **услуге без наводника** ?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Окидачи услуга: набројте и покрените привилеговане услуге](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Апликације**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Дозволе за писање** [**у инсталираним апликацијама**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Апликације које се покрећу при покретању система**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Рањиви** [**управљачки програми**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Отмица DLL-а](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Можете ли да **пишете у било којој фасцикли унутар PATH-а**?
- [ ] Да ли постоји позната бинарна датотека услуге која **покушава да учита непостојећу DLL датотеку**?
- [ ] Можете ли да **пишете** у било којој **фасцикли са бинарним датотекама**?

### <span class="translation-source-anchor" id="network-1"></span>[Мрежа](windows-local-privilege-escalation/index.html#network)

- [ ] Попишите мрежу (дељене ресурсе, интерфејсе, руте, суседе, ...)
- [ ] Посебно обратите пажњу на мрежне услуге које ослушкују на локалном хосту (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windows акредитиви](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)акредитиви
- [ ] Акредитиви из [**Windows трезора**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) које бисте могли да употребите?
- [ ] Занимљиви [**DPAPI акредитиви**](windows-local-privilege-escalation/index.html#dpapi)?
- [ ] Лозинке сачуваних [**Wi-Fi мрежа**](windows-local-privilege-escalation/index.html#wifi)?
- [ ] Занимљиве информације у [**сачуваним RDP везама**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Лозинке у [**недавно покретаним командама**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Лозинке у [**управљачу акредитивима за удаљену радну површину**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] Да ли постоји [**AppCmd.exe** ? Акредитиви?](windows-local-privilege-escalation/index.html#appcmd-exe)
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? Учитавање DLL-а са стране?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Датотеке и регистар (акредитиви)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**акредитиви**](windows-local-privilege-escalation/index.html#putty-creds) **и** [**SSH кључеви хостова**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**SSH кључеви у регистру**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Лозинке у [**датотекама за аутоматску инсталацију**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Има ли резервних копија [**SAM-а и SYSTEM-а**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Ако је приступ читљивом обрађивачу необрађеног волумена независно дозвољен, процените могуће излагање података `SAM`, `SYSTEM`, материјала DPAPI и `MachineKeys`; немојте закључити да такав приступ постоји само на основу привилегије **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Акредитиви у облаку**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] Датотека [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Кеширана GPP лозинка**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Лозинка у [**IIS веб-конфигурационој датотеци**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Има ли занимљивих података у [**веб** **дневницима**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Желите ли да [**затражите акредитиве**](windows-local-privilege-escalation/index.html#ask-for-credentials) од корисника?
- [ ] Има ли занимљивих [**датотека у корпи за отпатке**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Други [**кључеви регистра који садрже акредитиве**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] Унутар [**података прегледача**](windows-local-privilege-escalation/index.html#browsers-history) (базе података, историја, обележивачи, ...)?
- [ ] [**Општа претрага лозинки**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) у датотекама и регистру
- [ ] [**Алати**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) за аутоматску претрагу лозинки

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Процурели обрађивачи](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Имате ли приступ неком обрађивачу процеса који је покренуо администратор?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Опонашање клијента именоване цеви](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Проверите да ли можете да га злоупотребите



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Project Zero — заобилажење заштите администратора злоупотребом приступа корисничком интерфејсу](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Привилегије](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Промена привилегија у токену](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile за физичке дискове и волумене](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Управљање привилегијама у систему датотека](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
