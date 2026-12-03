# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Kontrolelys – Plaaslike Windows-voorregte-eskalasie

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Beste hulpmiddel om plaaslike Windows-regte-eskalasievektore te soek:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Stelselinligting](windows-local-privilege-escalation/index.html#system-info)

- [ ] Kry [**stelselinligting**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Soek na **kern-** [**uitbuitings met skrifte**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Gebruik **Google om te soek** na kern-**uitbuitings**
- [ ] Gebruik **searchsploit om te soek** na kern-**uitbuitings**
- [ ] Interessante inligting in [**omgewingsveranderlikes**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Wagwoorde in [**PowerShell-geskiedenis**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Interessante inligting in [**internetinstellings**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Aandrywers**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**WSUS-uitbuiting**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Outomatiese opdateerders van derdeparty-agente / misbruik van IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Enumerasie van logging/AV](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Gaan [**oudit-** ](windows-local-privilege-escalation/index.html#audit-settings)en [**WEF** ](windows-local-privilege-escalation/index.html#wef)-instellings na
- [ ] Gaan [**LAPS**](windows-local-privilege-escalation/index.html#laps) na
- [ ] Kyk of [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)aktief is
- [ ] [**LSA-beskerming**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Geloofsbriewe-wag**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Gekasde geloofsbriewe**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Kyk of daar enige [**AV**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md) is
- [ ] [**AppLocker-beleid**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Admin-beskerming / stil UIAccess-verhoging**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Verspreiding van toeganklikheidsregisterdata na die veilige werkskerm (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Gebruikersregte**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Gaan [**huidige** gebruiker se **regte**](windows-local-privilege-escalation/index.html#users-and-groups) na
- [ ] Is jy [**’n lid van enige bevoorregte groep**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Kyk of hierdie [regte in die huidige token voorkom](windows-local-privilege-escalation/access-tokens.md), selfs al word hulle as **Gedeaktiveer** aangedui: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. ’n Gedeaktiveerde reg kan slegs geaktiveer word as dit reeds in die token is.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Kyk vir [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) as ’n volumebestuursreg. Dit gee op sigself nie toegang om rou volumes te lees nie; om ’n skyf of volume oop te maak, geld ook afsonderlike toegangsvereistes.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Gebruikersessies**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Gaan [**gebruikers se tuisvouers**](windows-local-privilege-escalation/index.html#home-folders) na (toegang?)
- [ ] Gaan [**Wagwoordbeleid**](windows-local-privilege-escalation/index.html#password-policy) na
- [ ] Wat is[ **in die knipbord**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Netwerk](windows-local-privilege-escalation/index.html#network)

- [ ] Gaan **huidige** [**netwerk-** **inligting**](windows-local-privilege-escalation/index.html#network) na
- [ ] Gaan **versteekte plaaslike dienste** na wat van buite af beperk is

### <span class="translation-source-anchor" id="running-processes"></span>[Lopende prosesse](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Prosesbinêre [**lêer- en vouertoestemmings**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Wagwoordontginning uit geheue**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Onveilige GUI-toepassings**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Steel geloofsbriewe uit **interessante prosesse** met `ProcDump.exe`? (Firefox, Chrome, ens.)

### <span class="translation-source-anchor" id="services"></span>[Dienste](windows-local-privilege-escalation/index.html#services)

- [ ] [Kan jy **enige diens wysig**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Kan jy die **binêre lêer** wat deur enige **diens** **uitgevoer** word, **wysig** ?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Kan jy die **register** van enige **diens** **wysig** ?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Kan jy voordeel trek uit die **pad** van enige **diens met ’n onomringde pad** na ’n binêre lêer?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Dienssnellers: lys bevoorregte dienste en aktiveer hulle](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Toepassings**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Skryf** [**toestemmings op geïnstalleerde toepassings**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Opstarttoepassings**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Kwesbare** [**drywers**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[DLL-kaping](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Kan jy **in enige vouer binne PATH skryf**?
- [ ] Is daar enige bekende diensbinêre lêer wat **probeer om ’n nie-bestaande DLL te laai**?
- [ ] Kan jy **skryf** in enige **vouers met binêre lêers**?

### <span class="translation-source-anchor" id="network-1"></span>[Netwerk](windows-local-privilege-escalation/index.html#network)

- [ ] Enumereer die netwerk (gedeelde hulpbronne, koppelvlakke, roetes, bure, ...)
- [ ] Kyk spesifiek na netwerkdienste wat op localhost (127.0.0.1) luister

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windows-aanmeldbesonderhede](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)aanmeldbesonderhede
- [ ] [**Windows-kluis**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault)-aanmeldbesonderhede wat jy kan gebruik?
- [ ] Interessante [**DPAPI-aanmeldbesonderhede**](windows-local-privilege-escalation/index.html#dpapi)?
- [ ] Wagwoorde vir gestoorde [**Wi-Fi-netwerke**](windows-local-privilege-escalation/index.html#wifi)?
- [ ] Interessante inligting in [**gestoorde RDP-verbindings**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Wagwoorde in [**onlangs uitgevoerde opdragte**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Wagwoorde in [**Bestuurder vir afstandwerkskerm-aanmeldbesonderhede**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] Bestaan [**AppCmd.exe** ? Aanmeldbesonderhede?](windows-local-privilege-escalation/index.html#appcmd-exe)
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? DLL-sylaai?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Lêers en register (bewyse)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Aanmeldbesonderhede**](windows-local-privilege-escalation/index.html#putty-creds) **en** [**SSH-gasheersleutels**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**SSH-sleutels in die register**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Wagwoorde in [**onbewaakte lêers**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Enige [**SAM- en SYSTEM-rugsteun**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] As toegang tot ’n leesbare rouvolume-handvatsel onafhanklik toegelaat word, beoordeel moontlike blootstelling van `SAM`, `SYSTEM`, DPAPI-materiaal en `MachineKeys`; moenie hierdie toegang bloot op grond van **SeManageVolumePrivilege** aflei nie.<sup>[[5]](#references)</sup>
- [ ] [**Wolkbewyse**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)-lêer?
- [ ] [**Gekaste GPP-wagwoord**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Wagwoord in [**IIS-webkonfigurasielêer**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Interessante inligting in [**web** **loglêers**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Wil jy die gebruiker [**vir aanmeldbewyse vra**](windows-local-privilege-escalation/index.html#ask-for-credentials)?
- [ ] Interessante [**lêers in die asblik**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Ander [**registerinskrywings met aanmeldbewyse**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] Binne [**blaaierdata**](windows-local-privilege-escalation/index.html#browsers-history) (databasisse, geskiedenis, boekmerke, ...)?
- [ ] [**Algemene soektog na wagwoorde**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) in lêers en die register
- [ ] [**Gereedskap**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) om outomaties na wagwoorde te soek

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Uitgelekte handvatsels](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Het jy toegang tot enige handvatsel van ’n proses wat deur ’n administrateur uitgevoer word?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Nabootsing van pypkliënt](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Kyk of jy dit kan misbruik



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Project Zero - Om administrateurbeskerming te omseil deur UI-toegang te misbruik](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Voorregte](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Voorregte in ’n teken verander](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile fisiese skywe en volumes](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Voorregte in ’n lêerstelsel bestuur](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
