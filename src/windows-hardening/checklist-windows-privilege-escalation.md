# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Orodha hakiki - Kupandisha Haki za Windows za Ndani

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Zana bora ya kutafuta njia za upandishaji wa ruhusa za ndani kwenye Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Taarifa za Mfumo](windows-local-privilege-escalation/index.html#system-info)

- [ ] Pata [**taarifa za mfumo**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Tafuta **kernel** [**matumizi mabaya kwa kutumia hati**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Tumia **Google kutafuta** **matumizi mabaya** ya kernel
- [ ] Tumia **searchsploit kutafuta** **matumizi mabaya** ya kernel
- [ ] Taarifa muhimu katika [**vigezo vya mazingira**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Nywila katika [**historia ya PowerShell**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Taarifa muhimu katika [**mipangilio ya Intaneti**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Viendeshi**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**Matumizi mabaya ya WSUS**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Visasishaji otomatiki vya wakala wa wahusika wengine / matumizi mabaya ya IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Ukaguzi wa kumbukumbu/AV](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Angalia mipangilio ya [**Ukaguzi** ](windows-local-privilege-escalation/index.html#audit-settings)na [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Angalia [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Angalia kama [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)imewashwa
- [ ] [**Ulinzi wa LSA**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Ulinzi wa vitambulisho**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Vitambulisho vilivyohifadhiwa kwenye akiba**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Angalia kama kuna [**AV**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**Sera ya AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Ulinzi wa Msimamizi / upandishaji ruhusa wa kimya wa UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Uenezaji wa sajili ya ufikivu wa Secure Desktop (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Haki za Mtumiaji**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Angalia [**haki za** mtumiaji **wa sasa**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Je, wewe ni [**mwanachama wa kikundi chochote chenye haki za juu**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Angalia kama [haki hizi zipo kwenye tokeni ya sasa](windows-local-privilege-escalation/access-tokens.md), hata kama zimeonyeshwa kama **Zimezimwa**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Haki iliyozimwa inaweza kuwashwa tu ikiwa tayari ipo kwenye tokeni.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Angalia [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) kama haki ya matengenezo ya ujazo. Hii pekee haithibitishi kuwa na ufikiaji wa kusoma ujazo ghafi; kufungua diski au ujazo pia kuna mahitaji tofauti ya ufikiaji.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Vipindi vya Watumiaji**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Angalia[ **folda za nyumbani za watumiaji**](windows-local-privilege-escalation/index.html#home-folders) (ufikiaji?)
- [ ] Angalia [**Sera ya Nenosiri**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Kuna nini[ **kwenye Ubao wa Kunakili**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Mtandao](windows-local-privilege-escalation/index.html#network)

- [ ] Angalia **taarifa za** [**mtandao** **wa sasa**](windows-local-privilege-escalation/index.html#network)
- [ ] Angalia **huduma fiche za ndani** zilizozuiwa kufikiwa kutoka nje

### <span class="translation-source-anchor" id="running-processes"></span>[Taratibu Zinazoendeshwa](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Ruhusa za [**faili na folda za programu bainari za taratibu**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Uchimbaji wa manenosiri kutoka kwenye kumbukumbu**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Programu za GUI zisizo salama**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Okoa vitambulisho kwa kutumia **taratibu zinazovutia** kupitia `ProcDump.exe`? (firefox, chrome, n.k.)

### <span class="translation-source-anchor" id="services"></span>[Huduma](windows-local-privilege-escalation/index.html#services)

- [ ] [Je, unaweza **kurekebisha huduma yoyote**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Je, unaweza **kurekebisha** **binary** **inayotekelezwa** na **huduma** yoyote?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Je, unaweza **kurekebisha** **sajili** ya **huduma** yoyote?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Je, unaweza kutumia vibaya **binary ya huduma isiyonukuliwa** kwenye **njia** yake?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Vichochezi vya Huduma: kuorodhesha na kuwasha huduma zenye mapendeleo ya juu](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Programu**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Andika** [**ruhusa kwenye programu zilizosakinishwa**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Programu za kuanzisha**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Zenye udhaifu** [**Viendeshi**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Kutekwa kwa DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Je, unaweza **kuandika katika folda yoyote ndani ya PATH**?
- [ ] Je, kuna binary yoyote ya huduma inayojulikana ambayo **inajaribu kupakia DLL isiyokuwepo**?
- [ ] Je, unaweza **kuandika** katika **folda yoyote ya binary**?

### <span class="translation-source-anchor" id="network-1"></span>[Mtandao](windows-local-privilege-escalation/index.html#network)

- [ ] Orodhesha mtandao (hifadhi-shirikishi, violesura, njia, majirani, ...)
- [ ] Chunguza kwa makini huduma za mtandao zinazosikiliza kwenye localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Vitambulisho vya Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)vitambulisho
- [ ] [Vitambulisho vya **Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) unavyoweza kutumia?
- [ ] [Vitambulisho vya **DPAPI**](windows-local-privilege-escalation/index.html#dpapi) vinavyovutia?
- [ ] Nywila za [**mitandao ya Wifi**](windows-local-privilege-escalation/index.html#wifi) iliyohifadhiwa?
- [ ] Taarifa za kuvutia katika [**miunganisho ya RDP iliyohifadhiwa**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Nywila katika [**amri zilizotekelezwa hivi karibuni**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Nywila za [**Kidhibiti cha Vitambulisho cha Eneo-kazi la Mbali**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] Je, [**AppCmd.exe** ipo](windows-local-privilege-escalation/index.html#appcmd-exe)? Vitambulisho?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? Kupakia DLL pembeni?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Faili na Usajili (Vitambulisho)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Vitambulisho**](windows-local-privilege-escalation/index.html#putty-creds) **na** [**Funguo za seva pangishi za SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Funguo za SSH kwenye sajili**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Nywila kwenye [**faili zisizohudhuria**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Je, kuna nakala rudufu ya [**SAM na SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Ikiwa ruhusa ya kufikia mpini wa sauti ghafi unaosomeka imetolewa kivyake, tathmini uwezekano wa kufichuka kwa `SAM`, `SYSTEM`, data ya DPAPI na `MachineKeys`; usihitimishe kuwa ufikiaji huu upo kwa kutegemea **SeManageVolumePrivilege** pekee.<sup>[[5]](#references)</sup>
- [ ] [**Vitambulisho vya wingu**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] Faili ya [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Nywila ya GPP iliyohifadhiwa akiba**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Nywila katika [**faili ya usanidi wa wavuti ya IIS**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Taarifa za kuvutia katika [**rekodi za** **wavuti**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Je, ungependa [**kumwomba mtumiaji vitambulisho vya kuingia**](windows-local-privilege-escalation/index.html#ask-for-credentials)?
- [ ] Cha kuvutia [**faili zilizo ndani ya Recycle Bin**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Nyingine [**rejista iliyo na vitambulisho**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] Ndani ya [**data ya kivinjari**](windows-local-privilege-escalation/index.html#browsers-history) (hifadhidata, historia, alamisho, ...)?
- [ ] [**Utafutaji wa jumla wa nywila**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) katika faili na sajili
- [ ] [**Zana**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) za kutafuta nywila kiotomatiki

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Vidhibiti Vilivyovuja](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Je, unaweza kufikia kidhibiti chochote cha mchakato unaoendeshwa na msimamizi?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Uigaji wa Utambulisho kupitia Mteja wa Bomba](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Angalia kama unaweza kukitumia vibaya



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Project Zero - Kukwepa Ulinzi wa Msimamizi kwa Kutumia Vibaya Ufikiaji wa Kiolesura](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec – RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Haki za ufikiaji](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Kubadilisha Haki za Ufikiaji katika Tokeni](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile kwa diski na ujazo halisi](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Kusimamia Haki za Ufikiaji katika Mfumo wa Faili](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
