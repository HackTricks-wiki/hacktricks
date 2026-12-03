# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Windows-credentialbeskerming

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Die [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)-protokol, wat saam met Windows XP bekendgestel is, is ontwerp vir verifikasie via die HTTP-protokol en is **by verstek geaktiveer in Windows XP tot en met Windows 8.0 en Windows Server 2003 tot Windows Server 2012**. Hierdie verstekinstelling lei tot **bergings van wagwoorde in gewone teks in LSASS** (Local Security Authority Subsystem Service). 'n Aanvaller kan Mimikatz gebruik om **hierdie geloofsbriewe te onttrek** deur die volgende uit te voer:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Om hierdie funksie **aan of af te skakel**, moet die _**UseLogonCredential**_ - en _**Negotiate**_ -registersleutels binne _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ op "1" gestel word. As hierdie sleutels **ontbreek of op "0" gestel is**, is WDigest **gedeaktiveer**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA-beskerming (PP- en PPL-beskermde prosesse)

**Protected Process (PP)** en **Protected Process Light (PPL)** is **beskermings op Windows-kernvlak** wat ontwerp is om ongemagtigde toegang tot sensitiewe prosesse soos **LSASS** te voorkom. Die **PP-model** , wat in **Windows Vista** bekendgestel is, is oorspronklik geskep om **DRM** af te dwing en het slegs toegelaat dat binêre lêers wat met 'n **spesiale mediasertifikaat** onderteken is, beskerm word. 'n Proses wat as **PP** gemerk is, kan slegs verkry word deur ander prosesse wat **ook PP** is en 'n **gelyke of hoër beskermingsvlak** het; selfs dan is dit **slegs met beperkte toegangsregte** , tensy dit spesifiek toegelaat word.

**PPL**, wat in **Windows 8.1** bekendgestel is, is 'n meer buigsame weergawe van PP. Dit maak **meer gebruiksgevalle moontlik** (bv. LSASS, Defender) deur **"beskermingsvlakke"** in te voer wat op die **EKU-veld (Enhanced Key Usage) van die digitale handtekening** gebaseer is. Die beskermingsvlak word in die `EPROCESS.Protection`-veld gestoor, wat 'n `PS_PROTECTION`-struktuur is met:
- **Tipe** (`Protected` of `ProtectedLight`)
- **Ondertekenaar** (bv. `WinTcb`, `Lsa`, `Antimalware`, ens.)

Hierdie struktuur word in 'n enkele greep saamgepak en bepaal **wie toegang tot wie kan hê**:
- **Ondertekenaarwaardes hoër op die vlak kan toegang tot dié laer op die vlak kry**
- **PPL-prosesse kan nie toegang tot PP-prosesse kry nie**
- **Onbeskermde prosesse kan nie toegang tot enige PPL-/PP-proses kry nie**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Wat jy vanuit 'n offensiewe perspektief moet weet

- Wanneer **LSASS as 'n PPL-proses loop**, misluk pogings om dit met `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` vanuit 'n gewone administratorkonteks oop te maak **met `0x5 (Access Denied)`**, selfs wanneer `SeDebugPrivilege` geaktiveer is.
- Jy kan **die LSASS-beskermingsvlak nagaan** met nutsprogramme soos Process Hacker, of programmaties deur die `EPROCESS.Protection`-waarde te lees.
- LSASS het gewoonlik `PsProtectedSignerLsa-Light` (`0x41`), waartoe **slegs prosesse wat met ’n hoërvlak-ondertekenaar onderteken is, toegang het**, soos `WinTcb` (`0x61` of `0x62`).
- PPL is ’n **beperking wat slegs in gebruikersmodus geld**; **kode op kernvlak kan dit heeltemal omseil**.
- Dat LSASS PPL is, **verhoed nie die uitlaai van geloofsbriewe as jy kernskelkode kan uitvoer nie** of **’n proses met hoë voorregte en die nodige toegang kan benut nie**.
- **Om PPL in te stel of te verwyder** vereis ’n herlaai of **Secure Boot/UEFI-instellings**, wat die PPL-instelling kan behou selfs nadat registerveranderinge teruggedraai is.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Skep ’n PPL-proses wanneer dit begin (gedokumenteerde API)

Windows bied ’n gedokumenteerde manier om tydens die skep van ’n kinderproses ’n Protected Process Light-vlak aan te vra, met behulp van die uitgebreide lys van opstartkenmerke. Dit omseil nie die ondertekeningsvereistes nie — die teikenbeeld moet onderteken wees vir die aangevraagde ondertekenaarklas.

Minimale proses in C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Notas en beperkings:
- Gebruik `STARTUPINFOEX` met `InitializeProcThreadAttributeList` en `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, en gee dan `EXTENDED_STARTUPINFO_PRESENT` aan `CreateProcess*` deur.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Die beskermings-`DWORD` kan op konstantes soos `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` of `PROTECTION_LEVEL_LSA_LIGHT` gestel word.
- Die kinderproses begin slegs as PPL indien sy beeld vir daardie ondertekenaarklas onderteken is; anders misluk proseskepping, gewoonlik met `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Dit is nie ’n omseiling nie — dit is ’n ondersteunde API wat bedoel is vir toepaslik ondertekende beelde. Nuttig om nutsprogramme te verhard of PPL-beskermde konfigurasies te bekragtig.

Voorbeeld-CLI met ’n minimale laaier:<sup>[[1]](#references)</sup>
- Antimalware-ondertekenaar: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA-light-ondertekenaar: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Opsies om PPL-beskerming te omseil:**

As jy LSASS ondanks PPL wil uitlaai, het jy 3 hoofopsies:
1. **Gebruik ’n ondertekende kernbestuurder (bv. Mimikatz + mimidrv.sys)** om **LSASS se beskermingsvlag te verwyder**:

![Mimikatz-mimidrv-bestuurderuitset wat die interaksie met geloofsbriefbeskerming wys](../../images/mimidrv.png)

2. **Bring Your Own Vulnerable Driver (BYOVD)** om pasgemaakte kernkode uit te voer en die beskerming te deaktiveer. Nutsprogramme soos **PPLKiller**, **gdrv-loader** of **kdmapper** maak dit haalbaar.
3. **Steel ’n bestaande LSASS-handvatsel** van ’n ander proses wat dit oop het (bv. ’n AV-proses), en **dupliseer dit** dan na jou proses. Dit is die grondslag van die `pypykatz live lsa --method handledup`-tegniek.
4. **Misbruik ’n bevoorregte proses** wat jou toelaat om arbitrêre kode in sy adresruimte of binne ’n ander bevoorregte proses te laai, en omseil sodoende die PPL-beperkings. Jy kan ’n voorbeeld hiervan sien in [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) of [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Kontroleer die huidige status van LSA-beskerming (PPL/PP) vir LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Wanneer **`mimikatz privilege::debug sekurlsa::logonpasswords`** uitgevoer word, sal dit waarskynlik misluk met foutkode `0x00000005` weens hierdie beskerming.

- Vir meer inligting oor hierdie kontrole [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## <span class="translation-source-anchor" id="credential-guard"></span>Geloofsbriewewag

**Credential Guard**, ’n funksie wat eksklusief is vir **Windows 10 (Enterprise- en Education-uitgawes)**, verbeter die sekuriteit van masjienbewyse deur **Virtual Secure Mode (VSM)** en **Virtualization Based Security (VBS)** te gebruik. Dit benut SVE-virtualiseringsuitbreidings om sleutelprosesse binne ’n beskermde geheueruimte te isoleer, buite die bereik van die hoofbedryfstelsel. Hierdie isolasie verseker dat selfs die kern nie toegang tot die geheue in VSM kan kry nie, en beskerm sodoende geloofsbriewe doeltreffend teen aanvalle soos **pass-the-hash**. Die **Local Security Authority (LSA)** funksioneer binne hierdie veilige omgewing as ’n trustlet, terwyl die **LSASS** -proses in die hoofbedryfstelsel bloot as kommunikeerder met die LSA van VSM optree.

**Credential Guard** is by verstek nie aktief nie en moet met die hand binne ’n organisasie geaktiveer word. Dit is noodsaaklik om sekuriteit teen nutsmiddels soos **Mimikatz** te verbeter, aangesien dit hul vermoë om geloofsbriewe te onttrek, beperk. Kwetsbaarhede kan egter steeds uitgebuit word deur pasgemaakte **Security Support Providers (SSP)** by te voeg om geloofsbriewe in gewone teks tydens aanmeldpogings vas te lê.

Om die aktiveringstatus van **Credential Guard** te verifieer, kan die registersleutel _**LsaCfgFlags**_ onder _**HKLM\System\CurrentControlSet\Control\LSA**_ nagegaan word. ’n Waarde van "**1**" dui op aktivering met **UEFI-sluiting**, "**2**" sonder sluiting, en "**0**" beteken dat dit nie geaktiveer is nie. Hierdie registerkontrole is ’n sterk aanduiding, maar is nie die enigste stap om Credential Guard te aktiveer nie. Gedetailleerde riglyne en ’n PowerShell-skrip om hierdie funksie te aktiveer, is aanlyn beskikbaar.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Vir ’n omvattende begrip van en instruksies vir die aktivering van **Credential Guard** in Windows 10, en die outomatiese aktivering daarvan op versoenbare stelsels van **Windows 11 Enterprise en Education (weergawe 22H2)**, besoek [Microsoft se dokumentasie](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Verdere besonderhede oor die implementering van pasgemaakte SSP’s om geloofsbriewe vas te lê, word in [hierdie gids](../active-directory-methodology/custom-ssp.md) gegee.

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP-modus met beperkte administrateurtoegang

**Windows 8.1 en Windows Server 2012 R2** het verskeie nuwe sekuriteitsfunksies bekendgestel, waaronder die _**modus met beperkte administrateurtoegang vir RDP**_. Hierdie modus is ontwerp om sekuriteit te verbeter deur die risiko’s van [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/)-aanvalle te beperk.

Tradisioneel word jou geloofsbriewe op die teikenmasjien gestoor wanneer jy via RDP aan ’n afgeleë rekenaar koppel. Dit hou ’n beduidende sekuriteitsrisiko in, veral wanneer rekeninge met verhoogde voorregte gebruik word. Met die bekendstelling van _**die modus met beperkte administrateurtoegang**_ word hierdie risiko egter aansienlik verminder.

Wanneer ’n RDP-verbinding met die opdrag **mstsc.exe /RestrictedAdmin** begin word, vind verifikasie by die afgeleë rekenaar plaas sonder dat jou geloofsbriewe daarop gestoor word. Hierdie benadering verseker dat jou geloofsbriewe nie in die gedrang kom indien ’n wanware-infeksie plaasvind of ’n kwaadwillige gebruiker toegang tot die afstandbediener verkry nie, aangesien dit nie op die bediener gestoor word nie.

Dit is belangrik om daarop te let dat pogings om in **Beperkte administrasiemodus** toegang tot netwerkhulpbronne vanaf die RDP-sessie te verkry, nie jou persoonlike geloofsbriewe sal gebruik nie; eerder word die **masjien se identiteit** gebruik.

Hierdie kenmerk is ’n belangrike stap vorentoe om afstandwerkskermverbindings te beveilig en sensitiewe inligting teen blootstelling in die geval van ’n sekuriteitsbreuk te beskerm.

![Windows-RAM-geheuediagram in die konteks van die onttrekking van geloofsbriewe](../../images/RAM.png)

Besoek [hierdie hulpbron](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/) vir meer inligting.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Gekasde geloofsbriewe

Windows beveilig **domeingeloofsbriewe** deur middel van die **Local Security Authority (LSA)**, wat aanmeldprosesse ondersteun met sekuriteitsprotokolle soos **Kerberos** en **NTLM**. ’n Belangrike kenmerk van Windows is dat dit die **laaste tien domeinaanmeldings** kan kas, sodat gebruikers steeds toegang tot hul rekenaars kan kry selfs wanneer die **domeinbeheerder vanlyn is**—’n groot voordeel vir skootrekenaargebruikers wat dikwels nie op hul maatskappy se netwerk is nie.

Die aantal aanmeldings wat gekas word, kan met ’n spesifieke **registersleutel of groepbeleid** aangepas word. Die volgende opdrag word gebruik om hierdie instelling te bekyk of te verander:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Toegang tot hierdie gekaste geloofsbriewe word streng beheer; slegs die **SYSTEM** -rekening het die nodige toestemmings om dit te bekyk. Administrateurs wat toegang tot hierdie inligting nodig het, moet dit met SYSTEM-gebruikersregte doen. Die geloofsbriewe word hier gestoor: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

**Mimikatz** kan gebruik word om hierdie gekaste geloofsbriewe met die opdrag `lsadump::cache` te onttrek.

Vir verdere besonderhede bevat die oorspronklike [bron](http://juggernaut.wikidot.com/cached-credentials) omvattende inligting.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Beskermde gebruikers

Lidmaatskap van die **groep Beskermde gebruikers** bied verskeie sekuriteitsverbeterings vir gebruikers, wat ’n hoër vlak van beskerming teen diefstal en misbruik van geloofsbriewe verseker:

- **Delegasie van geloofsbriewe (CredSSP)**: Selfs al is die Groepbeleid-instelling **Laat delegering van verstekgeloofsbriewe toe** geaktiveer, sal gewone teksgeloofsbriewe van Beskermde gebruikers nie gekas word nie.
- **Windows Digest**: Vanaf **Windows 8.1 en Windows Server 2012 R2** sal die stelsel nie gewone teksgeloofsbriewe van Beskermde gebruikers kas nie, ongeag die status van Windows Digest.
- **NTLM**: Die stelsel sal nie Beskermde gebruikers se gewone teksgeloofsbriewe of NT-eenrigtingfunksies (NTOWF) kas nie.
- **Kerberos**: Vir Beskermde gebruikers sal Kerberos-verifikasie nie **DES** - of **RC4-sleutels** genereer nie, en ook nie gewone teksgeloofsbriewe of langtermynsleutels kas ná die aanvanklike verkryging van die Ticket-Granting Ticket (TGT) nie.
- **Vanlyn aanmelding**: ’n Gekaste verifieerder word nie vir Beskermde gebruikers geskep wanneer hulle aanmeld of ontsluit nie; vanlyn aanmelding word dus nie vir hierdie rekeninge ondersteun nie.

Hierdie beskermings word geaktiveer sodra ’n gebruiker wat lid is van die **groep Beskermde gebruikers** by die toestel aanmeld. Dit verseker dat noodsaaklike sekuriteitsmaatreëls in plek is om teen verskeie metodes van kompromittering van geloofsbriewe te beskerm.

Raadpleeg die amptelike [dokumentasie](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) vir meer inligting.<sup>[[10]](#references)</sup>

**Tabel uit** [**die dokumentasie**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, vrystelling aan vervaardiging | Windows-bediener 2003 SP1+ | <p>Windows-bediener 2012,<br>Windows-bediener 2008 R2,<br>Windows-bediener 2008</p> | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Rekeningoperateurs       | Rekeningoperateurs        | Rekeningoperateurs                                                             | Rekeningoperateurs            |
| Administrateur           | Administrateur            | Administrateur                                                                 | Administrateur                |
| Administrateurs          | Administrateurs           | Administrateurs                                                                | Administrateurs               |
| Rugsteunoperateurs        | Rugsteunoperateurs         | Rugsteunoperateurs                                                              | Rugsteunoperateurs             |
| Sertifikaatuitgewers         |                          |                                                                               |                              |
| Domeinadministrateurs           | Domeinadministrateurs            | Domeinadministrateurs                                                                 | Domeinadministrateurs                |
| Domeinbeheerders      | Domeinbeheerders       | Domeinbeheerders                                                            | Domeinbeheerders           |
| Ondernemingsadministrateurs       | Ondernemingsadministrateurs        | Ondernemingsadministrateurs                                                             | Ondernemingsadministrateurs            |
|                         |                          |                                                                               | Ondernemingssleuteladministrateurs        |
|                         |                          |                                                                               | Sleuteladministrateurs                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Drukkeroperateurs         | Drukkeroperateurs          | Drukkeroperateurs                                                               | Drukkeroperateurs              |
|                         |                          | Leesalleen-domeinbeheerders                                                  | Leesalleen-domeinbeheerders |
| Replikator              | Replikator               | Replikator                                                                    | Replikator                   |
| Skemabeheerders           | Skema-administrateurs            | Skema-administrateurs                                                                 | Skema-administrateurs                |
| Bedieneroperateurs        | Bedieneroperateurs         | Bedieneroperateurs                                                              | Bedieneroperateurs             |

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [CreateProcessAsPPL – minimale PPL-proseslanseerder](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [STARTUPINFOEX-struktuur (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – agtergrond en interne besonderhede](https://itm4n.github.io/lsass-runasppl/)
- [6] [Beperk administrateurmodus vir RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Gekasde geloofsbriewe - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest-verifikasie (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Bestuur Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Sekuriteitsgroep vir beskermde gebruikers (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Bylaag C: Beskermde rekeninge en groepe in Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
