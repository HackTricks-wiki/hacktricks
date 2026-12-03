# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound en ander Active Directory-enumereringsnutsgoed

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> LET WEL: Hierdie bladsy groepeer van die nuttigste nutsprogramme om Active Directory-verhoudings te **enumereer** en te **visualiseer** . Vir versameling via die sluipende **Active Directory Web Services (ADWS)** -kanaal, raadpleeg die verwysing hierbo.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) is ’n gevorderde **AD-kyker en -redigeerder** wat die volgende moontlik maak:

* Grafiese blaai deur die gidsboom
* Redigering van objekkenmerke en sekuriteitsbeskrywers
* Skep en vergelyk momentopnames vir vanlyn ontleding

### <span class="translation-source-anchor" id="quick-usage"></span>Vinnige gebruik

1. Begin die nutsprogram en koppel aan `dc01.corp.local` met enige domeingeloofsbriewe.
2. Skep ’n vanlyn momentopname via `File ➜ Create Snapshot`.
3. Vergelyk twee momentopnames met `File ➜ Compare` om toestemmingsveranderinge raak te sien.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) haal ’n groot versameling artefakte uit ’n domein (ACL’s, GPO’s, vertrouensverhoudings, CA-sjablone …) en lewer ’n **Excel-verslag**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (grafiekvisualisering)

[BloodHound](https://github.com/SpecterOps/BloodHound) gebruik grafiekteorie om verborge voorregverhoudings binne plaaslike AD, Entra ID en enige bykomende data oor die aanvalsvlak wat jy via OpenGraph invoer, bloot te lê.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Ontplooiing (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Versamelaars

* `SharpHound.exe` / `Invoke-BloodHound` – oorspronklike of PowerShell-variant
* `RustHound-CE` – kruisplatform-CE-versamelaar vir Linux, macOS en Windows
* `NetExec --bloodhound` – vinnige LDAP-gedrewe versameling vanaf Linux
* `AzureHound` – Entra ID-enumerering
* **SoaPy + BOFHound** – ADWS-versameling (sien skakel boaan)

> BloodHound CE `v8+` het die versamelaar se uitvoerformaat verander toe OpenGraph bekendgestel is. Nadat jy vanaf ouer BloodHound- of CE-installasies opgegradeer het, voer ontdekking weer met huidige versamelaars uit voordat jy die data invoer.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Algemene SharpHound-modusse

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Die versamelaars genereer JSON wat via die BloodHound-GUI ingeneem word.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound vanaf ’n Windows-gasheer wat nie aan ’n domein gekoppel is nie

As jou operateur-VM nie aan die teikendomein gekoppel is nie, stel DNS na ’n DC, begin ’n **slegs-netwerk** -dop, verifieer dat jy `SYSVOL`/`NETLOGON` op ’n DC kan sien, en versamel dan data teen die afgeleë domein:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Dit is nuttig vir tydelike sprongbokse of operateurwerkstasies wat nie aan ’n domein gekoppel behoort te wees nie.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Kruisplatformversameling vanaf Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` is ’n goeie verstekkeuse wanneer jy CE-versoenbare uitvoer vanaf ’n nie-Windows-gasheer wil hê.<sup>[[2]](#references)</sup> `NetExec` is gerieflik wanneer jy dit reeds vir LDAP-validering of wagwoordbespuiting gebruik en ’n vinnige grafiekinvoer wil hê. Vir nie-AD-datastelle kan BloodHound OpenGraph uitgebrei word met versamelaars soos [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (OpenGraph-padprioritisering)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) bou voort op BloodHound CE/OpenGraph wanneer die grafiek te groot is om handmatig daardeur te navigeer. In plaas daarvan om net te vra of een prinsipaal een teiken kan bereik, bereken dit die kortste paaie vanaf talle gebruikers en rekenaars met lae voorregte na waardevolle objekte, groepeer dit paaie wat dieselfde rande hergebruik, en wys dit die gedeelde knelpunt uit wat eerste reggestel behoort te word.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Met data van `MSSQLHound` en `ConfigManBearPig` wat ingevoer is, kan een bevinding oor [AD CS](ad-certificates.md), [MSSQL-misbruik in AD](abusing-ad-mssql.md), en [SCCM-aanvalspaaie](sccm-management-point-relay-sql-policy-secrets.md) strek, eerder as om dit as afsonderlike leidrade te laat.<sup>[[4]](#references)</sup> Voorbeeld van ’n gedeelde pad:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Volg die **effektiewe sekuriteitskonteks** by elke rand. ’n Pad word domeinkritiek sodra een oorgang as ’n bevoorregte domeinidentiteit uitgevoer word, selfs al het dit by ’n gewone gebruiker begin.
- Gegroepeerde bevindings is ideaal vir **knelpuntregstelling**: die verwydering van een SQL-nabootsingsregte, gekoppeldebediener-vertroue, sertifikaatsjabloon-misbruikpad of SCCM-toewysing kan baie kortste paaie tegelyk laat verdwyn.
- Herprioritiseer “medium”-bevindings met **grafiekkonteks**. SMB-ondertekening wat gedeaktiveer is, WebClient-blootstelling, delegeringsfoute of NTLM-aflosbare SQL-bedieners verdien hoër prioriteit wanneer die gekompromitteerde nodus voortgaande paaie na Domeinadministrateurs, Domeinbeheerders, sertifikaatowerhede of SCCM-werfbedieners het.
- As jy ook `NTDS.dit`-uitvoer en ’n hashcat-potlêer het, bring `--pwd` gekraakte wagwoorde met BloodHound-eienskappe in verband, sodat jy gewone hergebruik van wagwoorde vinnig kan onderskei van gekraakte geloofsbriewe op bevoorregte, Kerberoastbare, AS-REP-roastbare of padrelevante rekeninge.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Versameling van voorregte en aanmeldregte

Windows-**tokenvoorregte** (bv. `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) kan DACL-kontroles omseil; deur hulle dus domeinwyd in kaart te bring, word plaaslike LPE-rande blootgelê wat grafieke wat net op ACL’s berus, miskyk. **Aanmeldregte** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` en hul `SeDeny*`-teenhangers) word deur LSA afgedwing nog voordat ’n token bestaan, en weierings geniet voorrang, dus beperk hulle laterale beweging wesenlik (RDP/SMB/aanmelding by geskeduleerde take of dienste).<sup>[[3]](#references)</sup>

**Voer versamelaars met verhoogde regte uit** wanneer moontlik: UAC skep ’n gefiltreerde token vir interaktiewe administrateurs (via `NtFilterToken`), en stroop sensitiewe voorregte weg en merk administrateur-SID’s as slegs-ontkenning. As jy voorregte vanuit ’n dop sonder verhoogde regte opnoem, sal waardevolle voorregte onsigbaar wees en sal BloodHound nie die rande inneem nie.<sup>[[3]](#references)</sup>

Daar bestaan nou twee aanvullende SharpHound-versamelingstrategieë:<sup>[[3]](#references)</sup>

- **GPO/SYSVOL-ontleding (heimlik, lae voorregte):**
  1. Enumereer GPO's oor LDAP (`(objectCategory=groupPolicyContainer)`) en lees elke `gPCFileSysPath`.
  2. Haal `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` van SYSVOL af en ontleed die `[Privilege Rights]`-afdeling wat voorreg-/aanmeldregname aan SID's koppel.
  3. Bepaal GPO-skakels via `gPLink` op OU's/terreine/domeine, lys rekenaars in die gekoppelde houers en ken die regte aan daardie masjiene toe.
  4. Voordeel: werk met 'n gewone gebruiker en is stil; nadeel: sien net regte wat via GPO toegepas word (plaaslike aanpassings word gemis).

- **LSA RPC-enumerasie (opvallend, akkuraat):**
  - Vanuit 'n konteks met plaaslike administrateurregte op die teiken, maak Plaaslike sekuriteitsbeleid oop en roep `LsaEnumerateAccountsWithUserRight` vir elke voorreg/aanmeldreg aan om toegekende hoofde oor RPC te enumereer.
  - Voordeel: vang regte vas wat plaaslik of buite GPO gestel is; nadeel: opvallende netwerkverkeer en administrateurregte op elke gasheer word vereis.

**Voorbeeld van 'n misbruikroete wat deur hierdie rande onthul word:** `CanRDP` ➜ gasheer waar jou gebruiker ook `SeBackupPrivilege` het ➜ begin 'n verhoogde dop om gefiltreerde tokens te vermy ➜ gebruik rugsteunsemantiek om `SAM`- en `SYSTEM`-korwe te lees ondanks beperkende DACL's ➜ voer dit uit en laat `secretsdump.py` vanlyn loop om die plaaslike Administrateur se NT-hash vir laterale beweging/voorregte-eskalasie te herwin.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Prioritisering van Kerberoasting met BloodHound

Gebruik grafiekkonteks om roasting doelgerig te hou:

1. Versamel een keer met 'n ADWS-versoenbare versamelaar en werk vanlyn:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Voer die ZIP in, merk die gekompromitteerde hoof as besit en voer ingeboude navrae (*Kerberoastable Users*, *Shortest Paths to Domain Admins*) uit om SPN-rekeninge met administrateur-/infrareg te identifiseer.
3. Prioritiseer SPN's volgens die omvang van moontlike skade; kontroleer `pwdLastSet`, `lastLogon` en toegelate enkripsietipes voordat jy krak.
4. Versoek slegs die geselekteerde kaartjies, kraak dit vanlyn en voer dan weer 'n BloodHound-navraag met die nuwe toegang uit:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) enumereer **Groepbeleid-objekte** en beklemtoon verkeerde konfigurasies.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) doen 'n **gesondheidsondersoek** van Active Directory en genereer 'n HTML-verslag met risikopunte.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [BloodHound Community Edition v8 word bekendgestel met OpenGraph: Identiteitsaanvalsroetes buite Active Directory en Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Verder as ACL's: Kartering van Windows-voorregte-eskalasieroetes met BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: Kartering van OpenGraph-aanvalsroetes in BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
