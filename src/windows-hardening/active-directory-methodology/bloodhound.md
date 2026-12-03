# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound i drugi alati za enumeraciju Active Directory-ja

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> NAPOMENA: Ova stranica objedinjuje neke od najkorisnijih alatki za **enumeraciju** i **vizuelizaciju** odnosa u Active Directory-ju. Za prikupljanje podataka preko prikrivenog kanala **Active Directory Web Services (ADWS)** pogledajte gornju referencu.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) je napredni **pregledač i uređivač AD-a** koji omogućava:

* Grafičko pregledanje stabla direktorijuma
* Uređivanje atributa objekata i deskriptora bezbednosti
* Pravljenje i poređenje snimaka za analizu van mreže

### <span class="translation-source-anchor" id="quick-usage"></span>Brzo korišćenje

1. Pokrenite alatku i povežite se na `dc01.corp.local` pomoću bilo kojih akreditiva domena.
2. Napravite snimak za analizu van mreže preko `File ➜ Create Snapshot`.
3. Uporedite dva snimka pomoću `File ➜ Compare` da biste uočili promene u dozvolama.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) izvlači veliki skup artefakata iz domena (ACL-ove, GPO-ove, odnose poverenja, CA predloške …) i pravi **Excel izveštaj**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (vizuelizacija grafova)

[BloodHound](https://github.com/SpecterOps/BloodHound) koristi teoriju grafova da bi otkrio skrivene odnose privilegija u lokalnom AD-u, Entra ID-u i svim dodatnim podacima o površini napada koje unesete putem OpenGraph-a.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Primena (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Alatke za prikupljanje podataka

* `SharpHound.exe` / `Invoke-BloodHound` – izvorna varijanta ili varijanta za PowerShell
* `RustHound-CE` – višeplatformska CE alatka za prikupljanje podataka za Linux, macOS i Windows
* `NetExec --bloodhound` – brzo prikupljanje podataka zasnovano na LDAP-u iz Linuxa
* `AzureHound` – enumeracija Entra ID-a
* **SoaPy + BOFHound** – prikupljanje podataka preko ADWS-a (pogledajte vezu na vrhu)

> BloodHound CE `v8+` je promenio format izlaza alatke za prikupljanje podataka kada je uveden OpenGraph. Nakon nadogradnje sa starog BloodHound-a ili starijih instalacija CE-a, ponovo pokrenite otkrivanje pomoću aktuelnih alatki za prikupljanje podataka pre uvoza podataka.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Uobičajeni režimi SharpHound-a

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Колектори генеришу JSON који се уноси преко BloodHound графичког интерфејса.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound са Windows рачунара који није придружен домену

Ако ваша операторска виртуелна машина није придружена циљном домену, усмерите DNS на DC, покрените **мрежну** љуску, проверите да ли на DC-у видите `SYSVOL`/`NETLOGON`, а затим прикупљајте податке са удаљеног домена:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Ово је корисно за привремене jump box рачунаре или операторске радне станице које не треба придруживати домену.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Вишеплатформско прикупљање података са Linux-а/macOS-а

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` је добар подразумевани избор када желите излаз компатибилан са CE-ом са рачунара који не користи Windows.<sup>[[2]](#references)</sup> `NetExec` је згодан ако га већ користите за LDAP валидацију или спрејовање и желите брз увоз у граф. За скупове података који нису из AD-а, BloodHound OpenGraph може се проширити колекторима као што је [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (одређивање приоритета путања у OpenGraph-у)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) надограђује BloodHound CE/OpenGraph када је граф превелик за ручно истраживање. Уместо да само проверава да ли један принципал може да досегне једно одредиште, он израчунава најкраће путање од многих корисника и рачунара са малим привилегијама до објеката високе вредности, групише путање које користе исте везе, и издваја заједничку уску тачку коју би најпре требало санирати.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Када се увезу подаци из `MSSQLHound` и `ConfigManBearPig`, један налаз може обухватити [AD CS](ad-certificates.md), [злоупотребу MSSQL-а у AD-у](abusing-ad-mssql.md), и [нападне путање SCCM-а](sccm-management-point-relay-sql-policy-secrets.md), уместо да остану као одвојени трагови.<sup>[[4]](#references)</sup> Пример заједничке путање:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Пратите **ефективни безбедносни контекст** на свакој вези. Путања постаје критична за домен чим се у неком прелазу изврши радња у контексту привилегованог доменског идентитета, чак и ако је почела од обичног корисника.
- Груписани налази су идеални за **санацију уских тачака**: уклањање једне дозволе за SQL имперсонацију, поверења између повезаних сервера, путање за злоупотребу шаблона сертификата или SCCM доделе може истовремено да укине многе најкраће путање.
- Поново одредите приоритете налаза означених као „средњи“ уз помоћ **контекста графа**. Онемогућено SMB потписивање, изложеност WebClient-а, грешке у делегацији или SQL сервери подложни NTLM релеју заслужују виши приоритет када компромитовани чвор има даље путање до администратора домена, контролера домена, CA сервера или SCCM серверâ сајта.
- Ако имате и излаз `NTDS.dit` и hashcat потдатотеку, `--pwd` повезује разбијене лозинке са својствима у BloodHound-у, како бисте брзо разликовали уобичајену поновну употребу лозинки од разбијених акредитива налога са привилегијама, подложних Kerberoast нападу или AS-REP roast нападу, или налога релевантних за путању.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Прикупљање привилегија и права пријављивања

Windows **привилегије токена** (нпр. `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) могу заобићи DACL провере, па њихово мапирање широм домена открива локалне LPE везе које графови засновани само на ACL-овима не уочавају. **Права пријављивања** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` и њима одговарајућа права `SeDeny*`) примењује LSA пре него што токен уопште постоји, а забране имају предност, па ова права значајно ограничавају латерално кретање (пријављивање преко RDP/SMB, заказаног задатка или услуге).<sup>[[3]](#references)</sup>

**Покрећите колекторе са повишеним привилегијама** кад год је могуће: UAC прави филтрирани токен за интерактивне администраторе (помоћу `NtFilterToken`), уклања осетљиве привилегије и означава администраторске SID-ове као „само за одбијање“. Ако пописујете привилегије из неповишене љуске, важне привилегије неће бити видљиве, а BloodHound неће унети те везе.<sup>[[3]](#references)</sup>

Сада постоје две комплементарне стратегије прикупљања података помоћу SharpHound-а:<sup>[[3]](#references)</sup>

- **Raščlanjivanje GPO/SYSVOL-a (neupadljivo, s malim privilegijama):**
  1. Nabrojte GPO-ove preko LDAP-a (`(objectCategory=groupPolicyContainer)`) i pročitajte svaki `gPCFileSysPath`.
  2. Preuzmite `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` iz SYSVOL-a i raščlanite odeljak `[Privilege Rights]`, koji mapira nazive privilegija/prava prijavljivanja na SID-ove.
  3. Razrešite veze GPO-ova preko `gPLink` na OU-ovima/lokacijama/domenima, navedite računare u povezanim kontejnerima i dodelite prava tim mašinama.
  4. Prednost: radi sa običnim korisničkim nalogom i neupadljivo je; nedostatak: prikazuje samo prava koja se primenjuju putem GPO-a (lokalne izmene se ne uočavaju).

- **LSA RPC nabrajanje (uočljivo, precizno):**
  - Iz konteksta sa lokalnim administratorskim pravima na ciljnom računaru otvorite Local Security Policy i pozovite `LsaEnumerateAccountsWithUserRight` za svaku privilegiju/pravo prijavljivanja da biste preko RPC-a nabrojali dodeljene principale.
  - Prednost: obuhvata prava postavljena lokalno ili izvan GPO-a; nedostatak: uočljiv mrežni saobraćaj i potreba za administratorskim pravima na svakom računaru.

**Primer puta za zloupotrebu koji otkrivaju ove veze:** `CanRDP` ➜ računar na kom vaš korisnik ima i `SeBackupPrivilege` ➜ pokrenite povišenu ljusku da biste izbegli filtrirane tokene ➜ upotrebite semantiku rezervnog kopiranja za čitanje košnica `SAM` i `SYSTEM` uprkos restriktivnim DACL-ovima ➜ eksfiltrirajte ih i pokrenite `secretsdump.py` van mreže da biste preuzeli NT heš lokalnog Administratora za bočno kretanje/povećanje privilegija.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Određivanje prioriteta za Kerberoasting uz BloodHound

Koristite kontekst grafa da biste ciljano sprovodili Kerberoasting:

1. Prikupite podatke jednom pomoću sakupljača kompatibilnog sa ADWS-om, a zatim radite van mreže:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Uvezite ZIP, označite kompromitovani principal kao kompromitovan i pokrenite ugrađene upite (*Korisnici podložni Kerberoasting-u*, *Najkraći putevi do administratora domena*) da biste pronašli SPN naloge sa administratorskim/infrastrukturnim pravima.
3. Odredite prioritet SPN-ova prema opsegu uticaja; proverite `pwdLastSet`, `lastLogon` i dozvoljene tipove šifrovanja pre razbijanja lozinki.
4. Zatražite samo odabrane tikete, razbijte ih van mreže, a zatim ponovo postavite upit u BloodHound-u sa novim pristupom:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) nabraja **objekte smernica grupe** i ističe pogrešne konfiguracije.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) obavlja **proveru stanja** Active Directory-ja i generiše HTML izveštaj sa ocenom rizika.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [BloodHound Community Edition v8 stiže sa OpenGraph-om: putanje napada na identitet izvan Active Directory-ja i Entra ID-ja](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Iznad ACL-ova: mapiranje putanja za povećanje privilegija u Windows-u uz BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: mapiranje putanja napada OpenGraph u BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
