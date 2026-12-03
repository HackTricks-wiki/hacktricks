# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound na Zana Nyingine za Kuhesabu Orodha za Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> KUMBUKA: Ukurasa huu unakusanya baadhi ya zana muhimu zaidi za **kuhesabu** na **kuonyesha** mahusiano ya Active Directory. Kwa ukusanyaji kupitia njia fiche ya **Active Directory Web Services (ADWS)** , angalia rejeleo lililo hapo juu.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) ni **kitazamaji na kihariri cha AD** cha kina kinachowezesha:

* Kuvinjari mti wa saraka kupitia GUI
* Kuhariri sifa za vitu na vifafanuzi vya usalama
* Kuunda / kulinganisha picha za hali kwa uchanganuzi nje ya mtandao

### <span class="translation-source-anchor" id="quick-usage"></span>Matumizi ya haraka

1. Anzisha zana na uunganishe kwenye `dc01.corp.local` kwa kutumia kitambulisho chochote cha kikoa.
2. Unda picha ya hali ya nje ya mtandao kupitia `File ➜ Create Snapshot`.
3. Linganisha picha mbili za hali ukitumia `File ➜ Compare` ili kugundua mabadiliko ya ruhusa.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) hutoa mkusanyiko mkubwa wa taarifa kutoka kwenye kikoa (ACL, GPO, uaminifu, violezo vya CA …) na hutengeneza **ripoti ya Excel**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (taswira ya grafu)

[BloodHound](https://github.com/SpecterOps/BloodHound) hutumia nadharia ya grafu kufichua mahusiano fiche ya upendeleo ndani ya AD ya ndani, Entra ID, na data yoyote ya ziada ya eneo la mashambulizi unayoingiza kupitia OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Usambazaji (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Wakusanyaji

* `SharpHound.exe` / `Invoke-BloodHound` – toleo asilia au la PowerShell
* `RustHound-CE` – mkusanyaji wa CE wa mifumo mbalimbali ya Linux, macOS na Windows
* `NetExec --bloodhound` – ukusanyaji wa haraka kutoka Linux unaotumia LDAP
* `AzureHound` – kuhesabu orodha za Entra ID
* **SoaPy + BOFHound** – ukusanyaji wa ADWS (angalia kiungo kilicho juu)

> BloodHound CE `v8+` ilibadilisha umbizo la matokeo ya mkusanyaji OpenGraph ilipoanza kutumika. Baada ya kusasisha kutoka BloodHound ya zamani au usakinishaji wa awali wa CE, endesha tena ugunduzi kwa kutumia wakusanyaji wa sasa kabla ya kuleta data.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Hali za kawaida za SharpHound

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Wakusanyaji huzalisha JSON ambayo huingizwa kupitia kiolesura cha BloodHound.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound kutoka kwa mashine pangishi ya Windows isiyounganishwa kwenye kikoa

Ikiwa mashine pepe ya mwendeshaji haijaunganishwa kwenye kikoa lengwa, elekeza DNS kwenye DC, anzisha ganda la **mtandao pekee** , thibitisha kuwa unaweza kuona `SYSVOL`/`NETLOGON` kwenye DC, kisha ukusanye data kutoka kikoa cha mbali:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Hii ni muhimu kwa mashine za muda za kurukia au vituo vya kazi vya waendeshaji ambavyo havipaswi kuunganishwa kwenye kikoa.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Ukusanyaji wa mifumo mbalimbali kutoka Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` ni chaguo-msingi zuri unapotaka matokeo yanayooana na CE kutoka kwa mashine pangishi isiyo ya Windows.<sup>[[2]](#references)</sup> `NetExec` ni rahisi unapoitumia tayari kuthibitisha LDAP au kufanya mashambulizi ya kubahatisha nenosiri, na unapotaka kuleta grafu haraka. Kwa seti za data zisizo za AD, BloodHound OpenGraph inaweza kupanuliwa kwa kutumia wakusanyaji kama vile [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (kuweka kipaumbele kwa njia za OpenGraph)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) hutumika juu ya BloodHound CE/OpenGraph grafu inapokuwa kubwa mno kuichunguza mwenyewe. Badala ya kuuliza tu ikiwa mtawala mmoja anaweza kufikia lengwa moja, hukokotoa njia fupi zaidi kutoka kwa watumiaji na kompyuta nyingi zenye marupurupu machache hadi kwenye vitu vyenye thamani kubwa, na kuweka pamoja njia zinazotumia kingo zilezile, na kuibainisha sehemu ya pamoja ya kizuizi inayopaswa kurekebishwa kwanza.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Data za `MSSQLHound` na `ConfigManBearPig` zikiingizwa, ugunduzi mmoja unaweza kuvuka [AD CS](ad-certificates.md), [matumizi mabaya ya MSSQL AD](abusing-ad-mssql.md), na [njia za mashambulizi ya SCCM](sccm-management-point-relay-sql-policy-secrets.md) badala ya kuyaacha kama vidokezo tofauti.<sup>[[4]](#references)</sup> Mfano wa njia ya pamoja:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Fuatilia **muktadha halisi wa usalama** katika kila ukingo. Njia inakuwa muhimu kwa kikoa mara tu mpito mmoja unapotekelezwa kwa utambulisho wa kikoa wenye marupurupu, hata ikiwa ilianza kwa mtumiaji wa kawaida.
- Matokeo yaliyowekwa pamoja yanafaa kwa **urekebishaji wa sehemu za kizuizi**: kuondoa ruhusa moja ya kujifanya mtumiaji mwingine wa SQL, uaminifu wa seva zilizounganishwa, njia ya matumizi mabaya ya kiolezo cha cheti, au mgawo mmoja wa SCCM kunaweza kufuta njia nyingi fupi zaidi kwa wakati mmoja.
- Panga upya kipaumbele cha matokeo ya "wastani" kwa kutumia **muktadha wa grafu**. Kuzima uwekaji sahihi wa SMB, kufichuliwa kwa WebClient, makosa ya ukabidhi, au seva za SQL zinazoweza kushambuliwa kwa relay ya NTLM kunastahili kipaumbele cha juu zaidi ikiwa nodi iliyodhibitiwa ina njia za kuendelea hadi kwa Wasimamizi wa Kikoa, Vidhibiti vya Kikoa, CA, au seva za tovuti za SCCM.
- Ikiwa pia una matokeo ya `NTDS.dit` na faili ya pot ya hashcat, `--pwd` hulinganisha manenosiri yaliyofumbuliwa na sifa za BloodHound ili uweze kutofautisha haraka matumizi ya kawaida ya nenosiri tena na vitambulisho vilivyofumbuliwa vya akaunti zenye marupurupu, zinazoweza kushambuliwa kwa Kerberoast, zinazoweza kushambuliwa kwa AS-REP roast, au zinazohusika katika njia.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Ukusanyaji wa marupurupu na haki za kuingia

**Marupurupu ya tokeni** za Windows (kwa mfano, `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) yanaweza kukwepa ukaguzi wa DACL, kwa hivyo kuyapanga katika kikoa chote hufichua kingo za LPE za ndani ambazo grafu za ACL pekee hukosa. **Haki za kuingia** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` na zinazolingana nazo za `SeDeny*`) hutekelezwa na LSA kabla hata tokeni haijaundwa, na vizuizi hupewa kipaumbele, kwa hivyo hudhibiti kwa kiasi kikubwa uhamaji wa pembeni (kuingia kupitia RDP/SMB/kazi zilizoratibiwa/huduma).<sup>[[3]](#references)</sup>

**Endesha wakusanyaji kwa marupurupu yaliyoinuliwa** inapowezekana: UAC huunda tokeni iliyochujwa kwa wasimamizi wanaoingia kwa njia ya mwingiliano (kupitia `NtFilterToken`), na kuondoa marupurupu nyeti na kuweka SID za msimamizi katika hali ya deny-only. Ukiorodhesha marupurupu kutoka kwenye ganda lisiloinuliwa, marupurupu yenye thamani kubwa hayataonekana na BloodHound haitaingiza kingo hizo.<sup>[[3]](#references)</sup>

Sasa kuna mikakati miwili inayokamilishana ya ukusanyaji wa SharpHound:<sup>[[3]](#references)</sup>

- **Uchanganuzi wa GPO/SYSVOL (wa siri, wenye ruhusa chache):**
  1. Orodhesha GPO kupitia LDAP (`(objectCategory=groupPolicyContainer)`) na usome `gPCFileSysPath` ya kila moja.
  2. Pata `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` kutoka SYSVOL na uchanganue sehemu ya `[Privilege Rights]` inayohusisha majina ya haki za upendeleo/kuingia na SID.
  3. Tatua viungo vya GPO kupitia `gPLink` kwenye OU/tovuti/vikoa, orodhesha kompyuta katika kontena zilizounganishwa, na uhusishe haki hizo na mashine hizo.
  4. Faida: hufanya kazi kwa mtumiaji wa kawaida na haisikiki; hasara: huona tu haki zinazosambazwa kupitia GPO (marekebisho ya ndani hayataonekana).

- **Uorodheshaji wa LSA RPC (wenye kelele, sahihi):**
  - Kutoka kwenye muktadha wenye haki za msimamizi wa ndani kwenye lengo, fungua Sera ya Usalama ya Ndani na uite `LsaEnumerateAccountsWithUserRight` kwa kila haki ya upendeleo/kuingia ili kuorodhesha wahusika waliokabidhiwa kupitia RPC.
  - Faida: hunasa haki zilizowekwa ndani au nje ya GPO; hasara: trafiki ya mtandao yenye kelele na hitaji la haki za msimamizi kwenye kila seva pangishi.

**Mfano wa njia ya matumizi mabaya inayoonyeshwa na kingo hizi:** `CanRDP` ➜ seva pangishi ambayo mtumiaji wako pia ana `SeBackupPrivilege` ➜ anzisha ganda lenye mamlaka ya juu ili kuepuka tokeni zilizochujwa ➜ tumia semantiki za chelezo kusoma hive za `SAM` na `SYSTEM` licha ya DACL zenye vizuizi ➜ toa data na uendeshe `secretsdump.py` nje ya mtandao ili kupata heshi ya NT ya Msimamizi wa ndani kwa ajili ya kusogea pembeni/kuongeza mamlaka.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Kuweka Kerberoasting katika vipaumbele kwa kutumia BloodHound

Tumia muktadha wa grafu ili kuelekeza roasting:

1. Kusanya mara moja kwa kutumia mkusanyaji anayooana na ADWS, kisha fanyia kazi nje ya mtandao:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Leta ZIP, weka alama kuwa mhusika aliyeathiriwa anamilikiwa, kisha endesha hoja zilizojengewa ndani (*Watumiaji Wanaoweza Kufanyiwa Kerberoasting*, *Njia Fupi Zaidi kwa Wasimamizi wa Kikoa*) ili kubaini akaunti za SPN zenye haki za msimamizi/miundombinu.
3. Panga SPN kwa ukubwa wa athari; kagua `pwdLastSet`, `lastLogon`, na aina za usimbaji fiche zinazoruhusiwa kabla ya kuvunja nenosiri.
4. Omba tiketi zilizochaguliwa pekee, zivunje nje ya mtandao, kisha uliza upya BloodHound kwa kutumia ufikiaji mpya:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) huhesabu **Vipengee vya Sera ya Kikundi** na kuangazia usanidi usio sahihi.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) hufanya **ukaguzi wa afya** wa Active Directory na kutengeneza ripoti ya HTML yenye ukadiriaji wa hatari.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [BloodHound Community Edition v8 Yazinduliwa ikiwa na OpenGraph: Njia za Mashambulizi ya Utambulisho Zaidi ya Active Directory na Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Zaidi ya ACL: Kuchora Ramani ya Njia za Kuongeza Mamlaka katika Windows kwa BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: Kuchora Ramani ya Njia za Mashambulizi za OpenGraph katika BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
