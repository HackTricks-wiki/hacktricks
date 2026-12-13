# <span class="translation-source-anchor" id="mythic"></span>Mities

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Wat is Mythic?

Mythic is ’n oopbron-, modulêre, samewerkende bevel-en-beheerraamwerk (C2) wat vir rooi-span-oefeninge ontwerp is. Dit stel operateurs in staat om agente (loonvragte) op verskillende bedryfstelsels, insluitend Windows, Linux en macOS, te bestuur en te ontplooi. Mythic bied ’n blaaierkoppelvlak vir taaktoewysing aan verskeie operateurs, lêerhantering, SOCKS/rpfwd-bestuur en die generering van loonvragte.

Anders as monolitiese raamwerke, verskaf die Mythic-bewaarplek self **nie** loonvragtipes of C2-profiele nie. Agente, omhulsels en C2-profiele word gewoonlik as eksterne komponente geïnstalleer en kan onafhanklik van Mythic se kern opgedateer word.

### <span class="translation-source-anchor" id="installation"></span>Installasie

Volg die instruksies op die amptelike **[Mythic-bewaarplek](https://github.com/its-a-feature/Mythic)** om Mythic te installeer. ’n Algemene aanvangsproses vanuit die Mythic-gids is:

```bash
sudo make
sudo ./mythic-cli start
```

As Mythic reeds loop, kan jy gewoonlik ’n nuwe agent of profiel byvoeg met `./mythic-cli install github ...` en dan Mythic herbegin of net die nuwe komponent direk begin.

### <span class="translation-source-anchor" id="agents"></span>Agente

Mythic ondersteun verskeie agente, naamlik die **loonvragte wat take op die gekompromitteerde stelsels uitvoer**. Elke agent kan vir spesifieke behoeftes aangepas word en op verskillende bedryfstelsels loop.

Mythic het by verstek geen agente geïnstalleer nie. Die oopbronagente van die gemeenskap is beskikbaar by [**https://github.com/MythicAgents**](https://github.com/MythicAgents), en die [**gemeenskapsfunksiematriks**](https://mythicmeta.github.io/overview/agent_matrix.html) is nuttig om vinnig te kyk watter bedryfstelsels, loonvragformate, omhulsels en C2-profiele ondersteun word.<sup>[[1]](#references)</sup>

Om ’n agent uit daardie organisasie te installeer, kan jy die volgende uitvoer:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

Die `sudo -E`-vorm is nuttig wanneer jy vanuit ’n nie-wortelomgewing installeer. Jy kan nuwe agente met die vorige opdrag byvoeg, selfs al loop Mythic reeds.

### <span class="translation-source-anchor" id="c2-profiles"></span>C2-profiele

C2-profiele in Mythic bepaal **hoe agente met die Mythic-bediener kommunikeer**. Hulle spesifiseer die kommunikasieprotokol, enkripsiemetodes en ander instellings. Jy kan C2-profiele deur die Mythic-webkoppelvlak skep en bestuur.

Mythic word by verstek sonder profiele geïnstalleer, maar dit is moontlik om sommige profiele vanaf die repo [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) af te laai deur die volgende uit te voer:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Huidige profiele om as operateur in gedagte te hou:

- [`http`](https://github.com/MythicC2Profiles/http): basiese asinkrone GET-/POST-verkeer.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): meer buigsame HTTP-verkeer met verskeie terugroepdomeine, oorskakeling by foute/ronde-robin-rotasie, pasgemaakte opskrifte/navraagparameters en boodskaptransformasies (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) wat in koekies, opskrifte, navraagparameters of die inhoud geplaas word.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): JSON/TOML-aangedrewe vormgewing van HTTP-boodskappe wanneer die statiese `http`-profiel te maklik herkenbaar is.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Huidige platformnotas

- Baie openbare agente en profiele installeer nou met voorafgeboude afgeleë houerbeelde.
  As jy ’n komponent forkeer of dit plaaslik regmaak en Mythic steeds die ou
  gedrag gebruik, ondersoek die gegenereerde `.env`-inskrywings vir `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT`, en `*_USE_VOLUME`; as jy 
  `*_USE_BUILD_CONTEXT="true"` aktiveer, laat dit Mythic gewoonlik herbou vanuit jou
  plaaslike Docker-konteks eerder as om stilweg die afgeleë beeld te hergebruik.
- Blaaier skrifte is een van Mythic se waardevolste lewensgehaltekenmerke
  vir operateurs: dit kan rou opdraguitvoer omskep in tabelle, skermskoot
  kykers, aflaaiskakels, soekskakels en knoppies wat opvolgtake direk vanuit die
  UI uitreik. Huidige Mythic-bouweergawes laat elke operateur toe om
  hul eie skrifte te behou, dit globaal of per taak aan of af te skakel, en die beste resultate te kry
  wanneer agente gestruktureerde JSON in plaas van gewone teks terugstuur. Dit is veral
  nuttig vir herhalende `ls`-, `ps`-, triage- en lêerblaaierwerkvloeie.<sup>[[4]](#references)[[6]](#references)</sup>
- Nuwer Mythic-bouweergawes ondersteun ook interaktiewe taakuitreiking en Push C2-patrone
  wat die behoefte aan `sleep 0`-polling tydens PTY/SOCKS/rpfwd-intensiewe
  bedrywighede verminder. Wanneer ’n agent/profiel dit ondersteun, verg dit gewoonlik minder hulpbronne
  as om die bediener voortdurend met inboekings te bestook net om ’n interaktiewe
  kanaal bruikbaar te hou.<sup>[[3]](#references)</sup>
- Huidige Mythic-bouers uit die 3.4-era is meer konteksbewus as wat ouer beskrywings
  laat blyk: bouparameters kan nou gegroepeer of versteek word op grond van die gekose bedryfstelsel
  of ander bouopsies, en loonvragtipes kan aandui of hulle
  veelvuldige C2-profiele of veelvuldige gevalle van dieselfde C2 in een bou ondersteun, en
  C2-parameterafwykings laat ’n agent toe om velde te versteek wat dit nie werklik
  implementeer nie. Dit maak saak wanneer jy wissel tussen `http`, `httpx`, `smb`,
  `tcp` en `websocket`, want die veilige/geldige bouopsies is nie meer ’n
  plat, statiese vorm nie.<sup>[[5]](#references)</sup>
- As jy ’n pasgemaakte agent/profiel-paar bou en nie Mythic se
  JSON-boodskapformaat of verstek-kriptografie op die draad wil hê nie, gebruik ’n
  `translation_container`: Mythic verwyder die UUID en stuur die geënkripteerde blob en
  sleutelmateriaal via gRPC aan die vertaler oor, en verwag agent-eie grepe
  terug. Dit is die netjiese manier om binêre protokolle, pasgemaakte raamvorming of
  enkripsie aan die agentkant te ondersteun sonder om die hele bediener te herskryf.
- Onthou dat gekoppelde/P2P-terugroepe nie net take heen en weer stuur nie. Mythic se
  `get_tasking`-vloei kan ook antwoorde saam met `delegates`-, `socks`-,
  `rpfwd`- en `interactive`-data dra. In die praktyk kan een uitgaande terugroep innerlike terugroepe
  en skakels vir laterale beweging in dieselfde poll-lus bedien; as die kind-
  agente hul eie periodieke inboekings uitvoer, keer `get_delegate_tasks=false` dat
  die ouer per ongeluk die innerlike terugroep se werk in die tou verbruik.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Omhulsel-loonvragte

Omhulsel-loonvragte laat jou toe om dieselfde agentlogika te behou terwyl jy die voorstelling op skyf verander wat afgelewer of behou word.

- `service_wrapper`: omskep ’n ander loonvrag in ’n Windows-diensuitvoerbare lêer, wat nuttig is wanneer die uitvoeringspad ’n geldige diensbinêre lêer vereis.
- `scarecrow_wrapper`: omhul versoenbare dopkode met die ScareCrow-laaier om laaiergesteunde uitvoere soos EXE/DLL/CPL te genereer.

## [Apollo-agent](https://github.com/MythicAgents/Apollo)

Apollo is ’n Windows-agent, geskryf in C# met die .NET Framework 4.0, wat ontwerp is vir gebruik in SpecterOps se opleidingsaanbiedinge.<sup>[[2]](#references)</sup>

Installeer dit met:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Huidige bou-/profielaantekeninge

- Apollo kan tans `WinExe`-, `Shellcode`-, `Service`- en `Source`-ladinge uitstuur.
- Die Apollo-profiele wat die meeste gebruik word, is `http`, `httpx`, `smb`, `tcp` en `websocket`.
- `httpx` is gewoonlik die meer buigsame opsie wanneer jy domeinrotasie, instaanbedienerondersteuning, pasgemaakte boodskapplasing en boodskaptransformasies nodig het, eerder as die ouer statiese `http`-profiel.
- Apollo is een van die gemeenskapsagente met die meeste funksies en bied tans Mythic-kant-integrasies soos blaaier-skripte, lêer-/prosesblaaieraansigte, skermkiekies, sleutelaantekening, SOCKS, rpfwd, Push C2 en P2P-roetering.
- Apollo ondersteun omhulsel-loonvragte soos `service_wrapper` en `scarecrow_wrapper`.
- Apollo ondersteun dinamiese laai van opdragte, sodat jy die aanvanklike loonvrag klein kan hou en later ekstra opdragte of Forge-modules kan laai, eerder as om elke vermoë ná uitbuiting in die eerste bouwerk saam te stel.
- Wanneer dopkode-uitvoer gegenereer word, bied Apollo se huidige bouer ook Donut-formaatkeuses (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) en Donut-omseilgedrag (`None`, `Abort on fail`, `Continue on fail`). Dit is nuttig as die uiteindelike doel is om die dopkode weer te omhul met `service_wrapper`, `scarecrow_wrapper` of 'n pasgemaakte laaier.
- `register_file` en `register_assembly` is die voorbereidingsprimitiewe vir `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` en `powerpick`. In huidige Apollo-bouweergawes word hierdie voorbereide artefakte aan die kliëntkant as DPAPI-beskermde AES256-blobs gekas.
- Die resultate van `ls` en `ps` integreer besonder goed met Mythic se blaaier-skripte en lêer-/prosesblaaier, wat operateurtriage merkbaar versnel in samewerkende operasies.
- Apollo se vurk-en-loop-take erf hul instellings vir die offerproses vanaf
  `spawnto_x86` / `spawnto_x64`, erf die keuse van die ouerproses vanaf `ppid`, en
  gebruik dan die tans gekose inspuitingsprimitief. In die praktyk beteken dit
  dat jou OPSEC-instellings vir een opdrag dikwels ook `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` en `spawn` op dieselfde
  tyd beïnvloed.
- Tans gedokumenteerde Apollo-inspuitingsagterkante sluit in `CreateRemoteThread`,
  `QueueUserAPC` (early-bird-styl) en `NtCreateThreadEx` via stelseloproepe. Gebruik
  `get_injection_techniques` voor raserige uitbuiting ná toegang, en
  `set_injection_technique` as jy wil oorskakel van 'n primitief wat
  bots met die teiken of die opdrag wat jy wil uitvoer.
- `blockdlls` raak slegs offerprosesse wat vir uitbuiting ná toegang geskep word
  se take. Saam met 'n minder verdagte `spawnto_x64`-teiken as die verstek-
  blote `rundll32.exe`, is dit een van die maklikste Apollo-kant-veranderings om aan te bring
  voordat take met baie assembly/PowerShell uitgevoer word.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Boupyplyn vir 'n .NET-agent wat opsporing in ag neem

'n Apollo-vurk wat opsporing in ag neem, moet as 'n **probleem van die hele boustelsel** beskou word, nie as 'n finale `obfuscate.exe`-stap nie. Hierdie gevallestudie vul die algemene [metodologie vir AV-ontduiking](av-bypass.md) en die [.NET-inspeksienutsgoed](../reversing/reversing-tools-basic-methods/README.md) aan: veranderinge aan draadidentifiseerders, IL-metadata, afhanklikheidverpakking, refleksie en dinamies saamgestelde take vorm een verenigbaarheidsgrens.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>YARA-bewuste protokolwysiging

Ondersoek openbare lêer-/geheuereëls voordat jy kode verander. Elastic se `Multi_Trojan_Mythic_4beb7e17` pas byvoorbeeld wanneer enige **7 van 11** Mythic-JSON-/aksiestrings teenwoordig is, waaronder `task_id`, `post_response`, `c2_profile`, `get_tasking` en `get_delegate_tasks`. As jy genoeg velde hernoem, kan dit daardie drempel omseil, maar dit is protokolwaardes, nie kosmetiese simbole nie: die agent en die ooreenstemmende bediener-/profielimplementering moet saam verander.<sup>[[7]](#references)[[8]](#references)</sup>

Dit verwyder slegs een statiese kenmerkstel. Kontrolefrekwensie, boodskapvorm, taak-/antwoordvloei en stringheropbou tydens looptyd kan steeds gedrags- of geheue-aanwysers wees; daarom, valideer beide die geboude artefak en 'n uitgevoerde terugroep, eerder as om 'n skoon stringskandering as sukses te beskou.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Voeg saam voordat globale transformasies toegepas word

Hulpbron-inbedding met nutsprogramme soos Costura laat metgeselassemblies as saamgeperste hulpbronne agter. ’n Verduisteraar wat slegs die buitenste module besoek, mis dus hul tipename en metadata; as elke DLL afsonderlik verduister word, kan dit eerder onversoenbare name aan kontrakte tussen assemblies toeken. Voeg eers bou-uitsette op IL-vlak saam (byvoorbeeld met [ILRepack](https://github.com/gluck/il-repack)), en pas dan een hernoemingskaart op die resulterende module toe.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

’n Pasgemaakte deurgang kan [dnlib](https://github.com/0xd4d/dnlib) vir bestuurde IL-/metadatatransformasies en [AsmResolver](https://github.com/Washi1337/AsmResolver) vir PE-/hulpbron-kol-aanpassings ná skryf gebruik. In die gevallestudie het geskikte `ldstr`-instruksies verander in heelgetal-token-/dekripteerderoproepe, gerugsteun deur ’n nuwe 16-greep rollende XOR-sleutel, terwyl simbole en naamruimtes na geloofwaardige ondernemingsagtige name gekarteer is eerder as kort opeenvolgende identifiseerders. Ander deurlope het geselekteerde samesteller-/ontfoutereienskappe verwyder, verwysings na samevoeging/inbedding skoongemaak, hulpbronne hernoem en weergawe-inligting aangepas. Herbegin name, dooie kode en enkripsiemateriaal vir elke onafhanklike bou: die verandering van syferteks verwyder stabiele grepe, maar ’n stabiele dekripteerder of herkenbare transformasiepatroon is self ’n handtekening.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Hou dinamiese take met die loonvrag gesinchroniseer

Apollo kan taakbronkode aan die bedienerkant saamstel, die DLL-grepe stuur en dit met `Assembly.Load()` laai. Sodra die basiese agent se publieke tipes hernoem is, kan latere take wat teen die oorspronklike API saamgestel is, nie meer resolveer nie. Behandel die uitgevoerde hernoemingskaart as ’n loonvragspesifieke ABI-artefak:<sup>[[8]](#references)</sup>

1. Koppel die kaart en tipe-konteks aan die presiese loonvrag-/bou-identifiseerder.
2. Haal vir elke taakbou daardie kaart op en herskryf ’n tydelike bronboom.
3. Herskryf slegs opgeloste verwysings na naamruimtes, tipes, geneste/generiese tipes, velde en eienskappe, en stel dan saam teen die verduisterde, saamgevoegde assembly.
4. Verwerp ontbrekende of onverwante kaarte voordat take afgelewer word, en voer ná samestelling ’n inisialisasietoets uit.

Blinde globale vervanging is onveilig omdat ’n identifiseerder ook in ’n string, plaaslike verklaring, lidtoegang, raamwerktipe of onverwante naamruimte kan voorkom. As ’n teks-/regex-herskrywer behou word, beskerm daardie kontekste uitdruklik en toets dit vir regressies elke keer wanneer die kaartskeema of ’n hernoemingsdeurgang verander.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Maak refleksiekontrakte onafhanklik van naamruimtes

Ontdekkingskode wat `t.FullName.StartsWith("Tasks.")` nagaan, maak die naamruimte deurslaggewend en faal ná die herkarakterisering van naamruimtes. Ontdek eerder op grond van ’n stabiele tipeverhouding, terwyl klasname vir opdragte behou word as versending steeds `t.Name` gebruik:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Handhaaf ’n uitdruklike toelaatlys van refleksiesigbare name, serialiseerdervelde, toegangspunte en API’s tussen assemblies wat nie hernoem mag word nie. Dekompileer laastens die resultaat met ILSpy/dnSpy, skandeer beide lêer- en geheuevoorstellings en toets elke opdrag-/laaierpad in ’n EDR-laboratorium; ’n Bou wat suksesvol begin, kan steeds take bevat wat deur hernoeming gebreek is, of gedrag wat eers ná uitvoering opgespoor word.<sup>[[8]](#references)</sup>

Hierdie agent het baie opdragte wat dit baie soortgelyk aan Cobalt Strike se Beacon maak, met ’n paar ekstras. Dit ondersteun onder meer:

### <span class="translation-source-anchor" id="common-actions"></span>Algemene handelinge

- `cat`: Druk die inhoud van 'n lêer af
- `cd`: Verander die huidige werkgids
- `cp`: Kopieer ’n lêer van een ligging na ’n ander
- `ls`: Lys lêers en gidse in die huidige gids of gespesifiseerde pad
- `ifconfig`: Kry netwerkadapters en -koppelvlakke
- `netstat`: Kry inligting oor TCP- en UDP-verbindings
- `pwd`: Druk die huidige werkgids af
- `ps`: Lys lopende prosesse op die teikenstelsel (met bykomende inligting)
- `jobs`: Lys alle lopende take wat met langlopende taakuitvoering verband hou
- `download`: Laai ’n lêer van die teikenstelsel na die plaaslike masjien af
- `upload`: Laai ’n lêer vanaf die plaaslike masjien na die teikenstelsel op
- `reg_query`: Doen navraag oor registersleutels en -waardes op die teikenstelsel
- `reg_write_value`: Skryf ’n nuwe waarde na ’n gespesifiseerde registersleutel
- `sleep`: Verander die agent se slaapinterval, wat bepaal hoe gereeld dit by die Mythic-bediener aanmeld
- En baie ander; gebruik `help` om die volledige lys beskikbare opdragte te sien.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Voorregte-eskalasie

- `getprivs`: Aktiveer soveel moontlik voorregte op die huidige draadtoken
- `getsystem`: Maak ’n handvatsel na winlogon oop en dupliseer die token, wat voorregte effektief tot SYSTEM-vlak eskaleer
- `make_token`: Skep ’n nuwe aanmeldingsessie en pas dit op die agent toe, sodat ’n ander gebruiker nageboots kan word
- `steal_token`: Steel ’n primêre token van ’n ander proses, sodat die agent die gebruiker van daardie proses kan naboots
- `pth`: ’n Pass-the-Hash-aanval, waardeur die agent as ’n gebruiker kan staaf met behulp van hul NTLM-hash, sonder dat die gewone tekswagwoord nodig is
- `mimikatz`: Voer Mimikatz-opdragte uit om geloofsbriewe, hashes en ander sensitiewe inligting uit die geheue of die SAM-databasis te onttrek
- `rev2self`: Stel die agent se token terug na sy primêre token, wat voorregte effektief tot die oorspronklike vlak laat terugval
- `ppid`: Verander die ouerproses vir naverkenningstake deur ’n nuwe ouerproses-ID te spesifiseer, wat beter beheer oor die taakuitvoeringskonteks moontlik maak
- `printspoofer`: Voer PrintSpoofer-opdragte uit om sekuriteitsmaatreëls van die drukspoeler te omseil, wat voorregte-eskalasie of kode-uitvoering moontlik maak
- `dcsync`: Sink ’n gebruiker se Kerberos-sleutels na die plaaslike masjien om wagwoorde vanlyn te kraak of verdere aanvalle uit te voer
- `ticket_cache_add`: Voeg ’n Kerberos-kaartjie by die huidige aanmeldingsessie of ’n gespesifiseerde sessie, sodat die kaartjie hergebruik of nabootsing moontlik is

### <span class="translation-source-anchor" id="process-execution"></span>Prosesuitvoering

- `assembly_inject`: Laat toe dat ’n .NET-samestellingslaaier in ’n afgeleë proses ingevoeg word
- `blockdlls`: Verhoed dat DLL-lêers wat nie deur Microsoft onderteken is nie, in na-uitbuitingsake gelaai word
- `execute_assembly`: Voer ’n .NET-samestelling in die konteks van die agent uit
- `execute_coff`: Voer ’n COFF-lêer in die geheue uit, sodat saamgestelde kode in die geheue uitgevoer kan word
- `execute_pe`: Voer ’n onbeheerde uitvoerbare lêer (PE) uit
- `keylog_inject`: Voeg ’n sleutelregistreerder in ’n ander proses in en stroom die toetsaanslae terug na Mythic se sleutelregistrasieweergave
- `screenshot` / `screenshot_inject`: Neem die huidige werkskerm direk vas of
  deur ’n skermskootsamestelling in ’n teikenproses/-sessie in te voeg
- `get_injection_techniques`: Wys beskikbare invoegtegnieke en die een wat tans gekies is
- `inline_assembly`: Voer ’n .NET-samestelling in ’n weggooibare AppDomain uit, sodat kode tydelik uitgevoer kan word sonder om die agent se hoofproses te beïnvloed
- `register_assembly`: Registreer ’n .NET-samestelling vir latere uitvoering
- `register_file`: Registreer ’n lêer in die agentkas vir latere `execute_*`- of PowerShell-taaktoewysing
- `run`: Voer ’n binêre lêer op die teikenstelsel uit deur die stelsel se PATH te gebruik om die uitvoerbare lêer te vind
- `set_injection_technique`: Verander die invoegprimitief wat deur na-uitbuitingsake gebruik word
- `shinject`: Voeg dopkode in ’n afgeleë proses in, sodat arbitrêre kode in die geheue uitgevoer kan word
- `inject`: Voeg agent-dopkode in ’n afgeleë proses in, sodat die agent se kode in die geheue uitgevoer kan word
- `spawn`: Skep ’n nuwe agentsessie in die gespesifiseerde uitvoerbare lêer, sodat dopkode in ’n nuwe proses uitgevoer kan word
- `spawnto_x64` en `spawnto_x86`: Verander die verstekbinêre lêer wat in na-uitbuitingsake gebruik word na ’n gespesifiseerde pad, eerder as om `rundll32.exe` sonder parameters te gebruik, wat baie opvallend is.

### <span class="translation-source-anchor" id="mythic-forge"></span>Mitiese Smee

Dit laat toe dat **COFF-/BOF-lêers gelaai word** vanaf die Mythic Forge, ’n bewaarplek van vooraf saamgestelde loonvragte en nutsmiddels wat op die teikenstelsel uitgevoer kan word. Met al die opdragte wat gelaai kan word, sal dit moontlik wees om algemene aksies uit te voer deur hulle as BOF’s in die huidige agentproses uit te voer (gewoonlik met beter OPSEC as wanneer ’n aparte proses begin word).

Begin hulle installeer met:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Gebruik dan `forge_collections` om die COFF/BOF-modules van die Mythic Forge te vertoon, sodat jy hulle kan kies en in die agent se geheue laai vir uitvoering. By verstek word die volgende 2 versamelings in Apollo bygevoeg:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Nadat ’n module gelaai is, verskyn dit in die lys as nog ’n opdrag, soos `forge_bof_sa-whoami` of `forge_bof_sa-netuser`.

Vir BOF’s, onthou dat Forge **nie** bloot een plat argumentstring aan Apollo deurgee nie
 . Dit karteer BOF-parameters na Mythic se getikte skikkingformaat en
 stuur dit dan deur na Apollo se `execute_coff`-vloei. As ’n BOF wat deur Forge gelaai is
 vreemd optree, gaan die verwagte BOF-argumenttipes / toegangspunt na, eerder as net
 die opdragreël wat jy ingetik het. Let ook daarop dat Apollo se nuwer BOF-laaier
 argumenthantering verander het in vergelyking met veel ouer weergawes uit die 2.3.1-era; verouderde BOF’s of
 ou versamelings kan dus misluk bloot omdat die verwagtings vir rangskikking verander het.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>PowerShell- en skripuitvoering

- `powershell_import`: Voer ’n nuwe PowerShell-skrip (.ps1) in die agentkas in vir latere uitvoering
- `powershell`: Voer ’n PowerShell-opdrag in die konteks van die agent uit, wat gevorderde skripwerk en outomatisering moontlik maak
- `powerpick`: Spuit ’n PowerShell-laaier-samestelling in ’n opofferingsproses in en voer ’n PowerShell-opdrag uit (sonder PowerShell-registrasie).
- `psinject`: Voer PowerShell in ’n gespesifiseerde proses uit, wat doelgerigte uitvoering van skripte in die konteks van ’n ander proses moontlik maak
- `shell`: Voer ’n shell-opdrag in die konteks van die agent uit, soortgelyk aan die uitvoering van ’n opdrag in cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Laterale beweging

- `jump_psexec`: Gebruik die PsExec-tegniek om lateraal na ’n nuwe gasheer te beweeg deur eers die Apollo-agentuitvoerbare lêer (apollo.exe) daarheen te kopieer en dit uit te voer.
- `jump_wmi`: Gebruik die WMI-tegniek om lateraal na ’n nuwe gasheer te beweeg deur eers die Apollo-agentuitvoerbare lêer (apollo.exe) daarheen te kopieer en dit uit te voer.
- `link` en `unlink`: Skep en verbreek P2P-skakels (byvoorbeeld oor SMB/TCP) tussen terugroepe.
- `wmiexecute`: Voer ’n opdrag op die plaaslike of gespesifiseerde afgeleë stelsel uit met WMI, met opsionele aanmeldbewyse vir nabootsing.
- `net_dclist`: Kry ’n lys domeinbeheerders vir die gespesifiseerde domein; nuttig om moontlike teikens vir laterale beweging te identifiseer.
- `net_localgroup`: Lys plaaslike groepe op die gespesifiseerde rekenaar en gebruik localhost as verstek indien geen rekenaar gespesifiseer is nie.
- `net_localgroup_member`: Kry die plaaslike groeplidmaatskap vir ’n gespesifiseerde groep op die plaaslike of afgeleë rekenaar, sodat gebruikers in spesifieke groepe opgespoor kan word.
- `net_shares`: Lys afgeleë delings en hul toeganklikheid op die gespesifiseerde rekenaar; nuttig om moontlike teikens vir laterale beweging te identifiseer.
- `socks`: Aktiveer ’n SOCKS 5-versoenbare instaanbediener op die teikennetwerk, sodat verkeer deur die gekompromitteerde gasheer getonnel kan word. Versoenbaar met nutsprogramme soos proxychains.
- `rpfwd`: Begin luister op ’n gespesifiseerde poort op die teikengasheer en stuur verkeer deur Mythic na ’n afgeleë IP-adres en poort aan, sodat afgeleë toegang tot dienste op die teikennetwerk moontlik is.
- `listpipes`: Lys alle benoemde pype op die plaaslike stelsel; dit kan nuttig wees vir laterale beweging of voorregte-eskalasie deur met IPC-meganismes te kommunikeer.

Vir die laervlak-WMI-uitvoeringsprimitiewe wat onder `jump_wmi` of `wmiexecute` gebruik word, raadpleeg [WmiExec](lateral-movement/wmiexec.md). Vir breër pivotpatrone, raadpleeg [Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Diverse opdragte
- `help`: Vertoon gedetailleerde inligting oor spesifieke opdragte of algemene inligting oor al die beskikbare opdragte in die agent.
- `clear`: Merk take as 'cleared' sodat agente dit nie kan optel nie. Jy kan `all` spesifiseer om alle take skoon te maak, of `task Num` om 'n spesifieke taak skoon te maak.  


## [Poseidon-agent](https://github.com/MythicAgents/poseidon)

Poseidon is 'n Golang-agent wat in **Linux- en macOS** -uitvoerbare lêers saamgestel word.

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Huidige bou-/profielaantekeninge

- Huidige Poseidon-bouweergawes teiken Linux en macOS op sowel `x86_64` as `arm64`.
- Ondersteunde uitvoerformate sluit inheemse uitvoerbare lêers in, sowel as gedeelde-biblioteekagtige uitvoere soos `dylib` en `so`.
- Poseidon ondersteun `http`, `websocket`, `tcp` en `dynamichttp`, en huidige bouers bied multi-uitganginstellings soos `egress_order` en foutoordragdrempels.
- Poseidon se huidige vermoëmetagegewens adverteer ook blaaierskrifte, blaaierintegrasie vir lêers/prosesse, interaktiewe taaktoewysing, sleutelaantekening, skermkiekies, Push C2, SOCKS, rpfwd en P2P, sodat dit as 'n werklike Linux-/macOS-pivotnodus kan funksioneer eerder as net 'n eenvoudige afstanddop.
- Bou-tydopsies soos `proxy_bypass` en `garble` is die moeite werd om na te gaan wanneer jy óf skoner netwerkgedrag óf ekstra Go-binêre verduistering nodig het.
- `pty` is een van die nuttigste nuwer lewensgehalte-opdragte vir Linux-/macOS
  -bedrywighede, omdat dit 'n interaktiewe PTY oopmaak en 'n Mythic-kant
  -poort kan blootstel vir vollediger terminale interaksie sonder om op die ouer `sleep 0`
  + SOCKS-ompad.
- Poseidon se huidige dokumentasie is besonder interessant vir macOS-swaar
  -bedryfspraktyke: `jxa` voer JavaScript for Automation in geheue uit,
  `screencapture` neem die aangemelde lessenaar vas, `clipboard_monitor` stroom
  veranderinge aan die plakbord, `execute_library` laai 'n plaaslike dylib en roep 'n
  funksie daarin aan, en `libinject` dwing 'n afgeleë proses om 'n dylib vanaf skyf te
  laai.
- Vir langlopende take, onthou dat Poseidon na-uitbuitingswerk
  in goroutines/drade uitvoer wat samewerkend is, eerder as hard beëindigbaar. Die
  dokumentasie meld ook uitdruklik dat daar tans geen ingeboude agent
  -verduistering is nie, dus is bou-/profielvlak-bedryfspraktyke belangriker as met sterk
  verduisterde kommersiële inplantings.

Vir macOS-spesifieke bedryfspraktyke met Mythic-gesteunde bedrywighede, misbruik van JAMF of MDM-as-C2-idees, raadpleeg [macOS Red Teaming](../macos-hardening/macos-red-teaming/README.md).

Wanneer dit op Linux of macOS gebruik word, het dit 'n paar interessante opdragte:

### <span class="translation-source-anchor" id="common-actions-1"></span>Algemene handelinge

- `cat`: Druk die inhoud van 'n lêer af
- `cd`: Verander die huidige werkgids
- `chmod`: Verander die toestemmings van 'n lêer
- `config`: Bekyk die huidige konfigurasie en gasheerinligting
- `cp`: Kopieer ’n lêer van een ligging na ’n ander
- `curl`: Voer ’n enkele webversoek uit met opsionele opskrifte en metode
- `upload`: Laai ’n lêer na die teiken op
- `download`: Laai ’n lêer van die teikenstelsel na die plaaslike masjien af
- En nog baie meer

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Soek na sensitiewe inligting

- `triagedirectory`: Vind interessante lêers in ’n gids op ’n gasheer, soos sensitiewe lêers of aanmeldbesonderhede.
- `getenv`: Kry al die huidige omgewingsveranderlikes.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>macOS-spesifieke tegnieke

- `jxa`: Voer JavaScript vir outomatisering in die geheue uit via `OSAScript`, wat
  nuttig is vir inheemse macOS-na-uitbuiting sonder om afsonderlike skrip
  lêers neer te lê.
- `clipboard_monitor`: Monitor die knipbord en stuur veranderinge terug na Mythic,
  wat handig is vir werkvloei vir diefstal van aanmeldbesonderhede/-tokens wat op kopieer en plak staatmaak.
- `screencapture`: Neem die gebruiker se werkskerm op macOS vas.
- `execute_library`: Laai ’n dylib vanaf skyf en roep ’n spesifieke uitgevoerde funksie aan.
- `libinject`: Spuit ’n shellcode-stub in wat ’n ander macOS-proses dwing om ’n dylib vanaf skyf te laai.
- `persist_launchd`: Skep LaunchAgent-/LaunchDaemon-volharding direk vanaf die agent.

### <span class="translation-source-anchor" id="move-laterally"></span>Beweeg lateraal

- `ssh`: Koppel via SSH aan ’n gasheer met die aangewese aanmeldbewyse en open ’n PTY sonder om ssh te begin.
- `sshauth`: Koppel via SSH aan die gespesifiseerde gasheer/gashere met die aangewese aanmeldbewyse. Jy kan dit ook gebruik om ’n spesifieke opdrag op die afgeleë gashere via SSH uit te voer, of om lêers met SCP te kopieer.
- `link_tcp`: Koppel via TCP aan ’n ander agent en maak direkte kommunikasie tussen agente moontlik.
- `link_webshell`: Koppel aan ’n agent met die webshell-P2P-profiel en verkry sodoende afstandtoegang tot die agent se webkoppelvlak.
- `rpfwd`: Begin of stop ’n omgekeerde poortaanstuur en maak sodoende afstandtoegang tot dienste op die teikennetwerk moontlik.
- `socks`: Begin of stop ’n SOCKS5-instaanbediener op die teikennetwerk en maak sodoende tonnelverkeer deur die gekompromitteerde gasheer moontlik. Versoenbaar met nutsmiddels soos proxychains.
- `portscan`: Soek na oop poorte op gasheer/gashere; nuttig om moontlike teikens vir laterale beweging of verdere aanvalle te identifiseer.

### <span class="translation-source-anchor" id="process-execution-1"></span>Prosesuitvoering

- `shell`: Voer ’n enkele dopopdrag via /bin/sh uit, wat direkte uitvoering van opdragte op die teikenstelsel moontlik maak.
- `run`: Voer ’n opdrag vanaf skyf met argumente uit, wat die uitvoering van binaries of skrifte op die teikenstelsel moontlik maak.
- `pty`: Maak ’n interaktiewe PTY oop, wat direkte interaksie met die dop op die teikenstelsel moontlik maak.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: taakuitvoering onder toesig deur Mythic

[Sage](https://github.com/MythicAgents/sage) is ’n Mythic-kletshouer, nie ’n inplanting of ’n hulpmiddel vir aanvanklike toegang nie. Dit vereis Mythic v4.0.15 of later, en geloofsbriewe vir ’n modelverskaffer of ’n OpenAI-versoenbare eindpunt. Teikenaksies vereis ook ’n aktiewe terugbelverbinding van ’n loonvrag. Installeer Sage vanuit die Mythic-gids, skep ’n kletskanaal met die `Sage`-model en stel die model en geloofsbriewe op. Begin in die leesalleen-`conversation`-modus; skakel slegs oor na `supervised` wanneer jy gereed is om taakuitvoering goed te keur.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Gebruik hierdie werkvloei vir ’n gemagtigde AD-operasie wat deur ’n doelwit gerig word:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Bevestig dat die beoogde terugbelverbinding aktief is. Koppel BloodHound as Sage [aanvalspaaie](active-directory-methodology/bloodhound.md) moet navraag; klets onder toesig kan daarsonder werk. Die `collect-graph`-vermoë versamel gidsdata deur ’n terugbelverbinding en neem dit in BloodHound in, maar outomatiese versameling vereis ’n ondersteunde loonvragprofiel. Die gedokumenteerde profiele is Apollo en Merlin; slegs Apollo is in ’n lewendige omgewing gekwalifiseer.
2. Stel die kanaal op `supervised` en gebruik `/goal <scoped objective>` om ’n doelwit oor versoeke heen te behou. Vir ’n direkte taak, hersien die terugbelverbinding, opdrag en argumente op die Mythic-goedkeuringskaart. ’n Vermoëkaart kan verskeie onderliggende Mythic-take goedkeur, so ondersoek die omvang daarvan voordat jy dit aanvaar. Verwerp slaan daardie aksie oor; Reageer verskaf riglyne vir ’n nuwe voorstel.
3. Ondersoek `/state` ná elke sprong. Sage merk ’n vermoë slegs as bereik aan wanneer ’n verifieerder dit kan koppel aan Mythic-taakuitset, lêers, geloofsbriewe of terugbelrekords, of aan BloodHound-data wat deur ’n loonvrag versamel is. ’n Hangende ry voldoen nie aan ’n latere vermoë se voorvereiste nie. As ’n goedgekeurde taak sy wagtydperk bereik sonder bevestigde uitset, ondersoek sy Mythic-taak-ID voordat jy ’n nuwe poging goedkeur; die uitkoms is steeds onbekend.

Sage ontdek geïnstalleerde agente en hul opdragskemas vanuit Mythic, eerder as om ’n vaste loonvrag vir direkte take te vereis. Dit kontroleer die voorgestelde opdrag teen die terugbelverbinding se gelaaide opdragte en parameterskema. Outomatiese vermoëns is steeds afhanklik van loonvragspesifieke adapters; om ’n opdrag te ontdek, bewys nie dat elke vermoë met daardie agent werk nie.<sup>[[9]](#references)[[10]](#references)</sup> ’n Veranderde skema of binding aan ’n geregistreerde lêer stop ’n direkte taak sodat dit weer goedgekeur kan word. Die kanaaltoken benodig ook die ooreenstemmende Mythic-scope (`task.write` vir taakuitvoering, byvoorbeeld), anders word daardie beskermde nutsmiddel gedeaktiveer.<sup>[[9]](#references)[[11]](#references)</sup>

Sage se vermoëlaag kies aksies op grond van waargenome Mythic- en BloodHound-toestand en teken gevolge eers ná verifiëring aan. Sy `gpo-controlled-system-exec`-, `adcs-esc-certificate-enroll`- en `dcsync-account`-vermoëns vereis steeds die toepaslike toegang; hulle vervang nie die onderliggende [GPO-misbruik](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md)- of [DCSync](active-directory-methodology/dcsync.md)-voorvereistes nie.<sup>[[9]](#references)[[11]](#references)</sup>

Vir nutsmiddelondersteunde aksies, plaas ’n goedgekeurde binêre lêer in Sage se `Payload_Type/sage/tools/`-aflaaigebied. `/tools staged` lys beskikbare lêers. In toesigmodus kan Sage ’n ontbrekende lêer in Mythic se operasielêerbewaarplek plaas met `file.write`, sonder ’n aparte goedkeuringskaart; dit laai die lêer nie na ’n callback op nie en voer dit ook nie op ’n teiken uit nie. ’n Latere callback-taak vereis goedkeuring.<sup>[[9]](#references)[[11]](#references)</sup>

`auto`-modus skakel goedkeuring per aksie uit en is slegs in ’n GOAD-laboratorium getoets. ’n Kanaaldoel in `supervised`-modus skakel **nie** goedkeurings uit nie.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Mythic Community Agent-funksiematriks](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Apollo-LEESMY](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mythic v3.2-hoogtepunte: Interaktiewe taaktoewysing, Push C2 en dinamiese lêerblaaier](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Blaaier-skrifte - Mythic-dokumentasie](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Mythic 3.3->3.4-opdaterings](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Transformeer rooispanbedrywighede met Mythic se verborge juwele: Blaaier-skriptering](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic-beskermingsartefakte: Multi_Trojan_Mythic YARA-reëls](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Van vurk tot raamwerk: Wat die wysiging van Apollo ons oor agent-infiltrasie geleer het](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Sage-LEESMY](https://github.com/MythicAgents/sage)
- [10] [Sage: KI vir operasies met ’n veronderstelde sekuriteitsbreuk, ingebou in Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Verwysing vir Sage-nutsmiddels en -vermoëns](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
