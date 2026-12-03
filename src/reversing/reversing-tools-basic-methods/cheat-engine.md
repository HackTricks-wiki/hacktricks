# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) is ’n nuttige program om te vind waar belangrike waardes in die geheue van ’n lopende speletjie gestoor word en dit te verander.\
Wanneer jy dit aflaai en uitvoer, kry jy ’n **demonstrasie** in die vorm van ’n **tutoriaal** oor hoe om die hulpmiddel te gebruik. As jy wil leer hoe om die hulpmiddel te gebruik, word dit sterk aanbeveel dat jy dit voltooi.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Waarna soek jy?

![Cheat Engine - Waarna soek jy?: Waarna soek jy?](<../../images/image (762).png>)

Hierdie hulpmiddel is baie nuttig om te vind **waar ’n waarde** (gewoonlik ’n getal) **in die geheue gestoor word** van ’n program.\
**Getalle** word gewoonlik in **4-grepe** -vorm gestoor, maar jy kan hulle ook in **dubbelpresisie** - of **enkelpresisie** -formate vind, of jy wil dalk na iets **anders as ’n getal** soek. Daarom moet jy seker maak dat jy **kies** waarna jy wil **soek**:

![Cheat Engine - Waarna soek jy?: Getalle word gewoonlik in 4-grepe-vorm gestoor, maar jy kan hulle ook in dubbelpresisie- of enkelpresisie-formate vind, of jy wil dalk na iets...](<../../images/image (324).png>)

Jy kan ook **verskillende** soorte **soektogte** aandui:

![Cheat Engine - Waarna soek jy?: Jy kan ook verskillende soorte soektogte aandui](<../../images/image (311).png>)

Jy kan ook die blokkie merk om **die speletjie te stop terwyl die geheue geskandeer word**:

![Cheat Engine - Waarna soek jy?: Jy kan ook die blokkie merk om die speletjie te stop terwyl die geheue geskandeer word](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Sneltoetse

In _**Edit --> Settings --> Hotkeys**_ kan jy verskillende **sneltoetse** vir verskillende doeleindes instel, soos om die **speletjie** te **stop** (wat baie nuttig is as jy op ’n stadium die geheue wil skandeer). Ander opsies is beskikbaar:

![Waarna soek jy? - Sneltoetse: In Edit -- Settings -- Hotkeys kan jy verskillende sneltoetse vir verskillende doeleindes instel, soos om die speletjie te stop (wat baie nuttig is as jy op ’n stadium...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Verander die waarde

Sodra jy **gevind het** waar die **waarde** is waarna jy **soek** (meer hieroor in die volgende stappe), kan jy dit **verander** deur daarop te dubbelklik en dan op die waarde daarvan te dubbelklik:

![Sneltoetse - Verander die waarde: Sodra jy gevind het waar die waarde is waarna jy soek (meer hieroor in die volgende stappe), kan jy dit verander deur daarop te dubbelklik en dan op die waarde daarvan te dubbelklik...](<../../images/image (563).png>)

En laastens, **merk die blokkie** om die verandering in die geheue toe te pas:

![Sneltoetse - Verander die waarde: En laastens, merk die blokkie om die verandering in die geheue toe te pas](<../../images/image (385).png>)

Die **verandering** aan die **geheue** sal onmiddellik **toegepas** word (let daarop dat die waarde **nie in die speletjie bygewerk sal word** voordat die speletjie hierdie waarde weer gebruik nie).

## <span class="translation-source-anchor" id="searching-the-value"></span>Soek na die waarde

Dus gaan ons aanneem dat daar ’n belangrike waarde is (soos die lewe van jou gebruiker) wat jy wil verbeter, en jy soek hierdie waarde in die geheue.

### <span class="translation-source-anchor" id="through-a-known-change"></span>Deur ’n bekende verandering

Gestel jy soek die waarde 100, dan **voer jy ’n skandering uit** om na daardie waarde te soek, en jy vind baie ooreenstemmings:

![Soek na die waarde - Deur ’n bekende verandering: Gestel jy soek die waarde 100, dan voer jy ’n skandering uit om na daardie waarde te soek, en jy vind baie ooreenstemmings](<../../images/image (108).png>)

Dan doen jy iets sodat die **waarde verander**, en **stop** jy die speletjie en **voer** ’n **volgende skandering** uit:

![Soek na die waarde - Deur ’n bekende verandering: Dan doen jy iets sodat die waarde verander, en stop jy die speletjie en voer jy ’n volgende skandering uit](<../../images/image (684).png>)

Cheat Engine sal soek na die **waardes** wat **van 100 na die nuwe waarde verander het**. Baie geluk, jy het die **adres** van die waarde waarna jy gesoek het, **gevind** ; jy kan dit nou wysig.\
_As jy steeds verskeie waardes het, doen iets om daardie waarde weer te verander, en voer nog ’n "volgende skandering" uit om die adresse te filter._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Onbekende waarde, bekende verandering

In die scenario waar jy **nie die waarde ken nie** , maar wel weet **hoe om dit te laat verander** (en selfs met hoeveel dit verander), kan jy na jou getal soek.

Begin dus deur ’n skandering van die tipe "**Onbekende aanvanklike waarde**" uit te voer:

![Deur ’n bekende verandering - Onbekende waarde, bekende verandering: Begin dus deur ’n skandering van die tipe "Onbekende aanvanklike waarde" uit te voer](<../../images/image (890).png>)

Laat dan die waarde verander, dui aan **hoe** die **waarde** **verander het** (in my geval het dit met 1 afgeneem), en voer ’n **volgende skandering** uit:

![Deur ’n bekende verandering - Onbekende waarde, bekende verandering: Laat dan die waarde verander, dui aan hoe die waarde verander het (in my geval het dit met 1 afgeneem), en voer ’n volgende skandering uit](<../../images/image (371).png>)

Jy sal **al die waardes sien wat op die gekose manier verander het**:

![Deur ’n bekende verandering - Onbekende waarde, bekende verandering: Jy sal al die waardes sien wat op die gekose manier verander het](<../../images/image (569).png>)

Sodra jy jou waarde gevind het, kan jy dit wysig.

Let daarop dat daar **baie moontlike veranderinge** is, en dat jy hierdie **stappe soveel keer as wat jy wil kan herhaal** om die resultate te filter:

![Deur ’n bekende verandering - Onbekende waarde, bekende verandering: Let daarop dat daar baie moontlike veranderinge is, en dat jy hierdie stappe soveel keer as wat jy wil kan herhaal om die resultate te filter](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Willekeurige geheueadres - Vind die kode

Tot dusver het ons geleer hoe om ’n adres te vind wat ’n waarde stoor, maar dit is hoogs waarskynlik dat daardie adres **op verskillende plekke in die geheue sal wees tydens verskillende uitvoerings van die speletjie**. Kom ons vind dus uit hoe om daardie adres elke keer te vind.

Gebruik sommige van die genoemde truuks om die adres te vind waar jou huidige speletjie die belangrike waarde stoor. Doen dan (stop die speletjie as jy wil) ’n **regsklik** op die gevonde **adres** en kies "**Vind uit wat toegang tot hierdie adres verkry**" of "**Vind uit wat na hierdie adres skryf**":

![Onbekende waarde, bekende verandering - Willekeurige geheueadres - Vind die kode: Gebruik sommige van die genoemde truuks om die adres te vind waar jou huidige speletjie die belangrike waarde stoor. Doen dan...](<../../images/image (1067).png>)

Die **eerste opsie** is nuttig om te weet watter **dele** van die **kode** hierdie **adres** **gebruik** (wat nuttig is vir meer dinge soos **om te weet waar jy die kode kan wysig** van die speletjie).\
Die **tweede opsie** is meer **spesifiek** en sal in hierdie geval nuttiger wees, aangesien ons wil weet **van waar hierdie waarde geskryf word**.

Sodra jy een van daardie opsies gekies het, sal die **ontfouter** aan die program **gekoppel** word en ’n nuwe **leë venster** sal verskyn. Speel nou die **speel** die **speletjie** en **verander** daardie **waarde** (sonder om die speletjie te herbegin). Die **venster** moet **gevul** word met die **adresse** wat die **waarde** **verander**:

![Onbekende waarde, bekende verandering - Ewekansige geheueadres - Vind die kode: Sodra jy een van daardie opsies gekies het, sal die ontfouter aan die program gekoppel word en ’n nuwe leë venster verskyn...](<../../images/image (91).png>)

Noudat jy die adres gevind het wat die waarde verander, kan jy **die kode na hartelus wysig** (Cheat Engine laat jou toe om dit vinnig met NOP’s te vervang):

![Onbekende waarde, bekende verandering - Ewekansige geheueadres - Vind die kode: Noudat jy die adres gevind het wat die waarde verander, kan jy die kode na hartelus wysig (Cheat Engine...](<../../images/image (1057).png>)

Jy kan dit dus nou wysig sodat die kode nie jou getal beïnvloed nie, of dit altyd op ’n positiewe manier beïnvloed.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Ewekansige geheueadres - Vind die wyser

Volg die vorige stappe en vind waar die waarde is waarin jy belangstel. Gebruik dan “**Vind uit wat na hierdie adres skryf**” om uit te vind watter adres hierdie waarde skryf, en dubbelklik daarop om die disassembleringsaansig te kry:

![Ewekansige geheueadres - Vind die kode - Ewekansige geheueadres - Vind die wyser: Volg die vorige stappe en vind waar die waarde is waarin jy belangstel. Gebruik dan “ Vind uit...](<../../images/image (1039).png>)

Doen dan ’n nuwe skandering **deur vir die heksadesimale waarde tussen “\[]” te soek** (die waarde van $edx in hierdie geval):

![Ewekansige geheueadres - Vind die kode - Ewekansige geheueadres - Vind die wyser: Doen dan ’n nuwe skandering deur vir die heksadesimale waarde tussen “ ()” te soek (die waarde van $edx in hierdie geval)](<../../images/image (994).png>)

(_As verskeie verskyn, is die een met die kleinste adres gewoonlik nodig_)\
Nou het ons die **wyser gevind wat die waarde waarin ons belangstel, sal verander**.

Klik op “**Voeg adres handmatig by**”:

![Ewekansige geheueadres - Vind die kode - Ewekansige geheueadres - Vind die wyser: Klik op “ Voeg adres handmatig by ”](<../../images/image (990).png>)

Klik nou op die “Pointer”-merkblokkie en voeg die gevonde adres in die teksveld by (in hierdie scenario was die gevonde adres in die vorige prent “Tutorial-i386.exe”+2426B0):

![Ewekansige geheueadres - Vind die kode - Ewekansige geheueadres - Vind die wyser: Klik nou op die “Pointer”-merkblokkie en voeg die gevonde adres in die teksveld by (in hierdie scenario,...](<../../images/image (392).png>)

(Let op hoe die eerste “Adres” outomaties ingevul word met die wyseradres wat jy invoer)

Klik OK en ’n nuwe wyser sal geskep word:

![Ewekansige geheueadres - Vind die kode - Ewekansige geheueadres - Vind die wyser: Klik OK en ’n nuwe wyser sal geskep word](<../../images/image (308).png>)

Nou, elke keer wanneer jy daardie waarde verander, **verander jy die belangrike waarde, selfs al verskil die geheueadres waarop die waarde geleë is.**

### <span class="translation-source-anchor" id="code-injection"></span>Kode-inspuiting

Kode-inspuiting is ’n tegniek waarmee jy ’n stuk kode in die teikenproses inspuit en dan die kode se uitvoering herlei sodat dit deur jou eie kode loop (soos om jou punte te gee eerder as om dit af te trek).

Gestel jy het die adres gevind wat 1 van jou speler se lewens aftrek:

![Willekeurige geheue-adres - Vind die wyser - Kode-inspuiting: Gestel jy het die adres gevind wat 1 van jou speler se lewens aftrek](<../../images/image (203).png>)

Klik op Show disassembler om die **gedisassembleerde kode** te kry.\
Klik dan **CTRL+a** om die venster Auto assemble oop te maak en kies _**Template --> Code Injection**_

![Willekeurige geheue-adres - Vind die wyser - Kode-inspuiting: Klik dan CTRL+a om die venster Auto assemble oop te maak en kies Template -- Code Injection](<../../images/image (902).png>)

Vul die **adres in van die instruksie wat jy wil wysig** (dit word gewoonlik outomaties ingevul):

![Willekeurige geheue-adres - Vind die wyser - Kode-inspuiting: Vul die adres in van die instruksie wat jy wil wysig (dit word gewoonlik outomaties ingevul)](<../../images/image (744).png>)

’n Sjabloon sal gegenereer word:

![Willekeurige geheue-adres - Vind die wyser - Kode-inspuiting: ’n Sjabloon sal gegenereer word](<../../images/image (944).png>)

Voeg dus jou nuwe samestellingskode in die "**newmem**"-afdeling in en verwyder die oorspronklike kode uit "**originalcode**" as jy nie wil hê dit moet uitgevoer word nie. In hierdie voorbeeld sal die ingespuite kode 2 punte byvoeg in plaas daarvan om 1 af te trek:

![Willekeurige geheue-adres - Vind die wyser - Kode-inspuiting: Voeg dus jou nuwe samestellingskode in die " newmem "-afdeling in en verwyder die oorspronklike kode uit " originalcode " as jy...](<../../images/image (521).png>)

**Klik op execute ensovoorts, en jou kode behoort in die program ingespuit te wees en die funksionaliteit se gedrag te verander!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Verplasing-veilige kode-inspuiting met AOB-handtekeninge

’n Skrip wat `game.exe+123456` haak, kan ophou werk ná ASLR of ’n sagteware-opdatering. ’n **Byte-skikking-handtekening (AOB)** vind eerder die instruksie aan die hand van die omringende masjienkode. Gebruik `aobscanmodule` om die soektog tot een module te beperk. Maak die handtekening lank genoeg om een resultaat te lewer. Gebruik jokertekens vir verplasingsgrepe, adresse en ander grepe wat kan verander. Moenie jokertekens gebruik vir die hele instruksie wat jy moet herstel nie.<sup>[[4]](#references)</sup>

Kies die instruksie in Memory View en gebruik **Tools → Auto Assemble → Template → AOB Injection**. Die gegenereerde `[DISABLE]`-blok is belangrik. Dit moet elke oorskryfde greep herstel en die geheuetoewysing vrystel.<sup>[[4]](#references)</sup>

<details>
<summary>Minimale x64-AOB-inspuitingsraamwerk</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Verifieer die volgende voordat jy die skrip aktiveer:

1. Die AOB lewer **een** adres. Voeg stabiele instruksies aan albei kante by as dit meer as een resultaat lewer.
2. Die sprong vervang volledige instruksies. Moet nooit ’n instruksie verdeel nie.
3. Die toegewysde geheuegebied is bereikbaar met die gegenereerde sprong. Op x64 kan ’n sprong van 14 grepe nodig wees vir ’n veraf geheuegebied.
4. Die ingevoegde kode bewaar die registers, vlae en stapelbelyning wat die oorspronklike funksie verwag.
5. Die deaktiveerblok herstel die presiese oorspronklike grepe. Toets die aktivering en deaktivering verskeie kere voordat jy die tabel stoor.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Betroubare wyszerwerkvloei

’n Wyszer wat in een lopie gevind is, is slegs ’n kandidaat. Bou wyserkaarte in verskeie nuwe uitvoerings en skandeer weer teen al hulle. Herbegin die teiken tussen opnames sodat ASLR en hooptoewysings verander. Verkies paaie waarvan die basis ’n module of ’n ander stabiele simbool is. Verwerp paaie wat net met een stoorlêer, vlak of objekinstansie werk.

Die filter **wyser moet met spesifieke verskuiwings eindig** en die afwykingsopsie daarvan kan nuttige paaie behou wanneer ’n nabygeleë veld tussen bouweergawes verskuif. Die 7.5-vrystelling het ook hierdie afwykingsbeheer bygevoeg. Dit is ’n filter, nie bewys dat ’n wyserketting stabiel is nie.<sup>[[1]](#references)</sup>

Wanneer ’n struktuur te gereeld verskuif om wyser te skandeer, haak in by die instruksie wat toegang daartoe verkry. Leg die lewendige objekwyser van ’n register af in ’n toegewysde simbool vas. Dit is dikwels meer betroubaar vir entiteitslyste en bestuurde objekte.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Volg kode in plaas daarvan om waardes te skandeer

Gebruik **Vind uit wat na hierdie adres skryf** wanneer die waarde direk gewysig word. Gebruik **Vind uit wat toegang tot hierdie adres verkry** wanneer jy die eienaarobjek nodig het of wanneer die skryfaksie deur gekopieerde data plaasvind. Voer net een handeling in die teiken uit. Vergelyk dan die treftelling en registertoestand.

**Ultimap 2** gebruik Intel Processor Trace op ondersteunde Intel-SVE’s. Dit teken uitgevoerde beheervloei aan met minder onderbreking as om elke instruksie stap vir stap uit te voer. Filter vir kode wat uitgevoer is terwyl die interessante handeling plaasgevind het en verwyder kode wat ook tydens ’n ledige opname uitgevoer is. Intel PT is nie ’n sluipfunksie nie. Die teiken kan steeds nasporing, tydsberekeningsveranderinge of Cheat Engine self opspoor.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 het ook ’n Intel PT-koppelvlak bygevoeg wat deur Windows verskaf word. Die ouer DBVM-gesteunde Ultimap-modus en die Intel PT-modus het verskillende hardeware- en bedryfstelselvereistes. Moenie aanneem dat ’n SVE wat DBVM ondersteun, Intel PT ondersteun nie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Keuse van ontfouter en breekpunt

Kies die ontfouter wat die minste steuring veroorsaak en werk:

- **Windows-ontfouter** is eenvoudig, maar veroorsaak normale ontfoutingsgebeurtenisse. Anti-ontfoutingskontroles kan dit opspoor.
- **VEH-ontfouter** hanteer breekpunte deur ’n vektoruitsonderingshanteerder. Dit vermy sommige basiese ontfoutingskontroles, maar is nie onsigbaar nie.
- **Hardewarebreekpunte** verander nie die instruksiegreepe nie, maar x86/x64 bied slegs ’n klein aantal gleuwe vir ontfoutingsregisters.
- **Sagtewarebreekpunte** vervang ’n greep met `INT3`. Dit is maklik om op te spoor en kan bots met integriteitskontroles.
- **DBVM-ontfouter** skuif sommige bewerkings onder die gasheerbedryfstelsel. Dit het veel meer voorregte en kan die gasheer laat omval as dit verkeerd opgestel is.

Cheat Engine 7.5 kan ’n eensgreepsprong gebruik wat op ’n uitsonderingshanteerder en `INT3` berus wanneer daar nie genoeg ruimte vir ’n gewone relatiewe sprong is nie. Behandel dit soos ’n sagtewarebreekpunt. Verifieer die uitsonderingsvloei en moenie aanneem dat dit teen peuterbeskermingskontroles omseil nie.<sup>[[1]](#references)</sup>

DBVM is ’n hipervisor, nie ’n algemene onsigbaarheidskakelaar nie. Gebruik dit slegs in ’n weggooilaboratorium. Moenie die beheer-koppelvlak daarvan aan onbetroubare kode blootstel nie. Kernvlak-anti-cheat- en eindpuntprodukte kan steeds die drywer, hipervisortoestand of gewysigde geheue opspoor.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Bestuurde looptydomgewings en onlangse 7.6-/7.7-kenmerke

Vir Mono-, IL2CPP-, .NET- en Java-teikens, verkies looptydmetadata bo blinde skanderings wanneer dit beskikbaar is. Maak **Mono → Aktiveer Mono-kenmerke** of die ooreenstemmende looptydinligtingsvenster oop. Vind eers die klas, veld of metode. Gebruik dan die inheemse disassemblering wanneer die bestuurde metode JIT-geïnkorporeer is.

Die 7.6-reeks het `AOBSCANEX` vir handtekeninge wat slegs uitvoerbare geheue gebruik, ’n `gdbserver`-ontfouterkoppelvlak, Java-metadata-inspeksie, vinniger IL2CPP-opsomming en ’n wyser-skandeeropsie bygevoeg wat die boonste wysergreep wat deur ARM-geheuemerkering gebruik word, ignoreer. Die 7.7-reeks het inheemse Linux-bouweergawes, `HOOK`/`UNHOOK`, `aobscanfunction`, beter generiese Mono-metodesoektog, verbeterde ondersteuning vir PDB-strukture en basiese ontleding van Unreal Engine-strukture bygevoeg.<sup>[[3]](#references)</sup>

Hierdie toevoegings maak ’n nuttige werkvloei moontlik:

1. Los ’n bestuurde metode of statiese veld uit metadata op.
2. Volg of disassembleer die inheemse kode wat vir daardie metode gegenereer is.
3. Gebruik `AOBSCANEX` of `aobscanfunction` om ’n stabiele uitvoerbare handtekening te vind.
4. Genereer ’n omkeerbare haak. Behou die oorspronklike instruksies en valideer die deaktiveerpad.
5. Kontroleer die handtekening weer ná elke teikenopdatering. ’n Suksesvolle passing waarborg nie dat die omliggende logika steeds dieselfde betekenis het nie.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Afgeleë teikens met `ceserver`

`ceserver` bied prosesopsomming, geheuetoegang en ontfouting aan die Cheat Engine-GUI. Amptelike bouweergawes ondersteun Linux en Android. Begin die ooreenstemmende argitektuur op die teiken en koppel via die **Netwerk** -oortjie. Op Android vermy die aanstuur van die verstekpoort dat dit aan die netwerk blootgestel word:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Die derdeparty-`frida-ceserver`-brug kan ’n Cheat Engine-versoenbare koppelvlak vir iOS-teikens bied. Dit is nie die amptelike `ceserver` nie, en die bewerkings wat dit ondersteun, kan verskil.<sup>[[2]](#references)</sup>

Aanvaar dat die protokol toegang op ontfoutervlak verleen. Bind dit aan die teruglusadres of plaas dit agter ’n SSH-/ADB-tonnel. Moet nooit TCP 52736 aan ’n onbetroubare netwerk blootstel nie. Stop die bediener wanneer die sessie eindig.

## <span class="translation-source-anchor" id="operational-safety"></span>Bedryfsveiligheid

Koppel slegs aan sagteware wat jy besit of gemagtig is om te toets. Moenie Cheat Engine langs ’n aanlyn speletjie of produksie-eindpunt laat loop nie. Geheueskrywings, ingevoegde kode, drywers en DBVM kan die teiken laat omval of beskadig.<sup>[[3]](#references)</sup>

Laai bouweergawes van die amptelike webwerf af of stel die gepubliseerde bronkode saam. Sekuriteitsprodukte klassifiseer geheue-redigeerders, ontfouters en hul drywers dikwels as inbraakhulpmiddels. Moenie gasheerbeskerming wêreldwyd deaktiveer nie. Gebruik ’n toegewyde VM of laboratoriumgasheer en verifieer die artefak voordat jy dit laat loop.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Vrystellingsaantekeninge vir Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [frida-ceserver-brug vir afgeleë teikens](https://github.com/gmh5225/frida-ceserver)
- [3] [Amptelike vrystellingsnuus van Cheat Engine](https://www.cheatengine.org/)
- [4] [Cheat Engine-wiki: Auto Assembler-AOB's](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
