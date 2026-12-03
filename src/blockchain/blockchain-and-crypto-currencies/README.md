# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain en kripto-geldeenhede

{{#include ../../banners/hacktricks-training.md}}

Hierdie hoofstuk behandel blokkettingkonsepte en sekuriteit op die ketting. Vir ’n blootgestelde Bitcoin-eweknie, begin met [Bitcoin-P2P-diensenumerasie](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); vir ’n blaaier-voorkant, beursieverbinding of agterkant buite die ketting, gebruik [DApp-penetrasietoetsing](../../pentesting-web/dapps-DecentralizedApplications.md). Vir privaatheidsbedrywighede met kriptogeldeenhede en hul beperkings, gebruik die [hoofstuk oor privaatheid met kriptogeldeenhede](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Basiese konsepte

- **Slimkontrakte** word gedefinieer as programme wat op ’n blokketting uitgevoer word wanneer sekere voorwaardes nagekom word, en wat die uitvoering van ooreenkomste sonder tussengangers outomatiseer.
- **Gedesentraliseerde toepassings (dApps)** bou voort op slimkontrakte en beskik oor ’n gebruikersvriendelike voorkant en ’n deursigtige, ouditbare agterkant.
- **Tekens en munte** onderskei tussen munte, wat as digitale geld dien, en tekens, wat waarde of eienaarskap in spesifieke kontekste verteenwoordig.
  - **Nuttekenbewyse** verleen toegang tot dienste, en **sekuriteitstekenbewyse** dui bate-eienaarskap aan.
- **DeFi** staan vir gedesentraliseerde finansies en bied finansiële dienste sonder sentrale gesag.
- **DEX** en **DAO's** verwys onderskeidelik na gedesentraliseerde beursplatforms en gedesentraliseerde outonome organisasies.

Vir terminologie oor lokomarkte, termynkontrakte, hefboomwerking en opsies wat in kriptomarkte gebruik word, sien [Beleggingsterme](investment-terms.md). Vir misbruik van befondsingskoerse in ewigdurende protokolle, sien [Uitbuiting van ewigdurende befondsingskoerse](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Konsensusmeganismes

Konsensusmeganismes verseker veilige en ooreengekome transaksievalidering op die blokketting:

- **Bewys van werk (PoW)** steun op rekenaarkrag om transaksies te verifieer.
- **Bewys van belang (PoS)** vereis dat valideerders ’n sekere hoeveelheid tekens hou, wat energieverbruik verminder in vergelyking met PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Bitcoin-noodsaaklikhede

### <span class="translation-source-anchor" id="transactions"></span>Transaksies

Bitcoin-transaksies behels die oordrag van fondse tussen adresse. Transaksies word met digitale handtekeninge bekragtig, wat verseker dat slegs die eienaar van die private sleutel oordragte kan begin.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Sleutelkomponente:

- **Multihandtekeningstransaksies** vereis verskeie handtekeninge om ’n transaksie te magtig.<sup>[[3]](#references)</sup>
- Transaksies bestaan uit **insette** (bron van fondse), **uitsette** (bestemming), **fooie** (aan mynwerkers betaal) en **skrifte** (transaksiereëls).

### <span class="translation-source-anchor" id="lightning-network"></span>Lightning-netwerk

Beoog om Bitcoin se skaalbaarheid te verbeter deur verskeie transaksies binne ’n kanaal toe te laat en slegs die finale toestand na die blokketting uit te saai.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Bitcoin-privaatheidskwessies

Privaatheidsaanvalle, soos **Algemene Insetteienaarskap** en **Opsporing van UTXO-wisseladresse**, buit transaksiepatrone uit. Strategieë soos **mengdienste** en **CoinJoin** verbeter anonimiteit deur transaksieskakels tussen gebruikers te verdoesel.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Anonieme verkryging van Bitcoins

Metodes sluit in kontanthandel, mynbou en die gebruik van mengdienste. **CoinJoin** meng verskeie transaksies om naspeurbaarheid te bemoeilik, terwyl **PayJoin** CoinJoins as gewone transaksies vermom vir groter privaatheid.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Opsomming van Bitcoin-privaatheidsaanvalle

In die wêreld van Bitcoin is die privaatheid van transaksies en die anonimiteit van gebruikers dikwels rede tot kommer. Hier is ’n vereenvoudigde oorsig van verskeie algemene metodes waarmee aanvallers Bitcoin se privaatheid kan skend.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Aanname van gemeenskaplike insetteienaarskap**

Dit is oor die algemeen seldsaam dat insette van verskillende gebruikers in een transaksie gekombineer word weens die kompleksiteit daarvan. Daarom word **daar dikwels aanvaar dat twee invoeradresse in dieselfde transaksie aan dieselfde eienaar behoort**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Opsporing van UTXO-wisseladresse**

’n UTXO, oftewel **Onbestede transaksie-uitset**, moet in ’n transaksie volledig bestee word. As slegs ’n deel daarvan na ’n ander adres gestuur word, gaan die res na ’n nuwe wisseladres. Waarnemers kan aanneem dat hierdie nuwe adres aan die sender behoort, wat privaatheid in gedrang bring.

### <span class="translation-source-anchor" id="example"></span>Voorbeeld

Om dit te beperk, kan mengdienste of die gebruik van verskeie adresse help om eienaarskap te verdoesel.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Blootstelling op sosiale netwerke en forums**

Gebruikers deel soms hul Bitcoin-adresse aanlyn, wat dit **maklik maak om die adres aan die eienaar te koppel**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Ontleding van transaksiegrafieke**

Transaksies kan as grafieke voorgestel word, wat moontlike verbande tussen gebruikers op grond van die vloei van fondse onthul.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Heuristiek vir onnodige insette (optimale-wisselheuristiek)**

Hierdie heuristiek berus op die ontleding van transaksies met verskeie insette en uitsette om te raai watter uitset die wisselgeld is wat na die sender teruggaan.

### <span class="translation-source-anchor" id="example-1"></span>Voorbeeld

```bash
2 btc --> 4 btc
3 btc     1 btc
```

As die byvoeging van meer insette die wisseluitset groter maak as enige enkele inset, kan dit die heuristiek verwar.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Gedwonge hergebruik van adresse**

Aanvallers kan klein bedrae na adresse stuur wat voorheen gebruik is, in die hoop dat die ontvanger dit in toekomstige transaksies met ander insette kombineer en sodoende adresse aan mekaar koppel.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Korrekte beursiegedrag

Beursies behoort te vermy om munte te gebruik wat op reeds gebruikte, leë adresse ontvang is, om hierdie privaatheidslek te voorkom.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Ander blokketting-ontledingstegnieke**

- **Presiese betalingsbedrae:** Transaksies sonder kleingeld is waarskynlik tussen twee adresse wat deur dieselfde gebruiker besit word.
- **Afgeronde bedrae:** ’n Afgeronde bedrag in ’n transaksie dui daarop dat dit ’n betaling is, terwyl die nie-afgeronde uitset waarskynlik die kleingeld is.
- **Beursie-vingerafdrukke:** Verskillende beursies het unieke patrone vir die skep van transaksies, wat ontleders in staat stel om die gebruikte sagteware en moontlik die kleingeldadres te identifiseer.
- **Korrelasies tussen bedrae en tydsberekening:** As transaksietye of -bedrae bekend gemaak word, kan transaksies opgespoor word.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Verkeersontleding**

Deur netwerkverkeer te monitor, kan aanvallers moontlik transaksies of blokke aan IP-adresse koppel, wat gebruikers se privaatheid in gevaar stel. Dit geld veral as ’n entiteit baie Bitcoin-nodusse bedryf, wat sy vermoë om transaksies te monitor, vergroot.

## <span class="translation-source-anchor" id="more"></span>Meer

Besoek [Bitcoin-privaatheid op Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy) vir ’n omvattende lys van privaatheidsaanvalle en -verdedigings.

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Anonieme Bitcoin-transaksies

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Maniere om anoniem bitcoins te bekom

- **Kontanttransaksies**: Verkry bitcoin deur kontant te gebruik.
- **Kontantalternatiewe**: Koop geskenkbewyse en ruil dit aanlyn vir bitcoin.
- **Mynbou**: Die privaatste manier om bitcoins te verdien, is deur mynbou, veral as dit alleen gedoen word, omdat mynpoele dalk die mynwerker se IP-adres ken. [Inligting oor mynpoele](https://en.bitcoin.it/wiki/Pooled_mining)
- **Diefstal**: Teoreties kan diefstal van bitcoin nog ’n manier wees om dit anoniem te bekom, hoewel dit onwettig is en nie aanbeveel word nie.

## <span class="translation-source-anchor" id="mixing-services"></span>Mengdienste

Deur ’n mengdiens te gebruik, kan ’n gebruiker **bitcoins stuur** en **ander bitcoins in ruil ontvang**, wat dit moeilik maak om die oorspronklike eienaar op te spoor. Dit vereis egter dat die diens vertrou word om nie logboeke te hou nie en om die bitcoins wel terug te gee. Bitcoin-casino’s is ’n alternatiewe mengopsie.

## CoinJoin

**CoinJoin** voeg verskeie transaksies van verskillende gebruikers saam in een, wat dit moeiliker maak vir enigiemand om insette met uitsette te verbind. Ondanks die doeltreffendheid daarvan, kan transaksies met unieke inset- en uitsetgroottes steeds moontlik opgespoor word.

Voorbeeldtransaksies waarin CoinJoin moontlik gebruik is, sluit `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` en `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238` in.

Besoek [CoinJoin](https://coinjoin.io/en) vir meer inligting. Vir ’n Ethereum-slimkontrakmengdiens wat deposito’s van latere onttrekkings skei, sien [Tornado Cash](https://tornado.cash).

## PayJoin

**PayJoin** (of P2EP), ’n variant van CoinJoin, vermom die transaksie tussen twee partye (bv. ’n kliënt en ’n handelaar) as ’n gewone transaksie, sonder die kenmerkende gelyke uitsette van CoinJoin. Dit maak dit uiters moeilik om op te spoor en kan die heuristiek van gemeenskaplike inseteienaarskap wat deur transaksietoesighoudende entiteite gebruik word, ongeldig maak.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Transaksies soos die bogenoemde kan PayJoin wees, wat privaatheid verbeter terwyl dit ononderskeibaar bly van standaard-bitcointransaksies.

**Die gebruik van PayJoin kan tradisionele toesigmetodes aansienlik ontwrig**, wat dit ’n belowende ontwikkeling in die strewe na transaksieprivaatheid maak.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Beste praktyke vir privaatheid in kriptogeldeenhede

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Tegnieke vir beursiesinchronisering**

Om privaatheid en sekuriteit te handhaaf, is dit noodsaaklik om beursies met die blokketting te sinchroniseer. Twee metodes staan uit:

- **Volledige nodus**: Deur die hele blokketting af te laai, verseker ’n volledige nodus maksimum privaatheid. Alle transaksies wat ooit gemaak is, word plaaslik gestoor, wat dit vir teenstanders onmoontlik maak om vas te stel in watter transaksies of adresse die gebruiker belangstel.
- **Filter van blokke aan die kliëntkant**: Hierdie metode behels die skep van filters vir elke blok in die blokketting, sodat beursies relevante transaksies kan identifiseer sonder om spesifieke belangstellings aan netwerkwaarnemers bloot te stel. Liggewigbeursies laai hierdie filters af en haal slegs volledige blokke op wanneer ’n passing met die gebruiker se adresse gevind word.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Gebruik van Tor vir anonimiteit**

Aangesien Bitcoin op ’n eweknienetwerk werk, word dit aanbeveel om Tor te gebruik om jou IP-adres te verberg en sodoende privaatheid te verbeter wanneer jy met die netwerk kommunikeer.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Voorkoming van adreshergebruik**

Om privaatheid te beskerm, is dit noodsaaklik om vir elke transaksie ’n nuwe adres te gebruik. Die hergebruik van adresse kan privaatheid in gevaar stel deur transaksies aan dieselfde entiteit te koppel. Moderne beursies ontmoedig adreshergebruik deur hul ontwerp.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Strategieë vir transaksieprivaatheid**

- **Veelvuldige transaksies**: Deur ’n betaling in verskeie transaksies op te deel, kan die transaksiebedrag verdoesel word en privaatheidsaanvalle verydel word.
- **Vermyding van kleingeld**: Die keuse van transaksies wat nie kleingelduitsette vereis nie, verbeter privaatheid deur metodes vir die opsporing van kleingeld te ontwrig.
- **Veelvuldige kleingelduitsette**: As dit nie haalbaar is om kleingeld te vermy nie, kan die skep van veelvuldige kleingelduitsette steeds privaatheid verbeter.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: ’n Baken van anonimiteit**

Monero is ontwerp om transaksieprivaatheid voorop te stel.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: Gas en transaksies**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Verstaan gas**

Gas meet die berekeningswerk wat nodig is om bewerkings op Ethereum uit te voer, en word in **gwei** geprys. Byvoorbeeld, ’n transaksie wat 2,310,000 gwei (of 0.00231 ETH) kos, behels ’n gaslimiet en ’n basistarief, met ’n prioriteitstarief om validators aan te moedig om dit in te sluit. Gebruikers kan ’n maksimumtarief instel om te verseker dat hulle nie te veel betaal nie; die oorskot word terugbetaal.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Transaksies uitvoer**

Transaksies op Ethereum behels ’n sender en ’n ontvanger, wat gebruikers- of slimkontrakadresse kan wees. Hulle vereis ’n fooi en moet in ’n blok ingesluit word. Belangrike inligting in ’n transaksie sluit die ontvanger, sender se handtekening, waarde, opsionele data, gaslimiet en fooie in. Die sender se adres word veral uit die handtekening afgelei, wat beteken dat dit nie in die transaksiedata nodig is nie.<sup>[[4]](#references)</sup>

Hierdie praktyke en meganismes is grondliggend vir enigiemand wat met kriptogeldeenhede wil omgaan terwyl privaatheid en sekuriteit vooropgestel word.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Waardegefokusde Web3-rooispanwerk

- Maak ’n inventaris van komponente wat waarde dra (ondertekenaars, orakels, brûe, outomatisering) om te verstaan wie fondse kan verskuif en hoe.
- Koppel elke komponent aan relevante MITRE AADAPT-taktieke om paaie vir voorregte-eskalasie bloot te lê.
- Oefen aanvalskettings met flitslenings/orakels/eiebewyse/oorgrenskettings om die impak te bevestig en uitbuitbare voorvereistes te dokumenteer.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Kompromittering van Web3-ondertekeningswerkvloei

- Knoeiery in die voorsieningsketting van beursie-UI’s kan EIP-712-loonvragte net voor ondertekening verander en geldige handtekeninge bekom vir proxy-oornames gebaseer op delegatecall (bv. oorskryf van Safe se masterCopy in slot-0).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Rekeningabstraksie (ERC-4337)

- Algemene mislukkingswyses van slimrekeninge sluit in die omseiling van `EntryPoint`-toegangsbeheer, ongetekende gasvelde, toestandsafhanklike validering, ERC-1271-herhaling en fooidreinering deur ná validering terug te keer.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Slimkontraksekuriteit

- Mutasietoetsing om blindekolle in toetssuites op te spoor:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Integriteit van ZK-bewyse / zkVM-gasprogramme

Wanneer ’n bewysleweraar ’n **zkVM** of ’n toepassingspesifieke bewyskring gebruik om ’n aanspraak te staaf, leer die verifieerder slegs dat die **gasprogram uitgevoer is soos geskryf**. As die gasprogram **onveilige deserialisering**, **ongedefinieerde gedrag** of **ontbrekende semantiese beperkings** bevat, kan ’n kwaadwillige bewysleweraar ’n bewys genereer wat slaag, terwyl die **openbare maatstawwe of beweerde invariant onwaar is**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Onveilige deserialisering binne bewysgasprogramme

- Behandel private getuiedata/kringgrepe as **onbetroubare aanvallersinvoer** , selfs al word dit deur die bewys versteek.
- Vermy om dit te deserialiseer met ongekontroleerde helpers soos `rkyv::access_unchecked`, tensy die grepe reeds buite die proses gevalideer is.
- Enum-diskriminante, relatiewe wysers, lengtes en indekse wat uit onbetroubare geserialiseerde data gelaai word, moet gevalideer word voordat dit beheervloei of geheuetoegang beïnvloed.

Praktiese ouditpatroon:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

As ’n veld soos `op.kind` ’n enum is en ’n aanvaller ’n **diskriminant buite die geldige bereik** kan invoeg, is elke daaropvolgende `match` op daardie waarde verdag.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Omseiling van sprongtabel-/UB-teller

As Rust ’n groot `match` na ’n **sprongtabel** omskakel, kan ’n ongeldige enum-diskriminant tot **ongedefinieerde beheervloei** lei. ’n Gevaarlike patroon is:<sup>[[7]](#references)[[9]](#references)</sup>

1. Een `match` werk **sekuriteitskritieke tellers/beperkings** by.
2. ’n Tweede `match` voer die **werklike instruksiesemantiek** uit.
3. ’n Diskriminant buite die toegelate reeks indekseer verby die eerste sprongtabel en beland in kode wat met die tweede een verband hou.

Gevolg: die bewerking word steeds uitgevoer, maar die rekeningkundige pad word oorgeslaan. In ’n zkVM kan dit vervalste bewyse oplewer wat onmoontlike maatstawwe rapporteer, soos minder hekke, minder duur bewerkings of ander vervalste begrensde hulpbronne.

Kontrolelys vir hersiening:

- Soek na enum-waardes onder die aanvaller se beheer wat uit getuie-/private invoer gedeserialiseer word.
- Ondersoek herhaalde `match`-stellings oor dieselfde opcode-/tipeveld.
- Beskou `unsafe` + ongetoetste deserialisering + groot opcode-versending as ’n hoërisikokombinasie.
- Ontleed die gegenereerde binêre lêer omgekeerd wanneer nodig; die uitleg van die sprongtabel kan belangriker wees as die bronkode.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Ontbrekende semantiese beperkings in omkeerbare/gespesialiseerde interpreteerders

Moenie net geheueveiligheid valideer nie; valideer ook die **semantiese reëls** wat die bewys veronderstel is om af te dwing.

Maak vir omkeerbare/kwantumagtige instruksiestelle seker dat operande wat verskillend moet wees, inderdaad as verskillend beperk word. ’n Toffoli-/CCX-agtige bewerking wat soos volg geïmplementeer word:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

word onveilig as die gasheer nie die volgende verwerp nie:

```text
op.q_control1 == op.q_control2 == op.q_target
```

In daardie geval stort die oorgang ineen tot:

```text
q = q ^ (q & q) = 0
```

Dit skep ’n **deterministiese terugstelprimitief**, wat omkeerbaarheidsaannames verbreek en goedkoper, onbedoelde berekeninge moontlik maak. In bewysstelsels wat hulpbrongebruik staaf, kan aanvallers hiermee funksionele kontroles slaag terwyl hulle die kostemodel omseil wat die verifieerder meen afgedwing word.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Ondervolledig beperkte raad van die bewysmaker en modulêre rekenkunde

Waardes wat van ’n **raad-/getuienstapel gelaai word, is onder die bewysmaker se beheer**, selfs wanneer hulle as voorafberekende kwosiënte, reste, inverses of wenke beskryf word. ’n Bewys stel slegs vas dat die getuie aan die geïmplementeerde beperkings voldoen; dit stel nie die bedoelde berekening vas as daardie beperkings ’n tipe-, reeks- of kanonieke-vormkontrole weglaat nie.<sup>[[13]](#references)</sup>

Oudit vir ’n reduksie- of Euklidiese-delingshulp die volledige heelgetalrelasie, nie net die finale aftrekking of vermenigvuldiging nie. Elke woorddeel van `q` en `r` moet tot sy verklaarde breedte beperk word, die rekonstruksie `x = q * m + r` moet in die bedoelde heelgetalvoorstelling geld, en die kanonieke grens `0 <= r < m` moet afgedwing word. Valideer ’n waarde **voordat** dit aan ’n nouer `u32`/`u64`-instruksie deurgegee word; ’n noue bewerking bewys nie agterna dat die oorspronklike veldelement of veelwoorddeelwaarde die verwagte tipe gehad het nie.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Die `mod_12289`-fout in Miden illustreer die uitbuitingspatroon: die kwosiënt is as ’n 64-bis-waarde van twee woorddele nagegaan, maar die res wat deur die raad verskaf is, het `u32overflowing_sub` bereik sonder gelykwaardige validering. ’n Kwaadwillende bewysvoerder kan ongeldige kwosiënt-/restwaardes koördineer sodat die geïmplementeerde aftrekkingsbeperkings steeds geld, terwyl die prosedure ’n nie-wiskundige res teruggee. Omdat hierdie resultaat in Falcon-verifikasie gebruik is, kon die klankheidsfout uitgebuit word om vervalste magtigingshandtekeninge te skep, eerder as om bloot ’n verkeerde rekenkundige resultaat te lewer.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Ouditering van kriptografiese VM’s met implisiete stapels

Stapeltale verberg operande, dus moet instruksies eers na ’n IR gelig word waarin elke verbruikte en voortgebringde stapelwaarde ’n uitdrukking met herkoms is. ’n Konserwatiewe ontledingspyplyn kan dan:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Die oproepgrafiek bou en prosedure-invoer-/afvoer-stapeleffekte aflei.
2. Ondersteunde instruksies simbolies uitvoer en beheervloei na SSA-/gestruktureerde uitdrukkings lig.
3. Abstrakte feite soos `Unknown`, `ProvenU32`, `Bool`, waardeherkoms en plaaslike inisialisering propageer totdat ’n vaste punt bereik word.
4. Advies-afgeleide waardes merk wat getipeerde rekenkunde of nie-nul-afvoerplekke bereik sonder ’n ontsmetter op **elke** inkomende pad.
5. Verklaarde en afgeleide handtekeninge vergelyk en verifieer dat elke uitgang die stapelwaardes wat aan die oproeper behoort, behou.

’n Onbekende handtekening of onondersteunde konstruksie moet as ’n **ontledingsgaping** behandel word, nie as ’n skoon resultaat nie. Dinamiese oproepe, lusse wat nie stapelneutraal is nie, en vertakkings met verskillende stapeleffekte kan betroubare stapelgleufnasporing onmoontlik maak; ’n veiliger dekompileerder verwerp of merk hierdie gevalle eerder as om aanneemlike maar verkeerde pseudokode uit te voer.<sup>[[10]](#references)[[13]](#references)</sup>

By beheervloei-samevoegings moet ’n eienskap slegs behou word wanneer dit op elke voorganger geld (byvoorbeeld `ProvenU32 join Unknown = Unknown`). Onderskei ook vastepuntkonvergensie van die bereik van ’n iterasielimiet: slegs ’n gekonvergeerde, klank oorbenadering kan regverdig dat die afwesigheid van ’n diagnostiese boodskap as bewys dien dat alle voorgestelde uitvoerings aan die eienskap voldoen.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Gebruik bewysverpligtinge om verborge voorwaardes bloot te lê

Vir klein instruksiestelle, vertaal prosedures na ’n uitvoerbare formele VM-model en bewys sowel die resultaat as die volledige stapeltransformasie. Die stelling behoort beëindiging, getipeerde invoere, die verwagte uitvoervoorvoegsel en die behoud van die onaangeraakte oproeperstapel te dek. Ouditeer die stelling net so noukeurig soos die bewys: die kern kan ’n bewys van ’n per ongeluk verswakte bewering valideer.<sup>[[12]](#references)[[13]](#references)</sup>

Onverwagte hipoteses is nuttige bevindings. In die Miden-oorsig het ’n bewys vir 64-bis-regsrotasie `shift mod 32 != 0` vereis, wat ’n mislukte randgeval vir groot invoere blootgelê het wanneer die skuif ’n veelvoud van 32 was; ’n ander bewys het bevind dat 256-bis `wrapping_mul` stapelwaardes wat aan die oproeper behoort, weggegooi het. Voeg die ontdekte grensgeval by die toetse, en maak dan die implementering reg of verskerp doelbewus die openbare voorwaarde, eerder as om die ekstra aanname stilweg te aanvaar.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Wat om in ZK-stelsels te toets

- Fuzz alle gasheerontleders met misvormde enkoderings van getuienis/privaat invoer.
- Bevestig enum-reeksvalidering voordat opkodeversending plaasvind.
- Voeg semantiese kontroles by vir operand-aliasing en ander ongeldige instruksievorms.
- Spoor elke advies-/getuiebron na elke getipeerde rekenkundige sink en vereis validering op elke pad.<sup>[[11]](#references)[[13]](#references)</sup>
- Toets rekenkundige hulpfunksies met nie-kanonieke limbs, reste buite die toegelate reeks en grensverskuiwingsaantalle.<sup>[[12]](#references)[[13]](#references)</sup>
- Bevestig die stapelhoogte en die behoud van waardes onder die prosedure se verklaarde argumente by elke terugkeer.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Vergelyk gerapporteerde/openbare tellers met ’n onafhanklike verwysingsimplementering.
- Onthou dat ’n geldige bewys steeds die **verkeerde stelling** kan bewys as die gasheerprogram foutief is.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Toestemming wat van die toestand afhang

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>DeFi-/AMM-uitbuiting

As jy praktiese uitbuiting van DEX’e en AMM’s ondersoek (Uniswap v4-hooks, misbruik van afronding/presisie, flitsleningversterkte drempelkruisende ruiltransaksies), kyk na:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Vir geweegde poele met veelvuldige bates wat virtuele saldo’s kas en vergiftig kan word wanneer `supply == 0`, bestudeer:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Bewys van belang - Wikipedia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Openbare sleutel en private sleutel verduidelik - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Wat is multihandtekeningtransaksies? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Transaksies | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas en fooie | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Privaatheid - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Ons het Google se nulkennisbewys van kwantumkriptanalise verslaan](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Beveiliging van elliptiese-kromme-kripto-geldeenhede teen kwantumkwesbaarhede: hulpbronramings en versagtingsmaatreëls (herstelde weergawe)](https://arxiv.org/abs/2603.28846v2)
- [9] [Trail of Bits-bewys-van-konsep-bewaarplek](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [MASM-dekompileerderargitektuur](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [MASM-statiese-ontledingsenjin](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [MASM-na-Lean-model en korrektheidsbewyse](https://github.com/trailofbits/masm-lean)
- [13] [Ouditering in die era van (goed genoeg) KI](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
