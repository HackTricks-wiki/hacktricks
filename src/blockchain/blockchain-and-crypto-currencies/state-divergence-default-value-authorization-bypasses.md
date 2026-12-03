# <span class="translation-source-anchor" id="state-divergence-and-default-value-authorization-bypasses"></span>Staatsdivergensie en omseiling van magtiging deur verstekwaardes

{{#include ../../banners/hacktricks-training.md}}

Magtiging berus soms op afgeleide ekonomiese toestand eerder as ’n uitdruklike rol—byvoorbeeld: “die oproeper besit die hele voorraad.” As die waardes in daardie predikaat uit verskillende stoorplekke kom, kan ’n verouderde duplikaat ’n wettige kortpad vir eienaarskap in ’n magtigingsomseiling verander. Die Provenance-merker-module het die gevaarlike kombinasie gedemonstreer: ’n lewendige oproeperbalans is vergelyk met merker-plaaslike voorraadmetadata wat nie vir bates met ’n nie-vaste voorraad bygewerk is nie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="audit-duplicated-state-as-an-authorization-boundary"></span>Oudit duplikaat-toestand as ’n magtigingsgrens

Lys vir elke waarde wat in ’n toestemmingstoets gebruik word **alle voorstellings**: kanonieke moduletoestand, objekvelde, gekaste aggregaatwaardes, indekse, momentopnames, brugrekords en buiteketting-spieëls. Volg dan elke skep-, munt-, verbrandings-, oordrag-, terugstel-, migrasie- en sinchronisasiepad om vas te stel watter kopie in elke objekmodus bygewerk word. ’n Veld kan in een modus gesaghebbend wees en in ’n ander slegs ter inligting dien.<sup>[[1]](#references)</sup>

’n Praktiese hersieningswerkvloei is:<sup>[[1]](#references)</sup>

1. Vind beskermde aksies en herlei elke magtigingstak tot ’n Booleaanse predikaat.
2. Teken vir elke operand sy stoorplek, bywerkpaaie, lewensiklustoestande en bron van waarheid aan.
3. Genereer oorgange wat slegs een voorstelling bywerk, en vergelyk dan alle kopieë.
4. Probeer ná elke oorgang die beskermde aksie vanaf ’n nuwe rekening uitvoer.
5. Gaan verder as die omseiling: as die aksie ’n ACL wysig, ken aan jouself permanente rolle toe en roep gewone bevoorregte API’s aan.

Verdagte patrone sluit in `cachedSupply == balance`, `metadataOwner == caller` of `snapshotShares == currentShares` wanneer die twee kante verskillende sinchronisasiereëls het. Om vir een operand ’n gesaghebbende waarde te raadpleeg, maak nie die vergelyking veilig as die ander operand verouderd is nie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="default-value-equality-bypass"></span>Omseiling deur gelykheid aan verstekwaarde

’n Gelykheidspredikaat is ook onveilig wanneer albei operande onafhanklik dieselfde verstekwaarde kan aanneem. Die kontrole hieronder verleen “volle voorraadbeheer” aan enige leë rekening wanneer `supply` nul is, ongeag of nul die gevolg is van verouderde metadata of ’n objek wat wettiglik geen befondsing ontvang het nie.<sup>[[1]](#references)[[3]](#references)</sup>

```go
balance := bank.GetBalance(ctx, caller, denom)
supply := marker.GetSupply() // duplicate or stale representation
return balance.Amount.Equal(supply.Amount) // 0 == 0 -> true
```

’n Oorskakeling na die kanonieke stoorplek herstel divergensie, maar **nie** die geval met leë objekte nie. Die sekuriteitseienskap moet ’n onafhanklike geldigheidsvoorwaarde insluit; die Provenance-pleister gebruik lewendige banksaldo en verwerp nil- of nulvoorraad voordat die oproeper se balans vergelyk word.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```go
supply := bank.GetSupply(ctx, denom)
if supply.Amount.IsNil() || supply.Amount.IsZero() {
    return false
}
balance := bank.GetBalance(ctx, caller, denom)
return supply.Equal(NewCoin(denom, balance.Amount))
```

Pas dieselfde redenasie toe op kworums, eienaarskappersentasies, skuld, kollateraal, tydperke, nieksusse, tydstempels en tellers: `callerValue == protectedValue` mag ’n oproeper nie magtig voordat die beskermde waarde onafhanklik geldig is en tot die verwagte domein behoort nie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="acl-takeover-to-legitimate-privileged-operations"></span>Oorname van ACL’s tot wettige bevoorregte bedrywighede

’n Omseiling in ’n ACL-wysigingsoperasie is ’n blywende instrument vir voorregte-eskalasie. In die Provenance-geval kon ’n onbevoorregte rekening met nul tokens die verouderde voorraadtoets `0 == 0` slaag, aan homself administratiewe, munt- en onttrekkingstoestemmings verleen, en daarna gewone boodskapafhandelaars gebruik om bates te munt of borgfondse te onttrek. Die uitbuiting het dus ná die ACL-verandering geen tweede kwesbaarheid vereis nie.<sup>[[1]](#references)</sup>

Algemene uitbuitingsvolgorde:<sup>[[1]](#references)</sup>

1. Vind ’n objek waarvan ’n nie-gesaghebbende veld van die lewendige toestand verskil, of waarvan die beskermde waarde die verstekwaarde is.
2. Gebruik ’n nuwe/leë identiteit sodat die plaaslike waarde daarvan met daardie verouderde/verstekwaarde ooreenstem.
3. Roep die eindpunt vir rolbestuur, eienaarskapsoordrag of beleidsopdatering aan en ken aan jouself volhoubare vermoëns toe.
4. Bevestig dat die toeganglys voortbestaan deur dit uit die kanonieke toestand te lees.
5. Roep die wettige operasie met groot impak aan (munteer, onttrek, opgradeer, eienaarskap oordra of beleid verander).

Wanneer jy die impak beoordeel, ondersoek elke vermoë wat vanuit die nuwe rol bereikbaar is, eerder as om by die magtigingsomseiling op te hou. Rekeninge soos borgrekeninge kan bates bewaar wat nie verband hou met die objek waarvan die verouderde metadata die oorname moontlik gemaak het nie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="invariant-and-stateful-fuzzing-targets"></span>Teikens vir invarianten en toestandsgebaseerde fuzzing

Spesifiseer magtiging onafhanklik van die implementering. Vir ’n kortpad op grond van die volle voorraad is die minimum invariant:<sup>[[1]](#references)[[2]](#references)</sup>

```text
controlsAllSupply(caller, asset) == true
    => authoritativeSupply(asset) > 0
    && authoritativeBalance(caller, asset) == authoritativeSupply(asset)
```

Gebruik ’n model-/toestandsmasjien-fuzzer om reekse—nie geïsoleerde oproepe nie—te genereer wat skepping, nulwaarde-inisialisering, aktivering/afhandeling, muntering, verbranding, oordragte, terugstellings, migrasies, sinchroniseringsoproepe en ACL-veranderinge dek. Vergelyk ná elke oorgang duplikaatvoorstellings en bevestig dat ’n nuwe rekening geen beskermde handeling kan uitvoer nie. Voeg uitdruklike gevalle by vir nul, een eenheid, gedeeltelike eienaarskap, volle eienaarskap, verouderde-lae en verouderde-hoë waardes.<sup>[[1]](#references)[[2]](#references)</sup>

Regressie-eienskappe met ’n hoë seinwaarde is:<sup>[[1]](#references)[[2]](#references)</sup>

- Nul gesaghebbende voorraad impliseer nooit eienaarskap of administrasie nie.
- Gedeeltelike houers kan nie administrateurs word wanneer ’n duplikaatvoorraad gelyk is aan hul saldo nie.
- ’n Werklike volle houer behou die beoogde kortpad wanneer die lewendige voorraad positief is.
- Mislukte selftoekennings verander nie die ACL nie en stel nie daaropvolgende bevoorregte oproepe in staat nie.
- Modusveranderinge kan nie stilweg verander watter voorstelling ’n magtigingkontrole as gesaghebbend beskou nie.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Toestandafwyking maak ongemagtigde toegang moontlik (Trail of Bits)](https://blog.trailofbits.com/2026/08/25/state-divergence-enables-unauthorized-access/)
- [2] [Herkoms PR #2734 - Maak verouderde voorraadkontroles reg](https://github.com/provenance-io/provenance/pull/2734)
- [3] [Herkomsverbintenis c81fd65 - Verwerp nulvoorraad in die magtigingskortpad vir totale voorraad](https://github.com/provenance-io/provenance/commit/c81fd65f8ad48de42d5a6d68e761a0851c7e72c4)

{{#include ../../banners/hacktricks-training.md}}
