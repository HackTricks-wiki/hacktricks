# <span class="translation-source-anchor" id="investment-terms"></span>Beleggingsvoorwaardes

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>Lokomark

Lokohandel ruil ’n bate vir onmiddellike lewering. ’n Limietorder spesifiseer die hoeveelheid en limietprys; dit word slegs uitgevoer wanneer die mark daardie prys of beter kan bied. ’n Markorder streef eerder na vinnige uitvoering teen die beste pryse wat op daardie oomblik beskikbaar is, en kan prysglyding ondervind.<sup>[[4]](#references)</sup>

’n Keerprys-limietorder het ’n keerprys wat ’n limietorder aktiveer. Dit kan die uitvoeringsprys beperk, maar waarborg nie uitvoering as die mark verby die limiet beweeg nie.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Termynkontrakte

’n Termynkontrak is ’n gestandaardiseerde ooreenkoms om ’n bepaalde kommoditeit of finansiële instrument op ’n toekomstige datum te koop of te verkoop. Twee partye kan byvoorbeeld ooreenkom op ’n prys van $70,000 vir een bitcoin, met afrekening oor ses maande.<sup>[[1]](#references)</sup>

As die afrekeningsprys $80,000 is, maak die lang posisie ’n wins en die kort posisie ’n verlies in vergelyking met die kontrakprys van $70,000. As dit $60,000 is, is die uitkoms omgekeerd. Werklike beursverhandelde termynkontrakte word daagliks teen markwaarde gewaardeer en gewoonlik voor verstryking gesluit of oorgedra; hierdie voorbeeld is dus ’n vereenvoudigde illustrasie.<sup>[[2]](#references)</sup>

Produsente en verbruikers gebruik termynkontrakte om prysrisiko te verskans; ander deelnemers gebruik dit om wins na te streef of likiditeit te verskaf.<sup>[[1]](#references)</sup>

- ’n **Lang posisie** maak oor die algemeen ’n wins wanneer die kontrakprys styg.
- ’n **Kort posisie** maak oor die algemeen ’n wins wanneer die kontrakprys daal.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Verskansing met termynkontrakte

As ’n fondsbestuurder verwag dat ’n portefeulje in waarde sal daal, kan hulle ’n voldoende gekorreleerde termynkontrak op ’n aandele-indeks kort verkoop. Winste op die kort verskansing kan sommige portefeuljeverliese vergoed; basisrisiko beteken dat die verrekening selde presies is. ’n Bitcoin-termynkontrak sal bitcoinblootstelling verskans, nie vanself ’n aandeleportefeulje nie.

As die verskanste mark daal, kan die kort termynposisie ’n wins maak terwyl die beleggings in waarde daal. As dit styg, kan die beleggings ’n wins maak terwyl die verskansing ’n verlies ly. Verskansing verminder bepaalde risiko’s eerder as om ’n gewaarborgde wins te skep.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Perpetuele termynkontrakte

Perpetuele kontrakte is afgeleide instrumente sonder ’n vaste vervaldatum. Kriptobeursplatforms gebruik gewoonlik periodieke befondsingsbetalings om hul prys naby die onderliggende lokoprys te hou; die voorwaardes verskil van platform tot platform.<sup>[[3]](#references)</sup>

Sien [Uitbuiting van perpetuele befondsingskoerse](perpetual-funding-rate-exploitation.md) vir toetse van misbruik van befondsingskoerse op on-ketting-perpetuele protokolle.

Wins en verlies verander namate die merkprys beweeg. ’n Prysbeweging van 1% lewer ongeveer ’n beweging van 1% in die nominale waarde van die posisie op, voor fooie en befondsing; hefboomfinansiering kan dit egter ’n veel groter persentasie van die gestorte kollateraal maak.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Termynkontrakte met hefboomfinansiering

**Hefboomfinansiering** stel ’n handelaar in staat om ’n groter nominale posisie met ’n kleiner margestorting te beheer. Verliese is nie altyd tot die aanvanklike marge beperk nie: likwidasie, gapings, fooie en platformreëls kan bykomende verliese veroorsaak.<sup>[[3]](#references)</sup>

Byvoorbeeld, $100 se marge teen 50x hefboomfinansiering beheer ’n posisie van $5,000. As fooie, befondsing en likwidasie-meganismes buite rekening gelaat word, lewer ’n gunstige beweging van 1% ’n wins van $50 op (50% van die aanvanklike marge), terwyl ’n ongunstige beweging van 1% ’n verlies van $50 oplewer. ’n Ongunstige beweging van 2% kom neer op $100, hoewel ’n platform die posisie normaalweg sal likwideer voordat al die marge opgebruik is.

Hefboomfinansiering vergroot sowel winste as verliese en maak likwidasie moontlik ná ’n betreklik klein ongunstige beweging.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Verskille tussen termynkontrakte en opsies

’n Opsiekoper kry die reg, maar nie die verpligting nie, om die kontrak volgens die voorwaardes uit te oefen. Die opsieskrywer het die ooreenstemmende verpligting indien die koper dit uitoefen. Die koper betaal die skrywer ’n premie vir dié reg.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Verpligting teenoor reg:**

* **Termynkontrakte:** Wanneer jy ’n termynkontrak koop of verkoop, sluit jy ’n **bindende ooreenkoms** aan om ’n bate op ’n toekomstige datum teen ’n spesifieke prys te koop of verkoop. Beide die koper en die verkoper is **verplig** om die kontrak by verstryking na te kom (tensy die kontrak voor dan gesluit word).
* **Opsies:** Met opsies het jy die **reg, maar nie die verpligting nie**, om ’n bate teen ’n spesifieke prys te koop (in die geval van ’n **koopopsie**) of te verkoop (in die geval van ’n **verkoopopsie**) voor of op ’n bepaalde vervaldatum. Die **koper** het die opsie om uit te voer, terwyl die **verkoper** verplig is om die transaksie uit te voer as die koper besluit om die opsie uit te oefen.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Risiko:**

* **Termynkontrakte:** Albei partye kan aansienlike verliese ly. Of die verlies wiskundig onbeperk is, hang af van die posisie en die onderliggende bate: ’n kort posisie kan ’n teoreties onbeperkte verlies hê, terwyl ’n lang posisie nie meer as die nominale waarde kan verloor as die onderliggende bate nie onder nul kan daal nie.
* **Opsies:** ’n Koper wat nie nog ’n opsie skryf nie, waag gewoonlik die premie wat betaal is. ’n Ongedekte koopopsieskrywer kan ’n teoreties onbeperkte verlies ly; ander opsieskryfstrategieë het verskillende begrensde of onbegrensde risikoprofiele.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Koste:**

* **Termynkontrakte:** Daar is geen voorafkoste buiten die marge wat vereis word om die posisie te hou nie, aangesien beide die koper en die verkoper verplig is om die transaksie af te handel.
* **Opsies:** Die koper moet vooraf ’n **opsiepremie** betaal vir die reg om die opsie uit te oefen. Hierdie premie is in wese die koste van die opsie.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **W wins potensiaal:**

* **Termynkontrakte:** Die wins of verlies is gebaseer op die verskil tussen die markprys by verstryking en die ooreengekome prys in die kontrak.
* **Opsies:** Die koper maak ’n wins wanneer die mark gunstig beweeg tot verder as die trefprys met meer as die betaalde premie. Die verkoper maak ’n wins deur die premie te behou indien die opsie nie uitgeoefen word nie.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [CFTC - Die ekonomiese doel van termynmarkte](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC - Grondbeginsels van termynmarkte](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC - Verstaan die risiko’s van handel in virtuele geldeenhede](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [CFTC-woordelys - Opsie, premie en uitoefening](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
