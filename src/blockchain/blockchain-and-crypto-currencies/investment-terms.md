# <span class="translation-source-anchor" id="investment-terms"></span>Termini degli investimenti

{{#include ../../banners/hacktricks-training.md}}

## Spot

Il trading spot consiste nello scambio di un asset con consegna immediata. Un ordine limite specifica la quantità e il prezzo limite; viene eseguito solo quando il mercato può soddisfare quel prezzo o uno migliore. Un ordine a mercato, invece, punta a un'esecuzione rapida ai migliori prezzi disponibili in quel momento e può comportare slippage.<sup>[[4]](#references)</sup>

Un ordine stop-limit ha un prezzo stop che attiva un ordine limite. Può vincolare il prezzo di esecuzione, ma non ne garantisce l'esecuzione se il mercato supera il limite.<sup>[[4]](#references)</sup>

## Futures

Un contratto futures è un accordo standardizzato per acquistare o vendere una determinata materia prima o uno strumento finanziario a una data futura. Per esempio, due parti potrebbero concordare un prezzo di 70.000 $ per un bitcoin, con regolamento tra sei mesi.<sup>[[1]](#references)</sup>

Se il prezzo di regolamento è 80.000 $, la posizione long guadagna e quella short perde rispetto al prezzo contrattuale di 70.000 $. Se è 60.000 $, la situazione si capovolge. I futures effettivamente negoziati in borsa sono valutati al mercato e di solito vengono chiusi o rinnovati prima della scadenza; si tratta quindi di un esempio semplificato.<sup>[[2]](#references)</sup>

Produttori e consumatori usano i futures per coprirsi dal rischio di prezzo; altri partecipanti li usano per cercare di ottenere profitti o fornire liquidità.<sup>[[1]](#references)</sup>

- Una **posizione long** è generalmente redditizia quando il prezzo del contratto sale.
- Una **posizione short** è generalmente redditizia quando il prezzo del contratto scende.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Copertura con i futures

Se un gestore di fondi prevede un calo del portafoglio, potrebbe vendere allo scoperto un contratto futures su un indice azionario sufficientemente correlato. I guadagni della posizione short di copertura possono compensare parte delle perdite del portafoglio; il rischio di base fa sì che la compensazione raramente sia esatta. Un future sul bitcoin coprirebbe l'esposizione al bitcoin, non automaticamente un portafoglio azionario.

Se il mercato coperto scende, la posizione short in futures può guadagnare mentre le partecipazioni perdono valore. Se sale, le partecipazioni possono guadagnare mentre la copertura perde. La copertura riduce determinati rischi, ma non garantisce un profitto.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Futures perpetui

I contratti perpetui sono derivati senza una data di scadenza fissa. Le piattaforme crypto utilizzano comunemente pagamenti periodici di funding per mantenere il loro prezzo vicino a quello spot dell'attività sottostante; le condizioni variano da una piattaforma all'altra.<sup>[[3]](#references)</sup>

Per i test di abuso del tasso di funding nei protocolli perpetui on-chain, consulta [Sfruttamento del tasso di funding dei perpetui](perpetual-funding-rate-exploitation.md).

Il profitto e la perdita variano al muoversi del prezzo mark. Una variazione dell'1% del prezzo comporta un movimento di circa l'1% del valore nozionale della posizione, prima di commissioni e funding; la leva, però, può tradursi in una variazione percentuale molto maggiore del collaterale depositato.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Futures con leva

La **leva** consente a un trader di controllare una posizione nozionale più ampia con un deposito di margine inferiore. Le perdite non sono sempre limitate al margine iniziale: liquidazioni, gap, commissioni e regole della piattaforma possono causare ulteriori perdite.<sup>[[3]](#references)</sup>

Per esempio, 100 $ di margine con una leva 50x consentono di controllare una posizione da 5.000 $. Escludendo commissioni, funding e meccanismi di liquidazione, una variazione favorevole dell'1% produce un guadagno di 50 $ (il 50% del margine iniziale), mentre una variazione sfavorevole dell'1% produce una perdita di 50 $. Una variazione sfavorevole del 2% corrisponde a 100 $, anche se di norma la piattaforma liquida la posizione prima che il margine si esaurisca del tutto.

La leva amplifica sia i guadagni sia le perdite e rende possibile la liquidazione anche dopo una variazione sfavorevole relativamente contenuta.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Differenze tra futures e opzioni

L’acquirente di un’opzione acquisisce il diritto, ma non l’obbligo, di esercitarla secondo le condizioni del contratto. Chi vende l’opzione ha l’obbligo corrispondente se l’acquirente la esercita. L’acquirente paga al venditore un premio per tale diritto.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Obbligo e diritto:**

* **Futures:** Quando acquisti o vendi un contratto futures, stipuli un **accordo vincolante** per acquistare o vendere un’attività a un prezzo specifico in una data futura. Sia l’acquirente sia il venditore sono **tenuti** a rispettare il contratto alla scadenza, a meno che non venga chiuso prima.
* **Opzioni:** Con le opzioni hai il **diritto, ma non l’obbligo** di acquistare (nel caso di un’**opzione call**) o vendere (nel caso di un’**opzione put**) un’attività a un prezzo specifico entro o alla data di scadenza. L’**acquirente** ha la facoltà di esercitare l’opzione, mentre il **venditore** è tenuto a eseguire la transazione se l’acquirente decide di esercitarla.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Rischio:**

* **Futures:** Entrambe le parti possono subire perdite considerevoli. La possibilità che la perdita sia teoricamente illimitata dipende dalla posizione e dall’attività sottostante: una posizione corta può comportare una perdita teorica illimitata, mentre una posizione lunga non può perdere più del valore nozionale se il sottostante non può scendere sotto zero.
* **Opzioni:** Un acquirente che non vende a sua volta un’altra opzione rischia in genere solo il premio pagato. Chi vende una call scoperta può affrontare una perdita teoricamente illimitata; le altre strategie di vendita di opzioni presentano profili di rischio limitati o illimitati diversi.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Costo:**

* **Futures:** Non vi è alcun costo iniziale oltre al margine richiesto per mantenere la posizione, poiché sia l’acquirente sia il venditore sono tenuti a completare la transazione.
* **Opzioni:** L’acquirente deve pagare anticipatamente un **premio dell’opzione** per ottenere il diritto di esercitarla. Questo premio rappresenta essenzialmente il costo dell’opzione.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Potenziale di profitto:**

* **Futures:** Il profitto o la perdita si basa sulla differenza tra il prezzo di mercato alla scadenza e il prezzo concordato nel contratto.
* **Opzioni:** L’acquirente realizza un profitto quando il mercato si muove in una direzione favorevole oltre il prezzo di esercizio di un importo superiore al premio pagato. Il venditore realizza un profitto trattenendo il premio se l’opzione non viene esercitata.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [CFTC - La finalità economica dei mercati dei futures](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC - Nozioni di base sui mercati dei futures](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC - Comprendere i rischi del trading di valute virtuali](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [Glossario CFTC - Opzione, premio ed esercizio](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
