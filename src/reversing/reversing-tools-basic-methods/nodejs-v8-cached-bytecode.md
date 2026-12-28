# <span class="translation-source-anchor" id="static-deobfuscation-of-nodejsv8-cached-bytecode"></span>Deoffuscamento statico del bytecode memorizzato nella cache di Node.js/V8

{{#include ../../banners/hacktricks-training.md}}

I dati memorizzati nella cache di V8 sono una **rappresentazione con perdita di informazioni e dipendente dalla versione**, non codice sorgente JavaScript né un eseguibile nativo convenzionale. Un flusso di lavoro statico efficace consiste quindi nel rimuovere eventuali livelli di impacchettamento esterni, disassemblare la cache con la build di V8 corrispondente, convertirla in un modello di pseudocodice intermedio e applicare trasformazioni consapevoli delle dipendenze senza eseguire il campione. [View8](https://github.com/suleram/View8) e [jsc_deobfuscator](https://github.com/hasherezade/jsc_deobfuscator) implementano questo approccio per i payload Node.js protetti da `javascript-obfuscator`.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-and-disassemble-the-cache"></span>Acquisire e disassemblare la cache

Per prima cosa, esamina il preload/launcher, senza presumere che tutti i file `.jsc` abbiano lo stesso wrapper. Ad esempio, un launcher come `node.exe -r preflight.js app.jsc` esegue `preflight.js` prima del modulo principale; nella famiglia analizzata, il preload rimuoveva un livello Brotli. Dopo averlo decompresso, identifica la generazione esatta di Node.js/V8 dal runtime incluso. Una cache prodotta da una versione di V8 può essere rifiutata o decodificata in modo errato da un'altra; crea quindi o procurati un `v8dasm` per quella specifica versione di V8 e applica le patch richieste per View8 e per la stampa delle stringhe.<sup>[[1]](#references)[[2]](#references)</sup>

Il flusso di lavoro del toolkit, che non esegue il campione, è:<sup>[[2]](#references)</sup>

```bash
brotli -d app.jsc -o app.decompressed.jsc
/path/to/matching-v8dasm app.decompressed.jsc > app.jsc.disasm.txt
mkdir -p decompiled deobfuscated
python3 View8/view8.py --input_format disassembled \
  --inp app.jsc.disasm.txt --normalize \
  --out decompiled/app.dec.txt \
  --export_format decompiled serialized
python3 deobf_all.py --inp decompiled/app.dec.pkl \
  --out deobfuscated/app.deobf.txt \
  --export_format decompiled serialized
```

`--normalize` assegna identificatori stabili alle funzioni generate tra un'esecuzione e l'altra. L'output testuale serve per l'ispezione; il grafo degli oggetti serializzato consente ai passaggi indipendenti di preservare le relazioni tra funzioni, dichiaratori, ambiti e metadati. Non è **JavaScript ricostruito né eseguibile**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="triage-a-cache-without-building-v8"></span>Analizzare una cache senza compilare V8

Per una cache grezza o compressa con Brotli, `jscd` può identificare l'intestazione ed elencare costanti e funzioni senza caricare il campione in Node.js. Usalo come primo passaggio per verificare se le tabelle delle versioni supportano il file e per stabilire la priorità delle funzioni prima di applicare i passaggi di deoffuscamento più specializzati di View8.<sup>[[4]](#references)</sup>

L'hash della versione è un indizio per l'identificazione, non una prova che un disassemblatore autonomo abbia gli stessi flag o la stessa snapshot di sola lettura del programma che l'ha generata.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
jscd info app.jsc
jscd strings app.jsc > app.strings.txt
jscd functions app.jsc > app.functions.txt
jscd disasm app.jsc > app.jsc.disasm.txt
```

`jscd disasm` genera un elenco compatibile con View8, quindi il comando View8 riportato sopra può usare quell'output al posto di `v8dasm` quando la cache è supportata. Esamina le stringhe insieme all'albero delle funzioni per individuare le chiamate ai decoder e i probabili punti di ingresso; non considerare l'output JavaScript approssimativo di `jscd` come il codice sorgente originale. Se lo strumento rifiuta la versione o lascia segnaposto per l'heap di sola lettura, torna a una build di V8 corrispondente oppure fornisci una mappa dei nomi ricavata dalla stessa build, invece di indovinare i nomi delle proprietà.<sup>[[4]](#references)</sup>

Per una cache contenuta in un'applicazione Electron, per prima cosa [estrai l'ASAR ed esamina i punti di ingresso main e preload](../../desktop-application-security/electron-desktop-apps/). Le cache di Electron e Node possono differire per snapshot e layout della compressione dei puntatori anche quando le stringhe della versione di V8 corrispondono.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="read-view8-pseudocode-as-an-ir"></span>Interpretare lo pseudocodice di View8 come IR

I nomi tipici sono `func_<name>_0x<address>`, gli argomenti sono `a0...aN`, i registri virtuali sono `r0...rN` e `ACCU` è l'accumulatore di V8. `start` è il dichiaratore radice, mentre `Scope[...]`, i globali e i dizionari modellano i valori acquisiti o condivisi dalle funzioni annidate. Non analizzare ogni espressione come sintassi JavaScript: per esempio, `!r6 === "0"` di View8 rappresenta la negazione dell’intero confronto (`r6 !== "0"`), un dettaglio importante quando si ricostruiscono i rami.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="dependency-aware-deobfuscation"></span>Deoffuscamento consapevole delle dipendenze

Applica le trasformazioni nell’ordine che rende disponibili gli input richiesti dal passaggio successivo e ripeti la propagazione finché l’output non si stabilizza. Un ordine pratico è:<sup>[[1]](#references)[[2]](#references)</sup>

1. Esamina la gerarchia dei dichiaranti e propaga i valori di variabili globali, registri, dizionari e riferimenti `Scope[...]`.
2. Recupera gli argomenti del decodificatore di stringhe e sostituisci le chiamate cifrate con il testo in chiaro.
3. Unisci i frammenti di stringa adiacenti; i nomi delle proprietà e le stringhe risultanti che definiscono l’ordine del dispatcher sbloccano i passaggi successivi.
4. Appiattisci il flusso di controllo, incorpora i proxy delle chiamate e i wrapper delle operazioni atomiche e risolvi i riferimenti alle funzioni conservati nei dizionari.
5. Propaga di nuovo, perché ogni stringa, chiave o proxy risolto può rivelare un ulteriore livello di indirezione.
6. Elimina i thunk di inizializzazione riconosciuti, eseguiti una sola volta, e rimuovi gli helper inutilizzati solo dopo aver risolto i relativi punti di chiamata.

### <span class="translation-source-anchor" id="recover-shifted-rc4-string-arrays-as-a-black-box"></span>Recuperare gli array di stringhe RC4 con shift come black box

Un layout comune di `javascript-obfuscator` memorizza in un unico array frammenti RC4 codificati in Base64. I wrapper del decodificatore forniscono un offset numerico e una chiave breve, talvolta con gli argomenti in ordine inverso, poi sommano o sottraggono costanti acquisite negli scope delle closure. Quando il decodificatore radice è troppo offuscato, recupera empiricamente lo shift sconosciuto degli indici dell’array invece di ricostruire l’intera funzione.<sup>[[1]](#references)</sup>

Per un array di `N` frammenti e più chiamate allo stesso decodificatore:<sup>[[1]](#references)</sup>

```text
for each observed (numeric_argument, rc4_key):
    candidates = {}
    for shift in 0 .. N-1:
        index = apply_observed_sign(numeric_argument, shift)
        plaintext = RC4(Base64Decode(chunks[index]), rc4_key)
        if plaintext passes encoding/printability checks:
            candidates.add(shift)
root_shift = intersection(candidate_sets)
```

Non accettare uno shift sulla base di una sola decifratura leggibile: per caso, il testo cifrato errato può sembrare leggibile. Usa almeno tre osservazioni distinte e accetta solo uno shift univoco che produca testo plausibile per tutte. Poi percorri il grafo dei wrapper e dei dichiaranti, accumulando ogni addizione o sottrazione e annotando se l’argomento numerico viene per primo. Memorizza questi metadati nella cache per ogni campione, sostituisci le chiamate al decodificatore, concatena i frammenti di testo in chiaro adiacenti ed esporta le stringhe separatamente per il triage.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="preserve-semantics-while-unflattening"></span>Preservare la semantica durante l’appiattimento

Per i cicli dispatcher pilotati da stringhe come `3|2|1|0|4`, decodifica la stringa che definisce l’ordine, associa ogni confronto di stato al relativo blocco, considera la notazione delle condizioni negate di View8 e poi emetti i blocchi nell’ordine del dispatcher. Un `continue` annidato può rappresentare un salto anticipato al dispatcher, anziché un normale passaggio al blocco successivo. Quando rimuovi il ciclo, elimina quel `continue` e sposta in un ramo `else` generato le istruzioni che seguivano originariamente il relativo `if` contenitore; limitarsi a eliminare il dispatcher modifica il comportamento.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inline-proxies-operations-and-lazy-thunks"></span>Incorporare proxy, operazioni e thunk lazy

Normalizza gli helper di inoltro, come `return a0(a1, a2)`, prima di sostituire i relativi punti di chiamata con chiamate dirette. Tratta allo stesso modo i wrapper per sottrazione, divisione, confronto, test di appartenenza o invocazione. Poiché il riferimento all’helper può essere a sua volta memorizzato dietro una chiave di dizionario decrittata o un valore di closure, esegui la propagazione di stringhe e strutture sia prima che dopo l’inline.<sup>[[1]](#references)</sup>

Riconosci anche le closure che invocano una volta una funzione memorizzata, ne cancellano il riferimento, memorizzano il risultato nella cache e restituiscono tale risultato nelle chiamate successive. Collassare una simile thunk nel punto di inizializzazione espone il dispatcher o la funzione di capacità sottostante, ma annota che l’esecuzione originale era **one-shot e memorizzata nella cache** , invece di modellare ogni chiamata come una nuova invocazione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="safety-and-validation-notes"></span>Note sulla sicurezza e sulla convalida

- Il caricamento di `pickle` in Python può eseguire codice. Carica solo file `.pkl` generati localmente dall’esecuzione attendibile di View8; non trattare mai un pickle fornito dal campione come dati.<sup>[[2]](#references)</sup>
- L’assenza del corpo di una funzione non dimostra che la sorgente ne fosse priva: V8 può serializzare una funzione lazy come metadati finché non viene compilata alla prima chiamata. Durante il triage statico, mantieni tali funzioni contrassegnate come non risolte.<sup>[[6]](#references)</sup>
- I pass basati su pattern non sono un decompilatore JavaScript generico. Mantieni le espressioni non risolte e ispeziona manualmente le varianti ambigue del dispatcher, invece di forzare una riscrittura.<sup>[[1]](#references)[[2]](#references)</sup>
- I nomi delle funzioni suggeriti da un LLM sono indicazioni per l’orientamento, non prove. Se li usi, elabora prima le dipendenze foglia, ma verifica ogni etichetta rispetto al corpo, agli argomenti, alle stringhe, al flusso dei dati, alle API e agli effetti collaterali.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Infrangere il sigillo: deoffuscamento statico del bytecode V8 compilato di JSCeal](https://research.checkpoint.com/2026/breaking-the-seal-static-deobfuscation-of-jsceals-compiled-v8-bytecode)
- [2] [hasherezade/jsc_deobfuscator](https://github.com/hasherezade/jsc_deobfuscator)
- [3] [suleram/View8](https://github.com/suleram/View8)
- [4] [ejfkdev/jscd](https://github.com/ejfkdev/jscd)
- [5] [Intestazione di SerializedCodeData di V8](https://chromium.googlesource.com/v8/v8/+/main/src/snapshot/code-serializer.h)
- [6] [Cache del codice vm.Script di Node.js](https://nodejs.org/api/vm.html#scriptcreatecacheddata)
{{#include ../../banners/hacktricks-training.md}}
