# <span class="translation-source-anchor" id="crypto-ctf-misc"></span>Crypto CTF: varie

{{#include ../../banners/hacktricks-training.md}}

Questa sezione raccoglie tecniche che compaiono nelle sfide di crittografia, ma che non rientrano facilmente nelle altre categorie.

## <span class="translation-source-anchor" id="esoteric-languages"></span>Linguaggi esoterici

### <span class="translation-source-anchor" id="technique"></span>Tecnica

Usa questo flusso di lavoro quando una sfida richiede di eseguire un programma scritto in un linguaggio esoterico e decodificarne l'output.

Se una sfida ti fornisce codice che non sembra appartenere a un linguaggio standard:

- Identifica il linguaggio cercando un token caratteristico o una sequenza di istruzioni.
- Usa un interprete online o un'immagine Docker.
- Se l'output è insolito, cerca eventuali livelli di codifica o compressione successivi all'esecuzione.

Un indice utile dei linguaggi è la wiki Esolang.<sup>[[1]](#references)</sup> Per i normali livelli di codifica e compressione, usa il [flusso di lavoro Crypto CTF](../ctf-workflow/). Se l'indizio è costituito da testo invisibile, anziché da sintassi eseguibile, consulta la [steganografia testuale](../../stego/text/).

### <span class="translation-source-anchor" id="exfiltrating-preloaded-interpreter-state"></span>Esfiltrare lo stato precaricato dell'interprete

Se una sfida accetta sorgente in un linguaggio esoterico e la esegue in un **interprete personalizzato**, esamina la memoria iniziale, lo stack e le istruzioni di output prima di considerare il sorgente un rompicapo di decodifica. Quando l'interprete precarica un segreto nello stack di Befunge, un breve programma può estrarre e stampare i byte già presenti senza doverli calcolare. Ciò richiede il controllo del sorgente eseguito e un opcode di output; non funziona con un normale interprete vuoto. In una sfida di Befunge, l'input seguente ha emesso ripetutamente i caratteri di una flag precaricata nello stack in ordine inverso.<sup>[[2]](#references)[[3]](#references)</sup>

```befunge
>,<
```

`>` avvia l'esecuzione verso destra, `,` estrae e stampa un carattere e `<` rimanda il puntatore delle istruzioni a `,`. Verifica il comportamento dell'interprete personalizzato in caso di underflow e al raggiungimento del limite di istruzioni: l'implementazione citata si interrompe quando lo stack è esaurito o dopo 1.024 istruzioni. Se il segreto non è direttamente nello stack, esamina gli altri stati inizializzati e le istruzioni di output/lettura disponibili, invece di dare per scontata la semantica standard di Befunge.<sup>[[3]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Esolang, la wiki dei linguaggi di programmazione esoterici](https://esolangs.org/wiki/Main_Page)
- [2] [Writeup originale di Befuddled1, WolvCTF 2024](https://github.com/C0d3-Bre4k3rs/WolvCTF2024-Writeups/blob/main/befuddled1/README.md)
- [3] [Codice sorgente dell'interprete di Befuddled1, WolvCTF 2024](https://github.com/C0d3-Bre4k3rs/WolvCTF2024-Writeups/blob/main/befuddled1/files/befunge.py)
- [4] [Riferimento al linguaggio Befunge](https://esolangs.org/wiki/Befunge)
{{#include ../../banners/hacktricks-training.md}}
