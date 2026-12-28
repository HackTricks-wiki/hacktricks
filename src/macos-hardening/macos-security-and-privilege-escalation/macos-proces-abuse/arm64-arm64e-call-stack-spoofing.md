# <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Contraffazione dello stack di chiamate ARM64/ARM64e

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-metadata-driven-unwinding-can-be-spoofed"></span>Perché lo stack unwinding basato sui metadati può essere falsificato

Alcuni strumenti di sicurezza per macOS delegano la raccolta degli stack dei thread a `/usr/sbin/spindump` oppure si affidano a un unwinder convenzionale basato sui metadati. Un impianto può sfruttare questo confine di fiducia inserendo nel proprio stack record sintetici conformi all’ABI, così che sembri che una API sensibile sia stata raggiunta passando per funzioni di dyld e dei framework Apple caricati, scelte dall’attaccante, anziché da codice dell’impianto privo di backing. Si tratta di un inganno della telemetria, non di una modifica all’eseguibile o ai suoi metadati di unwinding.<sup>[[1]](#references)</sup>

Per il contesto relativo alla raccolta, consulta [macOS stackshots e `spindump`](../macos-apps-inspecting-debugging-and-fuzzing/#stackshot--microstackshots).

Un unwinder non dimostra che un record sia stato creato da un prologo generato dal compilatore. Usa ripetutamente il `PC` corrente per scegliere una ricetta Mach-O, applica tale ricetta a `SP`, `x29`, `x30`, alla memoria dello stack e a qualsiasi registro non volatile dichiarato, quindi usa il `PC` del chiamante recuperato per selezionare la ricetta successiva. Se la memoria controllata dall’attaccante soddisfa ogni ricetta selezionata, la catena risultante può essere strutturalmente valida e associabile a simboli, anche se quelle chiamate non sono mai avvenute.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="arm64-frame-state"></span>Stato dei frame ARM64

La [panoramica dell’assembly ARM64](../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md) illustra i ruoli dei registri e la convenzione di chiamata. Per un frame convenzionale creato con `stp x29, x30, [sp, #-16]!` seguito da `mov x29, sp`, il Canonical Frame Address (CFA), che rappresenta lo `SP` all’ingresso del chiamante, è `FP+0x10`:<sup>[[1]](#references)[[4]](#references)</sup>

```text
higher addresses
FP + 0x10   caller SP / CFA
FP + 0x08   saved LR / caller PC
FP + 0x00   previous FP
FP - 0x08   saved x19 (when declared)
FP - 0x10   saved x20 (when declared)
lower addresses
```

I record dei frame formano una lista concatenata tramite `[FP]`, ma seguirla alla cieca non basta: le funzioni leaf possono non avere frame, le chiamate tail possono eliminare transizioni logiche e i layout insoliti usano il DWARF CFI. È la ricetta selezionata dall’indirizzo corrente a determinare se l’unwinder legge o meno la catena FP.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="selecting-a-mach-o-unwind-recipe"></span>Selezione di una ricetta di unwinding Mach-O

Le immagini collegate finali memorizzano i dati di compact unwind in `__TEXT,__unwind_info`. L’header della sezione punta a un indice di funzioni di primo livello; ogni intervallo dell’indice punta a una pagina di secondo livello regolare (`kind=2`) o compressa (`kind=3`). I layout che il compact unwind non può descrivere usano un FDE e istruzioni call-frame in `__eh_frame`.<sup>[[1]](#references)[[2]](#references)</sup>

Per ogni PC runtime candidato:<sup>[[1]](#references)[[2]](#references)</sup>

1. Rimuovi o normalizza i bit PAC di ARM64e solo per la ricerca.
2. Individua il Mach-O caricato il cui intervallo eseguibile `__TEXT` contiene l’indirizzo.
3. Calcola `functionOffset = normalizedPC - loadedImageBase` e rifiuta i risultati negativi o i valori superiori a `UINT32_MAX`.
4. Seleziona l’intervallo di primo livello che soddisfa `index[i].functionOffset <= functionOffset < index[i+1].functionOffset`.
5. Analizza la pagina di secondo livello indicata, scegli la voce più vicina il cui inizio non superi l’offset e verifica che l’indirizzo sia inferiore alla voce successiva o alla fine dell’intervallo di primo livello.
6. Decodifica quella voce e costruisci lo stato esatto che descrive.

Quando un indirizzo proviene da un LR salvato, la ricerca può usare `PC-1` affinché un indirizzo subito dopo una chiamata resti nell’intervallo coperto dal chiamante. Questo modifica la selezione della ricetta, non gli offset dello stack.<sup>[[1]](#references)</sup>

Un parser deve verificare i limiti di ogni intestazione e array, richiedere la versione della sezione `1`, tenere conto del sentinella finale di primo livello, rifiutare un offset di pagina di secondo livello pari a zero e distinguere le pagine normali da quelle compresse. In una pagina normale, `entryPageOffset` è relativo all’inizio di quella pagina, mentre l’offset della pagina di primo livello è relativo all’inizio di `__unwind_info`.<sup>[[1]](#references)[[2]](#references)</sup>

La modalità generale è `encoding & 0x0F000000`. Le definizioni attuali di LLVM includono le seguenti modalità; un parser non dovrebbe trattare ogni valore diverso da DWARF come un frame classico:<sup>[[1]](#references)[[2]](#references)</sup>

| Modalità | Valore | Ripristino del chiamante |
| --- | --- | --- |
| Nessuna ricetta compatta | `0x00000000` | Interrompere o usare un fallback indipendente. |
| Senza frame | `0x02000000` | Aggiungere la dimensione dello stack codificata a `SP` corrente; il PC del chiamante è l’LR attivo. |
| DWARF | `0x03000000` | Eseguire l’FDE/CFI identificato dai 24 bit meno significativi. |
| Cornice | `0x04000000` | Leggere il record del frame convenzionale `x29`. |
| Frame arm64e con intervallo di LR autenticato | `0x05000000` | Gestire `UNWIND_ARM64_MODE_FRAME_PAUTH_LR`; il suo campo offset individua `pacibsppc` nell’intervallo coperto. |

Per la modalità senza frame, `stackSize = ((encoding & 0x00FFF000) >> 12) * 16`. Per la modalità frame, i cinque bit meno significativi indicano coppie contigue di GPR salvati da `x19/x20` a `x27/x28`; i bit `0x100-0x800` indicano analogamente le coppie `d8-d15`. Questi registri salvati potrebbero non essere necessari per trovare il PC successivo, ma uno stato virtuale plausibile del chiamante deve soddisfare ogni campo ricostruito dal consumer.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="constructing-synthetic-frame-mode-records"></span>Costruire record sintetici in modalità frame

Il processo di costruzione inverte il funzionamento dell’unwinder, invece di scansionare lo stack alla ricerca di valori simili a indirizzi:<sup>[[1]](#references)</sup>

1. Scegli un PC eseguibile reale in un’immagine attualmente caricata.
2. Decodificare la ricetta che copre quell’indirizzo preciso del PC o del punto di chiamata.
3. Allocare un record sintetico con l’allineamento richiesto e la relazione CFA.
4. Memorizzare il successivo FP sintetico in `[FP]`, il PC del chiamante salvato di quel frame in `[FP+8]` e ogni salvataggio GPR/FPR dichiarato dalla codifica al di sotto di FP.
5. Collegare più record e inserire il primo record nell’`x29` corrente.
6. Impostare il LR corrente e il percorso di ritorno dell’API in modo che l’unwinding entri nella catena scelta, consentendo al contempo di ripristinare l’esecuzione in sicurezza.

Per esempio, `0x04000001` indica la modalità frame più la coppia `x19/x20`. La trasformazione di stato corrispondente e la memoria richiesta sono:<sup>[[1]](#references)[[2]](#references)</sup>

```text
[FP - 0x10] = caller x20
[FP - 0x08] = caller x19
[FP + 0x00] = caller FP
[FP + 0x08] = caller PC
caller SP    = FP + 0x10
```

Quindi, non basta che un indirizzo sembri legittimo. Ogni PC recuperato diventa la chiave per la ricerca successiva, perciò basta un solo indirizzo la cui codifica non corrisponda al layout fabbricato per interrompere la catena o indurre il consumer a ricostruire uno stato dei registri incoerente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="arm64e-pac-requirements"></span>Requisiti PAC per ARM64e

PAC memorizza un valore di integrità con chiave nei bit del puntatore altrimenti inutilizzati; non cifra l’indirizzo. Lo schema degli indirizzi di ritorno arm64e di Clang usa la chiave di istruzione B e lo stack pointer all’ingresso della funzione come discriminante. Per un frame convenzionale, tale `SP` all’ingresso è il CFA, quindi il LR salvato in `[FP+8]` è associato a `FP+0x10`.<sup>[[1]](#references)[[3]](#references)</sup>

```text
modifier = syntheticFP + 0x10
signedLR = PACIB(rawReturnPC, modifier)

# Authentication must recover the original PC:
AUTIB(signedLR, modifier) == rawReturnPC
```

Ogni LR sintetico deve essere firmato indipendentemente, perché spostare un LR già firmato in un frame con un CFA diverso modifica il discriminante e causa il fallimento dell’autenticazione. `ptrauth_strip()` è adatto alla normalizzazione degli indirizzi e alla ricerca dei simboli, ma **non** garantisce l’autenticità; qualsiasi ritorno effettivo o salto indiretto autenticato deve usare la chiave e il modificatore previsti per quella specifica transizione.<sup>[[1]](#references)[[3]](#references)</sup>

Una tipica funzione arm64e non-leaf firma il LR prima di salvarlo e lo autentica dopo aver ripristinato lo SP d’ingresso:<sup>[[1]](#references)[[3]](#references)</sup>

```asm
pacibsp
stp x29, x30, [sp, #-16]!
mov x29, sp
; function body
ldp x29, x30, [sp], #16
retab
```

## <span class="translation-source-anchor" id="trampoline-and-restore-bridge"></span>Trampoline e ponte di ripristino

I record sintetici devono solo soddisfare l’unwinder; non contengono un contesto di esecuzione completo. Tornare direttamente dall’API sensibile ai chiamanti fabbricati causerebbe normalmente un arresto anomalo. La soluzione pratica consiste quindi nel collocare un frame gadget immediatamente sotto l’API: l’API ritorna a codice eseguibile in un framework caricato e il gadget salta, tramite un registro callee-saved controllato, a un ponte di ripristino nell’impianto.<sup>[[1]](#references)</sup>

Un gadget utile preserva il LR e trasferisce il controllo tramite un registro controllato, per esempio con una sequenza appropriata `br`, `braa` o `brab`. Il ponte di ripristino deve recuperare i valori originali di `x19-x30` e `SP` prima di riprendere l’esecuzione dell’impianto. Su arm64e, ogni ritorno o salto autenticato nei percorsi API-gadget, gadget-ponte e ponte-impianto richiede un puntatore firmato con la chiave e il discriminante usati da quell’istruzione.<sup>[[1]](#references)</sup>

```text
implant -> synthetic state -> sensitive API
                              |
                              v
                     signed gadget in image
                              |
                              v
                 restore x19-x30 and original SP
                              |
                              v
                           implant
```

Il risultato è un’importante violazione del confine di fiducia per i rilevamenti basati sullo stack: una catena può contenere solo PC di framework Apple mappati e associabili a simboli, senza per questo rappresentare il flusso di controllo effettivo. L’output dell’unwinding dovrebbe quindi essere corroborato da prove indipendenti sulla provenienza della memoria eseguibile del thread e sulle transizioni reali che circondano l’API sensibile, anziché essere trattato come una traccia di esecuzione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [MDSec - Internals dello stack ARM64 e offuscamento su Apple Silicon](https://mdsec.co.uk/2026/08/arm64-stack-internals-and-obfuscation-on-apple-silicon/)
- [2] [LLVM - Definizioni della codifica compact unwind per Mach-O](https://github.com/llvm/llvm-project/blob/main/libunwind/include/mach-o/compact_unwind_encoding.h)
- [3] [Clang - Autenticazione dei puntatori](https://clang.llvm.org/docs/PointerAuthentication.html)
- [4] [Arm - Standard per le chiamate di procedura per l’architettura Arm a 64 bit](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)

{{#include ../../../banners/hacktricks-training.md}}
