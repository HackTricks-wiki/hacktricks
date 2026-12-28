# <span class="translation-source-anchor" id="virtualized-payload-execution-and-custom-vm-evasion"></span>Esecuzione di payload virtualizzati ed elusione con VM personalizzate

{{#include ../banners/hacktricks-training.md}}

La virtualizzazione dei payload compila la logica offensiva in un set di istruzioni guest e la esegue con un interprete nativo. A differenza di un packer, che prima o poi deve esporre in memoria le istruzioni native originali, un payload virtualizzato può mantenere la logica protetta sotto forma di bytecode per tutta la sua durata. Questo elimina quella specifica finestra di unpacking, ma **non** nasconde i comportamenti visibili all’host, come le syscall, l’attività di rete o il confine tra VM e chiamate native.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Ri-ospitare WebAssembly per eludere l'analisi statica

Invece di modificare uno strumento Go fortemente caratterizzato dalle firme, lo si può compilare come guest `wasip1` e incorporare in un loader nativo separato. Il guest viene compilato usando un GOROOT modificato, nel quale le operazioni non supportate come `net.Dial`, `net.Listen`, `os/exec` e `os.Pipe` delegano tramite `//go:wasmimport`; un modulo host Wazero implementa quindi socket, operazioni sui processi, chiamate Win32 e chiamate ai framework macOS. In questo modo si mantiene intatto l’uso delle API Go del progetto originale, spostando al contempo la maggior parte della sua logica in un modulo WASM cifrato che gli strumenti statici per PE potrebbero non comprendere.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-linear-memory-to-native-apis"></span>Collegare la memoria lineare alle API native

Un puntatore guest è un offset a 32 bit nella memoria lineare WASM, non un indirizzo virtuale dell’host. Prima di una chiamata nativa, il bridge può tradurre un argomento solo se è contrassegnato come puntatore locale e rientra nell’intervallo `0x10000 <= value < wasmMemorySize`, ottenendo `wasmMemoryBase + value`. Il limite inferiore evita di riscrivere handle piccoli, flag e `nil`; le maschere per API generate da `win32metadata` distinguono i puntatori reali da handle, dimensioni e indirizzi di processi remoti, con override per i metadati imprecisi o ambigui.<sup>[[4]](#references)</sup>

Le API native possono anche restituire puntatori dell’host tramite buffer di output guest. Una tabella mirror può assegnare a questi oggetti rappresentazioni nella memoria guest e conservare una mappatura inversa all’indirizzo host originale. COM richiede il mirroring sia dell’interfaccia sia della relativa vtable: i puntatori ai dati possono essere seguiti e sottoposti a mirroring, mentre i puntatori eseguibili nelle regioni `MEM_IMAGE` devono restare token opachi, perché WASM non può eseguire istruzioni native. Questo modello non supporta direttamente API di callback da host a guest come `EnumWindows` o `SetWindowsHookEx`.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="per-build-wasm-vm-polymorphism"></span>Polimorfismo della VM WASM a ogni build

Runtime e payload possono essere trasformati insieme a ogni build: rimescolare la tabella che associa gli opcode ai gestori, riscrivere ogni opcode guest secondo la nuova mappatura, randomizzare gli identificatori delle sezioni, sostituire la sequenza magica standard `\0asm` con un marcatore specifico della build e modificare la sequenza magica della cache del runtime. Il codice sorgente identico produce quindi moduli diversi a livello di byte, e i normali strumenti WASM non possono analizzare il payload finché l’analista non ricostruisce la mappatura personalizzata e il framing a partire dal loader host.<sup>[[4]](#references)</sup>

Per il reverse engineering, conviene partire dall’host nativo anziché limitarsi a cercare `\0asm`: identificare il marcatore compilato, il percorso di decrittazione del modulo, la tabella di dispatch degli opcode e le registrazioni delle funzioni host `env`, quindi ricostruire un modulo standard o strumentare il confine di importazione. Il bridge resta un utile punto di osservazione dei comportamenti, perché le chiamate per il networking, la creazione di processi, l’accesso al registro, il caricamento dinamico e il dispatch Win32 generico lo attraversano anche quando il bytecode incorporato cambia da una build all’altra.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="camouflaging-the-outer-go-executable"></span>Camuffare l’eseguibile Go esterno

Modificare solo il guest lascia comunque un loader riconoscibile. Le trasformazioni dimostrate del binario esterno inseriscono in `gopclntab` profili di simboli densi ricavati da progetti Go legittimi, ruotano un piccolo insieme plausibile di importazioni DLL e variano `VERSIONINFO` del PE e le stringhe dell’identità Authenticode. Queste trasformazioni agiscono sulle caratteristiche statiche e di machine learning del contenitore; non rimuovono il comportamento in fase di esecuzione esposto dagli shim host.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="execution-model"></span>Modello di esecuzione

Un loader virtualizzato compatto può suddividere l’esecuzione nei seguenti livelli.<sup>[[3]](#references)</sup>

1. Compilare C freestanding, codice sorgente BOF o librerie di runtime tramite LLVM in un’ISA bytecode personalizzata.
2. Avviare un piccolo interprete nativo e inizializzare una mappatura degli opcode specifica per la build.
3. Eseguire il linker-loader PE stesso come bytecode: analizzare le intestazioni, mappare le sezioni, applicare le rilocazioni, risolvere gli import e popolare la IAT.
4. Mantenere le chiamate da guest a guest all’interno dell’interprete. Instradare le destinazioni esterne alla regione bytecode, come le funzioni delle DLL importate, tramite un thunk nativo per le chiamate all’host.
5. Spostare le funzionalità di supporto, come il framing HTTP, TLS e parti del runtime C, oltre lo stesso confine di interpretazione.

Questo modello evita di allocare una regione di codice nativo separata per ogni plug-in e impedisce al payload originale di apparire come un flusso riconoscibile di istruzioni x86-64. Resta comunque un confine di evasione/offuscamento, non un confine di sicurezza: l’interprete nativo e ogni effetto esterno rimangono osservabili.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="shared-memory-host-bridge"></span>Bridge host a memoria condivisa

Una VM isolata rappresenta i puntatori come offset in un buffer guest, quindi ogni passaggio a un’API host richiede la traduzione dei puntatori e una gestione speciale dei parametri di output. Una VM a memoria condivisa, invece, fa sì che gli indirizzi guest siano indirizzi validi nel processo host. Le operazioni di lettura e scrittura possono quindi usare operazioni in stile `memcpy` e un puntatore restituito da una ECALL di allocazione nativa può essere dereferenziato direttamente dal bytecode. RISC-Y Business ha dimostrato che questo progetto può ridurre il bridge al recupero del PEB e all’esecuzione di chiamate arbitrarie all’host.<sup>[[1]](#references)</sup>

Per Windows x64, il file dei registri virtuali può rispecchiare l’ABI: inserire i primi quattro argomenti interi o puntatore in `RCX`, `RDX`, `R8` e `R9`, con gli argomenti successivi e lo shadow space sullo stack. Quando una `CALL` virtuale si risolve al di fuori dell’intervallo bytecode, un thunk universale trasferisce questo stato in una chiamata nativa e copia il valore restituito nella VM. Ciò consente chiamate IAT, allocazione heap e operazioni socket senza correzioni dei puntatori.<sup>[[2]](#references)[[3]](#references)</sup>

Il compromesso è la perdita completa dell’isolamento. La corruzione della memoria guest può influire direttamente sull’host, i chiamati nativi possono conservare o modificare i puntatori guest e l’interprete deve considerare il bytecode completamente attendibile. Anche le callback da codice nativo alla VM richiedono un bridge inverso; una VM che supporta solo chiamate in uscita non può soddisfare direttamente API basate su callback come `EnumWindows`.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="per-build-isa-polymorphism"></span>Polimorfismo ISA per build

Un’ISA personalizzata a larghezza fissa semplifica decodifica, dispatch, rilocazione e mappatura dei registri virtuali. Centurion usa un formato di istruzioni di 18 byte ispirato a x86-64, che sacrifica la densità del codice in favore di un parsing prevedibile e lascia inoltre una possibile strada per tradurre in bytecode gli artefatti x86-64 esistenti.<sup>[[3]](#references)</sup>

Randomizzare la mappatura opcode-handler per ogni build fa sì che una logica guest identica produca sequenze di byte diverse. Crittografare la tabella di mappatura e recuperarla solo in fase di esecuzione elimina ulteriormente la presenza di un dizionario di opcode stabile su disco. Ciò ostacola le firme fisse e le regole di disassemblaggio riutilizzabili, ma non rende automaticamente polimorfi il dispatcher nativo, la routine di decifratura della tabella o il confine delle chiamate all’host.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="bringing-the-execution-environment-into-the-vm"></span>Integrare l’ambiente di esecuzione nella VM

Il processo host può essere ridotto alle primitive di memoria, chiamate di sistema e socket, mentre le librerie freestanding forniscono servizi di livello superiore all’interno della VM. Per esempio, FreeRTOS coreHTTP può gestire l’incapsulamento HTTP e mbedTLS può implementare TLS senza ricorrere a WinHTTP o a un’API TLS del sistema operativo. I socket raw tramite `afd.sys` o un’interfaccia simile diventano quindi il ristretto confine nativo per la rete.<sup>[[3]](#references)</sup>

Questo design **Bring Your Own Execution Environment (BYOEE)** può anche collocare il caricamento di PE, il supporto di runtime e un file system in memoria dietro l’interprete. Riduce le implementazioni native riconoscibili invece di eliminare la telemetria: le operazioni sui socket raw restano visibili e gli ambienti che richiedono proxy espliciti o l’intercettazione TLS potrebbero impedire il funzionamento del design di rete.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="selective-native-acceleration"></span>Accelerazione nativa selettiva

Interpretare ogni istruzione è particolarmente oneroso nella crittografia a chiave pubblica. Una suddivisione pratica usa gli hook `MBEDTLS_ALT` di mbedTLS come interfaccia per un coprocessore software: mantiene nel bytecode lo stato TLS, l’analisi dei certificati, la negoziazione, l’allocazione e il codice bignum di alto livello, ma instrada i kernel aritmetici più intensivi da `bignum_core.c` attraverso ECALL native. Nel prototipo Centurion, `bignum.c`, `bignum_mod.c` e `bignum_mod_raw.c` sono rimasti virtualizzati, mentre i cicli interni venivano eseguiti nativamente, riducendo un handshake ECDHE da minuti a secondi.<sup>[[3]](#references)</sup>

Rendi gli acceleratori facoltativi, così i payload che non necessitano di TLS possono omettere gli ulteriori punti di ingresso nativi. Questo schema si applica a qualsiasi carico di lavoro dell’interprete: prima esegui la profilazione, poi esponi la più piccola primitiva nativa possibile invece di spostare un intero sottosistema fuori dalla VM.<sup>[[3]](#references)</sup>

Centurion ha convalidato l’intera catena con una bind shell TLS 1.2: il loader bytecode ha mappato il PE, le chiamate ai socket hanno attraversato il thunk universale, mbedTLS ha gestito il protocollo all’interno della VM e le ECALL native hanno accelerato l’aritmetica ECDHE. L’interprete nativo di circa 18 KB ha quindi supportato un canale di comando cifrato senza materializzare il payload come codice x86-64 nativo.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="reversing-and-detection-anchors"></span>Punti di riferimento per il reverse engineering e il rilevamento

I seguenti sono punti di riferimento pratici per l’analisi dedotti dall’architettura; la virtualizzazione cambia il punto in cui gli analisti osservano il comportamento, ma non elimina il comportamento stesso.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

- Individua il ciclo di fetch, decodifica e dispatch, il program counter virtuale, il file di registri e l’avanzamento ripetuto delle istruzioni a larghezza fissa.
- Estrai la tabella degli opcode dopo la decifratura in fase di esecuzione e associa gli indirizzi degli handler alle operazioni semantiche, invece di confrontare il bytecode cifrato su disco.
- Imposta un breakpoint sul thunk universale o sul dispatcher ECALL per registrare il target nativo, i registri degli argomenti virtuali, gli argomenti sullo stack e il valore restituito.
- Traccia l’accesso al PEB, la risoluzione degli export, l’analisi dell’header PE, le scritture di rilocazione e il popolamento della IAT, anche quando l’implementazione del loader è in bytecode.
- Correla la creazione dei socket e il traffico `afd.sys` con l’assenza delle chiamate WinHTTP o TLS native previste; la mancanza di importazioni di alto livello è un indizio, non una prova di comportamento benigno.
- Considera gli acceleratori aritmetici nativi come punti critici semantici: le chiamate che li invocano possono rivelare attività di scambio delle chiavi e convalida dei certificati, mentre la macchina a stati TLS circostante rimane virtualizzata.

Per i flussi di analisi che partono dal dispatcher anziché dal grafo originale del flusso di controllo, consulta le [indicazioni sull’analisi del malware tramite virtualizzazione dei packer](../generic-methodologies-and-resources/basic-forensic-methodology/malware-analysis.md#virtualizing-packers-and-no-labels-obfuscation).

## <span class="translation-source-anchor" id="operational-constraints"></span>Vincoli operativi

La virtualizzazione comporta un sovraccarico dovuto all’interpretazione, aumenta la complessità della toolchain e dell’ABI e non risolve il problema del rilevamento comportamentale. La memoria condivisa è intrinsecamente insicura, le connessioni di rete tramite socket raw possono non funzionare dietro proxy obbligatori e le API Win32 che fanno ampio uso di callback richiedono trampoline da codice nativo alla VM. L’interprete, il bridge per le chiamate di sistema e gli eventuali acceleratori nativi restano inoltre componenti convenzionali nativi che i difensori possono identificare tramite firme o strumentare.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="related-pages"></span>Pagine correlate

Per l’analisi del packing con VMProtect 3.x, consulta [decompressione emulata e riparazione delle importazioni](../generic-methodologies-and-resources/basic-forensic-methodology/malware-analysis.md#vmprotect-3x-emulated-unpacking-and-import-repair).

{{#ref}}
../reversing/common-api-used-in-malware.md
{{#endref}}

{{#ref}}
../generic-hacking/reverse-shells/README.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [RISC-Y Business: creazione di una macchina virtuale RISC-V per l’offuscamento dei payload](https://secret.club/2023/12/24/riscy-business.html)
- [2] [Fox-IT: red teaming nell’era dell’EDR — evasione tramite virtualizzazione del malware](https://blog.fox-it.com/2024/09/25/red-teaming-in-the-age-of-edr-evasion-of-endpoint-detection-through-malware-virtualisation/)
- [3] [Praetorian: Centurion — porta il tuo ambiente di esecuzione](https://praetorian.com/blog/virtualized-loader-centurion/)
- [4] [Praetorian - Entra in WasmForge: compilare Sliver in WebAssembly](https://praetorian.com/blog/wasmforge-sliver-webassembly)

{{#include ../banners/hacktricks-training.md}}
