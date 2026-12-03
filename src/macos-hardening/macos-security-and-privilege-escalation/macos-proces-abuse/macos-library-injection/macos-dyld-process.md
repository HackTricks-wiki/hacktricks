# <span class="translation-source-anchor" id="macos-dyld-process"></span>Processo Dyld di macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Il vero **punto di ingresso** di un binario Mach-o è il linker dinamico, definito in `LC_LOAD_DYLINKER`, solitamente `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Questo linker deve individuare tutte le librerie eseguibili, mapparle in memoria e collegare tutte le librerie non lazy. Solo dopo questo processo verrà eseguito il punto di ingresso del binario.

Naturalmente, **`dyld`** non ha dipendenze (usa le chiamate di sistema e parti di libSystem).

> [!CAUTION]
> Se questo linker contiene una vulnerabilità, poiché viene eseguito prima di qualsiasi binario (anche quelli con privilegi elevati), sarebbe possibile **escalare i privilegi**.

### <span class="translation-source-anchor" id="flow"></span>Flusso

Dyld viene caricato da **`dyldboostrap::start`**, che carica anche elementi come lo **stack canary**. Questo perché questa funzione riceve nel proprio vettore di argomenti **`apple`** questo e altri **valori** **sensibili**.<sup>[[1]](#references)</sup>

**`dyls::_main()`** è il punto di ingresso di dyld e il suo primo compito è eseguire `configureProcessRestrictions()`, che di solito limita le variabili d'ambiente **`DYLD_*`** descritte in:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Quindi mappa la cache condivisa di dyld, che precollega tutte le importanti librerie di sistema; poi mappa le librerie da cui dipende il binario e prosegue ricorsivamente finché non vengono caricate tutte le librerie necessarie. Pertanto:

1. inizia caricando le librerie inserite tramite `DYLD_INSERT_LIBRARIES` (se consentito)
2. Poi quelle presenti nella cache condivisa
3. Poi quelle importate
   1. Quindi prosegue importando le librerie ricorsivamente

Una volta caricate tutte, vengono eseguiti gli **inizializzatori** di queste librerie. Sono definiti usando **`__attribute__((constructor))`** in `LC_ROUTINES[_64]` (ora deprecato) oppure tramite un puntatore in una sezione contrassegnata con `S_MOD_INIT_FUNC_POINTERS` (solitamente: **`__DATA.__MOD_INIT_FUNC`**).

I terminatori sono definiti con **`__attribute__((destructor))`** e si trovano in una sezione contrassegnata con `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Vedi anche: [Caricamento riflessivo di Mach-O](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Stub

Tutti i binari in macOS sono collegati dinamicamente. Pertanto contengono alcune sezioni stub che aiutano il binario a saltare al codice corretto su macchine e in contesti diversi. Quando il binario viene eseguito, è dyld a dover risolvere questi indirizzi (almeno quelli non lazy).

Alcune sezioni stub nel binario:

- **`__TEXT.__[auth_]stubs`**: puntatori dalle sezioni `__DATA`
- **`__TEXT.__stub_helper`**: codice breve che invoca il collegamento dinamico con informazioni sulla funzione da chiamare
- **`__DATA.__[auth_]got`**: Tabella degli offset globali (indirizzi delle funzioni importate, una volta risolti; associati al caricamento perché contrassegnati dal flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`**: Puntatori ai simboli non lazy (associati al caricamento perché contrassegnati dal flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`**: Puntatori ai simboli lazy (associati al primo accesso)

> [!WARNING]
> Nota che i puntatori con il prefisso «auth\_» usano una chiave di cifratura in-process per proteggerlo (PAC). Inoltre, è possibile usare l'istruzione arm64 `BLRA[A/B]` per verificare il puntatore prima di seguirlo. E RETA\[A/B] può essere usato al posto di un indirizzo RET.\
> In realtà, il codice in **`__TEXT.__auth_stubs`** userà **`braa`** invece di **`bl`** per chiamare la funzione richiesta e autenticare il puntatore.
>
> Nota inoltre che le versioni attuali di dyld caricano **tutto in modalità non lazy**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Individuare i simboli lazy

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Una parte interessante del disassemblato:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

Si può vedere che il salto per chiamare printf porta a **`__TEXT.__stubs`**:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

Nel disassemblato della sezione **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

si può vedere che stiamo **saltando all'indirizzo della GOT**, che in questo caso è risolto in modalità non lazy e conterrà l'indirizzo della funzione printf.

In altri casi, invece di saltare direttamente alla GOT, si potrebbe saltare a **`__DATA.__la_symbol_ptr`** , che caricherà un valore che rappresenta la funzione che si sta cercando di caricare, per poi saltare a **`__TEXT.__stub_helper`** , che salta a **`__DATA.__nl_symbol_ptr`** , contenente l'indirizzo di **`dyld_stub_binder`** , che riceve come parametri il numero della funzione e un indirizzo.\
Il binder risolve il simbolo e aggiorna il relativo slot **`__DATA.__la_symbol_ptr`** . Lo stub usa poi quel puntatore risolto nelle chiamate successive; non viene riscritto in `__TEXT.__stub_helper`.<sup>[[5]](#references)</sup>

> [!TIP]
> Tuttavia, si noti che le versioni attuali di dyld caricano tutto in modalità non lazy.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Opcode di dyld

Infine, **`dyld_stub_binder`** deve trovare la funzione indicata e scriverne l'indirizzo in quello corretto, per evitare di doverla cercare di nuovo. A tale scopo usa gli opcode (una macchina a stati finiti) all'interno di dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[] vettore degli argomenti

In macOS la funzione main riceve in realtà 4 argomenti anziché 3. Il quarto si chiama apple e ogni elemento è nel formato `key=value`. Per esempio:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> Quando questi valori raggiungono la funzione main, le informazioni sensibili sono già state rimosse, altrimenti si verificherebbe una fuga di dati.

è possibile visualizzare tutti questi valori interessanti eseguendo il debug prima di entrare in main con:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

Questa è una struttura esportata da dyld che contiene informazioni sullo stato di dyld, reperibili nel [**codice sorgente**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h), con informazioni come la versione, un puntatore all'array dyld_image_info, a dyld_image_notifier, se il processo è scollegato dalla shared cache, se è stato chiamato l'inizializzatore di libSystem, un puntatore all'intestazione Mach del dyld stesso, un puntatore alla stringa della versione di dyld...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>Variabili d'ambiente di dyld

### <span class="translation-source-anchor" id="debug-dyld"></span>Debug di dyld

Variabili d'ambiente interessanti che aiutano a capire cosa sta facendo dyld:

- **DYLD_PRINT_LIBRARIES**

Controlla ogni libreria caricata:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

Controlla come viene caricata ogni libreria:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

Stampa quando viene eseguito l'inizializzatore di ogni libreria:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Traccia la risoluzione delle librerie a runtime

Per un avvio che puoi controllare, traccia una libreria candidata `@rpath` o weak prima di posizionare una dylib sostitutiva. `DYLD_PRINT_SEARCHING` segnala i percorsi esaminati da dyld, mentre `DYLD_PRINT_LIBRARIES` mostra le immagini effettivamente caricate. `DYLD_PRINT_LOADERS` distingue un `JustInTimeLoader` da un `PrebuiltLoader` e segnala l'uso di un insieme di loader precompilati.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Cerca la riga `LC_RPATH` che identifica l'immagine che ha fornito un percorso di ricerca, quindi confronta i candidati `possible path(...)` con `found: dylib-from-disk`, `found: dylib-from-cache` oppure con un rifiuto. Un percorso candidato **non** dimostra che la dylib sia stata caricata. Il primo percorso su disco utilizzabile prima della libreria prevista è quello su cui verificare l'accesso in scrittura e le [restrizioni di convalida delle librerie](./#library-validation).<sup>[[7]](#references)</sup>

Un loader precompilato può riutilizzare le informazioni registrate sulle dipendenze, invece di ripetere una ricerca completa dei percorsi. Un output di ricerca scarso non dimostra quindi che un'immagine non abbia dipendenze; controlla i suoi comandi di caricamento con `otool -l` e confronta l'elenco delle librerie.<sup>[[8]](#references)</sup> Queste diagnostiche richiedono anche l'autorizzazione di dyld per le variabili di stampa, perciò un target protetto potrebbe ignorarle del tutto.<sup>[[2]](#references)</sup> Consulta [Hijacking di dylib](./#dylib-hijacking) per conoscere i requisiti effettivi per la sostituzione delle librerie.

### <span class="translation-source-anchor" id="others"></span>Altri

Alcune opzioni qui sotto sono specifiche delle versioni precedenti di dyld. Verifica che siano supportate nella versione di destinazione, invece di presumere che tutte le variabili funzionino ancora.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: i collegamenti lazy vengono risolti insieme a quelli non lazy
- `DYLD_DISABLE_PREFETCH`: disabilita il prefetch dei contenuti \_\_DATA e \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE`: collegamenti a livello singolo
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Percorsi di risoluzione
- `DYLD_INSERT_LIBRARIES`: Carica una libreria specifica
- `DYLD_PRINT_TO_FILE`: Scrive il debug di dyld in un file
- `DYLD_PRINT_APIS`: Stampa le chiamate API di libdyld
- `DYLD_PRINT_APIS_APP`: Stampa le chiamate API di libdyld effettuate dal processo principale
- `DYLD_PRINT_BINDINGS`: Stampa i simboli al momento del binding
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Stampa i binding dei simboli deboli
- `DYLD_PRINT_CODE_SIGNATURES`: Stampa le operazioni di registrazione delle firme del codice
- `DYLD_PRINT_DOFS`: Stampa le sezioni in formato oggetto D-Trace al momento del caricamento
- `DYLD_PRINT_ENV`: Stampa le variabili d'ambiente viste da dyld
- `DYLD_PRINT_INTERPOSING`: Stampa le operazioni di interposizione
- `DYLD_PRINT_LIBRARIES`: Stampa le librerie caricate
- `DYLD_PRINT_OPTS`: Stampa le opzioni di caricamento
- `DYLD_PRINT_REBASINGS` (dyld2): Stampa le operazioni di rilocazione dei simboli
- `DYLD_PRINT_RPATHS` (dyld2): Stampa le espansioni di `@rpath`
- `DYLD_PRINT_SEGMENTS`: Stampa le mappature dei segmenti Mach-O
- `DYLD_PRINT_STATISTICS`: Stampa le statistiche temporali
- `DYLD_PRINT_STATISTICS_DETAILS`: Stampa statistiche temporali dettagliate
- `DYLD_PRINT_WARNINGS`: Stampa i messaggi di avviso
- `DYLD_SHARED_CACHE_DIR`: Percorso da usare per la cache delle librerie condivise
- `DYLD_SHARED_REGION`: "usa", "privato", "evita"
- `DYLD_USE_CLOSURES`: Abilita le closure

È possibile trovarne altri con un comando come:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Oppure scaricando il progetto dyld da [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) ed eseguendo il comando all'interno della cartella:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [dyld — `dyld/dyldMain.cpp` (percorso di avvio del processo)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (configurazione del processo e della sicurezza)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (lato kernel di `execve`, caricamento di dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (struttura `dyld_all_image_infos`)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — collegamento dei puntatori ai simboli lazy e non-lazy](https://github.com/meta/fishhook)
- [6] [dyld(1) — diagnostica del linker dinamico](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — ricerca dei percorsi delle librerie in fase di esecuzione](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — loader precompilati e just-in-time](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — nomi legacy delle variabili diagnostiche](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
