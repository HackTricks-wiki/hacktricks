# macOS GCD - Grand Central Dispatch

{{#include ../../banners/hacktricks-training.md}}

## Informazioni di base

**Grand Central Dispatch (GCD),** noto anche come **libdispatch** (`libdispatch.dyld`), è disponibile sia in macOS che in iOS. È una tecnologia sviluppata da Apple per ottimizzare il supporto delle applicazioni all'esecuzione concorrente (multithread) su hardware multicore.<sup>[[4]](#references)</sup>

**GCD** fornisce e gestisce **code FIFO** alle quali l'applicazione può **inviare task** sotto forma di **block object**. I blocchi inviati alle dispatch queue vengono **eseguiti su un pool di thread** completamente gestito dal sistema. GCD crea automaticamente i thread per eseguire i task nelle dispatch queue e pianifica l'esecuzione di tali task sui core disponibili.<sup>[[1]](#references)</sup>

> [!TIP]
> In sintesi, per eseguire codice **in parallelo**, i processi possono inviare **blocchi di codice a GCD**, che si occuperà della loro esecuzione. Pertanto, i processi non creano nuovi thread; **GCD esegue il codice fornito usando il proprio pool di thread** (che può aumentare o diminuire secondo necessità).

Questo è molto utile per gestire correttamente l'esecuzione parallela, riducendo notevolmente il numero di thread creati dai processi e ottimizzando l'esecuzione parallela. È ideale per i task che richiedono **un elevato parallelismo** (brute-forcing?) o per i task che non dovrebbero bloccare il thread principale: ad esempio, il thread principale su iOS gestisce le interazioni con l'interfaccia utente, quindi qualsiasi altra funzionalità che potrebbe bloccare l'app (ricerche, accesso al web, lettura di un file...) viene gestita in questo modo.

### Blocks

Un block è una **sezione di codice autonoma** (come una funzione con argomenti che restituisce un valore) e può anche specificare variabili associate.\
Tuttavia, a livello del compilatore i blocks non esistono: sono `os_object`. Ognuno di questi oggetti è formato da due strutture:

- **block literal**:
  - Inizia con il campo **`isa`**, che punta alla classe del block:
    - `NSConcreteGlobalBlock` (blocks da `__DATA.__const`)
    - `NSConcreteMallocBlock` (blocks nell'heap)
    - `NSConcreateStackBlock` (blocks nello stack)
  - Contiene **`flags`** (che indicano i campi presenti nel block descriptor) e alcuni byte riservati
  - Il function pointer da chiamare
  - Un puntatore al block descriptor
  - Variabili importate dal block (se presenti)
- **block descriptor**: le sue dimensioni dipendono dai dati presenti (come indicato nei flags precedenti)
  - Contiene alcuni byte riservati
  - Le sue dimensioni
  - Di solito contiene un puntatore a una signature in stile Objective-C per sapere quanto spazio è necessario per i parametri (flag `BLOCK_HAS_SIGNATURE`)
  - Se il blocco fa riferimento a variabili, può contenere anche puntatori alle funzioni ausiliarie di copia e rilascio. Quando il blocco viene copiato, la prima trasferisce i valori catturati la cui durata è gestita tramite ritenzione o con un altro meccanismo. La seconda rilascia tale stato quando la copia viene distrutta.

### Queue

Una dispatch queue è un oggetto denominato che fornisce un ordinamento FIFO dei blocks da eseguire.<sup>[[3]](#references)</sup>

I blocks vengono inseriti nelle queue per essere eseguiti, e queste supportano 2 modalità: `DISPATCH_QUEUE_SERIAL` e `DISPATCH_QUEUE_CONCURRENT`. Naturalmente, quella **seriale** **non presenta** problemi di race condition, poiché un block non viene eseguito finché quello precedente non è terminato. Ma **l'altro tipo di queue potrebbe presentarli**.

Queue predefinite:

- `.main-thread`: da `dispatch_get_main_queue()`
- `.libdispatch-manager`: gestore delle queue di GCD
- `.root.libdispatch-manager`: gestore delle queue di GCD
- `.root.maintenance-qos`: task con la priorità più bassa
- `.root.maintenance-qos.overcommit`
- `.root.background-qos`: disponibile come `DISPATCH_QUEUE_PRIORITY_BACKGROUND`
- `.root.background-qos.overcommit`
- `.root.utility-qos`: disponibile come `DISPATCH_QUEUE_PRIORITY_NON_INTERACTIVE`
- `.root.utility-qos.overcommit`
- `.root.default-qos`: disponibile come `DISPATCH_QUEUE_PRIORITY_DEFAULT`
- `.root.background-qos.overcommit`
- `.root.user-initiated-qos`: disponibile come `DISPATCH_QUEUE_PRIORITY_HIGH`
- `.root.background-qos.overcommit`
- `.root.user-interactive-qos`: priorità più alta
- `.root.background-qos.overcommit`

Si noti che sarà il sistema a decidere **quali thread gestiscono quali queue in ogni momento** (più thread possono lavorare sulla stessa queue oppure lo stesso thread può lavorare su queue diverse in determinati momenti)

#### Attributi

Quando si crea una queue con **`dispatch_queue_create`**, il terzo argomento è un `dispatch_queue_attr_t`, che di solito è `DISPATCH_QUEUE_SERIAL` (che in realtà è NULL) oppure `DISPATCH_QUEUE_CONCURRENT`, che è un puntatore a una struct `dispatch_queue_attr_t` che consente di controllare alcuni parametri della queue.

### Dispatch objects

libdispatch usa diversi tipi di oggetti, tra cui code e blocchi. Vecchie note di reverse engineering possono descrivere un percorso generico di creazione chiamato `dispatch_object_create`. Il nome aiuta a interpretare l’output di un decompilatore o le note storiche. Gli header attuali di libdispatch non espongono un costruttore generico pubblico con questo nome. Il codice crea gli oggetti tramite l’API specifica per il loro tipo, per esempio `dispatch_queue_create`, `dispatch_group_create`, `dispatch_semaphore_create` o `dispatch_source_create`. Le dispatch source sono documentate nell’API pubblica e implementate nel codice sorgente di libdispatch.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

- `block`
- `data`: blocchi di dati
- `group`: gruppo di blocks
- `io`: richieste I/O asincrone
- `mach`: porte Mach
- `mach_msg`: messaggi Mach
- `pthread_root_queue`: una queue con un pool di thread pthread e non workqueue
- `queue`
- `semaphore`
- `source`: sorgente di eventi

## Objective-C

In Objective-C esistono diverse funzioni per inviare un block da eseguire in parallelo:

- [**dispatch_async**](https://developer.apple.com/documentation/dispatch/1453057-dispatch_async): invia un block per l'esecuzione asincrona su una dispatch queue e restituisce immediatamente il controllo.
- [**dispatch_sync**](https://developer.apple.com/documentation/dispatch/1452870-dispatch_sync): invia un block object per l'esecuzione e restituisce il controllo dopo che il block ha terminato l'esecuzione.
- [**dispatch_once**](https://developer.apple.com/documentation/dispatch/1447169-dispatch_once): esegue un block object una sola volta durante il ciclo di vita di un'applicazione.
- [**dispatch_async_and_wait**](https://developer.apple.com/documentation/dispatch/3191901-dispatch_async_and_wait): invia un work item per l'esecuzione e restituisce il controllo solo dopo che questo ha terminato l'esecuzione. A differenza di [**`dispatch_sync`**](https://developer.apple.com/documentation/dispatch/1452870-dispatch_sync), questa funzione rispetta tutti gli attributi della queue quando esegue il block.

Queste funzioni richiedono i seguenti parametri: [**`dispatch_queue_t`**](https://developer.apple.com/documentation/dispatch/dispatch_queue_t) **`queue,`** [**`dispatch_block_t`**](https://developer.apple.com/documentation/dispatch/dispatch_block_t) **`block`**

Questa è la **struct di un Block**:

```c
struct Block {
   void *isa; // NSConcreteStackBlock,...
   int flags;
   int reserved;
   void *invoke;
   struct BlockDescriptor *descriptor;
   // captured variables go here
};
```
Ed ecco un esempio di utilizzo del **parallelismo** con **`dispatch_async`**:

```objectivec
#import <Foundation/Foundation.h>

// Define a block
void (^backgroundTask)(void) = ^{
    // Code to be executed in the background
    for (int i = 0; i < 10; i++) {
        NSLog(@"Background task %d", i);
        sleep(1);  // Simulate a long-running task
    }
};

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Create a dispatch queue
        dispatch_queue_t backgroundQueue = dispatch_queue_create("com.example.backgroundQueue", NULL);

        // Submit the block to the queue for asynchronous execution
        dispatch_async(backgroundQueue, backgroundTask);

        // Continue with other work on the main queue or thread
        for (int i = 0; i < 10; i++) {
            NSLog(@"Main task %d", i);
            sleep(1);  // Simulate a long-running task
        }
    }
    return 0;
}
```

## Swift

**`libswiftDispatch`** è una libreria che fornisce **Swift bindings** per il framework Grand Central Dispatch (GCD), originariamente scritto in C.\
La libreria **`libswiftDispatch`** racchiude le API GCD in C in un'interfaccia più adatta a Swift, rendendo più semplice e intuitivo per gli sviluppatori Swift lavorare con GCD.

- **`DispatchQueue.global().sync{ ... }`**
- **`DispatchQueue.global().async{ ... }`**
- **`let onceToken = DispatchOnce(); onceToken.perform { ... }`**
- **`async await`**
  - **`var (data, response) = await URLSession.shared.data(from: URL(string: "https://api.example.com/getData"))`**

**Esempio di codice**:

```swift
import Foundation

// Define a closure (the Swift equivalent of a block)
let backgroundTask: () -> Void = {
    for i in 0..<10 {
        print("Background task \(i)")
        sleep(1)  // Simulate a long-running task
    }
}

// Entry point
autoreleasepool {
    // Create a dispatch queue
    let backgroundQueue = DispatchQueue(label: "com.example.backgroundQueue")

    // Submit the closure to the queue for asynchronous execution
    backgroundQueue.async(execute: backgroundTask)

    // Continue with other work on the main queue
    for i in 0..<10 {
        print("Main task \(i)")
        sleep(1)  // Simulate a long-running task
    }
}
```

## Frida

Il seguente script Frida può essere utilizzato per **eseguire l’hook di diverse funzioni `dispatch`** ed estrarre il nome della coda, il backtrace e il blocco: [**https://github.com/seemoo-lab/frida-scripts/blob/main/scripts/libdispatch.js**](https://github.com/seemoo-lab/frida-scripts/blob/main/scripts/libdispatch.js).

```bash
frida -U <prog_name> -l libdispatch.js

dispatch_sync
Calling queue: com.apple.UIKit._UIReusePool.reuseSetAccess
Callback function: 0x19e3a6488 UIKitCore!__26-[_UIReusePool addObject:]_block_invoke
Backtrace:
0x19e3a6460 UIKitCore!-[_UIReusePool addObject:]
0x19e3a5db8 UIKitCore!-[UIGraphicsRenderer _enqueueContextForReuse:]
0x19e3a57fc UIKitCore!+[UIGraphicsRenderer _destroyCGContext:withRenderer:]
[...]
```

## Ghidra

Attualmente Ghidra non comprende né la struttura ObjectiveC **`dispatch_block_t`**, né quella **`swift_dispatch_block`**.

Quindi, se vuoi che le comprenda, puoi semplicemente **dichiararle**:

<figure><img src="../../images/image (1160).png" alt="" width="563"><figcaption></figcaption></figure>

<figure><img src="../../images/image (1162).png" alt="" width="563"><figcaption></figcaption></figure>

<figure><img src="../../images/image (1163).png" alt="" width="563"><figcaption></figcaption></figure>

Poi, trova un punto nel codice in cui vengono **utilizzate**:

> [!TIP]
> Prendi nota di tutti i riferimenti a "block" per capire come potresti determinare che la struct viene utilizzata.

<figure><img src="../../images/image (1164).png" alt="" width="563"><figcaption></figcaption></figure>

Fai clic con il tasto destro sulla variabile -> Retype Variable e seleziona, in questo caso, **`swift_dispatch_block`**:

<figure><img src="../../images/image (1165).png" alt="" width="563"><figcaption></figcaption></figure>

Ghidra riscriverà automaticamente tutto:

<figure><img src="../../images/image (1166).png" alt="" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [libdispatch — `src/queue.c` (implementazione di queue/thread-pool)](https://github.com/apple-oss-distributions/libdispatch/blob/main/src/queue.c)
- [2] [libdispatch — `src/source.c` (dispatch sources)](https://github.com/apple-oss-distributions/libdispatch/blob/main/src/source.c)
- [3] [libdispatch — `dispatch/queue.h` (API pubblica di queue)](https://github.com/apple-oss-distributions/libdispatch/blob/main/dispatch/queue.h)
- [4] [Apple Developer — Dispatch](https://developer.apple.com/documentation/dispatch)

{{#include ../../banners/hacktricks-training.md}}
