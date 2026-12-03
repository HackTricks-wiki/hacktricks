# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Iniezione di thread in macOS tramite porta task

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Codice

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Dirottamento di un thread

Inizialmente, la funzione `task_threads()` viene invocata sulla porta task per ottenere un elenco di thread dal task remoto. Si seleziona un thread da dirottare. Questo approccio si discosta dai metodi convenzionali di iniezione del codice, poiché la creazione di un nuovo thread remoto è vietata dalla mitigazione che blocca `thread_create_running()`.<sup>[[1]](#references)</sup>

Per controllare il thread, viene chiamata `thread_suspend()`, interrompendone l'esecuzione.<sup>[[1]](#references)</sup>

Le uniche operazioni consentite sul thread remoto consistono nel **fermarlo** e **riavviarlo** , nonché nel **recuperare**/**modificare** i valori dei suoi registri. Le chiamate a funzioni remote vengono avviate impostando i registri da `x0` a `x7` con gli **argomenti**, configurando `pc` per puntare alla funzione desiderata e riprendendo il thread. Per evitare che il thread si arresti in modo anomalo al ritorno, è necessario rilevare il ritorno.<sup>[[1]](#references)</sup>

Una strategia consiste nel registrare un **gestore delle eccezioni** per il thread remoto usando `thread_set_exception_ports()` e impostare il registro `lr` su un indirizzo non valido prima della chiamata alla funzione. Ciò provoca un'eccezione al termine dell'esecuzione della funzione, inviando un messaggio alla porta delle eccezioni e consentendo di esaminare lo stato del thread per recuperare il valore restituito. In alternativa, come nell'exploit *triple_fetch* di Ian Beer, `lr` viene impostato per eseguire un ciclo infinito; i registri del thread vengono quindi monitorati continuamente finché `pc` non punta a quell'istruzione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Porte Mach per la comunicazione

La fase successiva consiste nell'instaurare porte Mach per consentire la comunicazione con il thread remoto. Queste porte sono fondamentali per trasferire diritti arbitrari di invio/ricezione tra task.<sup>[[1]](#references)</sup>

Per la comunicazione bidirezionale vengono creati due diritti di ricezione Mach: uno nel task locale e l'altro in quello remoto. Successivamente, un diritto di invio per ciascuna porta viene trasferito al task corrispondente, consentendo lo scambio di messaggi.<sup>[[1]](#references)</sup>

Per quanto riguarda la porta locale, il diritto di ricezione è detenuto dal task locale. La porta viene creata con `mach_port_allocate()`. La difficoltà consiste nel trasferire un diritto di invio per questa porta al task remoto.<sup>[[1]](#references)</sup>

Una strategia consiste nell'usare `thread_set_special_port()` per inserire un diritto di invio alla porta locale in `THREAD_KERNEL_PORT` del thread remoto. Si chiede quindi al thread remoto di chiamare `mach_thread_self()` per recuperare il diritto di invio.<sup>[[1]](#references)</sup>

Per la porta remota, il processo è essenzialmente inverso. Si chiede al thread remoto di creare una porta Mach tramite `mach_reply_port()` (poiché `mach_port_allocate()` non è adatta a causa del suo meccanismo di restituzione). Una volta creata la porta, il thread remoto invoca `mach_port_insert_right()` per stabilire un diritto di invio. Questo diritto viene quindi custodito nel kernel usando `thread_set_special_port()`. Nel task locale, si usa `thread_get_special_port()` sul thread remoto per acquisire un diritto di invio alla porta Mach appena allocata nel task remoto.<sup>[[1]](#references)</sup>

Il completamento di questi passaggi porta all'instaurazione delle porte Mach, ponendo le basi per la comunicazione bidirezionale.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Primitive di base per la lettura/scrittura della memoria

In questa sezione ci si concentra sull'utilizzo della primitiva di esecuzione per creare primitive di base per la lettura/scrittura della memoria. Questi passaggi iniziali sono fondamentali per ottenere un maggiore controllo sul processo remoto, anche se a questo stadio le primitive non saranno utili per molti scopi. Presto verranno aggiornate a versioni più avanzate.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Lettura e scrittura della memoria mediante la primitiva di esecuzione

L’obiettivo è leggere e scrivere la memoria utilizzando funzioni specifiche. Per **leggere la memoria**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Per **scrivere nella memoria**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Queste funzioni corrispondono al seguente assembly:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Individuare le funzioni adatte

Un’analisi delle librerie più comuni ha rivelato candidati adatti a queste operazioni:<sup>[[1]](#references)</sup>

1. **Lettura della memoria — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Scrittura della memoria — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Per eseguire una scrittura a 64 bit a un indirizzo arbitrario:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Una volta definite queste primitive, si può passare alla creazione di memoria condivisa, un importante passo avanti nel controllo del processo remoto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Configurazione della memoria condivisa

L’obiettivo è stabilire una memoria condivisa tra le attività locali e remote, semplificando il trasferimento dei dati e agevolando la chiamata di funzioni con più argomenti. L’approccio sfrutta `libxpc` e il tipo di oggetto `OS_xpc_shmem`, basato sulle voci di memoria Mach.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Panoramica del processo

1. **Allocazione della memoria**
   * Allocare memoria da condividere usando `mach_vm_allocate()`.  
   * Usare `xpc_shmem_create()` per creare un oggetto `OS_xpc_shmem` per la regione allocata.
2. **Creazione della memoria condivisa nel processo remoto**
   * Allocare memoria per l’oggetto `OS_xpc_shmem` nel processo remoto (`remote_malloc`).  
   * Copiare l’oggetto modello locale; occorre ancora correggere il diritto di invio Mach incorporato, all’offset `0x18`.
3. **Correzione della voce di memoria Mach**
   * Inserire un diritto di invio con `thread_set_special_port()` e sovrascrivere il campo `0x18` con il nome della voce remota.
4. **Finalizzazione**
   * Valida l’oggetto remoto e mappalo con una chiamata remota a `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Ottenere il controllo completo

Una volta disponibili l’esecuzione arbitraria e un canale di comunicazione secondario basato sulla memoria condivisa, di fatto si ha il controllo del processo bersaglio:<sup>[[1]](#references)</sup>

* **Lettura/scrittura arbitraria della memoria** — usa `memcpy()` tra le regioni locali e condivise.  
* **Chiamate a funzioni con più di 8 argomenti** — inserisci gli argomenti aggiuntivi nello stack seguendo la convenzione di chiamata arm64.  
* **Trasferimento di porte Mach** — passa i diritti nei messaggi Mach tramite le porte stabilite.  
* **Trasferimento di descrittori di file** — sfrutta i fileport (vedi *triple_fetch*).

Il tutto è racchiuso nella libreria [`threadexec`](https://github.com/bazad/threadexec), per facilitarne il riutilizzo.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Specificità di Apple Silicon (arm64e)

Nei dispositivi Apple Silicon (arm64e), i **codici di autenticazione dei puntatori (PAC)** proteggono tutti gli indirizzi di ritorno e molti puntatori a funzioni. Le tecniche di dirottamento dei thread che *riutilizzano codice esistente* continuano a funzionare perché i valori originali in `lr`/`pc` hanno già firme PAC valide. I problemi sorgono quando si tenta di saltare a memoria controllata dall’attaccante:

1. Alloca memoria eseguibile all’interno del processo bersaglio (`mach_vm_allocate` remoto + `mprotect(PROT_EXEC)`).
2. Copia il payload.
3. Firma il puntatore all’interno del processo *remoto* :

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Imposta `pc = ptr` nello stato del thread dirottato.

In alternativa, rispetta i vincoli PAC concatenando gadget/funzioni esistenti (ROP tradizionale).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Rilevamento e rafforzamento della sicurezza con EndpointSecurity

Il framework **EndpointSecurity (ES)** espone eventi del kernel che consentono ai difensori di osservare o bloccare i tentativi di iniezione nei thread:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – viene generato quando un processo richiede la porta di un altro task (ad es. `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – viene generato ogni volta che viene creato un thread in un task *diverso* .<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (aggiunto in macOS 14 Sonoma) – indica la manipolazione dei registri di un thread esistente.

Client Swift minimale che stampa gli eventi relativi ai thread remoti:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Esecuzione di query con **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Considerazioni sul runtime rafforzato

Distribuire la tua applicazione **senza** l’entitlement `com.apple.security.get-task-allow` impedisce agli utenti malintenzionati non root di ottenere la porta del task. System Integrity Protection (SIP) continua a bloccare l’accesso a molti binari Apple, ma i software di terze parti devono rinunciarvi esplicitamente.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Strumenti pubblici recenti (2023-2025)

| Strumento | Anno | Osservazioni |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | PoC compatta che dimostra il dirottamento di thread compatibile con PAC su Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Helper EndpointSecurity usato da diversi fornitori EDR per rilevare gli eventi `REMOTE_THREAD_CREATE` |

> Leggere il codice sorgente di questi progetti è utile per comprendere le modifiche alle API introdotte in macOS 13/14 e mantenere la compatibilità tra Intel e Apple Silicon.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Aggirare le restrizioni sui binari della piattaforma con task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine - GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Documentazione per sviluppatori Apple](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
