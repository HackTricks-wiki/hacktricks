# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Attacco a xpc_connection_get_audit_token su macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

**Per ulteriori informazioni, consulta il post originale:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Ecco un riepilogo:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Informazioni di base sui messaggi Mach

Se non sai cosa sono i messaggi Mach, inizia consultando questa pagina:


{{#ref}}
../../
{{#endref}}

Per ora, ricorda che ([definizione da qui](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
I messaggi Mach vengono inviati tramite una _porta Mach_, ovvero un canale di comunicazione **con un singolo ricevente e più mittenti** , integrato nel kernel Mach. **Più processi possono inviare messaggi** a una porta Mach, ma in qualsiasi momento **solo un singolo processo può leggerli**. Come i descrittori di file e i socket, le porte Mach vengono allocate e gestite dal kernel; i processi vedono solo un numero intero, che possono usare per indicare al kernel quale delle proprie porte Mach vogliono utilizzare.

## <span class="translation-source-anchor" id="xpc-connection"></span>Connessione XPC

Se non sai come viene stabilita una connessione XPC, consulta:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Riepilogo della vulnerabilità

È importante sapere che **l'astrazione XPC prevede una connessione uno-a-uno**, ma si basa su una tecnologia che **può avere più mittenti, quindi:**

- Le porte Mach hanno un solo ricevente e **più mittenti**.
- Il token di audit di una connessione XPC è il token di audit **copiato dal messaggio ricevuto più di recente**.
- Ottenere il **token di audit** di una connessione XPC è fondamentale per molti **controlli di sicurezza**.<sup>[[1]](#references)</sup>

Anche se la situazione precedente sembra promettente, ci sono alcuni scenari in cui questo non causerà problemi ([da qui](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- I token di audit vengono spesso usati per un controllo di autorizzazione che determina se accettare una connessione. Poiché ciò avviene tramite un messaggio inviato alla porta del servizio, **non è ancora stata stabilita alcuna connessione**. Gli altri messaggi inviati a questa porta verranno semplicemente gestiti come ulteriori richieste di connessione. Pertanto, **i controlli eseguiti prima di accettare una connessione non sono vulnerabili** (ciò significa anche che all'interno di `-listener:shouldAcceptNewConnection:` il token di audit è sicuro). Stiamo quindi **cercando connessioni XPC che verificano azioni specifiche**.
- I gestori degli eventi XPC vengono eseguiti in modo sincrono. Ciò significa che il gestore degli eventi per un messaggio deve terminare prima di essere chiamato per il successivo, anche nelle code di dispatch concorrenti. Pertanto, all'interno di un **gestore di eventi XPC il token di audit non può essere sovrascritto** da altri messaggi normali (non di risposta!).<sup>[[1]](#references)</sup>

Due diversi metodi con cui questo potrebbe essere sfruttato:

1. Variant1:
   - **L'exploit** si **connette** al servizio **A** e al servizio **B**
     - Il servizio **B** può chiamare una **funzionalità privilegiata** nel servizio A che l’utente non può chiamare
   - Il servizio **A** chiama **`xpc_connection_get_audit_token`** mentre _**non**_ si trova all’interno del **gestore degli eventi** per una connessione in un **`dispatch_async`**.
     - Quindi un **messaggio diverso** potrebbe **sovrascrivere l’Audit Token** , perché viene inviato in modo asincrono al di fuori del gestore degli eventi.
   - L’exploit passa al **servizio B il diritto SEND per il servizio A**.
     - Quindi il servizio **B** sarà effettivamente quello che **invia** i **messaggi** al servizio **A**.
   - L’**exploit** tenta di **richiamare** l’**azione privilegiata.** In un servizio RC, **A** **verifica** l’autorizzazione per questa **azione** mentre il **servizio B ha sovrascritto l’Audit Token** (dando all’exploit l’accesso per richiamare l’azione privilegiata).
2. Variante 2:
   - Il servizio **B** può chiamare una **funzionalità privilegiata** nel servizio A che l’utente non può chiamare
   - L’exploit si connette al **servizio A** , che **invia** all’exploit un **messaggio in attesa di risposta** su una specifica **porta** di **replay**.
   - L’exploit invia al **servizio** B un messaggio contenente **quella porta di risposta**.
   - Quando il servizio **B risponde**, **invia il messaggio al servizio A**, **mentre** l’**exploit** invia un altro **messaggio al servizio A** tentando di **raggiungere una funzionalità privilegiata** e aspettandosi che la risposta del servizio B sovrascriva l’Audit Token nel momento giusto (Race Condition).

## Variante 1: chiamata a xpc_connection_get_audit_token al di fuori di un gestore degli eventi <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Due servizi mach, **`A`** e **`B`** , a cui possiamo connetterci entrambi (in base al profilo sandbox e ai controlli di autorizzazione eseguiti prima di accettare la connessione).
- _**A**_ deve eseguire un **controllo di autorizzazione** per un’azione specifica che **`B`** può superare (ma la nostra app no).
  - Ad esempio, se B dispone di alcuni **entitlement** o è in esecuzione come **root**, potrebbe essere autorizzato a chiedere ad A di eseguire un’azione privilegiata.
- Per questo controllo di autorizzazione, **`A`** ottiene il token di audit in modo asincrono, ad esempio chiamando `xpc_connection_get_audit_token` da **`dispatch_async`**.

> [!CAUTION]
> In questo caso, un aggressore potrebbe innescare una **Race Condition** e creare un **exploit** che **chiede ad A di eseguire un’azione** più volte, facendo contemporaneamente in modo che **B invii messaggi a `A`**. Quando la RC ha **successo**, il **token di audit** di **B** verrà copiato in memoria **mentre** A **gestisce** la richiesta del nostro **exploit** , dandogli **accesso all’azione privilegiata che solo B potrebbe richiedere**.

È successo con **`A`** come `smd` e **`B`** come `diagnosticd`. La funzione [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) di smb può essere usata per installare un nuovo strumento helper privilegiato (come **root**). Se un **processo in esecuzione come root contatta** **smd**, non verranno eseguiti altri controlli.

Pertanto, il servizio **B** è **`diagnosticd`** perché viene eseguito come **root** e può essere usato per **monitorare** un processo, quindi, una volta avviato il monitoraggio, **invierà più messaggi al secondo.**

Per eseguire l'attacco:

1. Avvia una **connessione** al servizio denominato `smd` usando il protocollo XPC standard.
2. Crea una seconda **connessione** a `diagnosticd`. Contrariamente alla procedura normale, invece di creare e inviare due nuove porte Mach, il diritto di invio della porta client viene sostituito con un duplicato del **diritto di invio** associato alla connessione `smd`.
3. Di conseguenza, i messaggi XPC possono essere recapitati a `diagnosticd`, ma le risposte di `diagnosticd` vengono reindirizzate a `smd`. Per `smd`, sembra che i messaggi sia dell'utente sia di `diagnosticd` provengano dalla stessa connessione.

![Immagine che illustra il processo di exploit](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Il passaggio successivo consiste nell'istruire `diagnosticd` ad avviare il monitoraggio di un processo scelto (potenzialmente quello dell'utente stesso). Contemporaneamente, viene inviato a `smd` un flusso massiccio di messaggi 1004 di routine. L'obiettivo è installare uno strumento con privilegi elevati.
5. Questa azione innesca una race condition nella funzione `handle_bless`. La tempistica è fondamentale: la chiamata alla funzione `xpc_connection_get_pid` deve restituire il PID del processo dell'utente (poiché lo strumento privilegiato si trova nel bundle dell'app dell'utente). Tuttavia, la funzione `xpc_connection_get_audit_token`, in particolare all'interno della subroutine `connection_is_authorized`, deve fare riferimento al token di audit appartenente a `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variante 2: inoltro delle risposte

In un ambiente XPC (comunicazione tra processi), sebbene i gestori degli eventi non vengano eseguiti contemporaneamente, la gestione dei messaggi di risposta presenta un comportamento particolare. In particolare, esistono due metodi distinti per inviare messaggi che prevedono una risposta:

1. **`xpc_connection_send_message_with_reply`**: in questo caso, il messaggio XPC viene ricevuto ed elaborato su una coda designata.
2. **`xpc_connection_send_message_with_reply_sync`**: al contrario, con questo metodo il messaggio XPC viene ricevuto ed elaborato sulla coda di dispatch corrente.

Questa distinzione è cruciale perché rende possibile che **i pacchetti di risposta vengano analizzati contemporaneamente all'esecuzione di un gestore di eventi XPC**. È importante notare che, sebbene `_xpc_connection_set_creds` implementi un blocco per proteggere dalla sovrascrittura parziale del token di audit, questa protezione non viene estesa all'intero oggetto connessione. Di conseguenza, si crea una vulnerabilità per cui il token di audit può essere sostituito nell'intervallo tra l'analisi di un pacchetto e l'esecuzione del relativo gestore di eventi.

Per sfruttare questa vulnerabilità, è necessaria la seguente configurazione:

- Due servizi Mach, denominati **`A`** e **`B`**, entrambi in grado di stabilire una connessione.
- Il servizio **`A`** deve includere un controllo di autorizzazione per un'azione specifica che solo **`B`** può eseguire (l'applicazione dell'utente non può).
- Il servizio **`A`** deve inviare un messaggio in attesa di una risposta.
- L’utente può inviare un messaggio a **`B`** , che risponderà.

Il processo di sfruttamento prevede i seguenti passaggi:

1. Attendere che il servizio **`A`** invii un messaggio che si aspetta una risposta.
2. Invece di rispondere direttamente a **`A`**, la porta di risposta viene dirottata e usata per inviare un messaggio al servizio **`B`**.
3. Successivamente viene inviato un messaggio che comporta l’azione vietata, con l’aspettativa che venga elaborato in concorrenza con la risposta di **`B`**.<sup>[[1]](#references)</sup>

Di seguito è riportata una rappresentazione visiva dello scenario di attacco descritto:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Problemi di individuazione

- **Difficoltà nell’individuare le istanze**: è stato difficile cercare le istanze d’uso di `xpc_connection_get_audit_token`, sia staticamente sia dinamicamente.
- **Metodologia**: è stato usato Frida per agganciare la funzione `xpc_connection_get_audit_token` e filtrare le chiamate che non provenivano dai gestori di eventi. Tuttavia, questo metodo era limitato al processo agganciato e richiedeva un utilizzo attivo.
- **Strumenti di analisi**: strumenti come IDA/Ghidra sono stati usati per esaminare i servizi mach raggiungibili, ma il processo richiedeva molto tempo ed era complicato dalle chiamate che coinvolgevano la cache condivisa dyld.
- **Limiti degli script**: i tentativi di creare script per analizzare le chiamate a `xpc_connection_get_audit_token` dai blocchi `dispatch_async` sono stati ostacolati dalla complessità dell’analisi dei blocchi e dalle interazioni con la cache condivisa dyld.<sup>[[1]](#references)</sup>

## La correzione <a href="#the-fix" id="the-fix"></a>

- **Problemi segnalati**: è stata inviata ad Apple una segnalazione dettagliata sui problemi generali e specifici riscontrati in `smd`.
- **La risposta di Apple**: Apple ha risolto il problema in `smd` sostituendo `xpc_connection_get_audit_token` con `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Natura della correzione**: la funzione `xpc_dictionary_get_audit_token` è considerata sicura perché recupera il token di audit direttamente dal messaggio mach associato al messaggio XPC ricevuto. Tuttavia, non fa parte dell’API pubblica, proprio come `xpc_connection_get_audit_token`.
- **Assenza di una correzione più ampia**: non è chiaro perché Apple non abbia implementato una correzione più completa, ad esempio scartando i messaggi che non corrispondono al token di audit salvato per la connessione. Un fattore potrebbe essere la possibilità che il token di audit cambi legittimamente in determinate situazioni (ad es. con l’uso di `setuid`).
- **Stato attuale**: il problema persiste in iOS 17 e macOS 14, rendendo difficile individuarlo e comprenderlo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Individuare nella pratica i percorsi di codice vulnerabili (2024–2025)

Quando si verificano i servizi XPC per questa classe di bug, concentrarsi sull’autorizzazione eseguita al di fuori del gestore di eventi del messaggio o in concorrenza con l’elaborazione della risposta.

Indicazioni per l’analisi statica:
- Cercare le chiamate a `xpc_connection_get_audit_token` raggiungibili da blocchi accodati tramite `dispatch_async`/`dispatch_after` o altre code di lavoro eseguite al di fuori del gestore del messaggio.
- Cercare funzioni di autorizzazione che combinano lo stato per connessione e quello per messaggio (ad es. recuperano il PID con `xpc_connection_get_pid`, ma il token di audit con `xpc_connection_get_audit_token`).
- Nel codice NSXPC, verificare che i controlli siano eseguiti in `-listener:shouldAcceptNewConnection:` oppure, per i controlli a livello di singolo messaggio, che l’implementazione usi un token di audit specifico del messaggio (ad es. il dizionario del messaggio tramite `xpc_dictionary_get_audit_token` nel codice di livello inferiore).

Suggerimenti per l’analisi dinamica:
- Hookea `xpc_connection_get_audit_token` e segnala le chiamate in cui lo stack utente non include il percorso di consegna degli eventi (ad es., `_xpc_connection_mach_event`). Esempio di hook Frida:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- Su macOS, strumentare binari protetti/Apple potrebbe richiedere la disattivazione di SIP o un ambiente di sviluppo; è preferibile eseguire test sulle proprie build o sui servizi in userland.
- Per le race condition nell’inoltro delle risposte (variante 2), monitora l’analisi simultanea dei pacchetti di risposta variando i tempi di `xpc_connection_send_message_with_reply` rispetto alle richieste normali e verificando se è possibile influenzare il token di audit effettivo usato durante l’autorizzazione.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Primitive di sfruttamento probabilmente necessarie

- Configurazione multi-sender (variante 1): crea connessioni ad A e B; duplica il send right della porta client di A e usalo come porta client di B, in modo che le risposte di B vengano consegnate ad A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Dirottamento della risposta (variante 2): intercetta il send-once right dalla richiesta in sospeso di A (porta di risposta), quindi invia un messaggio appositamente creato a B usando quella porta di risposta, così che la risposta di B arrivi ad A mentre la tua richiesta privilegiata viene analizzata.

Queste tecniche richiedono la creazione di messaggi mach a basso livello per i formati di bootstrap e dei messaggi XPC; consulta le pagine introduttive su mach/XPC in questa sezione per i layout dei pacchetti e i flag esatti.

## <span class="translation-source-anchor" id="useful-tooling"></span>Strumenti utili

- Intercettazione/ispezione dinamica di XPC: gxpc (sniffer XPC open source) può aiutare a enumerare le connessioni e osservare il traffico per convalidare le configurazioni multi-sender e i tempi. Esempio: `gxpc -p <PID> --whitelist <service-name>`.
- Interposizione classica di dyld per libxpc: applica l’interposizione a `xpc_connection_send_message*` e `xpc_connection_get_audit_token` per registrare i siti di chiamata e gli stack durante i test black-box.



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Settore 7 – Non parlare tutti insieme!Elevare i privilegi su macOS tramite lo spoofing del token di audit](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Informazioni sui contenuti di sicurezza di macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

