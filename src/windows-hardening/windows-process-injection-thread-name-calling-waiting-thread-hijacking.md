# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Iniezione di processi Windows tramite nomi dei thread e thread in attesa

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) trasferisce byte in un processo in esecuzione senza `WriteProcessMemory`; Waiting Thread Hijacking (WTH) li esegue su un thread esistente senza `SetThreadContext` né creare un thread remoto.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Si tratta di **primitive di iniezione nei processi, non di vulnerabilità di escalation dei privilegi**: l’iniettore deve comunque avere accesso al processo e al thread di destinazione. Le API per le descrizioni dei thread richiedono Windows 10 versione 1607 o successiva.<sup>[[1]](#references)[[3]](#references)</sup> Vedi [Elusione degli antivirus (AV)](av-bypass.md) per altri approcci di iniezione ed evasione.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: copia del payload nel processo di destinazione

`NtSetInformationThread(ThreadNameInformation)` copia una `UNICODE_STRING` fornita nell’archivio del nome del thread. La chiamata a `GetThreadDescription` **all’interno del processo di destinazione** crea quindi una copia del nome nell’heap in modalità utente. In questo modo il trasferimento del payload è separato dalla copia finale in memoria: l’iniettore può leggere il **puntatore** restituito dall’heap, mentre un APC che esegue `RtlMoveMemory` nel processo di destinazione copia i byte nella destinazione.<sup>[[1]](#references)</sup> La tecnica originale supporta anche APC utente speciali; l’implementazione di WhisperHijack usa invece il normale `NtQueueApcThread` su un thread in attesa.<sup>[[1]](#references)[[3]](#references)</sup>

Per ogni blocco di massimo `0xFFFE` byte, la PoC segue questo ordine. Un evento auto-reset duplicato segnala il completamento solo dopo che il processo di destinazione ha riempito lo slot temporaneo; l’iniettore attende quel segnale prima di leggere il puntatore. L’evento conferma l’APC del puntatore all’heap, non la successiva APC di copia. Dopo aver accodato la copia, la PoC segnala lo stesso thread e si affida all’ordine delle APC anziché a un secondo segnale di completamento.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

L’indirizzo temporaneo deve essere scrivibile nel processo di destinazione e noto all’iniettore senza che debba prima scriverlo. La PoC originale usa `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack offre anche `PEB.PostProcessInitRoutine` e usa per impostazione predefinita `TEB.TlsSlots[63]` (individuato tramite `NtQueryInformationThread(ThreadBasicInformation)`). Non è **garantito che lo slot TLS sia inutilizzato** in ogni processo di destinazione; sovrascrivere uno slot attivo può compromettere il thread. Abilita esattamente un’opzione in `Main.c`. I controlli in fase di compilazione rifiutano selezioni PEB/TEB mancanti o in conflitto.<sup>[[4]](#references)</sup>

Una normale chiamata a `RtlInitUnicodeString` si fermerebbe davanti a un null wide incorporato. Per trasportare dati binari, inizializza la lunghezza di `UNICODE_STRING` usando un buffer di padding non nullo della stessa dimensione, sostituisci i byte di `Buffer` con il blocco effettivo, quindi passalo a `NtSetInformationThread`. Questo trasferimento basato sulla lunghezza è diverso dal passare lo shellcode direttamente a `SetThreadDescription` come stringa terminata.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: ritorno da un’attesa di coda

Enumera i thread con `NtQuerySystemInformation(SystemProcessInformation)` e cerca `ThreadState == Waiting` insieme a `WaitReason == WrQueue`. Un thread bloccato in un wrapper di chiamata di sistema come `NtWaitForWorkViaWorkerFactory` ha l’indirizzo di ritorno del chiamante salvato in `[Rsp]`. Sostituendo quello slot dello stack si reindirizza il `ret` del wrapper a uno stub senza modificare `Rip` tramite `SetThreadContext`. Lo stub deve salvare flag e registri, eseguire una **call** a un payload che restituisce il controllo, ripristinare lo stato e poi saltare all’indirizzo di ritorno originale salvato.<sup>[[2]](#references)[[3]](#references)</sup>

Nel PoC x64, lo stub contiene uno slot di 8 byte per il ritorno salvato in `+0x00`, le istruzioni in `+0x08` e il payload in `+0x45`. Lo slot dello stack riceve `allocation_base + 0x08`, non l’indirizzo dello slot dati. `WrQueue` da solo **non è una prova** di un’attesa della worker factory: la ricerca originale identifica anche `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` come percorso di attesa in coda. Prima di affidarsi a questa disposizione, verificare lo stack effettivo di attesa/chiamata e che `[Rsp]` sia lo slot di ritorno previsto.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Combinare TNC e WTH senza scritture tra processi

WhisperHijack dimostra il flusso di lavoro combinato su un processo nativo x64 esistente. Il suo Writer seleziona un processo/thread candidato, mentre un processo figlio Flipper eredita gli handle necessari per il passaggio finale. L’handle del processo richiede `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **non** `PROCESS_VM_WRITE`; tuttavia, il PoC attuale apre il thread con `THREAD_ALL_ACCESS`. Restano applicabili i controlli di accesso e le mitigazioni del processo.<sup>[[3]](#references)[[4]](#references)</sup>

Il PoC combinato usa la sequenza seguente; gli APC di copia della memoria vengono eseguiti nel processo di destinazione, anziché tramite un handle con diritti di scrittura remota.<sup>[[4]](#references)</sup>

1. Riservare nel processo di destinazione blocchi liberi allineati a 64 KB, quindi eseguire il commit delle relative pagine da 4 KB come `PAGE_READWRITE`. Il PoC sonda indirizzi candidati fissi con `NtQueryVirtualMemory`; questi indirizzi sono scelte implementative, non un requisito di TNC o WTH.
2. Assemblare `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, dove il puntatore finale è `allocation_base + 0x08`. Consegnare questo buffer con il ciclo di chunk TNC.
3. Nel Flipper, ottenere `Rsp` del thread in attesa con `NtGetContextThread(CONTEXT_CONTROL)`. Accodare un APC `RtlMoveMemory` eseguito nel processo di destinazione per copiare il valore originale di 8 byte in `[Rsp]` nello slot dati dello stub.
4. Rendere eseguibile la regione predisposta con `NtProtectVirtualMemory`. Questo PoC sceglie `PAGE_EXECUTE_READWRITE` perché il payload polimorfico si decodifica autonomamente; WTH di per sé non richiede un payload automodificante.
5. Accodare un altro APC `RtlMoveMemory` eseguito nel processo di destinazione per copiare il **puntatore finale predisposto** in `[Rsp]`, quindi chiamare `NtAlertThread`. L’ordine FIFO degli APC salva il ritorno originale prima di sostituirlo; il ritorno del wrapper entra nello stub e, dopo che il payload restituisce il controllo, riprende l’esecuzione del chiamante originale.

L’assenza di `NtWriteVirtualMemory` **non** significa che non vi siano scritture nel processo di destinazione: `GetThreadDescription` e `RtlMoveMemory` le eseguono all’interno del processo di destinazione.<sup>[[1]](#references)[[3]](#references)</sup> Anche la consegna dei normali APC utente dipende dal fatto che il thread selezionato elabori la propria coda APC; uno snapshot di `WrQueue` e un alert non garantiscono in generale un’esecuzione immediata.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> L’esempio evita la creazione di thread remoti, la sospensione e la sostituzione diretta del contesto, ma resta osservabile tramite i suoi APC e la transizione delle protezioni.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Check Point Research – Chiamata tramite nome del thread](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – Dirottamento di un thread in attesa](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – PoC e README di WhisperHijack](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – implementazione di WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
