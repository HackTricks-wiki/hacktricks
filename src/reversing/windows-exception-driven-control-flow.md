# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Flusso di controllo basato sulle eccezioni in Windows e anti-debugging

{{#include ../banners/hacktricks-training.md}}

Un programma Windows protetto può usare un'eccezione intenzionale come diramazione: l'istruzione che genera l'errore è solo l'ingresso a un gestore che seleziona l'indirizzo successivo del codice utente. Questo nasconde gli archi alla disassemblazione lineare e sposta il passo successivo nella gestione delle eccezioni.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>La gestione delle eccezioni è importante

Un debugger collegato al processo riceve un'eccezione di **prima opportunità** prima dei gestori dell'applicazione. Se segnala l'evento come non gestito, Windows cerca i gestori del processo; un'eccezione senza gestore viene restituita al debugger come eccezione di **ultima opportunità**. Un debugger che intercetta un evento di breakpoint o di esecuzione passo-passo può quindi modificare l'esecuzione del gestore del programma.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` registra un gestore di eccezioni vettoriali (VEH) a livello di processo all'inizio dell'elenco dei gestori vettoriali. Viene eseguito prima del SEH basato su frame, ma una registrazione successiva con priorità più alta può anteporre un altro gestore. Restituire `EXCEPTION_CONTINUE_SEARCH` lascia l'eccezione agli altri gestori; `EXCEPTION_CONTINUE_EXECUTION` riprende dall'oggetto `CONTEXT` salvato, comprese le eventuali modifiche ai registri apportate dal gestore.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Il SEH classico x86 usa registrazioni collegate allo stack, ispezionabili con `!exchain`. Lo x64 nativo usa voci `RUNTIME_FUNCTION` in `.pdata`, con dati di unwind in `.xdata`, non la catena x86. Non applicare il [workflow di sovrascrittura SEH x86](../binary-exploitation/stack-overflow/windows-seh-overflow.md) a un processo x64 nativo.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Trasformare un errore in un arco del flusso di controllo

Ad esempio, un divisore nullo può generare intenzionalmente `EXCEPTION_INT_DIVIDE_BY_ZERO` anziché indicare un bug. Il gestore deve riconoscere l'eccezione e l'indirizzo dell'errore, quindi impostare `ContextRecord->Rip` (o `Eip` su x86) su una continuazione valida prima di restituire `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Il nucleo del gestore qui sotto presuppone che `fault_site` e `continuation` siano indirizzi noti nello stesso contesto del flusso di controllo. Un'implementazione reale deve preservare lo stack e i registri previsti e non deve riprendere dall'istruzione che ha generato l'errore, altrimenti l'errore si ripresenterà.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Lo stesso meccanismo può intercettare un `INT3`/`__debugbreak()` intenzionale (`EXCEPTION_BREAKPOINT`) e reindirizzare l'esecuzione. **Non** incrementare alla cieca `Rip` per «saltare il breakpoint»: l'indirizzo salvato e la correzione necessaria dipendono dalla trap, dalla codifica dell'istruzione e dal comportamento del debugger. Confronta `ExceptionRecord->ExceptionAddress` con il puntatore all'istruzione salvato e disassembla i byte prima di scegliere la continuazione.<sup>[[8]](#references)</sup> Il [loader Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) è un esempio distinto di breakpoint hardware che modifica lo stato di ritorno di una chiamata di sistema del loader.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Materializzazione delle pagine guidata dagli errori

Un VEH può trasformare un page fault in un **caricatore lazy**, non solo in un salto. Riserva un intervallo di immagine privato lasciando le pagine non confermate, oppure usa pagine mappate con protezione guardia, ove supportato. Prima di eseguire l'immagine, indicizza i punti di rilocazione e le thunk della IAT in base alla pagina di destinazione. In caso di fault all'interno di tale intervallo, il gestore esegue il commit della pagina interessata o la rende scrivibile, copia i byte della sezione, applica le rilocazioni e le importazioni della pagina, imposta la protezione finale e restituisce `EXCEPTION_CONTINUE_EXECUTION`. L'istruzione originale viene ritentata; **non** incrementare `Rip` come in un gestore che salta l'istruzione che ha causato il fault. Le pagine mai toccate non devono necessariamente contenere il payload in memoria.<sup>[[11]](#references)</sup>

In caso di violazione di accesso, `ExceptionRecord->ExceptionAddress` identifica l'**istruzione** che ha causato il fault, mentre `ExceptionInformation[1]` identifica l'indirizzo a cui si è tentato di accedere.<sup>[[10]](#references)</sup> Verifica il codice dell'eccezione, il numero di parametri e l'intervallo degli indirizzi di accesso prima di materializzare una pagina; altrimenti un fault non correlato potrebbe essere scambiato per una richiesta del loader.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` genera `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) al primo accesso e Windows cancella automaticamente il bit di guardia, quindi riattivarlo è un passaggio separato, non un hook continuo.<sup>[[12]](#references)</sup> Mantieni accessibili durante la gestione il VEH e tutti i metadati di cui ha bisogno.<sup>[[11]](#references)</sup> Su x64, i dati di unwinding potrebbero dover essere disponibili prima del primo fault; il loader citato materializza avidamente le pagine prima di richiamare `DllMain` per evitare race condition durante l'inizializzazione.<sup>[[11]](#references)</sup> Svuota la cache delle istruzioni dopo aver scritto il codice e prima di eseguirlo.<sup>[[13]](#references)</sup>

Per ricostruire questo flusso durante il reverse engineering, interrompi l'esecuzione alla prima occasione in caso di violazioni di pagina guardia e violazioni di accesso, quindi esamina il record dell'eccezione, poi passa l'evento al gestore dell'applicazione con `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Usa `!vprot` sull'indirizzo a cui si è tentato di accedere per esaminare la protezione corrente della pagina.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Dopo che il gestore ha materializzato la pagina, esegui un dump dei suoi byte e confrontali con l'immagine del file.<sup>[[11]](#references)</sup> Un comando `!vprot` eseguito dopo il fault non può dimostrare che la pagina fosse protetta da guardia in precedenza, perché lo stato di guardia è monouso.<sup>[[11]](#references)[[12]](#references)</sup> Una volta noto l'intervallo pertinente dell'immagine, restringi i filtri delle eccezioni o i breakpoint del gestore per evitare fault non correlati.<sup>[[16]](#references)</sup> Vedi [Automazione delle eccezioni in WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) per configurare i filtri.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Trap Flag come meccanismo di controllo dipendente dal debugger

Il bit `0x100` in `EFLAGS`/`RFLAGS` è il Trap Flag (TF). Impostandolo, al confine dell'istruzione successiva viene generato `STATUS_SINGLE_STEP` (`0x80000004`). Un ramo VEH o SEH può distinguere un evento di esecuzione passo-passo passato all'applicazione da uno gestito dal debugger, ma si tratta di un'**euristica controllata dai criteri del debugger per la gestione delle eccezioni**, non di una prova affidabile della presenza di un debugger.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Se il gestore vuole eseguire un solo passo, cancella `0x100` in `EFlags` del contesto ripristinato prima di continuare. Inoltre, distingui i passi generati dal TF dagli eventi dei breakpoint hardware verificando l'indirizzo che li ha attivati e lo stato di debug: entrambi possono apparire come `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Per le impostazioni di WinDbg `sxe`, `sxd` e `sxi` relative alle eccezioni di prima e seconda opportunità, vedi [Automazione delle eccezioni in WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Check Point Research - Anti-Debug: eccezioni](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - Gestione delle eccezioni del debugger](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn - AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Gestione delle eccezioni vettoriale](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - Gestione delle eccezioni x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn - !scambio](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Uso di un gestore di eccezioni vettoriale](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Anti-debug: istruzioni assembly](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - Architettura x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Caricamento delle immagini basato sui guasti](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Creazione di pagine di protezione](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Visualizza record di eccezione)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Formazione Microsoft - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - Filtri delle eccezioni sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (Continua con eccezione non gestita)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
