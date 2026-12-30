# <span class="translation-source-anchor" id="windows-kernel-rootkits-and-dkom"></span>Rootkit del kernel Windows e DKOM

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="scope"></span>Ambito

Un impianto post-compromissione può caricare un driver kernel firmato come servizio ed esporre un piano di controllo in modalità utente tramite `IRP_MJ_DEVICE_CONTROL`. La firma del driver dimostra soltanto che Windows accetta l’immagine; non rende sicuri l’autorizzazione IOCTL, le operazioni sulla memoria, i callback o gli hook. Un rootkit analizzato usava tre gestori durante il normale funzionamento, ma esponeva decine di primitive aggiuntive post-sfruttamento: il reverse engineering deve quindi coprire l’intero dispatcher, non soltanto le richieste osservate in una traccia del malware.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="signed-driver-and-ioctl-triage"></span>Analisi iniziale di driver firmati e IOCTL

Parti da `DriverEntry`, registra gli oggetti dispositivo e i collegamenti simbolici DOS, individua la routine `MajorFunction[IRP_MJ_DEVICE_CONTROL]` e mappa ogni confronto/voce di tabella che porta a un gestore. Confronta i nomi aperti dalla modalità utente con quelli effettivamente creati dal driver: in una catena osservata veniva aperto `\\.\msagent`, mentre il driver creava `\Device\ToolTool` e `\DosDevices\ToolTool`. Questa discrepanza può indicare un altro campione/una configurazione diversa, una logica di inizializzazione mancante o un’incoerenza nell’analisi.<sup>[[1]](#references)</sup>

Decodifica ogni codice di controllo prima di ricostruirne la struttura di input.<sup>[[1]](#references)</sup>

```python
def decode_ioctl(code):
    return {
        "device_type": code >> 16,
        "access": (code >> 14) & 3,
        "function": (code >> 2) & 0xfff,
        "method": code & 3,
    }

for code in (0x2220F0, 0x222120, 0x2221E0):
    print(hex(code), decode_ioctl(code))
```

Questi tre codici si decodificano rispettivamente in `FILE_DEVICE_UNKNOWN`, `FILE_ANY_ACCESS` e `METHOD_BUFFERED`. Questo **non** dimostra che un chiamante senza privilegi possa raggiungerli: esamina anche la DACL del dispositivo, la gestione di create/open, i controlli del chiamante per ogni richiesta, le lunghezze dei buffer previste, i puntatori incorporati, la gestione del ciclo di vita dei PID, e se il gestore si fida di un PID o di un flag fornito dal chiamante.<sup>[[1]](#references)</sup>

Quando l’impianto usa solo un sottoinsieme dei comandi, raggruppa i gestori rimanenti per tipo di primitiva, invece di liquidarli come codice morto. Un singolo driver multifunzione ha esposto tutte le seguenti categorie:<sup>[[1]](#references)</sup>

- **Controllo/configurazione:** attivare o disattivare lo stato del rootkit; aggiungere, rimuovere, interrogare o cancellare percorsi, processi e indirizzi C2 protetti.
- **Manipolazione dei processi:** terminare un PID, smappare la relativa immagine, iniettare con `NtCreateThreadEx`, nascondere/ripristinare processi o moduli utente e rimuovere la protezione PPL.
- **Manipolazione del kernel:** scollegare un driver caricato, enumerare/disabilitare/ripristinare i callback di notifica, mappare manualmente un altro driver e scrivere a un indirizzo kernel arbitrario.
- **Manipolazione degli oggetti:** eliminare/decrittografare file e creare o modificare valori del registro.

## <span class="translation-source-anchor" id="manual-kernel-mapping-through-a-vulnerable-signed-driver"></span>Mappatura manuale nel kernel tramite un driver firmato vulnerabile

Un driver firmato dotato di operazioni di lettura/scrittura della memoria kernel può fungere da loader per un’immagine di driver non firmata, senza chiedere a Windows di caricare tale immagine come un driver normale.<sup>[[2]](#references)[[7]](#references)</sup> L’ esempio LocalStranger apre un dispositivo `\\.\WinNotify` già esistente; il suo codice sorgente non dimostra che un utente senza privilegi possa installare, avviare o aprire il driver su un host qualsiasi.<sup>[[2]](#references)[[3]](#references)</sup> Il mapper riceve il percorso di un’immagine, interroga l’indirizzo base del kernel caricato e usa gli IOCTL di lettura/scrittura della memoria virtuale del dispositivo.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup>

Per trasformare tale accesso in lettura/scrittura in una chiamata kernel, il mapper legge un immediato relativo alla base PTE da `MmGetVirtualForPhysical` e attraversa le voci di paging che coprono `NtAddAtom`.<sup>[[5]](#references)[[7]](#references)</sup> Il calcolo della PTE è `PteBase + ((VA >> 9) & 0x7FFFFFFFF8)`; il codice verifica anche la presenza di una PDE di pagina grande.<sup>[[5]](#references)[[7]](#references)</sup> Rende temporaneamente scrivibile la voce che la copre, sostituisce la voce della syscall con un salto alla funzione kernel desiderata, invoca lo stub in modalità utente `NtAddAtom`, quindi ripristina sia i byte originali sia la voce della pagina.<sup>[[6]](#references)</sup>

Il mapper usa quel percorso di chiamata per `ExAllocatePool`, mappa le sezioni PE, gli import e le rilocazioni nell’immagine, la scrive nell’allocazione e chiama il relativo punto di ingresso.<sup>[[7]](#references)[[8]](#references)</sup> Questa implementazione accetta solo immagini PE x64 rilocabili; inoltre, la lettura della base PTE presuppone un layout fisso `MmGetVirtualForPhysical + 34`.<sup>[[5]](#references)[[8]](#references)</sup> Considerala dipendente dalla build, non un bypass KASLR indipendente né una prova che HVCI o PatchGuard consentano la mappatura.<sup>[[5]](#references)[[8]](#references)</sup> Per un uso del kernel R/W limitato ai dati, consulta [Furto del token SYSTEM](arbitrary-kernel-rw-token-theft.md).

## <span class="translation-source-anchor" id="trusted-process-exemptions"></span>Esenzioni per processi attendibili

Un modello di progettazione utile è un IOCTL che registra un PID insieme a un flag **trusted** . La stessa verifica dell’attendibilità viene quindi consultata dai filtri di file, registro, processi e thread: gli strumenti non attendibili ricevono risultati di enumerazione filtrati, diritti di handle ridotti oppure `STATUS_ACCESS_DENIED`, mentre l’impianto può continuare ad aggiornare i propri oggetti nascosti. Consideralo un confine di autorizzazione e verifica come vengono autenticati e sincronizzati gli elementi e come vengono rimossi dopo l’uscita del processo o il riutilizzo del PID.<sup>[[1]](#references)</sup>

I rootkit possono mantenere la persistenza delle policy in valori `REG_MULTI_SZ` e compilare in alberi AVL elenchi di file, directory, chiavi e valori del registro, immagini ignorate, protette e nascoste. Durante l’analisi, traccia ogni lettore e scrittore di questi alberi condivisi: collegano la configurazione del registro, gli IOCTL, i callback e la logica di filtro anche quando i nomi delle funzioni sono stati rimossi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dkom-process-and-module-hiding"></span>Occultamento di processi e moduli tramite DKOM

### `EPROCESS.ActiveProcessLinks`

Gli offset di `ActiveProcessLinks` variano a seconda della build di Windows. Un rootkit compatibile con più versioni può provare gli offset candidati noti, quindi analizzare `EPROCESS` alla ricerca di un `LIST_ENTRY` coerente, i cui vicini puntino nuovamente al candidato. Memorizza l’offset individuato, nasconde un processo ricollegando i campi `Flink`/`Blink` dei suoi vicini e conserva lo stato necessario per reinserire in seguito la voce. Il processo continua a essere eseguito, ma scompare dai programmi di enumerazione che percorrono l’elenco dei processi attivi.<sup>[[1]](#references)</sup>

Questo è **DKOM**, non una terminazione. Per rilevarlo, confronta i risultati basati sull’elenco con prove indipendenti, come scansioni di pool/oggetti, proprietà dei thread, tabelle degli handle, artefatti dello scheduler e ispezioni della memoria del kernel. Un processo visibile a una scansione ma assente dall’elenco canonico è più significativo di ciascuna delle due viste presa singolarmente.<sup>[[1]](#references)</sup>

### `PsLoadedModuleList`

La primitiva equivalente per nascondere moduli individua la voce di destinazione in `PsLoadedModuleList` e modifica i puntatori `Flink`/`Blink` adiacenti. Il driver rimane mappato ed eseguibile, ma le query sui moduli basate sull’elenco non lo riportano. Confronta l’elenco del loader con le mappature eseguibili del kernel, i tag del pool, gli oggetti dispositivo/driver, le chiavi dei servizi, gli indirizzi dei callback e i puntatori di dispatch che ricadono al di fuori di un’immagine elencata.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="callback-based-protection-and-cloaking"></span>Protezione e occultamento basati sui callback

Un rootkit può combinare framework di callback documentati con DKOM e hook:<sup>[[1]](#references)</sup>

- I gestori pre-operazione di `ObRegisterCallbacks` per `PsProcessType` e `PsThreadType` rimuovono i diritti usati per terminazione, accesso alla memoria virtuale, duplicazione o manipolazione dei thread quando un chiamante non attendibile apre una destinazione protetta. Registra l’altitudine del callback e risolvi ogni suo indirizzo nel modulo proprietario.
- `PsSetCreateProcessNotifyRoutineEx` e `PsSetLoadImageNotifyRoutine` mantengono lo stato dei processi protetti, ignorati o nascosti man mano che compaiono processi e immagini; una scansione una tantum dei processi può recuperare gli oggetti esistenti prima della registrazione.
- Un minifiltro del filesystem nega l’accesso ai percorsi configurati. Un’implementazione insolita può creare la propria chiave `Instances`, scegliere dinamicamente un’altitudine e incrementarla, riprovando quando `FltRegisterFilter` segnala una collisione.
- Una routine `CmRegisterCallbackEx` può sopprimere i nomi protetti durante l’enumerazione e negare le operazioni dirette di apertura, rinomina, impostazione o eliminazione, esentando i processi attendibili registrati.

Correlate le registrazioni di `ObRegisterCallbacks`, gli altitude delle callback del registro, l'output di `fltmc filters`, le chiavi di servizio `Instances` e gli indirizzi delle callback. Se gli strumenti normali vengono filtrati, esamina queste strutture da un'immagine di memoria offline o da un altro livello di acquisizione affidabile.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="nsiproxy-result-filtering"></span>Filtraggio dei risultati di Nsiproxy

L'occultamento della rete può prendere di mira `\Driver\Nsiproxy`: ottieni l'oggetto driver con `ObReferenceObjectByName`, salva un puntatore al gestore, sostituiscilo con un wrapper e rimuovi i record IPv4 restituiti che corrispondono a un elenco C2 gestito tramite IOCTL prima che raggiungano la modalità utente. Le applicazioni basate sui dati NSI filtrati potrebbero non mostrare più la connessione, anche se il traffico continua a esistere.<sup>[[1]](#references)</sup>

Confronta le visualizzazioni delle connessioni dell'host con le acquisizioni di pacchetti, la telemetria WFP/ETW e gli oggetti di rete nella memoria del kernel. Esamina anche i puntatori di dispatch/gestore di `Nsiproxy` e verifica che ciascuno punti all'interno del modulo firmato previsto; un puntatore verso una mappatura non elencata può collegare il filtraggio di rete al DKOM di `PsLoadedModuleList`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="investigation-checklist"></span>Elenco di controllo per l'indagine

Il segnale più forte è la discrepanza tra i livelli, non un singolo nome di file o hash. Correlare:<sup>[[1]](#references)</sup>

1. La creazione di servizi del kernel e un driver firmato il cui certificato, editore o percorso non è coerente con il prodotto installato.
2. La creazione di dispositivi, i collegamenti DOS e il traffico IOCTL, inclusi i nomi dei dispositivi in modalità utente e kernel non corrispondenti.
3. Una richiesta di registrazione del PID seguita dall'impossibilità, per altri processi, di aprire, enumerare, modificare o eliminare gli stessi oggetti.
4. Callback di oggetti/registro/processo/immagine, istanze di minifilter e hook i cui indirizzi non appartengono a un driver enumerato normalmente.
5. Differenze tra gli inventari di processi, moduli, callback e rete basati su elenchi e quelli basati su scansioni.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Kaspersky Securelist - HoneyMyte potenzia CoolClient con un rootkit firmato per il kernel di Windows](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [2] [README di LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/README.md)
- [3] [Inizializzazione del driver LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsapi/init.c)
- [4] [Riga di comando del mapper LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/main.cpp)
- [5] [Esportazione del kernel e risoluzione della base PTE di LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/core/utils.cpp)
- [6] [Trampolino per le chiamate al kernel di LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/mapper.h)
- [7] [Allocazione del mapper e chiamata al punto di ingresso di LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/mapper.cpp)
- [8] [Mappatura PE di LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/pe.cpp)
- [9] [Contesto del kernel e delle chiamate di sistema di LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/core/context.cpp)
- [10] [Wrapper IOCTL della memoria virtuale di LocalStranger](https://github.com/nbs32k/LocalStranger/blob/master/lsapi/virtual.c)

{{#include ../../banners/hacktricks-training.md}}
