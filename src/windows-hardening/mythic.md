# <span class="translation-source-anchor" id="mythic"></span>Mitico

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Che cos’è Mythic?

Mythic è un framework open source, modulare e collaborativo di comando e controllo (C2), progettato per il red teaming. Consente agli operatori di gestire e distribuire agenti (payload) su diversi sistemi operativi, tra cui Windows, Linux e macOS. Mythic offre un’interfaccia web per la gestione delle attività multi-operatore, la gestione dei file, la gestione di SOCKS/rpfwd e la generazione di payload.

A differenza dei framework monolitici, il repository di Mythic **non** include tipi di payload o profili C2. Gli agenti, i wrapper e i profili C2 vengono solitamente installati come componenti esterni e possono essere aggiornati indipendentemente dal nucleo di Mythic.

### <span class="translation-source-anchor" id="installation"></span>Installazione

Per installare Mythic, segui le istruzioni nel **[repository di Mythic](https://github.com/its-a-feature/Mythic)** ufficiale. Un comando comune per avviare l’installazione dalla directory di Mythic è:

```bash
sudo make
sudo ./mythic-cli start
```

Se Mythic è già in esecuzione, in genere puoi aggiungere un nuovo agente o profilo con `./mythic-cli install github ...` e poi riavviare Mythic oppure avviare direttamente solo il nuovo componente.

### <span class="translation-source-anchor" id="agents"></span>Agenti

Mythic supporta più agenti, ovvero i **payload che eseguono attività sui sistemi compromessi**. Ogni agente può essere adattato a esigenze specifiche ed essere eseguito su diversi sistemi operativi.

Per impostazione predefinita, Mythic non ha agenti installati. Gli agenti open source della community sono disponibili in [**https://github.com/MythicAgents**](https://github.com/MythicAgents), e la [**matrice delle funzionalità della community**](https://mythicmeta.github.io/overview/agent_matrix.html) è utile per verificare rapidamente i sistemi operativi, i formati dei payload, i wrapper e i profili C2 supportati.<sup>[[1]](#references)</sup>

Per installare un agente da quell’organizzazione, puoi eseguire:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

La forma `sudo -E` è utile quando si installa da un ambiente non root. Puoi aggiungere nuovi agenti con il comando precedente anche se Mythic è già in esecuzione.

### <span class="translation-source-anchor" id="c2-profiles"></span>Profili C2

I profili C2 in Mythic definiscono **come gli agenti comunicano con il server Mythic**. Specificano il protocollo di comunicazione, i metodi di crittografia e altre impostazioni. Puoi creare e gestire i profili C2 tramite l’interfaccia web di Mythic.

Per impostazione predefinita, Mythic viene installato senza profili; tuttavia, è possibile scaricare alcuni profili dal repository [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) eseguendo:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Profili attualmente rilevanti per gli operatori:

- [`http`](https://github.com/MythicC2Profiles/http): traffico GET/POST asincrono di base.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): traffico HTTP più flessibile con più domini di callback, rotazione failover/round robin, intestazioni e parametri di query personalizzati e trasformazioni dei messaggi (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) inserite in cookie, intestazioni, parametri di query o nel corpo.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): modellazione dei messaggi HTTP basata su JSON/TOML, quando il profilo statico `http` è troppo riconoscibile.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Note attuali sulle piattaforme

- Molti agenti e profili pubblici si installano ora con immagini di container remote precompilate.
  Se esegui il fork di un componente o lo modifichi localmente e Mythic continua a usare il comportamento
  precedente, controlla le voci `.env` generate per `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` e `*_USE_VOLUME`; in genere, abilitare
  `*_USE_BUILD_CONTEXT="true"` è ciò che consente a Mythic di ricompilare dal tuo
  contesto Docker locale invece di riutilizzare silenziosamente l'immagine remota.
- Gli script del browser sono una delle funzionalità di Mythic più preziose per migliorare la qualità della vita degli operatori
  : possono trasformare l'output grezzo dei comandi in tabelle, visualizzatori
  di screenshot, link per il download, link di ricerca e pulsanti che avviano attività successive
  direttamente dall'interfaccia. Le versioni attuali di Mythic consentono a ogni operatore di mantenere
  i propri script, attivarli o disattivarli globalmente o per singola attività e ottenere risultati migliori
  quando gli agenti restituiscono JSON strutturato invece di testo semplice. È particolarmente
  utile per i flussi di lavoro ripetitivi con `ls`, `ps`, il triage e il browser di file.<sup>[[4]](#references)[[6]](#references)</sup>
- Le versioni più recenti di Mythic supportano anche le attività interattive e i modelli Push C2
  che riducono la necessità di interrogazioni `sleep 0` durante operazioni intensive in PTY/SOCKS/rpfwd
  . Quando un agente/profilo lo supporta, questo comporta in genere un carico inferiore
  rispetto a martellare il server con check-in continui solo per mantenere utilizzabile un
  canale interattivo.<sup>[[3]](#references)</sup>
- I builder di Mythic dell'era 3.4 tengono maggiormente conto del contesto di quanto suggeriscano
  le guide meno recenti: ora i parametri di compilazione possono essere raggruppati o nascosti in base al sistema operativo selezionato
  o ad altre opzioni di compilazione; i tipi di payload possono dichiarare se supportano
  più profili C2 o più istanze dello stesso C2 in un'unica compilazione, e
  le deviazioni dei parametri C2 consentono a un agente di nascondere i campi che non
  implementa realmente. Questo è importante quando si passa da `http`, `httpx`, `smb`,
  `tcp` e `websocket`, perché l'insieme di opzioni di compilazione valide e sicure non è più un
  modulo statico e uniforme.<sup>[[5]](#references)</sup>
- Se stai creando una coppia personalizzata agente/profilo e non vuoi che Mythic usi il proprio
  formato di messaggio JSON o la crittografia predefinita sulla rete, usa un
  `translation_container`: Mythic rimuove l'UUID e passa il blob cifrato e
  il materiale delle chiavi al translator tramite gRPC, aspettandosi in risposta byte nativi dell'agente
  . È il modo più pulito per supportare protocolli binari, framing personalizzato o
  crittografia lato agente senza riscrivere l'intero server.
- Ricorda che le callback collegate/P2P non si limitano a trasportare le attività. Il flusso 
  `get_tasking` di Mythic può trasportare anche risposte e dati `delegates`, `socks`,
  `rpfwd` e `interactive`. In pratica, una callback di uscita può servire callback interne e canali di pivoting nello stesso ciclo di polling; se gli agenti
  figli effettuano i propri check-in periodici, `get_delegate_tasks=false` impedisce
  al processo padre di consumare per errore i job in coda della callback interna.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Payload wrapper

I payload wrapper consentono di mantenere la stessa logica dell'agente modificando la rappresentazione su disco che viene distribuita o salvata.

- `service_wrapper`: trasforma un altro payload in un eseguibile di servizio Windows, utile quando il percorso di esecuzione richiede un file binario di servizio valido.
- `scarecrow_wrapper`: avvolge shellcode compatibile con il loader ScareCrow per generare output basati su loader, come EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Agente Apollo](https://github.com/MythicAgents/Apollo)

Apollo è un agente Windows scritto in C# con .NET Framework 4.0, progettato per essere utilizzato nelle offerte formative di SpecterOps.<sup>[[2]](#references)</sup>

Installalo con:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Note sulla build e sul profilo attuali

- Apollo al momento può generare payload `WinExe`, `Shellcode`, `Service` e `Source`.
- I profili Apollo più usati sono `http`, `httpx`, `smb`, `tcp` e `websocket`.
- `httpx` è in genere l'opzione più flessibile quando servono rotazione dei domini, supporto proxy, posizionamento personalizzato dei messaggi e trasformazioni dei messaggi, rispetto al vecchio profilo statico `http`.
- Apollo è uno degli agent community più ricchi di funzionalità e attualmente offre integrazioni lato Mythic come script per il browser, viste del browser di file/processi, screenshot, keylogging, SOCKS, rpfwd, Push C2 e routing P2P.
- Apollo supporta payload wrapper come `service_wrapper` e `scarecrow_wrapper`.
- Apollo supporta il caricamento dinamico dei comandi: puoi quindi mantenere leggero il payload iniziale e caricare in seguito comandi aggiuntivi o moduli Forge, invece di compilare tutte le funzionalità post-exploitation nella build iniziale.
- Quando genera output shellcode, il builder attuale di Apollo offre anche opzioni di formato Donut (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) e modalità di bypass Donut (`None`, `Abort on fail`, `Continue on fail`). È utile se l'obiettivo finale è avvolgere nuovamente lo shellcode con `service_wrapper`, `scarecrow_wrapper` o un loader personalizzato.
- `register_file` e `register_assembly` sono le primitive di staging per `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` e `powerpick`. Nelle build Apollo attuali, questi artefatti in staging vengono memorizzati nella cache lato client come blob AES256 protetti da DPAPI.
- I risultati di `ls` e `ps` si integrano particolarmente bene con gli script per il browser e il browser di file/processi di Mythic, accelerando notevolmente il triage degli operatori nelle operazioni collaborative.
- I processi dei job fork-and-run di Apollo ereditano le impostazioni del processo sacrificabile da
  `spawnto_x86` / `spawnto_x64`, ereditano la selezione del processo padre da `ppid` e
  poi usano la primitiva di injection selezionata al momento. In pratica, significa che
  le impostazioni OPSEC per un comando spesso influiscono contemporaneamente su `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` e `spawn`.
- I backend di injection di Apollo attualmente documentati includono `CreateRemoteThread`,
  `QueueUserAPC` (in stile early-bird) e `NtCreateThreadEx` tramite syscall. Usa
  `get_injection_techniques` prima delle attività post-exploitation più rumorose e
  `set_injection_technique` se devi sostituire una primitiva
  incompatibile con il target o con il comando da eseguire.
- `blockdlls` ha effetto solo sui processi sacrificabili creati per i job
  di post-exploitation. Insieme a un target `spawnto_x64` meno sospetto del
  semplice `rundll32.exe` predefinito, è una delle modifiche più semplici da apportare lato Apollo
  prima di eseguire tasking intensivo in assembly/PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Pipeline di build di agent .NET consapevole del rilevamento

Un fork di Apollo progettato per tenere conto del rilevamento va considerato un **problema dell'intero sistema di build**, non un passaggio finale di `obfuscate.exe`. Questo caso di studio integra la [metodologia generale di evasione AV](av-bypass.md) e gli [strumenti di ispezione .NET](../reversing/reversing-tools-basic-methods/README.md): le modifiche agli identificatori wire, ai metadati IL e al packaging delle dipendenze, alla reflection e ai task compilati dinamicamente costituiscono un unico confine di compatibilità.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Mutazione del protocollo consapevole delle regole YARA

Esamina le regole pubbliche per file/memoria prima di modificare il codice. Per esempio, `Multi_Trojan_Mythic_4beb7e17` di Elastic rileva una corrispondenza quando sono presenti almeno **7 di 11** stringhe JSON/azione di Mythic, tra cui `task_id`, `post_response`, `c2_profile`, `get_tasking` e `get_delegate_tasks`. Rinominare un numero sufficiente di campi può eludere quella soglia, ma si tratta di valori del protocollo, non di simboli cosmetici: l'agent e la corrispondente implementazione server/profilo devono essere modificati insieme.<sup>[[7]](#references)[[8]](#references)</sup>

Questo rimuove solo un insieme di funzionalità statiche. La cadenza dei check-in, la struttura dei messaggi, il flusso di task/risposte e la ricostruzione delle stringhe a runtime possono continuare a fungere da indicatori comportamentali o in memoria; di conseguenza, convalida sia l'artefatto compilato sia una callback effettivamente eseguita, anziché considerare una scansione delle stringhe senza rilevamenti come prova di successo.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Unisci prima di applicare le trasformazioni globali

L'incorporamento delle risorse con strumenti come Costura lascia gli assembly ausiliari come risorse compresse. Un offuscatore che analizza solo il modulo esterno quindi non rileva i nomi dei tipi e i metadati al loro interno; offuscare ogni DLL in modo indipendente può invece assegnare nomi incompatibili ai contratti tra assembly. Unisci prima gli output di compilazione a livello IL (ad esempio con [ILRepack](https://github.com/gluck/il-repack)), poi applica un'unica mappa di rinomina al modulo risultante.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Un passaggio personalizzato può usare [dnlib](https://github.com/0xd4d/dnlib) per le trasformazioni di IL/metadati gestiti e [AsmResolver](https://github.com/Washi1337/AsmResolver) per applicare patch a PE/risorse dopo la scrittura. Nel caso di studio, le istruzioni `ldstr` idonee sono diventate chiamate a un decrittatore con token intero, basate su una nuova chiave XOR rotante di 16 byte, mentre simboli e namespace sono stati associati a nomi plausibili in stile aziendale anziché a identificatori brevi e sequenziali. Altri passaggi hanno rimosso attributi selezionati del compilatore/debugger, ripulito i riferimenti all'unione/incorporamento, rinominato le risorse e modificato le informazioni sulla versione. Rigenera nomi, codice morto e materiale di cifratura a ogni build indipendente: modificare il testo cifrato elimina i byte stabili, ma un decrittatore invariato o uno schema di trasformazione riconoscibile costituisce di per sé una firma.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Sincronizza le attività dinamiche con il payload

Apollo può compilare il codice sorgente delle attività lato server, inviare i byte della DLL e caricarli con `Assembly.Load()`. Una volta rinominati i tipi pubblici dell'agente di base, le attività successive compilate usando l'API originale non vengono più risolte. Considera la mappa di rinomina esportata un artefatto ABI specifico del payload:<sup>[[8]](#references)</sup>

1. Associa la mappa e il contesto dei tipi all'identificatore esatto del payload/build.
2. Per ogni build di un'attività, recupera la mappa e riscrivi un albero sorgente temporaneo.
3. Riscrivi solo i riferimenti risolti a namespace, tipi, tipi annidati/generici, campi e proprietà, quindi compila usando l'assembly unito e offuscato.
4. Rifiuta le mappe mancanti o non corrispondenti prima della consegna dell'attività ed esegui un test di inizializzazione dopo la compilazione.

La sostituzione globale indiscriminata non è sicura, perché un identificatore può comparire anche in una stringa, una dichiarazione locale, un accesso a un membro, un tipo del framework o un namespace non correlato. Se si mantiene un riscrittore basato su testo/regex, proteggi esplicitamente questi contesti ed esegui test di regressione ogni volta che cambia lo schema della mappa o un passaggio di rinomina.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Rendi i contratti di reflection indipendenti dal namespace

Il codice di rilevamento che verifica `t.FullName.StartsWith("Tasks.")` rende determinante il namespace e smette di funzionare dopo la rimappatura dei namespace. Usa invece una relazione stabile tra tipi per il rilevamento, mantenendo invariati i nomi delle classi dei comandi se il dispatch usa ancora `t.Name`:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Mantieni una lista esplicita di nomi visibili tramite reflection, campi del serializzatore, punti di ingresso e API tra assembly che non devono essere rinominati. Infine, decompila il risultato con ILSpy/dnSpy, esamina sia la rappresentazione su file sia quella in memoria e prova ogni percorso di comando/caricamento in un laboratorio EDR; una build che si avvia correttamente può comunque contenere attività compromesse dalla rinomina o comportamenti rilevati solo durante l'esecuzione.<sup>[[8]](#references)</sup>

Questo agente dispone di molti comandi, che lo rendono molto simile a Beacon di Cobalt Strike, con alcune funzionalità aggiuntive. Tra questi, supporta:

### <span class="translation-source-anchor" id="common-actions"></span>Azioni comuni

- `cat`: stampa il contenuto di un file
- `cd`: cambia la directory di lavoro corrente
- `cp`: Copia un file da una posizione a un'altra
- `ls`: Elenca i file e le directory nella directory corrente o nel percorso specificato
- `ifconfig`: Recupera gli adattatori e le interfacce di rete
- `netstat`: Recupera informazioni sulle connessioni TCP e UDP
- `pwd`: Stampa la directory di lavoro corrente
- `ps`: Elenca i processi in esecuzione sul sistema bersaglio (con informazioni aggiuntive)
- `jobs`: Elenca tutti i job in esecuzione associati ad attività di lunga durata
- `download`: Scarica un file dal sistema di destinazione sul computer locale
- `upload`: Carica un file dal computer locale al sistema bersaglio
- `reg_query`: Interroga le chiavi e i valori del registro nel sistema bersaglio
- `reg_write_value`: Scrive un nuovo valore in una chiave del registro specificata
- `sleep`: Modifica l'intervallo di sospensione dell'agente, che determina la frequenza con cui comunica con il server Mythic
- E molti altri: usa `help` per visualizzare l'elenco completo dei comandi disponibili.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Escalation dei privilegi

- `getprivs`: Abilita il maggior numero possibile di privilegi nel token del thread corrente
- `getsystem`: Apre un handle a winlogon e ne duplica il token, elevando di fatto i privilegi al livello SYSTEM
- `make_token`: Crea una nuova sessione di accesso e la applica all'agente, consentendo di impersonare un altro utente
- `steal_token`: Sottrae un token primario da un altro processo, consentendo all'agente di impersonare l'utente di quel processo
- `pth`: Attacco Pass-the-Hash, che consente all'agente di autenticarsi come utente usando il suo hash NTLM senza bisogno della password in chiaro
- `mimikatz`: Esegue i comandi di Mimikatz per estrarre credenziali, hash e altre informazioni sensibili dalla memoria o dal database SAM
- `rev2self`: Ripristina il token primario dell'agente, rimuovendo di fatto i privilegi aggiuntivi e tornando al livello originale
- `ppid`: Modifica il processo padre dei job post-exploitation specificando un nuovo ID di processo padre, consentendo un maggiore controllo sul contesto di esecuzione dei job
- `printspoofer`: Esegue i comandi di PrintSpoofer per aggirare le misure di sicurezza dello spooler di stampa, consentendo l'escalation dei privilegi o l'esecuzione di codice
- `dcsync`: Sincronizza le chiavi Kerberos di un utente con la macchina locale, consentendo di decifrare le password offline o di eseguire ulteriori attacchi
- `ticket_cache_add`: Añade un ticket Kerberos a la sesión de inicio de sesión actual o a una especificada, lo que permite reutilizar tickets o suplantar identidades

### <span class="translation-source-anchor" id="process-execution"></span>Esecuzione dei processi

- `assembly_inject`: Permite inyectar un cargador de ensamblados .NET en un proceso remoto
- `blockdlls`: Impide que se carguen DLL sin firma de Microsoft en tareas posteriores a la explotación
- `execute_assembly`: Esegue un assembly .NET nel contesto dell’agente
- `execute_coff`: Ejecuta un archivo COFF en memoria, lo que permite ejecutar código compilado en memoria
- `execute_pe`: Ejecuta un archivo ejecutable no administrado (PE)
- `keylog_inject`: Inietta un keylogger in un altro processo e trasmette le battute alla vista del keylog di Mythic
- `screenshot` / `screenshot_inject`: Acquisisci direttamente il desktop corrente oppure
  iniettando un assembly di acquisizione dello schermo in un processo/sessione di destinazione
- `get_injection_techniques`: Mostra le tecniche di iniezione disponibili e quella attualmente selezionata
- `inline_assembly`: Esegue un assembly .NET in un AppDomain temporaneo, consentendo di eseguire codice temporaneamente senza influire sul processo principale dell’agente
- `register_assembly`: Registra un assembly .NET per eseguirlo in seguito
- `register_file`: Registra un file nella cache dell'agente per usarlo in seguito con `execute_*` o per attività PowerShell
- `run`: Esegue un binario sul sistema di destinazione, utilizzando il PATH di sistema per trovare l'eseguibile
- `set_injection_technique`: Modifica la tecnica di iniezione utilizzata dalle attività post-sfruttamento
- `shinject`: Inyecta código shell en un proceso remoto, lo que permite ejecutar código arbitrario en memoria
- `inject`: Inietta lo shellcode dell'agente in un processo remoto, consentendo l'esecuzione in memoria del codice dell'agente
- `spawn`: Avvia una nuova sessione dell'agente nell'eseguibile specificato, consentendo l'esecuzione di shellcode in un nuovo processo
- `spawnto_x64` e `spawnto_x86`: Cambiano il binario predefinito utilizzato nei task post-sfruttamento con un percorso specificato, invece di usare `rundll32.exe` senza parametri, che genera molto rumore.

### <span class="translation-source-anchor" id="mythic-forge"></span>Forgia mitica

Questo consente di **caricare file COFF/BOF** da Mythic Forge, un repository di payload e strumenti precompilati che possono essere eseguiti sul sistema di destinazione. Con tutti i comandi che è possibile caricare, sarà possibile eseguire azioni comuni eseguendoli come BOF nel processo dell’agente corrente (di solito con una OPSEC migliore rispetto all’avvio di un processo separato).

Empieza a instalarlos con:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Quindi, usa `forge_collections` per visualizzare i moduli COFF/BOF di Mythic Forge, così da poterli selezionare e caricare nella memoria dell’agente per l’esecuzione. Per impostazione predefinita, in Apollo vengono aggiunte le seguenti 2 raccolte:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Dopo aver caricato un modulo, questo apparirà nell’elenco come un altro comando, ad esempio `forge_bof_sa-whoami` o `forge_bof_sa-netuser`.

Per i BOF, ricorda che Forge **non** passa semplicemente una singola stringa di argomenti
 ad Apollo. Mappa i parametri BOF nel formato di array tipizzato di Mythic e poi
 li inoltra al flusso `execute_coff` di Apollo. Se un BOF caricato tramite Forge si comporta
 in modo anomalo, verifica i tipi di argomento BOF previsti e l’entry point, anziché limitarti a controllare
 la riga di comando digitata. Tieni inoltre presente che il loader BOF più recente di Apollo ha modificato
 la gestione degli argomenti rispetto alle build molto più datate dell’era 2.3.1; BOF obsoleti o
 vecchie raccolte potrebbero quindi non funzionare semplicemente perché sono cambiate le aspettative di marshalling.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Esecuzione di PowerShell e script

- `powershell_import`: importa un nuovo script PowerShell (.ps1) nella cache dell’agente per eseguirlo in seguito
- `powershell`: esegue un comando PowerShell nel contesto dell’agente, consentendo scripting e automazione avanzati
- `powerpick`: inietta un assembly loader di PowerShell in un processo sacrificabile ed esegue un comando PowerShell (senza logging di PowerShell).
- `psinject`: esegue PowerShell in un processo specificato, consentendo l’esecuzione mirata di script nel contesto di un altro processo
- `shell`: esegue un comando shell nel contesto dell’agente, in modo simile all’esecuzione di un comando in cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Movimento laterale

- `jump_psexec`: usa la tecnica PsExec per spostarsi lateralmente su un nuovo host, copiandovi prima l’eseguibile dell’agente Apollo (apollo.exe) ed eseguendolo.
- `jump_wmi`: usa la tecnica WMI per spostarsi lateralmente su un nuovo host, copiandovi prima l’eseguibile dell’agente Apollo (apollo.exe) ed eseguendolo.
- `link` e `unlink`: creano e interrompono collegamenti P2P (ad esempio tramite SMB/TCP) tra callback.
- `wmiexecute`: esegue un comando sul sistema locale o su quello remoto specificato tramite WMI, con credenziali facoltative per l’impersonificazione.
- `net_dclist`: recupera l’elenco dei controller di dominio del dominio specificato, utile per individuare potenziali obiettivi per il movimento laterale.
- `net_localgroup`: elenca i gruppi locali del computer specificato; se non viene specificato alcun computer, usa localhost.
- `net_localgroup_member`: recupera i membri di un gruppo locale specificato sul computer locale o remoto, consentendo di enumerare gli utenti appartenenti a gruppi specifici.
- `net_shares`: elenca le condivisioni remote e la relativa accessibilità sul computer specificato, utile per individuare potenziali obiettivi per il movimento laterale.
- `socks`: abilita un proxy compatibile con SOCKS 5 nella rete di destinazione, consentendo di instradare il traffico attraverso l’host compromesso. Compatibile con strumenti come proxychains.
- `rpfwd`: avvia l’ascolto su una porta specificata dell’host di destinazione e inoltra il traffico tramite Mythic a un IP e una porta remoti, consentendo l’accesso remoto ai servizi della rete di destinazione.
- `listpipes`: elenca tutte le named pipe nel sistema locale, utili per il movimento laterale o l’escalation dei privilegi tramite l’interazione con i meccanismi IPC.

Per le primitive di esecuzione WMI di basso livello utilizzate da `jump_wmi` o `wmiexecute`, consulta [WmiExec](lateral-movement/wmiexec.md). Per schemi di pivoting più ampi, consulta [Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Comandi vari
- `help`: mostra informazioni dettagliate su comandi specifici o informazioni generali su tutti i comandi disponibili nell'agente.
- `clear`: contrassegna le attività come «cancellate», impedendo agli agenti di acquisirle. Puoi specificare `all` per cancellare tutte le attività o `task Num` per cancellarne una specifica.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>Agente [Poseidon](https://github.com/MythicAgents/poseidon)

Poseidon è un agente scritto in Go che viene compilato in eseguibili per **Linux e macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Note sulla build e sul profilo attuali

- Le build attuali di Poseidon sono destinate a Linux e macOS su entrambe le architetture `x86_64` e `arm64`.
- I formati di output supportati includono eseguibili nativi e output in formato libreria condivisa, come `dylib` e `so`.
- Poseidon supporta `http`, `websocket`, `tcp` e `dynamichttp`; i builder attuali espongono inoltre impostazioni multi-egress come `egress_order` e soglie di failover.
- I metadati delle funzionalità attuali di Poseidon includono anche script per browser, integrazione con il browser di file e processi, gestione interattiva delle attività, keylogging, screenshot, Push C2, SOCKS, rpfwd e P2P; può quindi fungere da vero nodo pivot Linux/macOS, anziché da semplice shell remota.
- Le opzioni di compilazione come `proxy_bypass` e `garble` meritano attenzione quando servono un comportamento di rete più pulito o un'ulteriore offuscazione del binario Go.
- `pty` è uno dei nuovi comandi più utili per migliorare la qualità d'uso nelle operazioni su Linux/macOS
  : apre una PTY interattiva e può esporre una porta sul lato Mythic
  per un'interazione più completa con il terminale, senza ricorrere al vecchio `sleep 0`
  + espediente per SOCKS.
- La documentazione attuale di Poseidon è particolarmente interessante per le tecniche operative incentrate su macOS
  : `jxa` esegue in memoria JavaScript for Automation,
  `screencapture` acquisisce il desktop dell'utente connesso, `clipboard_monitor` trasmette in streamingle modifiche agli appunti; `execute_library` carica una dylib locale e ne chiama una
  funzione, mentre `libinject` forza un processo remoto a caricare una dylib
  presente su disco.
- Per i processi di lunga durata, ricorda che Poseidon esegue le attività post-sfruttamento
  in goroutine/thread cooperativi, che non possono essere terminati forzatamente. La
  documentazione specifica inoltre esplicitamente che al momento non è presente alcuna
  offuscazione integrata dell'agente; le tecniche operative a livello di build e profilo sono quindi più importanti rispetto agli impianti commerciali fortemente
  offuscati.

Per le tecniche operative specifiche di macOS relative alle operazioni basate su Mythic, all'abuso di JAMF o alle idee di MDM-as-C2, consulta [Red teaming su macOS](../macos-hardening/macos-red-teaming/README.md).

Su Linux o macOS offre alcuni comandi interessanti:

### <span class="translation-source-anchor" id="common-actions-1"></span>Azioni comuni

- `cat`: stampa il contenuto di un file
- `cd`: cambia la directory di lavoro corrente
- `chmod`: modifica i permessi di un file
- `config`: Visualizza la configurazione attuale e le informazioni sull'host
- `cp`: Copia un file da una posizione a un'altra
- `curl`: Esegue una singola richiesta web con intestazioni e metodo facoltativi
- `upload`: Carica un file sul sistema di destinazione
- `download`: Scarica un file dal sistema di destinazione sul computer locale
- E molti altri

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Cerca informazioni sensibili

- `triagedirectory`: Trova file interessanti all'interno di una directory su un host, ad esempio file sensibili o credenziali.
- `getenv`: Recupera tutte le variabili d'ambiente correnti.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Tecniche specifiche per macOS

- `jxa`: Esegue JavaScript for Automation in memoria tramite `OSAScript`, utile per attività native di post-sfruttamento su macOS senza scaricare file di script separati.
- `clipboard_monitor`: Controlla periodicamente gli appunti e segnala le modifiche a Mythic,
  utile per le attività di furto di credenziali o token che si basano su copia e incolla.
- `screencapture`: Acquisisce il desktop dell'utente su macOS.
- `execute_library`: Carica una dylib dal disco e chiama una funzione esportata specifica.
- `libinject`: Inietta uno stub di shellcode che forza un altro processo macOS a caricare una dylib dal disco.
- `persist_launchd`: Crea la persistenza di un LaunchAgent o LaunchDaemon direttamente dall'agent.

### <span class="translation-source-anchor" id="move-laterally"></span>Spostamento laterale

- `ssh`: Si connette via SSH all'host usando le credenziali designate e apre una PTY senza avviare ssh.
- `sshauth`: Si connette via SSH agli host specificati usando le credenziali designate. Puoi usarlo anche per eseguire un comando specifico sugli host remoti tramite SSH o per trasferire file con SCP.
- `link_tcp`: Si collega a un altro agent tramite TCP, consentendo la comunicazione diretta tra agent.
- `link_webshell`: Si collega a un agent usando il profilo P2P webshell, consentendo l'accesso remoto all'interfaccia web dell'agent.
- `rpfwd`: Avvia o arresta un port forwarding inverso, consentendo l'accesso remoto ai servizi sulla rete di destinazione.
- `socks`: Avvia o arresta un proxy SOCKS5 sulla rete di destinazione, consentendo di instradare il traffico attraverso l'host compromesso. Compatibile con strumenti come proxychains.
- `portscan`: Analizza gli host alla ricerca di porte aperte; è utile per individuare potenziali obiettivi di spostamento laterale o di ulteriori attacchi.

### <span class="translation-source-anchor" id="process-execution-1"></span>Esecuzione dei processi

- `shell`: esegue un singolo comando della shell tramite /bin/sh, consentendo l'esecuzione diretta di comandi sul sistema di destinazione.
- `run`: esegue un comando da disco con argomenti, consentendo di eseguire file binari o script sul sistema di destinazione.
- `pty`: apre una PTY interattiva, consentendo l'interazione diretta con la shell sul sistema di destinazione.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: gestione supervisionata delle attività tramite Mythic

[Sage](https://github.com/MythicAgents/sage) è un contenitore di chat Mythic, non un impianto né uno strumento per l’accesso iniziale. Richiede Mythic v4.0.15 o versioni successive e credenziali del provider del modello oppure un endpoint compatibile con OpenAI. Le azioni target richiedono anche un callback attivo del payload. Installa Sage dalla directory Mythic, crea un canale di chat con il modello `Sage` e configura il modello e le credenziali. Inizia in modalità `conversation` di sola lettura; passa a `supervised` solo quando sei pronto ad approvare l'assegnazione delle attività.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Per un'operazione AD autorizzata e orientata agli obiettivi, usa questo flusso di lavoro:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Verifica che il callback previsto sia attivo. Collega BloodHound se Sage deve interrogare i [percorsi di attacco](active-directory-methodology/bloodhound.md); la chat supervisionata può funzionare anche senza. La funzionalità `collect-graph` raccoglie i dati della directory tramite un callback e li importa in BloodHound, ma la raccolta automatizzata richiede un profilo di payload supportato. I profili documentati sono Apollo e Merlin; solo Apollo è stato qualificato in condizioni operative.
2. Imposta il canale su `supervised` e usa `/goal <scoped objective>` per mantenere un obiettivo tra le richieste. Per un'attività diretta, controlla il callback, il comando e gli argomenti nella relativa scheda di approvazione di Mythic. Una scheda delle capacità può approvare diverse attività Mythic sottostanti, quindi controllane l'ambito prima di accettarla. Rifiuta salta quell’azione; Rispondi fornisce indicazioni per una nuova proposta.
3. Ispeziona `/state` dopo ogni passaggio. Sage registra una capacità come acquisita solo quando un verificatore può collegarla all’output delle attività di Mythic, a file, credenziali o registrazioni dei callback, oppure ai dati di BloodHound raccolti dal payload. Una riga in sospeso non soddisfa un prerequisito di una funzionalità successiva. Se un'attività approvata raggiunge la scadenza di attesa senza un risultato confermato, controlla il suo ID attività Mythic prima di approvare un nuovo tentativo; l'esito è ancora sconosciuto.

Sage rileva gli agenti installati e i relativi schemi di comando da Mythic, invece di richiedere un payload fisso per le attività dirette. Verifica il comando proposto rispetto ai comandi caricati dal callback e allo schema dei parametri. Le funzionalità automatizzate dipendono ancora da adattatori specifici per il payload; scoprire un comando non dimostra che tutte le funzionalità siano compatibili con quell’agente.<sup>[[9]](#references)[[10]](#references)</sup> Una modifica allo schema o all’associazione di un file registrato blocca un’attività diretta in attesa di una nuova approvazione. Il token del canale deve inoltre avere l'ambito Mythic corrispondente (`task.write` per l'esecuzione di task, ad esempio), altrimenti lo strumento protetto viene disabilitato.<sup>[[9]](#references)[[11]](#references)</sup>

Il livello di funzionalità di Sage seleziona le azioni in base allo stato osservato di Mythic e BloodHound e ne registra gli effetti solo dopo la verifica. Le funzionalità `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` e `dcsync-account` richiedono comunque l'accesso pertinente; non sostituiscono i prerequisiti sottostanti per l'[abuso delle GPO](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) o [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

Per le azioni supportate da strumenti, inserisci un binario approvato nell'area di rilascio `Payload_Type/sage/tools/` di Sage. `/tools staged` elenca i file disponibili. In modalità supervisionata, Sage può inserire un file mancante nell'archivio dei file dell'operazione di Mythic con `file.write`, senza una scheda di approvazione separata; il file non viene caricato su un callback né eseguito su un target. Un task successivo sul callback richiede l'approvazione.<sup>[[9]](#references)[[11]](#references)</sup>

La modalità `auto` elimina l'approvazione per ogni azione ed è stata testata solo in un laboratorio GOAD. Un obiettivo di canale in modalità `supervised` **non** elimina le approvazioni.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Matrice delle funzionalità degli agenti della community Mythic](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [README di Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Novità di Mythic v3.2: assegnazione interattiva dei task, C2 push e browser di file dinamico](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Script del browser - Documentazione di Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Aggiornamenti da Mythic 3.3 a 3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Trasformare le operazioni dei Red Team con le funzionalità nascoste di Mythic: scripting del browser](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [protezioni-artifacts di Elastic: regole YARA Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Da fork a framework: cosa ci ha insegnato modificare Apollo sull'invasione degli agenti](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [README di Sage](https://github.com/MythicAgents/sage)
- [10] [Sage: IA per operazioni di violazione presunta, integrata in Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Riferimento a strumenti e funzionalità di Sage](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
