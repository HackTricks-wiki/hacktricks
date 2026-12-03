# <span class="translation-source-anchor" id="macos-process-abuse"></span>Abuso dei processi in macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Informazioni di base sui processi

Un processo è un'istanza di un eseguibile in esecuzione; tuttavia, i processi non eseguono codice: lo fanno i thread. Pertanto, **i processi sono semplicemente contenitori per i thread in esecuzione** che forniscono memoria, descrittori, porte, autorizzazioni...

Tradizionalmente, i processi venivano avviati all'interno di altri processi (tranne il PID 1) chiamando **`fork`** , che creava una copia esatta del processo corrente; quindi il **processo figlio** in genere chiamava **`execve`** per caricare il nuovo eseguibile ed eseguirlo. In seguito è stato introdotto **`vfork`** per rendere più rapido questo processo senza copiare la memoria.\
In seguito è stato introdotto **`posix_spawn`** , che combina **`vfork`** e **`execve`** in un'unica chiamata e accetta i seguenti flag:

- `POSIX_SPAWN_RESETIDS`: reimposta gli ID effettivi sugli ID reali
- `POSIX_SPAWN_SETPGROUP`: imposta l'appartenenza al gruppo di processi
- `POSUX_SPAWN_SETSIGDEF`: imposta il comportamento predefinito dei segnali
- `POSIX_SPAWN_SETSIGMASK`: imposta la maschera dei segnali
- `POSIX_SPAWN_SETEXEC`: esegue nello stesso processo (come `execve`, con più opzioni)
- `POSIX_SPAWN_START_SUSPENDED`: avvia in stato sospeso
- `_POSIX_SPAWN_DISABLE_ASLR`: avvia senza ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` usa l'allocatore Nano di libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` consente `rwx` sui segmenti di dati
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: chiude per impostazione predefinita tutti i descrittori di file durante exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` randomizza i bit alti dello scorrimento ASLR

Inoltre, `posix_spawn` accetta impostazioni **`posix_spawnattr`** che controllano alcuni aspetti del processo creato e voci **`posix_spawn_file_actions`** che modificano i descrittori di file.

Quando un processo termina, invia il **codice di ritorno al processo padre** (se il padre è terminato, il nuovo padre è il PID 1) con il segnale `SIGCHLD`. Il padre deve ottenere questo valore chiamando `wait4()` o `waitid()` e, fino a quel momento, il processo figlio rimane in stato zombie: è ancora elencato, ma non consuma risorse.

### <span class="translation-source-anchor" id="pids"></span>PID

I PID, ovvero gli identificatori di processo, identificano un processo univoco. In XNU i **PID** sono a **64 bit** , aumentano monotonamente e **non vanno mai in overflow** (per evitare abusi).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Gruppi di processi, sessioni e coalizioni

I **processi** possono essere inseriti in **gruppi** per facilitarne la gestione. Ad esempio, i comandi in uno script di shell appartengono allo stesso gruppo di processi, quindi è possibile **inviare un segnale a tutti insieme** , ad esempio usando kill.\
È anche possibile **raggruppare i processi in sessioni**. Quando un processo avvia una sessione (`setsid(2)`), i processi figli vengono inseriti nella sessione, a meno che non ne avviino una propria.

Le coalizioni sono un altro modo per raggruppare i processi in Darwin. L'adesione di un processo a una coalizione gli consente di accedere alle risorse condivise, di condividere un ledger o di essere soggetto a Jetsam. Le coalizioni hanno ruoli diversi: leader, servizio XPC ed estensione.

### <span class="translation-source-anchor" id="credentials--personae"></span>Credenziali e persona

Ogni processo possiede **credenziali** che **identificano i suoi privilegi** nel sistema. Ogni processo ha un `uid` primario e un `gid` primario (anche se può appartenere a più gruppi).\
È anche possibile modificare l'ID utente e gruppo se il binario ha il bit `setuid/setgid`.\
Esistono diverse funzioni per **impostare nuovi uid/gid**.

La chiamata di sistema **`persona`** fornisce un insieme **alternativo** di **credenziali**. Adottare una persona significa assumere il suo uid, gid e le sue appartenenze ai gruppi **in una volta sola**. Nel [**codice sorgente**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) è possibile trovare la struttura:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Informazioni di base sui thread

1. **Thread POSIX (pthreads):** macOS supporta i thread POSIX (`pthreads`), che fanno parte di un'API standard per il threading in C/C++. L'implementazione di pthreads in macOS si trova in `/usr/lib/system/libsystem_pthread.dylib` e proviene dal progetto `libpthread`, disponibile pubblicamente. Questa libreria fornisce le funzioni necessarie per creare e gestire i thread.
2. **Creazione dei thread:** la funzione `pthread_create()` viene usata per creare nuovi thread. Internamente, questa funzione chiama `bsdthread_create()`, una chiamata di sistema di livello inferiore specifica del kernel XNU (il kernel su cui si basa macOS). Questa chiamata di sistema accetta vari flag derivati da `pthread_attr` (attributi) che specificano il comportamento del thread, incluse le politiche di pianificazione e la dimensione dello stack.
   - **Dimensione predefinita dello stack:** la dimensione predefinita dello stack per i nuovi thread è di 512 KB, sufficiente per le operazioni tipiche, ma modificabile tramite gli attributi del thread se occorre più o meno spazio.
3. **Inizializzazione dei thread:** la funzione `__pthread_init()` è fondamentale durante la configurazione del thread e utilizza l'argomento `env[]` per analizzare le variabili d'ambiente, che possono includere informazioni sulla posizione e sulla dimensione dello stack.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Terminazione dei thread in macOS

1. **Uscita dai thread:** in genere i thread vengono terminati chiamando `pthread_exit()`. Questa funzione consente a un thread di terminare correttamente, eseguendo le operazioni di pulizia necessarie e permettendogli di restituire un valore ai thread in attesa del suo completamento.
2. **Pulizia dei thread:** quando viene chiamata `pthread_exit()`, viene invocata la funzione `pthread_terminate()`, che gestisce la rimozione di tutte le strutture associate al thread. Dealloca le porte dei thread Mach (Mach è il sottosistema di comunicazione del kernel XNU) e chiama `bsdthread_terminate`, una chiamata di sistema che rimuove le strutture a livello di kernel associate al thread.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Meccanismi di sincronizzazione

Per gestire l’accesso alle risorse condivise ed evitare le condizioni di competizione, macOS fornisce diverse primitive di sincronizzazione. Sono fondamentali negli ambienti multithread per garantire l’integrità dei dati e la stabilità del sistema:

1. **Mutex:**
   - **Mutex standard (firma: 0x4D555458):** mutex standard con un ingombro di memoria di 60 byte (56 byte per il mutex e 4 byte per la firma).
   - **Mutex veloce (firma: 0x4d55545A):** simile a un mutex standard, ma ottimizzato per operazioni più rapide; ha anch’esso una dimensione di 60 byte.
2. **Variabili di condizione:**
   - Utilizzate per attendere il verificarsi di determinate condizioni; hanno una dimensione di 44 byte (40 byte più una firma di 4 byte).
   - **Attributi delle variabili di condizione (firma: 0x434e4441):** attributi di configurazione per le variabili di condizione, con una dimensione di 12 byte.
3. **Variabile once (firma: 0x4f4e4345):**
   - Garantisce che una porzione di codice di inizializzazione venga eseguita una sola volta. Ha una dimensione di 12 byte.
4. **Lock di lettura-scrittura:**
   - Consente a più lettori o a un solo scrittore alla volta di accedere ai dati condivisi, favorendo un accesso efficiente.
   - **Lock di lettura-scrittura (firma: 0x52574c4b):** ha una dimensione di 196 byte.
   - **Attributi del lock di lettura-scrittura (firma: 0x52574c41):** attributi per i lock di lettura-scrittura, con una dimensione di 20 byte.

> [!TIP]
> Gli ultimi 4 byte di questi oggetti vengono utilizzati per rilevare gli overflow.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Variabili locali al thread (TLV)

Le **variabili locali al thread (TLV)** nel contesto dei file Mach-O (il formato degli eseguibili in macOS) vengono utilizzate per dichiarare variabili specifiche di **ogni thread** in un’applicazione multithread. In questo modo, ogni thread dispone di una propria istanza separata della variabile, evitando conflitti e preservando l’integrità dei dati senza dover ricorrere a meccanismi di sincronizzazione espliciti come i mutex.

In C e nei linguaggi correlati, è possibile dichiarare una variabile locale al thread usando la parola chiave **`__thread`** . Ecco come funziona nell’esempio:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Questo frammento definisce `tlv_var` come variabile locale al thread. Ogni thread che esegue questo codice avrà la propria `tlv_var` e le modifiche apportate da un thread a `tlv_var` non influiranno su `tlv_var` in un altro thread.

Nel binario Mach-O, i dati relativi alle variabili locali al thread sono organizzati in sezioni specifiche:

- **`__DATA.__thread_vars`**: questa sezione contiene i metadati sulle variabili locali al thread, come i relativi tipi e lo stato di inizializzazione.
- **`__DATA.__thread_bss`**: questa sezione viene utilizzata per le variabili locali al thread non inizializzate in modo esplicito. È una parte della memoria riservata ai dati inizializzati a zero.

Mach-O fornisce anche un’API specifica, chiamata **`tlv_atexit`** , per gestire le variabili locali al thread quando un thread termina. Questa API consente di **registrare funzioni di distruzione**, ovvero funzioni speciali che ripuliscono i dati locali al thread quando il thread termina.

### <span class="translation-source-anchor" id="threading-priorities"></span>Priorità dei thread

Per comprendere le priorità dei thread, occorre esaminare come il sistema operativo decide quali thread eseguire e quando. Questa decisione è influenzata dal livello di priorità assegnato a ciascun thread. Nei sistemi macOS e Unix-like, si usano concetti come `nice`, `renice` e le classi Quality of Service (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice e Renice

1. **Bene:**
   - Il valore `nice` di un processo è un numero che ne influenza la priorità. Ogni processo ha un valore nice compreso tra -20 (priorità massima) e 19 (priorità minima). In genere, il valore nice predefinito assegnato alla creazione di un processo è 0.
   - Un valore nice più basso (più vicino a -20) rende un processo più «egoista», assegnandogli più tempo CPU rispetto ad altri processi con valori nice più alti.
2. **Modifica priorità:**
   - `renice` è un comando usato per modificare il valore nice di un processo già in esecuzione. Può essere usato per regolare dinamicamente la priorità dei processi, aumentando o diminuendo il tempo CPU loro assegnato in base ai nuovi valori nice.
   - Ad esempio, se un processo ha temporaneamente bisogno di più risorse CPU, è possibile abbassarne il valore nice usando `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Classi Quality of Service (QoS)

Le classi QoS sono un approccio più moderno alla gestione delle priorità dei thread, in particolare nei sistemi come macOS che supportano **Grand Central Dispatch (GCD)**. Le classi QoS consentono agli sviluppatori di **classificare** il lavoro in diversi livelli in base alla sua importanza o urgenza. macOS gestisce automaticamente la definizione delle priorità dei thread in base a queste classi QoS:

1. **Interattiva con l’utente:**
   - Questa classe è destinata alle attività che interagiscono in quel momento con l’utente o richiedono risultati immediati per garantire una buona esperienza d’uso. A queste attività viene assegnata la priorità più alta per mantenere reattiva l’interfaccia (ad esempio, animazioni o gestione degli eventi).
2. **Avviata dall’utente:**
   - Attività avviate dall’utente per le quali ci si aspettano risultati immediati, come aprire un documento o fare clic su un pulsante che richiede calcoli. Hanno priorità alta, ma inferiore a quella delle attività interattive con l’utente.
3. **Utilità:**
   - Sono attività di lunga durata che in genere mostrano un indicatore di avanzamento (ad esempio, il download di file o l’importazione di dati). Hanno una priorità inferiore rispetto alle attività avviate dall’utente e non devono terminare immediatamente.
4. **In background:**
   - Questa classe è destinata alle attività eseguite in background e non visibili all’utente, come l’indicizzazione, la sincronizzazione o i backup. Hanno la priorità più bassa e un impatto minimo sulle prestazioni del sistema.

Usando le classi QoS, gli sviluppatori non devono gestire i valori di priorità esatti, ma possono concentrarsi sulla natura dell’attività; il sistema ottimizza di conseguenza le risorse CPU.

Inoltre, esistono diverse **politiche di pianificazione dei thread** che consentono ai flussi di specificare un insieme di parametri di pianificazione che lo scheduler prenderà in considerazione. È possibile farlo usando `thread_policy_[set/get]`. Questo può essere utile negli attacchi basati su condizioni di competizione.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Uso improprio dei processi in macOS

macOS offre molti meccanismi che consentono ai **processi di interagire, comunicare e condividere dati**. Sebbene questi meccanismi siano essenziali per il normale funzionamento del sistema, gli aggressori possono sfruttarli per l’iniezione, l’esecuzione di codice o l’accesso ai dati.

### <span class="translation-source-anchor" id="library-injection"></span>Iniezione di librerie

L’iniezione di librerie è una tecnica in cui un aggressore **costringe un processo a caricare una libreria dannosa**. Una volta iniettata, la libreria viene eseguita nel contesto del processo bersaglio, concedendo all’aggressore le stesse autorizzazioni e lo stesso accesso del processo.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Caricamento riflessivo di Mach-O

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Hooking delle funzioni

L’hooking delle funzioni consiste nell’**intercettare le chiamate a funzioni** o i messaggi all’interno del codice software. Tramite l’hooking delle funzioni, un aggressore può **modificare il comportamento** di un processo, osservare dati sensibili o persino assumere il controllo del flusso di esecuzione.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Spoofing dello stack di chiamate ARM64/ARM64e

Questa pagina tratta i metadati di unwinding ARM64, i vincoli PAC di arm64e e le catene di chiamate sintetiche.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Comunicazione tra processi

La comunicazione tra processi (IPC) indica i diversi metodi con cui processi separati **condividono e scambiano dati**. Sebbene l’IPC sia fondamentale per molte applicazioni legittime, può anche essere usata impropriamente per compromettere l’isolamento dei processi, sottrarre informazioni sensibili o compiere azioni non autorizzate.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Iniezione nelle applicazioni Electron

Le applicazioni Electron avviate con determinate variabili d’ambiente potrebbero essere vulnerabili all’iniezione nei processi:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Iniezione in Chromium

È possibile usare i flag `--load-extension` e `--use-fake-ui-for-media-stream` per eseguire un **attacco man-in-the-browser** , che consente di rubare le sequenze di tasti, il traffico e i cookie, e di iniettare script nelle pagine...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>NIB malevolo

I file NIB **definiscono gli elementi dell’interfaccia utente (UI)** e le relative interazioni all’interno di un’applicazione. Tuttavia, possono **eseguire comandi arbitrari** e **Gatekeeper non impedisce** di rieseguire un’applicazione già avviata se viene **modificato un file NIB**. Pertanto, potrebbero essere usati per fare in modo che programmi arbitrari eseguano comandi arbitrari:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Iniezione nelle applicazioni Java

È possibile iniettare opzioni JVM tramite **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** o **`JDK_JAVA_OPTIONS`** e caricare un agente Java o nativo prima dell’avvio dell’applicazione.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Iniezione in Node.js

**`NODE_OPTIONS`** precarica JavaScript dell’aggressore tramite `--require` (file) o `--import data:text/javascript,…` (senza file, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** carica un modulo in una REPL interattiva, e **`ELECTRON_RUN_AS_NODE`** riabilita tutto questo nei binari Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Iniezione nelle applicazioni .NET

È possibile iniettare codice nelle applicazioni .NET tramite **`DOTNET_STARTUP_HOOKS`** prima di `Main`, oppure abusando delle funzionalità di debug di .NET quando sono presenti i prerequisiti necessari.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Iniezione di comandi nella shell

Bash non interattiva legge **`BASH_ENV`**; le shell POSIX interattive leggono **`ENV`**; zsh legge **`$ZDOTDIR/.zshenv`**; e fish legge la configurazione nelle directory indicate da **`XDG_CONFIG_HOME`** o **`XDG_DATA_DIRS`**. Ognuna può eseguire un file di avvio controllato prima del comando previsto. Bash esegue anche una sostituzione di comando inserita in **`PS4`** ogni volta che è abilitato xtrace (ad es. con **`SHELLOPTS=xtrace`** ereditato):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Iniezione di comandi tramite stdin della shell

Avviando `/bin/zsh -s`, la shell legge un programma dallo standard input. Pertanto, se un downloader copia un documento strutturato non attendibile nello stdin del processo figlio senza prima analizzarlo, trasforma l'intero documento in codice sorgente della shell. Un loader osservato ha inviato riga per riga un file iCalendar pubblico attraverso una pipe anonima. I metadati del calendario non venivano eseguiti come comandi, ma zsh ha continuato fino a incontrare righe eseguibili inserite dopo `DESCRIPTION:`. Quelle righe hanno scaricato e avviato il bundle applicativo successivo. Il tipo di contenuto previsto per il file e l'affidabilità dell'hosting non lo rendevano sicuro: il confine pericoloso era passare i suoi byte a un interprete.<sup>[[5]](#references)</sup>

Le fasi correlate sono trattate in [Overlay Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper e quarantena](../macos-security-protections/macos-gatekeeper.md) e [Percorsi di avvio automatico di macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Iniezione PHP

**`PHPRC`** o **`PHP_INI_SCAN_DIR`** possono caricare una configurazione PHP controllata il cui **`auto_prepend_file`** viene eseguito prima dello script di destinazione.

[Iniezione all'avvio tramite configurazione PHP e `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Iniezione Lua

L'interprete Lua autonomo esegue codice o un `@file` specificato da **`LUA_INIT`** (o dalla variante specifica della versione) prima di elaborare lo script di destinazione.

[Iniezione all'avvio di Lua tramite `LUA_INIT` (file e codice inline)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Iniezione R

**`R_PROFILE_USER`** e **`R_PROFILE`** reindirizzano i profili di avvio contenenti codice R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** , insieme a un percorso della libreria R, possono invece caricare automaticamente un pacchetto installato.

[Profili di avvio R e caricamento dei pacchetti](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Iniezione Julia

**`JULIA_DEPOT_PATH`** reindirizza il depot il cui `config/startup.jl` viene eseguito automaticamente.

[Iniezione tramite Julia `JULIA_DEPOT_PATH` e `startup.jl`](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Iniezione in Erlang ed Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** o **`ERL_ZFLAGS`** possono iniettare un'espressione Erlang VM **`-eval`** senza richiedere un file di payload ; i carichi di lavoro Elixir avviano spesso la stessa VM.

[Iniezione tramite flag della VM Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Iniezione in GNU Octave

**`OCTAVE_SITE_INITFILE`** e **`OCTAVE_VERSION_INITFILE`** reindirizzano gli script di avvio di Octave.

[Iniezione tramite file di avvio di GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Iniezione in PowerShell

`pwsh` è un'app .NET multipiattaforma, quindi diverse variabili d'ambiente consentono l'esecuzione prima dei comandi: **`XDG_CONFIG_HOME`** reindirizza gli script di profilo eseguiti all'avvio, **`PSModulePath`** dirotta il caricamento automatico dei moduli (un file `.psm1` introdotto ad arte viene eseguito al momento dell'importazione e può sostituire i cmdlet integrati), e le variabili .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** e **`DOTNET_STARTUP_HOOKS`** caricano codice dell'attaccante nel processo prima di `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Iniezione in Perl

Verifica le diverse opzioni per fare in modo che uno script Perl esegua codice arbitrario in:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Iniezione in Ruby

È anche possibile sfruttare le variabili d'ambiente di Ruby (**`RUBYOPT`**, **`RUBYLIB`**) per fare eseguire codice arbitrario a script arbitrari:


[Opzioni di caricamento Ruby `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Iniezione in Python

La catena della libreria standard **`PYTHONWARNINGS`** e **`BROWSER`** può eseguire un comando durante l'analisi dei filtri di avviso. Un'alternativa basata su file colloca `sitecustomize.py` in **`PYTHONPATH`** , in modo che la normale inizializzazione di `site` lo importi prima dello script di destinazione. **`PYTHONBREAKPOINT`** esegue una funzione o un modulo scelto quando il codice raggiunge `breakpoint()`.

Su CPython 3.13+, **`PYTHONINSPECT`** può anche eseguire un file **`PYTHONSTARTUP`** dopo uno script quando PyREPL viene avviato in un terminale.<sup>[[6]](#references)</sup>

Nota: gli eseguibili compilati con **`pyinstaller`** non useranno queste variabili d'ambiente, anche se vengono eseguiti usando un Python incorporato.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Iniezione in Vim/Neovim

**`VIMINIT`** (și alternativa sa `EXINIT`) sunt executate ca și comenzi Ex la pornirea normală, așadar `:!cmd` / `:call system(...)` permit executarea de cod dacă o victimă deschide Vim/Neovim cu un mediu controlat:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Separat, Homebrew instalează adesea Python în `/opt/homebrew`, unde membrii grupului local `admin` ar putea să înlocuiască lansatorul. Este vorba despre deturnarea unui binar inscriptibil, nu despre injectare prin variabile de mediu; verificați proprietarul și ACL-urile înainte de a considera că este exploatabil.


## <span class="translation-source-anchor" id="detection"></span>Rilevamento

### <span class="translation-source-anchor" id="shield"></span>Scudo

[**Shield**](https://github.com/theevilbit/Shield) este o aplicație open-source bazată pe **EndpointSecurity**, care detectează și blochează injectarea de procese. Este o referință utilă pentru semnalele observabile prin Endpoint Security, deoarece emite alerte pentru:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Variabile de mediu pentru injectare** la executarea procesului: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` și `ELECTRON_RUN_AS_NODE`.
- Apeluri **`task_for_pid`** — un proces solicită portul de activitate al altui proces, condiția prealabilă pentru injectarea în acesta.
- **Argumente de depanare Electron** — `--inspect`, `--inspect-brk` și `--remote-debugging-port`, care pornesc o aplicație Electron în modul de depanare și permit oricui să se conecteze și să execute cod în ea.<sup>[[3]](#references)</sup>
- **Crearea de legături simbolice/hard între niveluri de privilegii** — metoda clasică „creezi o legătură ca utilizator obișnuit, apoi o îndrepți către o locație privilegiată”. Rețineți că **legăturile simbolice pot declanșa alerte, dar nu pot fi blocate**: EndpointSecurity nu expune destinația legăturii înainte de creare.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Apeluri efectuate de alte procese

În [**această postare de blog**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) puteți afla cum este posibilă folosirea funcției **`task_name_for_pid`** pentru a obține informații despre alte **procese care injectează cod într-un proces** , apoi pentru a obține informații despre acel alt proces.<sup>[[4]](#references)</sup>

Rețineți că, pentru a apela această funcție, trebuie să aveți **același uid** ca procesul respectiv sau să fiți **root** (iar funcția returnează informații despre proces, nu oferă o metodă de a injecta cod).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Shield — detectarea injectării de procese pe macOS, open-source (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — cadrul EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew — De ce aplicațiile Electron nu vă pot păstra secretele confidențiale: opțiunea --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight — Detectarea modificărilor de activitate](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist — O nouă versiune a programului de furt MacSync pentru macOS vizează pasionații de criptomonede și dezvoltatorii](https://securelist.com/macsync-new-version/121383/)
- [6] [Linia de comandă și mediul Python — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
{{#include ../../../banners/hacktricks-training.md}}
