# <span class="translation-source-anchor" id="macos-process-abuse"></span>Abuso dei processi in macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Informazioni di base sui processi

Un processo è un'istanza di un eseguibile in esecuzione; tuttavia, i processi non eseguono codice: lo fanno i thread. Pertanto, **i processi sono semplicemente contenitori per i thread in esecuzione** e forniscono memoria, descrittori, porte, autorizzazioni...

Tradizionalmente, i processi venivano avviati all'interno di altri processi (tranne il PID 1) chiamando **`fork`** , che creava una copia esatta del processo corrente; quindi, il **processo figlio** chiamava generalmente **`execve`** per caricare il nuovo eseguibile ed eseguirlo. In seguito, fu introdotto **`vfork`** per velocizzare questo processo senza copiare la memoria.\
In seguito fu introdotto **`posix_spawn`** , che combina **`vfork`** e **`execve`** in un'unica chiamata e accetta i flag:

- `POSIX_SPAWN_RESETIDS`: reimposta gli ID effettivi agli ID reali
- `POSIX_SPAWN_SETPGROUP`: imposta l'appartenenza al gruppo di processi
- `POSUX_SPAWN_SETSIGDEF`: imposta il comportamento predefinito dei segnali
- `POSIX_SPAWN_SETSIGMASK`: imposta la maschera dei segnali
- `POSIX_SPAWN_SETEXEC`: esegue nel medesimo processo (come `execve`, con più opzioni)
- `POSIX_SPAWN_START_SUSPENDED`: avvia in stato sospeso
- `_POSIX_SPAWN_DISABLE_ASLR`: avvia senza ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` usa l'allocatore Nano di libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` consente `rwx` nei segmenti dati
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: chiude per impostazione predefinita tutti i descrittori di file con exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` randomizza i bit più significativi dello scorrimento ASLR

Inoltre, `posix_spawn` accetta impostazioni **`posix_spawnattr`** che controllano vari aspetti del processo avviato e voci **`posix_spawn_file_actions`** che modificano i descrittori di file.

Quando un processo termina, invia il **codice di ritorno al processo padre** (se il padre è terminato, il nuovo padre è il PID 1) con il segnale `SIGCHLD`. Il padre deve recuperare questo valore chiamando `wait4()` o `waitid()` e, fino a quel momento, il figlio rimane in stato zombie: è ancora elencato, ma non consuma risorse.

### <span class="translation-source-anchor" id="pids"></span>PID

I PID, ovvero gli identificatori di processo, identificano un processo univoco. In XNU, i **PID** sono a **64 bit** , aumentano monotonamente e **non vanno mai in overflow** (per evitare abusi).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Gruppi di processi, sessioni e coalizioni

I **processi** possono essere inseriti in **gruppi** per facilitarne la gestione. Ad esempio, i comandi in uno script di shell appartengono allo stesso gruppo di processi, quindi è possibile **inviar loro segnali tutti insieme** , ad esempio usando kill.\
È anche possibile **raggruppare i processi in sessioni**. Quando un processo avvia una sessione (`setsid(2)`), i processi figli vengono inseriti nella sessione, a meno che non ne avviino una propria.

Le coalizioni sono un altro modo per raggruppare i processi in Darwin. Un processo che entra a far parte di una coalizione può accedere a risorse condivise in pool, condividere un ledger o essere soggetto a Jetsam. Le coalizioni hanno diversi ruoli: Leader, servizio XPC ed estensione.

### <span class="translation-source-anchor" id="credentials--personae"></span>Credenziali e personae

Ogni processo ha **credenziali** che **ne identificano i privilegi** nel sistema. Ogni processo ha un `uid` primario e un `gid` primario (anche se può appartenere a più gruppi).\
È anche possibile cambiare l'ID utente e l'ID gruppo se il binario ha il bit `setuid/setgid`.\
Esistono diverse funzioni per **impostare nuovi uid/gid**.

La chiamata di sistema **`persona`** fornisce un insieme **alternativo** di **credenziali**. L'adozione di una persona assume il suo uid, gid e le appartenenze ai gruppi **contemporaneamente**. Nel [**codice sorgente**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) è possibile trovare la struttura:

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

1. **Thread POSIX (pthreads):** macOS supporta i thread POSIX (`pthreads`), che fanno parte di un'API standard per la gestione dei thread in C/C++. L'implementazione di pthreads in macOS si trova in `/usr/lib/system/libsystem_pthread.dylib` e proviene dal progetto `libpthread`, disponibile pubblicamente. Questa libreria fornisce le funzioni necessarie per creare e gestire i thread.
2. **Creazione dei thread:** la funzione `pthread_create()` viene usata per creare nuovi thread. Internamente, questa funzione chiama `bsdthread_create()`, una chiamata di sistema di livello inferiore specifica del kernel XNU (il kernel su cui si basa macOS). Questa chiamata di sistema accetta diversi flag derivati da `pthread_attr` (attributi), che specificano il comportamento del thread, incluse le politiche di pianificazione e le dimensioni dello stack.
   - **Dimensione predefinita dello stack:** la dimensione predefinita dello stack per i nuovi thread è di 512 KB, sufficiente per le operazioni tipiche, ma può essere modificata tramite gli attributi del thread se serve più o meno spazio.
3. **Inizializzazione dei thread:** la funzione `__pthread_init()` è fondamentale durante la configurazione del thread e usa l'argomento `env[]` per analizzare le variabili d'ambiente, che possono includere informazioni sulla posizione e sulle dimensioni dello stack.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Terminazione dei thread in macOS

1. **Uscita dai thread:** in genere, i thread vengono terminati chiamando `pthread_exit()`. Questa funzione consente a un thread di terminare correttamente, eseguendo le operazioni di pulizia necessarie e permettendogli di restituire un valore ai thread in attesa di unirsi a esso.
2. **Pulizia dei thread:** quando viene chiamata `pthread_exit()`, viene invocata la funzione `pthread_terminate()`, che gestisce la rimozione di tutte le strutture associate al thread. Dealloca le porte dei thread Mach (Mach è il sottosistema di comunicazione del kernel XNU) e chiama `bsdthread_terminate`, una chiamata di sistema che rimuove le strutture a livello kernel associate al thread.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Meccanismi di sincronizzazione

Per gestire l'accesso alle risorse condivise ed evitare le race condition, macOS fornisce diverse primitive di sincronizzazione. Sono fondamentali negli ambienti multithread per garantire l'integrità dei dati e la stabilità del sistema:

1. **Mutex:**
   - **Mutex regolare (firma: 0x4D555458):** mutex standard con un ingombro in memoria di 60 byte (56 byte per il mutex e 4 byte per la firma).
   - **Mutex rapido (firma: 0x4d55545A):** simile a un mutex regolare, ma ottimizzato per operazioni più veloci; occupa anch'esso 60 byte.
2. **Variabili di condizione:**
   - Utilizzate per attendere che si verifichino determinate condizioni; hanno una dimensione di 44 byte (40 byte più una firma di 4 byte).
   - **Attributi delle variabili di condizione (firma: 0x434e4441):** attributi di configurazione per le variabili di condizione, con una dimensione di 12 byte.
3. **Variabile Once (firma: 0x4f4e4345):**
   - Garantisce che una sezione di codice di inizializzazione venga eseguita una sola volta. Ha una dimensione di 12 byte.
4. **Lock di lettura-scrittura:**
   - Consente più lettori o un solo scrittore alla volta, facilitando l'accesso efficiente ai dati condivisi.
   - **Lock di lettura-scrittura (firma: 0x52574c4b):** ha una dimensione di 196 byte.
   - **Attributi del lock di lettura-scrittura (firma: 0x52574c41):** attributi per i lock di lettura-scrittura, con una dimensione di 20 byte.

> [!TIP]
> Gli ultimi 4 byte di questi oggetti vengono utilizzati per rilevare gli overflow.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Variabili locali al thread (TLV)

Le **variabili locali al thread (TLV)** nel contesto dei file Mach-O (il formato degli eseguibili in macOS) vengono usate per dichiarare variabili specifiche di **ogni thread** in un'applicazione multithread. In questo modo ogni thread dispone di una propria istanza separata della variabile, evitando conflitti e preservando l'integrità dei dati senza dover ricorrere a meccanismi di sincronizzazione espliciti come i mutex.

In C e nei linguaggi correlati, è possibile dichiarare una variabile locale al thread usando la parola chiave **`__thread`** . Ecco come funziona nell'esempio:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Questo frammento definisce `tlv_var` come variabile locale al thread. Ogni thread che esegue questo codice avrà la propria `tlv_var` e le modifiche apportate da un thread a `tlv_var` non influiranno su `tlv_var` in un altro thread.

Nel binario Mach-O, i dati relativi alle variabili locali al thread sono organizzati in sezioni specifiche:

- **`__DATA.__thread_vars`**: questa sezione contiene i metadati relativi alle variabili locali al thread, ad esempio i tipi e lo stato di inizializzazione.
- **`__DATA.__thread_bss`**: questa sezione viene usata per le variabili locali al thread non inizializzate esplicitamente. È una porzione di memoria riservata ai dati inizializzati a zero.

Mach-O fornisce anche un'API specifica, chiamata **`tlv_atexit`** , per gestire le variabili locali al thread quando un thread termina. Questa API consente di **registrare distruttori**, funzioni speciali che ripuliscono i dati locali al thread quando il thread termina.

### <span class="translation-source-anchor" id="threading-priorities"></span>Priorità dei thread

Per comprendere le priorità dei thread, occorre esaminare come il sistema operativo decide quali thread eseguire e quando. Questa decisione dipende dal livello di priorità assegnato a ciascun thread. Nei sistemi macOS e Unix-like, si usano concetti come `nice`, `renice` e le classi Quality of Service (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice e renice

1. **Bene:**
   - Il valore `nice` di un processo è un numero che ne influenza la priorità. Ogni processo ha un valore nice compreso tra -20 (priorità massima) e 19 (priorità minima). In genere, il valore nice predefinito di un processo appena creato è 0.
   - Un valore nice più basso (più vicino a -20) rende un processo più «egoista», assegnandogli più tempo CPU rispetto ad altri processi con valori nice più alti.
2. **Modifica la priorità:**
   - `renice` è un comando usato per modificare il valore nice di un processo già in esecuzione. Consente di regolare dinamicamente la priorità dei processi, aumentandone o riducendone il tempo CPU assegnato in base ai nuovi valori nice.
   - Ad esempio, se un processo ha bisogno temporaneamente di più risorse CPU, è possibile abbassarne il valore nice usando `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Classi Quality of Service (QoS)

Le classi QoS sono un approccio più moderno alla gestione delle priorità dei thread, in particolare nei sistemi come macOS che supportano **Grand Central Dispatch (GCD)**. Le classi QoS consentono agli sviluppatori di **classificare** il lavoro in diversi livelli in base alla sua importanza o urgenza. macOS gestisce automaticamente la priorità dei thread in base a queste classi QoS:

1. **Interattiva con l'utente:**
   - Questa classe è destinata alle attività che interagiscono con l'utente in quel momento o che richiedono risultati immediati per offrire una buona esperienza d'uso. A queste attività viene assegnata la priorità massima per mantenere reattiva l'interfaccia (ad esempio, animazioni o gestione degli eventi).
2. **Avviata dall'utente:**
   - Attività avviate dall'utente da cui ci si aspetta un risultato immediato, come aprire un documento o fare clic su un pulsante che richiede calcoli. Hanno priorità alta, ma inferiore rispetto alle attività interattive con l'utente.
3. **Utilità:**
   - Sono attività di lunga durata che in genere mostrano un indicatore di avanzamento (ad esempio, il download di file o l'importazione di dati). Hanno priorità inferiore rispetto alle attività avviate dall'utente e non devono essere completate immediatamente.
4. **In background:**
   - Questa classe è destinata alle attività eseguite in background e non visibili all'utente, come l'indicizzazione, la sincronizzazione o i backup. Hanno la priorità più bassa e un impatto minimo sulle prestazioni del sistema.

Usando le classi QoS, gli sviluppatori non devono gestire valori numerici di priorità precisi, ma possono concentrarsi sulla natura dell'attività; il sistema ottimizza di conseguenza le risorse CPU.

Inoltre, esistono diverse **politiche di scheduling dei thread** che consentono di specificare un insieme di parametri di scheduling di cui lo scheduler terrà conto. È possibile farlo usando `thread_policy_[set/get]`. Questo può essere utile negli attacchi basati su race condition.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Abuso dei processi in macOS

macOS offre molti meccanismi che consentono ai **processi di interagire, comunicare e condividere dati**. Sebbene siano essenziali per il normale funzionamento del sistema, gli aggressori possono abusarne per effettuare iniezioni, eseguire codice o accedere ai dati.

### <span class="translation-source-anchor" id="library-injection"></span>Iniezione di librerie

L’iniezione di librerie è una tecnica in cui un aggressore **costringe un processo a caricare una libreria dannosa**. Una volta iniettata, la libreria viene eseguita nel contesto del processo bersaglio, fornendo all’aggressore le stesse autorizzazioni e lo stesso accesso del processo.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Caricamento riflessivo di Mach-O

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Hook delle funzioni

L’hook delle funzioni consiste nell’**intercettare le chiamate a funzioni** o i messaggi all’interno del codice software. Intercettando le funzioni, un aggressore può **modificare il comportamento** di un processo, osservare dati sensibili o persino assumere il controllo del flusso di esecuzione.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Contraffazione dello stack di chiamate ARM64/ARM64e

Questa pagina tratta i metadati di unwind ARM64, i vincoli PAC di arm64e e le catene di chiamate sintetiche.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Comunicazione tra processi

La comunicazione tra processi (IPC) si riferisce ai diversi metodi con cui processi separati **condividono e scambiano dati**. Sebbene l’IPC sia fondamentale per molte applicazioni legittime, può anche essere usata impropriamente per aggirare l’isolamento dei processi, divulgare informazioni sensibili o eseguire azioni non autorizzate.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Iniezione nelle applicazioni Electron

Le applicazioni Electron eseguite con specifiche variabili d’ambiente potrebbero essere vulnerabili all’iniezione nei processi:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Iniezione in Chromium

È possibile usare i flag `--load-extension` e `--use-fake-ui-for-media-stream` per eseguire un **attacco man-in-the-browser** che consente di rubare le battute sulla tastiera, il traffico e i cookie, e di iniettare script nelle pagine...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>NIB compromesso

I file NIB **definiscono gli elementi dell’interfaccia utente (UI)** e le relative interazioni all’interno di un’applicazione. Tuttavia, possono **eseguire comandi arbitrari** e **Gatekeeper non impedisce** la riesecuzione di un’applicazione già eseguita se un **file NIB viene modificato**. Pertanto, potrebbero essere usati per fare in modo che programmi arbitrari eseguano comandi arbitrari:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Iniezione nelle applicazioni Java

È possibile iniettare opzioni JVM tramite **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** o **`JDK_JAVA_OPTIONS`** e caricare un agente Java o nativo prima dell’avvio dell’applicazione.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Iniezione in Node.js

**`NODE_OPTIONS`** precarica JavaScript dell’aggressore tramite `--require` (file) o `--import data:text/javascript,…` (senza file, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** carica un modulo in una REPL interattiva, e **`ELECTRON_RUN_AS_NODE`** riattiva tutto questo nei binari Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Iniezione nelle applicazioni .NET

È possibile iniettare codice nelle applicazioni .NET tramite **`DOTNET_STARTUP_HOOKS`** prima di `Main`, oppure sfruttando la funzionalità di debug .NET quando sono soddisfatti i relativi prerequisiti.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Iniezione di comandi nella shell

Bash non interattiva legge **`BASH_ENV`**; le shell POSIX interattive leggono **`ENV`**; zsh legge **`$ZDOTDIR/.zshenv`**; e fish legge la configurazione nelle directory indicate da **`XDG_CONFIG_HOME`** o **`XDG_DATA_DIRS`**. Ognuna può eseguire un file di avvio controllato prima del comando previsto. Bash esegue anche una sostituzione di comando inserita in **`PS4`** ogni volta che xtrace è abilitato (ad es. tramite **`SHELLOPTS=xtrace`** ereditato):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Se un servizio con privilegi inserisce un percorso di evento del filesystem in un comando shell, consulta [percorsi del filesystem passati a una shell root](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Questo è distinto dall'iniezione nei file di avvio della shell.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Iniezione di comandi tramite stdin della shell

Avviare `/bin/zsh -s` fa sì che la shell legga un programma dallo standard input. Pertanto, un programma di download che copia un documento strutturato non attendibile nello stdin del processo figlio senza prima analizzarlo trasforma l'intero documento in codice sorgente della shell. Un loader osservato ha passato un file iCalendar pubblico tramite una pipe anonima, riga per riga. I metadati del calendario non venivano interpretati come comandi, ma zsh continuava fino a raggiungere righe eseguibili inserite dopo `DESCRIPTION:`. Quelle righe scaricavano e avviavano il bundle applicativo successivo. Il tipo di contenuto previsto dal vettore e l'affidabilità del suo hosting non lo rendevano sicuro; il confine pericoloso era il passaggio dei suoi byte a un interprete.<sup>[[5]](#references)</sup>

Le fasi correlate sono trattate in [Overlay Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper e quarantena](../macos-security-protections/macos-gatekeeper.md) e [Percorsi di avvio automatico di macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Iniezione PHP

**`PHPRC`** o **`PHP_INI_SCAN_DIR`** possono caricare una configurazione PHP controllata, il cui **`auto_prepend_file`** viene eseguito prima dello script di destinazione.

[Configurazione PHP e iniezione all'avvio tramite `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Iniezione Lua

L'interprete Lua autonomo esegue codice o un `@file` da **`LUA_INIT`** (o dalla variante specifica della versione) prima di elaborare lo script di destinazione.

[Iniezione all'avvio Lua tramite `LUA_INIT` (file e codice inline)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Iniezione R

**`R_PROFILE_USER`** e **`R_PROFILE`** reindirizzano i profili di avvio che contengono codice R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** , insieme a un percorso di libreria R, possono invece caricare automaticamente un pacchetto installato.

[Profili di avvio R e caricamento dei pacchetti](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Iniezione Julia

**`JULIA_DEPOT_PATH`** reindirizza il depot il cui `config/startup.jl` viene eseguito automaticamente.

[Iniezione tramite `JULIA_DEPOT_PATH` e `startup.jl` di Julia](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Iniezione in Erlang ed Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** o **`ERL_ZFLAGS`** possono iniettare un'espressione **`-eval`** nella VM Erlang senza richiedere un file di payload ; i carichi di lavoro Elixir avviano comunemente la stessa VM.

[Iniezione di flag nella VM Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Iniezione in GNU Octave

**`OCTAVE_SITE_INITFILE`** e **`OCTAVE_VERSION_INITFILE`** reindirizzano gli script di avvio di Octave.

[Iniezione di file di avvio in GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Iniezione in PowerShell

`pwsh` è un'app .NET multipiattaforma, quindi diverse variabili d'ambiente consentono l'esecuzione prima del comando: **`XDG_CONFIG_HOME`** reindirizza gli script di profilo eseguiti all'avvio, **`PSModulePath`** dirotta il caricamento automatico dei moduli (un file `.psm1` piazzato ad hoc viene eseguito al momento dell'importazione e può mascherare i cmdlet integrati), e le variabili .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** e **`DOTNET_STARTUP_HOOKS`** caricano codice dell'attaccante nel processo prima di `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Iniezione in Perl

Verifica le diverse opzioni per far eseguire codice arbitrario a uno script Perl in:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Iniezione in Ruby

È possibile abusare anche delle variabili d'ambiente di Ruby (**`RUBYOPT`**, **`RUBYLIB`**) per far eseguire codice arbitrario a script arbitrari:


[Opzioni del loader Ruby `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Iniezione in Python

La catena della libreria standard **`PYTHONWARNINGS`** e **`BROWSER`** può eseguire un comando durante l'analisi dei filtri di avviso. Un'alternativa basata su file consiste nel collocare `sitecustomize.py` in **`PYTHONPATH`** , così che la normale inizializzazione di `site` lo importi prima dello script di destinazione. **`PYTHONBREAKPOINT`** esegue una funzione o un modulo scelto quando il codice raggiunge `breakpoint()`.

Su CPython 3.13+, **`PYTHONINSPECT`** può anche eseguire un file **`PYTHONSTARTUP`** dopo uno script, quando PyREPL si avvia in un terminale.<sup>[[6]](#references)</sup>

Nota che gli eseguibili compilati con **`pyinstaller`** non utilizzano queste variabili d'ambiente, anche se sono in esecuzione con un Python incorporato.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Iniezione in Vim/Neovim

**`VIMINIT`** (e il suo ripiego `EXINIT`) vengono eseguiti come comandi Ex all'avvio normale, quindi `:!cmd` / `:call system(...)` consentono l'esecuzione di codice quando una vittima apre Vim/Neovim in un ambiente controllato:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Separatamente, Homebrew installa comunemente Python in `/opt/homebrew`, dove i membri del gruppo locale `admin` potrebbero essere in grado di sostituire il programma di avvio. Si tratta di un dirottamento tramite binario scrivibile, non di un'iniezione tramite variabile d'ambiente; verificare proprietà e ACL prima di considerarlo sfruttabile.


## <span class="translation-source-anchor" id="detection"></span>Rilevamento

### <span class="translation-source-anchor" id="shield"></span>Scudo

[**Shield**](https://github.com/theevilbit/Shield) è un'applicazione open source basata su **EndpointSecurity** che rileva e blocca l'iniezione di processi. È un buon riferimento per capire quali segnali sono osservabili tramite Endpoint Security, poiché genera avvisi per:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Variabili d'ambiente per l'iniezione** all'avvio di un processo: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` e `ELECTRON_RUN_AS_NODE`.
- Chiamate a **`task_for_pid`** : un processo richiede la porta delle attività di un altro, prerequisito per iniettarvi codice.
- **Argomenti di debug di Electron** : `--inspect`, `--inspect-brk` e `--remote-debugging-port`, che avviano un'app Electron in modalità di debug e consentono a chiunque di collegarsi ed eseguire codice al suo interno.<sup>[[3]](#references)</sup>
- **Creazione di collegamenti simbolici o fisici tra livelli di privilegi** : la classica tecnica «crea un collegamento come utente normale e puntalo a una posizione privilegiata». Nota che **i collegamenti simbolici possono generare avvisi, ma non essere bloccati**: EndpointSecurity non espone la destinazione del collegamento prima della sua creazione.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Chiamate effettuate da altri processi

In [**questo post del blog**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) puoi scoprire come sia possibile usare la funzione **`task_name_for_pid`** per ottenere informazioni su altri **processi che iniettano codice in un processo** e quindi ottenere informazioni su quell'altro processo.<sup>[[4]](#references)</sup>

Nota che per chiamare questa funzione devi avere **lo stesso uid** del processo in esecuzione oppure essere **root** (e la funzione restituisce informazioni sul processo, non un modo per iniettarvi codice).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Shield — rilevamento open source dell'iniezione nei processi macOS (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — framework EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew - Perché le app Electron non possono conservare i tuoi segreti in modo riservato: opzione --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight - Rilevamento delle modifiche alle attività](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist - Una nuova versione del malware stealer MacSync per macOS prende di mira gli appassionati di criptovalute e gli sviluppatori](https://securelist.com/macsync-new-version/121383/)
- [6] [Riga di comando e ambiente Python — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
