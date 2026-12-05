# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>App macOS - Ispezione, debugging e fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Analisi statica

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump e nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (in precedenza jtool2)

Puoi [**scaricare disarm da qui**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Tieni presente che **`disarm`** può funzionare anche con file IM4P compressi (come `kernelcache`) ed estrarre solo le parti necessarie, oppure persino analizzare la parte richiesta senza estrarla.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### Codesign / ldid

> [!TIP]
> **`Codesign`** è disponibile su **macOS** , mentre **`ldid`** è disponibile su **iOS**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) è uno strumento utile per esaminare i file **.pkg** (programmi di installazione) e vedere cosa contengono prima di installarli.\
Questi programmi di installazione includono script bash `preinstall` e `postinstall`, che gli autori di malware sfruttano spesso per garantire la **persistenza** **del** **malware**.

### hdiutil

Questo strumento **monta** i file immagine disco Apple (`.dmg`) affinché possano essere esaminati prima di eseguire qualsiasi elemento:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Verrà montato in `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Binari compressi

- Controllare l'entropia elevata
- Controllare le stringhe (se ci sono pochissime stringhe comprensibili, il binario è compresso)
- Il packer UPX per macOS genera una sezione chiamata `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Analisi statica di Objective-C

### <span class="translation-source-anchor" id="metadata"></span>Metadati

> [!CAUTION]
> Tieni presente che i programmi scritti in Objective-C **mantengono** le dichiarazioni delle classi **quando vengono** **compilati** in [binari Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Tali dichiarazioni di classe **includono** il nome e il tipo di:

- Le interfacce definite
- I metodi dell'interfaccia
- Le variabili di istanza dell’interfaccia
- I protocolli definiti

Nota che questi nomi potrebbero essere offuscati per rendere più difficile il reverse engineering del binario.

### <span class="translation-source-anchor" id="function-calling"></span>Chiamata di funzione

Quando viene chiamata una funzione in un binario che usa Objective-C, il codice compilato, invece di chiamare direttamente la funzione, chiamerà **`objc_msgSend`**. Che a sua volta chiamerà la funzione finale:

![Metadati - Chiamata di funzione: quando viene chiamata una funzione in un binario che usa Objective-C, il codice compilato, invece di chiamare direttamente la funzione, chiamerà objc msgSend. Che a sua volta chiamerà...](<../../../images/image (305).png>)

I parametri previsti da questa funzione sono:

- Il primo parametro (**self**) è «un puntatore che punta all’**istanza della classe che deve ricevere il messaggio**». O, più semplicemente, è l’oggetto su cui viene invocato il metodo. Se il metodo è un metodo di classe, questo sarà un’istanza dell’oggetto classe (nel suo insieme), mentre per un metodo di istanza, self punterà a un’istanza della classe creata come oggetto.
- Il secondo parametro (**op**) è «il selettore del metodo che gestisce il messaggio». In parole più semplici, è semplicemente il **nome del metodo.**
- I parametri rimanenti sono tutti i **valori richiesti dal metodo** (op).

Scopri come **ottenere facilmente queste informazioni con `lldb` in ARM64** in questa pagina:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argomento**      | **Registro**                                                    | **(per) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1° argomento**  | **rdi**                                                         | **self: oggetto su cui viene invocato il metodo** |
| **2° argomento**  | **rsi**                                                         | **op: nome del metodo**                             |
| **3° argomento**  | **rdx**                                                         | **1º argumento del método**                         |
| **4.º argumento**  | **rcx**                                                         | **2.º argumento del método**                         |
| **5.º argumento**  | **r8**                                                          | **3.er argumento del método**                         |
| **6.º argumento**  | **r9**                                                          | **4.º argumento del método**                         |
| **7.º argumento en adelante** | <p><strong>rsp+</strong><br><strong>(en la pila)</strong></p> | **5.º argumento del método en adelante**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Volcar metadatos de Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) è uno strumento per eseguire il class dump dei binari Objective-C. Su GitHub è indicato per le dylib, ma funziona anche con gli eseguibili.

```bash
./dynadump dump /path/to/bin
```

Al momento della stesura, questo è **attualmente lo strumento che funziona meglio**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Herramientas habituales

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) è lo strumento originale per generare dichiarazioni di classi, categorie e protocolli in codice formattato Objective-C.

È obsoleto e non più mantenuto, quindi probabilmente non funzionerà correttamente.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) è uno strumento moderno e multipiattaforma per eseguire il class dump di Objective-C. Rispetto agli strumenti esistenti, iCDump può funzionare indipendentemente dall'ecosistema Apple ed espone binding Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Análisis estático de Swift

Con i binari Swift, grazie alla compatibilità con Objective-C, a volte è possibile estrarre le dichiarazioni con [class-dump](https://github.com/nygard/class-dump/), ma non sempre.

Con le righe di comando **`jtool -l`** o **`otool -l`** è possibile individuare diverse sezioni che iniziano con il prefisso **`__swift5`** :

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Ulteriori informazioni sulle [**informazioni memorizzate in queste sezioni sono disponibili in questo post del blog**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Inoltre, **i binari Swift possono contenere simboli** (ad esempio, le librerie devono memorizzare i simboli affinché le loro funzioni possano essere chiamate). I **simboli di solito contengono informazioni sul nome della funzione** e sugli attributi in una forma poco leggibile, quindi sono molto utili; esistono dei «**demangler»** in grado di recuperare il nome originale:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Analisi dinamica

> [!WARNING]
> **Non disabilitare SIP come passaggio predefinito per il debug.** Le build di sviluppo con `com.apple.security.get-task-allow` possono essere sottoposte a debug con SIP attivo. Prima di provare con LLDB, controlla l'eseguibile di destinazione con `codesign -d --entitlements :- /path/to/binary`. La sola entitlements per il debugger non concede l'accesso alle destinazioni protette da SIP.<sup>[[15]](#references)</sup>
>
> Un'app distribuita con il runtime rafforzato di solito non include `get-task-allow` e impedisce il collegamento del debugger. Se possibile, usa una build di debug fornita dallo sviluppatore; firmare nuovamente una copia temporanea può modificare il comportamento sottoposto a test. Se una destinazione protetta richiede di disabilitare SIP, usa una macchina o una VM dedicata ai test, anziché una macchina su cui fai affidamento.<sup>[[16]](#references)</sup>
>
> Le indicazioni precedenti per una destinazione protetta in un ambiente di test isolato elencavano queste alternative:
>
> Nota che per eseguire il debug dei binari è necessario disabilitare SIP (`csrutil disable` o `csrutil enable --without debug`) oppure copiare i binari in una cartella temporanea e rimuovere la firma con `codesign --remove-signature <binary-path>` oppure consentire il debug del binario (puoi usare [questo script](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Questo non è un requisito generale di SIP: preferisci una build di debug e tieni presente che copiare o modificare una firma può alterare il comportamento sottoposto a test.

> [!WARNING]
> Nota che per **strumentare i binari di sistema** (come `cloudconfigurationd`) su macOS, **SIP deve essere disabilitato** (la sola rimozione della firma non basta).

### <span class="translation-source-anchor" id="apis"></span>API

macOS espone alcune API interessanti che forniscono informazioni sui processi:

- `proc_info`: è l'API principale e fornisce molte informazioni su ciascun processo. Per ottenere informazioni sugli altri processi occorre essere root, ma non servono entitlements speciali né porte Mach.
- `libsysmon.dylib`: espone informazioni sui processi tramite funzioni XPC, ma chi la invoca deve avere l'entitlement `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot e microstackshot

La **tecnica dello stackshot** serve a catturare lo stato dei processi, inclusi gli stack di chiamate di tutti i thread in esecuzione. È particolarmente utile per il debug, l'analisi delle prestazioni e la comprensione del comportamento del sistema in un momento specifico. Su iOS e macOS, è possibile acquisire stackshot usando diversi strumenti e metodi, come gli strumenti **`sample`** e **`spindump`**.

### Sysdiagnose

Questo strumento (`/usr/bini/ysdiagnose`) raccoglie essenzialmente molte informazioni dal computer eseguendo decine di comandi diversi, come `ps`, `zprint`...

Deve essere eseguito come **root** e il demone `/usr/libexec/sysdiagnosed` dispone di entitlement molto interessanti, come `com.apple.system-task-ports` e `get-task-allow`.

Il relativo plist si trova in `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist` e dichiara 3 MachServices:

- `com.apple.sysdiagnose.CacheDelete`: elimina gli archivi meno recenti in /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: porta speciale 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: interfaccia in modalità utente tramite la classe Obj-C `Libsysdiagnose`. È possibile passare tre argomenti in un dizionario (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Log unificati

macOS genera log dettagliati, utili per analizzare il comportamento di un'applicazione.

Alcuni campi dei log contengono il tag `<private>` per nascondere informazioni che identificano l'utente o il dispositivo. Le istruzioni meno recenti talvolta descrivono l'installazione di un certificato per rendere visibili questi campi; le indicazioni di debug attuali prevedono invece l'uso di un profilo di configurazione con ambito esplicitamente definito e `Enable-Private-Data`, oppure di `OSLogPreferences` per singola applicazione, e il comportamento può variare a seconda del sottosistema e della versione di macOS. Le informazioni meno recenti su certificati e profili sono mantenute nei riferimenti. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Pannello sinistro

Nel pannello sinistro di Hopper è possibile visualizzare i simboli (**Etichette**) del binario, l'elenco delle procedure e delle funzioni (**Proc**) e le stringhe (**Str**). Non sono tutte le stringhe, ma quelle definite in varie sezioni del file Mach-O (come _cstring o_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Pannello centrale

Nel pannello centrale è possibile vedere il **codice disassemblato**. È possibile visualizzarlo come disassemblato **grezzo** , come **grafo**, come **decompilato** e come **binario** , facendo clic sull'icona corrispondente:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Facendo clic con il pulsante destro del mouse su un oggetto codice, è possibile visualizzare i **riferimenti a/da quell'oggetto** o persino modificarne il nome (non funziona nel pseudocodice decompilato):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Inoltre, **nella parte inferiore del pannello centrale è possibile inserire comandi Python**.

#### <span class="translation-source-anchor" id="right-panel"></span>Pannello destro

Nel pannello destro sono disponibili informazioni utili, come la **cronologia di navigazione** (per sapere come si è arrivati alla situazione corrente), il **grafo delle chiamate**, che mostra tutte le **funzioni che chiamano questa funzione** e tutte le funzioni **chiamate da questa funzione**, nonché informazioni sulle **variabili locali** .

### dtrace

Consente agli utenti di accedere alle applicazioni a un **livello molto basso** e offre loro un modo per **tracciare** i **programmi** e persino modificarne il flusso di esecuzione. DTrace usa **probe** **distribuite in tutto il kernel** , in punti quali l'inizio e la fine delle chiamate di sistema.

DTrace usa la funzione **`dtrace_probe_create`** per creare una probe per ogni chiamata di sistema. Queste probe possono essere attivate nei **punti di ingresso e di uscita di ciascuna chiamata di sistema**. L'interazione con DTrace avviene tramite /dev/dtrace, accessibile solo all'utente root.<sup>[[1]](#references)</sup>

> [!TIP]
> Per abilitare DTrace senza disattivare completamente la protezione SIP, puoi eseguire in modalità di ripristino: `csrutil enable --without dtrace`
>
> Puoi anche eseguire **`dtrace`** o **`dtruss`** sui binari che **hai compilato**.

Le probe disponibili di dtrace si possono ottenere con:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Il nome della probe è composto da quattro parti: provider, modulo, funzione e nome (`fbt:mach_kernel:ptrace:entry`). Se non specifichi una parte del nome, DTrace la considererà un carattere jolly.

Per configurare DTrace in modo da attivare le probe e specificare quali azioni eseguire quando vengono attivate, è necessario usare il linguaggio D.

Una spiegazione più dettagliata e altri esempi sono disponibili in [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Esempi

Esegui `man -k dtrace` per elencare gli **script DTrace disponibili**. Esempio: `sudo dtruss -n binary`

- In linea

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- script

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

È una funzionalità di tracciamento del kernel. I codici documentati si trovano in **`/usr/share/misc/trace.codes`**.

Strumenti come `latency`, `sc_usage`, `fs_usage` e `trace` lo usano internamente.

Per interfacciarsi con `kdebug` si usa `sysctl` tramite lo spazio dei nomi `kern.kdebug`; le MIB da usare si trovano in `sys/sysctl.h`, mentre le funzioni sono implementate in `bsd/kern/kdebug.c`.

Per interagire con kdebug tramite un client personalizzato, di solito si seguono questi passaggi:

- Rimuovere le impostazioni esistenti con KERN_KDSETREMOVE
- Impostare la traccia con KERN_KDSETBUF e KERN_KDSETUP
- Usare KERN_KDGETBUF per ottenere il numero di voci del buffer
- Rimuovere il proprio client dalla traccia con KERN_KDPINDEX
- Abilita il tracing con KERN_KDENABLE
- Leggi il buffer chiamando KERN_KDREADTR
- Per associare ogni thread al relativo processo, chiama KERN_KDTHRMAP.

Per ottenere queste informazioni è possibile usare lo strumento Apple **`trace`** oppure lo strumento personalizzato [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Nota che Kdebug è disponibile per un solo cliente alla volta.** Pertanto, è possibile eseguire un solo strumento basato su k-debug alla volta.

### ktrace

Le API `ktrace_*` provengono da `libktrace.dylib`, che funge da wrapper per quelle di `Kdebug`. Un client può quindi semplicemente chiamare `ktrace_session_create` e `ktrace_events_[single/class]` per impostare callback su codici specifici, quindi avviare il tutto con `ktrace_start`.

Puoi usare questo strumento anche con **SIP attivato**

Puoi usare l'utility `ktrace` come client:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Oppure `tailspin`.

### kperf

Viene usato per eseguire la profilazione a livello kernel ed è basato sulle chiamate di `Kdebug`.

In pratica, viene controllata la variabile globale `kernel_debug_active` e, se è impostata, viene chiamato `kperf_kdebug_handler` con il codice `Kdebug` e l'indirizzo del frame del kernel che effettua la chiamata. Se il codice `Kdebug` corrisponde a uno di quelli selezionati, vengono recuperate le «azioni» configurate come bitmap (per le opzioni, consulta `osfmk/kperf/action.h`).

Anche Kperf dispone di una tabella MIB sysctl: (come root) `sysctl kperf`. Il codice è disponibile in `osfmk/kperf/kperfbsd.c`.

Inoltre, un sottoinsieme delle funzionalità di Kperf è presente in `kpc`, che fornisce informazioni sui contatori delle prestazioni della macchina.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) è uno strumento molto utile per controllare le azioni relative ai processi che un processo esegue (ad esempio, monitorare quali nuovi processi crea).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) è uno strumento che stampa le relazioni tra i processi.\
Devi monitorare il tuo Mac con un comando come **`sudo eslogger fork exec rename create > cap.json`** (il terminale da cui lo avvii deve avere FDA). Puoi quindi caricare il file JSON in questo strumento per visualizzare tutte le relazioni:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) monitora gli eventi dei file, come la creazione, la modifica e l'eliminazione.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) è uno strumento con interfaccia grafica che gli utenti Windows potrebbero conoscere per l’aspetto e le funzionalità simili a _Procmon_ di Microsoft Sysinternals. Questo strumento consente di avviare e interrompere la registrazione di vari tipi di eventi, di filtrare gli eventi per categorie quali file, processi, rete e così via, e di salvare gli eventi registrati in formato JSON.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) fa parte degli strumenti per sviluppatori di Xcode e serve a monitorare le prestazioni delle applicazioni, individuare le perdite di memoria e tracciare le attività del filesystem.

![Crescendo - Apple Instruments: Apple Instruments fa parte degli strumenti per sviluppatori di Xcode e serve a monitorare le prestazioni delle applicazioni, individuare le perdite di memoria e tracciare le attività del filesystem](<../../../images/image (1138).png>)

### fs_usage

Consente di seguire le azioni eseguite dai processi:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) è utile per visualizzare le **librerie** utilizzate da un binario, i **file** che utilizza e le connessioni di **rete** .\
Inoltre, verifica i processi del binario con **virustotal** e mostra informazioni sul binario.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

In [**questo post del blog**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) trovi un esempio di come **eseguire il debug di un daemon in esecuzione** che ha utilizzato **`PT_DENY_ATTACH`** per impedire il debug anche quando SIP era disabilitato.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` è una richiesta `ptrace(2)` specifica di Darwin, con valore **31** (`0x1f`); gli altri argomenti vengono ignorati. Un processo può invocarla direttamente, senza eseguire un fork, per impedire il successivo tracciamento da parte del processo padre.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Stato di XNU e ordine delle chiamate

Il risultato dipende da quale richiesta `ptrace` raggiunge per prima XNU:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB si collega per primo:** `debugserver` usa `PT_ATTACHEXC`; XNU lo converte in `PT_ATTACH`, esegue l’autorizzazione `KAUTH_PROCESS_CANTRACE` e imposta `P_LTRACED` sul processo di destinazione. Una successiva richiesta `PT_DENY_ATTACH` rileva quel flag e termina il processo di destinazione con `W_EXITCODE(ENOTSUP, 0)`, che LLDB mostra normalmente come stato **45** (`0x2d`).
- **Il processo di destinazione nega per primo:** XNU imposta `P_LNOATTACH`. Un successivo tentativo di collegamento viene rifiutato dall’autorizzazione per il tracciamento dei processi; il percorso di errore del collegamento rileva `P_LNOATTACH` e invia `SIGSEGV` al processo che tenta il collegamento, il che può apparire in LLDB come una connessione `debugserver` interrotta.

Per distinguere questi percorsi, abilita la registrazione di `debugserver` prima di avviarlo o di collegarti e controlla le sue richieste `ptrace`:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Identificazione e aggiramento statici su ARM64

In un Mach-O ARM64 non offuscato, individua lo stub importato `_ptrace` ed esamina i punti in cui viene chiamato. Il primo argomento intero viene passato in `w0`, quindi questa sequenza rivela direttamente la richiesta anti-debug. L’assenza dell’importazione non è una prova conclusiva, perché il codice può risolvere `ptrace` dinamicamente. Un `_sysctl` importato può anche indicare controlli anti-debug, sebbene possa essere risolto dinamicamente.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Nel campione mostrato, modificare l'immediato da `0x1f` a `0x0` cambia la richiesta in `PT_TRACE_ME` e consente al programma di proseguire in LLDB. Si tratta di un **aggiramento specifico del campione**, non di un no-op generico: esamina i controlli sul valore restituito e il flusso di controllo del chiamante prima di decidere se modificare la richiesta, saltare la chiamata o forzare un ritorno riuscito.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** è lo **strumento di fatto** per il **debugging** dei binari **macOS**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Puoi impostare lo stile Intel quando usi lldb creando nella tua cartella home un file chiamato **`.lldbinit`** con la riga seguente:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> In lldb, scarica un processo con `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Comando</strong></td><td><strong>Descrizione</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Avvia l'esecuzione, che continuerà fino al raggiungimento di un punto di interruzione o alla terminazione del processo.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Avvia l'esecuzione e si ferma al punto di ingresso.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Continua l'esecuzione del processo sottoposto a debug.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Esegue l'istruzione successiva. Questo comando salta le chiamate di funzione.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Esegue l'istruzione successiva. A differenza del comando <code>nexti</code>, questo comando entra nelle chiamate di funzione.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Esegue le istruzioni rimanenti nella funzione corrente (frame), ritorna e si arresta.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Mette in pausa l'esecuzione. Se il processo è stato avviato (<code>r</code>) o ripreso (<code>c</code>), viene arrestato nel punto in cui si trova.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Qualsiasi funzione chiamata main</p>
<p><code>b &lt;binname&gt;`main</code> # Funzione principale del binario</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Funzione principale del binario indicato binario</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Qualsiasi metodo di NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Interrompe l'esecuzione in tutte le funzioni di quella libreria</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Elenco dei punti di interruzione</p>
<p><code>br e/dis &lt;num&gt;</code> # Abilita/disabilita il punto di interruzione</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Visualizza la guida per il comando dei punti di interruzione</p>
<p><code>help memory write</code> # Visualizza la guida per la scrittura in memoria</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Visualizza la memoria come stringa con terminazione null.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Visualizza la memoria come istruzione assembly.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Visualizza la memoria come byte.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Stampa l’oggetto a cui fa riferimento il parametro.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>La maggior parte delle API o dei metodi Apple Objective-C restituisce oggetti e dovrebbe quindi essere visualizzata con il comando «print object» (<code>po</code>) Se <code>po</code> non produce risultati significativi, usa <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Scrive AAAA a quell’indirizzo<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Scrive AAAA all’indirizzo
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Disassembla la funzione corrente</p>
<p><code>dis -n &lt;funcname&gt;</code> # Disassembla una funzione</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Disassembla una funzione<br>
<code>dis -c 6</code> # Disassembla sei righe<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Disassembla da un indirizzo all’altro<br>
<code>dis -p -c 4</code> # Inizia a disassemblare dall’indirizzo corrente</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Esamina un array di tre componenti nel registro <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Stampa una mappa della memoria del processo corrente.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Ottiene l’indirizzo di ogni simbolo di CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Quando si chiama la funzione **`objc_sendMsg`** , il registro **rsi** contiene il **nome del metodo** come stringa null-terminata (“C”). Per stampare il nome tramite lldb, esegui:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Analisi anti-dinamica

#### <span class="translation-source-anchor" id="vm-detection"></span>Rilevamento di VM

- Il comando **`sysctl hw.model`** restituisce normalmente un identificatore del modello Mac sull'hardware fisico e può restituire un valore diverso in una VM.<sup>[[3]](#references)</sup>
- Alcuni malware provano a rilevare una VM alterando i valori di **`hw.logicalcpu`** e **`hw.physicalcpu`** .<sup>[[4]](#references)</sup>
- Prima di decomprimere lo stadio successivo, un loader può anche interrogare `kern.hv_vmm_present` e `machdep.cpu.brand_string` tramite `sysctl` per verificare la presenza di una VM. Questi controlli integrano, anziché sostituire, la verifica dell'associazione di un debugger descritta qui sotto.<sup>[[20]](#references)</sup>
- Alcuni malware possono anche **rilevare** se la macchina è basata su **VMware** in base all'indirizzo MAC (00:50:56).
- È anche possibile verificare **se un processo è sottoposto a debug** con un semplice codice come il seguente:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Può anche invocare la chiamata di sistema `ptrace` con il flag `PT_DENY_ATTACH`. Questo impedisce a un debugger di collegarsi e tracciare il processo. Consulta la [sezione PT_DENY_ATTACH](#page-title) per il comportamento di XNU, dipendente dall'ordine, i log di `debugserver` e la procedura di patching ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Può anche invocare la chiamata di sistema **`ptrace`** con il flag **`PT_DENY_ATTACH`** . Consulta la [sezione PT_DENY_ATTACH](#page-title) per il comportamento di XNU, dipendente dall'ordine, i log di `debugserver` e la procedura di patching ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Puoi verificare se le funzioni **`sysctl`** o **`ptrace`** sono **importate** (ma il malware potrebbe importarle dinamicamente).
  - Come riportato in questo articolo, “[Eludere le tecniche anti-debug: varianti di ptrace su macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_Il messaggio Process # exited with **status = 45 (0x0000002d)** è solitamente un chiaro indizio che il bersaglio del debug usa **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Passaggio del processo `fork()`

Un processo può eludere un debugger che rimane collegato al PID originale chiamando `fork()` vicino all'avvio, terminando il processo padre (`fork()` restituisce un PID figlio positivo) e proseguendo la logica protetta solo nel processo figlio (`fork()` restituisce `0`). La risoluzione di `fork` con `dlsym(RTLD_DEFAULT, "fork")` elimina anche il punto di chiamata diretto a `_fork`, ma si tratta soltanto di un ostacolo all'analisi: la stringa contenente il nome del simbolo e il flusso di dati della risoluzione dinamica restano visibili nel binario Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

Su arm64, individua questo schema seguendo il flusso dei dati anziché gli indirizzi fissi: i primi due argomenti di `dlsym` vengono passati in `x0` e `x1`, `RTLD_DEFAULT` può comparire come `-2` (ad esempio, `movn x0, #1`), e una coppia `adrp`/`add` costruisce comunemente l'indirizzo della stringa `"fork"`. Dopo la `bl` verso lo stub di `dlsym`, segui il puntatore restituito da `x0` attraverso il controllo di nullità e la memorizzazione fino a una successiva `blr` indiretta. Quindi segui il risultato di `fork()` in `w0`: zero seleziona la continuazione del processo figlio, mentre i valori positivi e `-1` selezionano il percorso del processo padre/di errore.<sup>[[13]](#references)[[14]](#references)</sup>

Una tecnica di bypass statica consiste nel sopprimere la chiamata indiretta e forzare il controllo del risultato esistente a selezionare il percorso del processo figlio. Ad esempio, se il compilatore ha generato la sequenza mostrata sotto, applica `blr` a `nop` e all'istruzione che memorizza il risultato, fornisci un risultato sintetico pari a zero e mantieni la logica di confronto e diramazione. L'applicazione prosegue quindi con il PID originale, senza creare un processo figlio; i registri delle istruzioni e le destinazioni dei salti devono essere adattati alla build analizzata.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Core dump

I core dump vengono creati se:

- il sysctl `kern.coredump` è impostato su 1 (valore predefinito)
- il processo non è suid/sgid oppure `kern.sugid_coredump` è impostato su 1 (il valore predefinito è 0)
- Il limite `AS_CORE` consente l'operazione. È possibile impedire la creazione di core dump eseguendo `ulimit -c 0` e riattivarla con `ulimit -c unlimited`.

In questi casi, i core dump vengono generati in base al sysctl `kern.corefile` e salvati solitamente in `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Test fuzz

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **analizza i processi che terminano in modo anomalo e salva su disco un rapporto sull'arresto anomalo**. Un rapporto sull'arresto anomalo contiene informazioni che possono **aiutare uno sviluppatore a diagnosticare** la causa dell'arresto.\
Per le applicazioni e gli altri processi **in esecuzione nel contesto launchd per utente**, ReportCrash viene eseguito come LaunchAgent e salva i rapporti sull'arresto anomalo in `~/Library/Logs/DiagnosticReports/` dell'utente.\
Per i daemon, gli altri processi **in esecuzione nel contesto launchd di sistema** e gli altri processi privilegiati, ReportCrash viene eseguito come LaunchDaemon e salva i rapporti sull'arresto anomalo in `/Library/Logs/DiagnosticReports` del sistema.

Se temi che i rapporti sull'arresto anomalo **vengano inviati ad Apple** , puoi disattivarli. In caso contrario, possono essere utili per **capire come si è arrestato un server**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Sospensione

Durante il fuzzing su macOS, impedisci al Mac di andare in sospensione:

- systemsetup -setsleep Mai
- pmset, Preferenze di Sistema
- [Mantenere attivo](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Disconnessione SSH

Se esegui fuzzing tramite una connessione SSH, è importante assicurarsi che la sessione non venga interrotta. Modifica quindi il file sshd_config con:

- TCPKeepAlive Sì
- Intervallo ClientAlive 0
- Numero massimo ClientAlive 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Gestori interni

**Consulta la pagina seguente** per scoprire come individuare l'app responsabile della **gestione dello schema o del protocollo specificato:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Enumerazione dei processi di rete

È utile per individuare i processi che gestiscono i dati di rete:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Oppure usa `netstat` o `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzzing stateful di Mach IPC

I servizi Mach esposti dai daemon privilegiati sono bersagli di fuzzing utili quando un client non privilegiato o in sandbox può ottenere un diritto di invio. Parti dalla voce `MachServices` del daemon in launchd e usa il [flusso di lavoro per l'analisi MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) per associare gli ID dei messaggi ai gestori. Prima di modificare i byte, imposta un breakpoint sulla routine server MIG mentre un client normale usa il servizio e salva i messaggi di richiesta validi come input seed. Mantieni i campi obbligatori dell'intestazione, le dimensioni dei messaggi e il layout dei descrittori affinché le mutazioni raggiungano il gestore invece di essere rifiutate immediatamente durante l'inoltro.<sup>[[17]](#references)</sup>

Molti gestori dipendono dalle chiamate precedenti. Fai inizializzare lo stato del servizio al harness, quindi usa ogni input di fuzzing come sequenza di **operazioni e argomenti**: invia richieste di configurazione (come open o create), conserva gli identificatori restituiti e usali nelle richieste successive. In questo modo il feedback sulla copertura può esplorare le transizioni di stato, invece di incappare ripetutamente nel controllo di oggetti non inizializzati.<sup>[[17]](#references)</sup>

Per un bersaglio closed-source, è possibile strumentare con Jackalope/TinyInst un harness in-process che chiama la routine di dispatch MIG. L'[harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) è un'implementazione concreta, non un harness pronto all'uso per altri servizi.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Verifica ogni crash tramite il percorso IPC reale.** Un harness che richiama direttamente il dispatch salta la convalida dei messaggi Mach da parte del kernel e può produrre falsi positivi, soprattutto se fornisce memoria fuori banda (OOL) o descrittori di porta non validi. Alloca memoria di supporto OOL valida nell'harness, quindi riproduci il caso di test ridotto tramite `mach_msg` da un client con l'accesso originale al servizio e verifica che il daemon continui a bloccarsi.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Fuzzer

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Funziona con gli strumenti CLI

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Funziona «**e basta**» con molti strumenti GUI per macOS. Alcune applicazioni hanno requisiti aggiuntivi, come nomi di file univoci, un'estensione specifica o la lettura dei file dal container sandbox (`~/Library/Containers/com.apple.Safari/Data`).

Alcuni esempi:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Altre informazioni sul fuzzing di macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Risposta agli incidenti in OS X: scripting e analisi](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Estate del fuzzing: macOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [L'arte del malware per Mac, Volume I: Analisi](https://taomm.org/)
- [4] [No Starch Press - L'arte del malware per Mac: guida all'analisi dei software dannosi](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - informazioni archiviate in questa sezione del post del blog](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Debug dei binari Apple che utilizzano Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Come sconfiggere le tecniche anti-debug: varianti di ptrace su macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Forum per sviluppatori Apple - Log strutturati di Xcode e `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Visualizzare i dati privati nel log unificato di macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Definizioni delle richieste di Apple XNU `ptrace.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Implementazione di Apple XNU `ptrace` in `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - Internals di ptrace: come impedisce l'aggancio del debugger](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - esempi di fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Tecnica anti-debug basata su dlsym e fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Autorizzazione per gli strumenti di debug](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Forum per sviluppatori Apple - Eseguire il debug di un'app di terze parti con protezione avanzata](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Superare la barriera del suono, parte I: fuzzing di CoreAudio con messaggi Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - Harness di CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Fuzzer Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Una nuova versione del malware per macOS MacSync prende di mira gli appassionati di criptovalute e gli sviluppatori](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
