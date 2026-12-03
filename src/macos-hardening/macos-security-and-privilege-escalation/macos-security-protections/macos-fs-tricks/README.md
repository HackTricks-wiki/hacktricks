# <span class="translation-source-anchor" id="macos-fs-tricks"></span>Trucchi del file system di macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>Combinazioni di permessi POSIX

Per una **directory**, i tre bit di permesso hanno un significato diverso rispetto a un file normale. `chmod(1)` chiama il bit di esecuzione «**ricerca**» quando è applicato a una directory:<sup>[[2]](#references)</sup>

> `0100` Per i file, consente l'esecuzione da parte del proprietario. Per le directory, consente al proprietario di **cercare** nella directory.

- **lettura** - è possibile **elencare** le voci della directory (visualizzarne i nomi).
- **scrittura** - è possibile **creare, rinominare ed eliminare voci** nella directory. Si noti che questa è una proprietà della directory *contenitrice* , non del file: è possibile eliminare un file che non si può leggere o modificare, purché si possa scrivere nella directory padre.
  - Per eliminare una **sottodirectory** , questa deve essere vuota; ciò richiede a sua volta permessi sufficienti per rimuovere tutto ciò che contiene.
  - Se la directory ha lo **sticky bit** (`S_ISVTX`, come `/tmp`), questa operazione è limitata: POSIX stabilisce che un processo può rimuovere o rinominare file al suo interno solo se è proprietario del file, proprietario della directory o dispone dei privilegi appropriati.<sup>[[1]](#references)</sup>
- **esecuzione / ricerca** - è **consentito attraversare** la directory. La risoluzione dei nomi di percorso individua ciascun componente «nella directory specificata dal componente precedente», quindi **perdere i permessi di ricerca su un qualsiasi componente del prefisso del percorso rende irraggiungibile tramite percorso tutto ciò che si trova al di sotto**, anche se il file finale è leggibile da tutti.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>Combinazioni pericolose

**Come sovrascrivere un file/una cartella di proprietà di root**, ma:

- Il **proprietario della directory** padre lungo il percorso è l'utente
- Il **proprietario della directory** padre lungo il percorso è un **gruppo di utenti** con **accesso in scrittura**
- Un **gruppo** di utenti ha accesso in **scrittura** al **file**

Con una qualsiasi delle combinazioni precedenti, un aggressore potrebbe **inserire** un **collegamento simbolico/rigido** nel percorso previsto per ottenere una scrittura arbitraria con privilegi elevati.

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>Caso speciale delle cartelle root R+X

Questo deriva direttamente dalla regola di risoluzione dei nomi di percorso descritta sopra. Se una **directory concede R+X solo a root**, nessun altro può raggiungere i file al suo interno *tramite percorso* , ma i **bit di permesso dei file stessi potrebbero comunque essere permissivi**. L'unico ostacolo è la directory.

Quindi, qualsiasi meccanismo che consenta di portare il file **fuori da quella directory** — ad esempio un processo privilegiato che **sposta/rinomina/copia** un percorso scelto dall'aggressore in una posizione che è possibile *attraversare* — consente una lettura arbitraria senza dover mai aggirare i permessi del file stesso:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

Cercate programmi privilegiati che spostano file (programmi di installazione, strumenti di rotazione dei log, raccoglitori di arresti anomali/diagnostica, funzionalità di backup ed «esportazione») e che accettano un percorso sorgente fornito da un utente con privilegi inferiori.

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>Collegamento simbolico / collegamento rigido

### <span class="translation-source-anchor" id="permissive-filefolder"></span>File/cartella con permessi permissivi

Se un processo privilegiato scrive dati in un **file** che potrebbe essere **controllato** da un **utente con privilegi inferiori** o che potrebbe essere stato **creato in precedenza** da un utente con privilegi inferiori. L’utente potrebbe semplicemente **indirizzarlo a un altro file** tramite un collegamento simbolico o fisico, e il processo con privilegi scriverà su quel file.

Controlla le altre sezioni per individuare i casi in cui un utente malintenzionato potrebbe **sfruttare una scrittura arbitraria per aumentare i privilegi**.

### <span class="translation-source-anchor" id="open-o_nofollow"></span>Apri `O_NOFOLLOW`

Secondo [`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html): *«Se nella maschera viene usato `O_NOFOLLOW` e il file di destinazione passato a `open()` è un collegamento simbolico, la chiamata a `open()` fallirà.»* Viene controllato solo il componente **finale** — ogni componente **intermedio** viene comunque risolto e seguito. Quindi, uno sviluppatore che ha «protetto» una scrittura con `O_NOFOLLOW` può comunque essere attaccato tramite un collegamento simbolico inserito in una qualsiasi **directory padre** del percorso di destinazione.<sup>[[3]](#references)</sup>

La stessa pagina man documenta i flag che risolvono davvero il problema:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *«se ... un qualsiasi componente del percorso passato a `open()` è un collegamento simbolico, la chiamata a `open()` fallirà.»*
- **`O_RESOLVE_BENEATH`** — *«se ... la risoluzione del percorso specificato esce dalla directory associata al descrittore di file, la chiamata a `openat()` fallirà.»*

Altrimenti, le opzioni rimanenti per impedire la sostituzione dei collegamenti simbolici lungo il percorso sono usare `openat()` relativamente a un descrittore di directory già convalidato, oppure `realpath()` e una nuova convalida.

## .fileloc

I file con estensione **`.fileloc`** possono rimandare ad altre applicazioni o file binari; quando vengono aperti, sarà l’applicazione o il file binario a essere eseguito.\
Esempio:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>Descrittori di file

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>Perdita di descrittori di file (senza `O_CLOEXEC`)

Se una chiamata a `open` non include il flag `O_CLOEXEC`, il descrittore di file viene ereditato dal processo figlio. Pertanto, se un processo con privilegi apre un file privilegiato ed esegue un processo controllato dall’utente malintenzionato, quest’ultimo **erediterà il descrittore di file del file privilegiato**.

L’esempio classico è la **`DYLD_PRINT_TO_FILE`** ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld` rispettava `DYLD_PRINT_TO_FILE=/path` anche nei **binari con restrizioni (suid root)**, perché quella specifica variabile veniva analizzata al di fuori di `processDyldEnvironmentVariable()`.
- Eseguiva `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)`, quindi **creava un file di proprietà di root in un percorso arbitrario**.
- Il descrittore di file **non veniva mai chiuso e non aveva il flag close-on-exec**, quindi ogni processo figlio del binario suid ereditava un **descrittore di file scrivibile relativo a un file di proprietà di root**.
- Ad esempio, eseguendo `DYLD_PRINT_TO_FILE=/etc/target suid_binary` e leggendo poi nel processo figlio il numero del descrittore ereditato, si otteneva la possibilità di scrivere arbitrariamente su file di proprietà di root; persino `fcntl(fd, F_SETFL, 0)` cancellava `O_APPEND`, consentendo di sovrascrivere anziché aggiungere.

Lo stesso schema si presenta ogni volta che un processo con privilegi apre un file **prima** di eseguire con `exec` qualcosa che controlli (strumenti ausiliari, editor in stile `crontab` avviati tramite `$EDITOR`, file di log o debug aperti usando un percorso specificato da una variabile d’ambiente...). Elenca i descrittori di file ereditati con:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

Qualsiasi descrittore sopra `2` che punta a un file che non puoi aprire autonomamente costituisce una primitiva di scrittura (o lettura) arbitraria.

## <span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>Evita i trucchi con gli attributi estesi di quarantena

### <span class="translation-source-anchor" id="remove-it"></span>Rimuovilo

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>Flag uchg / uchange / uimmutable

Se un file/una cartella ha questo attributo immutabile, non sarà possibile applicarvi un xattr

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>File system senza supporto per gli xattr

Non tutti i file system che macOS può montare memorizzano nativamente gli **attributi estesi** . HFS+ e APFS sì; **FAT32, exFAT e (la maggior parte dei) montaggi NFS no** — macOS li simula scrivendo un file laterale **AppleDouble** denominato `._<filename>` ([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)).<sup>[[5]](#references)</sup>

Questo è importante per la quarantena, perché l'xattr sopravvive solo se può essere effettivamente scritto **e riletto** dallo stesso volume:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

Se in seguito il volume viene letto tramite un percorso che ignora il file associato `._` (o se questo viene rimosso/eliminato), il file arriva **senza un flag di quarantena** — e un `.app` non in quarantena è sufficiente per evadere l'App Sandbox, come illustrato in [Debug e bypass della sandbox di macOS](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute).

### <span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>Comportamento di quarantena di writeextattr ACL e AppleDouble

Per l'esempio ACL `writeextattr`, il meccanismo AppleDouble `com.apple.acl.text` e i passaggi per creare e convalidare il file laterale, consulta [Riproduzione del bypass della quarantena tramite AppleDouble/ACL](macos-appledouble-acl-quarantine-bypass.md).

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>Eludere i controlli della firma

### <span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>Eludere i controlli dei binari della piattaforma

Alcuni controlli di sicurezza verificano se il binario è un **binario della piattaforma**, ad esempio per consentire la connessione a un servizio XPC. Tuttavia, come illustrato in un bypass in https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/, è possibile eludere questo controllo procurandosi un binario della piattaforma (come /bin/ls) e iniettando l'exploit tramite dyld usando una variabile d'ambiente variabile `DYLD_INSERT_LIBRARIES`.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>Eludere i flag `CS_REQUIRE_LV` e `CS_FORCED_LV`

È possibile che un binario in esecuzione modifichi i propri flag per eludere i controlli, ad esempio con codice come:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>Eludere le firme del codice

I bundle contengono il file **`_CodeSignature/CodeResources`** , che include l'**hash** di ogni singolo **file** nel **bundle**. Nota che anche l'hash di CodeResources è **incorporato nell'eseguibile**, quindi non possiamo modificarlo.

Tuttavia, ci sono alcuni file la cui firma non viene controllata: nel plist sono contrassegnati dalla chiave omit, ad esempio:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

È possibile calcolare la firma di una risorsa dalla riga di comando con:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>Montare i file DMG

Un utente può montare un file DMG personalizzato, creato persino sopra alcune cartelle esistenti. Ecco come creare un pacchetto DMG personalizzato con contenuti personalizzati:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

Di solito macOS monta i dischi comunicando con il servizio Mach `com.apple.DiskArbitrarion.diskarbitrariond` (fornito da `/usr/libexec/diskarbitrationd`). Se si aggiunge il parametro `-d` al file plist di LaunchDaemons e lo si riavvia, i log verranno registrati in `/var/log/diskarbitrationd.log`.\
Tuttavia, è possibile usare strumenti come `hdik` e `hdiutil` per comunicare direttamente con il kext `com.apple.driver.DiskImages`.

## <span class="translation-source-anchor" id="arbitrary-writes"></span>Scritture arbitrarie

### <span class="translation-source-anchor" id="periodic-sh-scripts"></span>Script sh periodici

Se il tuo script può essere interpretato come uno **script shell** , potresti sovrascrivere lo script shell **`/etc/periodic/daily/999.local`** , che verrà eseguito ogni giorno.

Puoi **simulare** l'esecuzione di questo script con: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>Demoni

Scrivi un **LaunchDaemon** arbitrario, come **`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** , con un plist che esegua uno script arbitrario, ad esempio:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

Genera semplicemente lo script `/Applications/Scripts/privesc.sh` con i **comandi** che vuoi eseguire come root.

### <span class="translation-source-anchor" id="sudoers-file"></span>File Sudoers

Se hai la possibilità di **scrivere file arbitrariamente**, potresti creare un file nella cartella **`/etc/sudoers.d/`** per concederti i privilegi **sudo** .

### <span class="translation-source-anchor" id="path-files"></span>File PATH

Il file **`/etc/paths`** è uno dei principali punti in cui viene popolata la variabile d'ambiente PATH. Per sovrascriverlo devi essere root, ma se uno script eseguito da un **processo privilegiato** lancia un **comando senza specificarne il percorso completo**, potresti riuscire a **dirottarlo** modificando questo file.

Puoi anche scrivere file in **`/etc/paths.d`** per aggiungere nuove cartelle alla variabile d'ambiente `PATH`.

### cups-files.conf

Questa tecnica è stata usata in [questa analisi tecnica](https://www.kandji.io/blog/macos-audit-story-part1).<sup>[[8]](#references)</sup>

Crea il file `/etc/cups/cups-files.conf` con il contenuto seguente:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

In questo modo verrà creato il file `/etc/sudoers.d/lpe` con i permessi 777. Il testo superfluo alla fine serve a innescare la creazione del log degli errori.

Quindi, scrivi in `/etc/sudoers.d/lpe` la configurazione necessaria per elevare i privilegi, ad esempio `%staff ALL=(ALL) NOPASSWD:ALL`.

Quindi modifica di nuovo il file `/etc/cups/cups-files.conf` impostando `LogFilePerm 700`, affinché il nuovo file sudoers diventi valido eseguendo `cupsctl`.

### <span class="translation-source-anchor" id="sandbox-escape"></span>Evasione dalla sandbox

È possibile evadere dalla sandbox di macOS tramite una scrittura arbitraria nel file system. Per alcuni esempi, consulta la pagina [Avvio automatico su macOS](../../../../macos-auto-start-locations.md), ma un metodo comune consiste nello scrivere un file di preferenze di Terminale in `~/Library/Preferences/com.apple.Terminal.plist` che esegua un comando all'avvio e richiamarlo con `open`.

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>Generare file scrivibili come altri utenti

Un espediente molto comune per l'escalation dei privilegi consiste nel fare in modo che un **processo privilegiato crei un file per te** in una directory che controlli, mantenendo poi **l'accesso in scrittura** a quel file. Sono necessari due elementi:

1. Una directory di tua proprietà (o in cui puoi impostare un'**ACL ereditabile**), così che qualsiasi elemento creato al suo interno erediti i tuoi permessi.
2. Un processo privilegiato/`suid` a cui si possa indicare **dove** creare un file, in genere tramite una variabile d'ambiente di debug/log, un file di configurazione o l'API XPC di un helper.

La parte dell'**ACL ereditabile** è ciò che rende il file creato scrivibile da te, anche se è di proprietà di un altro utente. I flag di ereditarietà `file_inherit` / `directory_inherit` sono documentati in [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html):<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

Ora qualsiasi file creato da un processo privilegiato all'interno di `$DIRNAME` è **scrivibile da te**. Se quella directory è anche un percorso da cui in seguito viene **eseguito qualcosa come root** (`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, una directory LaunchDaemon...), questo comporta un'escalation diretta a root. Consulta le sezioni [File sudoers](#sudoers-file) e [cups-files.conf](#cups-filesconf) qui sopra per sapere cosa scrivere una volta ottenuto il file.

Per un esempio completo della catena «una variabile d'ambiente fa creare un file a un processo root e l'FD trapela fino a te», consulta la sezione [FD trapelato (senza `O_CLOEXEC`)](#leak-fd-no-o_cloexec) qui sopra.

## <span class="translation-source-anchor" id="posix-shared-memory"></span>Memoria condivisa POSIX

La **memoria condivisa POSIX** consente ai processi nei sistemi operativi conformi a POSIX di accedere a un'area di memoria comune, facilitando comunicazioni più rapide rispetto ad altri metodi di comunicazione tra processi. Consiste nel creare o aprire un oggetto di memoria condivisa con `shm_open()`, impostarne le dimensioni con `ftruncate()` e mapparlo nello spazio degli indirizzi del processo usando `mmap()`. I processi possono quindi leggere e scrivere direttamente in quest'area di memoria. Per gestire gli accessi concorrenti e prevenire il danneggiamento dei dati, spesso si usano meccanismi di sincronizzazione come mutex o semafori. Infine, i processi rimuovono la mappatura e chiudono la memoria condivisa con `munmap()` e `close()`, e facoltativamente rimuovono l'oggetto di memoria con `shm_unlink()`. Questo sistema è particolarmente efficace per una IPC rapida ed efficiente negli ambienti in cui più processi devono accedere velocemente ai dati condivisi.

<details>

<summary>Esempio di codice del produttore</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>Esempio di codice del consumatore</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>Descrittori protetti di macOS

I **descrittori protetti di macOS** sono una funzionalità di sicurezza introdotta in macOS per migliorare la sicurezza e l'affidabilità delle **operazioni sui descrittori di file** nelle applicazioni utente. Questi descrittori protetti consentono di associare ai descrittori di file restrizioni specifiche, o «protezioni», applicate dal kernel.

Questa funzionalità è particolarmente utile per prevenire alcune categorie di vulnerabilità di sicurezza, come l'**accesso non autorizzato ai file** o le **condizioni di competizione**. Queste vulnerabilità si verificano, per esempio, quando un thread che accede a una descrizione di file **consente a un altro thread vulnerabile di accedervi** , oppure quando un descrittore di file viene **ereditato** da un processo figlio vulnerabile. Alcune funzioni relative a questa funzionalità sono:

- `guarded_open_np`: apre un descrittore di file con una protezione
- `guarded_close_np`: lo chiude
- `change_fdguard_np`: Modifica i flag di protezione su un descrittore (anche rimuovendo la protezione)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [POSIX.1-2024 — Definizioni di base, cap. 4 (Permessi di accesso ai file, protezione delle directory, risoluzione dei percorsi)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [Pagina man di `chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html) (bit di ricerca/esecuzione delle directory, flag di ereditarietà degli ACL)
- [3] [Pagina man di `open(2)`](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins - Escalation dei privilegi locali tramite DYLD_PRINT_TO_FILE in OS X 10.10](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (descrittore di file trapelato senza close-on-exec)
- [5] [The Eclectic Light Company - Quali file system e servizi cloud conservano gli attributi estesi?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) - Una nuova era delle evasioni della sandbox di macOS](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji - Alla scoperta delle vulnerabilità Apple: l'indagine su diskarbitrationd e storagekitd, parte 1](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
