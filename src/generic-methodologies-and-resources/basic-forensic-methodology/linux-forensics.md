# <span class="translation-source-anchor" id="linux-forensics"></span>Analisi forense di Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="raccolta-iniziale-delle-informazioni"></span><span class="translation-source-anchor" id="initial-information-gathering"></span>Raccolta iniziale di informazioni

### <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Innanzitutto, è consigliabile avere una **chiavetta USB** con **binari e librerie noti e affidabili** (puoi semplicemente procurarti ubuntu e copiare le cartelle _/bin_, _/sbin_, _/lib,_ e _/lib64_), quindi montare la chiavetta USB e modificare le variabili d'ambiente per usare quei binari:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Una volta configurato il sistema per usare binari affidabili e conosciuti, puoi iniziare a **estrarre alcune informazioni di base**:

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Informazioni sospette

Mentre raccogli le informazioni di base, dovresti verificare la presenza di anomalie come:

- I **processi root** di solito hanno PID bassi, quindi un processo root con un PID elevato potrebbe essere sospetto
- Controlla gli **accessi registrati** degli utenti senza una shell all'interno di `/etc/passwd`
- Controlla la presenza di **hash delle password** all'interno di `/etc/shadow` per gli utenti senza una shell

### <span class="translation-source-anchor" id="memory-dump"></span>Dump della memoria

Per acquisire la memoria del sistema in esecuzione, si consiglia di usare [**LiME**](https://github.com/504ensicsLabs/LiME).\
Per **compilarlo**, devi usare lo **stesso kernel** in uso sulla macchina vittima.

> [!TIP]
> Ricorda che **non puoi installare LiME né nient'altro** sulla macchina vittima, perché ciò apporterebbe diverse modifiche al sistema

Quindi, se hai una versione identica di Ubuntu, puoi usare `apt-get install lime-forensics-dkms`\
Negli altri casi, devi scaricare [**LiME**](https://github.com/504ensicsLabs/LiME) da GitHub e compilarlo con gli header del kernel corretti. Per **ottenere gli header del kernel esatti** della macchina vittima, puoi semplicemente **copiare la directory** `/lib/modules/<kernel version>` sulla tua macchina e poi **compilare** LiME usando quegli header:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME supporta 3 **formati**:

- Raw (ogni segmento viene concatenato agli altri)
- Padded (come Raw, ma con zeri nelle parti a destra)
- Lime (formato consigliato, con metadati

LiME può anche essere usato per **inviare il dump tramite la rete**, anziché memorizzarlo sul sistema, usando qualcosa come: `path=tcp:4444`

### <span class="translation-source-anchor" id="acquisizione-del-disco"></span><span class="translation-source-anchor" id="disk-imaging"></span>Acquisizione dell'immagine del disco

#### <span class="translation-source-anchor" id="shutting-down"></span>Spegnimento

Prima di tutto, dovrai **spegnere il sistema**. Non è sempre possibile, perché a volte il sistema è un server di produzione che l'azienda non può permettersi di spegnere.\
Ci sono **2 modi** per spegnere il sistema: uno **spegnimento normale** e uno **spegnimento "staccando la spina"**. Il primo consentirà ai **processi di terminare normalmente** e al **filesystem** di essere **sincronizzato**, ma darà anche a un eventuale **malware** la possibilità di **distruggere le prove**. Staccare la spina può comportare **una certa perdita di informazioni** (non molte, dato che abbiamo già acquisito un'immagine della memoria) e **il malware non avrà alcuna possibilità** di intervenire. Pertanto, se **sospetti** che possa esserci un **malware**, esegui semplicemente **`sync`** come **comando** sul sistema e stacca la spina.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Acquisizione di un'immagine del disco

È importante ricordare che, **prima di collegare il tuo computer a qualsiasi cosa relativa al caso**, devi assicurarti che venga **montata in sola lettura** per evitare di modificare qualsiasi informazione.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Pre-analisi dell'immagine del disco

Acquisizione di un'immagine del disco senza ulteriori dati.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Ricerca di malware noti

### <span class="translation-source-anchor" id="modified-system-files"></span>File di sistema modificati

Linux offre strumenti per verificare l'integrità dei componenti di sistema, fondamentali per individuare file potenzialmente problematici.<sup>[[1]](#references)</sup>

- **Sistemi basati su RedHat**: usa `rpm -Va` per un controllo completo.
- **Sistemi basati su Debian**: usa `dpkg --verify` per una verifica iniziale, seguita da `debsums | grep -v "OK$"` (dopo aver installato `debsums` con `apt-get install debsums`) per individuare eventuali problemi.

### <span class="translation-source-anchor" id="rilevatori-di-malwarerootkit"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Strumenti di rilevamento di malware/rootkit

Leggi la pagina seguente per conoscere gli strumenti che possono essere utili per individuare malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="cerca-i-programmi-installati"></span><span class="translation-source-anchor" id="search-installed-programs"></span>Ricerca dei programmi installati

Per cercare efficacemente i programmi installati sui sistemi Debian e RedHat, valuta l'uso dei log e dei database di sistema insieme a controlli manuali nelle directory più comuni.<sup>[[1]](#references)</sup>

- Su Debian, esamina _**`/var/lib/dpkg/status`**_ e _**`/var/log/dpkg.log`**_ per ottenere dettagli sulle installazioni dei pacchetti, usando `grep` per filtrare le informazioni specifiche.
- Gli utenti RedHat possono interrogare il database RPM con `rpm -qa --root=/mntpath/var/lib/rpm` per elencare i pacchetti installati.

Per individuare il software installato manualmente o al di fuori di questi gestori di pacchetti, esplora directory come _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ e _**`/sbin`**_. Combina gli elenchi delle directory con comandi specifici del sistema per identificare gli eseguibili non associati a pacchetti noti, rendendo più completa la ricerca di tutti i programmi installati.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recuperare-i-binari-in-esecuzione-eliminati"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Recuperare i file binari in esecuzione eliminati

Immagina un processo avviato da /tmp/exec e il cui file binario è stato poi eliminato. È possibile recuperarlo.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="triage-delle-syscall-con-sqlite-e-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Triage delle tracce delle syscall con SQLite e FTS5

Quando un processo è ancora in esecuzione o può essere rieseguito in laboratorio, **`strace`** può fornire rapidamente una traccia del suo comportamento senza richiedere moduli del kernel o una telemetria EDR completa. Per le tracce di grandi dimensioni, evita di leggere direttamente il log grezzo o di incollarlo in un LLM: archivialo in un database **SQLite** e interroga solo il sottoinsieme minimo di dati necessario.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Collegare `strace` a un processo ne modifica i tempi di esecuzione e può influire sulle race condition o su altri bug sensibili ai tempi. Quando possibile, preferisci riprodurre il problema su una copia o in un sistema di laboratorio.

### <span class="translation-source-anchor" id="capture"></span>Acquisizione

Per un nuovo processo:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Per un processo in esecuzione:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Opzioni utili:

- `-ff`: segue i fork/thread e mantiene separati gli output per processo
- `-ttt`: usa timestamp epoch per facilitare la correlazione con la timeline
- `-yy`: risolve i file descriptor nei percorsi o socket sottostanti, quando possibile
- `-s 4096`: evita il troncamento dei percorsi lunghi e degli argomenti buffer

### <span class="translation-source-anchor" id="normalize"></span>Normalizzazione

Uno schema pratico prevede una riga per ogni syscall e una riga per ogni argomento:

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Questo evita di cercare di appiattire righe di syscall eterogenee in un’unica tabella larga e mantiene prevedibili le operazioni di join durante il triage.

### <span class="translation-source-anchor" id="indicizza-gli-argomenti-ricchi-di-testo-con-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indicizzare gli argomenti ricchi di testo con FTS5

La ricerca ingenua di percorsi con `LIKE "%...%"` diventa molto lenta su trace di grandi dimensioni. Crea invece un indice FTS5 per il testo degli argomenti e usalo per le ricerche:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Esempio: recuperare l'attività dei file in `/tmp` senza esaminare ogni riga:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="investigazioni-ad-alto-segnale"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Indagini ad alto valore informativo

- **Hijacking del PATH / falso sudo**: cerca scritture e attività `chmod`/`rename` in `~/.local/bin/`, poi correlale con successive `execve` di nomi che sembrano riferirsi a comandi privilegiati, come `sudo`.
- **TOCTOU sui file temporanei**: usa lo stesso percorso `/tmp/...` come punto di partenza per correlare `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` e `execve`, così da individuare gli intervalli tra controllo e utilizzo.
- **Causa principale del crash**: correla `mmap` di un file con scritture o troncamenti dello stesso inode/percorso da parte di un altro processo, poi esamina la sequenza di segnali e terminazione per `SIGBUS`.
- **Recupero delle destinazioni di rete**: filtra `connect`, `sendto`, `sendmsg`, `recvfrom` e gli argomenti relativi ai socket per estrarre gli indirizzi IP e le porte dei peer.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Analisi delle tracce assistita da LLM

Se vuoi l'assistenza di un LLM, forniscigli un handle SQLite **di sola lettura** e lo schema completo. Lascia che esegua query SQL direttamente, anziché incapsulare il database dietro funzioni ausiliarie limitate. Di solito questo approccio funziona meglio per join, correlazioni temporali e ricerche FTS.

Regole pratiche:

- Mantieni il database in sola lettura, per esempio con `sqlite3 'file:trace.db?mode=ro'`.
- Fornisci al modello esempi di query valide per `JOIN` e `FTS5 MATCH`.
- **Non** incollare nel prompt log `strace` grezzi da diversi GB.
- Poni domande mirate, come:
  - "Elenca i file persistenti scritti da questo programma."
  - "Ha creato o sostituito eseguibili in directory del PATH controllate dall'utente?"
  - "Spiega perché questa traccia termina con SIGBUS."

## <span class="translation-source-anchor" id="ispeziona-le-posizioni-di-autostart"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Esaminare le posizioni di avvio automatico

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Attività pianificate

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="ricerca-abuso-di-cronanacron-tramite-0anacron-e-stub-sospetti"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Caccia: abuso di Cron/Anacron tramite 0anacron e script sospetti
Gli attaccanti spesso modificano lo script 0anacron presente in ciascuna directory /etc/cron.*/ per garantirne l'esecuzione periodica.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="caccia-rollback-dellhardening-di-ssh-e-backdoor-shells"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Ricerca: annullamento dell'hardening SSH e shell backdoor
Le modifiche a sshd_config e alle shell degli account di sistema sono comuni dopo lo sfruttamento di una vulnerabilità per mantenere l'accesso.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="caccia-indicatori-cloud-c2-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Ricerca: indicatori C2 nel cloud (Dropbox/Cloudflare Tunnel)
- I beacon dell’API Dropbox usano tipicamente api.dropboxapi.com o content.dropboxapi.com tramite HTTPS con token Authorization: Bearer.
  - Cercare nel traffico proxy, nei dati Zeek e nei dati NetFlow connessioni in uscita inattese verso Dropbox dai server.
- Cloudflare Tunnel (`cloudflared`) fornisce un canale C2 di riserva tramite connessioni in uscita sulla porta 443.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Servizi

Percorsi in cui un malware potrebbe essere installato come servizio:

- **/etc/inittab**: Richiama script di inizializzazione come rc.sysinit, che a loro volta richiamano gli script di avvio.
- **/etc/rc.d/** e **/etc/rc.boot/**: Contengono script per l'avvio dei servizi; il secondo percorso si trova nelle versioni meno recenti di Linux.
- **/etc/init.d/**: Utilizzato in alcune versioni di Linux, come Debian, per archiviare gli script di avvio.
- I servizi possono essere attivati anche tramite **/etc/inetd.conf** o **/etc/xinetd/**, a seconda della variante di Linux.
- **/etc/systemd/system**: Una directory per gli script del gestore del sistema e dei servizi.
- **/etc/systemd/system/multi-user.target.wants/**: Contiene collegamenti ai servizi che devono essere avviati in un runlevel multiutente.
- **/usr/local/etc/rc.d/**: Per servizi personalizzati o di terze parti.
- **\~/.config/autostart/**: Per le applicazioni ad avvio automatico specifiche dell'utente; può essere un nascondiglio per malware mirati agli utenti.
- **/lib/systemd/system/**: File di unità predefiniti per l'intero sistema, forniti dai pacchetti installati.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Ricerca: timer systemd e unità transitorie

La persistenza tramite systemd non si limita ai file `.service`. Esamina le unità `.timer`, le unità a livello utente e le **unità transitorie** create durante l'esecuzione.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

Le unità transitorie sono facili da non notare perché `/run/systemd/transient/` è **non persistente**. Se stai acquisendo un'immagine del sistema in esecuzione, fallo prima dello spegnimento.

### <span class="translation-source-anchor" id="kernel-modules"></span>Moduli del kernel

I moduli del kernel Linux, spesso utilizzati dal malware come componenti di rootkit, vengono caricati all'avvio del sistema. Le directory e i file fondamentali per questi moduli includono:

- **/lib/modules/$(uname -r)**: Contiene i moduli per la versione del kernel in esecuzione.
- **/etc/modprobe.d**: Contiene file di configurazione per controllare il caricamento dei moduli.
- **/etc/modprobe** e **/etc/modprobe.conf**: File per le impostazioni globali dei moduli.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Altre posizioni di avvio automatico

Linux utilizza diversi file per eseguire automaticamente programmi quando un utente effettua l'accesso; questi file potrebbero ospitare malware:

- **/etc/profile.d/**\*, **/etc/profile** e **/etc/bash.bashrc**: Vengono eseguiti all'accesso di qualsiasi utente.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** e **\~/.config/autostart**: File specifici dell'utente che vengono eseguiti quando effettua l'accesso.
- **/etc/rc.local**: Viene eseguito dopo l'avvio di tutti i servizi di sistema, segnando la fine della transizione a un ambiente multiutente.

## <span class="translation-source-anchor" id="examine-logs"></span>Esaminare i log

I sistemi Linux registrano le attività degli utenti e gli eventi di sistema in vari file di log. Questi log sono fondamentali per individuare accessi non autorizzati, infezioni da malware e altri incidenti di sicurezza.<sup>[[2]](#references)</sup> I principali file di log includono:

- **/var/log/syslog** (Debian) o **/var/log/messages** (RedHat): Registrano messaggi e attività dell'intero sistema.
- **/var/log/auth.log** (Debian) o **/var/log/secure** (RedHat): Registrano i tentativi di autenticazione e gli accessi riusciti e non riusciti.
  - Usa `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` per filtrare gli eventi di autenticazione pertinenti.
- **/var/log/boot.log**: Contiene i messaggi di avvio del sistema.
- **/var/log/maillog** o **/var/log/mail.log**: Registrano le attività del server email e sono utili per monitorare i servizi di posta elettronica.
- **/var/log/kern.log**: Memorizza i messaggi del kernel, inclusi errori e avvisi.
- **/var/log/dmesg**: Contiene i messaggi dei driver dei dispositivi.
- **/var/log/faillog**: Registra i tentativi di accesso non riusciti, aiutando nelle indagini sulle violazioni della sicurezza.
- **/var/log/cron**: Registra le esecuzioni dei job cron.
- **/var/log/daemon.log**: Tiene traccia delle attività dei servizi in background.
- **/var/log/btmp**: Documenta i tentativi di accesso non riusciti.
- **/var/log/httpd/**: Contiene i log degli errori e degli accessi di Apache HTTPD.
- **/var/log/mysqld.log** o **/var/log/mysql.log**: Registrano le attività del database MySQL.
- **/var/log/xferlog**: Registra i trasferimenti di file via FTP.
- **/var/log/**: Controlla sempre se qui sono presenti log inattesi.

> [!TIP]
> I log di sistema e i sottosistemi di audit di Linux possono essere disabilitati o cancellati durante un'intrusione o un incidente che coinvolge malware. Poiché i log dei sistemi Linux contengono generalmente alcune delle informazioni più utili sulle attività malevole, gli intrusi li cancellano abitualmente. Pertanto, quando si esaminano i file di log disponibili, è importante cercare lacune o voci fuori sequenza che potrebbero indicare una cancellazione o una manomissione.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Triage di journald (`journalctl`)

Sui moderni host Linux, il **journal di systemd** è generalmente la fonte più preziosa per informazioni sull'**esecuzione dei servizi**, sugli **eventi di autenticazione**, sulle **operazioni sui pacchetti** e sui **messaggi del kernel e dello spazio utente**. Durante l'analisi di un sistema in esecuzione, cerca di preservare sia il journal **persistente** (`/var/log/journal/`) sia quello **runtime** (`/run/log/journal/`), perché le attività di breve durata degli attaccanti potrebbero essere presenti solo in quest'ultimo.<sup>[[5]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

I campi del journal utili per il triage includono `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` e `MESSAGE`. Se journald è stato configurato senza archiviazione persistente, aspettati di trovare solo dati recenti in `/run/log/journal/`.

### <span class="translation-source-anchor" id="triage-del-framework-di-auditing-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Triage del framework di audit (`auditd`)

Se `auditd` è abilitato, privilegialo ogni volta che ti serve **l'attribuzione dei processi** per modifiche ai file, esecuzione di comandi, attività di login o installazione di pacchetti.<sup>[[6]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Quando le regole sono state distribuite con chiavi, usale come punto di partenza invece di cercare con grep nei log grezzi:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux conserva una cronologia dei comandi per ogni utente**, memorizzata in:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Inoltre, il comando `last -Faiwx` fornisce un elenco degli accessi degli utenti. Controllalo per individuare accessi sconosciuti o inattesi.

Controlla i file che possono concedere privilegi aggiuntivi:

- Esamina `/etc/sudoers` per individuare eventuali privilegi utente concessi inaspettatamente.
- Esamina `/etc/sudoers.d/` per individuare eventuali privilegi utente concessi inaspettatamente.
- Esamina `/etc/groups` per individuare appartenenze a gruppi o permessi insoliti.
- Esamina `/etc/passwd` per individuare appartenenze a gruppi o permessi insoliti.

Anche alcune applicazioni generano i propri log:

- **SSH**: Esamina _\~/.ssh/authorized_keys_ e _\~/.ssh/known_hosts_ per individuare connessioni remote non autorizzate.
- **Gnome Desktop**: Controlla _\~/.recently-used.xbel_ per individuare i file aperti di recente tramite le applicazioni Gnome.
- **Firefox/Chrome**: Controlla la cronologia del browser e i download in _\~/.mozilla/firefox_ o _\~/.config/google-chrome_ per individuare attività sospette.
- **VIM**: Esamina _\~/.viminfo_ per ottenere dettagli sull'utilizzo, come i percorsi dei file aperti e la cronologia delle ricerche.
- **Open Office**: Controlla i documenti aperti di recente, che potrebbero indicare la presenza di file compromessi.
- **FTP/SFTP**: Esamina i log in _\~/.ftp_history_ o _\~/.sftp_history_ per individuare trasferimenti di file potenzialmente non autorizzati.
- **MySQL**: Esamina _\~/.mysql_history_ per individuare le query MySQL eseguite, che potrebbero rivelare attività non autorizzate nel database.
- **Less**: Analizza _\~/.lesshst_ per ricostruire la cronologia d'uso, inclusi i file visualizzati e i comandi eseguiti.
- **Git**: Esamina _\~/.gitconfig_ e _.git/logs_ dei progetti per individuare modifiche ai repository.

### <span class="translation-source-anchor" id="usb-logs"></span>Log USB

[**usbrip**](https://github.com/snovvcrash/usbrip) è un piccolo software scritto interamente in Python 3 che analizza i file di log di Linux (`/var/log/syslog*` o `/var/log/messages*`, a seconda della distribuzione) per creare tabelle della cronologia degli eventi USB.

È interessante **conoscere tutti i dispositivi USB che sono stati utilizzati** e sarà ancora più utile disporre di un elenco dei dispositivi USB autorizzati per individuare gli «eventi di violazione» (l'utilizzo di dispositivi USB non presenti nell'elenco).

### <span class="translation-source-anchor" id="installation"></span>Installazione

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Esempi

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Altri esempi e informazioni nel repository GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="esaminare-gli-account-utente-e-le-attività-di-logon"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Esaminare gli account utente e le attività di accesso

Esaminare _**/etc/passwd**_, _**/etc/shadow**_ e i **log di sicurezza** alla ricerca di nomi insoliti o account creati o utilizzati in prossimità di eventi di accesso non autorizzato noti. Verificare anche la presenza di possibili attacchi brute-force contro sudo.\
Inoltre, controllare file come _**/etc/sudoers**_ e _**/etc/groups**_ per individuare privilegi inattesi concessi agli utenti.\
Infine, cercare account con password **assenti** o **facili da indovinare**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Esaminare il file system

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analisi delle strutture del file system nelle indagini sul malware

Nelle indagini sugli incidenti che coinvolgono malware, la struttura del file system è una fonte di informazioni fondamentale: rivela sia la sequenza degli eventi sia il contenuto del malware. Tuttavia, gli autori di malware sviluppano tecniche per ostacolare questa analisi, come modificare i timestamp dei file o evitare di usare il file system per archiviare i dati.<sup>[[1]](#references)</sup>

Per contrastare questi metodi anti-forensi, è essenziale:

- **Condurre un'analisi approfondita della cronologia** usando strumenti come **Autopsy** per visualizzare la sequenza temporale degli eventi o `mactime` di **Sleuth Kit** per ottenere dati cronologici dettagliati.
- **Indagare sugli script inattesi** nel $PATH del sistema, che potrebbero includere script shell o PHP utilizzati dagli attaccanti.
- **Esaminare `/dev` alla ricerca di file atipici**: tradizionalmente contiene file speciali, ma potrebbe ospitare file legati al malware.
- **Cercare file o directory nascosti** con nomi come ".. " (punto punto spazio) o "..^G" (punto punto Control-G), che potrebbero celare contenuti malevoli.
- **Individuare i file setuid root** usando il comando: `find / -user root -perm -04000 -print` Questo permette di trovare file con permessi elevati, che gli attaccanti potrebbero sfruttare.
- **Esaminare i timestamp di eliminazione** nelle tabelle degli inode per individuare eliminazioni di massa di file, che potrebbero indicare la presenza di rootkit o trojan.
- **Ispezionare gli inode consecutivi** alla ricerca di file malevoli vicini dopo averne individuato uno, poiché potrebbero essere stati collocati insieme.
- **Controllare le directory comuni dei file binari** (_/bin_, _/sbin_) alla ricerca di file modificati di recente, poiché potrebbero essere stati alterati da malware.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Tieni presente che un **attaccante** può **modificare** l'**ora** per far **apparire i file** **legittimi**, ma **non può** modificare l'**inode**. Se scopri che un **file** risulta creato e modificato nello **stesso momento** degli altri file nella stessa cartella, ma l'**inode** è **inaspettatamente più grande**, allora **i timestamp di quel file sono stati modificati**.

### <span class="translation-source-anchor" id="triage-rapida-incentrata-sugli-inode"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triage rapido basato sugli inode

Se sospetti attività antiforensi, esegui subito questi controlli basati sugli inode:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Quando un inode sospetto si trova su un’immagine o un dispositivo con filesystem EXT, esamina direttamente i metadati dell’inode:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Campi utili:
- **Links**: se `0`, nessuna voce di directory fa attualmente riferimento all’inode.
- **dtime**: timestamp di eliminazione impostato quando l’inode è stato scollegato.
- **ctime/mtime**: aiutano a correlare le modifiche ai metadati e al contenuto con la cronologia dell’incidente.

### <span class="translation-source-anchor" id="capabilities-xattrs-e-rootkit-userland-basati-su-preload"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, attributi estesi e rootkit nello spazio utente basati sul precaricamento

La persistenza nei sistemi Linux moderni spesso evita i binari `setuid` facilmente individuabili e sfrutta invece le **capabilities dei file**, gli **attributi estesi** e il caricatore dinamico.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

Presta particolare attenzione alle librerie caricate da percorsi **scrivibili** come `/tmp`, `/dev/shm`, `/var/tmp` o da posizioni insolite sotto `/usr/local/lib`. Controlla anche i binari dotati di capability che non appartengono ai normali pacchetti e mettili in relazione con i risultati della verifica dei pacchetti (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Confrontare file di versioni diverse del filesystem

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Riepilogo del confronto tra versioni del filesystem

Per confrontare le versioni del filesystem e individuare le modifiche, usiamo comandi `git diff` semplificati:<sup>[[3]](#references)</sup>

- **Per trovare nuovi file**, confronta due directory:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Per i contenuti modificati**, elenca le modifiche ignorando le righe specifiche:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Per individuare i file eliminati**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Opzioni di filtro** (`--diff-filter`) aiutano a limitare i risultati a modifiche specifiche, come file aggiunti (`A`), eliminati (`D`) o modificati (`M`).
  - `A`: File aggiunti
  - `C`: File copiati
  - `D`: File eliminati
  - `M`: File modificati
  - `R`: File rinominati
  - `T`: Cambiamenti di tipo (ad esempio, da file a symlink)
  - `U`: File con conflitti di merge non risolti
  - `X`: File sconosciuti
  - `B`: File danneggiati

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida pratica all’analisi forense del malware per sistemi Linux: guide pratiche di informatica forense – Capitolo 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [I log di Linux spiegati](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Documentazione di git diff – opzione --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Patching per la persistenza: come il malware Linux DripDropper si sposta nel cloud](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Analisi forense dei journal di Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Controllo del sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Saluta Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Estensione FTS5 di SQLite](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
