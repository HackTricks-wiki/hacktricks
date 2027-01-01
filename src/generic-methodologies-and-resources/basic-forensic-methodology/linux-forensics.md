# <span class="translation-source-anchor" id="linux-forensics"></span>Analisi forense di Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Scegli in base alle prove o all’attività

| Evidenza o attività | Inizia qui |
| --- | --- |
| Host Linux in esecuzione | [Raccolta iniziale di informazioni](#initial-information-gathering) |
| Programmi o mappe BPF imprevisti | [Telemetria e ricerca di rootkit eBPF](#ebpf-telemetry-and-rootkit-hunting) |
| File di registro di sistema o di autenticazione | [Analisi dei log di Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Journal di systemd, in tempo reale o copiati | [Conservazione dei journal e analisi offline](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Record di audit | [Attribuzione di auditd e ricerche basate su chiavi](linux-log-analysis.md#audit-framework-triage-auditd) |
| Traccia delle chiamate di sistema dei processi | [Analisi preliminare con strace, SQLite e FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Immagine disco | [Analisi preliminare dell’immagine disco](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Raccolta iniziale di informazioni

### <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Per prima cosa, è consigliabile avere una **chiavetta USB** con **binari e librerie sicuramente integri** (puoi semplicemente scaricare Ubuntu e copiarvi le cartelle _/bin_, _/sbin_, _/lib,_ e _/lib64_), quindi montare la chiavetta USB, e modificare le variabili d’ambiente per usare quei binari:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Dopo aver configurato il sistema per usare binari integri e affidabili, puoi iniziare a **raccogliere alcune informazioni di base**:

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

Durante l'acquisizione delle informazioni di base, dovresti verificare la presenza di elementi insoliti, come:

- **I processi root** vengono solitamente eseguiti con PID bassi, quindi, se trovi un processo root con un PID elevato, puoi insospettirti
- Controlla gli **accessi registrati** degli utenti senza shell in `/etc/passwd`
- Controlla la presenza di **hash delle password** in `/etc/shadow` per gli utenti senza shell

### <span class="translation-source-anchor" id="memory-dump"></span>Acquisizione della memoria

Per acquisire la memoria del sistema in esecuzione, si consiglia di usare [**LiME**](https://github.com/504ensicsLabs/LiME).\
Per **compilarlo** , devi usare lo **stesso kernel** in uso sulla macchina vittima.

> [!TIP]
> Ricorda che **non puoi installare LiME o altro** sulla macchina vittima, perché questo comporterebbe diverse modifiche al sistema

Quindi, se disponi di una versione identica di Ubuntu, puoi usare `apt-get install lime-forensics-dkms`\
Negli altri casi, devi scaricare [**LiME**](https://github.com/504ensicsLabs/LiME) da GitHub e compilarlo con gli header del kernel corretti. Per **ottenere gli header esatti del kernel** della macchina vittima, puoi semplicemente **copiare la directory** `/lib/modules/<kernel version>` sulla tua macchina e poi **compilare** LiME usandoli:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME supporta 3 **formati**:

- Raw (tutti i segmenti concatenati)
- Padded (come Raw, ma con zeri nei bit meno significativi)
- Lime (formato consigliato, con metadati

LiME può anche essere usato per **inviare il dump tramite rete** invece di salvarlo sul sistema, usando qualcosa come: `path=tcp:4444`

Per analizzare l’immagine acquisita della memoria di sistema, continua con [Simboli e profili del sistema operativo in Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Acquisizione dell'immagine del disco

#### <span class="translation-source-anchor" id="shutting-down"></span>Arresto del sistema

Per prima cosa, dovrai **arrestare il sistema**. Non sempre è possibile, perché a volte il sistema è un server di produzione che l'azienda non può permettersi di spegnere.\
Esistono **2 modi** per arrestare il sistema: un **arresto normale** e un **arresto «staccando la spina»**. Il primo consente ai **processi di terminare normalmente** e al **filesystem** di essere **sincronizzato**, ma offre anche al possibile **malware** l'opportunità di **distruggere le prove**. L'approccio «staccare la spina» può comportare **la perdita di alcune informazioni** (non se ne perderà molta, dato che abbiamo già acquisito un'immagine della memoria) e il **malware non avrà alcuna possibilità** di intervenire. Pertanto, se **sospetti** la presenza di **malware**, esegui semplicemente il **comando** **`sync`** sul sistema e stacca la spina.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Acquisizione di un'immagine del disco

È importante notare che **prima di collegare il computer a qualsiasi elemento relativo al caso**, è necessario assicurarsi che sia **montato in sola lettura** per evitare di modificare informazioni.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Pre-analisi dell'immagine del disco

Creazione di un'immagine del disco senza ulteriori dati.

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

Linux offre strumenti per verificare l'integrità dei componenti di sistema, aspetto fondamentale per individuare file potenzialmente problematici.<sup>[[1]](#references)</sup>

- **Sistemi basati su RedHat**: usa `rpm -Va` per un controllo completo.
- **Sistemi basati su Debian**: usa `dpkg --verify` per una verifica preliminare, seguita da `debsums | grep -v "OK$"` (dopo aver installato `debsums` con `apt-get install debsums`) per individuare eventuali problemi.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Telemetria eBPF e ricerca di rootkit

La ricerca sui rootkit ha documentato sia impianti basati su eBPF, come TripleCross, sia backdoor basate su BPF, come le varianti di BPFDoor. Considera i programmi, gli attachment o le mappe BPF imprevisti come piste investigative, non come prove di compromissione.<sup>[[8]](#references)[[9]](#references)</sup> Crea una baseline dei sistemi autorizzati con `bpftool` o `eBPFmon`: `bpftool` può enumerare programmi e mappe, scaricare le istruzioni dei programmi e interrogare le funzionalità supportate, mentre eBPFmon presenta queste informazioni in una TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

Correla l'output di `bpftool` con gli attachment NIC/cgroup previsti; un programma `xdp` o `kprobe` comparso improvvisamente e appartenente a un PID non autorizzato è una pista investigativa, non una prova conclusiva della presenza di un payload iniettato.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Rilevatori di malware/rootkit

Consulta la pagina seguente per conoscere gli strumenti utili a individuare malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Ricerca dei programmi installati

Per cercare efficacemente i programmi installati sia sui sistemi Debian che su quelli RedHat, valuta l'uso dei log e dei database di sistema, affiancandolo a controlli manuali nelle directory comuni.<sup>[[1]](#references)</sup>

- Per Debian, esamina _**`/var/lib/dpkg/status`**_ e _**`/var/log/dpkg.log`**_ per ottenere dettagli sulle installazioni dei pacchetti, usando `grep` per filtrare le informazioni specifiche.
- Gli utenti RedHat possono interrogare il database RPM con `rpm -qa --root=/mntpath/var/lib/rpm` per elencare i pacchetti installati.

Per individuare il software installato manualmente o al di fuori di questi gestori di pacchetti, esplora directory come _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ e _**`/sbin`**_. Combina gli elenchi delle directory con i comandi specifici del sistema per identificare gli eseguibili non associati a pacchetti noti e ampliare la ricerca a tutti i programmi installati.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Recupero dei binari in esecuzione eliminati

Immagina un processo eseguito da /tmp/exec e poi eliminato. È possibile estrarlo

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Triage delle tracce di syscall con SQLite e FTS5

Se un processo è ancora in esecuzione o può essere rieseguito in laboratorio, **`strace`** può fornire rapidamente una traccia comportamentale senza richiedere moduli del kernel o la telemetria completa dell'EDR. Per le tracce di grandi dimensioni, evita di leggere direttamente il log grezzo o di incollarlo in un LLM: archivialo in un database **SQLite** e interroga solo il sottoinsieme minimo necessario.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Collegare `strace` modifica i tempi del processo e può influire sulle condizioni di competizione o su altri bug delicati. Se possibile, preferisci riprodurre il problema su una copia o in un sistema di laboratorio.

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

- `-ff`: segue fork e thread e mantiene output separati per processo
- `-ttt`: timestamp in formato epoch per correlare facilmente la cronologia
- `-yy`: risolve, quando possibile, i descrittori di file nei percorsi o socket sottostanti
- `-s 4096`: evita il troncamento di percorsi e argomenti di buffer lunghi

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

In questo modo non è necessario appiattire righe di syscall eterogenee in un'unica tabella molto ampia e le join rimangono prevedibili durante il triage.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indicizzare gli argomenti con molto testo usando FTS5

La ricerca ingenua di percorsi con `LIKE "%...%"` diventa molto lenta sulle tracce di grandi dimensioni. Crea un indice FTS5 per il testo degli argomenti e cerca al suo interno:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Esempio: recuperare le attività sui file in `/tmp` senza esaminare ogni riga:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Indagini ad alto potenziale

- **Dirottamento del PATH / falso sudo**: cerca scritture e attività `chmod`/`rename` in `~/.local/bin/`, quindi correlale con successive chiamate `execve` di nomi dall'aspetto privilegiato, come `sudo`.
- **TOCTOU sui file temporanei**: segui lo stesso percorso `/tmp/...` tra le chiamate `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` e `execve` per individuare le lacune tra verifica e utilizzo.
- **Causa principale del crash**: correla una chiamata `mmap` su un file con scritture o troncamenti dello stesso inode o percorso da parte di un altro processo, quindi esamina la sequenza dei segnali e dell'uscita per individuare `SIGBUS`.
- **Recupero delle destinazioni di rete**: filtra `connect`, `sendto`, `sendmsg`, `recvfrom` e gli argomenti relativi ai socket per estrarre gli IP e le porte dei peer.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Analisi delle tracce assistita da LLM

Se vuoi avvalerti dell’assistenza di un LLM, esponi un handle SQLite **in sola lettura** e forniscigli lo schema completo. Lascia che esegua query SQL grezze invece di nascondere il database dietro funzioni helper limitate. In genere funziona meglio per join, correlazioni temporali e ricerche FTS.

Regole pratiche:

- Mantieni il database in sola lettura, ad esempio con `sqlite3 'file:trace.db?mode=ro'`.
- Fornisci al modello esempi di query valide `JOIN` e `FTS5 MATCH`.
- **Non** incollare nel prompt log grezzi di `strace` di svariati GB.
- Poni domande mirate, come:
  - «Elenca i file persistenti scritti da questo programma.»
  - «Ha creato o sostituito eseguibili nelle directory PATH controllate dall’utente?»
  - «Spiega perché questa traccia termina con SIGBUS.»

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Esamina le posizioni di avvio automatico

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Ricerca: abuso di Cron/Anacron tramite 0anacron e stub sospetti
Gli aggressori spesso modificano lo stub 0anacron presente in ogni directory /etc/cron.*/ per garantirne l’esecuzione periodica.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Ricerca: ripristino delle impostazioni di sicurezza SSH e shell backdoor
Le modifiche a sshd_config e alle shell degli account di sistema sono comuni dopo lo sfruttamento per mantenere l’accesso.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Ricerca: indicatori di C2 cloud (Dropbox/Cloudflare Tunnel)
- I beacon dell’API Dropbox usano in genere api.dropboxapi.com o content.dropboxapi.com tramite HTTPS, con token Authorization: Bearer.
  - Cerca nei dati di proxy/Zeek/NetFlow traffico in uscita Dropbox anomalo proveniente dai server.
- Cloudflare Tunnel (`cloudflared`) fornisce un C2 di riserva tramite connessioni in uscita sulla porta 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Servizi

Percorsi in cui un malware potrebbe essere installato come servizio:

- **/etc/inittab**: richiama script di inizializzazione come rc.sysinit, che a sua volta rimanda ad altri script di avvio.
- **/etc/rc.d/** e **/etc/rc.boot/**: contengono script per l'avvio dei servizi; questi ultimi si trovano nelle versioni meno recenti di Linux.
- **/etc/init.d/**: utilizzata in alcune versioni di Linux, come Debian, per memorizzare gli script di avvio.
- I servizi possono essere attivati anche tramite **/etc/inetd.conf** o **/etc/xinetd/**, a seconda della variante di Linux.
- **/etc/systemd/system**: directory per gli script del gestore di sistema e dei servizi.
- **/etc/systemd/system/multi-user.target.wants/**: contiene collegamenti ai servizi da avviare in un livello di esecuzione multiutente.
- **/usr/local/etc/rc.d/**: per servizi personalizzati o di terze parti.
- **\~/.config/autostart/**: per le applicazioni ad avvio automatico specifiche dell'utente; può essere un nascondiglio per malware rivolto agli utenti.
- **/lib/systemd/system/**: file unità predefiniti a livello di sistema forniti dai pacchetti installati.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Caccia: timer systemd e unità transitorie

La persistenza di systemd non si limita ai file `.service`. Esamina le unità `.timer`, le unità a livello utente e le **unità transitorie** create durante l'esecuzione.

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

Le unità transitorie sono facili da non notare perché `/run/systemd/transient/` è **non persistente**. Se stai acquisendo un'immagine live, copiala prima dell'arresto.

### <span class="translation-source-anchor" id="kernel-modules"></span>Moduli del kernel

I moduli del kernel Linux, spesso utilizzati dai malware come componenti di rootkit, vengono caricati all'avvio del sistema. Le directory e i file fondamentali per questi moduli includono:

- **/lib/modules/$(uname -r)**: contiene i moduli per la versione del kernel in esecuzione.
- **/etc/modprobe.d**: contiene file di configurazione che controllano il caricamento dei moduli.
- **/etc/modprobe** e **/etc/modprobe.conf**: file per le impostazioni globali dei moduli.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Altre posizioni di avvio automatico

Linux utilizza vari file per eseguire automaticamente programmi al login dell'utente, che potrebbero nascondere malware:

- **/etc/profile.d/**\*, **/etc/profile** e **/etc/bash.bashrc**: vengono eseguiti al login di qualsiasi utente.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** e **\~/.config/autostart**: file specifici dell'utente, eseguiti al suo login.
- **/etc/rc.local**: viene eseguito dopo l'avvio di tutti i servizi di sistema, segnando la fine della transizione a un ambiente multiutente.

## <span class="translation-source-anchor" id="examine-logs"></span>Esamina i log

Per i log di sistema e di autenticazione, journald, auditd, la cronologia dei comandi e delle applicazioni e la cronologia degli eventi USB, consulta [Analisi dei log Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Esamina gli account utente e le attività di accesso

Esamina _**/etc/passwd**_, _**/etc/shadow**_ e i **log di sicurezza** alla ricerca di nomi insoliti o account creati e/o utilizzati in prossimità di eventi non autorizzati noti. Controlla anche eventuali attacchi di forza bruta a sudo.\
Inoltre, verifica che file come _**/etc/sudoers**_ e _**/etc/groups**_ non contengano privilegi inaspettati assegnati agli utenti.\
Infine, cerca account con **nessuna password** o password **facili da indovinare** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Esamina il file system

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analisi delle strutture del file system nelle indagini sui malware

Quando si indagano gli incidenti legati ai malware, la struttura del file system è una fonte di informazioni fondamentale, perché rivela sia la sequenza degli eventi sia il contenuto del malware. Tuttavia, gli autori di malware sviluppano tecniche per ostacolare questa analisi, ad esempio modificando i timestamp dei file o evitando il file system per archiviare i dati.<sup>[[1]](#references)</sup>

Per contrastare questi metodi anti-forensi, è essenziale:

- **Condurre un'analisi approfondita della cronologia** usando strumenti come **Autopsy** per visualizzare le sequenze temporali degli eventi o **Sleuth Kit** `mactime` per ottenere dati cronologici dettagliati.
- **Esaminare gli script inattesi** nel $PATH del sistema, che potrebbero includere script shell o PHP usati dagli aggressori.
- **Esaminare `/dev` alla ricerca di file anomali**, poiché tradizionalmente contiene file speciali, ma potrebbe ospitare file correlati a malware.
- **Cercare file o directory nascosti** con nomi come ".. " (due punti, punto e spazio) o "..^G" (due punti, punto e control-G), che potrebbero nascondere contenuti dannosi.
- **Individuare i file setuid di root** usando il comando: `find / -user root -perm -04000 -print` Questo comando trova i file con autorizzazioni elevate, che gli aggressori potrebbero sfruttare.
- **Esaminare i timestamp di eliminazione** nelle tabelle degli inode per individuare eliminazioni massive di file, che potrebbero indicare la presenza di rootkit o trojan.
- **Esaminare gli inode consecutivi** alla ricerca di file dannosi nelle vicinanze dopo averne identificato uno, poiché potrebbero essere stati collocati insieme.
- **Controllare le directory binarie comuni** (_/bin_, _/sbin_) alla ricerca di file modificati di recente, che potrebbero essere stati alterati da malware.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Nota che un **aggressore** può **modificare** l'**ora** per far sembrare **i file** **legittimi**, ma non **può** modificare l'**inode**. Se noti che un **file** indica di essere stato creato e modificato allo **stesso momento** degli altri file nella stessa cartella, ma il suo **inode** è **inaspettatamente più grande**, allora i **timestamp di quel file sono stati modificati**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triage rapido incentrato sugli inode

Se sospetti l'uso di tecniche anti-forensi, esegui subito questi controlli incentrati sugli inode:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Quando un inode sospetto si trova su un'immagine o un dispositivo con file system EXT, esamina direttamente i metadati dell'inode:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Campi utili:
- **Collegamenti**: se `0`, nessuna voce di directory fa attualmente riferimento all'inode.
- **dtime**: timestamp di eliminazione impostato quando l’inode è stato scollegato.
- **ctime/mtime**: aiuta a correlare le modifiche ai metadati e ai contenuti con la cronologia dell’incidente.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capability, attributi estesi e rootkit in userland basati su preload

La persistenza moderna su Linux spesso evita i binari `setuid` più evidenti e sfrutta invece **capability dei file**, **attributi estesi** e il caricatore dinamico.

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

Presta particolare attenzione alle librerie referenziate da percorsi **scrivibili** , come `/tmp`, `/dev/shm`, `/var/tmp` o posizioni insolite sotto `/usr/local/lib`. Controlla anche la presenza di binari con capability al di fuori della normale proprietà dei pacchetti e confrontali con i risultati della verifica dei pacchetti (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Confronta versioni diverse del filesystem

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Riepilogo del confronto tra versioni del filesystem

Per confrontare le versioni del filesystem e individuare le modifiche, usiamo comandi `git diff` semplificati:<sup>[[2]](#references)</sup>

- **Per trovare i nuovi file**, confronta due directory:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Per i contenuti modificati**, elenca le modifiche ignorando righe specifiche:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Per rilevare i file eliminati**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- Le **opzioni di filtro** (`--diff-filter`) aiutano a restringere la ricerca a modifiche specifiche, come file aggiunti (`A`), eliminati (`D`) o modificati (`M`).
  - `A`: file aggiunti
  - `C`: file copiati
  - `D`: file eliminati
  - `M`: file modificati
  - `R`: file rinominati
  - `T`: modifiche di tipo (ad es. da file a collegamento simbolico)
  - `U`: file non uniti
  - `X`: file sconosciuti
  - `B`: file danneggiati

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida pratica all’analisi forense dei malware per sistemi Linux: Guide pratiche all’analisi forense digitale – Capitolo 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Applicare patch per la persistenza: come il malware Linux DripDropper si diffonde nel cloud](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Saluta Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Estensione FTS5 di SQLite](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: un nuovo strumento per esplorare e interagire con le applicazioni eBPF](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor nelle reti di telecomunicazioni](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Documentazione BPF — Documentazione del kernel Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
