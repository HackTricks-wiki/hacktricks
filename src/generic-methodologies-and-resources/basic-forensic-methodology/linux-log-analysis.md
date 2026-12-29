# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Analisi dei log Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Usa questo capitolo per i log di sistema e di autenticazione Linux, i journal systemd copiati, i record di audit, le cronologie dei comandi e la cronologia degli eventi USB. Per l’acquisizione di sistemi live, la memoria, le prove sul file system e la ricerca di rootkit, consulta [Analisi forense Linux](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>File di log di sistema e di autenticazione

I sistemi Linux registrano le attività degli utenti e gli eventi di sistema in vari file di log. Questi log sono fondamentali per identificare accessi non autorizzati, infezioni da malware e altri incidenti di sicurezza.<sup>[[1]](#references)</sup> I file di log principali includono:

- **/var/log/syslog** (Debian) o **/var/log/messages** (RedHat): registra i messaggi e le attività dell’intero sistema.
- **/var/log/auth.log** (Debian) o **/var/log/secure** (RedHat): registra i tentativi di autenticazione e gli accessi riusciti e non riusciti.
  - Usa `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` per filtrare gli eventi di autenticazione pertinenti.
- **/var/log/boot.log**: contiene i messaggi di avvio del sistema.
- **/var/log/maillog** o **/var/log/mail.log**: registra le attività del server di posta elettronica; è utile per monitorare i servizi correlati alla posta.
- **/var/log/kern.log**: memorizza i messaggi del kernel, inclusi errori e avvisi.
- **/var/log/dmesg**: contiene i messaggi dei driver dei dispositivi.
- **/var/log/faillog**: registra i tentativi di accesso non riusciti, agevolando le indagini sulle violazioni della sicurezza.
- **/var/log/cron**: registra l’esecuzione dei processi cron.
- **/var/log/daemon.log**: tiene traccia delle attività dei servizi in background.
- **/var/log/btmp**: documenta i tentativi di accesso non riusciti.
- **/var/log/httpd/**: contiene i log degli errori e degli accessi di Apache HTTPD.
- **/var/log/mysqld.log** o **/var/log/mysql.log**: registra le attività del database MySQL.
- **/var/log/xferlog**: registra i trasferimenti di file FTP.
- **/var/log/**: controlla sempre qui la presenza di log inattesi.

> [!TIP]
> I log di sistema Linux e i sottosistemi di audit possono essere disabilitati o eliminati in caso di intrusione o incidente causato da malware. Poiché i log dei sistemi Linux contengono in genere alcune delle informazioni più utili sulle attività dannose, gli intrusi li eliminano regolarmente. Pertanto, quando si esaminano i file di log disponibili, è importante cercare lacune o voci fuori sequenza che potrebbero indicare un’eliminazione o una manomissione.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Triage del journal systemd (`journalctl`)

Nei moderni host Linux, il **journal systemd** è in genere la fonte più preziosa per **l’esecuzione dei servizi**, **gli eventi di autenticazione**, **le operazioni sui pacchetti** e **i messaggi del kernel e dello spazio utente**. Durante la risposta in tempo reale, cerca di preservare sia il journal **persistente** (`/var/log/journal/`) sia il journal **di runtime** (`/run/log/journal/`), perché l'attività di un aggressore di breve durata potrebbe essere presente solo in quest'ultimo.<sup>[[2]](#references)</sup>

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

Tra i campi utili del journal per il triage figurano `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` e `MESSAGE`. Se journald è stato configurato senza archiviazione persistente, aspettati di trovare solo dati recenti in `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtraggio, esportazione JSON e dimensioni del journal

`journalctl` legge le voci strutturate di `systemd-journald` e consente di filtrare per avvio, priorità, unità, UID e intervallo di tempo relativo. Combina questi filtri con l'output JSON quando devi conservare o confrontare le prove; il solo filtraggio non dimostra che i log non siano stati manomessi.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Aggiungi `--grep 'Invalid user' --case-sensitive` oppure `-k` (solo messaggi del kernel) se ti servono filtri più restrittivi; ricorda che è possibile combinare i selettori `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` e `_TRANSPORT` per ricerche mirate.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Triage del framework di audit (`auditd`)

Se `auditd` è abilitato, preferiscilo ogni volta che ti serve l'**attribuzione dei processi** per modifiche ai file, esecuzione di comandi, attività di accesso o installazione di pacchetti.<sup>[[3]](#references)</sup>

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

Se le regole sono state distribuite con delle chiavi, usale come punto di partenza invece di cercare nei log grezzi:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Cronologia degli utenti e delle applicazioni

**Linux conserva una cronologia dei comandi per ogni utente**, memorizzata in:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_cronologia

Inoltre, il comando `last -Faiwx` fornisce un elenco degli accessi degli utenti. Verifica che non vi siano accessi sconosciuti o imprevisti.

Controlla i file che possono concedere privilegi aggiuntivi:

- Esamina `/etc/sudoers` per individuare privilegi utente concessi inaspettatamente.
- Esamina `/etc/sudoers.d/` per individuare privilegi utente concessi inaspettatamente.
- Esamina `/etc/groups` per individuare appartenenze a gruppi o autorizzazioni insolite.
- Esamina `/etc/passwd` per individuare appartenenze a gruppi o autorizzazioni insolite.

Alcune app generano anche i propri log:

- **SSH**: Esamina _\~/.ssh/authorized_keys_ e _\~/.ssh/known_hosts_ per individuare connessioni remote non autorizzate.
- **Gnome Desktop**: Controlla _\~/.recently-used.xbel_ per individuare i file aperti di recente tramite le applicazioni Gnome.
- **Firefox/Chrome**: Controlla la cronologia del browser e i download in _\~/.mozilla/firefox_ o _\~/.config/google-chrome_ per individuare attività sospette.
- **VIM**: Esamina _\~/.viminfo_ per verificare i dettagli di utilizzo, come i percorsi dei file consultati e la cronologia delle ricerche.
- **Open Office**: Controlla gli accessi recenti ai documenti, che potrebbero indicare file compromessi.
- **FTP/SFTP**: Esamina i log in _\~/.ftp_history_ o _\~/.sftp_history_ per individuare trasferimenti di file potenzialmente non autorizzati.
- **MySQL**: Esamina _\~/.mysql_history_ per individuare le query MySQL eseguite, che potrebbero rivelare attività non autorizzate sul database.
- **Less**: Analizza _\~/.lesshst_ per consultare la cronologia di utilizzo, inclusi i file visualizzati e i comandi eseguiti.
- **Git**: Esamina _\~/.gitconfig_ e _.git/logs_ dei progetti per individuare modifiche ai repository.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Cronologia degli eventi USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) è un piccolo programma scritto interamente in Python 3 che analizza i file di log di Linux (`/var/log/syslog*` o `/var/log/messages*`, a seconda della distribuzione) per creare tabelle della cronologia degli eventi USB.

È utile **sapere quali dispositivi USB sono stati utilizzati** ; sarà ancora più utile disporre di un elenco di dispositivi USB autorizzati, così da individuare gli «eventi di violazione» (l'uso di dispositivi USB non inclusi nell'elenco).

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

Altri esempi e informazioni su GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Spiegazione dei log di Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Analisi forense dei journal di Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Verifica del sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Come usare il comando journalctl per visualizzare i log di Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
