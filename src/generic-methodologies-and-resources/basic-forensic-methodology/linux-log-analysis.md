# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Analiza Linux dnevnika (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Koristite ovo poglavlje za Linux sistemske dnevnike i dnevnike autentifikacije, kopirane systemd dnevnike, revizorske zapise, istoriju komandi i istoriju USB događaja. Za prikupljanje podataka sa aktivnog računara, memoriju, dokaze iz sistema datoteka i traženje rootkit-a koristite [Linux forenziku](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Sistemske datoteke dnevnika i dnevnici autentifikacije

Linux sistemi prate aktivnosti korisnika i sistemske događaje kroz razne datoteke dnevnika. Ovi dnevnici su ključni za otkrivanje neovlašćenog pristupa, zaraza zlonamernim softverom i drugih bezbednosnih incidenata.<sup>[[1]](#references)</sup> Ključne datoteke dnevnika obuhvataju:

- **/var/log/syslog** (Debian) ili **/var/log/messages** (RedHat): Beleže poruke i aktivnosti na nivou celog sistema.
- **/var/log/auth.log** (Debian) ili **/var/log/secure** (RedHat): Beleže pokušaje autentifikacije, uspešne i neuspešne prijave.
  - Koristite `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` za filtriranje relevantnih događaja autentifikacije.
- **/var/log/boot.log**: Sadrži poruke o pokretanju sistema.
- **/var/log/maillog** ili **/var/log/mail.log**: Beleže aktivnosti servera e-pošte i korisni su za praćenje usluga povezanih sa e-poštom.
- **/var/log/kern.log**: Čuva poruke jezgra, uključujući greške i upozorenja.
- **/var/log/dmesg**: Sadrži poruke upravljačkih programa uređaja.
- **/var/log/faillog**: Beleži neuspešne pokušaje prijave i pomaže u istragama narušavanja bezbednosti.
- **/var/log/cron**: Beleži izvršavanje cron zadataka.
- **/var/log/daemon.log**: Prati aktivnosti pozadinskih servisa.
- **/var/log/btmp**: Beleži neuspešne pokušaje prijave.
- **/var/log/httpd/**: Sadrži Apache HTTPD dnevnike grešaka i pristupa.
- **/var/log/mysqld.log** ili **/var/log/mysql.log**: Beleže aktivnosti MySQL baze podataka.
- **/var/log/xferlog**: Beleži FTP prenose datoteka.
- **/var/log/**: Uvek proverite da li se ovde nalaze neočekivani dnevnici.

> [!TIP]
> Sistemski dnevnici Linuxa i podsistemi za reviziju mogu biti onemogućeni ili izbrisani tokom upada ili incidenta sa zlonamernim softverom. Pošto dnevnici na Linux sistemima uglavnom sadrže neke od najkorisnijih informacija o zlonamernim aktivnostima, uljezi ih redovno brišu. Zato je prilikom pregleda dostupnih datoteka dnevnika važno potražiti praznine ili zapise van redosleda, koji mogu ukazivati na brisanje ili izmenu.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Početna analiza systemd dnevnika (`journalctl`)

Na savremenim Linux računarima, **systemd dnevnik** obično je najvredniji izvor podataka o **izvršavanju servisa**, **događajima autentifikacije**, **operacijama sa paketima** i **porukama jezgra i korisničkog prostora**. Tokom odgovora na incident pokušajte da sačuvate i **trajni** dnevnik (`/var/log/journal/`) i **privremeni** dnevnik (`/run/log/journal/`), jer kratkotrajne aktivnosti napadača mogu postojati samo u ovom drugom.<sup>[[2]](#references)</sup>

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

Korisna polja dnevnika za početnu procenu obuhvataju `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` i `MESSAGE`. Ako je journald konfigurisan bez trajnog skladištenja, očekujte samo nedavne podatke u direktorijumu `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtriranje, izvoz u JSON i veličina dnevnika

`journalctl` čita strukturirane zapise iz `systemd-journald` i podržava filtriranje prema pokretanju sistema, prioritetu, jedinici, UID-u i relativnom vremenu. Kombinujte te filtere sa JSON izlazom kada treba da sačuvate ili uporedite dokaze; samo filtriranje ne dokazuje da dnevnici nisu izmenjeni.<sup>[[4]](#references)[[5]](#references)</sup>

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

Dodajte `--grep 'Invalid user' --case-sensitive` ili `-k` (samo poruke jezgra) kada su vam potrebni precizniji filteri i imajte na umu da se selektori `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` i `_TRANSPORT` mogu kombinovati za ciljano pretraživanje.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Početna procena okvira za reviziju (`auditd`)

Ako je `auditd` omogućen, koristite ga kad god vam je potrebno **pripisivanje procesa** pri izmenama datoteka, izvršavanju komandi, aktivnostima prijavljivanja ili instalaciji paketa.<sup>[[3]](#references)</sup>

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

Ako su pravila postavljena sa ključevima, krenite od njih umesto da pretražujete neobrađene dnevnike:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Istorija korisnika i aplikacija

**Linux vodi istoriju komandi za svakog korisnika**, koja se čuva u:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_istorija

Pored toga, komanda `last -Faiwx` prikazuje spisak korisničkih prijava. Proverite da li ima nepoznatih ili neočekivanih prijava.

Proverite datoteke koje mogu da dodele dodatne privilegije:

- Pregledajte `/etc/sudoers` da biste pronašli neočekivane privilegije koje su možda dodeljene korisnicima.
- Pregledajte `/etc/sudoers.d/` da biste pronašli neočekivane privilegije koje su možda dodeljene korisnicima.
- Pregledajte `/etc/groups` da biste utvrdili postoje li neuobičajena članstva u grupama ili dozvole.
- Pregledajte `/etc/passwd` da biste utvrdili postoje li neuobičajena članstva u grupama ili dozvole.

Neke aplikacije takođe generišu sopstvene dnevnike:

- **SSH**: Pregledajte _\~/.ssh/authorized_keys_ i _\~/.ssh/known_hosts_ da biste pronašli neovlašćene udaljene veze.
- **Gnome Desktop**: Proverite _\~/.recently-used.xbel_ da biste pronašli nedavno otvarane datoteke u Gnome aplikacijama.
- **Firefox/Chrome**: Proverite istoriju pregledača i preuzimanja u _\~/.mozilla/firefox_ ili _\~/.config/google-chrome_ da biste pronašli sumnjive aktivnosti.
- **VIM**: Pregledajte _\~/.viminfo_ da biste utvrdili detalje korišćenja, kao što su putanje do pristupanih datoteka i istorija pretrage.
- **Open Office**: Proverite nedavno otvarane dokumente, što može ukazivati na kompromitovane datoteke.
- **FTP/SFTP**: Pregledajte zapisnike u _\~/.ftp_history_ ili _\~/.sftp_history_ da biste pronašli potencijalno neovlašćene prenose datoteka.
- **MySQL**: Ispitajte _\~/.mysql_history_ da biste pregledali izvršene MySQL upite, koji mogu otkriti neovlašćene aktivnosti nad bazom podataka.
- **Less**: Analizirajte _\~/.lesshst_ da biste pregledali istoriju korišćenja, uključujući pregledane datoteke i izvršene komande.
- **Git**: Pregledajte _\~/.gitconfig_ i _.git/logs_ projekta da biste pronašli promene u repozitorijumima.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Istorija USB događaja (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) je mali softver napisan isključivo u jeziku Python 3, koji obrađuje Linux datoteke zapisnika (`/var/log/syslog*` ili `/var/log/messages*`, u zavisnosti od distribucije) da bi sastavio tabele istorije USB događaja.

Zanimljivo je **znati sve USB uređaje koji su korišćeni** , a korisnije je ako imate odobrenu listu USB uređaja kako biste pronašli „događaje kršenja pravila“ (korišćenje USB uređaja koji nisu na toj listi).

### <span class="translation-source-anchor" id="installation"></span>Instalacija

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Primeri

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Više primera i informacija na GitHub-u: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Objašnjenje Linux zapisnika](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Forenzička analiza Linux dnevnika](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 – revizija sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Kako koristiti komandu journalctl za pregled Linux zapisnika](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — priručnik za Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
