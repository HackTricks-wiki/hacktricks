# <span class="translation-source-anchor" id="linux-forensics"></span>Informatyka śledcza w Linuksie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Wybierz według dowodów lub zadania

| Dowód lub zadanie | Zacznij tutaj |
| --- | --- |
| Działający host z Linuksem | [Zbieranie informacji wstępnych](#initial-information-gathering) |
| Nieoczekiwane programy lub mapy BPF | [Telemetria eBPF i poszukiwanie rootkitów](#ebpf-telemetry-and-rootkit-hunting) |
| Pliki dzienników systemowych lub uwierzytelniania | [Analiza dzienników Linuksa](linux-log-analysis.md#system-and-authentication-log-files) |
| Dzienniki systemd — bieżące lub skopiowane | [Ochrona dzienników i inspekcja offline](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Rekordy audytu | [Ustalanie źródła zdarzeń w auditd i wyszukiwanie według kluczy](linux-log-analysis.md#audit-framework-triage-auditd) |
| Ślad wywołań systemowych procesu | [Wstępna analiza za pomocą strace, SQLite i FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Obraz dysku | [Analiza wstępna obrazu dysku](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Zbieranie informacji wstępnych

### <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Przede wszystkim zaleca się przygotować **pamięć USB** zawierającą **sprawdzone, zaufane pliki binarne i biblioteki** (możesz po prostu pobrać Ubuntu i skopiować foldery _/bin_, _/sbin_, _/lib,_ i _/lib64_), a następnie podłączyć pamięć USB, i zmodyfikować zmienne środowiskowe, aby korzystać z tych plików binarnych:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Po skonfigurowaniu systemu tak, aby korzystał ze sprawdzonych i zaufanych plików binarnych, możesz zacząć **zbierać podstawowe informacje**:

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

#### <span class="translation-source-anchor" id="suspicious-information"></span>Podejrzane informacje

Podczas zbierania podstawowych informacji należy sprawdzić, czy nie występują nietypowe rzeczy, takie jak:

- Procesy **root** zwykle mają niskie wartości PID, więc jeśli znajdziesz proces użytkownika root z wysokim PID-em, możesz nabrać podejrzeń
- Sprawdź **zarejestrowane konta** użytkowników bez powłoki w pliku `/etc/passwd`
- Sprawdź **skróty haseł** w pliku `/etc/shadow` użytkowników bez powłoki

### <span class="translation-source-anchor" id="memory-dump"></span>Zrzut pamięci

Aby uzyskać zrzut pamięci działającego systemu, zaleca się użycie [**LiME**](https://github.com/504ensicsLabs/LiME).\
Aby go **skompilować** , musisz użyć **tego samego jądra** , którego używa zaatakowana maszyna.

> [!TIP]
> Pamiętaj, że **nie możesz instalować LiME ani niczego innego** na zaatakowanej maszynie, ponieważ spowoduje to wprowadzenie w niej wielu zmian

Jeśli więc masz identyczną wersję Ubuntu, możesz użyć polecenia `apt-get install lime-forensics-dkms`\
W przeciwnym razie musisz pobrać [**LiME**](https://github.com/504ensicsLabs/LiME) z GitHuba i skompilować go z właściwymi nagłówkami jądra. Aby **uzyskać dokładne nagłówki jądra** zaatakowanej maszyny, wystarczy **skopiować katalog** `/lib/modules/<kernel version>` na swoją maszynę, a następnie **skompilować** LiME, używając tych nagłówków:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME obsługuje 3 **formaty**:

- Surowy (wszystkie segmenty połączone ze sobą)
- Wyrównany (jak surowy, ale z zerami w odpowiednich bitach)
- Lime (zalecany format z metadanymi

LiME może też **wysyłać zrzut przez sieć** , zamiast zapisywać go w systemie, na przykład przy użyciu: `path=tcp:4444`

Aby przeanalizować pozyskany obraz pamięci systemowej, przejdź dalej do [symboli i profili systemów operacyjnych Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Obrazowanie dysku

#### <span class="translation-source-anchor" id="shutting-down"></span>Wyłączanie

Najpierw należy **wyłączyć system**. Nie zawsze jest to możliwe, ponieważ czasami system działa jako serwer produkcyjny, którego firma nie może sobie pozwolić wyłączyć.\
Istnieją **2 sposoby** wyłączenia systemu: **normalne wyłączenie** i **wyciągnięcie wtyczki z gniazdka**. Pierwszy sposób pozwoli **procesom zakończyć działanie w zwykły sposób** i **zsynchronizować** **system plików**, ale da też potencjalnemu **złośliwemu oprogramowaniu** możliwość **zniszczenia dowodów**. Podejście polegające na „wyciągnięciu wtyczki z gniazdka” może spowodować **utratę części informacji** (niewiele informacji zostanie utraconych, ponieważ zrzut pamięci został już wykonany), a **złośliwe oprogramowanie nie będzie miało żadnej możliwości** , by cokolwiek z tym zrobić. Dlatego jeśli **podejrzewasz** , że w systemie może znajdować się **złośliwe oprogramowanie**, po prostu wykonaj w systemie **polecenie `sync`** **i** wyciągnij wtyczkę z gniazdka.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Tworzenie obrazu dysku

Należy pamiętać, że **przed podłączeniem komputera do jakichkolwiek urządzeń związanych ze sprawą** trzeba się upewnić, że będzie on **zamontowany tylko do odczytu** , aby uniknąć modyfikacji jakichkolwiek informacji.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Wstępna analiza obrazu dysku

Tworzenie obrazu dysku bez dodawania kolejnych danych.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Wyszukiwanie znanego złośliwego oprogramowania

### <span class="translation-source-anchor" id="modified-system-files"></span>Zmodyfikowane pliki systemowe

Linux oferuje narzędzia do sprawdzania integralności komponentów systemu, co ma kluczowe znaczenie przy wykrywaniu potencjalnie problematycznych plików.<sup>[[1]](#references)</sup>

- **Systemy oparte na Red Hat**: użyj `rpm -Va`, aby przeprowadzić kompleksową kontrolę.
- **Systemy oparte na Debianie**: wykonaj wstępną weryfikację za pomocą `dpkg --verify`, a następnie użyj `debsums | grep -v "OK$"` (po zainstalowaniu `debsums` poleceniem `apt-get install debsums`), aby wykryć ewentualne problemy.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Telemetria eBPF i wykrywanie rootkitów

Badania nad rootkitami wykazały istnienie zarówno implantów opartych na eBPF, takich jak TripleCross, jak i backdoorów opartych na BPF, takich jak warianty BPFDoor. Nieoczekiwane programy BPF, dołączenia lub mapy traktuj jako wskazówki do dalszego dochodzenia, a nie dowód na naruszenie bezpieczeństwa.<sup>[[8]](#references)[[9]](#references)</sup> Sprawdź konfigurację autoryzowanych systemów za pomocą `bpftool` lub `eBPFmon`: `bpftool` może wyliczać programy i mapy, zrzucać instrukcje programów oraz odczytywać obsługiwane funkcje, a eBPFmon prezentuje te informacje w interfejsie TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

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

Skoreluj wyniki działania `bpftool` z oczekiwanymi dołączeniami NIC/cgroup; nagły pojaw `xdp` lub programu `kprobe` należącego do niezatwierdzonego PID-u to wskazówka do dalszego dochodzenia, a nie niepodważalny dowód wstrzyknięcia ładunku.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Wykrywanie złośliwego oprogramowania i rootkitów

Przeczytaj poniższą stronę, aby poznać narzędzia przydatne do wykrywania złośliwego oprogramowania:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Wyszukiwanie zainstalowanych programów

Aby skutecznie wyszukiwać zainstalowane programy w systemach Debian i Red Hat, warto korzystać z dzienników i baz danych systemowych, a także ręcznie sprawdzać typowe katalogi.<sup>[[1]](#references)</sup>

- W systemie Debian sprawdź _**`/var/lib/dpkg/status`**_ i _**`/var/log/dpkg.log`**_ , aby uzyskać szczegółowe informacje o instalacjach pakietów ; użyj `grep`, aby filtrować konkretne informacje.
- Użytkownicy Red Hat mogą odpytać bazę danych RPM poleceniem `rpm -qa --root=/mntpath/var/lib/rpm`, aby wyświetlić listę zainstalowanych pakietów.

Aby znaleźć oprogramowanie zainstalowane ręcznie lub poza tymi menedżerami pakietów, sprawdź katalogi takie jak _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ i _**`/sbin`**_. Połącz listy katalogów z poleceniami specyficznymi dla systemu, aby zidentyfikować pliki wykonywalne niepowiązane ze znanymi pakietami i skuteczniej wyszukać wszystkie zainstalowane programy.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Odzyskiwanie usuniętych, działających plików binarnych

Wyobraź sobie proces uruchomiony z /tmp/exec, a następnie usunięty. Można go odzyskać

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Analiza śladów wywołań systemowych z użyciem SQLite i FTS5

Gdy proces nadal działa lub można go ponownie uruchomić w laboratorium, **`strace`** pozwala szybko uzyskać ślad jego zachowania bez konieczności używania modułów jądra ani pełnej telemetrii EDR. W przypadku dużych śladów nie czytaj bezpośrednio surowego dziennika ani nie wklejaj go do LLM: zapisz go w bazie danych **SQLite** i odpytuj tylko o niezbędny podzbiór.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Podłączenie `strace` zmienia czas działania procesu i może wpływać na wyścigi lub inne delikatne błędy. Jeśli to możliwe, odtwórz problem na kopii lub w systemie laboratoryjnym.

### <span class="translation-source-anchor" id="capture"></span>Przechwytywanie

Nowy proces:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Działający proces:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Przydatne opcje:

- `-ff`: śledzenie forków/wątków i osobne pliki wyjściowe dla każdego procesu
- `-ttt`: znaczniki czasu w formacie epoki, ułatwiające korelowanie na osi czasu
- `-yy`: określanie ścieżek plików lub gniazd odpowiadających deskryptorom plików, gdy to możliwe
- `-s 4096`: zapobieganie obcinaniu długich ścieżek i argumentów buforów

### <span class="translation-source-anchor" id="normalize"></span>Normalizacja

Praktyczny schemat zakłada jeden wiersz na wywołanie systemowe i jeden wiersz na argument:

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

Pozwala to uniknąć spłaszczania wierszy wywołań systemowych o różnej strukturze do jednej szerokiej tabeli i zapewnia przewidywalne łączenia podczas analizy.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indeksowanie argumentów tekstowych za pomocą FTS5

Naiwne wyszukiwanie ścieżek za pomocą `LIKE "%...%"` staje się bardzo powolne w przypadku dużych śladów. Utwórz indeks FTS5 dla tekstu argumentów i wyszukuj w nim:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Przykład: odzyskaj informacje o operacjach na plikach w `/tmp` bez skanowania każdego wiersza:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Analizy o wysokiej wartości

- **Przejęcie ścieżki PATH / fałszywe sudo**: wyszukaj operacje zapisu oraz działania `chmod`/`rename` w `~/.local/bin/`, a następnie skoreluj je z późniejszymi wywołaniami `execve` nazw przypominających uprzywilejowane, takich jak `sudo`.
- **TOCTOU w przypadku plików tymczasowych**: śledź tę samą ścieżkę `/tmp/...` w wywołaniach `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` i `execve`, aby wykryć luki między sprawdzeniem a użyciem.
- **Ustalenie przyczyny awarii**: skoreluj wywołanie `mmap` dla pliku z zapisem lub skróceniem tego samego i-węzła lub ścieżki przez inny proces, a następnie sprawdź sekwencję sygnałów i zakończenia pod kątem `SIGBUS`.
- **Odzyskiwanie docelowych adresów sieciowych**: filtruj argumenty `connect`, `sendto`, `sendmsg`, `recvfrom` oraz argumenty związane z gniazdami, aby wyodrębnić adresy IP i porty peerów.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Analiza śladów wspomagana przez LLM

Jeśli chcesz skorzystać z pomocy LLM, udostępnij uchwyt SQLite z dostępem **tylko do odczytu** i przekaż pełny schemat. Pozwól mu wykonywać surowe zapytania SQL zamiast ukrywać bazę za wąskimi funkcjami pomocniczymi. Zwykle lepiej sprawdza się to przy złączeniach, korelacji czasowej i wyszukiwaniu FTS.

Praktyczne zasady:

- Ustaw bazę danych jako dostępną tylko do odczytu, na przykład za pomocą `sqlite3 'file:trace.db?mode=ro'`.
- Pokaż modelowi przykłady poprawnych zapytań `JOIN` i `FTS5 MATCH`.
- **Nie** wklejaj do promptu surowych logów `strace` o rozmiarze wielu gigabajtów.
- Zadawaj konkretne pytania, takie jak:
  - „Wymień trwałe pliki zapisane przez ten program”.
  - „Czy utworzył lub zastąpił pliki wykonywalne w katalogach PATH kontrolowanych przez użytkownika?”
  - „Wyjaśnij, dlaczego ten ślad kończy się sygnałem SIGBUS”.

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Sprawdź lokalizacje autostartu

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Zaplanowane zadania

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Szukaj: nadużycia Cron/Anacron przez 0anacron i podejrzane skrypty zastępcze
Atakujący często modyfikują skrypt zastępczy 0anacron znajdujący się w każdym katalogu /etc/cron.*/, aby zapewnić jego okresowe uruchamianie.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Szukaj: cofnięcia wzmocnień SSH i powłok z backdoorem
Zmiany w sshd_config i powłokach kont systemowych są częstym działaniem po uzyskaniu dostępu, mającym na celu jego utrzymanie.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Szukaj: oznak chmurowego C2 (Dropbox/Cloudflare Tunnel)
- Sygnały kontrolne Dropbox API zazwyczaj korzystają z api.dropboxapi.com lub content.dropboxapi.com przez HTTPS z tokenami Authorization: Bearer.
  - Szukaj w danych z serwera proxy/Zeek/NetFlow nieoczekiwanego ruchu wychodzącego z serwerów do Dropboxa.
- Cloudflare Tunnel (`cloudflared`) zapewnia zapasowy kanał C2 przez wychodzące połączenia na port 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Usługi

Ścieżki, w których można zainstalować złośliwe oprogramowanie jako usługę:

- **/etc/inittab**: wywołuje skrypty inicjalizacyjne, takie jak rc.sysinit, które następnie kierują do skryptów startowych.
- **/etc/rc.d/** i **/etc/rc.boot/**: zawierają skrypty uruchamiające usługi; ten drugi katalog występuje w starszych wersjach Linuksa.
- **/etc/init.d/**: w niektórych wersjach Linuksa, takich jak Debian, służy do przechowywania skryptów startowych.
- Usługi można również aktywować za pomocą **/etc/inetd.conf** lub **/etc/xinetd/**, w zależności od odmiany Linuksa.
- **/etc/systemd/system**: katalog na skrypty menedżera systemu i usług.
- **/etc/systemd/system/multi-user.target.wants/**: zawiera dowiązania do usług, które powinny być uruchamiane w trybie wieloużytkownikowym.
- **/usr/local/etc/rc.d/**: katalog na niestandardowe usługi i usługi innych firm.
- **\~/.config/autostart/**: katalog na aplikacje uruchamiane automatycznie dla danego użytkownika, który może być kryjówką złośliwego oprogramowania wymierzonego w użytkowników.
- **/lib/systemd/system/**: domyślne pliki jednostek dla całego systemu, dostarczane przez zainstalowane pakiety.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Szukaj: timery systemd i jednostki tymczasowe

Mechanizmy utrwalania dostępu w systemd nie ograniczają się do plików `.service`. Sprawdź jednostki `.timer`, jednostki użytkownika oraz **jednostki tymczasowe** tworzone w czasie działania systemu.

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

Jednostki tymczasowe łatwo przeoczyć, ponieważ `/run/systemd/transient/` nie jest **trwały**. Jeśli tworzysz obraz działającego systemu, skopiuj go przed wyłączeniem.

### <span class="translation-source-anchor" id="kernel-modules"></span>Moduły jądra

Moduły jądra Linuksa, często wykorzystywane przez złośliwe oprogramowanie jako składniki rootkitów, są ładowane podczas uruchamiania systemu. Kluczowe dla tych modułów katalogi i pliki to:

- **/lib/modules/$(uname -r)**: zawiera moduły dla aktualnie uruchomionej wersji jądra.
- **/etc/modprobe.d**: zawiera pliki konfiguracyjne sterujące ładowaniem modułów.
- **/etc/modprobe** i **/etc/modprobe.conf**: pliki z globalnymi ustawieniami modułów.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Inne lokalizacje autostartu

Linux wykorzystuje różne pliki do automatycznego uruchamiania programów po zalogowaniu użytkownika; mogą one skrywać złośliwe oprogramowanie:

- **/etc/profile.d/**\*, **/etc/profile** i **/etc/bash.bashrc**: są uruchamiane przy logowaniu dowolnego użytkownika.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** i **\~/.config/autostart**: pliki użytkownika uruchamiane podczas jego logowania.
- **/etc/rc.local**: jest uruchamiany po uruchomieniu wszystkich usług systemowych, co oznacza zakończenie przejścia do środowiska wieloużytkownikowego.

## <span class="translation-source-anchor" id="examine-logs"></span>Sprawdź dzienniki

Informacje o dziennikach systemowych i uwierzytelniania, journald, auditd, historii poleceń i aplikacji oraz historii zdarzeń USB znajdziesz w [analizie dzienników Linuksa](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Sprawdź konta użytkowników i aktywność logowania

Sprawdź _**/etc/passwd**_, _**/etc/shadow**_ oraz **dzienniki zabezpieczeń** pod kątem nietypowych nazw lub kont utworzonych lub używanych w krótkim czasie przed znanymi zdarzeniami nieautoryzowanymi. Sprawdź również, czy nie doszło do ataków brute force na sudo.\
Sprawdź też pliki, takie jak _**/etc/sudoers**_ i _**/etc/groups**_ , pod kątem nieoczekiwanych uprawnień przyznanych użytkownikom.\
Na koniec poszukaj kont z **brakiem haseł** lub hasłami **łatwymi do odgadnięcia** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Badanie systemu plików

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analiza struktur systemu plików w badaniu złośliwego oprogramowania

Podczas badania incydentów związanych ze złośliwym oprogramowaniem struktura systemu plików jest kluczowym źródłem informacji, ujawniającym zarówno sekwencję zdarzeń, jak i zawartość złośliwego oprogramowania. Twórcy złośliwego oprogramowania opracowują jednak techniki utrudniające tę analizę, takie jak modyfikowanie znaczników czasu plików lub unikanie systemu plików przy przechowywaniu danych.<sup>[[1]](#references)</sup>

Aby przeciwdziałać tym metodom antykryminalistycznym, należy:

- **Przeprowadzić dokładną analizę osi czasu** za pomocą narzędzi takich jak **Autopsy** do wizualizacji osi czasu zdarzeń lub **Sleuth Kit** i jego narzędzia `mactime` do uzyskiwania szczegółowych danych osi czasu.
- **Zbadać nieoczekiwane skrypty** w zmiennej $PATH systemu, które mogą obejmować skrypty powłoki lub PHP używane przez atakujących.
- **Sprawdzić `/dev` pod kątem nietypowych plików**, ponieważ katalog ten tradycyjnie zawiera pliki specjalne, ale mogą się w nim znajdować pliki związane ze złośliwym oprogramowaniem.
- **Poszukać ukrytych plików lub katalogów** o nazwach takich jak „.. ” (dwie kropki i spacja) lub „..^G” (dwie kropki i znak sterujący G), które mogą ukrywać złośliwą zawartość.
- **Zidentyfikować pliki setuid roota** za pomocą polecenia: `find / -user root -perm -04000 -print` Polecenie to znajduje pliki z podwyższonymi uprawnieniami, które mogą zostać wykorzystane przez atakujących.
- **Przejrzeć znaczniki czasu usunięcia** w tabelach i-węzłów, aby wykryć masowe usuwanie plików, mogące wskazywać na obecność rootkitów lub trojanów.
- **Sprawdzić sąsiednie i-węzły** pod kątem pobliskich złośliwych plików po zidentyfikowaniu jednego z nich, ponieważ mogły zostać umieszczone razem.
- **Sprawdzić typowe katalogi plików binarnych** (_/bin_, _/sbin_) pod kątem ostatnio zmodyfikowanych plików, ponieważ mogły zostać zmienione przez złośliwe oprogramowanie.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Zauważ, że **atakujący** może **zmienić** **czas** , aby **pliki wyglądały na** **legalne**, ale nie **może** zmienić **i-węzła**. Jeśli **plik** wskazuje, że został utworzony i zmodyfikowany w **tym samym czasie** co pozostałe pliki w tym samym folderze, ale jego **i-węzeł** ma **nieoczekiwanie większą wartość**, oznacza to, że **znaczniki czasu tego pliku zostały zmodyfikowane**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Szybka wstępna analiza i-węzłów

Jeśli podejrzewasz działania antykryminalistyczne, na wczesnym etapie wykonaj te kontrole dotyczące i-węzłów:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Jeśli podejrzany i-węzeł znajduje się na obrazie lub urządzeniu z systemem plików EXT, sprawdź bezpośrednio metadane i-węzła:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Przydatne pola:
- **Łącza**: jeśli wartość wynosi `0`, żaden wpis katalogu nie odwołuje się obecnie do tego i-węzła.
- **dtime**: znacznik czasu usunięcia ustawiany po odłączeniu i-węzła.
- **ctime/mtime**: pomagają powiązać zmiany metadanych i zawartości z chronologią incydentu.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Możliwości, atrybuty rozszerzone i rootkity przestrzeni użytkownika oparte na preload

Współczesne mechanizmy trwałości w Linuksie często unikają oczywistych plików binarnych `setuid`, a zamiast tego nadużywają **możliwości plików**, **atrybutów rozszerzonych** oraz dynamicznego programu ładującego.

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

Zwróć szczególną uwagę na biblioteki wskazywane w **zapisywalnych** ścieżkach, takich jak `/tmp`, `/dev/shm`, `/var/tmp` lub nietypowe lokalizacje w `/usr/local/lib`. Sprawdź też pliki binarne z przypisanymi możliwościami, które nie należą do żadnego pakietu, i porównaj je z wynikami weryfikacji pakietów (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Porównywanie wersji systemu plików

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Podsumowanie porównania wersji systemu plików

Aby porównać wersje systemu plików i wskazać zmiany, użyjemy uproszczonych poleceń `git diff`:<sup>[[2]](#references)</sup>

- **Aby znaleźć nowe pliki**, porównaj dwa katalogi:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Aby znaleźć zmodyfikowaną zawartość**, wyświetl zmiany, pomijając określone wiersze:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Aby wykryć usunięte pliki**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Opcje filtrowania** (`--diff-filter`) pozwalają zawęzić wyniki do określonych zmian, takich jak dodane (`A`), usunięte (`D`) lub zmodyfikowane (`M`) pliki.
  - `A`: dodane pliki
  - `C`: skopiowane pliki
  - `D`: usunięte pliki
  - `M`: zmodyfikowane pliki
  - `R`: zmienione nazwy plików
  - `T`: zmiany typu (np. plik na dowiązanie symboliczne)
  - `U`: nierozwiązane pliki
  - `X`: pliki o nieznanym stanie
  - `B`: uszkodzone pliki

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Przewodnik terenowy po informatyce śledczej dotyczącej złośliwego oprogramowania w systemach Linux: Przewodniki terenowe po informatyce śledczej – rozdział 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Łatanie w celu zapewnienia trwałości: jak złośliwe oprogramowanie DripDropper dla systemu Linux rozprzestrzenia się w chmurze](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Przywitaj się z Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Rozszerzenie SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: nowe narzędzie do eksplorowania aplikacji eBPF i interakcji z nimi](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor w sieciach telekomunikacyjnych](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Dokumentacja BPF — dokumentacja jądra Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
