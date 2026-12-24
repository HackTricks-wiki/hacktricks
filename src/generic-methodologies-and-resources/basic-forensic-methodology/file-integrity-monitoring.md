# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Monitorowanie integralności plików

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Punkt odniesienia

Punkt odniesienia polega na utworzeniu migawki wybranych części systemu, aby **porównać ją z przyszłym stanem i wykryć zmiany**.

Można na przykład obliczyć i zapisać skrót każdego pliku w systemie plików, aby móc ustalić, które pliki zostały zmodyfikowane.\
Można to zrobić również w przypadku utworzonych kont użytkowników, uruchomionych procesów i usług oraz wszelkich innych elementów, które nie powinny się często zmieniać albo nie powinny zmieniać się wcale.

**Przydatny punkt odniesienia** zazwyczaj przechowuje więcej niż sam skrót: warto śledzić również uprawnienia, właściciela, grupę, znaczniki czasu, i-węzeł, cel dowiązania symbolicznego, listy ACL oraz wybrane atrybuty rozszerzone.<sup>[[4]](#references)</sup> Z perspektywy poszukiwania śladów atakującego pomaga to wykrywać **manipulacje ograniczone do uprawnień**, **atomową podmianę plików** oraz **utrwalanie obecności za pomocą zmodyfikowanych plików usług/jednostek** , nawet jeśli zmiana skrótu zawartości nie jest pierwszą zmianą.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Monitorowanie integralności plików

Monitorowanie integralności plików (FIM) to kluczowa technika bezpieczeństwa, która chroni środowiska IT i dane poprzez śledzenie zmian w plikach. Zwykle łączy:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Porównywanie z punktem odniesienia:** przechowuj metadane i kryptograficzne sumy kontrolne (najlepiej `SHA-256` lub lepsze) do późniejszych porównań.
2. **Powiadomienia w czasie rzeczywistym:** subskrybuj natywne dla systemu operacyjnego zdarzenia dotyczące plików, aby wiedzieć, **który plik uległ zmianie, kiedy i — najlepiej — który proces lub użytkownik go zmienił**.
3. **Okresowe ponowne skanowanie:** ponownie weryfikuj stan po ponownym uruchomieniu systemu, utracie zdarzeń, awarii agenta lub celowych działaniach antyforensycznych.

Na potrzeby wyszukiwania zagrożeń FIM jest zwykle bardziej przydatny, gdy obejmuje **ścieżki o dużej wartości** , takie jak:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- jednostki `systemd`, lokalizacje zadań cron, materiały SSH, moduły PAM, katalogi główne witryn internetowych
- lokalizacje utrwalania obecności w systemie Windows, pliki binarne usług, pliki zadań zaplanowanych, foldery autostartu
- zapisywalne warstwy kontenerów oraz sekrety/konfiguracje montowane przez powiązania

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Zaplecza monitorowania w czasie rzeczywistym i martwe pola

### <span class="translation-source-anchor" id="linux"></span>Linuksie

Wybór zaplecza zbierającego dane ma znaczenie:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: łatwe w użyciu i powszechne, ale limity monitorowania mogą się wyczerpać, a niektóre sytuacje brzegowe pozostają niewykryte.
- **`auditd` / framework audytowy**: lepsze rozwiązanie, gdy trzeba ustalić **kto zmienił plik** (UID logowania, identyfikator procesu i jego nazwę).
- **`eBPF` / `kprobes`**: nowsze rozwiązania stosowane przez nowoczesne systemy FIM, które wzbogacają zdarzenia i ograniczają część problemów operacyjnych związanych z wdrożeniami opartymi wyłącznie na `inotify`.

Kilka praktycznych pułapek:<sup>[[1]](#references)[[5]](#references)</sup>

- Jeśli program **zastępuje** plik za pomocą `write temp -> rename`, monitorowanie samego pliku może przestać być przydatne. **Monitoruj katalog nadrzędny**, a nie tylko plik.
- Kolektory oparte na `inotify` mogą pomijać zdarzenia lub działać gorzej w przypadku **bardzo dużych drzew katalogów**, **operacji na dowiązaniach twardych** albo po **usunięciu monitorowanego pliku**.
- Bardzo duże rekurencyjne zestawy monitorowanych katalogów mogą po cichu przestać działać, jeśli wartości `fs.inotify.max_user_watches`, `max_user_instances` lub `max_queued_events` są zbyt niskie.
- W przypadku monitorowania opartego na `inotify` systemy plików w sieci stanowią martwy punkt, ponieważ zmiany zdalne nie są zgłaszane.

Przykładowa konfiguracja bazowa i weryfikacja za pomocą AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Przykładowa konfiguracja `osquery` FIM ukierunkowana na ścieżki wykorzystywane przez atakujących do utrwalania dostępu:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Jeśli potrzebujesz **przypisania zdarzenia do procesu** , a nie tylko zmian na poziomie ścieżek, wybierz telemetrię opartą na audycie, taką jak `osquery` w `process_file_events` lub tryb `whodata` w Wazuh.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: telemetria wywołań systemowych to nie FIM

W nowoczesnym systemie Linux monitorowanie `openat(2)`, `write(2)` lub innych punktów wejścia wywołań systemowych **nie jest równoważne monitorowaniu wynikającej z nich operacji na systemie plików**. Proof of concept **Curing** z 2025 r. kolejkował żądania dotyczące plików i sieci za pośrednictwem `io_uring`, przez co produkty lub zasady podpięte wyłącznie do odpowiadających im wpisów wywołań systemowych dla poszczególnych operacji traciły telemetrię procesów. W tych samych testach komponent FIM ograniczony do ścieżki nadal wykrywał modyfikacje plików, co pokazuje, że jest to **martwy punkt wynikający z umiejscowienia punktu przechwytywania**, a nie obejście uprawnień ani sposób na pokonanie każdego zaplecza FIM.<sup>[[10]](#references)</sup>

Podczas weryfikacji czujnika modyfikuj ten sam plik kontrolny na kilka sposobów: zwykłym `write`, przez `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, atomową podmianę oraz `io_uring`. Sprawdź nie tylko, czy wykryto końcową zmianę sumy kontrolnej, lecz także, czy zdarzenie zachowuje informacje o odpowiedzialnym procesie, kontenerze/cgroup, ścieżce widocznej w przestrzeni nazw, i-węźle oraz parze nazw przed i po zmianie. Brak zdarzenia w czasie rzeczywistym, po którym skan okresowy wykrywa rozbieżność, należy traktować jako **utratę telemetrii**, a nie jako rutynową, niewyjaśnioną zmianę.<sup>[[10]](#references)[[11]](#references)</sup>

W przypadku monitorowania opartego na eBPF wybieraj typowe punkty egzekwowania w jądrze zamiast listy sond w punktach wejścia wywołań systemowych. Na przykład zasada dostępu do plików w Tetragonie używa `security_file_permission`, aby objąć zwykłe operacje wejścia/wyjścia, `sendfile`, `copy_file_range`, AIO i `io_uring`; osobno obejmuje mapowania pamięci za pomocą `security_mmap_file` oraz zmiany rozmiaru za pomocą `security_path_truncate`. To również pokazuje, dlaczego jeden punkt przechwytywania rzadko zapewnia pełne pokrycie.<sup>[[11]](#references)</sup>

### Windows

W systemie Windows FIM jest skuteczniejszy, gdy połączysz **dzienniki zmian** z **telemetrią procesów i plików o wysokiej wartości sygnału**:<sup>[[6]](#references)[[7]](#references)</sup>

- **Dziennik USN NTFS** zapewnia trwały, obejmujący cały wolumin rejestr zmian plików.
- **Zdarzenie 11 w Sysmon** jest przydatne do wykrywania tworzenia i nadpisywania plików.
- **Zdarzenie 2 w Sysmon** pomaga wykrywać **manipulowanie znacznikami czasu**.
- **Zdarzenie 15 w Sysmon** jest przydatne do wykrywania **nazwanych alternatywnych strumieni danych (ADS)** , takich jak `Zone.Identifier` lub ukryte strumienie ładunku.

Przykłady szybkiej analizy wstępnej dziennika USN:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Więcej informacji o technikach antyśledczych związanych z **manipulowaniem znacznikami czasu**, **nadużywaniem ADS** i **manipulowaniem dziennikiem USN** znajdziesz w artykule [Techniki antyśledcze](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Kontenery

FIM kontenerów często nie wykrywa rzeczywistej ścieżki zapisu. W przypadku Dockera `overlay2` system plików kontenera łączy warstwy obrazu tylko do odczytu `lowerdir` z zapisywalną **warstwą górną** (`upperdir`/`diff`), a zapisy do plików obrazu są kopiowane do tej warstwy górnej.<sup>[[8]](#references)</sup> Dlatego:

- Monitorowanie wyłącznie ścieżek **wewnątrz** krótkotrwałego kontenera może nie wykryć zmian po jego ponownym utworzeniu.
- Często bardziej przydatne jest monitorowanie **ścieżki na hoście** , na której znajduje się zapisywalna warstwa, albo odpowiedniego woluminu montowanego przez bind mount.
- FIM warstw obrazu różni się od FIM systemu plików działającego kontenera.

Informacje o porównywaniu migawek podczas dochodzenia znajdziesz w artykule [Analiza modyfikacji kontenerów i obrazów Docker](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Wskazówki dotyczące poszukiwania śladów z perspektywy atakującego

- Śledź **definicje usług** i **harmonogramy zadań** równie uważnie jak pliki binarne. Atakujący często uzyskują trwałość, modyfikując plik jednostki, wpis cron lub plik XML zadania, zamiast łatać `/bin/sshd`.
- Sam skrót treści nie wystarczy. Wiele naruszeń bezpieczeństwa najpierw ujawnia się jako **zmiana właściciela, trybu, atrybutów rozszerzonych lub listy ACL**.
- Jeśli podejrzewasz zaawansowane włamanie, zastosuj obie metody: **monitorowanie integralności plików w czasie rzeczywistym** , aby wykrywać nowe działania, oraz **porównanie z bazową wersją offline** z zaufanego nośnika.
- Jeśli atakujący uzyskał uprawnienia administratora lub możliwość wykonywania kodu w jądrze, nie ufaj agentowi FIM ani jego bazie danych. W miarę możliwości przechowuj dzienniki i bazy odniesienia zdalnie lub na nośnikach tylko do odczytu.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Narzędzia

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh — monitorowanie integralności plików / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Moduł integralności plików Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Monitorowanie integralności plików za pomocą osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Śledzenie Linuksa: przypadek użycia monitorowania integralności plików (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Monitorowanie integralności plików w Wazuh (Syscheck i tryb whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Podręcznik AIDE w wersji 0.16.2](https://aide.github.io/doc/)
- [5] [Strona podręcznika systemu Linux: inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Sterownik pamięci masowej OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Zaawansowane ustawienia FIM w Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [Rootkit io_uring omija narzędzia zabezpieczeń systemu Linux (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Dostęp do nazw plików: obsługa ścieżek synchronicznych, asynchronicznych, mapowanych i związanych z obcinaniem (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
