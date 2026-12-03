# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>Przejście przez ścieżki podczas rozpakowywania archiwum („Zip-Slip”)

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Omówienie

Wiele formatów archiwów (ZIP, RAR, TAR, 7-ZIP itd.) pozwala, by każdy wpis zawierał własną **ścieżkę wewnętrzną**. Gdy narzędzie do rozpakowywania bezkrytycznie respektuje tę ścieżkę, spreparowana nazwa pliku zawierająca `..` lub **ścieżkę bezwzględną** (np. `C:\Windows\System32\`) zostanie zapisana poza katalogiem wybranym przez użytkownika.  
Ta klasa podatności jest powszechnie znana jako *Zip-Slip* lub **przejście przez ścieżki podczas rozpakowywania archiwum**.<sup>[[6]](#references)</sup>

Skutki obejmują zarówno nadpisanie dowolnych plików, jak i bezpośrednie uzyskanie **zdalnego wykonania kodu (RCE)** przez umieszczenie ładunku w lokalizacji **uruchamianej automatycznie** , takiej jak folder *Autostart* w systemie Windows.

## <span class="translation-source-anchor" id="root-cause"></span>Przyczyna źródłowa

1. Atakujący tworzy archiwum, w którym nagłówki jednego lub większej liczby plików zawierają:
   * Względne sekwencje przejścia do katalogu nadrzędnego (`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`)
   * Ścieżki bezwzględne (`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`)
   * Albo spreparowane **dowiązania symboliczne** , które wskazują poza katalog docelowy (częste w ZIP/TAR na systemach *nix*). 
2. Ofiara rozpakowuje archiwum za pomocą podatnego narzędzia, które ufa osadzonej ścieżce (lub podąża za dowiązaniami symbolicznymi), zamiast ją oczyszczać lub wymuszać rozpakowywanie w obrębie wybranego katalogu.
3. Plik zostaje zapisany w lokalizacji kontrolowanej przez atakującego, a następnie uruchomiony/załadowany, gdy system lub użytkownik ponownie odwoła się do tej ścieżki.

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>Przejście przez ścieżki w .NET: `Path.Combine` + `ZipArchive`

Częstym antywzorcem w .NET jest łączenie docelowej lokalizacji z **kontrolowaną przez użytkownika** właściwością `ZipArchiveEntry.FullName` i rozpakowywanie bez normalizacji ścieżki:<sup>[[4]](#references)[[8]](#references)</sup>

```csharp
using (var zip = ZipFile.OpenRead(zipPath))
{
    foreach (var entry in zip.Entries)
    {
        var dest = Path.Combine(@"C:\samples\queue\", entry.FullName); // drops base if FullName is absolute
        entry.ExtractToFile(dest);
    }
}
```

- Jeśli `entry.FullName` zaczyna się od `..\\`, powoduje przejście do katalogu nadrzędnego; jeśli jest **ścieżką bezwzględną** , lewy składnik zostaje całkowicie odrzucony, co skutkuje **zapisem dowolnego pliku** z uprawnieniami procesu rozpakowującego.
- Archiwum proof-of-concept zapisujące plik w sąsiednim katalogu `app`, obserwowanym przez zaplanowany skaner:

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

Umieszczenie tego pliku ZIP w monitorowanej skrzynce wejściowej powoduje utworzenie pliku `C:\samples\app\0xdf.txt`, co dowodzi przejścia poza `C:\samples\queue\` i umożliwia zastosowanie kolejnych technik (np. przejęcia bibliotek DLL).

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>Kontrolowany przez użytkownika katalog rozpakowywania

Sprawdź również **katalog przekazywany do narzędzia rozpakowującego**, a nie tylko nazwy elementów archiwum. Aplikacja może wyznaczać ten katalog na podstawie tytułu, nazwy projektu lub innego pola żądania. Wartość taka jak `../../../../app/module` może przenieść katalog rozpakowywania poza obszar przesyłania, zanim narzędzie przetworzy jakiekolwiek elementy archiwum. W takim przypadku nawet archiwum zawierające wyłącznie bezpieczną nazwę podstawową `api.py` może nadpisać kod aplikacji.<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

To odrębna granica izolacji od klasycznego Zip-Slip. Sprawdź zarówno znormalizowany katalog rozpakowywania, jak i znormalizowaną ścieżkę każdego elementu. Kontrolę katalogu można przeprowadzić na podstawie składowych ścieżki zamiast jej prefiksu tekstowego:<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

W bezpiecznym teście prześlij prawidłowe archiwum zawierające jeden plik-kanarek i umieść sekwencje przechodzenia do katalogu nadrzędnego w każdym polu, które może określać katalog docelowy rozpakowywania. Monitoruj zarówno zamierzony katalog, jak i tymczasową ścieżkę poza nim. Jeśli katalog docelowy może wskazywać na importowany moduł, jego nadpisanie może doprowadzić do wykonania kodu podczas ponownego wczytywania przez procesy robocze; błąd HTTP 500 lub zerwanie połączenia podczas ponownego wczytywania nie dowodzi, że zapis się nie powiódł.<sup>[[14]](#references)[[15]](#references)</sup> Zobacz także szerszą [metodykę testowania przesyłania plików](../pentesting-web/file-upload/).

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>Zaawansowane techniki wydostawania się z archiwum

Traktuj rozpakowywanie jako sekwencję modyfikacji systemu plików, a nie jako niezależne kontrole nazw plików. Wpis, który jest bezpieczny po analizie, może stać się niebezpieczny, gdy wcześniejszy element utworzy lub zastąpi dowiązanie; ten sam problem występuje, gdy program rozpakowujący buforuje katalog jako bezpieczny, a później zmienia jego typ.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>Przestawianie dowiązań i kolizje wpisów

* **Zapis przez dowiązanie symboliczne**: utwórz `pivot -> /tmp`, a następnie rozpakuj zwykły element jako `pivot/PWNED.txt`. Jeśli program rozpakowujący podąży za pierwszym elementem podczas zapisywania drugiego, zapis wydostanie się poza katalog docelowy, mimo że druga nazwa nie zawiera `..`.
* **Kolizja pamięci podręcznej katalogu/TOCTOU**: dodaj katalog `d/sub/`, zastąp `d/sub` dowiązaniem symbolicznym do `/tmp`, a następnie dodaj `d/sub/PWNED.txt`. Atakuje to programy rozpakowujące, które sprawdzają lub buforują katalog tylko raz i nie weryfikują go ponownie przed końcowym zapisem.
* **Odczyt/nadpisanie przez dowiązanie twarde**: formaty TAR i RAR mogą zawierać dowiązania twarde. Dowiązanie twarde do istniejącego pliku systemowego może ujawnić jego zawartość, jeśli późniejszy komponent udostępni rozpakowaną nazwę; kolidujący zwykły wpis może natomiast nadpisać dowiązany i-węzeł. Ograniczają to wymogi dotyczące tego samego systemu plików oraz uprawnienia systemu operacyjnego do tworzenia dowiązań twardych.
* **Wcześniej istniejący lub międzyarchiwalny punkt przestawienia**: ponów próbę z niepustym katalogiem docelowym. Jedno archiwum może utworzyć dowiązanie, przez które późniejsze rozpakowywanie zapisze plik, nawet jeśli każde archiwum przejdzie bezstanową kontrolę nazw w nagłówkach.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>Kolizje wynikające z równoważności w systemie plików

Porównuj nazwy zgodnie z regułami systemu plików, w którym zostaną zapisane. Przydatne przypadki do porównania obejmują `LINK` i `link` w systemach plików nierozróżniających wielkości liter, zapisy Unicode w NFC i NFD, nazwy równoważne pod względem zgodności, takie jak `ﬁle` i `file`, zduplikowane elementy zmieniające ścieżkę z katalogu w dowiązanie symboliczne, oraz ukośniki odwrotne interpretowane jako separatory wyłącznie w systemie Windows. Sprawdź także nazwy zawierające ADS w systemie plików NTFS. Takie przypadki mogą sprawić, że walidator rozpozna dwie ścieżki, podczas gdy system plików rozwiąże je jako jedną.<sup>[[5]](#references)[[11]](#references)</sup>

Zwięzły zestaw testowy powinien więc sprawdzać uporządkowane kombinacje **katalog → dowiązanie symboliczne → element podrzędny**, **dowiązanie symboliczne → kolidujący zwykły plik**, **dowiązanie twarde → kolidujący zwykły plik**, mieszane separatory `/` i `\`, nazwy bezwzględne/zakorzenione oraz skompresowane opakowania, takie jak `.tar.gz`. Uruchamiaj go wyłącznie w tymczasowej maszynie wirtualnej lub kontenerze i obserwuj zarówno katalog docelowy, jak i zamierzoną ścieżkę zewnętrznego pliku-kanarka.<sup>[[11]](#references)</sup>

Specyficzna dla ZIP-a niejednoznaczność strukturalna może sprawić, że wstępne skanowanie i właściwy program rozpakowujący odczytają różne nazwy wpisów lub drzewa. Zobacz [Rozbieżności między analizą nagłówka lokalnego a katalogu centralnego](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) zamiast ufać wynikom tylko jednej biblioteki ZIP.

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>Przykład z życia – WinRAR ≤ 7.12 (CVE-2025-8088)

WinRAR dla systemu Windows oraz jego komponenty Windows RAR/UnRAR nie weryfikowały nazw plików podczas rozpakowywania. Luka wykorzystywała alternatywne strumienie danych NTFS (ADS), aby ominąć wybraną ścieżkę rozpakowywania i zapisywać pliki w niezamierzonych lokalizacjach.<sup>[[5]](#references)</sup>
Złośliwe archiwum RAR zawierające wpis taki jak:

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

znalazłyby się **poza** wybranym katalogiem wyjściowym, a wewnątrz folderu *Autostart* użytkownika. ESET zaobserwował rozpakowywanie tam złośliwych plików LNK i ich uruchamianie podczas logowania użytkownika, co zapewniało trwałość działania i ścieżkę do zdalnego wykonania kodu (RCE).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>Tworzenie archiwum PoC (Linux/Mac)

Ponieważ CVE-2025-8088 wykorzystuje ścieżkę traversal w nazwie ADS, użyj specjalnie przygotowanego generatora do utworzenia pliku RAR, a następnie testuj rozpakowywanie wyłącznie w odizolowanym środowisku laboratoryjnym z podatną wersją WinRAR.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>Zaobserwowana eksploatacja w środowisku naturalnym

ESET poinformował o kampaniach spear-phishingowych grupy RomCom (Storm-0978/UNC2596), w których załączano archiwa RAR wykorzystujące CVE-2025-8088 do wdrażania niestandardowych backdoorów i wspierania działań ransomware.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>Nowsze przypadki (2024–2026)

### <span class="translation-source-anchor" id="7-zip-zip-symlink-traversal--rce-cve-2025-11001--zdi-25-949"></span>Przejście przez dowiązanie symboliczne w archiwum ZIP 7-Zip → RCE (CVE-2025-11001 / ZDI-25-949)
* **Błąd**: wpisy ZIP będące **dowiązaniami symbolicznymi** były dereferencjonowane podczas rozpakowywania, co pozwalało atakującym opuścić katalog docelowy i nadpisać dowolne ścieżki. Interakcja użytkownika ogranicza się do *otwarcia/rozpakowania* archiwum.<sup>[[1]](#references)</sup>
* **Podatne wersje**: wersje 7-Zip starsze niż **25.00**. Błąd przetwarzania dowiązań symbolicznych naprawiono w wersji **25.00** (lipiec 2025) i nowszych.<sup>[[1]](#references)[[10]](#references)</sup>
* **Ścieżka do skutków**: Nadpisanie lokalizacji `Start Menu/Programs/Startup` lub używanych przez usługi → kod uruchamia się przy następnym logowaniu lub ponownym uruchomieniu usługi.
* **Prosty test obsługi dowiązań symbolicznych (Linux)**:
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  To archiwum zawiera wpis będący dowiązaniem symbolicznym wskazującym poza katalog rozpakowywania; użyj jednorazowego celu testowego i sprawdź, czy program rozpakowujący za nim nie podąża. Test zapisu do wskazanego miejsca wymaga również wpisu zwykłego pliku umieszczonego pod dowiązaniem symbolicznym.

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Kolizja dowiązania symbolicznego w Go mholt/archiver `Unarchive()` (CVE-2025-3445)
* **Błąd**: `archiver.Unarchive()` może rozpakować dowiązanie symboliczne ZIP, a następnie dereferencjonować je, gdy późniejszy zwykły wpis ma tę samą nazwę, zmieniając pozornie bezpieczny zapis wewnątrz katalogu na zapis poza nim.<sup>[[2]](#references)</sup>
* **Podatne wersje**: `github.com/mholt/archiver` ≤ 3.5.1 (projekt jest obecnie wycofany).<sup>[[2]](#references)</sup>
* **Naprawa**: Przejdź na `mholt/archives` ≥ 0.1.0 albo odrzucaj dowiązania i ponownie rozwiązuj każdą ścieżkę docelową bezpośrednio przed jej otwarciem.<sup>[[2]](#references)</sup>
* **Minimalny generator kolizji** (następnie wywołaj `archiver.Unarchive("exploit.zip", "/tmp/safe")`):<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>Obejście filtrowania przy rozpakowywaniu TAR w CPython (CVE-2026-11940)

Obejścia z kolejnością dowiązań dotyczyły nawet `tarfile.extractall(filter="data")` i `filter="tar"`. W tym przypadku dowiązanie twarde wskazywało na dowiązanie symboliczne zarchiwizowane w głębiej położonej ścieżce; mechanizm awaryjnego rozpakowywania sprawdzał względne dowiązanie symboliczne w tej głębokiej lokalizacji, ale odtwarzał je w płytszej lokalizacji dowiązania twardego, gdzie ten sam względny cel prowadził już poza katalog. To przydatny test ogólny: doprowadź do tego, by walidacja i zapis na dysku różniły się co do katalogu bazowego lub końcowego typu wpisu.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Ucieczka poza katalog przez łańcuch dowiązań symbolicznych w dowiązaniu twardym w Node `tar` (GHSA-83g3-92jg-28cx)

Pakiet Node.js `tar` i jego funkcja `tar.extract()` akceptowały dowiązanie twarde, którego cel wyglądał na zawarty w katalogu, ale przez dwa wcześniejsze dowiązania symboliczne prowadził poza katalog główny rozpakowywania. Atak działa przy domyślnych opcjach rozpakowywania: kontrole katalogu nadrzędnego celu obejmowały nazwę dowiązania twardego znajdującą się w katalogu, natomiast cel dowiązania twardego był przekazywany systemowi plików bez rozwiązywania całego łańcucha w celu sprawdzenia, czy pozostaje w katalogu. Podatne są wersje `tar` ≤ 7.5.7; problem naprawiono w wersji 7.5.8.<sup>[[13]](#references)</sup>

Istotnym elementem testowego archiwum jest **uporządkowana relacja** między wpisami, a nie te dosłowne nazwy:<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

Jeśli rozpakowywanie się powiedzie, `exfil` pozostaje widoczny w drzewie wynikowym, ale współdzieli i-węzeł z wybranym plikiem spoza niego; odczytanie go ujawnia zawartość tego pliku, a zapisanie go modyfikuje oryginał. To obejście pokazuje, dlaczego sprawdzenie wyłącznie końcowej ścieżki, usunięcie prefiksów bezwzględnych lub blokowanie `..` w nagłówku dowiązania twardego nie wystarcza: należy weryfikować cele dowiązań po uwzględnieniu stanu systemu plików utworzonego przez wszystkie wcześniej rozpakowane wpisy.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>Wskazówki dotyczące wykrywania

* **Inspekcja statyczna** – Wyświetl nazwy wszystkich wpisów i cele dowiązań. Wykrywaj `../`, `..\\`, ścieżki bezwzględne/zakorzenione, dowiązania symboliczne i twarde, pliki specjalne, zduplikowane nazwy, zmiany typów oraz kolizje nazw równoważnych pod względem wielkości liter lub Unicode. Podczas analizy zachowaj kolejność wpisów, ponieważ exploit może zależeć od wcześniejszych wpisów.<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **Kanonizacja** – Upewnij się, że rozpoznany katalog nadrzędny wraz z końcowym składnikiem nazwy pozostaje wewnątrz rozpoznanego katalogu docelowego (porównuj składniki ścieżki, a nie surowy prefiks ciągu znaków). Sprawdzaj ponownie po każdym wcześniejszym wpisie; jednorazowy test `realpath(join(dest, name))` jest podatny na podmianę dowiązania i może nie zadziałać, jeśli końcowy element jeszcze nie istnieje.<sup>[[3]](#references)[[11]](#references)</sup>
* **Rozpakowywanie w piaskownicy** – Rozpakowuj do nowego, tymczasowego katalogu za pomocą narzędzia sprawdzającego ścieżki i dowiązania symboliczne (na przykład domyślnych zabezpieczeń bsdtar lub 7-Zip ≥ 25.00), a następnie sprawdź, czy w wynikowym drzewie nie ma dowiązań prowadzących na zewnątrz. Izolacja musi uniemożliwiać dostęp do ścieżek hosta nawet wtedy, gdy wcześniej doszło już do ucieczki poza katalog docelowy.<sup>[[1]](#references)[[9]](#references)</sup>
* **Znaczenie późniejszego odczytu** – Zachowane dowiązanie symboliczne lub twarde może posłużyć do odczytu dowolnego pliku, jeśli podglądarka, CDN, przeglądarka plików lub potok pakowania otworzy albo udostępni później rozpakowany wpis, nawet jeśli samo rozpakowywanie nie utworzyło żadnego pliku poza katalogiem docelowym.<sup>[[11]](#references)</sup>
* **Monitorowanie punktów końcowych** – Generuj alerty o nowych plikach wykonywalnych zapisanych w lokalizacjach `Startup`/`Run`/`cron` wkrótce po otwarciu archiwum przez WinRAR/7-Zip itp.

## <span class="translation-source-anchor" id="mitigation--hardening"></span>Ograniczanie ryzyka i wzmacnianie zabezpieczeń

1. **Zaktualizuj narzędzie do rozpakowywania** – WinRAR 7.13+, 7-Zip 25.00+ i Node `tar` 7.5.8+ zawierają poprawki dotyczące wskazanych problemów ze ścieżkami, dowiązaniami symbolicznymi i celami dowiązań.<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. Jeśli to możliwe, rozpakowuj archiwa z opcją „**Nie rozpakowuj ścieżek**” / „**Ignoruj ścieżki**”. W przypadku niezaufanych danych wejściowych odrzucaj dowiązania symboliczne i twarde, urządzenia oraz potoki FIFO, chyba że aplikacja wyraźnie ich potrzebuje.<sup>[[9]](#references)[[11]](#references)</sup>
3. Rozpakowuj do **nowego, pustego katalogu**. Nie łącz niezaufanych wpisów z drzewem zawierającym ścieżki, które atakujący może podmienić, ani nie używaj ponownie katalogu przygotowanego przez wcześniejsze archiwum.<sup>[[11]](#references)</sup>
4. W systemie Unix obniż uprawnienia i odizoluj katalog docelowy w **przestrzeni nazw chroot/mount**; w systemie Windows użyj **AppContainer** lub piaskownicy. Samo skanowanie po rozpakowaniu nie wystarcza, ponieważ zapis poza katalogiem docelowym następuje przed skanowaniem.<sup>[[11]](#references)</sup>
5. W kodzie własnym uwzględnij reguły separatorów, wielkości liter i Unicode obowiązujące w docelowym systemie operacyjnym oraz weryfikuj zarówno wpis, jak i cel dowiązania. Rozwiąż ścieżkę do katalogu docelowego i otwórz go bez podążania za dowiązaniami; nie oddzielaj sprawdzenia, czy ścieżka pozostaje w katalogu, od późniejszej operacji tworzenia lub zastępowania. Walidator musi używać dokładnie tej samej ścieżki bazowej i tej samej semantyki emulacji dowiązań co mechanizm zapisu.<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>Dodatkowe przypadki podatne i historyczne

* 2018 – Ostrzeżenie Snyk o masowym problemie *Zip-Slip* , dotyczącym wielu bibliotek Java/Go/JS.<sup>[[6]](#references)</sup>
* 2025 – `go-slug` HashiCorp (CVE-2025-0377): podatność typu path traversal podczas rozpakowywania archiwów TAR w slugach (naprawiona w wersji v0.16.3).<sup>[[7]](#references)</sup>
* Dowolna niestandardowa logika rozpakowywania, która weryfikuje ciągi nagłówków, ale nie cele linków ani końcową ścieżkę systemu plików używaną przy każdym zapisie.<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Trend Micro ZDI-25-949 – przechodzenie przez dowiązania symboliczne w archiwach ZIP w 7-Zip (CVE-2025-11001)](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [JFrog Research – Zip-Slip w mholt/archiver (CVE-2025-3445)](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – Zapobieganie atakom Zip Slip w .NET](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – HTB Bruno: łańcuch ZipSlip → przejęcie ładowania bibliotek DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [ESET Research – Zaktualizuj narzędzia WinRAR już teraz: RomCom i inni wykorzystują podatność typu zero-day (CVE-2025-8088)](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – Publiczne ujawnienie krytycznej podatności umożliwiającej dowolne nadpisywanie plików: Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01: go-slug podatny na atak Zip Slip (CVE-2025-0377)](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Metoda Path.Combine](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – bezpieczne flagi rozpakowywania bsdtar](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [NHS England Digital – Zgłoszono exploit typu proof-of-concept dla CVE-2025-11001 w 7-Zip](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – Zabawne eksperymenty z zip-slipami, tar-slipami, dowiązaniami symbolicznymi i twardymi, kolizjami i nie tylko](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Python Security Announce – Ominięcie filtra rozpakowywania tarfile (CVE-2026-11940)](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [GitHub Security Advisory – Wyjście celu dowiązania twardego node-tar poza dozwoloną ścieżkę przez łańcuch dowiązań symbolicznych](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [Rhino Security Labs CVE PoC – kontrolowany przez użytkownika katalog główny rozpakowywania SCORM](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Wiele podatności we Frappe LMS prowadzących do zdalnego wykonania kodu](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
