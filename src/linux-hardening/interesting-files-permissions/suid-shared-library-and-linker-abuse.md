# <span class="translation-source-anchor" id="suid-shared-library-and-linker-abuse"></span>Nadużycia bibliotek współdzielonych SUID i konsolidatora

{{#include ../../banners/hacktricks-training.md}}

Pliki binarne SUID są zwykle sprawdzane pod kątem bezpośredniego uruchamiania poleceń, ale niestandardowe programy SUID mogą być również podatne na ataki za pośrednictwem konsolidatora dynamicznego. Zasada jest prosta: uprzywilejowany plik wykonywalny ładuje kod ze ścieżki lub konfiguracji, na którą może wpływać użytkownik o niższych uprawnieniach.<sup>[[1]](#references)</sup>

Ta strona skupia się na ogólnych wzorcach technik: brakujących bibliotekach, zapisywalnych katalogach bibliotek, `RPATH`/`RUNPATH`, `LD_PRELOAD` przez sudo, konfiguracji konsolidatora i pomyłkach związanych z twardymi dowiązaniami SUID.

Informacje o nagłówkach programu ELF, sekcji dynamicznej i działaniu programu ładującego, które leżą u podstaw tych kontroli, znajdziesz w artykule [Podstawowe informacje o ELF](../../binary-exploitation/basic-stack-binary-exploitation-methodology/elf-tricks.md).

## <span class="translation-source-anchor" id="fast-enumeration"></span>Szybkie rozpoznanie

Zacznij od znalezienia nietypowych plików SUID i sprawdzenia, czy są linkowane dynamicznie:<sup>[[1]](#references)[[3]](#references)</sup>

```bash
find / -perm -4000 -type f -ls 2>/dev/null
file /path/to/suid-binary
readelf -d /path/to/suid-binary 2>/dev/null | egrep 'NEEDED|RPATH|RUNPATH'
```

W przypadku nieznanego pliku wykonywalnego użyj `readelf`: [`ldd` może uruchomić niezaufany interpreter ELF](https://man7.org/linux/man-pages/man1/ldd.1.html). `readelf` pokazuje bezpośrednie zależności, więc osobno potwierdź ścieżkę faktycznie wybraną przez program ładujący.<sup>[[1]](#references)[[3]](#references)</sup>

Zwróć uwagę na niestandardowe lokalizacje, ścieżki niestandardowych aplikacji, pliki binarne należące do roota, ale znajdujące się poza katalogami zarządzanymi przez pakiety, oraz zależności ładowane z zapisywalnych katalogów.<sup>[[1]](#references)</sup>

Przydatne kontrole możliwości zapisu:

```bash
readelf -d /path/to/suid-binary 2>/dev/null | egrep 'RPATH|RUNPATH'
find / -writable -type d 2>/dev/null | head -n 50
```

## <span class="translation-source-anchor" id="missing-shared-object-injection"></span>Wstrzyknięcie brakującego obiektu współdzielonego

Niektóre niestandardowe pliki binarne SUID próbują załadować nieistniejący obiekt współdzielony. Jeśli brakująca ścieżka znajduje się w katalogu kontrolowanym przez atakującego, plik binarny może załadować dostarczony przez niego kod z uprawnieniami efektywnego użytkownika.<sup>[[1]](#references)</sup>

Ta sama granica zaufania dotyczy **niestandardowego pliku binarnego dopuszczonego przez sudo** , gdy wywołuje on `dlopen()` dla bezwzględnej ścieżki `.so` w katalogu domowym lub konfiguracyjnym, do którego wywołujący może zapisywać. Takie późne ładowanie biblioteki może nie być widoczne w wynikach `ldd` ani w wpisach ELF `NEEDED`. Ograniczony przegląd za pomocą `strings` lub śledzenie **nieuprzywilejowanego** wywołania może ujawnić próbę dostępu do tej ścieżki; wyszukiwanie może być uzależnione od hasła aplikacji lub wyboru z menu. Zanim uznasz to za eskalację uprawnień, sprawdź dokładną regułę sudo, ścieżkę i uprawnienia katalogu nadrzędnego oraz to, czy uprzywilejowane wywołanie dociera do tego wyszukiwania. Nie uruchamiaj celu sudo wyłącznie po to, by go rozpoznać.

Znajdź nieudane próby odnalezienia biblioteki za pomocą filtra wywołań systemowych `strace`:<sup>[[2]](#references)</sup>

```bash
strace -f -e trace=openat,access /path/to/suid-binary 2>&1 | grep -Ei 'ENOENT|\\.so'
```

Jeśli plik binarny szuka `libexample.so` w zapisywalnej ścieżce, minimalna biblioteka demonstracyjna może używać konstruktora. Podczas weryfikacji zadbaj, by demonstracja skutków była nieszkodliwa:<sup>[[6]](#references)</sup>

```c
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor))
static void init(void) {
    setuid(0);
    setgid(0);
    system("id > /tmp/suid-so-ran");
}
```

Skompiluj ją pod dokładną nazwą pliku, którego próbuje załadować plik binarny:

```bash
gcc -shared -fPIC proof.c -o /writable/path/libexample.so
/path/to/suid-binary
cat /tmp/suid-so-ran
```

Sama brakująca biblioteka nie stanowi warunku podatności. Atakujący musi mieć możliwość umieszczenia zgodnego obiektu współdzielonego w ścieżce akceptowanej przez uprzywilejowany program ładujący.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="writable-library-directory"></span>Zapisywalny katalog bibliotek

Czasami wszystkie zależności istnieją, ale jeden z katalogów używanych do ich rozpoznawania jest zapisywalny. Może to umożliwić zastąpienie załadowanej biblioteki lub umieszczenie biblioteki o tej samej nazwie, ale wyższym priorytecie.<sup>[[1]](#references)</sup>

Ta sama kontrola dotyczy niestandardowego pliku ELF **dopuszczonego przez sudo**, nawet jeśli plik ELF nie ma bitu SUID, a dozwolone konto RunAs nie jest rootem. Porównaj wpisy `DT_NEEDED` z nazwą ścieżki biblioteki, którą rozpozna program ładujący; następnie sprawdź, czy wywołujący może zapisywać w tym pliku lub zastąpić go przez zapisywalny katalog nadrzędny, do którego ma prawo przeszukiwania. Potwierdź dokładną regułę sudo RunAs, dowiązania symboliczne i listy ACL, politykę programu ładującego oraz to, czy proces docelowy ładuje bibliotekę jako konto o wyższych uprawnieniach. Zapisywalny plik `.so` lub sama nazwa zależności to tylko wskazówka; sprawdź metadane bez uruchamiania polecenia sudo.<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

Sprawdź ścieżki zależności:<sup>[[1]](#references)[[3]](#references)</sup>

```bash
readelf -d /path/to/suid-binary 2>/dev/null | egrep 'NEEDED|RPATH|RUNPATH'
namei -om /path/to/library.so
```

Jeśli katalog jest zapisywalny, zweryfikuj to w laboratorium metodą bezpieczną dla kopii. Zastępowanie bibliotek systemowych na działającym hoście może sprawić, że procesy uruchamiane równolegle załadują niespójne wersje bibliotek.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="writable-libraries-inside-a-chroot"></span>Zapisywalne biblioteki w chroot

Samo chroot nie zamyka odziedziczonych deskryptorów plików ani nie ogranicza całego dostępu do systemu plików. Jeśli piaskownica pozostawia deskryptor katalogu wskazujący poza nowy katalog główny, a uwięziony proces może odwołać się do tego deskryptora (na przykład za pośrednictwem dostępnego wpisu `/proc/<pid>/fd/`), ścieżki hosta mogą pozostać osiągalne. Jest to problem granicy systemu plików; sam w sobie nie nadaje uprawnień roota.<sup>[[11]](#references)[[12]](#references)</sup>

Sprawdź osobno, czy uwięziony użytkownik może zapisywać w katalogu bibliotek, z którego skorzysta **hostowy plik wykonywalny SUID roota** uruchomiony z więzienia. Program ładujący rozwiązuje zależności w widoku systemu plików procesu, więc znajdująca się tam biblioteka kontrolowana przez atakującego może zostać wykonana z efektywną tożsamością programu SUID. Potwierdź dokładny plik wykonywalny, jego bit SUID i zasady montowania, cel deskryptora oraz uprawnienia dostępu, ścieżkę wyszukiwania bibliotek w więzieniu, a także to, czy program rzeczywiście może uzyskać dostęp do hostowego pliku wykonywalnego. Możliwość ustawienia pliku na piaskownicy, zapisywalne więzienie lub hostowy plik binarny SUID same w sobie są tylko wskazówkami; pełny łańcuch zależy od implementacji piaskownicy.<sup>[[1]](#references)[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="rpath-and-runpath"></span>RPATH i RUNPATH

`RPATH` i `RUNPATH` to wpisy sekcji dynamicznej, które wskazują programowi ładującemu, gdzie szukać bibliotek. Są niebezpieczne w programach SUID, gdy wskazują katalogi zapisywalne przez atakującego.<sup>[[1]](#references)</sup>

Wykrywanie:<sup>[[3]](#references)[[10]](#references)</sup>

```bash
readelf -d /path/to/suid-binary | egrep 'RPATH|RUNPATH'
objdump -p /path/to/suid-binary 2>/dev/null | egrep 'RPATH|RUNPATH'
```

Przykład ryzykownego wyniku:

```text
0x000000000000001d (RUNPATH)            Library runpath: [/opt/app/lib]
0x0000000000000001 (NEEDED)             Shared library: [libcustom.so]
```

Jeśli katalog `/opt/app/lib` jest zapisywalny, a plik binarny wymaga biblioteki `libcustom.so`, atakujący może być w stanie umieścić tam złośliwą bibliotekę `libcustom.so`:<sup>[[1]](#references)</sup>

```bash
ls -ld /opt/app/lib
gcc -shared -fPIC proof.c -o /opt/app/lib/libcustom.so
/path/to/suid-binary
```

`RPATH` i `RUNPATH` nie są identyczne pod każdym względem dotyczącym rozwiązywania zależności, ale w praktycznej analizie eskalacji uprawnień pytanie jest takie samo: czy plik binarny SUID przeszukuje katalog zapisywalny przez atakującego w poszukiwaniu biblioteki o danej nazwie?<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ld_preload-ld_library_path-and-suid"></span>LD_PRELOAD, LD_LIBRARY_PATH i SUID

W zwykłych programach zmienne `LD_PRELOAD` i `LD_LIBRARY_PATH` mogą wymuszać lub wpływać na ładowanie obiektów współdzielonych. W przypadku programów SUID program ładujący dynamicznie zwykle przechodzi w tryb bezpiecznego wykonywania i ignoruje niebezpieczne zmienne środowiskowe.<sup>[[1]](#references)</sup>

Oznacza to, że zwykły plik binarny SUID zazwyczaj nie jest podatny na atak tylko dlatego, że użytkownik może ustawić `LD_PRELOAD`:<sup>[[1]](#references)</sup>

```bash
LD_PRELOAD=/tmp/proof.so /path/to/suid-binary
```

Częstym wyjątkiem jest polityka sudo, która zezwala na przypisanie zmiennej środowiskowej w wierszu poleceń dla programu docelowego, na przykład za pomocą znacznika `SETENV` lub odpowiedniej opcji `setenv`. Jeśli program docelowy jest łączony dynamicznie, a sudo akceptuje `LD_PRELOAD=/path/to/library`, program może załadować kod kontrolowany przez wywołującego. Sprawdź obowiązującą regułę i tożsamość programu docelowego. Samo dodanie `LD_PRELOAD` do `env_keep` nie wystarcza w systemach, w których program ładujący dynamicznie usuwa odziedziczone `LD_PRELOAD`, zanim uruchomi się proces `sudo` SUID; przypisanie w wierszu poleceń jest przetwarzane przez sudo po jego uruchomieniu.<sup>[[1]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
sudo -l
# Check SETENV/setenv and the target command's allowed arguments
sudo LD_PRELOAD=/tmp/proof.so /allowed/command
```

Nie myl tych przypadków; powyższe reguły dotyczące loadera i zasad sudo pozwalają je rozróżnić:<sup>[[1]](#references)[[4]](#references)[[5]](#references)</sup>

- `LD_PRELOAD` w przypadku zwykłego pliku binarnego SUID: zazwyczaj blokowane przez bezpieczne wykonywanie.
- `LD_PRELOAD` zaakceptowane jako przypisanie w wierszu poleceń sudo dla uprzywilejowanego, dynamicznie konsolidowanego programu docelowego: potencjalnie podatne na wykorzystanie.
- Brakujący plik `.so` w zapisywalnej ścieżce: podatność można wykorzystać, gdy plik binarny SUID naturalnie ładuje tę ścieżkę.
- `RPATH`/`RUNPATH` wskazujące na zapisywalny katalog: podatność można wykorzystać, gdy można kontrolować wymaganą bibliotekę.
- Możliwość zapisu do `/etc/ld.so.preload` lub konfiguracji konsolidatora: wpływ na cały system i poważne konsekwencje.

## <span class="translation-source-anchor" id="linker-configuration"></span>Konfiguracja konsolidatora

`ld.so` korzysta z pamięci podręcznej konsolidatora oraz `/etc/ld.so.preload`; `ldconfig` tworzy tę pamięć podręczną na podstawie `/etc/ld.so.conf` i dołączonych z niego plików, zwykle z katalogu `/etc/ld.so.conf.d/`.<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>

Kontrole o dużym znaczeniu:

```bash
ls -l /etc/ld.so.preload /etc/ld.so.conf 2>/dev/null
find /etc/ld.so.conf.d -type f -writable -ls 2>/dev/null
find /etc/ld.so.conf.d -type d -writable -ls 2>/dev/null
ldconfig -v 2>/dev/null | head -n 50
```

Możliwość zapisu do konfiguracji konsolidatora jest zwykle poważniejsza niż pojedynczy podatny plik binarny SUID, ponieważ może wpływać na wiele dynamicznie konsolidowanych procesów. `/etc/ld.so.preload` jest szczególnie niebezpieczny, ponieważ może wymusić załadowanie obiektu współdzielonego do procesów uprzywilejowanych.<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="suid-hardlink-confusion"></span>Nieporozumienia związane z dowiązaniami twardymi plików SUID

Dowiązania twarde mogą sprawić, że ten sam i-węzeł SUID będzie widoczny pod wieloma nazwami.<sup>[[9]](#references)</sup> Można to wykorzystać do ukrycia uprzywilejowanego pomocnika, utrudnienia sprzątania lub obejścia naiwnej kontroli opartej na ścieżkach.

Znajdź pliki SUID z więcej niż jednym dowiązaniem:<sup>[[9]](#references)</sup>

```bash
find / -xdev -perm -4000 -type f -links +1 -ls 2>/dev/null
```

Sprawdź wszystkie ścieżki prowadzące do tego samego i-węzła:<sup>[[9]](#references)</sup>

```bash
stat /path/to/suid-wrapper
find / -xdev -samefile /path/to/suid-wrapper -ls 2>/dev/null
```

Nie chodzi o to, że dowiązanie twarde zmienia uprawnienia. Zagrożenie wynika z niejednoznaczności ścieżek: do uprzywilejowanego i-węzła można uzyskać dostęp pod nazwą, której obrońcy lub skrypty się nie spodziewają.<sup>[[9]](#references)</sup> Więcej informacji o i-węzłach i procedurach pracy z dowiązaniami twardymi znajdziesz w sekcji zobacz [System plików, i-węzły i odzyskiwanie danych](../main-system-information/filesystem-inodes-and-recovery.md).

## <span class="translation-source-anchor" id="defensive-notes"></span>Uwagi dotyczące obrony

- Ogranicz liczbę plików binarnych SUID do minimum; poddawaj je audytom i, jeśli to możliwe, zarządzaj nimi za pomocą menedżera pakietów.
- Unikaj wpisów `RPATH`/`RUNPATH` wskazujących na katalogi zapisywalne lub zarządzane przez aplikacje.<sup>[[1]](#references)[[8]](#references)</sup>
- Katalogi bibliotek powinny należeć do użytkownika root i nie być zapisywalne przez zwykłych użytkowników.<sup>[[8]](#references)</sup>
- Nie zachowuj zmiennych loadera, takich jak `LD_PRELOAD` czy `LD_LIBRARY_PATH`, podczas używania sudo.<sup>[[1]](#references)[[5]](#references)</sup>
- Monitoruj `/etc/ld.so.preload`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d/` oraz nieoczekiwane pliki SUID.<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>
- Sprawdzaj pliki SUID z dowiązaniami twardymi i badaj niestandardowe opakowujące pliki SUID poza standardowymi ścieżkami systemowymi.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [ld.so(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/ld.so.8.html)
- [2] [strace(1) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man1/strace.1.html)
- [3] [readelf (narzędzia binarne GNU)](https://sourceware.org/binutils/docs/binutils/readelf.html)
- [4] [sudo(8) — strona podręcznika systemu Linux](https://www.man7.org/linux/man-pages/man8/sudo.8.html)
- [5] [sudoers(5) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man5/sudoers.5.html)
- [6] [Typowe atrybuty (GCC)](https://gcc.gnu.org/onlinedocs/gcc/Common-Attributes.html)
- [7] [ldconfig(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/ldconfig.8.html)
- [8] [Zabezpieczanie konsolidatora dynamicznego (biblioteka GNU C)](https://www.sourceware.org/glibc/manual/latest/html_node/Dynamic-Linker-Hardening.html)
- [9] [Dowiązania twarde (GNU Findutils)](https://www.gnu.org/software/findutils/manual/html_node/find_html/Hard-Links.html)
- [10] [objdump (narzędzia binarne GNU)](https://www.sourceware.org/binutils/docs/binutils/objdump.html)
- [11] [chroot(2) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man2/chroot.2.html)
- [12] [proc_pid_fd(5) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)

{{#include ../../banners/hacktricks-training.md}}
