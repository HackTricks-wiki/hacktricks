# <span class="translation-source-anchor" id="macos-fs-tricks"></span>Sztuczki z systemem plików macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>Kombinacje uprawnień POSIX

W przypadku **katalogu** trzy bity uprawnień oznaczają coś innego niż w przypadku zwykłego pliku. `chmod(1)` określa bit wykonywania jako „**wyszukiwanie**”, gdy dotyczy on katalogu:<sup>[[2]](#references)</sup>

> `0100` W przypadku plików zezwala właścicielowi na wykonywanie. W przypadku katalogów pozwala właścicielowi na **wyszukiwanie** w katalogu.

- **odczyt** — można **wyświetlać** wpisy katalogu (listować nazwy).
- **zapis** — można **tworzyć, zmieniać nazwy i usuwać wpisy** w katalogu. Zwróć uwagę, że jest to właściwość katalogu *zawierającego* , a nie pliku: można usunąć plik, którego nie da się odczytać ani zapisać, o ile ma się uprawnienia do zapisu w jego katalogu nadrzędnym.
  - Aby usunąć **podkatalog** , musi być pusty, co z kolei wymaga uprawnień wystarczających do usunięcia całej jego zawartości.
  - Jeśli katalog ma **bit sticky** (`S_ISVTX`, jak `/tmp`), obowiązują ograniczenia — POSIX określa, że proces może wtedy usuwać pliki z tego katalogu lub zmieniać ich nazwy tylko wtedy, gdy jest ich właścicielem, jest właścicielem katalogu albo ma odpowiednie uprawnienia.<sup>[[1]](#references)</sup>
- **wykonywanie / wyszukiwanie** — można **przechodzić przez** katalog. Rozwiązywanie ścieżki lokalizuje każdy komponent „w katalogu wskazanym przez jego poprzednik”, więc **utrata uprawnień do wyszukiwania choćby w jednym komponencie prefiksu ścieżki sprawia, że wszystko poniżej staje się niedostępne przez ścieżkę**, nawet jeśli sam plik końcowy jest czytelny dla wszystkich.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>Niebezpieczne kombinacje

**Jak nadpisać plik/katalog należący do roota**, gdy:

- Właścicielem **katalogu** nadrzędnego na ścieżce jest użytkownik
- Właścicielem jednego z nadrzędnych **katalogów** na ścieżce jest **grupa użytkowników** mająca **uprawnienia do zapisu**
- **Grupa** użytkowników ma uprawnienia do **zapisu** w **pliku**

Przy dowolnej z powyższych kombinacji atakujący może **wstawić** **łącze symboliczne/twarde** pod oczekiwaną ścieżką, aby uzyskać możliwość dowolnego zapisu z uprawnieniami uprzywilejowanymi.

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>Szczególny przypadek katalogu root z uprawnieniami R+X

To bezpośrednia konsekwencja opisanej wyżej reguły rozwiązywania ścieżek. Jeśli **katalog przyznaje uprawnienia R+X wyłącznie rootowi**, nikt inny nie ma dostępu *przez ścieżkę* do znajdujących się w nim plików — ale **własne bity uprawnień tych plików mogą nadal być liberalne**. Jedyną przeszkodą jest katalog.

Zatem każdy mechanizm, który pozwala przenieść plik **poza ten katalog** — uprzywilejowany proces, który **przenosi/zmienia nazwę/kopiuje** ścieżkę wybraną przez atakującego do lokalizacji, przez którą *możesz* przechodzić — umożliwia dowolny odczyt, bez konieczności omijania własnych uprawnień pliku:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

Szukaj uprzywilejowanych mechanizmów przenoszenia plików (instalatorów, rotatorów dzienników, programów zbierających dane o awariach/diagnostyczne, funkcji tworzenia kopii zapasowych i „eksportu”), które przyjmują ścieżkę źródłową od użytkownika o niższych uprawnieniach.

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>Łącze symboliczne / łącze twarde

### <span class="translation-source-anchor" id="permissive-filefolder"></span>Plik/katalog z liberalnymi uprawnieniami

Jeśli uprzywilejowany proces zapisuje dane w **pliku** , który może być **kontrolowany** przez **użytkownika o niższych uprawnieniach** albo który mógł zostać **utworzony wcześniej** przez użytkownika o niższych uprawnieniach. Użytkownik może po prostu **wskazać inny plik** za pomocą dowiązania symbolicznego lub twardego, a uprzywilejowany proces zapisze do tego pliku.

Sprawdź pozostałe sekcje, aby znaleźć miejsca, w których osoba atakująca mogłaby **wykorzystać możliwość dowolnego zapisu do eskalacji uprawnień**.

### <span class="translation-source-anchor" id="open-o_nofollow"></span>Otwórz `O_NOFOLLOW`

Zgodnie z [`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html): *„Jeśli w masce użyto `O_NOFOLLOW`, a plik docelowy przekazany do `open()` jest dowiązaniem symbolicznym, wywołanie `open()` zakończy się niepowodzeniem”.* Sprawdzany jest tylko **końcowy** składnik — każdy **pośredni** składnik jest nadal rozwiązywany i śledzony. Zatem programista, który „zabezpieczył” zapis za pomocą `O_NOFOLLOW`, nadal może paść ofiarą ataku polegającego na umieszczeniu dowiązania symbolicznego w dowolnym **katalogu nadrzędnym** ścieżki docelowej.<sup>[[3]](#references)</sup>

Ta sama strona podręcznika opisuje flagi, które rzeczywiście eliminują tę lukę:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *„jeśli ... dowolny składnik ścieżki przekazanej do `open()` jest dowiązaniem symbolicznym, wywołanie `open()` zakończy się niepowodzeniem”.*
- **`O_RESOLVE_BENEATH`** — *„jeśli ... rozwiązywanie podanej ścieżki wychodzi poza katalog powiązany z fd, wywołanie `openat()` zakończy się niepowodzeniem”.*

W przeciwnym razie pozostają: `openat()` względem uprzednio zweryfikowanego deskryptora katalogu albo `realpath()` i ponowna weryfikacja — to sposoby na powstrzymanie podmiany dowiązań symbolicznych w środku ścieżki.

## .fileloc

Pliki z rozszerzeniem **`.fileloc`** mogą wskazywać inne aplikacje lub pliki binarne, więc po ich otwarciu wykonywana będzie wskazana aplikacja lub plik binarny.\
Przykład:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>Deskryptory plików

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>Wyciek deskryptora pliku (brak `O_CLOEXEC`)

Jeśli wywołanie `open` nie zawiera flagi `O_CLOEXEC`, deskryptor pliku zostanie odziedziczony przez proces potomny. Zatem gdy uprzywilejowany proces otworzy uprzywilejowany plik i uruchomi proces kontrolowany przez osobę atakującą, ta osoba **odziedziczy deskryptor pliku do uprzywilejowanego pliku**.

Klasycznym przykładem jest **podatność LPE związana z `DYLD_PRINT_TO_FILE` w OS X 10.10** ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld` uwzględniał `DYLD_PRINT_TO_FILE=/path` nawet w **ograniczonych plikach binarnych (suid root)**, ponieważ ta konkretna zmienna była analizowana poza funkcją `processDyldEnvironmentVariable()`.
- Wykonywał `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)`, a zatem **tworzył plik należący do roota pod dowolną ścieżką**.
- Deskryptor pliku **nigdy nie był zamykany i nie miał ustawionej flagi close-on-exec**, więc każdy proces potomny pliku binarnego suid dziedziczył **zapisywalny deskryptor pliku należącego do roota**.
- Uruchomienie np. `DYLD_PRINT_TO_FILE=/etc/target suid_binary`, a następnie odczytanie w procesie potomnym numeru odziedziczonego deskryptora umożliwiało dowolny zapis do pliku należącego do roota; `fcntl(fd, F_SETFL, 0)` pozwalało nawet usunąć `O_APPEND`, aby nadpisywać plik zamiast dopisywać do niego.

Podobny schemat występuje zawsze, gdy uprzywilejowany proces otwiera plik **przed** wykonaniem `exec` czegoś, co kontrolujesz (narzędzia pomocnicze, edytory w stylu `crontab` uruchamiane za pośrednictwem `$EDITOR`, pliki dziennika lub debugowania otwierane ze ścieżki podanej w zmiennej środowiskowej...). Wylicz odziedziczone deskryptory plików za pomocą:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

Każdy deskryptor o numerze większym niż `2`, wskazujący plik, którego samodzielnie nie możesz otworzyć, daje możliwość dowolnego zapisu (lub odczytu).

## <span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>Unikaj sztuczek z atrybutami rozszerzonymi kwarantanny

### <span class="translation-source-anchor" id="remove-it"></span>Usuń go

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>Flaga uchg / uchange / uimmutable

Jeśli plik/folder ma ten niezmienny atrybut, nie będzie można dodać do niego atrybutu xattr

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>Systemy plików bez obsługi xattr

Nie każdy system plików, który macOS potrafi zamontować, natywnie przechowuje **atrybuty rozszerzone** . HFS+ i APFS tak; **FAT32, exFAT i (większość) montowań NFS — nie** — macOS emuluje je, zapisując pomocniczy plik **AppleDouble** o nazwie `._<filename>` ([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)).<sup>[[5]](#references)</sup>

Ma to znaczenie w przypadku kwarantanny, ponieważ atrybut xattr przetrwa tylko wtedy, gdy można go rzeczywiście zapisać **i odczytać** z tego samego woluminu:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

Jeśli wolumin zostanie później odczytany ścieżką, która ignoruje plik towarzyszący `._` (albo plik towarzyszący zostanie usunięty lub skasowany), plik pojawi się **bez flagi kwarantanny** — a nieobjęty kwarantanną plik `.app` wystarczy, by ominąć piaskownicę App Sandbox, co opisano w [Debugowanie i omijanie piaskownicy macOS](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute).

### <span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>Zachowanie kwarantanny w przypadku ACL writeextattr i AppleDouble

Przykład ACL `writeextattr`, mechanizm AppleDouble `com.apple.acl.text` oraz kroki tworzenia i weryfikacji pliku pobocznego opisano w [Reprodukcja obejścia kwarantanny AppleDouble/ACL](macos-appledouble-acl-quarantine-bypass.md).

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>Omijanie kontroli podpisów

### <span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>Omijanie kontroli plików binarnych platformy

Niektóre kontrole bezpieczeństwa sprawdzają, czy plik binarny jest **plikiem binarnym platformy**, na przykład po to, by zezwolić na połączenie z usługą XPC. Jednak, jak pokazano w jednym z obejść opisanych w https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/, można ominąć tę kontrolę, pobierając plik binarny platformy (np. /bin/ls) i wstrzykując exploit przez dyld za pomocą zmiennej środowiskowej zmiennej `DYLD_INSERT_LIBRARIES`.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>Omijanie flag `CS_REQUIRE_LV` i `CS_FORCED_LV`

Uruchomiony plik binarny może zmodyfikować własne flagi, aby ominąć kontrole, na przykład za pomocą takiego kodu:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>Omijanie podpisów kodu

Pakiety zawierają plik **`_CodeSignature/CodeResources`** , który zawiera **skrót** każdego **pliku** w **pakiecie**. Pamiętaj, że skrót pliku CodeResources jest również **osadzony w pliku wykonywalnym**, więc tego także nie możemy zmienić.

Istnieją jednak pliki, których podpis nie będzie sprawdzany; są one wskazane kluczem omit w pliku plist, na przykład:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

Podpis zasobu można obliczyć z poziomu wiersza poleceń za pomocą:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>Montowanie obrazów DMG

Użytkownik może zamontować własny obraz DMG, utworzony nawet na istniejących folderach. Oto jak utworzyć własny pakiet DMG z własną zawartością:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

Zazwyczaj macOS montuje dysk, komunikując się z usługą Mach `com.apple.DiskArbitrarion.diskarbitrariond` (udostępnianą przez `/usr/libexec/diskarbitrationd`). Po dodaniu parametru `-d` do pliku plist LaunchDaemons i ponownym uruchomieniu logi będą zapisywane w `/var/log/diskarbitrationd.log`.\
Można jednak użyć narzędzi takich jak `hdik` i `hdiutil`, aby komunikować się bezpośrednio z kextem `com.apple.driver.DiskImages`.

## <span class="translation-source-anchor" id="arbitrary-writes"></span>Dowolny zapis

### <span class="translation-source-anchor" id="periodic-sh-scripts"></span>Okresowe skrypty powłoki

Jeśli skrypt może być interpretowany jako **skrypt powłoki** , możesz nadpisać skrypt powłoki **`/etc/periodic/daily/999.local`** , który będzie uruchamiany codziennie.

Możesz **sfingować** uruchomienie tego skryptu za pomocą: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>Demony

Zapisz dowolny **LaunchDaemon** , na przykład **`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** , z plikiem plist uruchamiającym dowolny skrypt, na przykład:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

Wystarczy utworzyć skrypt `/Applications/Scripts/privesc.sh` zawierający **polecenia** , które chcesz uruchomić jako root.

### <span class="translation-source-anchor" id="sudoers-file"></span>Plik sudoers

Jeśli masz możliwość **dowolnego zapisu**, możesz utworzyć plik w katalogu **`/etc/sudoers.d/`** , przyznając sobie uprawnienia **sudo** .

### <span class="translation-source-anchor" id="path-files"></span>Pliki PATH

Plik **`/etc/paths`** jest jednym z głównych źródeł wartości zmiennej środowiskowej PATH. Do jego nadpisania potrzebne są uprawnienia roota, ale jeśli skrypt uruchamiany przez **proces uprzywilejowany** wykonuje jakieś **polecenie bez pełnej ścieżki**, możesz je **przechwycić** , modyfikując ten plik.

Możesz także zapisywać pliki w katalogu **`/etc/paths.d`** , aby dodawać nowe katalogi do zmiennej środowiskowej `PATH`.

### cups-files.conf

Technikę tę wykorzystano w [tym opisie](https://www.kandji.io/blog/macos-audit-story-part1).<sup>[[8]](#references)</sup>

Utwórz plik `/etc/cups/cups-files.conf` o następującej zawartości:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

Spowoduje to utworzenie pliku `/etc/sudoers.d/lpe` z uprawnieniami 777. Dodatkowe śmieci na końcu służą do wywołania utworzenia dziennika błędów.

Następnie zapisz w pliku `/etc/sudoers.d/lpe` konfigurację niezbędną do eskalacji uprawnień, na przykład `%staff ALL=(ALL) NOPASSWD:ALL`.

Następnie ponownie zmodyfikuj plik `/etc/cups/cups-files.conf`, ustawiając `LogFilePerm 700`, aby nowy plik sudoers stał się prawidłowy po wywołaniu `cupsctl`.

### <span class="translation-source-anchor" id="sandbox-escape"></span>Ucieczka z piaskownicy

Możliwa jest ucieczka z piaskownicy macOS dzięki dowolnemu zapisowi w systemie plików. Przykłady znajdziesz na stronie [Automatyczne uruchamianie w macOS](../../../../macos-auto-start-locations.md), ale często stosowaną metodą jest zapisanie pliku preferencji Terminala w `~/Library/Preferences/com.apple.Terminal.plist`, który uruchamia polecenie przy starcie, a następnie wywołanie go za pomocą `open`.

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>Generowanie zapisywalnych plików jako inni użytkownicy

Bardzo częstym sposobem eskalacji uprawnień jest skłonienie **procesu z podwyższonymi uprawnieniami do utworzenia pliku** w katalogu, nad którym masz kontrolę, a następnie zachowanie **prawa zapisu** do tego pliku. Potrzebne są dwa elementy:

1. Katalog, którego jesteś właścicielem (lub w którym możesz ustawić **dziedziczną listę ACL**), aby wszystko, co zostanie w nim utworzone, dziedziczyło Twoje uprawnienia.
2. Proces z podwyższonymi uprawnieniami/`suid`, któremu można wskazać, **gdzie** ma utworzyć plik — zazwyczaj za pomocą zmiennej środowiskowej używanej do debugowania lub logowania, pliku konfiguracyjnego albo API XPC programu pomocniczego.

To właśnie część dotycząca **dziedzicznej listy ACL** sprawia, że utworzony plik można zapisywać, mimo że jego właścicielem jest inny użytkownik. Flagi dziedziczenia `file_inherit` / `directory_inherit` opisano w [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html):<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

Teraz każdy plik utworzony przez proces z podwyższonymi uprawnieniami w katalogu `$DIRNAME` będzie **zapisywalny przez Ciebie**. Jeśli ten katalog jest również miejscem, z którego później coś jest **uruchamiane jako root** (`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, katalog LaunchDaemon itp.), prowadzi to bezpośrednio do eskalacji uprawnień do roota. Zobacz powyższe sekcje [Plik Sudoers](#sudoers-file) i [cups-files.conf](#cups-filesconf), aby dowiedzieć się, co wpisać do pliku.

Pełny przykład łańcucha „zmienna środowiskowa skłania proces roota do utworzenia pliku, a deskryptor pliku wycieka do Ciebie” znajdziesz powyżej w sekcji [Wyciek deskryptora pliku (bez `O_CLOEXEC`)](#leak-fd-no-o_cloexec).

## <span class="translation-source-anchor" id="posix-shared-memory"></span>Pamięć współdzielona POSIX

**Pamięć współdzielona POSIX** umożliwia procesom w systemach operacyjnych zgodnych z POSIX dostęp do wspólnego obszaru pamięci, zapewniając szybszą komunikację niż inne metody komunikacji międzyprocesowej. Polega na utworzeniu lub otwarciu obiektu pamięci współdzielonej za pomocą `shm_open()`, ustawieniu jego rozmiaru funkcją `ftruncate()` i odwzorowaniu go w przestrzeni adresowej procesu za pomocą `mmap()`. Procesy mogą następnie bezpośrednio odczytywać dane z tego obszaru pamięci i zapisywać je w nim. Aby zarządzać równoczesnym dostępem i zapobiegać uszkodzeniu danych, często stosuje się mechanizmy synchronizacji, takie jak mutexy lub semafory. Na koniec procesy usuwają odwzorowanie pamięci współdzielonej i zamykają ją za pomocą `munmap()` i `close()`, a opcjonalnie usuwają obiekt pamięci funkcją `shm_unlink()`. System ten sprawdza się szczególnie dobrze w wydajnej i szybkiej komunikacji międzyprocesowej w środowiskach, w których wiele procesów musi szybko uzyskiwać dostęp do współdzielonych danych.

<details>

<summary>Przykładowy kod producenta</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>Przykładowy kod konsumenta</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>Chronione deskryptory w macOS

**Chronione deskryptory w macOS** to funkcja bezpieczeństwa wprowadzona w macOS w celu zwiększenia bezpieczeństwa i niezawodności **operacji na deskryptorach plików** w aplikacjach użytkowników. Umożliwiają one przypisanie do deskryptorów plików określonych ograniczeń lub „zabezpieczeń”, których przestrzeganie wymusza jądro.

Funkcja ta jest szczególnie przydatna w zapobieganiu niektórym rodzajom luk w zabezpieczeniach, takim jak **nieautoryzowany dostęp do plików** lub **warunki wyścigu**. Do takich luk dochodzi na przykład wtedy, gdy wątek uzyskuje dostęp do opisu pliku, zapewniając **innemu podatnemu wątkowi dostęp do niego** , albo gdy **dziedziczy** deskryptor pliku podatny proces potomny. Do funkcji związanych z tą funkcjonalnością należą:

- `guarded_open_np`: Otwiera deskryptor pliku z zabezpieczeniem
- `guarded_close_np`: Zamyka go
- `change_fdguard_np`: Zmień flagi ochronne deskryptora (nawet usuwając ochronę)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [POSIX.1-2024 — definicje podstawowe, rozdz. 4 (uprawnienia dostępu do plików, ochrona katalogów, rozwiązywanie ścieżek)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [Strona podręcznika `chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html) (bit wyszukiwania/wykonywania katalogu, flagi dziedziczenia ACL)
- [3] [Strona podręcznika `open(2)`](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins — lokalna eskalacja uprawnień w systemie OS X 10.10 za pomocą DYLD_PRINT_TO_FILE](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (wyciekły deskryptor pliku bez flagi close-on-exec)
- [5] [The Eclectic Light Company — które systemy plików i usługi chmurowe zachowują atrybuty rozszerzone?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) — nowa era ucieczek z piaskownicy macOS](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji — odkrywanie luk w zabezpieczeniach Apple: historia audytu diskarbitrationd i storagekitd, część 1](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
