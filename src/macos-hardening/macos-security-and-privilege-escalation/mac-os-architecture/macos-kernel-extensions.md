# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Rozszerzenia jądra macOS i pamięci podręczne jądra

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Rozszerzenia jądra (kexty) to **pakiety** z rozszerzeniem **`.kext`** , które są **ładowane bezpośrednio do przestrzeni jądra macOS**, zapewniając dodatkowe funkcje głównemu systemowi operacyjnemu.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Status wycofania oraz DriverKit / rozszerzenia systemowe  
Począwszy od **macOS Catalina (10.15)** , Apple oznaczyło większość starszych KPI jako *przestarzałe* i wprowadziło frameworki **rozszerzeń systemowych i DriverKit** , działające w **przestrzeni użytkownika**. Od **macOS Big Sur (11)** system operacyjny będzie *odmawiać ładowania* rozszerzeń kext innych firm, które korzystają z przestarzałych KPI, chyba że komputer zostanie uruchomiony w trybie **Ograniczonych zabezpieczeń** . Na komputerach Apple Silicon włączenie kextów wymaga ponadto, aby użytkownik:

1. Uruchomił ponownie komputer w trybie **Odzyskiwania** → *Narzędzie bezpieczeństwa uruchamiania*.
2. Wybrał opcję **Ograniczone zabezpieczenia** i zaznaczył **„Zezwalaj użytkownikom na zarządzanie rozszerzeniami jądra od zidentyfikowanych deweloperów”**.
3. Uruchomił ponownie komputer i zatwierdził kext w **Ustawienia systemowe → Prywatność i ochrona**.

Sterowniki działające w przestrzeni użytkownika, napisane z użyciem DriverKit/rozszerzeń systemowych, znacznie **zmniejszają powierzchnię ataku** , ponieważ awarie lub uszkodzenie pamięci są ograniczone do procesu działającego w piaskownicy, a nie do przestrzeni jądra.<sup>[[1]](#references)</sup>  

> 📝 Od macOS Sequoia (15) Apple całkowicie usunęło kilka starszych KPI dotyczących sieci i USB — jedynym rozwiązaniem zapewniającym zgodność z przyszłymi wersjami jest migracja dostawców na rozszerzenia systemowe.

### <span class="translation-source-anchor" id="requirements"></span>Wymagania

To oczywiście tak potężne rozwiązanie, że **załadowanie rozszerzenia jądra jest skomplikowane**. Oto **wymagania** , które musi spełniać rozszerzenie jądra, aby można je było załadować:

- Podczas **uruchamiania w trybie odzyskiwania** należy **zezwolić na ładowanie rozszerzeń jądra** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Rozszerzenie jądra musi być **podpisane certyfikatem do podpisywania kodu jądra**, który może **przyznać wyłącznie Apple**. Firma i powody, dla których jest on potrzebny, zostaną szczegółowo sprawdzone.
- Rozszerzenie jądra musi być również **notaryzowane**, aby Apple mogło sprawdzić je pod kątem złośliwego oprogramowania.
- Następnie użytkownik **root** może **załadować rozszerzenie jądra** , a pliki znajdujące się w pakiecie muszą **należeć do użytkownika root**.
- Podczas procesu przesyłania pakiet musi zostać przygotowany w **chronionej lokalizacji nienależącej do użytkownika root**: `/Library/StagedExtensions` (wymaga uprawnienia `com.apple.rootless.storage.KernelExtensionManagement`).
- Na koniec, przy próbie załadowania rozszerzenia użytkownik [**otrzyma prośbę o potwierdzenie**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html), a po jej zaakceptowaniu komputer trzeba będzie **uruchomić ponownie** , aby je załadować.

### <span class="translation-source-anchor" id="loading-process"></span>Proces ładowania

W Catalinie wyglądało to tak: Warto zauważyć, że proces **weryfikacji** odbywa się w **przestrzeni użytkownika**. Jednak tylko aplikacje z uprawnieniem **`com.apple.private.security.kext-management`** mogą **żądać od jądra załadowania rozszerzenia**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. Narzędzie CLI **`kextutil`** **rozpoczyna** proces **weryfikacji** przed załadowaniem rozszerzenia
   - Będzie komunikować się z **`kextd`** , wysyłając żądanie za pośrednictwem **usługi Mach**.
2. **`kextd`** sprawdzi kilka rzeczy, takich jak **podpis**
   - Skontaktuje się z **`syspolicyd`** , aby **sprawdzić** , czy rozszerzenie można **załadować**.
3. **`syspolicyd`** wyświetli **monit** **użytkownikowi** , jeśli rozszerzenie nie było wcześniej ładowane.
   - **`syspolicyd`** przekaże wynik do **`kextd`**
4. **`kextd`** będzie wreszcie mógł **nakazać jądru załadowanie** rozszerzenia

Jeśli **`kextd`** jest niedostępny, **`kextutil`** może wykonać te same kontrole.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Wyliczanie i zarządzanie (załadowanymi kextami)

`kextstat` był historycznie używanym narzędziem, ale w nowszych wersjach macOS jest **przestarzały** . Nowoczesnym interfejsem jest **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Starsza składnia jest nadal dostępna do wglądu:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

Narzędzie `kmutil inspect` może również posłużyć do **zrzucenia zawartości kolekcji jądra (KC)** lub sprawdzenia, czy kext rozwiązuje wszystkie zależności symboli:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>Pamięć podręczna jądra

> [!CAUTION]
> Chociaż rozszerzenia jądra powinny znajdować się w `/System/Library/Extensions/`, po przejściu do tego folderu **nie znajdziesz żadnego pliku binarnego**. Wynika to z **pamięci podręcznej jądra** ; aby przeanalizować jeden plik `.kext`, musisz znaleźć sposób na jego uzyskanie.

**kernelcache** to **wstępnie skompilowana i połączona wersja jądra XNU**, wraz z niezbędnymi **sterownikami** urządzeń i **rozszerzeniami jądra**. Jest przechowywana w formacie **skompresowanym** i dekompresowana do pamięci podczas uruchamiania systemu. Pamięć podręczna jądra przyspiesza **uruchamianie systemu** , zapewniając gotową do użycia wersję jądra i kluczowych sterowników, co ogranicza czas i zasoby, które w przeciwnym razie byłyby potrzebne do dynamicznego ładowania i łączenia tych komponentów podczas uruchamiania.

Główne zalety pamięci podręcznej jądra to **szybkość ładowania** oraz wstępne połączenie wszystkich modułów (bez opóźnień podczas ładowania). A gdy wszystkie moduły zostaną wstępnie połączone, KXLD można usunąć z pamięci, dzięki czemu **XNU nie może ładować nowych KEXT-ów.**

> [!TIP]
> Narzędzie [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) odszyfrowuje kontenery AEA firmy Apple (Apple Encrypted Archive / zasoby AEA) — zaszyfrowany format kontenera używany przez Apple dla zasobów OTA i niektórych składników IPSW — i może utworzyć znajdujące się w nich archiwum .dmg/zasobów, które można następnie rozpakować za pomocą dostarczonych narzędzi aastuff.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Lokalna pamięć podręczna jądra
  
W systemie iOS znajduje się w **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** , a w macOS można ją znaleźć za pomocą: **`find / -name "kernelcache" 2>/dev/null`** \
W moim przypadku w macOS znalazłem ją w:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Znajdziesz tu również [**kernelcache w wersji 14 z symbolami**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2 (kompresja LZFSE)

Format pliku IMG4 to format kontenera używany przez Apple w urządzeniach z systemami iOS i macOS do bezpiecznego **przechowywania i weryfikowania oprogramowania układowego** komponentów (takich jak **kernelcache**). Format IMG4 zawiera nagłówek i kilka tagów obejmujących różne elementy danych, w tym właściwy ładunek (np. jądro lub program rozruchowy), podpis oraz zestaw właściwości manifestu. Format obsługuje weryfikację kryptograficzną, dzięki czemu urządzenie może potwierdzić autentyczność i integralność komponentu oprogramowania sprzętowego przed jego uruchomieniem.

Zwykle składa się z następujących komponentów:

- **Ładunek (IM4P)**:
  - Często skompresowany (LZFSE4, LZSS, …)
  - Opcjonalnie zaszyfrowany
- **Manifest (IM4M)**:
  - Zawiera podpis
  - Dodatkowy słownik klucz-wartość
- **Informacje o przywracaniu (IM4R)**:
  - Znane również jako APNonce
  - Zapobiega ponownemu odtwarzaniu niektórych uaktualnień
  - OPCJONALNIE: Zwykle nie występuje

Dekompresja Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Narzędzie Disarm do symboli jądra

**`Disarm`** umożliwia symboliczne opisywanie funkcji z kernelcache przy użyciu matcherów. Matchery te to proste reguły wzorców (wiersze tekstu), które informują narzędzie Disarm, jak rozpoznawać i automatycznie opisywać symbolicznie funkcje, argumenty oraz ciągi panic/log w pliku binarnym.

Zasadniczo wskazujesz ciąg używany przez funkcję, a Disarm go znajdzie i **opisze symbolicznie**.

Niektóre pliki `xnu.matchers` znajdziesz w [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html), w sekcji **`Matchers`** . Możesz również utworzyć własne matchery.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Pobierz

**IPSW (oprogramowanie iPhone’a/iPada)** to format pakietu oprogramowania sprzętowego Apple używany do przywracania urządzeń, instalowania uaktualnień i dystrybucji kompletnych pakietów oprogramowania sprzętowego. Zawiera między innymi **kernelcache**.

- [**GitHub pakietu KernelDebugKit**](https://github.com/dortania/KdkSupportPkg/releases)

W [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) można znaleźć wszystkie zestawy narzędzi do debugowania jądra. Możesz pobrać pakiet, zamontować go, otworzyć za pomocą narzędzia [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), przejść do folderu **`.kext`** i **wyodrębnić go**.

Sprawdź, czy zawiera symbole, używając polecenia:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Czasami Apple udostępnia **kernelcache** z **symbolami**. Niektóre oprogramowanie sprzętowe z symbolami można pobrać, korzystając z linków na tych stronach. Wśród innych plików oprogramowanie sprzętowe będzie zawierać **kernelcache** .

Aby **wyodrębnić** pamięć podręczną jądra, możesz użyć:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Inny sposób na **wyodrębnienie** plików polega na zmianie rozszerzenia z `.ipsw` na `.zip` i **rozpakowaniu** archiwum.

Po rozpakowaniu oprogramowania sprzętowego otrzymasz plik taki jak: **`kernelcache.release.iphone14`**. Jest w formacie **IMG4** ; interesujące informacje możesz wyodrębnić za pomocą:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Analiza kernelcache

Sprawdź, czy kernelcache zawiera symbole, za pomocą

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Dzięki temu możemy teraz **wyodrębnić wszystkie rozszerzenia** lub **to, które nas interesuje:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Najnowsze podatności i techniki ich wykorzystania

| Rok | CVE | Podsumowanie |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Błąd logiki w **`storagekitd`** pozwalał atakującemu z uprawnieniami *root* zarejestrować złośliwy pakiet systemu plików, który ostatecznie ładował **niepodpisany kext**, **omijając ochronę integralności systemu (SIP)** i umożliwiając instalację trwałych rootkitów. Poprawiono w macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Demon instalacyjny z uprawnieniem `com.apple.rootless.install` można było wykorzystać do uruchamiania dowolnych skryptów po instalacji, wyłączania SIP i ładowania dowolnych kextów. <sup>[[3]](#references)</sup> |

**Wnioski dla zespołów red team**

1. **Szukaj demonów z uprawnieniami (`codesign -dvv /path/bin | grep entitlements`), które współpracują z Disk Arbitration, Installer lub Kext Management.**  
2. **Wykorzystanie luk w SIP niemal zawsze umożliwia załadowanie kexta → wykonanie kodu w jądrze**.

**Wskazówki dotyczące ochrony**

*Pozostaw włączoną funkcję SIP*, monitoruj wywołania `kmutil load`/`kmutil create -n aux` pochodzące z plików binarnych innych niż Apple i zgłaszaj każdy zapis do `/Library/Extensions`. Zdarzenia Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` zapewniają niemal natychmiastowy wgląd.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Debugowanie jądra i rozszerzeń kext w systemie macOS

Zalecany przez Apple proces pracy polega na utworzeniu **Kernel Debug Kit (KDK)** zgodnego z uruchomioną kompilacją, a następnie połączeniu się z **LLDB** przez sesję sieciową **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Jednorazowe lokalne debugowanie awarii jądra

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Zdalne debugowanie na żywo z innego Maca

1. Pobierz i zainstaluj dokładnie tę wersję **KDK** , która jest przeznaczona dla komputera docelowego.
2. Połącz docelowy komputer Mac z komputerem Mac pełniącym rolę hosta za pomocą **przewodu USB-C lub Thunderbolt**.
3. Na komputerze **docelowym**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Na komputerze **pełniącym rolę hosta**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Podłączanie LLDB do konkretnego załadowanego rozszerzenia kext

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP udostępnia tylko interfejs **tylko do odczytu** . Aby stosować instrumentację dynamiczną, trzeba zmodyfikować plik binarny na dysku, wykorzystać **podpinanie funkcji jądra** (np. `mach_override`) lub przenieść sterownik do **hiperwizora** , aby uzyskać pełny dostęp do odczytu i zapisu.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Zabezpieczenia DriverKit w systemie macOS — przewodnik Apple Platform Security](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Analiza CVE-2024-44243: obejście funkcji System Integrity Protection w systemie macOS za pomocą rozszerzeń jądra — blog Microsoft Security](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft odkrywa nową lukę w systemie macOS, Shrootless, która może umożliwić obejście funkcji System Integrity Protection — blog Microsoft Security](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
