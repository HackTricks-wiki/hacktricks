# <span class="translation-source-anchor" id="macos-sip"></span>SIP w macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Podstawowe informacje**

**Ochrona integralności systemu (SIP)** w systemie macOS to mechanizm zapobiegający wprowadzaniu nieautoryzowanych zmian w kluczowych folderach systemowych nawet przez użytkowników o najwyższych uprawnieniach. Funkcja ta odgrywa kluczową rolę w utrzymaniu integralności systemu, ograniczając takie działania jak dodawanie, modyfikowanie lub usuwanie plików w chronionych obszarach. Główne foldery chronione przez SIP to:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Reguły określające działanie SIP są zdefiniowane w pliku konfiguracyjnym znajdującym się pod adresem **`/System/Library/Sandbox/rootless.conf`**. W tym pliku ścieżki poprzedzone gwiazdką (\*) są oznaczone jako wyjątki od surowych ograniczeń SIP.

Rozważmy poniższy przykład:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Ten fragment oznacza, że chociaż SIP zasadniczo chroni katalog **`/usr`** , istnieją określone podkatalogi (`/usr/libexec/cups`, `/usr/local` i `/usr/share/man`), w których można wprowadzać zmiany, co wskazuje gwiazdka (\*) poprzedzająca ich ścieżki.

Aby sprawdzić, czy katalog lub plik jest chroniony przez SIP, możesz użyć polecenia **`ls -lOd`** i sprawdzić, czy ma flagę **`restricted`** lub **`sunlnk`** . Na przykład:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

W tym przypadku flaga **`sunlnk`** oznacza, że samego katalogu `/usr/libexec/cups` **nie można usunąć**, ale można tworzyć, modyfikować lub usuwać znajdujące się w nim pliki.

Z drugiej strony:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Tutaj flaga **`restricted`** wskazuje, że katalog `/usr/libexec` jest chroniony przez SIP. W katalogu chronionym przez SIP nie można tworzyć, modyfikować ani usuwać plików.

Ponadto, jeśli plik zawiera atrybut **`com.apple.rootless`** rozszerzony **atrybut**, będzie również **chroniony przez SIP**.

> [!TIP]
> Pamiętaj, że zaczep **Sandbox** **`hook_vnode_check_setextattr`** uniemożliwia wszelkie próby modyfikacji atrybutu rozszerzonego **`com.apple.rootless`.**

**SIP ogranicza również inne działania użytkownika root** , takie jak:

- Ładowanie niezaufanych rozszerzeń jądra
- Uzyskiwanie portów zadań procesów podpisanych przez Apple
- Modyfikowanie zmiennych NVRAM
- Zezwalanie na debugowanie jądra

Opcje są przechowywane w zmiennej nvram jako flaga bitowa (`csr-active-config` na procesorach Intel; na ARM wartość `lp-sip0` jest odczytywana z uruchomionego drzewa urządzeń). Flagi można znaleźć w kodzie źródłowym XNU w pliku `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Stan SIP

Możesz sprawdzić, czy SIP jest włączone w systemie, za pomocą następującego polecenia:

```bash
csrutil status
```

Aby wyłączyć SIP, musisz uruchomić ponownie komputer w trybie odzyskiwania (naciskając Command+R podczas uruchamiania), a następnie wykonać następujące polecenie:

```bash
csrutil disable
```

Jeśli chcesz pozostawić SIP włączone, ale usunąć zabezpieczenia przed debugowaniem, możesz to zrobić za pomocą:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Inne ograniczenia

- **Uniemożliwia ładowanie niepodpisanych rozszerzeń jądra** (kextów), dzięki czemu z jądrem systemu mogą współdziałać wyłącznie zweryfikowane rozszerzenia.
- **Uniemożliwia debugowanie** procesów systemowych macOS, chroniąc kluczowe komponenty systemu przed nieautoryzowanym dostępem i modyfikacjami.
- **Blokuje narzędziom** takim jak dtrace sprawdzanie procesów systemowych, dodatkowo chroniąc integralność działania systemu.

[**Dowiedz się więcej o SIP podczas tej prelekcji**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Uprawnienia związane z SIP**

- `com.apple.rootless.xpc.bootstrap`: kontrola launchd
- `com.apple.rootless.install[.heritable]`: dostęp do systemu plików
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: zarządzanie UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: możliwości konfiguracji XPC
- `com.apple.rootless.xpc.effective-root`: uprawnienia roota przez XPC launchd
- `com.apple.rootless.restricted-block-devices`: dostęp do surowych urządzeń blokowych
- `com.apple.rootless.internal.installer-equivalent`: nieograniczony dostęp do systemu plików
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: pełny dostęp do NVRAM
- `com.apple.rootless.storage.label`: modyfikowanie plików ograniczonych atrybutem xattr com.apple.rootless z odpowiednią etykietą
- `com.apple.rootless.volume.VM.label`: utrzymywanie pliku wymiany VM na woluminie

## <span class="translation-source-anchor" id="sip-bypasses"></span>Obejścia SIP

Obejście SIP umożliwia atakującemu:

- **Dostęp do danych użytkowników**: odczytywanie poufnych danych użytkowników, takich jak poczta, wiadomości i historia Safari, ze wszystkich kont użytkowników.
- **Obejście TCC**: bezpośrednie manipulowanie bazą danych TCC (Transparency, Consent, and Control), aby uzyskać nieautoryzowany dostęp do kamery, mikrofonu i innych zasobów.
- **Zapewnienie trwałości**: umieszczanie złośliwego oprogramowania w lokalizacjach chronionych przez SIP, co utrudnia jego usunięcie nawet z uprawnieniami roota. Obejmuje to również możliwość manipulowania narzędziem Malware Removal Tool (MRT).
- **Ładowanie rozszerzeń jądra**: Chociaż istnieją dodatkowe zabezpieczenia, obejście SIP upraszcza proces ładowania niepodpisanych rozszerzeń jądra.

### <span class="translation-source-anchor" id="installer-packages"></span>Pakiety instalacyjne

**Pakiety instalacyjne podpisane certyfikatem Apple** mogą ominąć te zabezpieczenia. Oznacza to, że nawet pakiety podpisane przez standardowych deweloperów zostaną zablokowane, jeśli będą próbowały modyfikować katalogi chronione przez SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Nieistniejący plik SIP

Jedną z potencjalnych luk jest możliwość utworzenia pliku, jeśli został on określony w **`rootless.conf`, ale obecnie nie istnieje**. Złośliwe oprogramowanie mogłoby wykorzystać tę możliwość, aby **zapewnić sobie trwałą obecność** w systemie. Na przykład złośliwy program mógłby utworzyć plik .plist w katalogu `/System/Library/LaunchDaemons`, jeśli jest on wymieniony w pliku `rootless.conf`, ale nie istnieje.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Uprawnienie **`com.apple.rootless.install.heritable`** umożliwia obejście SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Odkryto, że możliwa była **podmiana pakietu instalacyjnego po zweryfikowaniu przez system jego podpisu** , po czym system instalował złośliwy pakiet zamiast oryginalnego. Ponieważ te działania wykonywał proces **`system_installd`**, umożliwiało to obejście SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Jeśli pakiet instalowano z zamontowanego obrazu lub dysku zewnętrznego, **program instalacyjny** **wykonywał** plik binarny z **tego systemu plików** (zamiast z lokalizacji chronionej przez SIP), co powodowało, że **`system_installd`** wykonywał dowolny plik binarny.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="cve-2021-30892---shrootless"></span>CVE-2021-30892 — Shrootless

[**Naukowcy opisani w tym wpisie na blogu**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) odkryli lukę w mechanizmie System Integrity Protection (SIP) systemu macOS, nazwaną luką „Shrootless”. Luka ta dotyczy demona **`system_installd`** , który ma uprawnienie **`com.apple.rootless.install.heritable`**, umożliwiające wszystkim jego procesom potomnym obejście ograniczeń systemu plików narzucanych przez SIP.<sup>[[4]](#references)</sup>

Demon **`system_installd`** instaluje pakiety podpisane przez **Apple**.

Naukowcy odkryli, że podczas instalacji pakietu podpisanego przez Apple (pliku .pkg) proces **`system_installd`** **uruchamia** zawarte w pakiecie skrypty **wykonywane po instalacji** . Skrypty te są wykonywane przez domyślną powłokę, **`zsh`**, która automatycznie **uruchamia** polecenia z pliku **`/etc/zshenv`** , jeśli taki plik istnieje — nawet w trybie nieinteraktywnym. Atakujący mogli wykorzystać to zachowanie: tworząc złośliwy plik `/etc/zshenv` i czekając, aż **`system_installd` uruchomi `zsh`**, mogli wykonywać na urządzeniu dowolne operacje.<sup>[[4]](#references)</sup>

Ponadto odkryto, że **plik `/etc/zshenv` można wykorzystać jako ogólną technikę ataku**, nie tylko do obejścia SIP. W profilu każdego użytkownika znajduje się plik `~/.zshenv`, który działa tak samo jak `/etc/zshenv`, ale nie wymaga uprawnień administratora. Plik ten może służyć do zapewnienia trwałej obecności, uruchamiając się za każdym razem, gdy startuje `zsh`, albo do podniesienia uprawnień. Jeśli użytkownik z uprawnieniami administratora podniesie swoje uprawnienia do roota za pomocą `sudo -s` lub `sudo <command>`, zostanie uruchomiony plik `~/.zshenv`, co skutecznie zapewni uprawnienia roota.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

W [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) odkryto, że ten sam proces **`system_installd`** nadal można było wykorzystać, ponieważ umieszczał **skrypt poinstalacyjny w losowo nazwanym folderze w `/tmp`, chronionym przez SIP**. Chodzi o to, że **sam katalog `/tmp` nie jest chroniony przez SIP**, więc można było **zamontować** na nim **wirtualny obraz**, a następnie **instalator** umieszczał tam **skrypt poinstalacyjny**, **odmontowywał** wirtualny obraz, **odtwarzał** wszystkie **foldery** i **dodawał** skrypt **poinstalacyjny** z **ładunkiem** do wykonania.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[Narzędzie fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Zidentyfikowano lukę, w wyniku której narzędzie **`fsck_cs`** było nakłaniane do uszkodzenia kluczowego pliku ze względu na możliwość podążania za **dowiązaniami symbolicznymi**. Konkretnie atakujący utworzyli dowiązanie z _`/dev/diskX`_ do pliku `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Uruchomienie **`fsck_cs`** na _`/dev/diskX`_ doprowadziło do uszkodzenia pliku `Info.plist`. Integralność tego pliku ma kluczowe znaczenie dla SIP (System Integrity Protection) systemu operacyjnego, który kontroluje ładowanie rozszerzeń jądra. Po uszkodzeniu pliku SIP nie może prawidłowo zarządzać wykluczeniami jądra.<sup>[[6]](#references)</sup>

Polecenia umożliwiające wykorzystanie tej luki:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Wykorzystanie tej luki ma poważne konsekwencje. Plik `Info.plist`, który zwykle odpowiada za zarządzanie uprawnieniami rozszerzeń jądra, przestaje działać prawidłowo. Oznacza to między innymi brak możliwości umieszczania na czarnej liście niektórych rozszerzeń, takich jak `AppleHWAccess.kext`. W rezultacie, gdy mechanizm kontroli SIP nie działa prawidłowo, to rozszerzenie może zostać załadowane, uzyskując nieautoryzowany dostęp do odczytu i zapisu pamięci RAM systemu.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Montowanie na folderach chronionych przez SIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Można było zamontować nowy system plików na **folderach chronionych przez SIP, aby ominąć zabezpieczenia**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Obejście mechanizmu aktualizacji (2016)](https://objective-see.org/blog/blog_0x14.html)

System jest skonfigurowany tak, aby uruchamiał się z osadzonego obrazu dysku instalatora znajdującego się w aplikacji `Install macOS Sierra.app` w celu uaktualnienia systemu operacyjnego, przy użyciu narzędzia `bless`. Używane polecenie wygląda następująco:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Bezpieczeństwo tego procesu może zostać naruszone, jeśli atakujący zmodyfikuje obraz uaktualnienia (`InstallESD.dmg`) przed uruchomieniem systemu. Strategia polega na zastąpieniu dynamicznego programu ładującego (dyld) jego złośliwą wersją (`libBaseIA.dylib`). W wyniku tej podmiany kod atakującego zostaje wykonany po uruchomieniu instalatora.<sup>[[7]](#references)</sup>

Kod atakującego przejmuje kontrolę podczas procesu uaktualniania, wykorzystując zaufanie systemu do instalatora. Atak polega na modyfikacji obrazu `InstallESD.dmg` za pomocą swizzlingu metod, w szczególności przez zmianę metody `extractBootBits`. Umożliwia to wstrzyknięcie złośliwego kodu, zanim obraz dysku zostanie użyty.<sup>[[7]](#references)</sup>

Ponadto w obrazie `InstallESD.dmg` znajduje się plik `BaseSystem.dmg`, który pełni funkcję głównego systemu plików dla kodu uaktualniającego. Wstrzyknięcie do niego biblioteki dynamicznej pozwala złośliwemu kodowi działać w procesie zdolnym do modyfikowania plików systemu operacyjnego, znacznie zwiększając ryzyko przejęcia kontroli nad systemem.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

W tym wystąpieniu na [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) pokazano, jak **`systemmigrationd`** (który może omijać SIP) uruchamia skrypt **bash** oraz skrypt **perl** , które można wykorzystać za pomocą zmiennych środowiskowych **`BASH_ENV`** i **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Jak [**opisano w tym wpisie na blogu**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), skrypt `postinstall` z pakietu `InstallAssistant.pkg` mógł wykonywać:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

i możliwe było utworzenie dowiązania symbolicznego w `${SHARED_SUPPORT_PATH}/SharedSupport.dmg`, które pozwalało użytkownikowi **zdjąć ograniczenia z dowolnego pliku, omijając zabezpieczenia SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Uprawnienie **`com.apple.rootless.install`** pozwala ominąć SIP

Wiadomo, że uprawnienie `com.apple.rootless.install` pozwala ominąć ochronę integralności systemu (SIP) w systemie macOS. Wspomniano o nim między innymi w związku z [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

W tym konkretnym przypadku systemowa usługa XPC zlokalizowana pod adresem `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` ma to uprawnienie. Dzięki temu powiązany z nią proces może omijać ograniczenia SIP. Co więcej, usługa ta udostępnia metodę umożliwiającą przenoszenie plików bez stosowania jakichkolwiek zabezpieczeń.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Zapisywane migawki systemu

Zapisywane migawki systemu to funkcja wprowadzona przez Apple w **macOS Big Sur (macOS 11)** jako część mechanizmu **ochrony integralności systemu (SIP)** , zapewniająca dodatkową warstwę bezpieczeństwa i stabilności systemu. Są to zasadniczo wersje woluminu systemowego tylko do odczytu.

Przyjrzyjmy się temu dokładniej:

1. **Niezmienny system**: zapisywane migawki systemu sprawiają, że wolumin systemowy macOS jest „niezmienny”, czyli nie można go modyfikować. Zapobiega to nieautoryzowanym lub przypadkowym zmianom w systemie, które mogłyby naruszyć bezpieczeństwo lub stabilność.
2. **Uaktualnienia oprogramowania systemowego**: podczas instalowania uaktualnień lub aktualizacji macOS tworzy nową migawkę systemu. Wolumin startowy macOS używa następnie **APFS (Apple File System)** , aby przełączyć się na tę nową migawkę. Cały proces instalowania uaktualnień staje się bezpieczniejszy i bardziej niezawodny, ponieważ w razie problemów podczas uaktualniania system może zawsze powrócić do poprzedniej migawki.
3. **Separacja danych**: W połączeniu z wprowadzoną w macOS Catalina koncepcją oddzielenia woluminu danych od woluminu systemowego funkcja Sealed System Snapshot zapewnia przechowywanie wszystkich danych i ustawień na osobnym woluminie „**Dane**”. Dzięki temu dane są niezależne od systemu, co upraszcza proces aktualizacji systemu i zwiększa jego bezpieczeństwo.

Pamiętaj, że te migawki są automatycznie zarządzane przez macOS i nie zajmują dodatkowego miejsca na dysku dzięki funkcji współdzielenia przestrzeni w APFS. Warto również zauważyć, że różnią się one od **migawek Time Machine**, które są dostępnymi dla użytkownika kopiami zapasowymi całego systemu.

### <span class="translation-source-anchor" id="check-snapshots"></span>Sprawdzanie migawek

Polecenie **`diskutil apfs list`** wyświetla **szczegóły woluminów APFS** i ich układ:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

W poprzednim wyniku widać, że **lokalizacje dostępne dla użytkownika** są zamontowane w `/System/Volumes/Data`.

Ponadto **migawka woluminu systemowego macOS** jest zamontowana w `/` i jest **zapieczętowana** (podpisana kryptograficznie przez system operacyjny). Dlatego jeśli SIP zostanie ominięty i ktoś zmodyfikuje migawkę, **system operacyjny nie uruchomi się ponownie**.

Można również **sprawdzić, czy pieczęć jest włączona** , uruchamiając:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Ponadto dysk z migawką jest zamontowany w trybie **tylko do odczytu**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [SyScan360 - Stefan Esser - OS X El Capitan zatapiający S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - blog Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: „Unauthd” (three) logic bugs ftw! - blog Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft odkrywa nową lukę w macOS, Shrootless, która może ominąć ochronę integralności systemu](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Analiza techniczna: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Bezpieczeństwo rootless Apple, które miało być nie do złamania, przełamane kodem mieszczącym się w tweecie - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Omijanie ochrony integralności systemu Apple - blog Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Migrena - unikalne obejście SIP w systemie MacOS - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple łata luki w skryptach instalatora - blog Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: POC obejścia SIP nadaje się nawet do opublikowania w tweecie](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
