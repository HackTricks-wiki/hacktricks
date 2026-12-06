# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / kwarantanna / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** to funkcja bezpieczeństwa opracowana dla systemów operacyjnych Mac, której celem jest zapewnienie, że użytkownicy **uruchamiają w swoich systemach wyłącznie zaufane oprogramowanie** . Działa poprzez **weryfikowanie oprogramowania** , które użytkownik pobiera i próbuje otworzyć ze **źródeł spoza App Store**, na przykład aplikacji, wtyczki lub pakietu instalacyjnego.

Kluczowym mechanizmem Gatekeepera jest proces **weryfikacji** . Sprawdza on, czy pobrane oprogramowanie jest **podpisane przez rozpoznanego dewelopera**, co pozwala potwierdzić jego autentyczność. Ponadto sprawdza, czy oprogramowanie zostało **notarialnie zatwierdzone przez Apple**, co potwierdza, że nie zawiera znanych szkodliwych treści i nie zostało zmodyfikowane po zatwierdzeniu.

Dodatkowo Gatekeeper wzmacnia kontrolę użytkownika i bezpieczeństwo, **wyświetlając monit z prośbą o zatwierdzenie otwarcia** pobranego oprogramowania przy jego pierwszym uruchomieniu. To zabezpieczenie pomaga zapobiegać przypadkowemu uruchomieniu potencjalnie szkodliwego kodu wykonywalnego, który użytkownik mógł pomylić z nieszkodliwym plikiem danych.

### <span class="translation-source-anchor" id="application-signatures"></span>Podpisy aplikacji

Podpisy aplikacji, nazywane również podpisami kodu, są kluczowym elementem infrastruktury bezpieczeństwa Apple. Służą do **weryfikowania tożsamości autora oprogramowania** (dewelopera) oraz upewniania się, że kod nie został zmodyfikowany od czasu jego ostatniego podpisania.

Oto jak to działa:

1. **Podpisywanie aplikacji:** Gdy deweloper jest gotowy do rozpowszechnienia aplikacji, **podpisuje ją za pomocą klucza prywatnego**. Ten klucz prywatny jest powiązany z **certyfikatem wydawanym deweloperowi przez Apple** po zapisaniu się do programu Apple Developer Program. Proces podpisywania polega na utworzeniu kryptograficznego skrótu wszystkich części aplikacji i zaszyfrowaniu go za pomocą klucza prywatnego dewelopera.
2. **Dystrybucja aplikacji:** Podpisana aplikacja jest następnie rozpowszechniana wśród użytkowników wraz z certyfikatem dewelopera, który zawiera odpowiadający mu klucz publiczny.
3. **Weryfikacja aplikacji:** Gdy użytkownik pobiera aplikację i próbuje ją uruchomić, system operacyjny Mac używa klucza publicznego z certyfikatu dewelopera, aby odszyfrować skrót. Następnie oblicza skrót ponownie na podstawie aktualnego stanu aplikacji i porównuje go z odszyfrowanym skrótem. Jeśli skróty są zgodne, oznacza to, że **aplikacja nie została zmodyfikowana** od czasu podpisania jej przez dewelopera, a system zezwala na jej uruchomienie.

Podpisy aplikacji są niezbędnym elementem technologii Gatekeeper firmy Apple. Gdy użytkownik próbuje **otworzyć aplikację pobraną z internetu**, Gatekeeper weryfikuje jej podpis. Jeśli aplikacja jest podpisana certyfikatem wydanym przez Apple znanemu deweloperowi, a kod nie został zmodyfikowany, Gatekeeper zezwala na jej uruchomienie. W przeciwnym razie blokuje aplikację i wyświetla użytkownikowi alert.

Począwszy od systemu macOS Catalina, **Gatekeeper sprawdza również, czy aplikacja została notarialnie zatwierdzona** przez Apple, dodając dodatkową warstwę zabezpieczeń. Proces notarialnego zatwierdzania sprawdza aplikację pod kątem znanych problemów z bezpieczeństwem i złośliwego kodu. Jeśli kontrola zakończy się pomyślnie, Apple dodaje do aplikacji bilet, który Gatekeeper może zweryfikować.

#### <span class="translation-source-anchor" id="check-signatures"></span>Sprawdzanie podpisów

Podczas sprawdzania próbki **złośliwego oprogramowania** należy zawsze **sprawdzić podpis** pliku binarnego, ponieważ **deweloper** , który go podpisał, może być już **powiązany** ze **złośliwym oprogramowaniem.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Notaryzacja

Proces notaryzacji Apple stanowi dodatkowe zabezpieczenie chroniące użytkowników przed potencjalnie szkodliwym oprogramowaniem. Polega na **przesłaniu przez dewelopera aplikacji do sprawdzenia** przez **usługę notaryzacji Apple**, której nie należy mylić z procesem App Review. Usługa ta to **zautomatyzowany system** , który analizuje przesłane oprogramowanie pod kątem **złośliwej zawartości** oraz potencjalnych problemów z podpisywaniem kodu.

Jeśli oprogramowanie **przejdzie** tę kontrolę bez zastrzeżeń, usługa notaryzacji wygeneruje bilet notaryzacji. Następnie deweloper musi **dołączyć ten bilet do swojego oprogramowania** — proces ten nazywa się „zszywaniem” (stapling). Ponadto bilet notaryzacji jest publikowany w Internecie, skąd Gatekeeper, technologia bezpieczeństwa Apple, może go pobrać.

Podczas pierwszej instalacji lub pierwszego uruchomienia oprogramowania przez użytkownika obecność biletu notaryzacji — dołączonego do pliku wykonywalnego albo dostępnego w Internecie — **informuje Gatekeepera, że oprogramowanie zostało poddane notaryzacji przez Apple**. W rezultacie Gatekeeper wyświetla w oknie dialogowym przy pierwszym uruchomieniu opisowy komunikat informujący, że Apple sprawdziło oprogramowanie pod kątem złośliwej zawartości. Proces ten zwiększa zatem zaufanie użytkowników do bezpieczeństwa oprogramowania instalowanego lub uruchamianego w ich systemach.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl i syspolicyd

> [!CAUTION]
> Pamiętaj, że od wersji Sequoia narzędzie **`spctl`** nie pozwala już modyfikować konfiguracji Gatekeepera.

**`spctl`** to narzędzie wiersza poleceń służące do wyliczania elementów Gatekeepera i komunikowania się z nim (z demonem `syspolicyd` za pośrednictwem komunikatów XPC). Można na przykład sprawdzić **stan** Gatekeepera za pomocą:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Pamiętaj, że kontrole podpisu Gatekeepera dotyczą wyłącznie **plików z atrybutem kwarantanny**, a nie wszystkich plików.

Gatekeeper sprawdzi, czy zgodnie z **preferencjami i podpisem** można uruchomić plik binarny:

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** to główny demon odpowiedzialny za egzekwowanie zasad Gatekeepera. Utrzymuje bazę danych w lokalizacji `/var/db/SystemPolicy`, a kod obsługujący tę [bazę danych można znaleźć tutaj](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) a [szablon SQL tutaj](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Pamiętaj, że SIP nie ogranicza dostępu do bazy danych, a użytkownik root może w niej zapisywać; baza danych `/var/db/.SystemPolicy-default` służy jako oryginalna kopia zapasowa na wypadek uszkodzenia drugiej bazy.

Ponadto pakiety **`/var/db/gke.bundle`** i **`/var/db/gkopaque.bundle`** zawierają pliki z regułami wstawianymi do bazy danych. Jako użytkownik root możesz sprawdzić tę bazę za pomocą:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** udostępnia również serwer XPC z różnymi operacjami, takimi jak `assess`, `update`, `record` i `cancel`, do których można uzyskać dostęp również za pomocą interfejsów API **`Security.framework` `SecAssessment*`** , a **`spctl`** komunikuje się z **`syspolicyd`** za pośrednictwem XPC.

Zwróć uwagę, że pierwsza reguła kończyła się na „**App Store**”, a druga na „**Developer ID**”, oraz że na poprzednim zrzucie ekranu była **włączona możliwość uruchamiania aplikacji z App Store i od zidentyfikowanych deweloperów**.\
Jeśli **zmienisz** to ustawienie na App Store, reguły „**Notarized Developer ID” znikną**.

Istnieją również tysiące reguł **typu GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Są to skróty pochodzące z:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Możesz też wyświetlić poprzednie informacje za pomocą:

```bash
sudo spctl --list
```

Opcje **`--master-disable`** i **`--global-disable`** programu **`spctl`** całkowicie **wyłączą** te kontrole podpisów:

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Po całkowitym włączeniu pojawi się nowa opcja:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Można **sprawdzić, czy Gatekeeper zezwoli na uruchomienie aplikacji** za pomocą:

```bash
spctl --assess -v /Applications/App.app
```

W systemie macOS 14 i nowszych **`syspolicy_check`** to przydatne narzędzie wyższego poziomu do wstępnego sprawdzania pakietu aplikacji przed jego dystrybucją. Dostarcza bardziej użytecznych wskazówek diagnostycznych dotyczących zaufanego uruchamiania niż sam wynik polecenia `spctl`, choć Apple nadal zaleca przetestowanie rzeczywistego procesu pobierania, rozpakowywania i pierwszego uruchomienia, ponieważ sprawdza on również propagację kwarantanny.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Można dodać w Gatekeeperze nowe reguły zezwalające na uruchamianie określonych aplikacji za pomocą:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Jeśli chodzi o **rozszerzenia jądra**, folder `/var/db/SystemPolicyConfiguration` zawiera pliki z listami rozszerzeń kext, które można załadować. Ponadto `spctl` ma uprawnienie `com.apple.private.iokit.nvram-csr`, ponieważ może dodawać nowe wstępnie zatwierdzone rozszerzenia jądra, które należy również zapisać w pamięci NVRAM pod kluczem `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Zarządzanie Gatekeeperem w macOS 15 (Sequoia) i nowszych wersjach

- Od dawna dostępne obejście w Finderze za pomocą **Ctrl+Otwórz / kliknięcia prawym przyciskiem myszy → Otwórz** zostało usunięte; po pierwszym komunikacie o zablokowaniu użytkownicy muszą jawnie zezwolić na uruchomienie zablokowanej aplikacji w **Ustawienia systemowe → Prywatność i ochrona → Otwórz mimo to** .<sup>[[4]](#references)</sup>
- Polecenia `spctl --master-disable/--global-disable` nie są już akceptowane jako niezależne od użytkownika zmiany zasad. Operacje modyfikujące bazę reguł lub globalny stan oceny są przestarzałe, dlatego do oceny należy używać `spctl`, a egzekwowanie zasad konfigurować przez interfejs użytkownika lub MDM.

Od macOS 15 Sequoia użytkownicy końcowi nie mogą już zmieniać zasad Gatekeepera za pomocą `spctl`. Zarządzanie odbywa się za pośrednictwem Ustawień systemowych lub przez wdrożenie profilu konfiguracyjnego MDM z ładunkiem `com.apple.systempolicy.control`. Przykładowy fragment profilu zezwalającego na App Store i zidentyfikowanych deweloperów (ale nie na „Dowolne źródło”):

<details>
<summary>Profil MDM zezwalający na App Store i zidentyfikowanych deweloperów</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Pliki poddane kwarantannie

Podczas **pobierania** aplikacji lub pliku określone **aplikacje** w systemie macOS, takie jak przeglądarki internetowe czy programy pocztowe, **dołączają rozszerzony atrybut pliku**, powszechnie znany jako „**flaga kwarantanny**”, do pobranego pliku. Atrybut ten stanowi zabezpieczenie, które **oznacza plik** jako pochodzący z niezaufanego źródła (Internetu) i potencjalnie stwarzający zagrożenie. Jednak nie wszystkie aplikacje ustawiają ten atrybut; na przykład popularne klienty BitTorrent zwykle omijają ten proces.

**Obecność flagi kwarantanny informuje funkcję zabezpieczeń Gatekeeper w systemie macOS, gdy użytkownik próbuje uruchomić plik**.

Jeśli **flaga kwarantanny nie jest obecna** (jak w przypadku plików pobranych za pomocą niektórych klientów BitTorrent), **kontrole Gatekeepera mogą nie zostać przeprowadzone**. Dlatego użytkownicy powinni zachować ostrożność podczas otwierania plików pobranych z mniej bezpiecznych lub nieznanych źródeł.

> [!NOTE] > **Sprawdzanie** **poprawności** podpisów kodu jest procesem **wymagającym dużych zasobów** , który obejmuje generowanie kryptograficznych **skrótów** kodu i wszystkich jego dołączonych zasobów. Ponadto sprawdzenie ważności certyfikatu wymaga przeprowadzenia **kontroli online** na serwerach Apple, aby ustalić, czy certyfikat został unieważniony po wystawieniu. Z tych powodów pełne sprawdzanie podpisu kodu i poświadczenia notarialnego jest **niepraktyczne przy każdym uruchomieniu aplikacji**.
>
> Dlatego te kontrole są **przeprowadzane tylko podczas uruchamiania aplikacji z atrybutem kwarantanny.**

> [!WARNING]
> Ten atrybut musi zostać **ustawiony przez aplikację tworzącą/pobierającą** plik.
>
> Jednak pliki tworzone przez aplikacje działające w piaskownicy zawsze otrzymują ten atrybut. Aplikacje niedziałające w piaskownicy mogą ustawić go samodzielnie lub określić klucz [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) w pliku **Info.plist** , co spowoduje, że system ustawi rozszerzony atrybut `com.apple.quarantine` dla tworzonych plików,

Ponadto wszystkie pliki utworzone przez proces wywołujący **`qtn_proc_apply_to_self`** są poddawane kwarantannie. Interfejs API **`qtn_file_apply_to_path`** dodaje atrybut kwarantanny do wskazanej ścieżki pliku.

Można **sprawdzić jego stan i włączyć/wyłączyć** (wymagane uprawnienia administratora root) za pomocą:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Można także **sprawdzić, czy plik ma rozszerzony atrybut kwarantanny** za pomocą:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Sprawdź **wartość** **rozszerzonych** **atrybutów** i ustal, która aplikacja zapisała atrybut kwarantanny za pomocą:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

W rzeczywistości proces „może ustawiać flagi kwarantanny dla tworzonych przez siebie plików” (próbowałem już ustawić flagę USER_APPROVED w utworzonym pliku, ale nie dało się jej zastosować):

<details>

<summary>Kod źródłowy — ustawianie flag kwarantanny</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Aby **usunąć** ten atrybut:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Aby znaleźć wszystkie pliki poddane kwarantannie:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Informacje o kwarantannie są również przechowywane w centralnej bazie danych zarządzanej przez LaunchServices w **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , która umożliwia interfejsowi graficznemu pobieranie danych o pochodzeniu pliku. Ponadto aplikacje zainteresowane ukryciem pochodzenia pliku mogą nadpisać te informacje. Można to również zrobić za pomocą interfejsów API LaunchServices.

#### **libquarantine.dylib**

Ta biblioteka udostępnia kilka funkcji umożliwiających modyfikowanie pól atrybutów rozszerzonych.

Interfejsy API `qtn_file_*` obsługują zasady kwarantanny plików, a interfejsy API `qtn_proc_*` dotyczą procesów (plików utworzonych przez proces). Nieeksportowane funkcje `__qtn_syscall_quarantine*` stosują zasady, wywołując `mac_syscall` z argumentem "Quarantine" jako pierwszym, co wysyła żądania do `Quarantine.kext`.

#### **Quarantine.kext**

Rozszerzenie jądra jest dostępne tylko w**pamięci podręcznej jądra systemu**; można jednak _pobrać_ **Kernel Debug Kit z** [**https://developer.apple.com/**](https://developer.apple.com/), który zawiera wersję rozszerzenia z symbolami.

Ten Kext przechwytuje za pośrednictwem MACF kilka wywołań, aby wychwytywać wszystkie zdarzenia cyklu życia pliku: tworzenie, otwieranie, zmianę nazwy, tworzenie dowiązań twardych... a nawet `setxattr`, by uniemożliwić ustawienie rozszerzonego atrybutu `com.apple.quarantine`.

Korzysta też z kilku MIB-ów:

- `security.mac.qtn.sandbox_enforce`: Wymusza kwarantannę w ramach Sandbox
- `security.mac.qtn.user_approved_exec`: Procesy objęte kwarantanną mogą uruchamiać tylko zatwierdzone pliki

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Atrybut rozszerzony provenance (Ventura i nowsze wersje)

macOS 13 Ventura wprowadził osobny mechanizm provenance, który jest wypełniany przy pierwszym uruchomieniu aplikacji objętej kwarantanną.<sup>[[2]](#references)</sup> Tworzone są dwa artefakty:

- Atrybut rozszerzony `com.apple.provenance` w katalogu pakietu `.app` (wartość binarna o stałym rozmiarze, zawierająca klucz główny i flagi).
- Wiersz w tabeli `provenance_tracking` w bazie danych ExecPolicy pod adresem `/var/db/SystemPolicyConfiguration/ExecPolicy/`, przechowujący cdhash aplikacji i metadane.

Zastosowanie w praktyce:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect to wbudowana funkcja **chroniąca przed złośliwym oprogramowaniem** w systemie macOS. XProtect **sprawdza każdą aplikację przy pierwszym uruchomieniu lub po jej zmodyfikowaniu, porównując ją z bazą danych** znanego złośliwego oprogramowania i niebezpiecznych typów plików. Gdy pobierasz plik za pomocą niektórych aplikacji, takich jak Safari, Mail lub Wiadomości, XProtect automatycznie skanuje ten plik. Jeśli plik pasuje do znanego złośliwego oprogramowania z bazy danych, XProtect **uniemożliwi jego uruchomienie** i ostrzeże Cię o zagrożeniu.

Apple **regularnie aktualizuje** bazę danych XProtect, dodając definicje nowego złośliwego oprogramowania. Aktualizacje są automatycznie pobierane i instalowane na Macu. Dzięki temu XProtect jest zawsze aktualny i uwzględnia najnowsze znane zagrożenia.

Warto jednak pamiętać, że **XProtect nie jest w pełni funkcjonalnym programem antywirusowym**. Sprawdza tylko określoną listę znanych zagrożeń i nie skanuje plików przy dostępie, tak jak większość programów antywirusowych.

Informacje o najnowszej aktualizacji XProtect można uzyskać, uruchamiając:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect znajduje się w chronionej przez SIP lokalizacji **/Library/Apple/System/Library/CoreServices/XProtect.bundle** . W pakiecie można znaleźć informacje wykorzystywane przez XProtect:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Zezwala kodowi z tymi cdhashami na korzystanie ze starszych uprawnień.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: Lista wtyczek i rozszerzeń, których ładowanie jest zabronione na podstawie BundleID i TeamID, lub informacja o wymaganej minimalnej wersji.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Reguły Yara służące do wykrywania złośliwego oprogramowania.
- **`XProtect.bundle/Contents/Resources/gk.db`**: baza danych SQLite3 zawierająca skróty zablokowanych aplikacji i identyfikatory TeamID.

Zwróć uwagę, że w **`/Library/Apple/System/Library/CoreServices/XProtect.app`** znajduje się inna aplikacja związana z XProtect, która nie bierze udziału w procesie Gatekeepera.

> XProtect Remediator: We współczesnym systemie macOS Apple dostarcza skanery uruchamiane na żądanie (XProtect Remediator), które okresowo uruchamiają się za pośrednictwem launchd, aby wykrywać i usuwać rodziny złośliwego oprogramowania. Możesz obserwować te skanowania w ujednoliconych dziennikach:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Nie Gatekeeper

> [!CAUTION]
> Pamiętaj, że Gatekeeper **nie jest uruchamiany za każdym razem** , gdy uruchamiasz aplikację; jedynie _**AppleMobileFileIntegrity**_ (AMFI) będzie **weryfikować podpisy kodu wykonywalnego** , gdy uruchomisz aplikację, która została już uruchomiona i zweryfikowana przez Gatekeepera.

Dlatego wcześniej można było uruchomić aplikację, aby Gatekeeper zapisał ją w pamięci podręcznej, a następnie **zmodyfikować pliki aplikacji, które nie są plikami wykonywalnymi** (takie jak pliki Electron asar lub NIB) i, jeśli nie zastosowano innych zabezpieczeń, aplikacja była **uruchamiana** z **złośliwymi** dodatkami.

Jednak obecnie nie jest to możliwe, ponieważ macOS **uniemożliwia modyfikowanie plików** wewnątrz pakietów aplikacji. Jeśli więc spróbujesz ataku [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), przekonasz się, że nie można go już wykorzystać, ponieważ po uruchomieniu aplikacji, aby Gatekeeper zapisał ją w pamięci podręcznej, nie będzie można zmodyfikować pakietu. A jeśli na przykład zmienisz nazwę katalogu Contents na NotCon (jak wskazano w exploicie), a następnie uruchomisz główny plik binarny aplikacji, aby Gatekeeper zapisał ją w pamięci podręcznej, spowoduje to błąd i aplikacja nie zostanie uruchomiona.

Informacje o teście dylib-hijack dla pobranej aplikacji, który wymaga zachowania zewnętrznych ścieżek względnych, znajdziesz w sekcji [dowiązany plik wykonywalny i App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Obejścia Gatekeepera

Każdy sposób obejścia Gatekeepera (nakłonienie użytkownika do pobrania i uruchomienia czegoś, na co Gatekeeper powinien nie zezwolić) jest uznawany za lukę w systemie macOS. Oto niektóre CVE przypisane technikom, które w przeszłości pozwalały obejść Gatekeepera:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Zaobserwowano, że gdy do rozpakowywania używane jest narzędzie **Archive Utility** , pliki o **ścieżkach przekraczających 886 znaków** nie otrzymują rozszerzonego atrybutu com.apple.quarantine. Ta sytuacja nieumyślnie pozwala tym plikom **obejść** kontrole bezpieczeństwa Gatekeepera.<sup>[[5]](#references)</sup>

Więcej informacji zawiera [**oryginalny raport**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810).<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Gdy aplikacja jest tworzona za pomocą **Automatora**, informacje o tym, co ma zostać przez nią uruchomione, znajdują się w pliku `application.app/Contents/document.wflow`, a nie w pliku wykonywalnym. Plik wykonywalny to po prostu ogólny plik binarny Automatora o nazwie **Automator Application Stub**.

Dlatego można było sprawić, by `application.app/Contents/MacOS/Automator\ Application\ Stub` **wskazywał za pomocą dowiązania symbolicznego na inny plik Automator Application Stub w systemie** , a wtedy uruchamiał on zawartość `document.wflow` (twój skrypt) **bez uruchamiania Gatekeepera** , ponieważ właściwy plik wykonywalny nie ma atrybutu xattr kwarantanny.<sup>[[6]](#references)</sup>

Przykład oczekiwanej lokalizacji: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Więcej informacji zawiera [**oryginalny raport**](https://ronmasas.com/posts/bypass-macos-gatekeeper).<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

W tym obejściu utworzono plik zip, rozpoczynając kompresowanie aplikacji od `application.app/Contents` zamiast od `application.app`. W związku z tym **atrybut kwarantanny** został zastosowany do wszystkich **plików z `application.app/Contents`** , ale **nie do `application.app`**, którego sprawdzał Gatekeeper, więc obejście Gatekeepera było możliwe, ponieważ po uruchomieniu `application.app` **nie miał on atrybutu kwarantanny.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Więcej informacji znajdziesz w [**oryginalnym raporcie**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/).<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Mimo że komponenty są różne, wykorzystanie tej luki jest bardzo podobne do wykorzystania poprzedniej. W tym przypadku utworzymy archiwum Apple Archive z **`application.app/Contents`** , dzięki czemu **`application.app` nie otrzyma atrybutu kwarantanny** podczas rozpakowywania przez **Narzędzie archiwizujące**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Więcej informacji znajdziesz w [**oryginalnym raporcie**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/).<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

ACL **`writeextattr`** można wykorzystać, aby uniemożliwić komukolwiek zapisanie atrybutu w pliku:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Informacje o mechanizmie `com.apple.acl.text`/AppleDouble i pełnym odtworzeniu pliku pobocznego znajdziesz w [odtworzeniu obejścia kwarantanny AppleDouble ACL](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). Wariant z archiwum ZIP aplikacji omijający Gatekeepera wykorzystuje następującą sekwencję:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Więcej informacji znajdziesz w [**oryginalnym raporcie**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/).<sup>[[9]](#references)</sup>

Zwróć uwagę, że ten problem można było również wykorzystać za pomocą AppleArchives:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Odkryto, że **Google Chrome nie ustawiał atrybutu kwarantanny** pobieranym plikom z powodu pewnych wewnętrznych problemów systemu macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble zapisuje atrybuty pliku w osobnym pliku, którego nazwa zaczyna się od `._`; ułatwia to kopiowanie atrybutów plików **między komputerami Mac**. Jednak po rozpakowaniu pliku AppleDouble plik zaczynający się od `._` **nie otrzymywał atrybutu kwarantanny**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Możliwość utworzenia pliku, któremu nie zostanie ustawiony atrybut kwarantanny, umożliwiała **obejście Gatekeepera.** Sztuczka polegała na **utworzeniu aplikacji w pliku DMG** zgodnie z konwencją nazewnictwa AppleDouble (rozpoczynając nazwę od `._`) oraz utworzeniu **widocznego pliku będącego dowiązaniem symbolicznym do tego ukrytego** pliku bez atrybutu kwarantanny.\
Po **uruchomieniu pliku DMG** ominie on **Gatekeepera**, ponieważ nie ma atrybutu kwarantanny.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple naprawiło błąd logiki LaunchServices w macOS Sonoma 14.0, ulepszając kontrole. W publicznym komunikacie podano jedynie, że aplikacja mogła ominąć Gatekeepera, dlatego na podstawie samego wpisu CVE nie należy wnioskować o konkretnym formacie nośnika ani łańcuchu wykorzystania luki.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Obejście Gatekeepera w macOS 14.4 (wydanym w marcu 2024 r.), wynikające ze sposobu obsługi złośliwych archiwów ZIP przez `libarchive`, pozwalało aplikacjom uniknąć oceny. Zaktualizuj system do wersji 14.4 lub nowszej, w której Apple naprawiło ten problem.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Osadzony w pobranej aplikacji **przepływ pracy szybkiej czynności Automatora** mógł uruchomić się bez oceny Gatekeepera, ponieważ przepływy pracy traktowano jako dane, a pomocnik Automatora uruchamiał je poza standardową ścieżką monitowania o notaryzację. Spreparowany plik `.app` zawierający szybką czynność uruchamiającą skrypt powłoki (np. w `Contents/PlugIns/*.workflow/Contents/document.wflow`) mógł więc wykonać się natychmiast po uruchomieniu. Apple dodało dodatkowe okno dialogowe zgody i naprawiło ścieżkę oceny w systemach Ventura **13.7**, Sonoma **14.7** i Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Błędy propagacji kwarantanny na granicach rozpakowywania i kopiowania

Badanie z 2024 roku wykazało luki w propagacji w testowanych wersjach programów iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) i 7z Utility (DMG/ZIP/7Z); zaobserwowano również utratę atrybutu podczas kopiowania z hosta do maszyny wirtualnej za pomocą VMware Tools. Kilku dostawców ogłosiło później poprawki, dlatego potraktuj te nazwy jako wskazówki do **ponownego testowania konkretnych wersji**, a nie jako stałą listę podatnego oprogramowania. Ten sam problem z granicą zaufania dotyczy natywnych przepływów pracy Uniksa: `curl`/`scp` nie dodają kwarantanny, a narzędzia wiersza poleceń `tar`/`unzip` nie dziedziczą jej automatycznie z archiwum nośnego.<sup>[[15]](#references)</sup>

Podczas testów ofensywnych porównuj nośnik i końcową aplikację po **każdym** przejściu przez przeglądarkę, klienta poczty, archiwum, obraz dysku, synchronizację z chmurą, folder udostępniony czy kopiowanie maszyny wirtualnej. Jawne odrzucenie przez `spctl` nie naprawia braku xattr: bez kwarantanny normalna ścieżka Gatekeepera przy pierwszym otwarciu może w ogóle nie zażądać tej oceny.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (z tego [wystąpienia](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Utwórz katalog zawierający aplikację.
- Dodaj uchg do aplikacji.
- Skompresuj aplikację do pliku tar.gz.
- Wyślij plik tar.gz ofierze.
- Ofiara otwiera plik tar.gz i uruchamia aplikację.
- Gatekeeper nie sprawdza aplikacji.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Zapobieganie atrybutowi xattr kwarantanny

Jeśli w pakiecie „.app” nie zostanie dodany atrybut xattr kwarantanny, podczas uruchamiania **Gatekeeper nie zostanie wywołany**.

Zobacz [macOS FS Tricks](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks), gdzie opisano mechanizmy oparte na systemie plików, flagach, listach ACL i AppleDouble, które mogą zapobiegać dodawaniu atrybutów rozszerzonych lub je usuwać.





## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Bezpieczeństwo platform Apple: informacje o zawartości uaktualnień zabezpieczeń macOS Sonoma 14.4 (obejmuje CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Jak macOS śledzi teraz pochodzenie aplikacji](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: informacje o zawartości uaktualnień zabezpieczeń macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia usuwa obejście Gatekeepera za pomocą kliknięcia „Otwórz” z wciśniętym klawiszem Control](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: odkrycie CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990, obejście Gatekeepera w macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs wykrywa lukę w Safari umożliwiającą obejście Gatekeepera](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs wykrywa podatność Narzędzia archiwizacji macOS umożliwiającą obejście Gatekeepera (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Pięta achillesowa Gatekeepera: odkrycie podatności w macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: odkrycie sposobu na obejście Gatekeepera (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Wykrywanie i zgłaszanie exploita omijającego Gatekeepera z pomocą Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: omijanie mechanizmów bezpieczeństwa i prywatności macOS — od Gatekeepera po ochronę integralności systemu (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: informacje o zawartości związanej z bezpieczeństwem w macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Forum Apple Developer: testowanie produktu z notarialnym poświadczeniem](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: obejście Gatekeepera — odkrywanie słabych punktów mechanizmu bezpieczeństwa macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
