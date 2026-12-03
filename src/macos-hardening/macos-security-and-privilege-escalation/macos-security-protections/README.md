# <span class="translation-source-anchor" id="macos-security-protections"></span>Zabezpieczenia macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper zwykle odnosi się do połączenia **Kwarantanny + Gatekeepera + XProtect**, czyli 3 modułów zabezpieczeń macOS, które mają **uniemożliwiać użytkownikom uruchamianie potencjalnie złośliwego oprogramowania pobranego**.

Więcej informacji:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Ograniczenia procesów

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP — ochrona integralności systemu


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Piaskownica

Piaskownica macOS **ogranicza aplikacje** działające w piaskownicy do **dozwolonych działań określonych w profilu piaskownicy** , z którym działa aplikacja. Pomaga to zagwarantować, że **aplikacja będzie uzyskiwać dostęp wyłącznie do oczekiwanych zasobów**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC — **przejrzystość, zgoda i kontrola**

**TCC (przejrzystość, zgoda i kontrola)** to struktura zabezpieczeń. Jej zadaniem jest **zarządzanie uprawnieniami** aplikacji, w szczególności regulowanie ich dostępu do funkcji wrażliwych. Dotyczy to takich elementów jak **usługi lokalizacyjne, kontakty, zdjęcia, mikrofon, aparat, dostępność i pełny dostęp do dysku**. TCC gwarantuje, że aplikacje mogą korzystać z tych funkcji dopiero po uzyskaniu wyraźnej zgody użytkownika, zwiększając tym samym prywatność i kontrolę nad danymi osobowymi.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Ograniczenia uruchamiania/środowiska i zaufana pamięć podręczna

Ograniczenia uruchamiania w macOS to funkcja zabezpieczeń służąca do **regulowania inicjowania procesów** poprzez określenie, **kto może uruchomić** proces, **w jaki sposób** i **z jakiego miejsca**. Wprowadzone w macOS Ventura, przypisują pliki binarne systemu do kategorii ograniczeń w ramach **zaufanej pamięci podręcznej**. Każdy wykonywalny plik binarny ma określone **reguły** dotyczące jego **uruchamiania**, w tym ograniczenia **własne**, **nadrzędne** i **odpowiedzialne** . Rozszerzone na aplikacje innych firm jako ograniczenia **środowiska** w macOS Sonoma, funkcje te pomagają ograniczać potencjalne wykorzystanie luk w systemie, regulując warunki uruchamiania procesów.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT — narzędzie do usuwania złośliwego oprogramowania

Narzędzie do usuwania złośliwego oprogramowania (MRT) to kolejny element infrastruktury bezpieczeństwa macOS. Jak wskazuje nazwa, główną funkcją MRT jest **usuwanie znanego złośliwego oprogramowania z zainfekowanych systemów**.

Gdy złośliwe oprogramowanie zostanie wykryte na komputerze Mac (przez XProtect lub w inny sposób), MRT może automatycznie **usunąć złośliwe oprogramowanie**. MRT działa po cichu w tle i zazwyczaj uruchamia się po aktualizacji systemu lub pobraniu nowej definicji złośliwego oprogramowania (wygląda na to, że reguły wykrywania złośliwego oprogramowania przez MRT znajdują się wewnątrz pliku binarnego).

Chociaż XProtect i MRT są częścią zabezpieczeń macOS, pełnią różne funkcje:

- **XProtect** to narzędzie prewencyjne. **Sprawdza pliki podczas ich pobierania** (za pośrednictwem niektórych aplikacji), a jeśli wykryje znane rodzaje złośliwego oprogramowania, **uniemożliwia otwarcie pliku**, zapobiegając w ten sposób zainfekowaniu systemu.
- **MRT** jest natomiast **narzędziem reaktywnym**. Działa po wykryciu złośliwego oprogramowania w systemie, aby usunąć szkodliwe oprogramowanie i oczyścić system.

Aplikacja MRT znajduje się w **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Zarządzanie zadaniami w tle

**macOS** **powiadamia** teraz za każdym razem, gdy narzędzie używa dobrze znanej **metody utrwalania wykonywania kodu** (takiej jak elementy logowania, demony...), dzięki czemu użytkownik lepiej wie, **które oprogramowanie utrzymuje się w systemie**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Działa to za pośrednictwem **demona** znajdującego się w `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` oraz **agenta** w `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

**`backgroundtaskmanagementd`** wykrywa instalację w folderze używanym do utrwalania działania, **otrzymując zdarzenia FSEvents** i tworząc dla nich **procedury obsługi** .<sup>[[1]](#references)</sup>

Ponadto istnieje plik plist zawierający **powszechnie znane aplikacje** , które często utrzymują się w systemie i są zarządzane przez Apple. Znajduje się on w: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Rozpoznanie

Można **wyliczyć wszystkie** skonfigurowane elementy działające w tle za pomocą narzędzia CLI firmy Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Te informacje można również wyświetlić za pomocą [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Informacje te są przechowywane w **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** , a Terminal wymaga pełnego dostępu do dysku (FDA).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Manipulowanie BTM

Po wykryciu nowego mechanizmu utrwalania generowane jest zdarzenie typu **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Zatem każdy sposób na **zablokowanie** wysłania tego **zdarzenia** lub **powstrzymanie agenta przed powiadomieniem** użytkownika pomoże atakującemu _**ominąć**_ BTM.<sup>[[1]](#references)</sup>

- **Resetowanie bazy danych**: uruchomienie następującego polecenia resetuje bazę danych (która powinna zostać odtworzona od zera). Jednak po wykonaniu tej czynności **nie pojawiają się nowe alerty o mechanizmach utrwalania, dopóki system nie zostanie ponownie uruchomiony**.<sup>[[1]](#references)</sup>
  - Wymagane są uprawnienia **administratora (root)** .

```bash
# Reset the database
sfltool resettbtm
```

- **Zatrzymanie agenta**: można wysłać agentowi sygnał zatrzymania, aby **nie powiadamiał użytkownika** o nowych wykryciach.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Błąd**: jeśli **proces, który utworzył mechanizm utrwalania, natychmiast potem się zakończy**, demon próbuje **pobrać informacje** na jego temat, ale **mu się to nie udaje**, i **nie może wysłać zdarzenia** informującego o utrwalaniu nowego elementu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [OBTS v6.0: „Rozwikłanie (i obejście) zarządzania zadaniami w tle w macOS” – Patrick Wardle i Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Nowe narzędzie dla deweloperów: „DumpBTM” – Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Zarządzanie elementami logowania i zadaniami w tle na Macu – wdrażanie platform Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
