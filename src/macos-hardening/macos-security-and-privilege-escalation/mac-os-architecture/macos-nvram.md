# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM w macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

**NVRAM** (pamięć nieulotna o dostępie swobodnym) przechowuje stan oprogramowania układowego i wczesnego etapu rozruchu poza zwykłym systemem plików macOS. Wpływ na bezpieczeństwo zależy zarówno od zmiennej, jak i architektury rozruchu:

| Zmienna | Przeznaczenie / znaczenie dla bezpieczeństwa |
|---|---|
| `boot-args` | Argumenty przekazywane jądru. Argumenty diagnostyczne lub obniżające poziom bezpieczeństwa są filtrowane, chyba że zezwala na nie polityka rozruchu. |
| `csr-active-config` | Maska bitowa SIP na komputerach Mac z procesorem Intel. Na komputerach Mac z układem Apple silicon równoważna polityka jest zapisana w `LocalPolicy` dla danego woluminu i nie jest bezpośrednio uznawana za wiarygodną na podstawie tej zmiennej. |
| `efi-boot-device` / `efi-boot-device-data` | Cel rozruchu EFI na komputerach Mac z procesorem Intel. |
| `boot-volume` | Stan wyboru woluminu rozruchowego na komputerach Mac z układem Apple silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Przykłady zwykłych ustawień trwałych. |

Ważne jest rozróżnienie między **danymi przechowywanymi w NVRAM** a **polityką bezpieczeństwa zaakceptowaną przez łańcuch rozruchowy**. Na komputerach Mac z układem Apple silicon Secure Enclave podpisuje `LocalPolicy` dla grupy woluminów rozruchowych; nonce przechowywany w komponencie Secure Storage zapewnia ochronę przed ponownym odtworzeniem. W związku z tym zmiana właściwości NVRAM o podobnej nazwie sama w sobie nie zmienia zaakceptowanej polityki rozruchu.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Dostęp do NVRAM z przestrzeni użytkownika

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Odczyt i gromadzenie danych bazowych

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

Nie klasyfikuj każdej nieznanej zmiennej jako złośliwej. Sprzęt, recoveryOS, aktualizacje, usługa Znajdź i awarie rozruchu powodują powstawanie zmiennych zależnych od modelu i wersji. Porównaj zrzut z wcześniejszym stanem bazowym **tego samego komputera Mac**, a nieoczekiwane bloki binarne, zmiany wyboru rozruchu lub argumenty obniżające poziom bezpieczeństwa traktuj jako wskazówki, a nie dowód naruszenia.

### <span class="translation-source-anchor" id="writing-nvram"></span>Zapisywanie w NVRAM

Użytkownik root może tworzyć lub zmieniać wiele zwykłych zmiennych, ale zmienne chronione podlegają dodatkowym ograniczeniom zależnym od przestrzeni nazw zmiennej, SIP, reguł jądra dotyczących poszczególnych zmiennych oraz ograniczonych uprawnień Apple. Dlatego powodzenie polecenia `sudo` dla nieszkodliwego klucza niestandardowego **nie** dowodzi, że proces może modyfikować `boot-args`, SIP lub zmienne regionu systemowego.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Podczas testów unikaj polecenia `nvram -c`: zleca ono usunięcie wszystkich zmiennych, które można usunąć, i może zmienić działanie rozruchu lub trybu odzyskiwania. Niektóre zmienne są dostępne wyłącznie dla jądra, chronione uprawnieniami, ukryte podczas odczytu albo możliwe do usunięcia tylko przy zerowaniu NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Uprawnienia NVRAM i `CS_NVRAM_UNRESTRICTED`

W chwili wykonania XNU przypisuje uprawnienie `com.apple.rootless.restricted-nvram-variables.heritable` do flagi procesu **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Nie jest to równoważne zwykłemu sprawdzeniu efektywnego UID 0. Istnieją też węższe uprawnienia prywatne dotyczące określonych zmiennych lub operacji.

Sprawdź uprawnienia zamiast polegać na wierszu ogólnych flag wyświetlanym przez `codesign`:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Podczas audytu uprzywilejowanego pomocnika prześledź **rzeczywistą tożsamość klienta i ścieżkę żądania**. Błąd pomylonego zastępcy w usłudze z odpowiednimi uprawnieniami może być użyteczniejszy niż bezpośrednie wywołanie `nvram`, ale XNU może nadal ograniczać dostępne zmienne i operacje.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Stan SIP na procesorach Intel a `LocalPolicy` na Apple Silicon

### Intel: `csr-active-config`

Na procesorach Intel `csr-active-config` koduje wyjątki `CSR_ALLOW_*`. Często istotne pozycje bitów to:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Odczytaj obowiązujące ustawienie za pomocą `csrutil status`; surowy wynik `nvram` może zawierać bajty little-endian zakodowane procentowo. Zobacz [SIP w macOS](../macos-security-protections/macos-sip.md), aby poznać konsekwencje dla ochrony i jej obchodzenia.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: sprawdzanie zaakceptowanej polityki rozruchu

Na Apple Silicon pole `sip0` w podpisanym przez Secure Enclave obiekcie `LocalPolicy` przechowuje bity polityki SIP, które wcześniej znajdowały się w NVRAM. Pozostałe istotne pola polityki to `sip1` (zezwolenie na niepowodzenie weryfikacji skrótu roota SSV), `sip2` (nieblokowanie pamięci jądra za pomocą CTRR) oraz `sip3` (wyłączenie listy dozwolonych argumentów `boot-args` w iBoot). Te pola można modyfikować wyłącznie z sparowanego środowiska One True recoveryOS (1TR); włączenie `sip3` wymaga również obniżenia poziomu zabezpieczeń do Permissive Security.<sup>[[4]](#references)</sup>

Podczas inwentaryzacji używaj wyłącznie poleceń wyświetlających:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> Podczas audytu nie używaj opcji `bputil` zmieniających politykę. Zwykłe przejęcie systemu macOS nie powinno umożliwiać cichego włączenia powyższych pól: ścieżka obniżenia poziomu zabezpieczeń celowo wymaga fizycznego uruchomienia sparowanego środowiska 1TR i uwierzytelnienia właściciela.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Konsekwencje dla bezpieczeństwa

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` jako narzędzie wzmacniające skutki przejęcia

Argumenty takie jak opcje debugowania jądra, `kcsuffix=development` czy `amfi_get_out_of_my_way=1` mogą osłabić późniejsze etapy rozruchu, ale tylko wtedy, gdy platforma je akceptuje. Na Apple Silicon przy Full lub Reduced Security iBoot filtruje argumenty osłabiające zabezpieczenia; argumenty bez ograniczeń wymagają opisanego wyżej obniżenia poziomu zabezpieczeń polityki `sip3`. Na procesorach Intel ograniczenie NVRAM przez SIP podobnie nie pozwala zakładać, że dostęp do powłoki roota oznacza automatyczną kontrolę nad `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Zobacz [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) i [debugowanie jądra](macos-kernel-extensions.md) — nie zakładaj, że historyczny argument działa tak samo w każdej wersji macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Wykonywanie `rc.trampoline` z użyciem danych NVRAM

Niedawne badania udokumentowały konkretny mechanizm korzystający z danych NVRAM: binarny plik platformy Apple `/System/Library/CoreServices/rc.trampoline`. Gdy launchd wykryje argument rozruchowy `rc.trampoline=1`, to zadanie rozruchowe odczytuje właściwość `apple-trusted-trampoline` z `IODeviceTree:/options`, zapisuje ją do tymczasowego pliku wykonywalnego, uruchamia go w stanie wstrzymania, sprawdza jego stan podpisu kodu, usuwa jego nazwę z systemu plików, a następnie wznawia jego działanie. Zadanie rozruchowe blokuje launchd do czasu zakończenia działania procesu potomnego.<sup>[[5]](#references)</sup>

Jest to **mechanizm utrwalania dostępu po obniżeniu poziomu zabezpieczeń, a nie obejście SIP**. Wykazana ścieżka wymagała wyłączenia SIP, aby zadanie rozruchowe zostało uruchomione i można było ustawić `boot-args`. W badaniach zaobserwowano również przybliżony limit rozmiaru wartości wynoszący 390 KB. Jego wartość polega na tym, że wykonywalne bajty mogą znajdować się poza zwykłym systemem plików i zostać zmaterializowane podczas rozruchu, gdy atakujący zdążył już uzyskać wymagane obniżenie poziomu zabezpieczeń.<sup>[[5]](#references)</sup>

Szukaj obu wymaganych artefaktów oraz zdarzenia launchd:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Dowolne niestandardowe zmienne NVRAM służą wyłącznie do **przechowywania danych**: same niczego nie wykonują, chyba że wykorzysta je oprogramowanie układowe, komponent rozruchowy Apple lub odrębny mechanizm utrwalania. To rozróżnienie pozwala uniknąć przedstawiania znacznika takiego jak `nvram attacker-config=...` jako wykonywania kodu przez oprogramowanie układowe.

## <span class="translation-source-anchor" id="enumeration-script"></span>Skrypt enumeracyjny

<details>
<summary>Audyt NVRAM i zasad rozruchu na układach Apple silicon</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Przewodnik bezpieczeństwa platformy Apple — proces rozruchu](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Aktualizacje zabezpieczeń Apple — CVE związane z NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — bezpieczeństwo Apple T2](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Bezpieczeństwo platformy Apple — zawartość pliku LocalPolicy dla komputera Mac z układem Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Poza dobrymi, starymi LaunchAgents — utrwalanie w NVRAM za pomocą apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
