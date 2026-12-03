# <span class="translation-source-anchor" id="macos-kernel-vulnerabilities"></span>Luki w zabezpieczeniach jądra macOS

{{#include ../../../banners/hacktricks-training.md}}

Najnowsze ataki na jądro macOS polegają w mniejszym stopniu na „załadowaniu trywialnego, niepodpisanego kextu i uzyskaniu uprawnień ring-0”, a w większym na nadużywaniu **parserów Mach/MIG**, **klientów użytkownika IOKit**, **wyścigów dotyczących wyłącznie danych wewnątrz XNU** oraz **specjalnie uprzywilejowanych demonów** , które wciąż mogą ponownie otworzyć powierzchnię ataku jądra. Aby poznać konkretne interfejsy pod kątem inżynierii wstecznej, sprawdź też strony o [**IOKit**](macos-iokit.md) oraz [**rozszerzeniach jądra / wyodrębnianiu kernelcache**](macos-kernel-extensions.md).

## <span class="translation-source-anchor" id="attack-surfaces-that-still-matter"></span>Nadal istotne powierzchnie ataku

- **Procedury obsługi Mach/MIG** w demonach systemowych i usługach komunikujących się z jądrem: nieprawidłowe deskryptory, dane poza pasmem (OOL) i zależne od stanu sekwencje wielu komunikatów.
- **Klienci użytkownika IOKit**: parsowanie zależne od selektora, metody wymagające określonych uprawnień oraz biblioteki opakowujące i demony, które ukrywają rzeczywisty graf wywołań.
- **Primitives dotyczące wyłącznie danych w XNU**: wyścigi dotyczące poświadczeń, wskaźników chronionych przez SMR, stref tylko do odczytu i innych obszarów, w których uszkodzenie zmienia zasady działania bez wcześniejszego przejęcia kontroli nad RIP/PC.
- **Jądro firm trzecich / pomocniczy kod jądra**: starsze kexty są rzadsze, ale floty urządzeń firmowych, systemy Apple Silicon z obniżonym poziomem zabezpieczeń oraz pakiety dostawców `.fs` i pakiety pomocnicze nadal tworzą wartościowe ścieżki prowadzące do jądra.

## <span class="translation-source-anchor" id="pwning-ota"></span>[Przejęcie OTA](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)

W [**tym raporcie**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) połączono kilka błędów w łańcuchu OTA/aktualizacji, aby doprowadzić do przejęcia jądra przez nadużycie procesu aktualizacji oprogramowania i możliwości związanych z mechanizmem rootless.<sup>[[3]](#references)</sup>

[**PoC**](https://github.com/jhftss/POC/tree/main/CVE-2022-46722).

---

## <span class="translation-source-anchor" id="2024-in-the-wild-kernel-protection-bypass-chain-cve-2024-23225--cve-2024-23296"></span>2024: Łańcuch obejścia zabezpieczeń jądra wykorzystany w rzeczywistych atakach (CVE-2024-23225 i CVE-2024-23296)

W [**marcowych wydaniach zabezpieczeń macOS z 2024 r.**](https://support.apple.com/en-us/120895) firma Apple naprawiła dwa błędy, które były **aktywnie wykorzystywane**:<sup>[[6]](#references)</sup>

- **CVE-2024-23225 – jądro**: błąd związany z uszkodzeniem pamięci, który umożliwiał atakującemu mającemu dowolny odczyt/zapis jądra obejście zabezpieczeń pamięci jądra.
- **CVE-2024-23296 – RTKit**: drugi błąd związany z uszkodzeniem pamięci, o takim samym publicznie opisanym wpływie.

Publicznie dostępnych informacji o przyczynach źródłowych wciąż jest niewiele, ale te dwa błędy przypominają, że współczesne łańcuchy exploitów Apple często wymagają **czegoś więcej niż „po prostu” odczytu/zapisu jądra**: działania po wykorzystaniu luki, wymierzone w zabezpieczenia pamięci, kod powiązany ze współprocesorem lub wtórne granice zaufania, często pozwalają dopracować cały łańcuch.

Szybka ocena poprawek:

```bash
sw_vers
uname -v
softwareupdate --history | tail -n 20
```

---

## <span class="translation-source-anchor" id="2025-smr--read-only-credential-race-cve-2025-24118"></span>2025: Wyścig SMR i poświadczeń tylko do odczytu (CVE-2025-24118)

[**Opis przypadku TRAVERTINE**](https://jprx.io/cve-2025-24118/) Josepha Ravichandrana to bardzo dobry przykład analizy współczesnego XNU, ponieważ **nie** dotyczy klasycznego przepełnienia bufora:<sup>[[1]](#references)</sup>

- `proc_ro.p_ucred` to **wskaźnik chroniony przez SMR** , przechowywany w obiekcie `proc_ro` tylko do **odczytu** .
- Zapisujący muszą aktualizować ten wskaźnik **atomowo**.
- `kauth_cred_proc_update()` używało `zalloc_ro_mut(...)` do modyfikacji `p_ucred`; na x86_64 ta ścieżka ostatecznie wywołuje `memcpy` / `rep movsb`, więc współbieżny odczyt może zobaczyć **rozerwany wskaźnik**.
- Błąd prowadzi do **eskalacji uprawnień dotyczącej wyłącznie danych**: jeśli uszkodzony wskaźnik poświadczeń wskazuje inny prawidłowy obiekt poświadczeń, bieżący wątek może odziedziczyć bardziej uprzywilejowany stan bez wcześniejszego przejęcia oczywistej kontroli nad przepływem wykonania.

Minimalny wzorzec wyzwalający:

```c
// writer thread: force frequent credential swaps
while (1) {
    setgid(real_gid);
    setgid(saved_or_effective_gid);
}

// reader thread: repeatedly dereference current credentials
while (1) {
    (void)getgid();
}
```

Przydatna heurystyka audytu: gdy ścieżka jądra łączy **czytelników SMR**, **modyfikowanie stref tylko do odczytu** oraz **metadane poświadczeń lub zadań**, sprawdź, czy aktualizacje korzystają z atomowych wariantów `zalloc_ro_mut_*`, a nie z funkcji pomocniczych opartych na kopiowaniu.

---

## <span class="translation-source-anchor" id="2024-2025-sip-bypass-that-re-opens-kernel-loading-paths-cve-2024-44243"></span>2024–2025: obejście SIP ponownie otwierające ścieżki ładowania jądra (CVE-2024-44243)

Microsoft pokazał, że `storagekitd` można wykorzystać do **obejścia SIP** , a następnie ponownie uaktywnić kod jądra firm trzecich na komputerach, które w innym razie wyglądałyby na urządzenia „po erze kextów”. Kluczowa idea jest następująca:<sup>[[2]](#references)</sup>

1. Upuść lub nadpisz złośliwy pakiet `.fs` w katalogu `/Library/Filesystems`.
2. Uruchom `storagekitd` za pośrednictwem Narzędzia dyskowego lub polecenia `diskutil`.
3. Pozwól demonowi z odpowiednimi uprawnieniami uruchomić pliki wykonywalne z pakietu **bez prawidłowego odebrania uprawnień / sprawdzenia ścieżki**.
4. Wykorzystaj uzyskane obejście SIP do zmiany chronionego stanu systemu plików i — jak pokazano w demonstracji Microsoftu — zastąp listę wykluczeń rozszerzeń jądra.

Dla badaczy jądra ważny wniosek jest taki, że **powierzchnię ataku jądra można przywrócić z poziomu demonów zarządzających działających w przestrzeni użytkownika**, nawet gdy bezpośrednie ładowanie kextów firm trzecich jest mocno ograniczone.

Przydatne wskazówki do wstępnej analizy:

```bash
ls -la /Library/Filesystems
find /Library/Filesystems -maxdepth 3 -type f \( -name 'mount_*' -o -name 'fsck_*' -o -name 'newfs_*' \) 2>/dev/null
log stream --style syslog --predicate 'process == "storagekitd" || process == "diskarbitrationd"'
kmutil showloaded --collection aux
```

---

## <span class="translation-source-anchor" id="fuzzing--research-workflow"></span>Przepływ pracy związany z fuzzingiem i badaniami

Jeśli aktywnie szukasz tego rodzaju błędów, najnowsze publicznie dostępne prace wskazują ten sam kierunek:

- [**KextFuzz**](https://www.usenix.org/conference/usenixsecurity23/presentation/yin) to nadal jedno z najlepszych źródeł dla badań nad jądrem z ery Apple Silicon. Wykorzystuje **statyczne przepisywanie plików binarnych** w celu odzyskania pokrycia, podczas testów wyłącza ścieżki **wymagające określonych uprawnień** i wywnioskowuje strukturę interfejsów na podstawie opakowań w przestrzeni użytkownika.<sup>[[4]](#references)</sup>
- Artykuł Project Zero [**Prosty fuzzing rozszerzeń jądra macOS w przestrzeni użytkownika za pomocą IDA i TinyInst**](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html) przedstawia bardzo praktyczny sposób pracy **przenoszenia kexta / filesetu do przestrzeni użytkownika** , dzięki czemu kod intensywnie parsujący dane można testować fuzzingiem znacznie szybciej, a dopiero później odtwarzać problem na urządzeniu.<sup>[[5]](#references)</sup>
- W przypadku celów intensywnie wykorzystujących Mach twórz harnessy oparte na **rzeczywistych układach komunikatów i maszynach stanów obsługujących wiele wywołań**, a nie tylko na pojedynczych blokach selektorów. Najnowsze badania nad CoreAudio/Mach prowadzone przez Project Zero oraz wystąpienia konferencyjne, takie jak **Fuzzing z prędkością Mach** , pokazują, dlaczego sekwencje komunikatów uwzględniające stan wciąż przynoszą efekty.

Przydatne, często używane polecenia lokalne:

```bash
# Loaded auxiliary / 3rd party kernel code
kmutil showloaded --collection aux

# Fileset entries in the boot kernel collection
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Diffable version info before matching a KDK / symbols pack
sw_vers
uname -a
```

## <span class="translation-source-anchor" id="quick-enumeration-cheatsheet"></span>Ściągawka do szybkiej enumeracji

```bash
uname -a                          # Kernel build
sw_vers                           # ProductVersion / BuildVersion
kmutil showloaded                 # List loaded kernel extensions
kmutil showloaded --collection aux  # Auxiliary / 3rd party collections
kextstat 2>/dev/null | grep -v com.apple
csrutil status                    # Check SIP state
spctl --status                    # Confirm Gatekeeper state
```

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Joseph Ravichandran — TRAVERTINE: CVE-2025-24118](https://jprx.io/cve-2025-24118/)
- [2] [Blog Microsoft Security — analiza CVE-2024-44243, obejścia ochrony integralności systemu macOS za pośrednictwem rozszerzeń jądra](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Mickey Jin — Koszmar aktualizacji OTA firmy Apple: obejście weryfikacji podpisu i przejęcie jądra](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [4] [Tingting Yin i in. — KextFuzz: fuzzing rozszerzeń jądra macOS na Apple Silicon przez wykorzystanie mechanizmów ochronnych (USENIX Security ’23)](https://www.usenix.org/conference/usenixsecurity23/presentation/yin)
- [5] [Ivan Fratric (Project Zero) — Prosty fuzzing rozszerzeń jądra macOS w przestrzeni użytkownika za pomocą IDA i TinyInst](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)
- [6] [Informacje o zawartości zabezpieczeń systemu macOS Sonoma 14.4 — Wsparcie Apple](https://support.apple.com/en-us/120895)

{{#include ../../../banners/hacktricks-training.md}}
