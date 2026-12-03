# <span class="translation-source-anchor" id="macos---amfi---applemobilefileintegrity"></span>macOS — AMFI — AppleMobileFileIntegrity

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="applemobilefileintegritykext-and-amfid"></span>AppleMobileFileIntegrity.kext i amfid

Koncentruje się na egzekwowaniu integralności kodu uruchomionego w systemie, zapewniając logikę stojącą za weryfikacją podpisów kodu w XNU. Potrafi także sprawdzać uprawnienia i obsługiwać inne wrażliwe zadania, takie jak zezwalanie na debugowanie czy uzyskiwanie portów zadań.

Ponadto w przypadku niektórych operacji kext woli kontaktować się z działającym w przestrzeni użytkownika demonem `/usr/libexec/amfid`. Ta relacja zaufania była wykorzystywana w kilku jailbreakach.

W nowszych wersjach macOS AMFI nie jest już wygodnie dostępne jako samodzielny kext na dysku, dlatego analiza wsteczna zwykle wymaga pracy z **kernelcache** lub **KDK** , zamiast przeglądania `/System/Library/Extensions`.

AMFI korzysta z zasad **MACF** i rejestruje swoje haki zaraz po uruchomieniu. Ponadto uniemożliwienie jego załadowania lub wyładowanie go może wywołać panikę jądra. Istnieją jednak argumenty rozruchowe, które pozwalają osłabić działanie AMFI:

- `amfi_unrestricted_task_for_pid`: Zezwala na task_for_pid bez wymaganych uprawnień
- `amfi_allow_any_signature`: Zezwala na dowolny podpis kodu
- `cs_enforcement_disable`: Argument obejmujący cały system, używany do wyłączenia egzekwowania podpisywania kodu
- `amfi_prevent_old_entitled_platform_binaries`: Unieważnia uprawnienia plików binarnych platformy
- `amfi_get_out_of_my_way`: Całkowicie wyłącza amfi

Oto niektóre zasady MACF, które rejestruje:<sup>[[1]](#references)</sup>

- **`cred_check_label_update_execve:`** Aktualizacja etykiety zostanie wykonana i zwróci wartość 1
- **`cred_label_associate`**: Aktualizuje gniazdo etykiety mac AMFI etykietą
- **`cred_label_destroy`**: Usuwa gniazdo etykiety mac AMFI
- **`cred_label_init`**: Wpisuje 0 do gniazda etykiety mac AMFI
- **`cred_label_update_execve`:** Sprawdza uprawnienia procesu, aby ustalić, czy należy zezwolić mu na modyfikowanie etykiet.
- **`file_check_mmap`:** Sprawdza, czy mmap pobiera pamięć i ustawia ją jako wykonywalną. W takim przypadku sprawdza, czy wymagana jest walidacja biblioteki, a jeśli tak, wywołuje funkcję walidacji biblioteki.
- **`file_check_library_validation`**: Wywołuje funkcję walidacji biblioteki, która sprawdza między innymi, czy plik binarny platformy ładuje inny plik binarny platformy albo czy proces i nowo załadowany plik mają ten sam TeamID. Niektóre uprawnienia pozwalają także załadować dowolną bibliotekę.
- **`policy_initbsd`**: Konfiguruje zaufane klucze NVRAM
- **`policy_syscall`**: Sprawdza zasady DYLD, na przykład czy plik binarny ma nieograniczone segmenty i czy należy zezwolić na zmienne środowiskowe... Jest także wywoływana przy uruchamianiu procesu za pośrednictwem `amfi_check_dyld_policy_self()`.
- **`proc_check_inherit_ipc_ports`**: Sprawdza, czy po wykonaniu przez proces nowego pliku binarnego inne procesy mające prawa SEND do portu zadania tego procesu powinny je zachować. Dozwolone są pliki binarne platformy, uprawnienie `get-task-allow` zezwala na dostęp, uprawnienia `task_for_pid-allow` są dozwolone, a także pliki binarne z tym samym TeamID.
- **`proc_check_expose_task`**: egzekwuje uprawnienia
- **`amfi_exc_action_check_exception_send`**: Komunikat o wyjątku jest wysyłany do debuggera
- **`amfi_exc_action_label_associate & amfi_exc_action_label_copy/populate & amfi_exc_action_label_destroy & amfi_exc_action_label_init & amfi_exc_action_label_update`**: Etykieta cyklu życia podczas obsługi wyjątków (debugowanie)
- **`proc_check_get_task`**: Sprawdza uprawnienia, takie jak `get-task-allow`, które pozwala innym procesom uzyskać port zadania, oraz `task_for_pid-allow`, które pozwala procesowi uzyskać porty zadań innych procesów. Jeśli żadne z nich nie występuje, wywołuje `amfid permitunrestricteddebugging`, aby sprawdzić, czy jest to dozwolone.
- **`proc_check_mprotect`**: Odmawia, jeśli `mprotect` zostanie wywołane z flagą `VM_PROT_TRUSTED`, która wskazuje, że region należy traktować tak, jakby miał prawidłowy podpis kodu.
- **`vnode_check_exec`**: Jest wywoływane podczas ładowania plików wykonywalnych do pamięci i ustawia `cs_hard | cs_kill`, co spowoduje zakończenie procesu, jeśli którakolwiek ze stron stanie się nieprawidłowa<sup>[[2]](#references)</sup>
- **`vnode_check_getextattr`**: macOS: Sprawdza `com.apple.root.installed` i `isVnodeQuarantined()`
- **`vnode_check_setextattr`**: Podobnie jak get, a także uprawnienia com.apple.private.allow-bless i internal-installer-equivalent
- **`vnode_check_signature`**: Kod, który wywołuje XNU, aby sprawdzić podpis kodu przy użyciu uprawnień, pamięci podręcznej zaufania i `amfid`<sup>[[3]](#references)</sup>
- **`proc_check_run_cs_invalid`**: Przechwytuje wywołania `ptrace()` (`PT_ATTACH` i `PT_TRACE_ME`). Sprawdza, czy występuje którekolwiek z uprawnień `get-task-allow`, `run-invalid-allow` i `run-unsigned-code`; jeśli nie, sprawdza, czy debugowanie jest dozwolone.
- **`proc_check_map_anon`**: Jeśli mmap zostanie wywołane z flagą **`MAP_JIT`** , AMFI sprawdzi uprawnienie `dynamic-codesigning`.

`AMFI.kext` udostępnia również API innym rozszerzeniom jądra, a jego zależności można sprawdzić za pomocą:

```bash
kextstat | grep " 19 " | cut -c2-5,50- | cut -d '(' -f1
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
   8   com.apple.kec.corecrypto
  19   com.apple.driver.AppleMobileFileIntegrity
  22   com.apple.security.sandbox
  24   com.apple.AppleSystemPolicy
  67   com.apple.iokit.IOUSBHostFamily
  70   com.apple.driver.AppleUSBTDM
  71   com.apple.driver.AppleSEPKeyStore
  74   com.apple.iokit.EndpointSecurity
  81   com.apple.iokit.IOUserEthernet
 101   com.apple.iokit.IO80211Family
 102   com.apple.driver.AppleBCMWLANCore
 118   com.apple.driver.AppleEmbeddedUSBHost
 134   com.apple.iokit.IOGPUFamily
 135   com.apple.AGXG13X
 137   com.apple.iokit.IOMobileGraphicsFamily
 138   com.apple.iokit.IOMobileGraphicsFamily-DCP
 162   com.apple.iokit.IONVMeFamily
```

## amfid

To demon działający w trybie użytkownika, którego `AMFI.kext` używa do sprawdzania podpisów kodu w trybie użytkownika.\
Aby `AMFI.kext` mógł komunikować się z demonem, używa komunikatów Mach przesyłanych przez port `HOST_AMFID_PORT`, czyli port specjalny `18`.

Warto zauważyć, że w macOS procesy roota nie mogą już przejmować portów specjalnych, ponieważ są one chronione przez `SIP` i dostęp do nich ma tylko launchd. W iOS sprawdza się, czy proces wysyłający odpowiedź ma zahardkodowany CDHash programu `amfid`.

Można sprawdzić, kiedy `amfid` otrzymuje żądanie sprawdzenia pliku binarnego i jaka jest jego odpowiedź, debugując go i ustawiając punkt przerwania w `mach_msg`.

Po odebraniu komunikatu przez port specjalny **MIG** służy do przekazania każdego wywołania do odpowiedniej funkcji. Główne funkcje zostały zrekonstruowane i objaśnione w książce.

### <span class="translation-source-anchor" id="dyld-policy-and-library-validation"></span>Zasady DYLD i weryfikacja bibliotek

Nowsze wersje `dyld` wywołują `amfi_check_dyld_policy_self()` bardzo wcześnie, z poziomu `configureProcessRestrictions()`, aby zapytać AMFI, czy proces może używać zmiennych ścieżek `DYLD_*`, mechanizmu interpozycji, ścieżek zapasowych i zmiennych osadzonych oraz tolerować nieudane wstrzyknięcie biblioteki. Dlatego podczas analizy powierzchni wstrzykiwania nie wystarczy sprawdzić wyłącznie poleceń ładowania Mach-O: trzeba też przeanalizować uprawnienia i flagi środowiska wykonawczego, które AMFI przekształci w zasady `dyld`.

Praktyczny schemat analizy wygląda następująco:

```bash
BIN=/path/to/app/Contents/MacOS/binary

# Interesting AMFI-related entitlements
codesign -d --entitlements :- "$BIN" 2>&1 | \
  egrep "disable-library-validation|clear-library-validation|allow-dyld-environment-variables|allow-jit|allow-unsigned-executable-memory|disable-executable-page-protection|get-task-allow"

# Runtime flags / TeamID / hardened-runtime metadata
codesign -dvvv "$BIN" 2>&1 | egrep "TeamIdentifier=|Runtime Version|flags="
```

We współczesnym macOS wiele plików binarnych Apple nie zawiera już bezpośrednio `com.apple.security.cs.disable-library-validation`, lecz jest dostarczanych z `com.apple.private.security.clear-library-validation`. W takim przypadku weryfikacja bibliotek nie jest wyłączana w chwili `execve`: proces musi wywołać na sobie `csops(..., CS_OPS_CLEAR_LV, ...)`, a XNU zezwala na tę operację wobec wywołującego procesu tylko wtedy, gdy obecne jest odpowiednie uprawnienie. Z punktu widzenia atakującego ma to znaczenie, ponieważ cel może stać się podatny na wstrzyknięcie dopiero **po** przejściu do ścieżki kodu, która jawnie wyłącza LV (na przykład tuż przed załadowaniem opcjonalnych wtyczek).<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="provisioning-profiles"></span>Profile provisioningowe

Profil provisioningowy może służyć do podpisywania kodu. Istnieją profile **deweloperskie** , których można używać do podpisywania kodu i testowania go, oraz profile **przedsiębiorstw** , których można używać na wszystkich urządzeniach.

Po przesłaniu aplikacji do Apple Store, jeśli zostanie zatwierdzona, Apple ją podpisuje i profil provisioningowy nie jest już potrzebny.

Profil zazwyczaj ma rozszerzenie `.mobileprovision` lub `.provisionprofile` i można go zrzucić za pomocą:

```bash
openssl asn1parse -inform der -in /path/to/profile

# Or

security cms -D -i /path/to/profile
```

Choć czasami określa się je jako certyfikaty, profile provisioningowe zawierają więcej niż certyfikat:

- **AppIDName:** Identyfikator aplikacji
- **AppleInternalProfile**: Oznacza, że jest to wewnętrzny profil Apple
- **ApplicationIdentifierPrefix**: Prefiks dodawany przed AppIDName (taki sam jak TeamIdentifier)
- **CreationDate**: Data w formacie `YYYY-MM-DDTHH:mm:ssZ`
- **DeveloperCertificates**: Tablica certyfikatów (zwykle jednego), zakodowanych jako dane Base64
- **Entitlements**: Uprawnienia dozwolone dla tego profilu
- **ExpirationDate**: Data wygaśnięcia w formacie `YYYY-MM-DDTHH:mm:ssZ`
- **Name**: Nazwa aplikacji, taka sama jak AppIDName
- **ProvisionedDevices**: Tablica identyfikatorów UDID urządzeń, dla których profil jest ważny (w przypadku certyfikatów deweloperskich)
- **ProvisionsAllDevices**: Wartość logiczna (true w przypadku certyfikatów przedsiębiorstwa)
- **TeamIdentifier**: Tablica ciągów znaków alfanumerycznych (zwykle jednego) używanych do identyfikacji dewelopera na potrzeby interakcji między aplikacjami
- **TeamName**: Czytelna dla człowieka nazwa służąca do identyfikacji dewelopera
- **TimeToLive**: Okres ważności certyfikatu (w dniach)
- **UUID**: Uniwersalny unikatowy identyfikator tego profilu
- **Version**: Obecnie ustawiona na 1

Należy pamiętać, że wpis dotyczący uprawnień będzie zawierał ich ograniczony zestaw, a profil provisioningowy będzie mógł nadawać tylko te konkretne uprawnienia, aby zapobiec przyznawaniu prywatnych uprawnień Apple.

Należy pamiętać, że profile zwykle znajdują się w `/var/MobileDeviceProvisioningProfiles` i można je sprawdzić za pomocą **`security cms -D -i /path/to/profile`**

## **libmis.dylib**

To zewnętrzna biblioteka, którą `amfid` wywołuje, aby zapytać, czy zezwolić na dane działanie. W przeszłości była nadużywana podczas jailbreakowania przez uruchamianie jej zmodyfikowanej wersji z tylną furtką, która zezwalała na wszystko.

W systemie macOS znajduje się to w `MobileDevice.framework`.

## <span class="translation-source-anchor" id="amfi-trust-caches"></span>Pamięci podręczne zaufania AMFI

Pamięci podręczne zaufania to nie tylko koncepcja z systemu iOS. We współczesnym systemie macOS, szczególnie na **układach Apple silicon**, statyczna pamięć podręczna zaufania i ładowalne pamięci podręczne zaufania są częścią łańcucha bezpiecznego rozruchu. Gdy znajduje się tam **skrót CodeDirectory** pliku Mach-O, AMFI może przyznać mu **uprawnienia platformy** bez przeprowadzania dodatkowych kontroli autentyczności podczas uruchamiania. Oznacza to również, że Apple może przypisać pliki binarne platformy do konkretnej wersji systemu operacyjnego i uniemożliwić ponowne użycie starszych plików binarnych podpisanych przez Apple w nowszych systemach.<sup>[[6]](#references)</sup>

W najnowszych wersjach systemu macOS metadane pamięci podręcznej zaufania są również powiązane z **ograniczeniami uruchamiania**, więc skopiowane aplikacje systemowe i pliki binarne uruchamiane z niewłaściwego procesu nadrzędnego lub lokalizacji mogą zostać odrzucone przez AMFI, nawet jeśli nadal są podpisane przez Apple. Szczegółowy opis procesu wyodrębniania i analizy wstecznej znajduje się w:

{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

W badaniach nad systemami iOS i jailbreakiem nadal można spotkać tradycyjny model wykorzystujący **ładowalne pamięci podręczne zaufania** do dodawania do białej listy plików binarnych podpisanych ad hoc.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [XNU — `security/mac_policy.h` (operacje zasad MACF rejestrowane przez AMFI, w tym `mpo_policy_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `osfmk/kern/cs_blobs.h` (ustawiane przez AMFI flagi podpisywania kodu `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [3] [XNU — `bsd/kern/ubc_subr.c` (analizowanie i weryfikacja blobów podpisu kodu)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/ubc_subr.c)
- [4] [XNU — `bsd/sys/codesign.h` (operacje `CS_OPS_*` i `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [5] [XNU — `bsd/kern/kern_proc.c` (obsługa `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [6] [Przewodnik Apple Platform Security — pamięci podręczne zaufania](https://support.apple.com/guide/security/trust-caches-sec7d38fbf97/web)

{{#include ../../../banners/hacktricks-training.md}}
