# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Niebezpieczne uprawnienia entitlements i uprawnienia TCC w macOS

{{#include ../../../banners/hacktricks-training.md}}

Entitlements deklarują możliwości i wyjątki bezpieczeństwa przyznawane przez system operacyjny podpisanemu kodowi. Poniższe wpisy skupiają się na tych, które są szczególnie przydatne podczas analizy ofensywnej.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` nie jest przestrzenią nazw zarezerwowaną wyłącznie dla Apple.** W systemie macOS uprawnienia App Sandbox i Hardened Runtime dostępne publicznie, w tym `com.apple.security.get-task-allow`, można zadeklarować bez profilu provisioningowego. Ograniczone uprawnienia muszą być autoryzowane przez listę dozwolonych uprawnień w profilu. Podpis korporacyjny sam w sobie nie autoryzuje dowolnych ograniczonych uprawnień. Rozróżniaj uprawnienia zadeklarowane w podpisie od tych autoryzowanych przez provisioning.<sup>[[15]](#references)</sup>

Informacje o inspekcji profili znajdziesz w sekcji [Profile provisioningowe AMFI](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Wysoki

### `com.apple.rootless.install.heritable`

Entitlement **`com.apple.rootless.install.heritable`** pozwala procesowi **ominąć SIP**. Więcej informacji znajdziesz [tutaj](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Entitlement **`com.apple.rootless.install`** pozwala procesowi **ominąć SIP**. Więcej informacji znajdziesz [tutaj](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (wcześniej nazywany `task_for_pid-allow`)**

Ten entitlement pozwala procesowi uzyskać **port zadania dowolnego** procesu, z wyjątkiem jądra. Więcej informacji znajdziesz [**tutaj**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

To **zgoda na debugowanie po stronie procesu docelowego**. Umożliwia autoryzowanemu debuggerowi uzyskanie portu zadania procesu, nawet gdy Hardened Runtime w innych okolicznościach blokowałby dołączenie. Pomyślne dołączenie umożliwia dostęp do pamięci i wstrzykiwanie kodu w kontekście bezpieczeństwa procesu docelowego. Autoryzacja wywołującego i ograniczenia piaskownicy nadal mają znaczenie; to uprawnienie nie daje bezwarunkowego dostępu każdemu procesowi.<sup>[[16]](#references)</sup>

Zobacz [wykrywanie procesów z włączonym debugowaniem i wstrzykiwanie przez port zadania](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) oraz [IPC Mach](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

To **uprawnienie po stronie debuggera**, a nie pozwolenie na debugowanie dowolnego procesu. Umożliwia użycie `task_for_pid()` w przypadku kwalifikujących się procesów docelowych, takich jak niepodpisany kod i aplikacje innych firm z uprawnieniem `get-task-allow`. Apple dokumentuje monit o autoryzację Developer Tools dla debuggerów innych niż root oraz 10-godzinną sesję autoryzacji.<sup>[[3]](#references)</sup>

Badania wykazują również możliwość dołączenia do celów bez Hardened Runtime oraz dołączania bez monitu do celów z uprawnieniem `get-task-allow` w testowanej konfiguracji. **Brak `get-task-allow` nie oznacza ochrony przez SIP**: przy diagnozowaniu problemu rozróżniaj Hardened Runtime, SIP i autoryzację debuggera.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Ten entitlement pozwala aplikacji **ładować frameworki, wtyczki lub biblioteki bez wymogu podpisania ich przez Apple lub tym samym identyfikatorem zespołu (Team ID), co główny plik wykonywalny** , więc osoba atakująca może wykorzystać możliwość ładowania dowolnej biblioteki do wstrzyknięcia kodu. Więcej informacji znajdziesz [**tutaj**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Ten entitlement jest bardzo podobny do **`com.apple.security.cs.disable-library-validation`** , ale **zamiast** **bezpośrednio wyłączać** weryfikację bibliotek, pozwala procesowi **wywołać w czasie działania wywołanie systemowe `csops`, aby ją wyłączyć** .

Nazwa entitlementu jest zakodowana na stałe w XNU obok operacji `csops`, która go używa:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Obsługa jądra dla `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) dokładnie pokazuje, jak wąskie jest to prymitywne narzędzie:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Operacja ta:

- Działa **wyłącznie w macOS** (`ENOTSUP` na wszystkich pozostałych platformach).
- Działa wyłącznie na **samym procesie** (`forself == 1`) — nie można za jej pomocą usunąć walidacji bibliotek z innego procesu.
- Wymaga, aby proces rzeczywiście **miał ten entitlement**, i odmawia działania, jeśli proces ma ustawioną flagę `CS_INSTALLER` lub działa w ścieżce głównej podsystemu.
- Usuwa **`CS_REQUIRE_LV | CS_FORCED_LV`** z flag podpisywania kodu procesu.

Komentarz w XNU wyjaśnia zamierzone zastosowanie, a także to, dlaczego jest ono interesujące dla osoby atakującej:

> Ta opcja służy do usunięcia walidacji bibliotek z działającego procesu. Jest używana w architekturach wtyczek, gdy program musi załadować niezaufane biblioteki. [...] Po załadowaniu niezaufanej biblioteki przez proces poleganie w przyszłości na walidacji bibliotek nie będzie skuteczne.

Innymi słowy, **każdy plik binarny z tym uprawnieniem jest celem wstrzykiwania dylib**: uruchom w nim kod (lub przekonaj go do załadowania wtyczki) po tym, jak zrezygnuje z `CS_REQUIRE_LV`, a zyskasz możliwości, jakie ma zaufany proces hosta.

### `com.apple.security.cs.allow-dyld-environment-variables`

Ten wyjątek Hardened Runtime umożliwia `dyld` odczytywanie zmiennych środowiskowych `DYLD_*`. Nie **wyłącza walidacji bibliotek**: wstrzyknięcie biblioteki bez oczekiwanej tożsamości podpisu wymaga również wyłączenia walidacji bibliotek. Należy rozpatrywać go łącznie z `com.apple.security.cs.disable-library-validation`, a nie jako samodzielny mechanizm wstrzykiwania dowolnych bibliotek.<sup>[[5]](#references)</sup>

Zobacz [proces wstrzykiwania z użyciem połączonych uprawnień](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) oraz [ograniczenia wstrzykiwania DYLD](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` lub `com.apple.rootless.storage`.`TCC`

[**Według tego wpisu na blogu**](https://objective-see.org/blog/blog_0x4C.html) **i** [**tego wpisu na blogu**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), te uprawnienia pozwalają procesowi **modyfikować** bazę danych **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Uprawnienia autoryzacyjne **`system.install.apple-software`** i **`system.install.apple-software.standard-user`**

Te uprawnienia usług autoryzacyjnych regulują instalowanie oprogramowania dostarczanego przez Apple. Proces uprawniony do ich uzyskania może ominąć standardowy proces autoryzacji, co może pomóc w **eskalacji uprawnień**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Uprawnienie wymagane do poproszenia **jądra o załadowanie rozszerzenia jądra**.

### **`com.apple.private.icloud-account-access`**

Uprawnienie **`com.apple.private.icloud-account-access`** umożliwia komunikację z usługą XPC **`com.apple.iCloudHelper`** , która **udostępnia tokeny iCloud**.

To uprawnienie miały aplikacje **iMovie** i **Garageband** .

Więcej **informacji** o wykorzystaniu tego uprawnienia do **uzyskania tokenów iCloud** znajdziesz w wystąpieniu: [**#OBTS v5.0: „Co dzieje się na Twoim Macu, zostaje w iCloud Apple?!” — Wojciech Reguła**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Nie wiem, co to umożliwia

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**Ten raport**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) wspomina, że to uprawnienie może służyć do aktualizowania zawartości chronionej przez SSV po ponownym uruchomieniu. Jeśli wiesz jak, prześlij PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Ten sam raport**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) wspomina, że utworzenie zapieczętowanej migawki może służyć do aktualizowania zawartości chronionej przez SSV po ponownym uruchomieniu. Jeśli wiesz jak, prześlij PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Ta lista uprawnień zawiera grupy **pęku kluczy** , do których aplikacja ma dostęp:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Zapewnia uprawnienia **Pełny dostęp do dysku** — jedne z najwyższych uprawnień TCC, jakie można uzyskać.

### **`kTCCServiceAppleEvents`**

Pozwala aplikacji wysyłać zdarzenia do innych aplikacji, często używanych do **automatyzowania zadań**. Kontrolując inne aplikacje, może nadużywać uprawnień przyznanych tym aplikacjom.

Na przykład może sprawić, że poproszą użytkownika o hasło:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Albo skłonić je do wykonywania **dowolnych działań**.

### **`kTCCServiceEndpointSecurityClient`**

Pozwala między innymi **zapisywać dane w bazie TCC użytkownika**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Pozwala **zmieniać** atrybut **`NFSHomeDirectory`** użytkownika, co zmienia ścieżkę do jego katalogu domowego, a tym samym pozwala **ominąć TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Pozwala modyfikować pliki wewnątrz pakietu aplikacji (w app.app), co **domyślnie jest niedozwolone**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Można sprawdzić, kto ma ten dostęp, w _Ustawieniach systemowych_ > _Prywatność i ochrona_ > _Zarządzanie aplikacjami._

### `kTCCServiceAccessibility`

Proces będzie mógł **nadużywać funkcji dostępności systemu macOS**, co oznacza, że na przykład będzie mógł naciskać klawisze. Może więc poprosić o dostęp do sterowania aplikacją, taką jak Finder, i zatwierdzić okno dialogowe przyznające to uprawnienie.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Uprawnienia związane z Trustcache/CDhash

Niektóre uprawnienia mogą posłużyć do obejścia zabezpieczeń Trustcache/CDhash, które uniemożliwiają uruchamianie starszych wersji plików binarnych Apple.

## <span class="translation-source-anchor" id="medium"></span>Średni

### `com.apple.security.cs.allow-jit`

To uprawnienie pozwala procesowi **tworzyć pamięć, która jest jednocześnie zapisywalna i wykonywalna** , przez przekazanie flagi `MAP_JIT` do funkcji systemowej `mmap()`. Więcej informacji znajdziesz [**tutaj**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

To uprawnienie pozwala **zastępować lub modyfikować kod C**, używać od dawna przestarzałej funkcji **`NSCreateObjectFileImageFromMemory`** (która jest zasadniczo niezabezpieczona) lub korzystać z platformy **DVDPlayback** . Więcej informacji znajdziesz [**tutaj**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Uwzględnienie tego uprawnienia naraża aplikację na typowe luki w zabezpieczeniach występujące w językach programowania, które nie zapewniają bezpieczeństwa pamięci. Zastanów się dokładnie, czy aplikacja potrzebuje tego wyjątku.

### `com.apple.security.cs.disable-executable-page-protection`

To uprawnienie wyłącza zabezpieczenia podpisywania kodu dla pamięci wykonywalnej, umożliwiając modyfikowanie plików wykonywalnych aplikacji na dysku **bez zwykłego wymuszonego zamknięcia**. Obejmuje również `allow-unsigned-executable-memory`, ale **nie wyłącza weryfikacji bibliotek**. Modyfikowanie kodu wykonywalnego i ładowanie obcej biblioteki dylib traktuj jako osobne kontrole.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Uprawnienie wyłączające ochronę pamięci wykonywalnej jest skrajnym uprawnieniem, które usuwa podstawowe zabezpieczenie aplikacji i umożliwia atakującemu niezauważone przepisanie jej kodu wykonywalnego. Jeśli to możliwe, wybieraj uprawnienia o węższym zakresie.

### `com.apple.security.cs.allow-relative-library-loads`

DO ZROBIENIA

### `com.apple.private.nullfs_allow`

To uprawnienie pozwala zamontować system plików nullfs (domyślnie zabronione). Narzędzie: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Według tego wpisu na blogu to uprawnienie TCC zwykle występuje w postaci:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Pozwala procesowi **żądać wszystkich uprawnień TCC**.

### **`kTCCServicePostEvent`**

Pozwala **wstrzykiwać syntetyczne zdarzenia klawiatury i myszy** w całym systemie za pomocą `CGEventPost()`. Proces z tym uprawnieniem może symulować naciśnięcia klawiszy, kliknięcia myszy i przewijanie w dowolnej aplikacji — co w praktyce zapewnia **zdalne sterowanie** pulpitem.

Jest to szczególnie niebezpieczne w połączeniu z `kTCCServiceAccessibility` lub `kTCCServiceListenEvent`, ponieważ pozwala zarówno odczytywać, jak i wstrzykiwać dane wejściowe.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Pozwala **przechwytywać wszystkie zdarzenia klawiatury i myszy** w całym systemie (monitorowanie wejścia / rejestrowanie naciśnięć klawiszy). Proces może zarejestrować `CGEventTap`, aby przechwytywać każde naciśnięcie klawisza w dowolnej aplikacji, w tym hasła, numery kart kredytowych i prywatne wiadomości.

Szczegółowe techniki wykorzystania luk opisano tutaj:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Pozwala **odczytywać bufor ekranu** — wykonywać zrzuty ekranu i nagrywać obraz wyświetlany przez dowolną aplikację, w tym pola tekstowe przeznaczone do wprowadzania poufnych danych. W połączeniu z OCR umożliwia automatyczne wyodrębnianie haseł i poufnych danych z ekranu.

> [!WARNING]
> Począwszy od systemu macOS Sonoma, przechwytywanie ekranu powoduje wyświetlenie stałego wskaźnika na pasku menu. W starszych wersjach nagrywanie ekranu może odbywać się całkowicie po cichu.

### **`kTCCServiceCamera`**

Pozwala **robić zdjęcia i nagrywać wideo** za pomocą wbudowanej kamery lub podłączonych kamer USB. Wstrzyknięcie kodu do pliku binarnego z uprawnieniem dostępu do kamery umożliwia prowadzenie niezauważonego nadzoru wizualnego.

### **`kTCCServiceMicrophone`**

Pozwala **nagrywać dźwięk** ze wszystkich urządzeń wejściowych. Usługi działające w tle z dostępem do mikrofonu umożliwiają ciągły, niezauważony nadzór akustyczny bez widocznego okna aplikacji.

### **`kTCCServiceLocation`**

Pozwala ustalać **fizyczną lokalizację** urządzenia za pomocą triangulacji Wi-Fi lub sygnałów nawigacyjnych Bluetooth. Ciągłe monitorowanie ujawnia adresy domu i pracy, trasy podróży oraz codzienne zwyczaje.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Dostęp do **Kontaktów** (imiona i nazwiska, adresy e-mail, numery telefonów — przydatne do spear phishingu), **Kalendarza** (harmonogramy spotkań, listy uczestników) i **Zdjęć** (prywatne zdjęcia, zrzuty ekranu mogące zawierać dane logowania, metadane lokalizacji).

Techniki pełnego wykorzystania uprawnień TCC do kradzieży poświadczeń opisano tutaj:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Uprawnienia piaskownicy i podpisywanie kodu

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Tymczasowe wyjątki od piaskownicy** osłabiają App Sandbox, umożliwiając komunikację z ogólnosystemowymi usługami Mach/XPC, które piaskownica normalnie blokuje. To **podstawowy mechanizm ucieczki z piaskownicy** — zaatakowana aplikacja działająca w piaskownicy może użyć wyjątków mach-lookup, aby uzyskać dostęp do uprzywilejowanych demonów i wykorzystać ich interfejsy XPC.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Szczegółowy łańcuch wykorzystania: aplikacja w piaskownicy → wyjątek mach-lookup → podatny demon → ucieczka z piaskownicy — opisano tutaj:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

To uprawnienie zatwierdzone przez Apple pozwala rozszerzeniu **działać jako sterownik w przestrzeni użytkownika**; nie daje ono ogólnego dostępu do jądra ani sprzętu.<sup>[[17]](#references)</sup>

Przed wyciągnięciem wniosków o dostępie do konkretnego sprzętu sprawdź odrębne uprawnienia dotyczące transportu USB i PCI oraz słowniki dopasowywania urządzeń.<sup>[[18]](#references)[[19]](#references)</sup>

Analizując powierzchnię ataku, odróżniaj **sterownik** od jego **aplikacji klienckiej**. `com.apple.developer.driverkit.userclient-access` wymienia sterowniki, z którymi klient może się łączyć. Sterownik z uprawnieniem `com.apple.developer.driverkit.allow-any-userclient-access` pozwala dowolnej aplikacji łączyć się z nim jako klient użytkownika. Sama możliwość dotarcia do funkcji nie oznacza jej wykorzystania: sprawdź dostępne selektory oraz walidację liczby wartości skalarnych, rozmiarów struktur i wywołań zwrotnych w implementacji klienta użytkownika sterownika. `IOConnectCallMethod` może dotrzeć do sterownika DriverKit działającego w przestrzeni użytkownika, więc jego obecność nie dowodzi, że wywołanie kierowane jest do kodu jądra.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Szczegółowe informacje o wykorzystaniu IOKit/DriverKit:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [XNU — `bsd/sys/codesign.h` (operacje `CS_OPS_*` i `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (obsługa `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — uprawnienie do narzędzia debugującego (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — uprawnienie do wyłączania weryfikacji bibliotek](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — uprawnienie do zezwalania na zmienne środowiskowe DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: omijanie TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Odtwarzanie muzyki i omijanie TCC, czyli CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: „Co dzieje się na Twoim Macu, zostaje w iCloud firmy Apple?!” — Wojciech Reguła (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Koszmar aktualizacji OTA firmy Apple: obejście weryfikacji podpisu i przejęcie jądra](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — uprawnienie do zezwalania na wykonywanie kodu kompilowanego JIT (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — uprawnienie do zezwalania na niepodpisaną pamięć wykonywalną](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — uprawnienie do wyłączania ochrony pamięci wykonywalnej](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Uprawnienia](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Archiwum Apple Developer — Przewodnik programowania usług autoryzacji](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Wewnątrz podpisywania kodu: profile aprowizacyjne](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Zezwalać na get-task-allow czy nie: analiza zabezpieczeń systemu macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — uprawnienie DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — uprawnienie transportu USB DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — uprawnienie transportu PCI DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — komunikacja między rozszerzeniem DriverKit a aplikacją kliencką](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
