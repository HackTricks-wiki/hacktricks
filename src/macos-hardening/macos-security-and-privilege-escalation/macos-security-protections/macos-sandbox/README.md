# <span class="translation-source-anchor" id="macos-sandbox"></span>Piaskownica macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Piaskownica macOS (pierwotnie nazywana Seatbelt) **ogranicza aplikacje** uruchomione w piaskownicy do **dozwolonych działań określonych w profilu piaskownicy** , z którym działa aplikacja. Dzięki temu **aplikacja będzie uzyskiwać dostęp wyłącznie do oczekiwanych zasobów**.

Każda aplikacja z **uprawnieniem** **`com.apple.security.app-sandbox`** będzie uruchamiana w piaskownicy. **Pliki binarne Apple** są zwykle uruchamiane w piaskownicy, a wszystkie aplikacje z **App Store mają to uprawnienie**. W związku z tym kilka aplikacji będzie uruchamianych w piaskownicy.<sup>[[4]](#references)</sup>

Aby kontrolować, co proces może, a czego nie może robić, **piaskownica ma punkty zaczepienia** w niemal każdej operacji, którą proces może próbować wykonać (w tym w większości wywołań systemowych), za pomocą **MACF**. Jednak d**o** tego, jak restrykcyjna będzie piaskownica wobec procesu, przyczyniają się **uprawnienia** aplikacji.

Niektóre ważne elementy piaskownicy to:

- **Rozszerzenie jądra** `/System/Library/Extensions/Sandbox.kext`
- **Prywatny framework** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- **Demon** działający w przestrzeni użytkownika `/usr/libexec/sandboxd`
- **Kontenery** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Kontenery

Każda aplikacja działająca w piaskownicy ma własny kontener w `~/Library/Containers/{CFBundleIdentifier}` :

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

W każdym folderze identyfikatora pakietu znajdziesz **plik plist** i **katalog Data** aplikacji, którego struktura odzwierciedla strukturę folderu domowego:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Pamiętaj, że nawet jeśli istnieją dowiązania symboliczne pozwalające „uciec” z piaskownicy i uzyskać dostęp do innych folderów, aplikacja nadal musi **mieć uprawnienia** do uzyskania do nich dostępu. Uprawnienia te są zapisane w pliku **`.plist`** , w sekcji `RedirectablePaths`.

**`SandboxProfileData`** to skompilowany profil piaskownicy CFData zakodowany w formacie B64.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Każdy element utworzony lub zmodyfikowany przez aplikację działającą w piaskownicy otrzymuje **atrybut kwarantanny**. Może to zapobiec ucieczce z piaskownicy, uruchamiając Gatekeepera, jeśli aplikacja działająca w piaskownicy spróbuje wykonać coś za pomocą **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Profile piaskownicy

Profile piaskownicy to pliki konfiguracyjne określające, co jest **dozwolone lub zabronione** w danej **piaskownicy**. Wykorzystują **język profili piaskownicy (SBPL)**, który opiera się na języku programowania [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Tutaj znajdziesz przykład:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Zobacz te [**badania**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/), aby **sprawdzić, jakie inne działania mogą być dozwolone lub zabronione.**<sup>[[5]](#references)</sup>
>
> Pamiętaj, że w skompilowanej wersji profilu nazwy operacji są zastępowane odpowiadającymi im wpisami w tablicy znanej dylibowi i rozszerzeniu jądra, co sprawia, że skompilowana wersja jest krótsza i trudniejsza do odczytania.

Ważne **usługi systemowe** również działają we własnych, niestandardowych **piaskownicach** , na przykład usługa `mdnsresponder`. Te niestandardowe **profile piaskownicy** można znaleźć w:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Inne profile sandboxa można sprawdzić w [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- W systemie iOS profil platformy znajduje się w pliku sandboxa `.kext`, w sekcji `_platform_profile_data` pliku binarnego.

Aplikacje z **App Store** używają **profilu** **`/System/Library/Sandbox/Profiles/application.sb`**. W tym profilu można sprawdzić, jak uprawnienia, takie jak **`com.apple.security.network.server`** , pozwalają procesowi korzystać z sieci.

Niektóre **usługi demonów Apple** używają różnych profili znajdujących się w `/System/Library/Sandbox/Profiles/*.sb` lub `/usr/share/sandbox/*.sb`. Te piaskownice są stosowane w funkcji głównej, która wywołuje API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** to profil sandboxa o nazwie platform_profile, znajdujący się w `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Przykłady profili sandboxa

Aby uruchomić aplikację z **określonym profilem sandboxa** , można użyć:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Zwróć uwagę, że **oprogramowanie** **stworzone przez Apple** , działające w systemie **Windows** , **nie ma dodatkowych zabezpieczeń**, takich jak izolowanie aplikacji w piaskownicy.

Przykłady obejść:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (mogą zapisywać pliki poza piaskownicą, których nazwa zaczyna się od `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Śledzenie działania sandboxa

#### <span class="translation-source-anchor" id="via-profile"></span>Za pomocą profilu

Można śledzić wszystkie kontrole wykonywane przez sandbox za każdym razem, gdy sprawdzana jest jakaś operacja. W tym celu wystarczy utworzyć następujący profil:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Następnie wystarczy uruchomić coś z użyciem tego profilu:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

W pliku `/tmp/trace.out` można zobaczyć każdą kontrolę sandboxa wykonaną przy każdym wywołaniu (a więc wiele duplikatów).

Działanie sandboxa można również śledzić za pomocą parametru **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Za pomocą API

Funkcja `sandbox_set_trace_path` eksportowana przez `libsystem_sandbox.dylib` pozwala określić nazwę pliku, w którym będą zapisywane kontrole sandboxa.\
Podobny efekt można uzyskać, wywołując `sandbox_vtrace_enable()`, a następnie pobierając dzienniki błędów z bufora za pomocą wywołania `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Inspekcja sandboxa

`libsandbox.dylib` eksportuje funkcję o nazwie sandbox_inspect_pid, która zwraca listę informacji o stanie sandboxa procesu (w tym rozszerzeniach). Z tej funkcji mogą jednak korzystać tylko pliki binarne platformy.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Profile sandboxa w systemach macOS i iOS

macOS przechowuje profile systemowego sandboxa w dwóch lokalizacjach: **/usr/share/sandbox/** i **/System/Library/Sandbox/Profiles**.

Jeśli aplikacja innej firmy ma uprawnienie _**com.apple.security.app-sandbox**_ , system stosuje do tego procesu profil **/System/Library/Sandbox/Profiles/application.sb** .

W systemie iOS domyślny profil nazywa się **container** , a jego tekstowa reprezentacja SBPL nie jest dostępna. W pamięci ta piaskownica jest reprezentowana jako binarne drzewo zezwalania/odmawiania dla każdego uprawnienia piaskownicy.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>Niestandardowy SBPL w aplikacjach App Store

Firmy mogą tworzyć aplikacje działające **z niestandardowymi profilami piaskownicy** (zamiast z profilem domyślnym). Muszą użyć uprawnienia **`com.apple.security.temporary-exception.sbpl`** , które wymaga autoryzacji Apple.

Definicję tego uprawnienia można sprawdzić w pliku **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Spowoduje to **interpretację ciągu znaków po tym uprawnieniu** jako profilu piaskownicy.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Kompilowanie i dekompilowanie profilu piaskownicy

Narzędzie **`sandbox-exec`** korzysta z funkcji `sandbox_compile_*` z biblioteki `libsandbox.dylib`. Główne eksportowane funkcje to: `sandbox_compile_file` (oczekuje ścieżki do pliku, parametr `-f`), `sandbox_compile_string` (oczekuje ciągu znaków, parametr `-p`), `sandbox_compile_name` (oczekuje nazwy kontenera, parametr `-n`), `sandbox_compile_entitlements` (oczekuje pliku plist z uprawnieniami).

Ta zdeasemblowana i [**udostępniona jako open source wersja narzędzia sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) umożliwia **`sandbox-exec`** zapisanie skompilowanego profilu piaskownicy do pliku.

Ponadto, aby ograniczyć proces do kontenera, można wywołać `sandbox_spawnattrs_set[container/profilename]` i przekazać kontener lub istniejący profil.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Debugowanie i omijanie piaskownicy

W systemie macOS, w przeciwieństwie do iOS, gdzie procesy są od początku izolowane przez jądro, **procesy muszą samodzielnie zdecydować się na użycie piaskownicy**. Oznacza to, że proces w macOS nie podlega ograniczeniom piaskownicy, dopóki aktywnie do niej nie wejdzie, chociaż aplikacje z App Store zawsze działają w piaskownicy.

Procesy są automatycznie umieszczane w piaskownicy z poziomu przestrzeni użytkownika podczas uruchamiania, jeśli mają uprawnienie: `com.apple.security.app-sandbox`. Szczegółowe omówienie tego procesu:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Rozszerzenia piaskownicy**

Rozszerzenia umożliwiają nadanie obiektowi dodatkowych uprawnień. Są przyznawane przez wywołanie jednej z funkcji:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Rozszerzenia są przechowywane w drugim slocie etykiety MACF, dostępnym z poświadczeń procesu. Poniższe narzędzie **`sbtool`** umożliwia dostęp do tych informacji.

Należy pamiętać, że rozszerzenia są zwykle przyznawane przez procesy z odpowiednimi uprawnieniami. Na przykład `tccd` przyzna token rozszerzenia `com.apple.tcc.kTCCServicePhotos`, gdy proces zażąda dostępu do zdjęć i uzyska na to zgodę w komunikacie XPC. Następnie proces musi wykorzystać token rozszerzenia, aby został do niego dodany.\
Pamiętaj, że tokeny rozszerzeń to długie ciągi szesnastkowe kodujące przyznane uprawnienia. Nie zawierają jednak na stałe identyfikatora PID, któremu przyznano dostęp, co oznacza, że token może zostać **wykorzystany przez wiele procesów** mających do niego dostęp.

Pamiętaj również, że rozszerzenia są ściśle powiązane z uprawnieniami, więc posiadanie określonych uprawnień może automatycznie przyznawać określone rozszerzenia.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Sprawdzanie uprawnień PID**

[**Zgodnie z tym**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s) funkcje **`sandbox_check`** (to `__mac_syscall`) mogą sprawdzić, **czy piaskownica zezwala na daną operację** dla określonego PID-u, tokena audytu lub unikatowego identyfikatora.<sup>[[8]](#references)</sup>

[**Narzędzie sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (można je znaleźć [tutaj w wersji skompilowanej](https://newosxbook.com/articles/hitsb.html)) sprawdza, czy PID może wykonać określone działania:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[wzn]awianie

Można również wstrzymywać i wznawiać sandbox za pomocą funkcji `sandbox_suspend` i `sandbox_unsuspend` z biblioteki `libsystem_sandbox.dylib`.

Należy pamiętać, że wywołanie funkcji wstrzymywania wymaga sprawdzenia niektórych uprawnień, które autoryzują wywołującego, na przykład:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

To wywołanie systemowe (#381) przyjmuje jako pierwszy argument ciąg znaków wskazujący moduł do uruchomienia, a jako drugi argument kod wskazujący funkcję do uruchomienia. Trzeci argument zależy od wykonanej funkcji.<sup>[[2]](#references)</sup>

Wywołanie funkcji `___sandbox_ms` opakowuje `mac_syscall`, przekazując w pierwszym argumencie wartość `"Sandbox"`, podobnie jak `___sandbox_msp` opakowuje `mac_set_proc` (#387). Niektóre obsługiwane kody funkcji `___sandbox_ms` przedstawiono w tej tabeli:

- **set_profile (#0)**: Zastosuj do procesu skompilowany profil lub profil o podanej nazwie.
- **platform_policy (#1)**: Egzekwuj kontrole zasad specyficznych dla platformy (różnią się między macOS i iOS).
- **check_sandbox (#2)**: Ręcznie sprawdź określoną operację sandboxa.
- **note (#3)**: Dodaje adnotację do sandboxa.
- **container (#4)**: Dołącza adnotację do sandboxa, zwykle na potrzeby debugowania lub identyfikacji.
- **extension_issue (#5)**: Generuje nowe rozszerzenie dla procesu.
- **extension_consume (#6)**: Wykorzystuje wskazane rozszerzenie.
- **extension_release (#7)**: Zwalnia pamięć powiązaną z wykorzystanym rozszerzeniem.
- **extension_update_file (#8)**: Modyfikuje parametry istniejącego rozszerzenia pliku w sandboxie.
- **extension_twiddle (#9)**: Dostosowuje lub modyfikuje istniejące rozszerzenie pliku (np. TextEdit, rtf, rtfd).
- **suspend (#10)**: Tymczasowo wstrzymuje wszystkie kontrole sandboxa (wymaga odpowiednich uprawnień).
- **unsuspend (#11)**: Wznawia wszystkie wcześniej wstrzymane kontrole sandboxa.
- **passthrough_access (#12)**: Umożliwia bezpośredni dostęp do zasobu z pominięciem kontroli sandboxa.
- **set_container_path (#13)**: (tylko iOS) Ustawia ścieżkę kontenera dla grupy aplikacji lub identyfikatora podpisu.
- **container_map (#14)**: (tylko iOS) Pobiera ścieżkę kontenera z `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Ustawia metadane trybu użytkownika w sandboxie.
- **inspect (#16)**: Udostępnia informacje diagnostyczne o procesie działającym w sandboxie.
- **dump (#18)**: (macOS 11) Zrzuca bieżący profil sandboxa na potrzeby analizy.
- **vtrace (#19)**: Śledzenie operacji sandboxa na potrzeby monitorowania lub debugowania.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Dezaktywacja nazwanych profili (np. `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Wykonywanie wielu operacji `sandbox_check` w jednym wywołaniu.
- **reference_retain_by_audit_token (#28)**: Utworzenie odwołania do tokenu audytu na potrzeby kontroli sandboxa.
- **reference_release (#29)**: Zwolnienie wcześniej zachowanego odwołania do tokenu audytu.
- **rootless_allows_task_for_pid (#30)**: Sprawdzenie, czy dozwolone jest `task_for_pid` (podobnie jak w przypadku kontroli `csr`).
- **rootless_whitelist_push (#31)**: (macOS) Zastosowanie pliku manifestu funkcji Ochrona integralności systemu (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Sprawdzenie pliku manifestu SIP przed wykonaniem.
- **rootless_protected_volume (#33)**: (macOS) Zastosowanie ochrony SIP do dysku lub partycji.
- **rootless_mkdir_protected (#34)**: Zastosowanie ochrony SIP/DataVault do procesu tworzenia katalogu.

## Sandbox.kext

Należy zauważyć, że w systemie iOS rozszerzenie jądra zawiera **na stałe zakodowane wszystkie profile** w segmencie `__TEXT.__const`, aby zapobiec ich modyfikacji. Poniżej przedstawiono kilka interesujących funkcji rozszerzenia jądra:

- **`hook_policy_init`**: Podpina się pod `mpo_policy_init` i jest wywoływana po `mac_policy_register`. Wykonuje większość inicjalizacji sandboxa. Inicjalizuje również SIP.
- **`hook_policy_initbsd`**: Konfiguruje interfejs sysctl, rejestrując `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` i `security.mac.sandbox.debug_mode` (jeśli uruchomiono z `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: Jest wywoływana przez `mac_syscall`, gdzie pierwszy argument to „Sandbox”, a drugi to kod wskazujący operację. Instrukcja switch służy do wybrania kodu do wykonania na podstawie żądanego kodu.

### <span class="translation-source-anchor" id="macf-hooks"></span>Punkty zaczepienia MACF

**`Sandbox.kext`** używa za pośrednictwem MACF ponad stu punktów zaczepienia. Większość punktów zaczepienia sprawdza jedynie kilka prostych przypadków, które pozwalają wykonać działanie, jeśli nie wtedy wywołują **`cred_sb_evalutate`** z **danymi uwierzytelniającymi** z MACF, numerem odpowiadającym **operacji** do wykonania oraz **buforem** na wynik.<sup>[[1]](#references)</sup>

Dobrym przykładem jest funkcja **`_mpo_file_check_mmap`** , która podpina się pod **`mmap`** i rozpoczyna od sprawdzenia, czy nowa pamięć będzie zapisywalna (a jeśli nie, zezwala na wykonanie), następnie sprawdza, czy jest używana przez współdzieloną pamięć podręczną dyld, a jeśli tak, zezwala na wykonanie; na koniec wywołuje **`sb_evaluate_internal`** (lub jeden z jego wrapperów), aby przeprowadzić dalsze kontrole zezwoleń.

Ponadto spośród setek punktów zaczepienia używanych przez Sandbox trzy są szczególnie interesujące:

- `mpo_proc_check_for`: Stosuje profil, jeśli jest to wymagane i nie został on wcześniej zastosowany
- `mpo_vnode_check_exec`: Wywoływana, gdy proces ładuje powiązany plik binarny; następnie sprawdzany jest profil oraz to, czy wykonywanie SUID/SGID jest zabronione.
- `mpo_cred_label_update_execve`: Wywoływana podczas przypisywania etykiety. Jest najdłuższa, ponieważ uruchamia się, gdy plik binarny został już w pełni załadowany, ale nie został jeszcze wykonany. Wykonuje takie działania jak utworzenie obiektu sandboxa, dołączenie struktury sandboxa do danych uwierzytelniających kauth, odebranie dostępu do portów mach...

Zwróć uwagę, że **`_cred_sb_evalutate`** jest opakowaniem dla **`sb_evaluate_internal`** , a ta funkcja otrzymuje przekazane poświadczenia, a następnie przeprowadza ocenę za pomocą funkcji **`eval`** , która zazwyczaj ocenia **profil platformy** , domyślnie stosowany do wszystkich procesów, a następnie **profil konkretnego procesu**. Zwróć uwagę, że profil platformy jest jednym z głównych elementów **SIP** w systemie macOS.

## Sandboxd

Sandbox ma również działający demon użytkownika, który udostępnia usługę XPC Mach `com.apple.sandboxd` i wiąże port specjalny 14 (`HOST_SEATBELT_PORT`), używany przez rozszerzenie jądra do komunikacji z nim. Udostępnia kilka funkcji za pomocą MIG.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [XNU — `security/mac_policy.h` (haki MACF rejestrowane przez rozszerzenie Sandbox)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, punkt wejścia stojący za `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [strona podręcznika `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Piaskownica aplikacji](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Przewodnik Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Ucieczka z piaskownicy Maca](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Ucieczka z piaskownicy Office365 w systemie macOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG — Piaskownica Apple: głębiej w bagno — Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
