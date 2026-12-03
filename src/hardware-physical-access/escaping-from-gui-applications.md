# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Ucieczka z KIOSKÓW

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Sprawdź urządzenie fizyczne

| Komponent    | Działanie                                                             |
| ------------ | ------------------------------------------------------------------ |
| Przycisk zasilania | Wyłączenie i ponowne włączenie urządzenia może wyświetlić ekran startowy    |
| Kabel zasilający  | Sprawdź, czy urządzenie uruchamia się ponownie po krótkim odłączeniu zasilania |
| Porty USB    | Podłącz fizyczną klawiaturę z większą liczbą skrótów                      |
| Ethernet     | Skanowanie sieci lub sniffing może umożliwić dalsze wykorzystanie podatności           |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Sprawdź możliwe działania w aplikacji GUI

**Typowe okna dialogowe** to opcje **zapisywania pliku**, **otwierania pliku**, wybierania czcionki, koloru... Większość z nich **oferuje pełną funkcjonalność Eksploratora**. Oznacza to, że uzyskasz dostęp do funkcji Eksploratora, jeśli możesz skorzystać z tych opcji:

- Zamknij/Zamknij jako
- Otwórz/Otwórz za pomocą
- Drukuj
- Eksportuj/Importuj
- Wyszukaj
- Skanuj

Sprawdź, czy możesz:

- Modyfikować lub tworzyć nowe pliki
- Tworzyć dowiązania symboliczne
- Uzyskać dostęp do obszarów z ograniczeniami
- Uruchamiać inne aplikacje

### <span class="translation-source-anchor" id="command-execution"></span>Wykonywanie poleceń

Być może **za pomocą opcji `Open with`** możesz otworzyć/uruchomić jakiś rodzaj powłoki.

#### Windows

Na przykład _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ więcej plików binarnych, których można użyć do wykonywania poleceń (i wykonywania nieoczekiwanych działań), znajdziesz tutaj: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Więcej tutaj: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Omijanie ograniczeń ścieżek

- **Zmienne środowiskowe**: Wiele zmiennych środowiskowych wskazuje na określone ścieżki
- **Inne protokoły**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Dowiązania symboliczne**
- **Skróty**: CTRL+N (otwórz nową sesję), CTRL+R (wykonaj polecenia), CTRL+SHIFT+ESC (Menedżer zadań), Windows+E (otwórz Eksplorator), CTRL-B, CTRL-I (Ulubione), CTRL-H (Historia), CTRL-L, CTRL-O (okno dialogowe Plik/Otwórz), CTRL-P (okno dialogowe Drukuj), CTRL-S (Zapisz jako)
  - Ukryte menu administracyjne: CTRL-ALT-F8, CTRL-ESC-F9
- **URI powłoki**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Ścieżki UNC**: Ścieżki umożliwiające połączenie z folderami udostępnionymi. Spróbuj połączyć się z C$ na komputerze lokalnym ("\\\127.0.0.1\c$\Windows\System32")
  - **Więcej ścieżek UNC:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Wydostawanie się z ograniczonego pulpitu (Citrix/RDS/VDI)

- **Przechodzenie przez okna dialogowe**: Użyj okien dialogowych *Otwórz/Zapisz/Drukuj do pliku* jako uproszczonej wersji Eksploratora. W polu nazwy pliku spróbuj wpisać `*.*` / `*.exe`, kliknij foldery prawym przyciskiem myszy i wybierz **Otwórz w nowym oknie**, a także użyj **Właściwości → Otwórz lokalizację pliku**, aby rozszerzyć możliwości nawigacji.<sup>[[1]](#references)</sup>
- **Tworzenie ścieżek uruchamiania z okien dialogowych**: Utwórz nowy plik i zmień jego nazwę na `.CMD` lub `.BAT` albo utwórz skrót wskazujący na `%WINDIR%\System32` (lub określony plik binarny, taki jak `%WINDIR%\System32\cmd.exe`).
- **Uruchamianie powłoki innymi metodami**: Jeśli możesz przejść do `cmd.exe`, spróbuj **przeciągnąć i upuścić** dowolny plik na ten plik, aby uruchomić wiersz polecenia. Jeśli można uzyskać dostęp do Menedżera zadań (`CTRL+SHIFT+ESC`), użyj opcji **Uruchom nowe zadanie**.
- **Obejście Harmonogramu zadań**: Jeśli interaktywne powłoki są zablokowane, ale planowanie zadań jest dozwolone, utwórz zadanie uruchamiające `cmd.exe` (GUI `taskschd.msc` lub `schtasks.exe`).
- **Słabe listy dozwolonych**: Jeśli uruchamianie jest dozwolone na podstawie **nazwy pliku/rozszerzenia**, zmień nazwę ładunku na dozwoloną. Jeśli jest dozwolone na podstawie **katalogu**, skopiuj ładunek do dozwolonego folderu programów i uruchom go stamtąd.
- **Znajdowanie zapisywalnych ścieżek tymczasowych**: Zacznij od `%TEMP%` i wylicz zapisywalne foldery za pomocą Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Następny krok**: Jeśli uzyskasz powłokę, przejdź do checklisty Windows LPE:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Pobierz pliki binarne

Konsola: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Eksplorator: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Edytor rejestru: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Dostęp do systemu plików z przeglądarki

| ŚCIEŻKA             | ŚCIEŻKA           | ŚCIEŻKA            | ŚCIEŻKA             |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Skróty

- Sticky Keys – Naciśnij SHIFT 5 razy
- Mouse Keys – SHIFT+ALT+NUMLOCK
- Wysoki kontrast – SHIFT+ALT+PRINTSCN
- Toggle Keys – Przytrzymaj NUMLOCK przez 5 sekund
- Filter Keys – Przytrzymaj prawy SHIFT przez 12 sekund
- WINDOWS+F1 – Wyszukiwanie w systemie Windows
- WINDOWS+D – Pokaż pulpit
- WINDOWS+E – Uruchom Eksplorator Windows
- WINDOWS+R – Uruchom
- WINDOWS+U – Centrum ułatwień dostępu
- WINDOWS+F – Wyszukaj
- SHIFT+F10 – Menu kontekstowe
- CTRL+SHIFT+ESC – Menedżer zadań
- CTRL+ALT+DEL – Ekran powitalny w nowszych wersjach systemu Windows
- F1 – Pomoc F3 – Wyszukaj
- F6 – Pasek adresu
- F11 – Włącz lub wyłącz tryb pełnoekranowy w Internet Explorerze
- CTRL+H – Historia przeglądarki Internet Explorer
- CTRL+T – Internet Explorer – Nowa karta
- CTRL+N – Internet Explorer – Nowa strona
- CTRL+O – Otwórz plik
- CTRL+S – Zapisz CTRL+N – Nowe połączenie RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Gesty przesunięcia

- Przesuń palcem od lewej strony w prawo, aby zobaczyć wszystkie otwarte okna, zminimalizować aplikację KIOSK i uzyskać bezpośredni dostęp do całego systemu operacyjnego;
- Przesuń palcem od prawej strony w lewo, aby otworzyć Centrum akcji, zminimalizować aplikację KIOSK i uzyskać bezpośredni dostęp do całego systemu operacyjnego;
- Przesuń palcem od górnej krawędzi, aby wyświetlić pasek tytułu aplikacji otwartej w trybie pełnoekranowym;
- Przesuń palcem w górę od dolnej krawędzi, aby wyświetlić pasek zadań w aplikacji pełnoekranowej.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Sztuczki w Internet Explorerze

#### <span class="translation-source-anchor" id="image-toolbar"></span>„Pasek narzędzi obrazów”

To pasek narzędzi, który pojawia się w lewym górnym rogu obrazu po jego kliknięciu. Będzie można zapisać i wydrukować obraz, wysłać go pocztą e-mail oraz otworzyć „Moje obrazy” w Eksploratorze. Kiosk musi korzystać z Internet Explorera.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Protokół Shell

Wpisz te adresy URL, aby uzyskać widok Eksploratora:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Panel sterowania
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Mój komputer
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Moje miejsca sieciowe
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Pokaż rozszerzenia plików

Więcej informacji znajdziesz na tej stronie: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Sztuczki w przeglądarkach

Kopie zapasowe wersji iKat:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Utwórz okno dialogowe za pomocą JavaScriptu i uzyskaj dostęp do eksploratora plików: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Źródło: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Gesty i przyciski

- Przesuń w górę czterema (lub pięcioma) palcami / naciśnij dwukrotnie przycisk Home: aby wyświetlić widok wielozadaniowości i przełączyć aplikację
- Przesuń w jedną lub drugą stronę czterema lub pięcioma palcami: aby przejść do następnej/poprzedniej aplikacji
- Zsuń pięć palców na ekranie / naciśnij przycisk Home / szybko przesuń jednym palcem w górę od dołu ekranu: aby przejść do ekranu Home
- Powoli przesuń jednym palcem w górę od dołu ekranu na odległość 1–2 cali: pojawi się Dock
- Przesuń jednym palcem w dół od górnej krawędzi ekranu: aby wyświetlić powiadomienia
- Przesuń jednym palcem w dół z prawego górnego rogu ekranu: aby wyświetlić centrum sterowania iPada Pro
- Przesuń jednym palcem od lewej krawędzi ekranu na odległość 1–2 cali: aby wyświetlić widok Dzisiaj
- Szybko przesuń jednym palcem od środka ekranu w prawo lub w lewo: aby przejść do następnej/poprzedniej aplikacji
- Naciśnij i przytrzymaj przycisk Wł./**Wył.**/Uśpienia w prawym górnym rogu **iPada +** przesuń suwak Przesuń, aby **wyłączyć** całkowicie w prawo: aby wyłączyć urządzenie
- Naciśnij przycisk Wł./**Wył.**/Uśpienia w prawym górnym rogu **iPada i przycisk Home przez kilka sekund**: aby wymusić całkowite wyłączenie zasilania
- Szybko naciśnij przycisk Wł./**Wył.**/Uśpienia w prawym górnym rogu **iPada i przycisk Home**: aby zrobić zrzut ekranu, który pojawi się w lewym dolnym rogu ekranu. Naciśnij oba przyciski jednocześnie, bardzo krótko; jeśli przytrzymasz je przez kilka sekund, nastąpi wymuszone całkowite wyłączenie zasilania.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Skróty

Potrzebna będzie klawiatura do iPada lub adapter klawiatury USB. Poniżej przedstawiono tylko skróty, które mogą pomóc w wyjściu z aplikacji.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Klawisz | Nazwa        |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Strzałka w lewo |
| →   | Strzałka w prawo |
| ↑   | Strzałka w górę |
| ↓   | Strzałka w dół |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Skróty systemowe

Te skróty dotyczą ustawień obrazu i dźwięku, w zależności od sposobu korzystania z iPada.

| Skrót   | Działanie                                                                      |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Przyciemnij ekran                                                              |
| F2       | Rozjaśnij ekran                                                                |
| F7       | Poprzedni utwór                                                                |
| F8       | Odtwórz/wstrzymaj                                                              |
| F9       | Pomiń utwór                                                                    |
| F10      | Wycisz                                                                        |
| F11      | Zmniejsz głośność                                                              |
| F12      | Zwiększ głośność                                                               |
| ⌘ Space  | Wyświetl listę dostępnych języków; aby wybrać jeden z nich, ponownie naciśnij spację. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Nawigacja na iPadzie

| Skrót                                             | Działanie                                                |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Przejdź do ekranu Home                                   |
| ⌘⇧H (Command-Shift-H)                              | Przejdź do ekranu Home                                   |
| ⌘ (Space)                                          | Otwórz Spotlight                                        |
| ⌘⇥ (Command-Tab)                                   | Wyświetl listę dziesięciu ostatnio używanych aplikacji   |
| ⌘\~                                                | Przejdź do ostatniej aplikacji                           |
| ⌘⇧3 (Command-Shift-3)                              | Zrzut ekranu (pojawi się w lewym dolnym rogu, aby go zapisać lub wykonać inną czynność) |
| ⌘⇧4                                                | Zrób zrzut ekranu i otwórz go w edytorze                 |
| Naciśnij i przytrzymaj ⌘                           | Lista skrótów dostępnych w aplikacji                     |
| ⌘⌥D (Command-Option/Alt-D)                         | Wyświetla Dock                                           |
| ^⌥H (Control-Option-H)                             | Przycisk Home                                           |
| ^⌥H H (Control-Option-H-H)                         | Pokaż pasek wielozadaniowości                            |
| ^⌥I (Control-Option-i)                             | Wybór elementu                                          |
| Escape                                             | Przycisk Wstecz                                          |
| → (Strzałka w prawo)                               | Następny element                                        |
| ← (Strzałka w lewo)                                | Poprzedni element                                       |
| ↑↓ (Strzałka w górę, strzałka w dół)               | Stuknij jednocześnie wybrany element                     |
| ⌥ ↓ (Option-Down arrow)                            | Przewiń w dół                                           |
| ⌥↑ (Option-Up arrow)                               | Przewiń w górę                                          |
| ⌥← or ⌥→ (Option-Left arrow or Option-Right arrow) | Przewiń w lewo lub w prawo                               |
| ^⌥S (Control-Option-S)                             | Włącz lub wyłącz mowę VoiceOver                          |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Przełącz na poprzednią aplikację                         |
| ⌘⇥ (Command-Tab)                                   | Wróć do pierwotnej aplikacji                             |
| ←+→, then Option + ← or Option+→                   | Poruszaj się po Docku                                    |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Skróty Safari

| Skrót                   | Działanie                                          |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Otwórz lokalizację                               |
| ⌘T                      | Otwórz nową kartę                                |
| ⌘W                      | Zamknij bieżącą kartę                            |
| ⌘R                      | Odśwież bieżącą kartę                            |
| ⌘.                      | Zatrzymaj ładowanie bieżącej karty               |
| ^⇥                      | Przełącz na następną kartę                       |
| ^⇧⇥ (Control-Shift-Tab) | Przejdź do poprzedniej karty                     |
| ⌘L                      | Zaznacz pole tekstowe/adresu URL, aby je zmodyfikować |
| ⌘⇧T (Command-Shift-T)   | Otwórz ostatnio zamkniętą kartę (można użyć kilka razy) |
| ⌘\[                     | Cofnij się o jedną stronę w historii przeglądania |
| ⌘]                      | Przejdź o jedną stronę do przodu w historii przeglądania |
| ⌘⇧R                     | Włącz tryb Czytnika                              |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Skróty Mail

| Skrót                      | Działanie                     |
| -------------------------- | ---------------------------- |
| ⌘L                         | Otwórz lokalizację            |
| ⌘T                         | Otwórz nową kartę             |
| ⌘W                         | Zamknij bieżącą kartę         |
| ⌘R                         | Odśwież bieżącą kartę         |
| ⌘.                         | Zatrzymaj ładowanie bieżącej karty |
| ⌘⌥F (Command-Option/Alt-F) | Wyszukaj w skrzynce pocztowej |

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Wydostawanie się z Citrix i innych ograniczonych środowisk pulpitu](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Daj mi przeglądarkę, a dam ci powłokę](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 gestów dostępnych tylko na iPadzie, które warto znać](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Przewodnik po skrótach na iPadzie](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Najlepsze skróty klawiaturowe na iPadzie](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Skróty klawiaturowe na iPadzie](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Pokaż rozszerzenia plików w Eksploratorze Windows](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
