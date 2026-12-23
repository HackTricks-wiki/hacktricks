# <span class="translation-source-anchor" id="windows-artifacts"></span>Artefakty systemu Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Wybierz według rodzaju dowodów

W przypadku plików EVTX i interpretacji identyfikatorów zdarzeń skorzystaj z [analizy dzienników zdarzeń systemu Windows](windows-event-logs.md#log-locations-and-viewers). W przypadku innych danych systemu Windows wybierz poniżej rodzinę artefaktów.

| Dowód lub zadanie | Zacznij tutaj |
| --- | --- |
| Powiadomienia, oś czasu, Recall lub stan Notatnika | [Artefakty aktywności aplikacji](#generic-windows-artifacts) |
| Usunięte pliki, kopie w tle lub odzyskiwanie plików pakietu Office | [Kopie zapasowe plików](#file-backups) |
| Ostatnio używane dokumenty i listy szybkiego dostępu | [Elementy powłoki](#shell-items) |
| Historia urządzeń wymiennych | [Artefakty USB i SetupAPI](#use-of-windows-usbs) |
| Magazyny poczty i załączniki | [Artefakty poczty e-mail](#emails) |
| Bazy danych miniatur | [Miniatury obrazów](#image-thumbnails) |
| Analiza plików rejestru | [Lokalizacje plików rejestru, narzędzia i sygnatury czasowe](#windows-registry-information) |
| Uruchamiane programy i spis aplikacji | [Uruchomione programy](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Ogólne artefakty systemu Windows

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Powiadomienia w systemie Windows 10

Baza danych powiadomień użytkownika znajduje się w `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (na przykład `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). We wczesnych wydaniach systemu Windows 10 używano `appdb.dat`; aktualizacja rocznicowa (1607) wprowadziła `wpndatabase.db`. Baza danych SQLite zawiera tabelę `Notification` z treścią powiadomień i polami czasu, jednak zakres przechowywanych i dostępnych danych zależy od wydania oraz zasad czyszczenia.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Oś czasu

Oś czasu systemu Windows to funkcja historii aktywności, która może zawierać wpisy dotyczące obsługiwanych aplikacji, dokumentów i innych działań użytkownika; zakres danych zależy od aplikacji i wersji systemu Windows.<sup>[[4]](#references)</sup>

Baza danych znajduje się w `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Można ją otworzyć w SQLite lub przeanalizować za pomocą [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), a wyniki przejrzeć w [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Migawki funkcji Windows Recall (komputery Copilot+)

Funkcja Recall jest dostępna jako opcja na obsługiwanych komputerach Copilot+ z systemem Windows 11. W bieżących kompilacjach migawki i ich indeks są szyfrowane kluczami powiązanymi z usługą Windows Hello i enklawą VBS. Nie traktuj kopii offline magazynu jako zwykłej bazy danych SQLite; podgląd z 2024 r. i wydana wersja mają różne właściwości dostępu.<sup>[[60]](#references)</sup>

W przypadku **aktywnej, włączonej sesji Recall** proces renderowania `AIXHost.exe` tego samego użytkownika stanowi odrębną powierzchnię dostępu. Weryfikacja koncepcji TotalRecall Reloaded wstrzykuje bibliotekę DLL do tego procesu i wywołuje interfejsy COM funkcji Recall. Wyodrębnienie pełnej historii nadal wymaga uwierzytelnienia użytkownika za pomocą Windows Hello; nie jest to odszyfrowanie w trybie offline ani obejście Windows Hello. Badacz udokumentował narzędzie w systemie Windows 11 ARM64, dlatego przed użyciem sprawdź jego zgodność z docelową kompilacją.<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` używa `GetRecentCaptureThumbnail`, aby bez Windows Hello pobrać dużą wersję ostatniego zrzutu. Po autoryzacji opcja `--wait` może wyodrębnić zrzuty ekranu, tekst OCR i metadane poszczególnych zrzutów, w tym informacje o aplikacji i oknie. Wyniki są zapisywane w katalogu `extraction_*` z sygnaturą czasową. Są to ustalenia zależne od kompilacji, uzyskane podczas testowania koncepcji, a nie gwarancja, że funkcja Recall jest włączona ani że przechwycono każdy ekran.<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Stan sesji Notatnika w systemie Windows 11 (niezapisany tekst)

W kompilacjach systemu Windows 11 z włączonym przywracaniem kart i sesji aplikacja Notatnik z pakietu przechowuje stan użytkownika w `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` może zawierać tekst niezapisanej karty lub niezapisane zmiany w karcie powiązanej z plikiem, nawet jeśli tego tekstu nie ma w zapisanym pliku. `WindowState` określa kolejność otwartych kart i aktywną kartę. Dzięki temu pliki stanu są przydatnym źródłem po uzyskaniu dostępu do notatek w wersji roboczej, skryptów i przypadkowo wklejonych sekretów; nie jest to to samo co starsze [odzyskiwanie tekstu z zrzutu pamięci Notatnika](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[62]](#references)</sup>

Skopiuj **całe** katalogi `TabState` i `WindowState` przed otwarciem, zamknięciem lub edycją Notatnika: te czynności mogą zapisać lub usunąć niezapisane fragmenty edycji.<sup>[[62]](#references)</sup> Następnie przeanalizuj kopie offline za pomocą narzędzia [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), które tworzy pliki CSV z danymi kart i stanu okna, a w wersji nieminimalnej — wizualizacje fragmentów edycji.<sup>[[63]](#references)</sup> Sprawdź zarówno odzyskaną zawartość kart, jak i fragmenty edycji: usunięty tekst może nadal znajdować się w tych drugich, nawet jeśli bieżąca karta wygląda niewinnie.<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Przed interpretacją braku danych sprawdź **wersję aplikacji Notatnik i jej ustawienia** : przechowywanie stanu sesji może być wyłączone.<sup>[[62]](#references)</sup> W kartach sformatowanych w Markdown bieżąca zawartość jest zapisywana bez wcześniejszych niezapisanych fragmentów po każdym naciśnięciu klawisza, więc odtworzenie edycji jest niedostępne.<sup>[[65]](#references)</sup> Badania dotyczące Notatnika w wersji 11.2508.38.0 wykazały również, że karty z zapisanymi plikami nie udostępniają już poprzednich pól `file_content`, skrótu ani czasu ostatniego zapisu; nie zakładaj, że każda kompilacja zachowuje cały zapisany plik.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (alternatywne strumienie danych)

Pliki pobrane spoza lokalnej granicy zaufania mogą zawierać **alternatywny strumień danych `Zone.Identifier`**, który zapisuje informacje o strefie i może zawierać metadane pochodzenia, takie jak adres URL. Jego obecność i pola zależą od programu, który go utworzył, oraz zasad systemowych.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Kopie zapasowe plików**

### <span class="translation-source-anchor" id="recycle-bin"></span>Kosz

W systemie Vista i nowszych **Kosz** można znaleźć w folderze **`$Recycle.bin`** w katalogu głównym dysku (na przykład `C:\$Recycle.bin`).\
Po usunięciu pliku w tym folderze tworzone są 2 konkretne pliki:

- `$I{id}`: informacje o pliku, w tym czas usunięcia i oryginalna ścieżka
- `$R{id}`: zawartość pliku

![Kopie zapasowe plików — Kosz: $R{id}: zawartość pliku](<../../../images/image (1029).png>)

Mając te pliki, możesz użyć narzędzia [**Rifiuti2**](https://github.com/abelcheung/rifiuti2), aby wyodrębnić oryginalną ścieżkę i czas usunięcia (użyj wersji odpowiedniej dla docelowego wydania systemu Windows).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Kopie zapasowe plików — Kosz: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Kopie w tle woluminów

Usługa Volume Shadow Copy (VSS) może tworzyć migawki woluminów z określonego momentu, gdy pliki są używane; kopia w tle nie zastępuje obrazu kryminalistycznego.<sup>[[8]](#references)</sup>

Metadane kopii są zwykle powiązane z katalogiem `\System Volume Information` w katalogu głównym woluminu, a identyfikatory różnią się w zależności od systemu:

![Kosz — kopie w tle woluminów: kopie zapasowe te zwykle znajdują się w katalogu System Volume Information w katalogu głównym systemu plików, a ich nazwy składają się z identyfikatorów UID widocznych na...](<../../../images/image (94).png>)

Po zamontowaniu obrazu za pomocą odpowiedniego narzędzia kryminalistycznego [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) może wyliczyć dostępne migawki VSS oraz przeglądać znajdujące się w nich pliki lub je kopiować.<sup>[[9]](#references)</sup>

![Kosz — kopie w tle woluminów: po zamontowaniu obrazu kryminalistycznego za pomocą ArsenalImageMounter można użyć narzędzia ShadowCopyView do sprawdzenia kopii w tle, a nawet wyodrębnienia plików...](<../../../images/image (576).png>)

Konfiguracja modułu zapisującego rejestr VSS obejmuje `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, które może wskazywać pliki i klucze wykluczane z kopii zapasowej:<sup>[[10]](#references)[[11]](#references)</sup>

![Kosz: kopie w tle woluminów — wpis rejestru HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore zawiera pliki i klucze, których nie należy uwzględniać w kopii zapasowej](<../../../images/image (254).png>)

Klucz `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` zawiera również konfigurację usługi VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Pliki pakietu Office zapisane automatycznie

Lokalizacje funkcji Autoodzyskiwanie różnią się zależnie od aplikacji pakietu Office, wersji i konfiguracji. W przypadku programu Word firma Microsoft podaje `%APPDATA%\Microsoft\Word` jako domyślną lokalizację; sprawdź ustawienia aplikacji, aby ustalić aktywną ścieżkę.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Elementy powłoki

Element powłoki zawiera informacje o sposobie uzyskiwania dostępu do innego pliku.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Ostatnio używane dokumenty (LNK)

System Windows często tworzy skróty do ostatnio używanych elementów, gdy użytkownik otwiera element lub uzyskuje do niego dostęp w inny sposób:

- Win7–Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

Dostęp do folderu może również spowodować utworzenie łączy do tego folderu i powiązanych folderów nadrzędnych.

Te pliki łączy mogą zawierać typ elementu docelowego, jego znaczniki czasu MAC, informacje o woluminie oraz ścieżkę do elementu docelowego. Te metadane mogą pomóc w identyfikacji usuniętego elementu docelowego, ale sam artefakt nie stanowi dowodu, że określony użytkownik otworzył ten element.<sup>[[13]](#references)[[14]](#references)</sup>

Własne znaczniki czasu systemu plików pliku LNK różnią się od osadzonych w nim znaczników czasu elementu docelowego. Nie należy uznawać utworzenia łącza za pierwsze użycie ani jego modyfikacji za ostatnie użycie bez potwierdzenia w innych artefaktach; format przechowuje znaczniki czasu elementu docelowego oddzielnie od znaczników czasu pliku łącza.<sup>[[13]](#references)[[14]](#references)</sup>

Istniejące łącze [**LinkParser**](http://4discovery.com/our-tools/) pozostawiono jako opcję historyczną, ale podczas weryfikacji dokumentacja była niedostępna. W przypadku udokumentowanego parsera wiersza poleceń użyj [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Te narzędzia zwykle udostępniają dwa zestawy znaczników czasu:

- **Znaczniki czasu elementu docelowego:**
  1. Data modyfikacji pliku
  2. Data dostępu do pliku
  3. Data utworzenia pliku
- **Znaczniki czasu pliku łącza:**
  1. Data modyfikacji łącza
  2. Data dostępu do łącza
  3. LinkCreationDate.

Pierwszy zestaw odnosi się do elementu docelowego, a drugi do samego pliku LNK. Interpretuj oba w świetle dokumentacji parsera i kontekstu systemu plików.<sup>[[14]](#references)[[15]](#references)</sup>

Te same informacje można uzyskać, uruchamiając narzędzie wiersza poleceń systemu Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

W tym przypadku informacje zostaną zapisane w pliku CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Listy Jump Lists

Listy Jump Lists są tworzone dla poszczególnych aplikacji i zawierają ostatnie elementy lub elementy związane z określonymi zadaniami; mogą być automatyczne lub niestandardowe.<sup>[[13]](#references)</sup>

Automatyczne listy Jump Lists są przechowywane w `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` i używają nazw takich jak `{id}.automaticDestinations-ms`, gdzie identyfikator wskazuje aplikację.

Niestandardowe listy Jump Lists są przechowywane w `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; aplikacja kontroluje, które wpisy dotyczące zadań lub elementów tworzy.

Czasy utworzenia i modyfikacji w systemie plików opisują plik Jump List, a nie automatycznie pierwszy i ostatni dostęp do każdego wymienionego elementu docelowego. Skoreluj przeanalizowane wpisy ze znacznikami czasu pliku i innymi artefaktami.<sup>[[13]](#references)</sup>

Listy Jump Lists można sprawdzić za pomocą [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Ostatnie dokumenty (LNK) — listy Jump Lists: listy Jump Lists można sprawdzić za pomocą JumplistExplorer](<../../../images/image (168).png>)

(_Pamiętaj, że znaczniki czasu podawane przez JumplistExplorer dotyczą samego pliku Jump List_)

### <span class="translation-source-anchor" id="shellbags"></span>Foldery powłoki

[**Skorzystaj z tego łącza, aby dowiedzieć się, czym są shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Korzystanie z urządzeń USB w systemie Windows

Korzystanie z USB można czasem potwierdzić za pomocą artefaktów tworzonych podczas uzyskiwania dostępu do plików z nośników wymiennych, w tym:

- Folder Ostatnie w systemie Windows
- Folder Ostatnie w pakiecie Microsoft Office
- Listy Jump Lists

Narzędzia takie jak [**USBDetective**](https://usbdetective.com) korelują te artefakty z danymi o urządzeniach USB, ale dostępność artefaktów zależy od wersji systemu Windows i aplikacji.<sup>[[18]](#references)</sup>

W testach opisanych dla systemów Windows XP i Windows 7 w procesach MTP niektóre pliki LNK wskazywały folder `WPDNSE`, a nie pierwotną ścieżkę.<sup>[[16]](#references)</sup>

![Shellbags — korzystanie z urządzeń USB w systemie Windows: pamiętaj, że niektóre pliki LNK zamiast wskazywać pierwotną ścieżkę, wskazują folder WPDNSE](<../../../images/image (218).png>)

W badaniu zaobserwowano kopie w lokalizacji `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; w przeprowadzonych testach zawartość tymczasowa nie przetrwała ponownego uruchomienia, a identyfikator GUID można było skorelować z danymi shellbagów. Należy traktować to jako zachowanie zależne od systemu operacyjnego, urządzenia i aplikacji, a nie jako regułę uniwersalną.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Informacje z rejestru

[Sprawdź tę stronę, aby dowiedzieć się,](interesting-windows-registry-keys.md#usb-information) które klucze rejestru zawierają interesujące informacje o podłączonych urządzeniach USB.

### setupapi

W systemie Vista i nowszych sprawdź plik `C:\Windows\inf\setupapi.dev.log`, aby znaleźć informacje o instalowaniu urządzeń. Nagłówki sekcji zawierają znaczniki czasu `Section start`; dokumentują one przebieg instalacji i należy je zestawiać z innymi dowodami podłączenia, a nie traktować jako dokładnego czasu fizycznego podłączenia urządzenia.<sup>[[17]](#references)</sup>

![Informacje z rejestru — setupapi: sprawdź plik C: Windows inf setupapi.dev.log, aby uzyskać znaczniki czasu podłączenia USB (wyszukaj Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) można wykorzystać do uzyskania informacji o urządzeniach USB, które zostały podłączone do obrazu.<sup>[[18]](#references)</sup>

![setupapi — USB Detective: USBDetective można wykorzystać do uzyskania informacji o urządzeniach USB, które zostały podłączone do obrazu](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Czyszczenie Plug and Play

Zaplanowane zadanie znane jako `Plug and Play Cleanup` usuwa nieaktualne wersje sterowników. Definicja zadania systemu Windows 10 opisana przez Adama Harrisona obejmuje również sterowniki nieaktywne od 30 dni, więc ślady sterowników urządzeń wymiennych mogą zostać usunięte; przed uogólnieniem tego zachowania sprawdź lokalną definicję zadania i kompilację systemu Windows.<sup>[[1]](#references)</sup>

Zadanie znajduje się pod następującą ścieżką: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Definicja XML zaplanowanego zadania Czyszczenie Plug and Play w systemie Windows](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Kluczowe składniki i ustawienia zadania:**

- **pnpclean.dll**: ta biblioteka DLL odpowiada za właściwy proces czyszczenia.
- **UseUnifiedSchedulingEngine**: ustawiona na `TRUE`, co oznacza użycie ogólnego mechanizmu planowania zadań.
- **Ustawienia konserwacji**:
  - **Period („P1M”)**: poleca Harmonogramowi zadań uruchamiać zadanie czyszczenia co miesiąc w ramach regularnej konserwacji automatycznej.
  - **Deadline („P2M”)**: poleca Harmonogramowi zadań uruchomić zadanie w ramach awaryjnej konserwacji automatycznej, jeśli zadanie nie powiedzie się przez dwa kolejne miesiące.

Ta konfiguracja planuje regularną konserwację i ponawia próbę po kolejnych niepowodzeniach; dokładny plik XML i działanie zależą od wersji systemu.<sup>[[1]](#references)</sup>

**Więcej informacji:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Adresy e-mail

Wiadomości e-mail zawierają **2 interesujące elementy: nagłówki i treść** . W **nagłówkach** można znaleźć takie informacje, jak:

- **Kto** wysłał wiadomość e-mail (adres e-mail, adres IP, serwery pocztowe, przez które wiadomość została przekierowana)
- **Kiedy** wysłano e-mail?

Ponadto nagłówki `References` i `In-Reply-To` mogą zawierać identyfikatory wiadomości używane do powiązania odpowiedzi z wątkiem.<sup>[[59]](#references)</sup>

![Porządkowanie danych Plug and Play — e-maile: Kiedy wysłano e-mail?](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Aplikacja Poczta systemu Windows

Ta aplikacja zapisuje treść wiadomości e-mail w dodatkowych plikach tekstowych lub HTML w ścieżkach takich jak `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; dokładny układ ponumerowanych folderów i plików może się różnić w zależności od artefaktu.<sup>[[58]](#references)</sup>

**Metadane** wiadomości e-mail i **kontakty** można znaleźć w **bazie danych ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[58]](#references)</sup>

`store.vol` używa formatu Extensible Storage Engine (ESE). Pracuj na kopii i użyj parsera ESE, takiego jak [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); jeśli narzędzie wymaga rozszerzenia `.edb`, zmień nazwę tylko kopii, i przed poleganiem na tabeli `Message` sprawdź schemat tabeli.<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

Podczas sprawdzania właściwości MAPI programu Outlook do kanonicznych właściwości należą:

- `PidTagClientSubmitTime`: czas UTC, w którym klient wysłał wiadomość.
- `PidTagConversationIndex`: względna pozycja wiadomości w wątku konwersacji.
- `PidTagEntryId`: identyfikator obiektu wiadomości.
- `PidTagMessageFlags`: flagi stanu, takie jak wysłana, przeczytana, nieprzeczytana lub zawierająca załączniki.
- `PidTagLastVerbExecuted`: ostatnia operacja zarejestrowana dla wiadomości, na przykład otwarcie, odpowiedź lub przekazanie dalej.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Lokalizacje plików danych programu Outlook różnią się w zależności od wersji i typu konta. Firma Microsoft podaje następujące typowe lokalizacje plików PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (Windows XP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Ścieżka rejestru `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` może wskazywać profil programu Outlook i powiązaną konfigurację plików danych.

Pliki PST mogą zawierać wiadomości, kontakty, dane kalendarza i inne elementy programu Outlook. Możesz przejrzeć kopię za pomocą [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[50]](#references)</sup>

![Aplikacja Poczta systemu Windows — Microsoft Outlook: plik PST można otworzyć za pomocą narzędzia Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Pliki OST programu Microsoft Outlook

**Plik OST** jest lokalną pamięcią podręczną kont Exchange lub Microsoft 365; tryb buforowanej wymiany Exchange nie dotyczy kont POP ani IMAP. Okres przechowywania wiadomości offline można skonfigurować i domyślnie często wynosi 12 miesięcy, natomiast limity rozmiaru plików PST/OST są odrębnymi ustawieniami, które również można skonfigurować. Do wyświetlenia pliku OST można użyć narzędzia [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Odzyskiwanie załączników

Utracone załączniki można czasem odzyskać z:

- W przypadku starszych konfiguracji Outlook/IE: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- W przypadku nowszych konfiguracji Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Pliki MBOX programu Thunderbird

**Thunderbird** przechowuje dane profilu w lokalizacji `%APPDATA%\Thunderbird\Profiles`; foldery poczty zwykle używają plików mbox bez rozszerzenia, znajdujących się w katalogach `Mail` lub `ImapMail` przypisanych do danego konta.<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>Miniatury obrazów

- **Windows XP**: Podglądy miniatur były zwykle przechowywane w plikach `thumbs.db` dla poszczególnych folderów.
- **Foldery sieciowe**: Plik `thumbs.db` może być nadal tworzony dla folderu UNC, gdy włączono odpowiednie działanie miniatur; nie należy zakładać, że jest tworzony w każdej wersji systemu Windows ani przy każdej konfiguracji zasad.
- **Windows Vista i nowsze**: Systemowa pamięć podręczna miniatur jest scentralizowana w lokalizacji `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`, gdzie znajdują się pliki takie jak **thumbcache_xxx.db**. Program [**Thumbsviewer**](https://thumbsviewer.github.io) może analizować starsze pliki `Thumbs.db`, natomiast [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) może analizować nowoczesne bazy danych pamięci podręcznej miniatur.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Informacje o rejestrze systemu Windows

Rejestr systemu Windows, przechowujący dane konfiguracyjne systemu i użytkowników, znajduje się w plikach gałęzi w lokalizacjach:

- `%WINDIR%\System32\Config` — dla gałęzi komputera obsługujących różne podklucze `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` — dla gałęzi `HKEY_CURRENT_USER` użytkownika.
- Niektóre starsze instalacje systemu Windows zawierają kopie w lokalizacji `%WINDIR%\System32\Config\RegBack\`; system Windows 10 w wersji 1803 i nowszych nie zapełnia automatycznie tego katalogu, chyba że włączono okresowe tworzenie kopii zapasowych.<sup>[[34]](#references)[[35]](#references)</sup>
- Dane powłoki i rejestracji klas dla poszczególnych użytkowników są również często przechowywane w `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` w nowoczesnych wersjach systemu Windows.<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Narzędzia

Niektóre narzędzia przydają się do analizowania gałęzi rejestru; przed poleganiem na wynikach należy sprawdzić, jakie formaty gałęzi i wersje obsługuje dane narzędzie:

- **Edytor rejestru**: Jest zainstalowany w systemie Windows. To graficzny interfejs umożliwiający przeglądanie rejestru systemu Windows w bieżącej sesji.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Umożliwia wczytanie pliku rejestru i przeglądanie go za pomocą graficznego interfejsu. Zawiera również zakładki wskazujące klucze z interesującymi informacjami.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): To również narzędzie z graficznym interfejsem, które umożliwia przeglądanie wczytanego rejestru. Zawiera także wtyczki wskazujące interesujące informacje w jego obrębie.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Kolejna aplikacja z graficznym interfejsem, umożliwiająca wyodrębnianie informacji z wczytanej gałęzi rejestru.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Odzyskiwanie usuniętego elementu

Usunięte komórki uli rejestru mogą pozostać do czasu ponownego wykorzystania ich miejsca, ale możliwość ich odzyskania zależy od stanu ula i parsera; odzyskane usunięte klucze należy traktować jako dowody wymagające weryfikacji, a nie jako pewne zapisy.

### <span class="translation-source-anchor" id="last-write-time"></span>Czas ostatniego zapisu

Klucze rejestru mają znacznik czasu ostatniego zapisu; system Windows udostępnia go dla klucza lub dowolnego z jego wpisów wartości, więc wartość nie musi mieć własnego, niezależnego znacznika czasu modyfikacji.<sup>[[52]](#references)</sup>

### SAM

Ul **SAM** zawiera dane lokalnych kont użytkowników i grup, w tym skróty haseł chronione materiałem klucza rozruchowego systemu.<sup>[[38]](#references)[[39]](#references)</sup>

W `SAM\Domains\Account\Users` można znaleźć identyfikatory kont oraz niektóre pola dotyczące logowania i zasad. Wyodrębnienie skrótów haseł w trybie offline wymaga również ula `SYSTEM`, aby odzyskać odpowiedni materiał klucza rozruchowego.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Interesujące wpisy w rejestrze systemu Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Uruchamiane programy

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Podstawowe procesy systemu Windows

Istniejący [wpis o typowych procesach systemu Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) pozostaje dostępny jako materiał uzupełniający; twierdzenia dotyczące zachowania procesów należy weryfikować w aktualnej dokumentacji systemu Windows i na podstawie lokalnych dowodów.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Ostatnio używane aplikacje w systemie Windows

W wersjach systemu Windows 10, które udostępniają ten artefakt, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` zawiera podklucze dla poszczególnych aplikacji z polami, takimi jak czas ostatniego użycia i liczba uruchomień; artefakt usunięto w nowszych wydaniach, dlatego sprawdź kompilację docelową.<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Menedżer aktywności w tle)

W systemach udostępniających Background Activity Moderator sprawdź ścieżkę `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` lub nowszą `...\bam\State\UserSettings\{SID}`. Wartości są powiązane z identyfikatorem SID użytkownika i mogą zawierać śledzone ścieżki do plików wykonywalnych oraz dane o uruchomieniu podobne do FILETIME; artefakt zależy od wersji i należy potwierdzić go innymi dowodami.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Prefetch systemu Windows

Funkcja Prefetch buforuje zasoby i metadane uruchamiania, aby programy mogły uruchamiać się szybciej.

Pliki Prefetch są przechowywane jako pliki `.pf` w katalogu `C:\Windows\Prefetch`; format, okres przechowywania i limity liczby plików różnią się w zależności od wersji systemu Windows. Microsoft podaje, że w systemach Windows 8 i nowszych przechowywanych jest osiem ostatnich czasów uruchomienia oraz maksymalnie 1024 pliki, dlatego starszych podsumowań opartych na stałych limitach nie należy uogólniać.<sup>[[13]](#references)</sup>

Nazwa pliku zwykle ma postać `{program_name}-{hash}.pf`, a skrót jest wyliczany na podstawie kontekstu uruchomienia, takiego jak ścieżka i argumenty; system Windows 10 i nowsze mogą kompresować plik. Obecność pliku jest przydatnym dowodem uruchomienia, ale sama w sobie nie dowodzi, że program uruchomił użytkownik; należy ją zestawić z innymi artefaktami.<sup>[[13]](#references)</sup>

Do analizy tych plików można użyć narzędzia [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), które obsługuje analizę katalogów, eksport do CSV/HTML oraz dekompresję odpowiednich plików Prefetch z systemu Windows 10.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Background Activity Moderator) — Prefetch systemu Windows: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** uzupełnia Prefetch, wykorzystując historyczne wzorce użycia w celu przyspieszenia ładowania. W systemach, które je tworzą, pliki bazy danych zwykle znajdują się w lokalizacji `C:\Windows\Prefetch\Ag*.db`; format i obecność zależą od wersji.<sup>[[41]](#references)</sup>

Te bazy danych mogą zawierać nazwy aplikacji, liczbę użyć, dostępne pliki lub woluminy, ścieżki i zakresy czasu, ale nie należy traktować ich jako dokładnego dziennika uruchomień.<sup>[[41]](#references)</sup>

Zachowano istniejący odnośnik [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) jako potencjalny parser; przed użyciem należy sprawdzić jego aktualną dostępność i obsługiwane formaty wyjściowe w dokumentacji narzędzia.

### SRUM

**Monitor użycia zasobów systemowych** (SRUM) rejestruje wykorzystanie zasobów przez aplikacje i użytkowników. Został wprowadzony w systemie Windows 8 i przechowuje dane w bazie ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Zawiera następujące informacje:

- AppID i ścieżka
- Użytkownik/SID powiązany z rekordem
- Wysłane bajty
- Odebrane bajty
- Interfejs sieciowy
- Czas trwania połączenia
- Czas trwania procesu

Częstotliwość gromadzenia danych i okres ich przechowywania zależą od implementacji; nie należy zakładać, że każdy rekord odpowiada dokładnemu 60-minutowemu przedziałowi działania.<sup>[[13]](#references)</sup>

Dane można wyodrębnić i przejrzeć za pomocą narzędzia [**srum_dump**](https://github.com/MarkBaggett/srum-dump), korzystając z opcji opisanych w dokumentacji aktualnej wersji narzędzia.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, znana również jako **ShimCache**, jest częścią infrastruktury zgodności aplikacji systemu Windows i zapisuje metadane plików na potrzeby podejmowania decyzji dotyczących zgodności. Ścieżka do gałęzi rejestru, format rekordów, pojemność przechowywanych danych i dostępne pola różnią się w zależności od wersji systemu Windows; we współczesnych wersjach ShimCache samo w sobie nie dowodzi, że użytkownik uruchomił plik. Przeanalizuj odpowiednią gałąź rejestru `SYSTEM` za pomocą narzędzia [**AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) i porównaj jego wyniki z innymi artefaktami uruchomień.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM — AppCompatCache (ShimCache): do analizy zapisanych informacji zaleca się użycie narzędzia AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

Plik **Amcache.hve** jest gałęzią rejestru zawierającą wykaz aplikacji i plików zaobserwowanych przez system Windows. Zwykle znajduje się w lokalizacji `C:\Windows\AppCompat\Programs\Amcache.hve`.

Może zawierać wpisy dotyczące plików powiązanych i niepowiązanych, ścieżki oraz wartości SHA1, ale jego obecność jest dowodem inwentaryzacyjnym i sama w sobie nie dowodzi, że proces został uruchomiony.<sup>[[13]](#references)[[44]](#references)</sup>

Aby wyodrębnić i przeanalizować **Amcache.hve**, użyj narzędzia [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). To polecenie analizuje plik hive i zapisuje wynik w formacie CSV.<sup>[[44]](#references)</sup>

Na przykład:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Wśród wygenerowanych plików CSV przydatny podczas badania plików niepowiązanych z rozpoznanym programem może być plik `Amcache_Unassociated file entries`.<sup>[[44]](#references)</sup>

### RecentFileCache

W systemach Windows 7 plik `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` może zawierać informacje o ostatnio zaobserwowanych plikach binarnych; jego dostępność i znaczenie zależą od wersji systemu.

Do analizy tego pliku można użyć narzędzia [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser).<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Zadania zaplanowane

Ślady zaplanowanych zadań można znaleźć w `C:\Windows\System32\Tasks` w przypadku nowszych zadań oraz w `C:\Windows\Tasks` w przypadku starszych zadań, w plikach `.job`; sprawdź format definicji zadania odpowiedni dla danego systemu operacyjnego.<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Usługi

Baza danych Menedżera kontroli usług znajduje się w `SYSTEM\CurrentControlSet\Services` (w przypadku pliku SYSTEM hive w trybie offline sprawdź odpowiadający mu klucz zestawu sterowania); zawiera konfigurację usług i sterowników, taką jak ścieżki plików wykonywalnych i typy uruchamiania.<sup>[[55]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Microsoft Store**

Zainstalowane aplikacje ze Sklepu Windows mogą być reprezentowane w lokalizacji `\ProgramData\Microsoft\Windows\AppRepository\`, w tym w bazie danych **`StateRepository-Machine.srd`**. Schemat i ścieżki różnią się w zależności od wersji systemu Windows.<sup>[[54]](#references)</sup>

Baza danych może zawierać identyfikatory aplikacji, numery pakietów i wyświetlane nazwy. Luki w identyfikatorach same w sobie nie dowodzą, że aplikacja została odinstalowana; należy potwierdzić to na podstawie stanu pakietu i rejestru.

Rejestracje pakietów mogą również pojawiać się w lokalizacji `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Firma Microsoft dokumentuje zależny od wersji podklucz `Deprovisioned` dotyczący usuniętych aplikacji udostępnionych; nie zakładaj, że podklucz `Deleted` istnieje w każdej kompilacji.<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Oczyszczanie funkcji Plug and Play w systemie Windows](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com — Badanie typowych procesów systemu Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Kryminalistyczne spojrzenie na powiadomienia w systemie Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Narzędzia kryminalistyczne Erica Zimmermana](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier i alternatywne strumienie danych](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Usługa kopiowania woluminów w tle](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Operacje tworzenia i przywracania kopii zapasowej rejestru przy użyciu VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Klucze rejestru do tworzenia i przywracania kopii zapasowych](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Problem z wydajnością programu Word w lokalizacji funkcji Autoodzyskiwania](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Podręcznik reagowania na incydenty](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: binarny format pliku łącza powłoki](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Analiza kryminalistyczna USB MTP: identyfikowanie śladów eksfiltracji danych](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Wpisy w dzienniku instalacji urządzeń SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID i powiązane typy](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Znajdowanie i przenoszenie plików danych programu Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Włączanie trybu buforowanej wymiany](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Synchronizowany jest tylko podzbiór elementów](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Konfigurowanie limitów rozmiaru plików danych programu Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Profile — gdzie Thunderbird przechowuje dane użytkownika](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Ustawienia konta Thunderbird i katalogi mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Interfejs IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Przeglądarka miniatur](https://thumbsviewer.github.io)
- [33] [Przeglądarka pamięci podręcznej miniatur](https://thumbcacheviewer.github.io)
- [34] [Ul rejestru](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Rejestr systemowy nie jest kopią zapasową RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Odzyskiwanie rejestru systemu Windows](https://www.mitec.cz/wrr.html)
- [38] [Zdalna edycja rejestru](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Techniczny przegląd haseł](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Ślady Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Moderator aktywności w tle](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [Rejestr — RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Funkcja szybkiego drukowania przestała drukować załączniki PDF w programie Outlook na komputer](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Pliki rejestru systemu Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Przeglądarka plików PST Kernel](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Przeglądarka plików OST Kernel](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [Zapobieganie ponownemu pojawianiu się usuniętych aplikacji podczas aktualizacji](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT: wyniki testów FTK i Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [Baza danych zainstalowanych usług](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [Zadania](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [Zaplanowane zadania kończą się błędem „Usługa Harmonogram zadań jest niedostępna”](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [Nawigowanie po bazie danych Poczty systemu Windows](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322: format wiadomości internetowych](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [Zarządzanie funkcją Recall na komputerach klienckich z systemem Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [Czy to okno Notatnika systemu Windows jest naprawdę puste?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [Biblioteka stanu Notatnika i WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [Eksplorowanie artefaktów systemu Windows: pliki Notatnika](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Obsługa Markdown w Notatniku systemu Windows](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
