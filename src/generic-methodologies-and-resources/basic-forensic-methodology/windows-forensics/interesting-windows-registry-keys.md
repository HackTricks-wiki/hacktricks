# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Interesujące klucze rejestru systemu Windows

{{#include ../../../banners/hacktricks-training.md}}

Gałęzie rejestru systemu Windows to jeden z najszybszych sposobów, by przejść od _co się stało?_ do _który użytkownik, kiedy i skąd?_. Podczas analizy działającego systemu używaj `CurrentControlSet`; podczas analizy gałęzi w trybie offline najpierw ustal, który `ControlSet00x` był aktywny, zamiast wpisywać na sztywno `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Informacje o wersji i właścicielu systemu Windows

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: edycja i kompilacja systemu Windows, czas instalacji, zarejestrowany właściciel, nazwa produktu i inne metadane kompilacji.
- `SYSTEM\Select`: przypisuje wartości `Current`, `Default` i `LastKnownGood` do rzeczywistych wartości `ControlSet00x` używanych przez system.

### <span class="translation-source-anchor" id="computer-name"></span>Nazwa komputera

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: bieżąca nazwa hosta.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Ustawienie strefy czasowej

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: skonfigurowana strefa czasowa i wartości związane z czasem letnim.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Śledzenie czasu dostępu

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` wskazuje, czy aktualizowane są znaczniki czasu ostatniego dostępu systemu plików NTFS.
- Aby włączyć tę funkcję, użyj: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Szczegóły zamknięcia systemu

- `SYSTEM\CurrentControlSet\Control\Windows`: czas ostatniego zamknięcia systemu.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: starsze systemy mogą również udostępniać liczniki zamknięć.

### <span class="translation-source-anchor" id="network-configuration"></span>Konfiguracja sieci

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: adresy IP interfejsów, dzierżawy DHCP, dane bramy i DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: nazwa/SSID profilu sieciowego oraz czas pierwszego i ostatniego połączenia.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` oraz `...\Unmanaged\{GUID}`: dane korelacyjne profilu, takie jak adres MAC bramy i sufiks DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: foldery lokalne udostępniane przez hosta.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Historia dostępu zdalnego i udziałów sieciowych

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: lista ostatnio używanych miejsc docelowych połączeń wychodzących RDP (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: historia połączeń wychodzących RDP dla poszczególnych hostów. Podklucze często zawierają `UsernameHint`, a czas `LastWrite` klucza może być przydatnym punktem odniesienia.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: zmapowane dyski sieciowe, udziały UNC i punkty montowania nośników wymiennych powiązane z konkretnym użytkownikiem.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programy uruchamiane automatycznie i zaplanowane mechanizmy utrwalania obecności

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` i `...\Tasks\{GUID}`: metadane zaplanowanego zadania. Jeśli zadanie istnieje w tym miejscu, ale brakuje wartości `SD` w `Tree\<TaskName>`, podejrzewaj ukryte manipulacje zadaniami w stylu Tarrask i skoreluj je z `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Wyszukiwania, wpisane ścieżki i listy MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: wyszukiwane frazy w Eksploratorze plików.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: ścieżki ręcznie wpisane w Eksploratorze.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: 26 ostatnich poleceń `Win + R`. `MRUList` zachowuje ich kolejność.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: ostatnio otwierane dokumenty i foldery.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: ostatnio używane pliki pakietu Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Śledzenie aktywności użytkownika

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: historia uruchomień z poziomu interfejsu graficznego. Nazwy wartości są zakodowane metodą ROT13, a dane binarne zawierają liczniki uruchomień i czas ostatniego uruchomienia.<sup>[[1]](#references)</sup>
- Traktuj `UserAssist` jako mocny dowód pomocniczy, a nie samodzielną podstawę rozstrzygnięcia: śledzi głównie aplikacje lub pliki `.lnk` uruchamiane za pośrednictwem Eksploratora i może nie wykrywać uruchomień z wiersza poleceń ani przez usługi. W systemie Windows 10 i nowszych niektóre wpisy nie muszą oznaczać, że proces rzeczywiście się uruchomił.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` i `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: nowoczesne ślady uruchomień w systemie Windows 10/11, zawierające identyfikator SID i czas ostatniego uruchomienia. Są szczególnie przydatne w przypadku plików binarnych uruchamianych lokalnie, ale starsze wpisy mogą szybko zniknąć, a ślady uruchomień z udziałów sieciowych lub nośników wymiennych są mniej wiarygodne.
- Więcej informacji o artefaktach uruchomień, takich jak Prefetch, Amcache, ShimCache i SRUM, znajdziesz w głównym [omówieniu analizy powłamaniowej systemu Windows](./#programs-executed).

### <span class="translation-source-anchor" id="shellbags"></span>Foldery powłoki

- Dane Shellbags są przechowywane zarówno w `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`, jak i w `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Wpisy `NTUSER.DAT` są szczególnie przydatne w przypadku przeglądania ścieżek UNC/sieciowych, natomiast w systemie Windows Vista i nowszych plikiem, w którym zwykle przechowywane są dane Shellbags lokalnych folderów i folderów na nośnikach wymiennych, jest `UsrClass.dat`.
- Mogą wskazywać istnienie folderu, przechodzenie po nim i preferencje widoku folderu, nawet po jego usunięciu. Dostęp do plików archiwów przypominający korzystanie z Eksploratora może również pozostawić ślady Shellbags.<sup>[[1]](#references)</sup>
- Nie każdy ślad Shellbags dowodzi pomyślnego dostępu do folderu, dlatego zweryfikuj go na podstawie plików LNK, list szybkiego dostępu, znaczników czasu lub mapowań woluminów.
- Do analizy użyj **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** lub **SBECmd** .

### <span class="translation-source-anchor" id="usb-information"></span>Informacje o urządzeniach USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: podstawowy wykaz urządzeń pamięci masowej USB (producent, produkt, rewizja, numer seryjny/instancja urządzenia).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: szerszy wykaz urządzeń USB, obejmujący również urządzenia niebędące nośnikami pamięci.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: w nowszych kompilacjach systemu Windows 10/11 jest to ważne miejsce zawierające znaczniki czasu cyklu życia poszczególnych urządzeń, takie jak instalacja, pierwsza instalacja, ostatnie podłączenie i ostatnie odłączenie.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: mapuje woluminy i identyfikatory urządzeń na litery dysków / identyfikatory GUID woluminów. Może przetrwać tylko ostatnie mapowanie dla danej litery dysku.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: przydatny punkt wyjścia do analizy numerów seryjnych woluminów i metadanych dotyczących wcześniej podłączonych nośników.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: historia interakcji użytkownika z literami dysków i udziałami sieciowymi.<sup>[[2]](#references)</sup>
- Nowoczesne telefony i tablety podłączone za pomocą MTP/PTP mogą **nie** pojawiać się w `USBSTOR`. Sprawdź również `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` oraz `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Aby powiązać urządzenie z użytkownikiem, przejdź od identyfikatorów urządzenia lub woluminu do artefaktów przypisanych do użytkownika, takich jak shellbags, pliki LNK, listy szybkiego dostępu, `RecentDocs` i `MountPoints2`.<sup>[[2]](#references)</sup>

Aby skorelować dane z rekordami dzienników specyficznymi dla dostawcy, zobacz [zdarzenia śledzenia urządzeń USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Ściągawka z analizy kryminalistycznej rejestru systemu Windows 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Analiza kryminalistyczna urządzeń USB w systemach Windows 10 i 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
