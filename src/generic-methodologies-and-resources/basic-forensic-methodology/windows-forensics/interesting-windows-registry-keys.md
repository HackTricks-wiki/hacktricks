# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Zanimljivi ključevi Windows Registry-ja

{{#include ../../../banners/hacktricks-training.md}}

Košnice Windows Registry-ja jedan su od najbržih načina da pređete sa _šta se dogodilo?_ na _koji korisnik, kada i odakle?_. Za analizu sistema uživo koristite `CurrentControlSet`; pri analizi košnice van mreže najpre utvrdite koji je `ControlSet00x` bio aktivan, umesto da unapred zadate `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Informacije o verziji Windows-a i vlasniku

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: izdanje/verzija Windows-a, vreme instalacije, registrovani vlasnik, naziv proizvoda i drugi metapodaci o verziji.
- `SYSTEM\Select`: povezuje `Current`, `Default` i `LastKnownGood` sa stvarnim vrednostima `ControlSet00x` koje sistem koristi.

### <span class="translation-source-anchor" id="computer-name"></span>Ime računara

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: trenutno ime računara.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Podešavanje vremenske zone

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: podešena vremenska zona i vrednosti povezane sa letnjim računanjem vremena.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Praćenje vremena pristupa

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` pokazuje da li se ažuriraju vremenske oznake poslednjeg pristupa u NTFS-u.
- Da biste ga uključili, koristite: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Detalji o isključivanju

- `SYSTEM\CurrentControlSet\Control\Windows`: vreme poslednjeg isključivanja.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: stariji sistemi mogu da prikazuju i brojače isključivanja.

### <span class="translation-source-anchor" id="network-configuration"></span>Mrežna konfiguracija

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IP adrese interfejsa, DHCP zakupi, podaci o mrežnom prolazu i DNS-u.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: naziv mrežnog profila/SSID i vreme prvog i poslednjeg povezivanja.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` i `...\Unmanaged\{GUID}`: podaci za povezivanje profila, kao što su MAC adresa mrežnog prolaza i DNS sufiks.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: lokalne deljene fascikle koje host objavljuje.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Istorija udaljenog pristupa i mrežnih deljenih resursa

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: MRU lista odlaznih RDP veza (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: istorija odlaznih RDP veza po hostu. Potključevi obično čuvaju `UsernameHint`, a vreme `LastWrite` ključa korisno je za dalje istraživanje.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: mapirani mrežni diskovi, UNC deljeni resursi i tačke montiranja prenosivih medija povezani sa određenim korisnikom.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programi koji se automatski pokreću i zakazana postojanost

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` i `...\Tasks\{GUID}`: metapodaci zakazanog zadatka. Ako zadatak postoji ovde, ali vrednost `SD` nedostaje iz `Tree\<TaskName>`, posumnjajte na prikriveno manipulisanje zadacima u stilu Tarrask i povežite to sa `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Pretrage, unete putanje i MRU-ovi

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: pojmovi za pretragu u Istraživaču datoteka.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: ručno unete putanje u Istraživaču datoteka.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: poslednjih 26 komandi unetih pomoću `Win + R`. `MRUList` čuva njihov redosled.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: nedavno otvoreni dokumenti i fascikle.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: nedavne Office datoteke.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Praćenje aktivnosti korisnika

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: istorija izvršavanja putem grafičkog interfejsa. Nazivi vrednosti su kodirani pomoću ROT13, a binarni podaci obuhvataju brojače pokretanja i vreme poslednjeg pokretanja.<sup>[[1]](#references)</sup>
- Tretirajte `UserAssist` kao snažan potkrepljujući dokaz, a ne kao samostalan zaključak: uglavnom prati aplikacije ili datoteke `.lnk` pokrenute kroz Istraživač datoteka i može da propusti izvršavanje iz komandne linije ili preko servisa. U sistemu Windows 10 i novijim verzijama neki unosi ne znače nužno da je proces u potpunosti pokrenut.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` i `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: savremeni tragovi izvršavanja u sistemu Windows 10/11, sa podacima o SID-u i vremenom poslednjeg izvršavanja. Posebno su korisni za lokalno izvršene binarne datoteke, ali stariji unosi mogu brzo da zastare, a tragovi izvršavanja sa mrežnih deljenih resursa ili prenosivih medija manje su pouzdani.
- Za širi pregled artefakata izvršavanja, kao što su Prefetch, Amcache, ShimCache i SRUM, pogledajte glavni [pregled forenzike sistema Windows](./#programs-executed).

### Shellbags

- Shellbags se čuvaju i u `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` i u `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Unosi u `NTUSER.DAT` naročito su korisni za pregledanje UNC/mrežnih lokacija, dok Windows Vista i novije verzije obično čuvaju shellbags za lokalne/prenosive fascikle u `UsrClass.dat`.
- Mogu da pokažu postojanje fascikle, kretanje kroz nju i postavke prikaza fascikle, čak i nakon njenog brisanja. Pristup arhivskim datotekama nalik onom iz Istraživača datoteka takođe može ostaviti shellbag tragove.<sup>[[1]](#references)</sup>
- Ne dokazuje svaki shellbag uspešan pristup fascikli, zato potvrdite nalaz pomoću LNK datoteka, Jump Lists, vremenskih oznaka ili mapiranja diskova.
- Koristite **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** ili **SBECmd** da biste ih obradili.

### <span class="translation-source-anchor" id="usb-information"></span>Informacije o USB uređajima

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: glavni inventar USB uređaja za masovno skladištenje (proizvođač, proizvod, revizija, serijski broj/instanca uređaja).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: širi inventar USB uređaja, uključujući uređaje koji nisu namenjeni za skladištenje podataka.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: u novijim verzijama sistema Windows 10/11 ovo je posebno važna lokacija za vremenske oznake životnog ciklusa pojedinačnih uređaja, kao što su instalacija, prva instalacija, poslednje povezivanje i poslednje uklanjanje.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: mapira volumene i identifikatore uređaja u slova diskova / GUID-ove volumena. Može da opstane samo poslednje mapiranje za dato slovo diska.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: korisno mesto za proveru serijskih brojeva volumena i metapodataka o prethodnim medijima.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: istorija interakcija sa slovima diskova i deljenim resursima specifična za korisnika.<sup>[[2]](#references)</sup>
- Moderni telefoni i tableti povezani preko MTP/PTP protokola možda se **neće** pojaviti pod `USBSTOR`. Proverite i `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` i `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Da biste povezali uređaj sa korisnikom, krenite od identifikatora uređaja ili volumena i pređite na artefakte specifične za korisnika, kao što su shellbags, LNK-ovi, Jump Lists, `RecentDocs` i `MountPoints2`.<sup>[[2]](#references)</sup>

Za korelaciju sa zapisima evidencije specifičnim za dobavljača pogledajte [događaje praćenja USB uređaja](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Podsetnik za forenziku Windows registra 2026 – Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Forenzika USB uređaja u operativnim sistemima Windows 10 i 11 – ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
