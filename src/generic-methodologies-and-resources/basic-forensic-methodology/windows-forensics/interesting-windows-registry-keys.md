# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Interessante Windows-registersleutels

{{#include ../../../banners/hacktricks-training.md}}

Windows-registerkorwe is een van die vinnigste maniere om van _wat het gebeur?_ na _watter gebruiker, wanneer en van waar?_ oor te skakel. Vir lewendige ontleding, verkies `CurrentControlSet`; vir ontleding van ’n vanlyn registerkorf, bepaal eers watter `ControlSet00x` aktief was, eerder as om `ControlSet001` hard te kodeer.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows-weergawe- en eienaarsinligting

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: Windows-uitgawe/-bou, installasietyd, geregistreerde eienaar, produknaam en ander boumetadata.
- `SYSTEM\Select`: koppel `Current`, `Default` en `LastKnownGood` aan die werklike `ControlSet00x`-waardes wat deur die stelsel gebruik word.

### <span class="translation-source-anchor" id="computer-name"></span>Rekenaarnaam

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: huidige gasheernaam.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Tydsone-instelling

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: gekonfigureerde tydsone en waardes wat met DST verband hou.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Nasporing van toegangstye

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` dui aan of NTFS-laastoegangtydstempels opgedateer word.
- Om dit te aktiveer, gebruik: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Besonderhede oor afskakeling

- `SYSTEM\CurrentControlSet\Control\Windows`: tyd van die laaste afskakeling.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: ouer stelsels kan ook afskakeltellers blootstel.

### <span class="translation-source-anchor" id="network-configuration"></span>Netwerkkonfigurasie

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: koppelvlak-IP-adresse, DHCP-huurtydperke, poort- en DNS-data.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: netwerkprofielnaam/SSID plus die eerste en laaste verbindingstye.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` en `...\Unmanaged\{GUID}`: profielkorrelasiedata, soos poort-MAC-adres en DNS-agtervoegsel.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: plaaslike gedeelde vouers wat deur die gasheer gepubliseer word.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Geskiedenis van afstandtoegang en netwerkaandele

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: uitgaande RDP-MRU-lys (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: uitgaande RDP-geskiedenis per gasheer. Subsleutels stoor gewoonlik `UsernameHint`, en die sleutel se `LastWrite`-tyd is ’n nuttige vertrekpunt.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: gekoppelde netwerkaandrywers, UNC-aandele en koppelingspunte vir verwyderbare media wat aan ’n spesifieke gebruiker gekoppel is.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programme wat outomaties begin en geskeduleerde volharding

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` en `...\Tasks\{GUID}`: metadata vir geskeduleerde take. As ’n taak hier bestaan, maar die `SD`-waarde in `Tree\<TaskName>` ontbreek, vermoed versteekte peutering aan take in Tarrask-styl en korreleer dit met `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Soektogte, ingetikte paaie en MRU’s

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: soekterme in Lêerverkenner.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: paaie wat met die hand in Lêerverkenner ingetik is.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: die laaste 26 `Win + R`-opdragte. `MRUList` behou hul volgorde.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: dokumente en vouers wat onlangs oopgemaak is.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: onlangse Office-lêers.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Nasporing van gebruikersaktiwiteit

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: geskiedenis van uitvoering deur die GUI. Waardename is met ROT13 geënkodeer, en die binêre data bevat uitvoertellers en die tyd van die laaste uitvoering.<sup>[[1]](#references)</sup>
- Beskou `UserAssist` as sterk ondersteunende bewys, nie as ’n selfstandige gevolgtrekking nie: dit hou hoofsaaklik rekord van programme of `.lnk`-lêers wat deur Lêerverkenner begin is, en kan opdragreël- of diensuitvoering miskyk. Op Windows 10 en nuwer beteken sommige inskrywings nie noodwendig dat die proses volledig uitgevoer is nie.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` en `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: moderne uitvoeringsnasporings in Windows 10/11 met SID-toeskrywing en die tyd van die laaste uitvoering. Dit is veral nuttig vir binêre lêers wat plaaslik uitgevoer is, maar ouer inskrywings kan vinnig verval, en uitvoerings vanaf netwerkaandele/verwyderbare media is minder betroubaar.
- Vir breër uitvoeringsartefakte soos Prefetch, Amcache, ShimCache en SRUM, sien die hoof[oorsig van Windows-forensika](./#programs-executed).

### Shellbags

- Shellbags word in beide `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` en `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` gestoor.<sup>[[1]](#references)</sup>
- `NTUSER.DAT`-inskrywings is veral nuttig vir blaai deur UNC-/netwerkliggings, terwyl Windows Vista en nuwer plaaslike/verwyderbare-vouer-shellbags gewoonlik in `UsrClass.dat` stoor.
- Hulle kan die bestaan en deurkruising van vouers, asook voueraansigvoorkeure, aandui selfs nadat die vouer uitgevee is. Toegang tot argieflêers soos deur Lêerverkenner kan ook shellbag-spore laat.<sup>[[1]](#references)</sup>
- Nie elke shellbag bewys suksesvolle toegang tot ’n vouer nie; bevestig dit dus met LNK’s, springlyste, tydstempels of volumekarterings.
- Gebruik **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** of **SBECmd** om hulle te ontleed.

### <span class="translation-source-anchor" id="usb-information"></span>USB-inligting

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: primêre inventaris van USB-massastoortoestelle (verskaffer, produk, hersiening, reeks-/toestelinstansie).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: breër inventaris van USB-toestelle, insluitend toestelle wat nie vir berging gebruik word nie.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: in onlangse Windows 10/11-bouweergawes is dit ’n waardevolle plek om lewensiklustydstempels per toestel te vind, soos installasie, eerste installasie, laaste aankoms en laaste verwydering.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: koppel volumes en toestelidentifiseerders aan dryfletters/volume-GUID’s. Slegs die laaste koppeling vir ’n gegewe dryfletter kan behoue bly.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: nuttige aanknopingspunt vir volume-reeksnommers en metadata oor vorige media.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: gebruiker-spesifieke geskiedenis van interaksie met dryfletters en netwerkaandele.<sup>[[2]](#references)</sup>
- Moderne fone en tablette wat via MTP/PTP gekoppel is, verskyn dalk **nie** onder `USBSTOR` nie. Gaan ook `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` en `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices` na.<sup>[[2]](#references)</sup>
- Om ’n toestel aan ’n gebruiker te koppel, volg toestel- of volume-identifiseerders na artefakte per gebruiker, soos shellbags, LNK’s, Jump Lists, `RecentDocs` en `MountPoints2`.<sup>[[2]](#references)</sup>

Vir korrelasie met verskafferspesifieke logboekrekords, sien [USB-toestelnasporingsgebeurtenisse](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Windows-registerforensika-kitsgids 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [USB-toestelforensika op Windows 10 en 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
