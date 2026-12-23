# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Vifunguo vya Kuvutia vya Usajili wa Windows

{{#include ../../../banners/hacktricks-training.md}}

Mizinga ya Usajili wa Windows ni mojawapo ya njia za haraka zaidi za kutoka kwenye _nini kilitokea?_ na kufikia _ni mtumiaji gani, lini, na kutoka wapi?_. Kwa uchanganuzi wa mfumo unaoendelea, pendelea `CurrentControlSet`; kwa uchanganuzi wa hive nje ya mtandao, kwanza tambua ni `ControlSet00x` ipi iliyokuwa amilifu badala ya kuweka `ControlSet001` moja kwa moja.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Taarifa za Toleo la Windows na Mmiliki

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: toleo/build ya Windows, muda wa usakinishaji, mmiliki aliyesajiliwa, jina la bidhaa na metadata nyingine za build.
- `SYSTEM\Select`: huunganisha `Current`, `Default` na `LastKnownGood` na thamani halisi za `ControlSet00x` zinazotumiwa na mfumo.

### <span class="translation-source-anchor" id="computer-name"></span>Jina la Kompyuta

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: jina la sasa la seva pangishi.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Mpangilio wa Saa za Eneo

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: saa za eneo zilizosanidiwa na thamani zinazohusiana na DST.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Ufuatiliaji wa Muda wa Ufikiaji

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` huonyesha ikiwa mihuri ya muda ya ufikiaji wa mwisho ya NTFS inasasishwa.
- Ili kuiwezesha, tumia: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Maelezo ya Kuzima

- `SYSTEM\CurrentControlSet\Control\Windows`: muda wa kuzima mara ya mwisho.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: mifumo ya zamani inaweza pia kuonyesha vihesabu vya kuzima.

### <span class="translation-source-anchor" id="network-configuration"></span>Usanidi wa Mtandao

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IP za kiolesura, ukodishaji wa DHCP, data ya lango na DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: jina la wasifu wa mtandao/SSID pamoja na nyakati za muunganisho wa kwanza na wa mwisho.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` na `...\Unmanaged\{GUID}`: data ya kuoanisha wasifu kama vile anwani ya MAC ya lango na kiambishi tamati cha DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: folda za ndani zilizoshirikiwa na kuchapishwa na seva pangishi.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Historia ya Ufikiaji wa Mbali na Hisa za Mtandao

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: orodha ya MRU ya RDP ya kutoka (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: historia ya RDP ya kutoka kwa kila seva pangishi. Vifunguo vidogo kwa kawaida huhifadhi `UsernameHint`, na muda wa `LastWrite` wa ufunguo ni sehemu muhimu ya kuanzia uchunguzi.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: viendeshi vya mtandao vilivyopangiwa, hisa za UNC na sehemu za kupachika media zinazoweza kutolewa, zinazohusishwa na mtumiaji mahususi.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programu Zinazojiendesha na Uendelevu Ulioratibiwa

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` na `...\Tasks\{GUID}`: metadata ya kazi zilizoratibiwa. Ikiwa kazi ipo hapa lakini thamani ya `SD` haipo kwenye `Tree\<TaskName>`, shuku uchezewaji fiche wa kazi kwa mtindo wa Tarrask na ulinganishe na `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Utafutaji, Njia Zilizoandikwa na MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: maneno ya utafutaji ya Kichunguzi cha Faili.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: njia za Explorer zilizoandikwa mwenyewe.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: amri 26 za mwisho za `Win + R`. `MRUList` huhifadhi mpangilio wake.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: hati na folda zilizofunguliwa hivi karibuni.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: faili za hivi karibuni za Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Ufuatiliaji wa Shughuli za Mtumiaji

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: historia ya utekelezaji ulioanzishwa kupitia GUI. Majina ya thamani yamesimbwa kwa ROT13, na data ya jozi inajumuisha vihesabio vya uendeshaji na muda wa uendeshaji wa mwisho.<sup>[[1]](#references)</sup>
- Chukulia `UserAssist` kama ushahidi thabiti wa kuunga mkono, si hitimisho la pekee: hufuatilia hasa programu au faili za `.lnk` zilizozinduliwa kupitia Explorer na huenda ikakosa utekelezaji wa mstari wa amri au wa huduma. Kwenye Windows 10 na matoleo mapya zaidi, baadhi ya maingizo hayamaanishi lazima kwamba mchakato uliendeshwa kikamilifu.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` na `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: athari za utekelezaji katika Windows 10/11 za kisasa, zenye uhusishaji wa SID na muda wa utekelezaji wa mwisho. Hizi ni muhimu hasa kwa faili jozi zilizotekelezwa ndani ya kifaa, lakini maingizo ya zamani yanaweza kuondolewa haraka na ufuatiliaji wa utekelezaji kutoka kwenye hifadhi za mtandao/vifaa vinavyoweza kutolewa si wa kuaminika sana.
- Kwa vizalia vya utekelezaji vya jumla zaidi kama Prefetch, Amcache, ShimCache na SRUM, tazama [muhtasari mkuu wa uchunguzi wa kidijitali wa Windows](./#programs-executed).

### Shellbags

- Shellbag huhifadhiwa katika `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` na `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Maingizo ya `NTUSER.DAT` ni muhimu hasa kwa kuvinjari UNC/mtandao, ilhali `UsrClass.dat` ndiko Windows Vista na matoleo mapya zaidi huhifadhi kwa kawaida shellbag za folda za ndani/vinavyoweza kutolewa.
- Yanaweza kuonyesha kuwepo kwa folda, kuvinjari ndani yake na mapendeleo ya mwonekano wa folda hata baada ya folda kufutwa. Ufikiaji wa faili za kumbukumbu kwa njia inayofanana na Explorer unaweza pia kuacha athari za shellbag.<sup>[[1]](#references)</sup>
- Si kila shellbag huthibitisha ufikiaji wa folda uliofanikiwa, kwa hiyo linganisha na LNK, Orodha za Kuruka, mihuri ya muda au ramani za ujazo.
- Tumia **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** au **SBECmd** kuzichanganua.

### <span class="translation-source-anchor" id="usb-information"></span>Maelezo ya USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: orodha kuu ya vifaa vya USB vya hifadhi ya wingi (muuzaji, bidhaa, marekebisho, nambari ya mfululizo/kiambishi cha kifaa).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: orodha pana zaidi ya vifaa vya USB, ikijumuisha vifaa visivyohifadhi data.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: kwenye miundo ya hivi karibuni ya Windows 10/11, hapa ni eneo lenye thamani kubwa la mihuri ya muda ya mzunguko wa maisha kwa kila kifaa, kama vile kusakinishwa, kusakinishwa kwa mara ya kwanza, kuunganishwa mara ya mwisho na kuondolewa mara ya mwisho.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: huhusisha volumu na vitambulisho vya vifaa na herufi za viendeshi / GUID za volumu. Ni ramani ya mwisho pekee ya herufi fulani ya kiendeshi inayoweza kusalia.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: ni kiashiria muhimu cha nambari za mfululizo za volumu na metadata ya awali ya midia.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: historia ya mtumiaji ya herufi za viendeshi na mwingiliano na sehemu za kushiriki.<sup>[[2]](#references)</sup>
- Simu na kompyuta kibao za kisasa zilizounganishwa kupitia MTP/PTP huenda **zisionekane** chini ya `USBSTOR`. Pia angalia `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` na `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Ili kuhusisha kifaa na mtumiaji, fuatilia vitambulisho vya kifaa au volumu hadi kwenye vielelezo vya kila mtumiaji kama vile shellbags, LNKs, Orodha za Jump, `RecentDocs`, na `MountPoints2`.<sup>[[2]](#references)</sup>

Kwa ulinganishi na rekodi za kumbukumbu mahususi za mtoa huduma, tazama [matukio ya ufuatiliaji wa vifaa vya USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Cheat Sheet ya Uchunguzi wa Forensiki wa Sajili ya Windows 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Uchunguzi wa Forensiki wa Vifaa vya USB kwenye Windows 10 na 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
