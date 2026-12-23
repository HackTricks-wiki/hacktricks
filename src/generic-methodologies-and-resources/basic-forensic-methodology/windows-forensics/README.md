# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows-artefakte

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Kies volgens bewystipe

Vir EVTX-lêers en interpretasie van gebeurtenis-ID's, gebruik [Windows-gebeurtenislogboekontleding](windows-event-logs.md#log-locations-and-viewers). Kies vir ander Windows-bewyse ’n artefakfamilie hieronder.

| Bewyse of taak | Begin hier |
| --- | --- |
| Kennisgewings, Tydlyn, Recall of Notepad-toestand | [Artefakte van toepassingaktiwiteit](#generic-windows-artifacts) |
| Verwyderde lêers, skadukopieë of Office-herstel | [Lêerrugsteune](#file-backups) |
| Onlangse dokumente en Springlyste | [Shell-items](#shell-items) |
| Geskiedenis van verwyderbare toestelle | [USB-artefakte en SetupAPI](#use-of-windows-usbs) |
| E-posbewaarplekke en aanhegsels | [E-posartefakte](#emails) |
| Kleinkiekiedatabasisse | [Beeldkleinkiekies](#image-thumbnails) |
| Ontleding van registerkorwe | [Korfliggings, nutsmiddels en tydstempels](#windows-registry-information) |
| Uitvoering en toepassinginventaris | [Uitgevoerde programme](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Algemene Windows-artefakte

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows 10-kennisgewings

Die kennisgewingsdatabasis per gebruiker is onder `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (byvoorbeeld, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Vroeë Windows 10-vrystellings het `appdb.dat` gebruik; die Anniversary Update (1607) het `wpndatabase.db` bekendgestel. Die SQLite-databasis bevat ’n `Notification`-tabel met kennisgewinginhoud en tydsvelde, hoewel bewaring en beskikbare data volgens vrystelling en opruimingsbeleid verskil.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Tydlyn

Windows-tydlyn is ’n aktiwiteitsgeskiedenisfunksie wat rekords van ondersteunde toepassings, dokumente en ander gebruikeraktiwiteit kan bevat; die dekking daarvan hang van die toepassing en Windows-weergawe af.<sup>[[4]](#references)</sup>

Die databasis is by `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db` geleë. Dit kan met SQLite oopgemaak of met [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd) ontleed word, waarvan die uitvoer met [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md) nagegaan kan word.<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Windows Recall-kiekies (Copilot+-rekenaars)

Recall is ’n opsionele funksie op ondersteunde Windows 11 Copilot+-rekenaars. Huidige bouwe enkripteer kiekies en hul indeks met sleutels wat aan Windows Hello en ’n VBS-enklave gekoppel is. Moenie ’n vanlyn kopie van die winkel as ’n gewone SQLite-databasis behandel nie; die voorskouweergawe van 2024 en die vrygestelde ontwerp het verskillende toegangseienskappe.<sup>[[60]](#references)</sup>

Vir ’n **aktiewe Recall-sessie wat aangeskakel is**, is die `AIXHost.exe`-weergaweproses van dieselfde gebruiker ’n ander toegangsvlak. Die TotalRecall Reloaded-bewys van konsep spuit ’n DLL in daardie proses in en roep die Recall COM-koppelvlakke aan. Om die volledige geskiedenis te onttrek, moet die gebruiker steeds met Windows Hello verifieer; dit is nie vanlyn dekripsie of ’n omseiling van Hello nie. Die navorser het die nutsmiddel op Windows 11 ARM64 gedokumenteer, so verifieer die versoenbaarheid met die teikenbou voordat jy daarop staatmaak.<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` gebruik `GetRecentCaptureThumbnail` om ’n groot weergawe van die jongste vaslegging sonder Hello aan te vra. Na magtiging kan `--wait` skermkiekies, OCR-teks en metadata per vaslegging onttrek, insluitend toepassings- en vensterkonteks. Die uitvoer word in ’n gids met die tydstempel `extraction_*` geskryf. Dit is bouweergawe-afhanklike bevindings uit die bewys-van-konsep, nie ’n waarborg dat Recall geaktiveer is of dat elke skerm vasgelê is nie.<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Windows 11 Notepad-sessietoestand (ongestoorde teks)

Op Windows 11-bouwe met oortjie-/sessieherstel aangeskakel, behou die verpakte Notepad toestand per gebruiker onder `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` kan teks van ’n ongestoorde oortjie of ongestoorde wysigings aan ’n lêergebaseerde oortjie bevat, selfs wanneer daardie teks nie in die gestoorde lêer voorkom nie. `WindowState` bepaal die volgorde van oop oortjies en die aktiewe oortjie. Dit maak die toestandlêers ’n nuttige bron ná toegang vir krabbelnotas, skrifte en geheime wat per ongeluk geplak is; dit is nie dieselfde as die ouer [Notepad-geheuestortingsonttrekking](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text) nie.<sup>[[62]](#references)</sup>

Kopieer die **hele** `TabState`- en `WindowState`-vouers voordat jy Notepad oopmaak, toemaak of wysig: daardie handelinge kan ongestoorde wysigingsdele wegskryf of verwyder.<sup>[[62]](#references)</sup> Ontleed dan die kopieë vanlyn met [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), wat CSV-lêers vir oortjies-/venstertoestand skryf en, in die nie-minimale bouweergawe, visualiserings van wysigingsdele.<sup>[[63]](#references)</sup> Gaan sowel die herwonne oortjie-inhoud as die wysigingsdele na: geskrapte teks kan in laasgenoemde bly terwyl die huidige oortjie onskuldig lyk.<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Kontroleer die Notepad-**programweergawe en -instellings** voordat jy die afwesigheid interpreteer: berging van sessietoestand kan gedeaktiveer wees.<sup>[[62]](#references)</sup> In Markdown-geformateerde oortjies word die huidige inhoud gestoor sonder die vroeëre ongestoorde stukkies per toetsaanslag, dus is die herspeel van wysigings nie beskikbaar nie.<sup>[[65]](#references)</sup> Navorsing oor Notepad 11.2508.38.0 het ook bevind dat oortjies met gestoorde lêers nie meer die vorige `file_content`-, hash- en laaste-skryf-velde blootstel nie; moenie aanvaar dat elke weergawe die volledige gestoorde lêer behou nie.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (Alternatiewe datastrome)

Lêers wat van buite die plaaslike vertrouensgrens afgelaai is, kan die **alternatiewe datastroom `Zone.Identifier`** bevat, wat sone-inligting aanteken en oorsprongmetadata soos ’n URL kan insluit. Die teenwoordigheid en velde daarvan hang af van die skepper en stelselbeleid.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Lêerrugsteun**

### <span class="translation-source-anchor" id="recycle-bin"></span>Herwinningsblik

Op Vista en later kan die **Asblik** gevind word in die gids **`$Recycle.bin`** in die wortel van die skyf (byvoorbeeld `C:\$Recycle.bin`).\
Wanneer ’n lêer in hierdie gids geskrap word, word 2 spesifieke lêers geskep:

- `$I{id}`: Lêerinligting, insluitend die skraptyd en oorspronklike pad
- `$R{id}`: Inhoud van die lêer

![Lêerrugsteun - Asblik: $R{id}: Inhoud van die lêer](<../../../images/image (1029).png>)

Met hierdie lêers kan jy [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) gebruik om die oorspronklike pad en skraptyd te onttrek (gebruik die weergawe wat geskik is vir die teikenweergawe van Windows).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Lêerrugsteun - Asblik: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Volume-skadukopieë

Die Volume Shadow Copy Service (VSS) kan tydstip-skadukopieë van volumes skep terwyl lêers in gebruik is; ’n skadukopie is nie ’n plaasvervanger vir ’n forensiese beeld nie.<sup>[[8]](#references)</sup>

Die kopiemetadata word gewoonlik geassosieer met `\System Volume Information` by die volumewortel, met identifiseerders wat per stelsel verskil:

![Asblik - Volume-skadukopieë: Hierdie rugsteune is gewoonlik in die System Volume Information by die wortel van die lêerstelsel geleë en die naam bestaan uit UID’s wat in die...](<../../../images/image (94).png>)

Nadat ’n beeld met ’n geskikte forensiese monteerder gemonteer is, kan [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) beskikbare VSS-kiekies lys en lêers daarin blaai of kopieer.<sup>[[9]](#references)</sup>

![Asblik - Volume-skadukopieë: Nadat die forensiese beeld met die ArsenalImageMounter gemonteer is, kan die nutsprogram ShadowCopyView gebruik word om ’n skadukopie te ondersoek en selfs die lêers te onttrek...](<../../../images/image (576).png>)

Die VSS-registerskrywerkonfigurasie sluit `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore` in, wat lêers en sleutels kan spesifiseer wat van rugsteun uitgesluit word:<sup>[[10]](#references)[[11]](#references)</sup>

![Asblik – Volume Shadow Copies: Die registerinskrywing HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore bevat die lêers en sleutels wat nie gerugsteun moet word nie](<../../../images/image (254).png>)

Die `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS`-sleutel bevat ook VSS-dienskonfigurasie.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Outomaties gestoorde Office-lêers

AutoRecover-liggings verskil na gelang van die Office-toepassing, weergawe en konfigurasie. Vir Word dokumenteer Microsoft `%APPDATA%\Microsoft\Word` as die verstekligging; raadpleeg die toepassinginstellings vir die aktiewe pad.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Dopitems

’n Dopitem is ’n item wat inligting bevat oor hoe om toegang tot ’n ander lêer te verkry.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Onlangse dokumente (LNK)

Windows skep gewoonlik kortpaaie na onlangse items wanneer ’n gebruiker ’n item oopmaak of andersins toegang daartoe verkry:

- Win7–Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Kantoor: `%APPDATA%\Microsoft\Office\Recent\`

Toegang tot ’n vouer kan ook skakels vir die vouer en verwante ouervouers skep.

Hierdie skakellêers kan die teikentipe, teiken-MAC-tye, volume-inligting en teikenpad bevat. Daardie metadata kan help om ’n verwyderde teiken te identifiseer, maar die artefak is op sigself nie ’n bewys dat ’n spesifieke gebruiker die teiken oopgemaak het nie.<sup>[[13]](#references)[[14]](#references)</sup>

Die LNK-lêer se eie lêerstelseltydstempels en sy ingebedde teikentydstempels verskil. Moenie die skep van ’n skakel as die eerste gebruik of die wysiging van ’n skakel as die laaste gebruik interpreteer sonder stawende artefakte nie; die formaat stoor teikentydstempels apart van die skakellêer se tydstempels.<sup>[[13]](#references)[[14]](#references)</sup>

Die bestaande [**LinkParser**](http://4discovery.com/our-tools/)-skakel word as ’n historiese opsie behou, maar die dokumentasie daarvan was nie tydens die hersiening beskikbaar nie. Vir ’n gedokumenteerde opdragreëlontleder, gebruik [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Hierdie nutsprogramme toon gewoonlik twee stelle tydstempels:

- **Teikentydstempels:**
  1. Lêerwysigingsdatum
  2. Lêertoegangsdatum
  3. Lêerskeppingsdatum
- **Skakellêer se tydstempels:**
  1. Skakelwysigingsdatum
  2. Datum waarop skakel verkry is
  3. LinkCreationDate.

Die eerste stel verwys na die teiken; die tweede stel verwys na die LNK-lêer self. Vertolk albei met die ontleder se dokumentasie en lêerstelselkonteks.<sup>[[14]](#references)[[15]](#references)</sup>

Jy kan dieselfde inligting kry deur die Windows CLI-nutsprogram te gebruik: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

In hierdie geval sal die inligting in ’n CSV-lêer gestoor word.

### <span class="translation-source-anchor" id="jumplists"></span>Springlyste

Springlyste is toepassingspesifieke lyste van onlangse items of take, en kan outomaties of pasgemaak wees.<sup>[[13]](#references)</sup>

Outomatiese springlyste word gestoor in `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` en gebruik name soos `{id}.automaticDestinations-ms`, waar die ID die toepassing identifiseer.

Pasgemaakte springlyste word gestoor in `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; die toepassing bepaal watter taak- of iteminskrywings dit skep.

Die lêerstelsel se skeppings- en wysigingstye beskryf die springlyslêer, nie noodwendig die eerste en laaste toegang tot elke gelyste teiken nie. Vergelyk ontlede inskrywings met die lêer se tydstempels en ander artefakte.<sup>[[13]](#references)</sup>

Jy kan die springlyste met [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md) ondersoek.<sup>[[5]](#references)</sup>

![Onlangse dokumente (LNK) - Springlyste: Jy kan die springlyste met JumplistExplorer ondersoek](<../../../images/image (168).png>)

(_Let daarop dat die tydstempels wat JumplistExplorer verskaf, met die springlyslêer self verband hou_)

### Shellbags

[**Volg hierdie skakel om uit te vind wat shellbags is.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Gebruik van Windows-USB-toestelle

USB-gebruik kan soms bevestig word deur artefakte wat geskep word wanneer lêers vanaf verwyderbare media verkry word, insluitend:

- Windows se onlangse-lêergids
- Microsoft Office se onlangse-lêergids
- Springlyste

Nutsprogramme soos [**USBDetective**](https://usbdetective.com) korreleer hierdie artefakte met USB-toestelrekords, maar die beskikbaarheid van artefakte hang af van die Windows-weergawe en toepassing.<sup>[[18]](#references)</sup>

In toetse wat vir Windows XP- en Windows 7-MTP-werkvloeie gedokumenteer is, het sommige LNK-lêers na ’n `WPDNSE`-lêergids verwys eerder as na die oorspronklike pad.<sup>[[16]](#references)</sup>

![Shellbags - Gebruik van Windows-USB-toestelle: Let daarop dat sommige LNK-lêers na die WPDNSE-lêergids verwys in plaas van na die oorspronklike pad](<../../../images/image (218).png>)

Daardie studie het kopieë onder `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}` waargeneem; in die toetse het die tydelike inhoud nie ’n herbegin oorleef nie, en die GUID kon met shellbag-data gekorreleer word. Beskou dit as gedrag wat van die bedryfstelsel, toestel en toepassing afhang, eerder as ’n universele reël.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Registerinligting

[Kyk op hierdie bladsy om te leer](interesting-windows-registry-keys.md#usb-information) watter registersleutels interessante inligting oor USB-gekoppelde toestelle bevat.

### setupapi

Op Vista en nuwer weergawes, ondersoek `C:\Windows\inf\setupapi.dev.log` vir toestelinstallasie-aktiwiteit. Afdelingopskrifte sluit tydstempels van `Section start` in; dit dokumenteer opstellingsverwerking en moet met ander bewyse van ’n verbinding vergelyk word, eerder as om as die presiese tyd van fisiese inprop beskou te word.<sup>[[17]](#references)</sup>

![Registerinligting - setupapi: Gaan die lêer C: Windows inf setupapi.dev.log na om die tydstempels te kry van wanneer die USB-verbinding plaasgevind het (soek na Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) kan gebruik word om inligting te verkry oor die USB-toestelle wat aan ’n beeld gekoppel is.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: USBDetective kan gebruik word om inligting te verkry oor die USB-toestelle wat aan ’n beeld gekoppel is](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Inprop-en-speel-opruiming

Die geskeduleerde taak bekend as `Plug and Play Cleanup` verwyder verouderde drywerweergawes. ’n Windows 10-taakdefinisie wat deur Adam Harrison gedokumenteer is, is ook gemik op drywers wat 30 dae lank onaktief was. Bewyse van drywers vir verwyderbare toestelle kan dus opgeruim word; bevestig die plaaslike taakdefinisie en Windows-bou voordat hierdie gedrag veralgemeen word.<sup>[[1]](#references)</sup>

Die taak is op die volgende pad geleë: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![XML-definisie van die Windows-taak vir geskeduleerde inprop-en-speel-opruiming](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Belangrike komponente en instellings van die taak:**

- **pnpclean.dll**: Hierdie DLL is verantwoordelik vir die werklike opruimingsproses.
- **UseUnifiedSchedulingEngine**: Gestel op `TRUE`, wat aandui dat die generiese taakskeduleringsenjin gebruik word.
- **Onderhoudsinstellings**:
  - **Period ('P1M')**: Gee die Taakskeduleerder opdrag om die opruimingstaak maandeliks tydens gereelde outomatiese instandhouding te begin.
  - **Deadline ('P2M')**: Gee die Taakskeduleerder opdrag om die taak tydens noodoutomatiese instandhouding uit te voer as die taak twee maande agtereenvolgens misluk.

Hierdie konfigurasie skeduleer gereelde instandhouding en probeer weer ná opeenvolgende mislukkings; die presiese XML en gedrag hang van die weergawe af.<sup>[[1]](#references)</sup>

**Vir meer inligting, kyk na:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>E-posse

E-posse bevat **2 interessante dele: die opskrifte en die inhoud** van die e-pos. In die **opskrifte** kan jy inligting vind soos:

- **Wie** die e-posse gestuur het (e-posadres, IP, e-posbedieners wat die e-pos herlei het)
- **Wanneer** is die e-pos gestuur

Ook kan die `References`- en `In-Reply-To`-opskrifte boodskap-ID’s bevat wat gebruik word om antwoorde met ’n gesprek te verbind.<sup>[[59]](#references)</sup>

![Plug and Play-opruiming - E-posse: Wanneer is die e-pos gestuur](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Windows Mail-toepassing

Hierdie toepassing stoor e-posinhoud in aanvullende teks- of HTML-lêers onder paaie soos `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; die presiese genommerde vouer- en lêeruitleg kan per artefak verskil.<sup>[[58]](#references)</sup>

Die **metadata** van die e-posse en die **kontakte** kan in die **ESE-databasis** gevind word `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[58]](#references)</sup>

`store.vol` gebruik die Extensible Storage Engine-formaat (ESE). Werk met ’n kopie en gebruik ’n ESE-ontleder soos [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); as ’n nutsprogram ’n `.edb`-agtervoegsel vereis, hernoem slegs die kopie, en verifieer die tabelskema voordat jy op ’n `Message`-tabel staatmaak.<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

Wanneer jy Outlook MAPI-eienskappe ondersoek, sluit kanonieke eienskappe die volgende in:

- `PidTagClientSubmitTime`: die UTC-tyd waarop die kliënt die boodskap ingedien het.
- `PidTagConversationIndex`: die boodskap se relatiewe posisie in ’n gespreksdraad.
- `PidTagEntryId`: ’n identifiseerder vir die boodskapobjek.
- `PidTagMessageFlags`: statusvlae soos ingedien, gelees, ongelees of met aanhegsels.
- `PidTagLastVerbExecuted`: die laaste bewerking wat vir die boodskap aangeteken is, soos oopmaak, antwoord of aanstuur.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Outlook-datalêerliggings verskil volgens weergawe en rekeningtipe. Microsoft dokumenteer hierdie algemene liggings vir PST-/OST-lêers:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Die registerpad `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` kan die Outlook-profiel en die gepaardgaande datalêerkonfigurasie aandui.

PST-lêers kan boodskappe, kontakte, kalenderdata en ander Outlook-items bevat. Jy kan ’n kopie met [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html) ondersoek.<sup>[[25]](#references)[[50]](#references)</sup>

![Windows Mail-toepassing - Microsoft Outlook: Jy kan die PST-lêer met die hulpmiddel Kernel PST Viewer oopmaak](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OST-lêers

’n **OST-lêer** is ’n plaaslike kas vir Exchange- of Microsoft 365-rekeninge; Gekaste Exchange-modus is nie van toepassing op POP- of IMAP-rekeninge nie. Die vanlyn tydperk kan ingestel word en is dikwels by verstek 12 maande, terwyl PST-/OST-groottebeperkings afsonderlike instelbare instellings is. Om ’n OST-lêer te bekyk, kan die [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html) gebruik word.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Haal aanhegsels op

Verlore aanhegsels kan dalk herwin word vanaf:

- Vir ouer Outlook/IE-konfigurasies: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Vir nuwer Outlook/IE11-konfigurasies: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird MBOX-lêers

**Thunderbird** stoor profieldata in `%APPDATA%\Thunderbird\Profiles`; posvouers gebruik gewoonlik lêers sonder ’n lêeruitbreiding in mbox-formaat onder rekening-spesifieke `Mail`- of `ImapMail`-gidse.<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>Beeldduimnaels

- **Windows XP**: Voorskoue van duimnaels is gewoonlik in `thumbs.db`-lêers per vouer gestoor.
- **Netwerkvouers**: ’n `thumbs.db`-lêer kan steeds vir ’n UNC-vouer geskep word wanneer die betrokke duimnaelgedrag geaktiveer is; moenie aanvaar dat elke Windows-weergawe of -beleid een skep nie.
- **Windows Vista en nuwer**: Die stelsel se duimnaelkas is gesentraliseer onder `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` met lêers soos **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) kan ouer `Thumbs.db` ontleed, terwyl [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) moderne duimnaelkasdatabasisse kan ontleed.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Windows-registerinligting

Die Windows-register, wat stelsel- en gebruikerskonfigurasiedata stoor, word in korrellêers op die volgende plekke gehou:

- `%WINDIR%\System32\Config` vir die masjienkorrels wat verskeie `HKEY_LOCAL_MACHINE`-subsleutels ondersteun.
- `%USERPROFILE%\NTUSER.DAT` vir ’n gebruiker se `HKEY_CURRENT_USER`-korr.
- Sommige ouer Windows-installasies bevat kopieë in `%WINDIR%\System32\Config\RegBack\`; Windows 10 weergawe 1803 en later vul hierdie gids nie outomaties nie, tensy periodieke rugsteun geaktiveer is.<sup>[[34]](#references)[[35]](#references)</sup>
- Per-gebruiker-dop- en klasregistrasiedata word ook algemeen in `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` op moderne Windows gestoor.<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Gereedskap

Sommige nutsprogramme is nuttig om registerkorrels te ontleed; bevestig elke nutsprogram se ondersteunde korrellêerformate en weergawes voordat jy op ’n uitvoer staatmaak:

- **Registerredigeerder**: Dit is in Windows geïnstalleer. Dit is ’n grafiese gebruikerskoppelvlak waarmee jy deur die Windows-register van die huidige sessie kan navigeer.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Dit laat jou toe om die registerlêer te laai en met ’n grafiese gebruikerskoppelvlak daardeur te navigeer. Dit bevat ook boekmerke wat sleutels met interessante inligting uitlig.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Dit het eweneens ’n grafiese gebruikerskoppelvlak waarmee jy deur die gelaaide register kan navigeer, en bevat ook inproppe wat interessante inligting binne die gelaaide register uitlig.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Nog ’n grafiese toepassing wat inligting uit ’n gelaaide registerkorrel kan onttrek.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Herstel van verwyderde elemente

Verwyderde hive-selle kan bly bestaan totdat hul ruimte hergebruik word, maar herstel hang af van die toestand van die hive en die ontleder; behandel herstelde verwyderde sleutels as bewyse wat bekragtiging vereis, nie as gewaarborgde rekords nie.

### <span class="translation-source-anchor" id="last-write-time"></span>Laaste skryftyd

Registersleutels het ’n laaste-skryf-tydstempel; Windows stel dit beskikbaar vir die sleutel of enige van sy waardeinskrywings, dus het ’n waarde nie noodwendig ’n onafhanklike wysigingstydstempel nie.<sup>[[52]](#references)</sup>

### SAM

Die **SAM** -hive bevat plaaslike gebruikers- en groeprekeningdata, insluitend wagwoord-hashes wat deur die stelsel se selflaaisleutelmateriaal beskerm word.<sup>[[38]](#references)[[39]](#references)</sup>

In `SAM\Domains\Account\Users` kan jy rekeningidentifiseerders en sekere aanmeldings- en beleidsvelde verkry. Hash-onttrekking vanlyn vereis ook die `SYSTEM`-hive om die relevante selflaaisleutelmateriaal te herwin.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Interessante inskrywings in die Windows-register


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Programme wat uitgevoer is

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Basiese Windows-prosesse

’n Bestaande [plasing oor algemene Windows-prosesse](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) word as aanvullende leesstof behou; staaf enige bewerings oor prosesgedrag met bygewerkte Windows-dokumentasie en plaaslike bewyse.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Onlangse Windows-toepassings

In Windows 10-weergawes waar dit beskikbaar is, bevat `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` sub-sleutels per toepassing met velde soos die tyd waarop dit laas gebruik is en die aantal kere wat dit geloods is; die artefak is uit latere vrystellings verwyder, dus moet jy die teikenbouweergawe nagaan.<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Agtergrondaktiwiteitsmoderator)

Op stelsels waar die Agtergrondaktiwiteitsmoderator beskikbaar is, ondersoek `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` of die nuwer pad `...\bam\State\UserSettings\{SID}`. Waardes word volgens gebruikers-SID gerangskik en kan nagespoorde uitvoerbare lêerpaaie en uitvoeringsdata soortgelyk aan FILETIME bevat; die artefak is weergawe-afhanklik en behoort met ander bewyse bevestig te word.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Windows-voorafhaal

Voorafhaal kas hulpbronne en bekendstellingsmetadata sodat programme vinniger kan begin.

Voorafhaallêers word as `.pf`-lêers in `C:\Windows\Prefetch` gestoor; die formaat, bewaring en lêertellingsbeperkings verskil volgens Windows-weergawe. Microsoft dokumenteer die bewaring van die laaste agt uitvoeringstye en tot 1024 lêers op Windows 8 en later; daarom moet ouer opsommings van vaste beperkings nie veralgemeen word nie.<sup>[[13]](#references)</sup>

Die lêernaam gebruik gewoonlik `{program_name}-{hash}.pf`, met die hash afgelei van uitvoeringskonteks soos die pad en argumente; Windows 10 en later kan die lêer saampers. Die teenwoordigheid daarvan is nuttige bewys van uitvoering, maar is op sigself nie bewys dat ’n gebruiker dit uitgevoer het nie en behoort met ander artefakte gekorreleer te word.<sup>[[13]](#references)</sup>

Om hierdie lêers te ondersoek, kan jy [**PECmd.exe**](https://github.com/EricZimmerman/PECmd) gebruik, wat dokumentasie verskaf oor gidsontleding, CSV-/HTML-uitvoer en dekompressieondersteuning vir toepaslike Windows 10-voorafhaallêers.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Agtergrondaktiwiteitsmoderator) - Windows-voorafhaal: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** vul Prefetch aan deur historiese gebruikspatrone te benut om laaiwerk te verbeter. Op stelsels wat dit genereer, word die databasislêers gewoonlik gevind as `C:\Windows\Prefetch\Ag*.db`; die formaat en teenwoordigheid daarvan hang van die weergawe af.<sup>[[41]](#references)</sup>

Hierdie databasisse kan toepassingname, gebruikstellings, lêers of volumes waartoe toegang verkry is, paaie en tydsbestekke bevat, maar moet nie as ’n presiese uitvoeringslogboek beskou word nie.<sup>[[41]](#references)</sup>

Die bestaande [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/)-skakel word behou as ’n moontlike ontleder; verifieer die huidige beskikbaarheid en ondersteunde uitvoer daarvan aan die hand van die nutsmiddel se dokumentasie voordat jy dit gebruik.

### SRUM

**System Resource Usage Monitor** (SRUM) teken hulpbronverbruik deur toepassings en gebruikers aan. Dit is in Windows 8 bekendgestel en stoor data in die ESE-databasis `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Dit verskaf die volgende inligting:

- AppID en pad
- Gebruiker/SID wat met die rekord geassosieer word
- Gestuurde grepe
- Ontvangde grepe
- Netwerkkoppelvlak
- Verbindingstydsduur
- Prosestydsduur

Die insamelingsfrekwensie en bewaring hang van die implementering af; moenie aanneem dat elke rekord ’n presiese uitvoeringsinterval van 60 minute verteenwoordig nie.<sup>[[13]](#references)</sup>

Jy kan data onttrek en nagaan met [**srum_dump**](https://github.com/MarkBaggett/srum-dump), deur die opsies te gebruik wat in die huidige weergawe van die nutsmiddel gedokumenteer word.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

Die **AppCompatCache**, ook bekend as **ShimCache**, is deel van Windows se infrastruktuur vir toepassingsversoenbaarheid en teken lêermetadata aan vir versoenbaarheidsbesluite. Die korf se pad, rekordformaat, behoue kapasiteit en velde verskil volgens Windows-weergawe; op moderne Windows kan ShimCache alleen nie bewys dat ’n gebruiker ’n lêer uitgevoer het nie. Ontleed die toepaslike `SYSTEM`-korf met die [**AppCompatCacheParser** -nutsmiddel](https://github.com/EricZimmerman/AppCompatCacheParser) en staaf die uitvoer daarvan met uitvoeringsartefakte.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): Vir die ontleding van die gestoorde inligting word die AppCompatCacheParser-nutsmiddel aanbeveel](<../../../images/image (75).png>)

### Amcache

Die **Amcache.hve** -lêer is ’n registerkorf wat toepassings en lêers inventariseer wat deur Windows waargeneem is. Dit word gewoonlik gevind by `C:\Windows\AppCompat\Programs\Amcache.hve`.

Dit kan geassosieerde en ongeassosieerde lêerinskrywings, paaie en SHA1-waardes bevat, maar die teenwoordigheid daarvan is inventarisbewys en bewys nie op sigself dat ’n proses uitgevoer is nie.<sup>[[13]](#references)[[44]](#references)</sup>

Gebruik die [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser)-nutsding om **Amcache.hve** te onttrek en te ontleed. Hierdie opdrag ontleed die hive en skryf CSV-uitvoer.<sup>[[44]](#references)</sup>

Byvoorbeeld:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Van die gegenereerde CSV-lêers kan `Amcache_Unassociated file entries` nuttig wees wanneer lêers ondersoek word wat nie met ’n herkende program geassosieer word nie.<sup>[[44]](#references)</sup>

### RecentFileCache

Op Windows 7-stelsels kan `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` inligting bevat oor binaries wat onlangs waargeneem is; beskikbaarheid en betekenis hang van die weergawe af.

Jy kan [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) gebruik om die lêer te ontleed.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Geskeduleerde take

Bewyse van geskeduleerde take kan gevind word in `C:\Windows\System32\Tasks` vir moderne take en `C:\Windows\Tasks` met `.job`-lêers vir verouderde take; ondersoek die taakdefinisieformaat wat by die bedryfstelsel pas.<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Dienste

Die Service Control Manager-databasis is onder `SYSTEM\CurrentControlSet\Services` (vir ’n vanlyn SYSTEM-korf, ondersoek die ooreenstemmende control-set-sleutel); dit bevat diens- en drywerkonfigurasie, soos uitvoerbare lêerpaaie en begintipes.<sup>[[55]](#references)</sup>

### **Windows Store**

Geïnstalleerde Windows Store-toepassings kan onder `\ProgramData\Microsoft\Windows\AppRepository\` verteenwoordig word, insluitend die databasis **`StateRepository-Machine.srd`**. Die skema en paaie verskil na gelang van die Windows-weergawe.<sup>[[54]](#references)</sup>

Die databasis kan toepassingidentifiseerders, pakketnommers en vertoonname bevat. Leemtes in identifiseerders bewys nie op sigself dat ’n toepassing verwyder is nie; bevestig dit aan die hand van die pakket- en registertoestand.

Pakketregistrasies kan ook onder `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\` verskyn. Microsoft dokumenteer ’n weergawe-spesifieke `Deprovisioned`-subsleutel vir verwyderde voorafvoorsiene toepassings; moenie aanvaar dat ’n `Deleted`-subsleutel in elke bouweergawe bestaan nie.<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Opruiming van Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Ondersoek van algemene Windows-prosesse](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [’n Digitale forensiese blik op Windows 10-kennisgewings](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Eric Zimmerman se forensiese nutsmiddels](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier en alternatiewe datastrome](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Volume Shadow Copy-diens](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Registerrugsteun- en herstelbewerkings onder VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Registersleutels vir rugsteun en herstel](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Word-werkverrigtingprobleem met die AutoRecover-ligging](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Handleiding vir insidentreaksie](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: Binêre lêerformaat vir Shell Link](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB MTP-forensika: Identifisering van data-eksfiltrasieartefakte](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [SetupAPI-toestelinstallasielogboekinskrywings](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID en verwante tipes](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Soek Outlook-datalêers en dra dit oor](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Skakel die kasgeheueerde Exchange-modus aan](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Slegs ’n subset van items word gesinchroniseer](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Stel groottelimiete vir Outlook-datalêers op](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Profiele – Waar Thunderbird gebruikersdata stoor](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Thunderbird-rekeninginstellings en mbox-gidse](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [IThumbnailCache-koppelvlak](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Duimnaelkyker](https://thumbsviewer.github.io)
- [33] [Duimnaelkas-kyker](https://thumbcacheviewer.github.io)
- [34] [Registerkorwe](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Stelselregister nie na RegBack gerugsteun nie](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Windows-registerherstel](https://www.mitec.cz/wrr.html)
- [38] [Wysig die register op afstand](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Tegniese oorsig van wagwoorde](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Superfetch-bewyse](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Agtergrondaktiwiteitsmoderator](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [Register - Onlangse toepassings](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Vinnige druk hou op om PDF-aanhegsels in Outlook Desktop te druk](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Windows-registerlêers](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Kernel PST-kyker](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Kernel OST-kyker](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [Verhoed dat verwyderde toepassings tydens ’n opdatering terugkeer](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT: FTK- en Registerkyker-toetsresultate](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [Databasis van geïnstalleerde dienste](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [Take](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [Geskeduleerde take misluk met die foutboodskap: Taakskeduleerderdiens is nie beskikbaar nie](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [Navigeer deur die Windows Mail-databasis](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322: Internetboodskapformaat](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [Bestuur Recall vir Windows-kliënte](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [Is daardie Windows Notepad-venster werklik leeg?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [Notepad State Library en WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [Verkenning van Windows-artefakte: Notepad-lêers](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Windows Notepad-ondersteuning vir Markdown](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
