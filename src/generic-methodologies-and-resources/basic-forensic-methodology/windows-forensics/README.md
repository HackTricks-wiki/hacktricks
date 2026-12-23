# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows артефакти

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Izaberite prema vrsti dokaza

За EVTX датотеке и тумачење ID-ова догађаја користите [анализу Windows евиденције догађаја](windows-event-logs.md#log-locations-and-viewers). За остале Windows доказе изаберите породицу артефаката у наставку.

| Dokaz ili zadatak | Počnite ovde |
| --- | --- |
| Обавештења, временска линија, Recall или стање апликације Notepad | [Артефакти активности апликација](#generic-windows-artifacts) |
| Обрисане датотеке, копије у сенци или опоравак система Office | [Резервне копије датотека](#file-backups) |
| Недавни документи и Jump листе | [Ставке љуске](#shell-items) |
| Историја преносивих уређаја | [USB артефакти и SetupAPI](#use-of-windows-usbs) |
| Поштанске базе и прилози | [Артефакти е-поште](#emails) |
| Базе података са сличицама | [Сличице слика](#image-thumbnails) |
| Анализа кошница регистра | [Локације кошница, алати и временске ознаке](#windows-registry-information) |
| Инвентар извршавања и апликација | [Покренути програми](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Општи Windows артефакти

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Обавештења у Windows-у 10

База обавештења по кориснику налази се у директоријуму `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (на пример, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Рана издања Windows-а 10 користила су `appdb.dat`; ажурирање Anniversary Update (1607) увело је `wpndatabase.db`. SQLite база података садржи табелу `Notification` са садржајем обавештења и временским ознакама, мада чување и доступни подаци зависе од издања и смерница за чишћење.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Временска линија

Windows Timeline је функција историје активности која може да садржи записе о подржаним апликацијама, документима и другим активностима корисника; обухват зависи од апликације и верзије Windows-а.<sup>[[4]](#references)</sup>

База података се налази на локацији `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Може да се отвори помоћу SQLite-а или анализира алатком [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), а њен излаз може да се прегледа у алатки [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Снимци Windows Recall-а (Copilot+ PC рачунари)

Recall је доступан уз укључивање корисника на подржаним Windows 11 Copilot+ PC рачунарима. Тренутне верзије шифрују снимке и њихов индекс помоћу кључева повезаних са Windows Hello-ом и VBS енклавом. Nemojte tretirati oflajn kopiju skladišta kao SQLite bazu podataka u običnom tekstu; probna verzija iz 2024. i objavljeni dizajn imaju različita svojstva pristupa.<sup>[[60]](#references)</sup>

Током **активне Recall сесије са укљученом функцијом**, процес за приказивање `AIXHost.exe` истог корисника представља другачију површину за приступ. Доказ концепта TotalRecall Reloaded убацује DLL у тај процес и позива његове Recall COM интерфејсе. За издвајање целокупне историје и даље је неопходно да се корисник потврди помоћу Windows Hello-а; ово није офлајн дешифровање нити заобилажење Hello-а. Istraživač je dokumentovao alat na sistemu Windows 11 ARM64, zato proverite kompatibilnost sa ciljnom verzijom pre nego što se oslonite na njega.<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` користи `GetRecentCaptureThumbnail` да затражи велику верзију најновијег снимка без Hello-а. Након ауторизације, `--wait` може да издвоји снимке екрана, OCR текст и метаподатке за сваки снимак, укључујући контекст апликације и прозора. Излаз се записује у директоријум `extraction_*` са временском ознаком. Ovo su nalazi iz dokaza koncepta koji zavise od verzije; oni ne garantuju da je Recall omogućen niti da je snimljen svaki ekran.<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Стање сесије у Notepad-у за Windows 11 (несачувани текст)

У верзијама Windows-а 11 са укљученим враћањем картица/сесије, упаковани Notepad чува стање по кориснику у `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` може да садржи текст из несачуване картице или несачуваних измена картице повезане са датотеком, чак и када тог текста нема у сачуваној датотеци. `WindowState` одређује редослед отворених картица и активну картицу. Zbog toga su datoteke stanja koristan izvor nakon pristupa za beleške na brzinu, skripte i slučajno nalepљene tajne; to nije isto što i starije [izdvajanje teksta iz memorijskog dumpa Notepada](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[62]](#references)</sup>

Kopirajte **cele** direktorijume `TabState` i `WindowState` pre otvaranja, zatvaranja ili uređivanja Notepada: te radnje mogu da sačuvaju na disk ili uklone nesačuvane delove izmena.<sup>[[62]](#references)</sup> Zatim raščlanite kopije oflajn pomoću alata [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), koji pravi CSV datoteke sa podacima o karticama i stanju prozora i, u njegovoj verziji koja nije minimalna, vizualizacije delova izmena.<sup>[[63]](#references)</sup> Pregledajte i oporavljeni sadržaj kartica i delove izmena: obrisani tekst može ostati u potonjima, iako trenutna kartica izgleda bezazleno.<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Проверите верзију и подешавања апликације **Notepad** пре него што протумачите одсуство података: складиштење стања сесије може бити онемогућено.<sup>[[62]](#references)</sup> На картицама форматираним у Markdown-у, тренутни садржај се чува без ранијих несачуваних делова насталих при сваком притиску тастера, па поновно приказивање измена није доступно.<sup>[[65]](#references)</sup> Истраживање апликације Notepad 11.2508.38.0 такође је показало да картице са сачуваним датотекама више не приказују претходна поља `file_content`, хеша и времена последњег уписа; не претпостављајте да свака верзија чува целу сачувану датотеку.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (алтернативни токови података)

Датотеке преузете изван локалне границе поверења могу да садрже **алтернативни ток података `Zone.Identifier`**, који бележи информације о зони и може да садржи метаподатке о пореклу, као што је URL. Његово присуство и поља зависе од програма који га је направио и системских смерница.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Резервне копије датотека**

### <span class="translation-source-anchor" id="recycle-bin"></span>Korpa za otpatke

У систему Vista и новијим верзијама, **Корпа за отпатке** се налази у фасцикли **`$Recycle.bin`** у корену диска (на пример, `C:\$Recycle.bin`).\
Када се датотека избрише у овој фасцикли, праве се 2 одређене датотеке:

- `$I{id}`: Информације о датотеци, укључујући време брисања и првобитну путању
- `$R{id}`: Садржај датотеке

![Резервне копије датотека – Корпа за отпатке: $R{id}: Садржај датотеке](<../../../images/image (1029).png>)

Када имате ове датотеке, можете да користите [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) за издвајање првобитне путање и времена брисања (користите верзију која одговара циљном издању Windows-а).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Резервне копије датотека – Корпа за отпатке: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Сенчане копије волумена

Услуга Volume Shadow Copy (VSS) може да прави сенчане копије волумена у одређеном тренутку док су датотеке у употреби; сенчана копија није замена за форензичку слику.<sup>[[8]](#references)</sup>

Метаподаци копије обично су повезани са `\System Volume Information` у корену волумена, а идентификатори се разликују од система до система:

![Корпа за отпатке – сенчане копије волумена: ове резервне копије се обично налазе у фасцикли System Volume Information у корену система датотека, а њихов назив се састоји од UID-ова приказаних у...](<../../../images/image (94).png>)

Након монтирања слике одговарајућим форензичким алатом за монтирање, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) може да наброји доступне VSS снимке и прегледа или копира датотеке из њих.<sup>[[9]](#references)</sup>

![Корпа за отпатке – сенчане копије волумена: након монтирања форензичке слике помоћу алатке ArsenalImageMounter, алатка ShadowCopyView може да се користи за преглед сенчане копије, па чак и издвајање датотека...](<../../../images/image (576).png>)

Конфигурација VSS писца регистра укључује `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, где се могу навести датотеке и кључеви који се изузимају из резервне копије:<sup>[[10]](#references)[[11]](#references)</sup>

![Корпа за отпатке — копије у сенци волумена: унос регистра HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore садржи датотеке и кључеве које не треба правити резервну копију](<../../../images/image (254).png>)

Кључ `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` такође садржи конфигурацију услуге VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Аутоматски сачуване датотеке система Office

Локације за аутоматски опоравак разликују се у зависности од Office апликације, верзије и конфигурације. За Word, Microsoft наводи `%APPDATA%\Microsoft\Word` као подразумевану локацију; проверите поставке апликације да бисте утврдили активну путању.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Елементи љуске

Елемент љуске је ставка која садржи информације о томе како да се приступи другој датотеци.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Недавни документи (LNK)

Windows обично прави пречице до недавних ставки када корисник отвори ставку или јој на други начин приступи:

- Win7–Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Kancelarija: `%APPDATA%\Microsoft\Office\Recent\`

Приступ фасцикли може да створи и везе до те фасцикле и сродних надређених фасцикли.

Ове датотеке веза могу да садрже тип циљне ставке, њене MAC временске ознаке, информације о волумену и путању до циља. Ти метаподаци могу да помогну у идентификацији уклоњеног циља, али сам артефакт није доказ да је одређени корисник отворио циљну ставку.<sup>[[13]](#references)[[14]](#references)</sup>

Временске ознаке сопственог система датотека LNK-а разликују се од уграђених временских ознака циљне ставке. Немојте тумачити време креирања везе као прву употребу, нити њено мењање као последњу употребу, без поткрепљујућих артефаката; формат засебно чува временске ознаке циљне ставке и датотеке везе.<sup>[[13]](#references)[[14]](#references)</sup>

Постојећа веза [**LinkParser**](http://4discovery.com/our-tools/) задржана је као историјска опција, али њена документација није била доступна током прегледа. За документовани парсер командне линије користите [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Ови алати обично приказују два скупа временских ознака:

- **Временске ознаке циљне ставке:**
  1. Datum izmene datoteke
  2. Datum pristupa datoteci
  3. Datum kreiranja datoteke
- **Временске ознаке датотеке везе:**
  1. Datum izmene veze
  2. Датум приступања вези
  3. LinkCreationDate.

Први скуп се односи на циљ; други скуп се односи на саму LNK датотеку. Тумачите оба у складу са документацијом парсера и контекстом система датотека.<sup>[[14]](#references)[[15]](#references)</sup>

Исте информације можете добити покретањем алатке Windows CLI: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

У овом случају, информације ће бити сачуване у CSV датотеци.

### <span class="translation-source-anchor" id="jumplists"></span>Листе за прелазак

Листе за прелазак су листе недавних ставки или ставки специфичних за задатак, за сваку апликацију појединачно, и могу бити аутоматске или прилагођене.<sup>[[13]](#references)</sup>

Аутоматске листе за прелазак чувају се у `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` и користе називе као што је `{id}.automaticDestinations-ms`, где ID идентификује апликацију.

Прилагођене листе за прелазак чувају се у `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; апликација одређује које ставке задатака или елемената креира.

Времена креирања и измене у систему датотека описују датотеку листе за прелазак, а не нужно први и последњи приступ сваком наведеном циљу. Упоредите рашчлањене уносе са временским ознакама датотеке и другим артефактима.<sup>[[13]](#references)</sup>

Листе за прелазак можете прегледати помоћу алатке [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Недавни документи (LNK) — листе за прелазак: листе за прелазак можете прегледати помоћу алатке JumplistExplorer](<../../../images/image (168).png>)

(_Имајте на уму да се временске ознаке које приказује JumplistExplorer односе на саму датотеку листе за прелазак_)

### Shellbags

[**Пратите ову везу да бисте сазнали шта су shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Употреба USB уређаја у Windows-у

Употребу USB уређаја понекад је могуће потврдити артефактима насталим приликом приступа датотекама са преносивих медијума, укључујући:

- Фасцикла Windows Recent
- Фасцикла Microsoft Office Recent
- Листе за прелазак

Алатке као што је [**USBDetective**](https://usbdetective.com) повезују ове артефакте са записима о USB уређајима, али доступност артефаката зависи од верзије Windows-а и апликације.<sup>[[18]](#references)</sup>

У тестирању документованом за MTP токове рада у Windows XP-у и Windows-у 7, неке LNK датотеке упућивале су на фасциклу `WPDNSE` уместо на првобитну путању.<sup>[[16]](#references)</sup>

![Shellbags — употреба USB уређаја у Windows-у: Имајте на уму да неке LNK датотеке упућују на фасциклу WPDNSE уместо на првобитну путању](<../../../images/image (218).png>)

У тој студији су уочене копије у фасцикли `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; у тестирањима привремени садржај није опстао након поновног покретања, а GUID је било могуће повезати са подацима shellbags-а. Сматрајте ово понашањем које зависи од оперативног система, уређаја и апликације, а не универзалним правилом.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Подаци из регистра

[Погледајте ову страницу да бисте сазнали](interesting-windows-registry-keys.md#usb-information) који кључеви регистра садрже занимљиве информације о повезаним USB уређајима.

### setupapi

У систему Vista и новијим верзијама, проверите `C:\Windows\inf\setupapi.dev.log` да бисте пронашли активности инсталирања уређаја. Заглавља одељака садрже временске ознаке `Section start`; она бележе обраду инсталације и треба их упоредити са другим доказима о повезивању, уместо да се сматрају тачним временом физичког прикључивања.<sup>[[17]](#references)</sup>

![Информације регистра — setupapi: Проверите датотеку C: Windows inf setupapi.dev.log да бисте сазнали временске ознаке повезивања USB уређаја (потражите Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) се може користити за добијање информација о USB уређајима који су били повезани са сликом.<sup>[[18]](#references)</sup>

![setupapi — USB Detective: USBDetective се може користити за добијање информација о USB уређајима који су били повезани са сликом](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Чишћење Plug and Play-а

Планирани задатак познат као `Plug and Play Cleanup` уклања застареле верзије управљачких програма. Дефиниција задатка за Windows 10, коју је документовао Адам Харисон, такође циља управљачке програме који су били неактивни 30 дана, па докази о управљачким програмима преносивих уређаја могу бити обрисани; проверите локалну дефиницију задатка и верзију оперативног система Windows пре него што уопштите ово понашање.<sup>[[1]](#references)</sup>

Задатак се налази на следећој путањи: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![XML дефиниција планираног задатка Windows Plug and Play Cleanup](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Кључне компоненте и подешавања задатка:**

- **pnpclean.dll**: Ова DLL датотека је одговорна за сам процес чишћења.
- **UseUnifiedSchedulingEngine**: Постављено на `TRUE`, што указује на коришћење генеричког механизма за планирање задатака.
- **Podešavanja održavanja**:
  - **Period ('P1M')**: Налаже Планеру задатака да покреће задатак чишћења једном месечно током редовног аутоматског одржавања.
  - **Deadline ('P2M')**: Налаже Планеру задатака да, ако задатак не успе два месеца заредом, изврши задатак током хитног аутоматског одржавања.

Ова конфигурација заказује редовно одржавање и поновне покушаје након узастопних неуспеха; тачан XML и понашање зависе од верзије.<sup>[[1]](#references)</sup>

**За више информација погледајте:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Imejlovi

Е-поруке садрже **2 занимљива дела: заглавља и садржај** е-поруке. У **заглављима** можете пронаћи информације као што су:

- **Ко** је послао е-поруке (адреса е-поште, IP адреса, сервери поште који су проследили е-поруку)
- **Kada** je imejl poslat

Такође, заглавља `References` и `In-Reply-To` могу да садрже ИД-ове порука који се користе за повезивање одговора са разговором.<sup>[[59]](#references)</sup>

![Čišćenje uz Plug and Play – imejlovi: Kada je imejl poslat](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Aplikacija Windows Mail

Ова апликација чува садржај е-поште у помоћним текстуалним или HTML датотекама на путањама као што је `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; тачан распоред нумерисаних фасцикли и датотека може да се разликује у зависности од артефакта.<sup>[[58]](#references)</sup>

**Метаподаци** имејлова и **контакти** могу се пронаћи унутар **ESE базе података** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[58]](#references)</sup>

`store.vol` koristi format Extensible Storage Engine (ESE). Радите на копији и користите ESE парсер као што је [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); ако алат захтева наставак `.edb`, преименујте само копију, и проверите шему табеле пре него што се ослоните на табелу `Message`.<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

Pri pregledu Outlook MAPI svojstava, kanonska svojstva uključuju:

- `PidTagClientSubmitTime`: UTC vreme kada je klijent poslao poruku.
- `PidTagConversationIndex`: relativni položaj poruke u niti razgovora.
- `PidTagEntryId`: identifikator objekta poruke.
- `PidTagMessageFlags`: statusne zastavice, kao što su poslato, pročitano, nepročitano ili sa prilozima.
- `PidTagLastVerbExecuted`: poslednja operacija zabeležena za poruku, kao što su otvaranje, odgovor ili prosleđivanje.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Lokacije Outlook datoteka sa podacima razlikuju se u zavisnosti od verzije i tipa naloga. Microsoft navodi sledeće uobičajene lokacije za PST/OST datoteke:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Putanja registratora `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` može da ukaže na Outlook profil i povezanu konfiguraciju datoteka sa podacima.

PST датотеке могу да садрже поруке, контакте, календарске податке и друге Outlook ставке. Копију можете да прегледате помоћу алата [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[50]](#references)</sup>

![Aplikacija Windows Mail - Microsoft Outlook: PST datoteku možete otvoriti pomoću alata Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OST datoteke

**OST datoteka** predstavlja lokalnu keširanu kopiju za Exchange ili Microsoft 365 naloge; režim keširanog Exchange-a ne važi za POP ili IMAP naloge. Period rada van mreže može da se podesi i često je podrazumevano 12 meseci, dok su ograničenja veličine PST/OST datoteka zasebna podesiva podešavanja. Да бисте прегледали OST датотеку, можете користити [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Preuzimanje priloga

Izgubljeni prilozi se možda mogu oporaviti iz:

- Za starije Outlook/IE konfiguracije: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- За новије конфигурације Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird MBOX datoteke

**Thunderbird** čuva podatke profila u direktorijumu `%APPDATA%\Thunderbird\Profiles`; fascikle pošte obično koriste mbox datoteke bez ekstenzije u direktorijumima `Mail` ili `ImapMail` koji su specifični za nalog.<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>Sličice slika

- **Windows XP**: Pregledi sličica obično su se čuvali u datotekama `thumbs.db` za svaku fasciklu.
- **Mrežne fascikle**: Datoteka `thumbs.db` i dalje može biti kreirana za UNC fasciklu kada je omogućeno odgovarajuće ponašanje sličica; nemojte pretpostavljati da je kreira svaka verzija operativnog sistema Windows ili svaka smernica.
- **Windows Vista i noviji**: Sistemska keš memorija sličica objedinjena je u direktorijumu `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`, u datotekama kao što je **thumbcache_xxx.db**. Alat [**Thumbsviewer**](https://thumbsviewer.github.io) može da analizira starije datoteke `Thumbs.db`, dok alat [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) može da analizira savremene baze podataka keša sličica.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Informacije iz Windows registra

Windows registar, u kom se čuvaju podaci o konfiguraciji sistema i korisnika, nalazi se u datotekama košnica u:

- `%WINDIR%\System32\Config` za košnice računara koje podržavaju razne potključeve `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` za korisnikovu košnicu `HKEY_CURRENT_USER`.
- Neke starije instalacije operativnog sistema Windows sadrže kopije u direktorijumu `%WINDIR%\System32\Config\RegBack\`; Windows 10 verzije 1803 i novije ne popunjavaju automatski ovaj direktorijum ako nije omogućeno periodično pravljenje rezervnih kopija.<sup>[[34]](#references)[[35]](#references)</sup>
- Podaci o ljusci i registraciji klasa za pojedinačne korisnike takođe se obično čuvaju u `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` u novijim verzijama operativnog sistema Windows.<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Алати

Neki alati su korisni za analizu košnica registra; pre nego što se oslonite na rezultate, proverite koje formate košnica i verzije svaki alat podržava:

- **Registry Editor**: Ugrađen je u Windows. To je grafički interfejs za pregledanje registra operativnog sistema Windows u trenutnoj sesiji.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Omogućava učitavanje datoteke registra i njeno pregledanje pomoću grafičkog interfejsa. Sadrži i obeleživače koji ističu ključeve sa zanimljivim informacijama.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Takođe ima grafički interfejs za pregledanje učitanog registra, kao i dodatke koji ističu zanimljive informacije u njemu.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Još jedna grafička aplikacija koja može da izdvoji informacije iz učitane košnice registra.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Oporavak obrisanog elementa

Obrisane ćelije hive-a mogu ostati prisutne dok se njihov prostor ponovo ne iskoristi, ali oporavak zavisi od stanja hive-a i parsera; obrisane ključeve pronađene oporavkom smatrajte dokazima koje treba proveriti, a ne zagarantovanim zapisima.

### <span class="translation-source-anchor" id="last-write-time"></span>Vreme poslednjeg upisa

Ključevi registratora imaju vremensku oznaku poslednjeg upisa; Windows je prikazuje za ključ ili bilo koju njegovu vrednost, tako da vrednost ne mora nužno imati sopstvenu nezavisnu vremensku oznaku izmene.<sup>[[52]](#references)</sup>

### SAM

Hive **SAM** sadrži podatke o lokalnim korisničkim i grupnim nalozima, uključujući heševe lozinki zaštićene materijalom sistemskog boot-ključa.<sup>[[38]](#references)[[39]](#references)</sup>

U `SAM\Domains\Account\Users` možete pronaći identifikatore naloga i neka polja za prijavljivanje i smernice. Za izdvajanje heševa van mreže potreban je i hive `SYSTEM` kako bi se oporavio odgovarajući materijal boot-ključa.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Zanimljivi unosi u Windows Registry-ju


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Pokrenuti programi

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Osnovni Windows procesi

Postojeći [tekst o uobičajenim Windows procesima](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) naveden je kao dodatna literatura; tvrdnje o ponašanju procesa proverite u aktuelnoj Windows dokumentaciji i lokalnim dokazima.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Nedavne Windows aplikacije

У верзијама оперативног система Windows 10 у којима је доступан, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` садржи поткључеве за појединачне апликације са пољима као што су време последње употребе и број покретања; артефакт је уклоњен у каснијим издањима, па проверите циљну верзију.<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (nadgledanje aktivnosti u pozadini)

Na sistemima koji podržavaju Background Activity Moderator, pregledajte putanju `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` ili noviju putanju `...\bam\State\UserSettings\{SID}`. Вредности су организоване по SID-у корисника и могу да садрже праћене путање до извршних датотека и податке о извршавању налик вредностима FILETIME; артефакт зависи од верзије и требало би га потврдити другим доказима.<sup>[[46]](#references)</sup>

### Windows Prefetch

Prefetch kešira resurse i metapodatke o pokretanju kako bi programi mogli brže da se pokrenu.

Prefetch datoteke čuvaju se kao datoteke `.pf` u direktorijumu `C:\Windows\Prefetch`; format, period čuvanja i ograničenja broja datoteka razlikuju se među verzijama Windowsa. Microsoft navodi da se u Windowsu 8 i novijim verzijama čuva poslednjih osam vremena izvršavanja i do 1024 datoteke, pa ne treba uopštavati starije sažetke sa fiksnim ograničenjima.<sup>[[13]](#references)</sup>

Naziv datoteke obično koristi obrazac `{program_name}-{hash}.pf`, pri čemu se heš izvodi iz konteksta izvršavanja, kao što su putanja i argumenti; Windows 10 i novije verzije mogu da komprimuju datoteku. Prisustvo je koristan dokaz izvršavanja, ali samo po sebi ne dokazuje da je program pokrenuo korisnik i treba ga povezati sa drugim artefaktima.<sup>[[13]](#references)</sup>

Za pregled ovih datoteka možete koristiti [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), čija dokumentacija navodi parsiranje direktorijuma, CSV/HTML izlaz i podršku za dekompresiju odgovarajućih Windows 10 Prefetch datoteka.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (nadgledanje aktivnosti u pozadini) – Windows Prefetch: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** dopunjuje Prefetch koristeći istorijske obrasce upotrebe radi bržeg učitavanja. Na sistemima koji ih generišu, njegove datoteke baze podataka obično se nalaze na lokaciji `C:\Windows\Prefetch\Ag*.db`; format i prisustvo zavise od verzije.<sup>[[41]](#references)</sup>

Ove baze podataka mogu da sadrže nazive aplikacija, broj korišćenja, pristupljene datoteke ili diskove, putanje i vremenske raspone, ali ne treba ih smatrati preciznim evidencijama izvršavanja.<sup>[[41]](#references)</sup>

Postojeća veza ka [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) zadržana je kao mogući parser; pre upotrebe proverite njegovu trenutnu dostupnost i podržani izlaz u dokumentaciji alata.

### SRUM

**System Resource Usage Monitor** (SRUM) beleži korišćenje resursa po aplikacijama i korisnicima. Uveden je u operativnom sistemu Windows 8 i čuva podatke u ESE bazi podataka `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Pruža sledeće informacije:

- ID aplikacije i putanja
- Korisnik/SID povezan sa zapisom
- Poslati bajtovi
- Primljeni bajtovi
- Mrežni interfejs
- Trajanje veze
- Trajanje procesa

Učestalost prikupljanja i period čuvanja zavise od implementacije; nemojte pretpostavljati da svaki zapis predstavlja tačan interval izvršavanja od 60 minuta.<sup>[[13]](#references)</sup>

Podatke možete izdvojiti i pregledati pomoću alata [**srum_dump**](https://github.com/MarkBaggett/srum-dump), koristeći opcije navedene u dokumentaciji aktuelne verzije alata.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, poznat i kao **ShimCache**, deo je Windows infrastrukture za kompatibilnost aplikacija i beleži metapodatke datoteka radi donošenja odluka o kompatibilnosti. Putanja do košnice registra, format zapisa, kapacitet zadržavanja i polja razlikuju se u zavisnosti od izdanja operativnog sistema Windows; u savremenim verzijama Windowsa, ShimCache sam po sebi ne može da dokaže da je korisnik izvršio datoteku. Obradite relevantnu košnicu registra `SYSTEM` pomoću alata [**AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) i potkrepite njegov izlaz drugim artefaktima izvršavanja.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): Za parsiranje sačuvanih informacija preporučuje se korišćenje alata AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

Datoteka **Amcache.hve** je košnica registra koja sadrži popis aplikacija i datoteka koje je Windows zabeležio. Obično se nalazi na lokaciji `C:\Windows\AppCompat\Programs\Amcache.hve`.

Može da sadrži povezane i nepovezane unose datoteka, putanje i SHA1 vrednosti, ali njeno prisustvo predstavlja dokaz o popisu i samo po sebi ne dokazuje da je proces izvršen.<sup>[[13]](#references)[[44]](#references)</sup>

За издвајање и анализу **Amcache.hve** користите алатку [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Ова команда анализира hive и уписује резултат у CSV датотеку.<sup>[[44]](#references)</sup>

Na primer:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Међу генерисаним CSV датотекама, `Amcache_Unassociated file entries` може бити корисна при истраживању датотека које нису повезане са препознатим програмом.<sup>[[44]](#references)</sup>

### RecentFileCache

На системима Windows 7, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` може садржати информације о недавно уоченим извршним датотекама; доступност и значење зависе од верзије.

За анализу датотеке можете користити [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser).<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Планирани задаци

Докази о планираним задацима могу се пронаћи у `C:\Windows\System32\Tasks` за савремене задатке и у `C:\Windows\Tasks` са датотекама `.job` за застареле задатке; прегледајте формат дефиниције задатка који одговара оперативном систему.<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Servisi

База података Service Control Manager-а налази се у `SYSTEM\CurrentControlSet\Services` (за офлајн кошницу SYSTEM, прегледајте одговарајући кључ control-set-а); садржи конфигурацију услуга и управљачких програма, као што су путање до извршних датотека и типови покретања.<sup>[[55]](#references)</sup>

### **Windows Store**

Инсталиране апликације из Windows продавнице могу бити представљене у `\ProgramData\Microsoft\Windows\AppRepository\`, укључујући базу података **`StateRepository-Machine.srd`**. Шема и путање се разликују у зависности од издања Windows-а.<sup>[[54]](#references)</sup>

База података може да садржи идентификаторе апликација, бројеве пакета и приказане називе. Саме празнине у идентификаторима нису доказ да је апликација деинсталирана; проверите и стање пакета и регистратора.

Регистрације пакета могу се појавити и у `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Microsoft документује поткључ `Deprovisioned` специфичан за верзију за уклоњене унапред инсталиране апликације; немојте претпостављати да поткључ `Deleted` постоји у свакој верзији.<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Čišćenje Windows Plug and Play sistema](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Istraživanje čestih Windows procesa](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Digitalno-forenzički pogled na Windows 10 obaveštenja](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Forenzički alati Erica Zimmermana](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier i alternativni tokovi podataka](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Услуга Volume Shadow Copy](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Операције прављења резервних копија и враћања регистратора помоћу VSS-а](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Кључеви регистратора за прављење резервних копија и враћање](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Проблем са перформансама програма Word на локацији за аутоматски опоравак](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Приручник за реаговање на инциденте](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: бинарни формат датотеке везе љуске](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB MTP форензика: препознавање трагова ексфилтрације података](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Ставке евиденције инсталације уређаја SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID и сродни типови](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Проналажење и пренос Outlook датотека са подацима](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Укључивање режима кешираног Exchange-а](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Синхронизује се само подскуп ставки](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Подешавање ограничења величине Outlook датотека са подацима](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Профили – где Thunderbird чува корисничке податке](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Подешавања Thunderbird налога и mbox директоријуми](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Интерфејс IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Pregledač sličica](https://thumbsviewer.github.io)
- [33] [Pregledač keša sličica](https://thumbcacheviewer.github.io)
- [34] [Košnice registra](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Registar sistema nije sačuvan u RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Oporavak Windows registra](https://www.mitec.cz/wrr.html)
- [38] [Udaljeno uređivanje registra](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Tehnički pregled lozinki](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Dokazi iz Superfetch-a](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Модератор активности у позадини](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [Регистар – RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Брзо штампање престаје да штампа PDF прилоге у Outlook Desktop-у](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Датотеке Виндовс регистра](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Kernelov pregledač PST datoteka](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Kernel OST pregledač](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [Спречите да се уклоњене апликације поново појаве током ажурирања](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT: резултати тестирања FTK-а и Registry Viewer-а](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [База података инсталираних услуга](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [Задаци](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [Планирани задаци не успевају уз грешку „Услуга планера задатака није доступна“](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [Кретање кроз базу података програма Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322: формат интернетских порука](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [Управљање функцијом Recall за Windows клијенте](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [Да ли је прозор програма Windows Notepad заиста празан?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [Библиотека стања програма Notepad и WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [Istraživanje Windows artefakata: Notepad datoteke](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Podrška za Markdown u Windows Notepadu](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
