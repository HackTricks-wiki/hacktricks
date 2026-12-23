# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Uchambuzi wa Kumbukumbu ya Matukio ya Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Mahali pa kumbukumbu na vitazamaji

Kulingana na mtoa huduma, matukio ya Windows yanaweza kuwa na:

- Kilichotokea
- Muhuri wa muda wa `TimeCreated` ambao lazima utafsiriwe kwa kuzingatia muundo wa tukio na muktadha wa muda wa seva pangishi
- Watumiaji waliohusika
- Seva pangishi zilizohusika (jina la seva pangishi, IP)
- Vipengee vilivyofikiwa (faili, folda, printa au huduma).<sup>[[6]](#references)</sup>

Kabla ya Windows Vista, kumbukumbu za matukio kwa kawaida zilitumia umbizo la zamani la mfumo pacha wa nambari katika `C:\Windows\System32\config`; Vista na matoleo ya baadaye hutumia umbizo la Kumbukumbu ya Matukio ya Windows, kwa kawaida katika `C:\Windows\System32\winevt\Logs`, huku faili za `.evtx` zikiwa na data ya matukio iliyowasilishwa katika XML.<sup>[[3]](#references)[[4]](#references)</sup>

Sajili ya SYSTEM huhifadhi usanidi wa chaneli katika **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, ikijumuisha njia ya faili iliyosanidiwa na mipangilio ya uhifadhi.<sup>[[4]](#references)</sup>

Zinaweza kutazamwa kwa kutumia Kitazamaji cha Matukio cha Windows (**`eventvwr.msc`**) au zana kama vile [**Event Log Explorer**](https://eventlogxp.com) na [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Kuelewa Uwekaji wa Kumbukumbu za Matukio ya Usalama wa Windows

Katika Vista na matoleo ya baadaye, chaneli ya Usalama huhifadhiwa kwa kawaida kwenye `C:\Windows\System32\winevt\Logs\Security.evtx`. Ukubwa wake wa juu na sera ya kuhifadhi zinaweza kusanidiwa; kwa uwekaji wa kumbukumbu wa mzunguko, rekodi za zamani zinaweza kufutwa faili inapofikia kikomo chake. Chaneli inaweza kurekodi matukio ya uthibitishaji, kuondoka, mapendeleo, sera ya ukaguzi na ufikiaji wa vipengee wakati ukaguzi husika umewashwa.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Vitambulisho Muhimu vya Matukio kwa Uthibitishaji wa Mtumiaji:

- **Kitambulisho cha Tukio 4624**: Kuingia kwa akaunti kulikofaulu.<sup>[[7]](#references)</sup>
- **Kitambulisho cha Tukio 4625**: Kuingia kwa akaunti kulikoshindwa.<sup>[[8]](#references)</sup>
- **Kitambulisho cha Tukio 4634**: Kipindi cha kuingia kilisitishwa.<sup>[[9]](#references)</sup>
- **Kitambulisho cha Tukio 4647**: Mtumiaji alianzisha kuondoka.<sup>[[10]](#references)</sup>
- **Kitambulisho cha Tukio 4672**: Mapendeleo maalum yalipewa akaunti mpya iliyoingia; hili ni jambo la kawaida kwa akaunti za mfumo na za msimamizi, kwa hiyo peke yake si uthibitisho wa shughuli hasidi.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Aina za kuingia zinazorekodiwa kwa kawaida katika 4624, 4625, 4634 na 4647:

- **Shirikishi (2)**: Kuingia shirikishi kwenye kompyuta ya karibu.
- **Mtandao (3)**: Ufikiaji wa rasilimali iliyoshirikiwa.
- **Kundi (4)**: Kuingia kwa mchakato wa kundi.
- **Huduma (5)**: Kuingia kwa huduma.
- **Kufungua (7)**: Kufungua kituo cha kazi.
- **NetworkCleartext (8)**: Kuingia kupitia mtandao kunakowasilisha vitambulisho kwa maandishi ya kawaida kwenye kifurushi cha uthibitishaji.
- **NewCredentials (9)**: Kuingia kunakotumia vitambulisho mbadala vilivyotolewa kwa miunganisho ya nje.
- **RemoteInteractive (10)**: Kuingia kwa Kompyuta ya Mbali au Huduma za Kituo.
- **CachedInteractive (11)**: Kuingia shirikishi kwa kutumia vitambulisho vya kikoa vilivyohifadhiwa kwenye akiba.
- **CachedRemoteInteractive (12)**: Kuingia kwa mbali shirikishi kwa kutumia taarifa zilizohifadhiwa kwenye akiba.
- **CachedUnlock (13)**: Kufungua kwa kutumia kitambulisho kilichohifadhiwa kwenye akiba.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Misimbo ya Hali na Hali Ndogo kwa EventID 4625:

- **0xC0000064**: Hakuna mtumiaji wa aina hiyo.
- **0xC000006A**: Jina la mtumiaji ni sahihi lakini nenosiri si sahihi.
- **0xC0000234**: Akaunti imefungwa.
- **0xC0000072**: Akaunti imezimwa.
- **0xC000006F**: Kuingia nje ya saa zinazoruhusiwa.
- **0xC0000070**: Ukiukaji wa kizuizi cha kituo cha kazi.
- **0xC0000193**: Muda wa akaunti umeisha.
- **0xC0000071**: Muda wa nenosiri umeisha.
- **0xC0000133**: Tofauti ya saa kati ya mteja na seva ni kubwa mno.
- **0xC0000224**: Akaunti lazima ibadilishe nenosiri lake.
- **0xC0000225**: `STATUS_NOT_FOUND`; msimbo huu pekee hauonyeshi hitilafu ya mfumo wala shambulio.
- **0xC000015B**: Aina ya kuingia iliyoombwa haijaruhusiwa kwa akaunti.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Kitambulisho cha Tukio 4616:

- **Mabadiliko ya Saa**: Saa ya mfumo ilibadilishwa. Matukio mengi yanaonyesha marekebisho ya kawaida ya huduma ya saa, kwa hivyo linganisha mhusika na chanzo cha saa kabla ya kuchukulia kuwa ni kuchezea mfumo.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Vitambulisho vya matukio 12, 13, 1074, 6005, 6006, 6008 na 6009:

- **Muktadha wa nishati na huduma**: Tukio la 12 hurekodi kuwashwa kwa mfumo endeshi, la 13 hurekodi kuzimwa kwake, la 1074 hurekodi kuzimwa au kuwashwa upya kulikopangwa, la 6008 huonyesha kuzimwa kusikotarajiwa, na la 6009 hurekodi toleo la Windows wakati wa kuwasha. Matukio ya 6005 na 6006 yanaonyesha kuwa huduma ya Rekodi ya Matukio ilianza na kusimama, mtawalia; yenyewe si uthibitisho wa kuwashwa na kuzimwa kwa mfumo wa uendeshaji.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Kitambulisho cha Tukio 1102:

- **Kufutwa kwa Rekodi**: Tukio la 1102 hurekodi kuwa rekodi ya ukaguzi wa Usalama ilifutwa; chunguza mhusika na matukio yanayolizunguka badala ya kudhania nia kwa kutegemea tukio hili pekee.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Vitambulisho vya matukio vya ufuatiliaji wa vifaa vya USB:

- **20001 / 20003**: Matukio ya usakinishaji wa kifaa ya `UserPnp`, yanayoweza kusaidia kubaini matumizi au usakinishaji wa kwanza.
- **10000 / 10100**: Matukio ya `DriverFrameworks-UserMode` yanayoweza kutokea pamoja na shughuli za kifaa.
- **Kitambulisho cha Tukio 112**: Shughuli ya `DeviceSetupManager/Admin` inayoweza kutoa mihuri ya muda inayohusiana na uingizaji wa kifaa.
- Mtoa huduma, chaneli na maana za matukio hutofautiana kulingana na toleo la Windows; kagua jina la mtoa huduma na data ya tukio kabla ya kubainisha maana yake.<sup>[[16]](#references)</sup>

Kwa mifano ya vitendo kuhusu aina za kuingia na nyenzo za vitambulisho vinavyohusishwa nazo, tazama [mwongozo wa kina wa Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Maelezo ya tukio, yakiwemo aina ya kuingia, hali, hali ndogo, anwani chanzo na sehemu za mchakato, hutoa muktadha wa Kitambulisho cha Tukio 4625; msimbo wa hali au muundo wa kushindwa unaojirudia ni kidokezo cha uchunguzi, si hitimisho.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Kurejesha Matukio ya Windows

Kwa kuwa kumbukumbu za matukio mara nyingi huandikwa kwa mzunguko, rekodi zilizofutwa kwa kuandikwa upya na kinasa kumbukumbu huenda zisiweze kurejeshwa. Hifadhi nakala ya uchunguzi wa kitaalamu au nakala ya kufanya kazi kabla ya kuingiliana na mfumo unaoendelea; tumia kichanganuzi au zana ya kuchimbua data iliyothibitishwa kama vile **Bulk_extractor** baada tu ya kuthibitisha kuwa toleo la zana linaunga mkono data lengwa ya `.evtx`, na usitoe plagi ya mfumo unaoendelea kwa lengo la kujaribu tu kurejesha matukio.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Kutambua Mashambulizi ya Kawaida kupitia Matukio ya Windows

Kwa marejeleo ya vitambulisho vya matukio kwa matumizi ya vitendo, tazama kiungo kilichopo cha [Red Team Recipe](https://redteamrecipe.com/event-codes/) na uthibitishe mifano yake kwa kutumia nyaraka za mtoa huduma zilizo hapo juu.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Mashambulizi ya Kunyakua Nenosiri kwa Nguvu

Linganisha kushindwa kuingia kunakojirudia kwa Kitambulisho cha Tukio 4625 na mafanikio ya baadaye ya 4624, aina ya kuingia, hali, chanzo na muktadha wa akaunti; mfuatano huo ni kiashiria cha uchunguzi, si uthibitisho wa shambulio.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Mabadiliko ya Muda

Kitambulisho cha Tukio 4616 hurekodi mabadiliko ya saa ya mfumo, ambayo yanaweza kutatiza uchanganuzi wa ratiba ya matukio; linganisha na ushahidi wa huduma ya saa na wa kifaa.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Ufuatiliaji wa Vifaa vya USB

Vitambulisho vya matukio ya USB hutegemea mtoa huduma; husisha `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100, na `DeviceSetupManager/Admin` 112 na [SetupAPI](README.md#setupapi) pamoja na [vizalia vya sajili](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Matukio ya Nishati ya Mfumo

Tumia 12/13/1074/6008/6009 kwa muktadha wa kuwasha, kuzima, kuwasha upya mfumo wa uendeshaji na kukatika kwa umeme kusikotarajiwa; 6005/6006 huashiria kuanza/kusimama kwa huduma ya Kumbukumbu ya Matukio.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Kufuta Kumbukumbu

Kitambulisho cha Tukio la Usalama 1102 hurekodi kuwa kumbukumbu ya ukaguzi wa Usalama imefutwa na kinapaswa kuhusishwa na akaunti na mchakato uliohusika.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Vizalia vya Windows vinavyohusiana

Kwa ushahidi wa mfumo wa faili, programu na sajili, tumia [Katalogi ya vizalia vya Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Zana za uchunguzi wa kitaalamu za Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [Maingizo ya kumbukumbu ya usakinishaji wa kifaa ya SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Muundo wa Faili ya Kumbukumbu ya Matukio](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Ufunguo wa sajili wa Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Sifa ya tukio la TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Tukio 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Tukio 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Tukio 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Tukio 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Tukio 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: Thamani za NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Tukio 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Kutatua tatizo la kuwasha upya kusikotarajiwa kwa kutumia kumbukumbu za matukio ya mfumo](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Kutatua tatizo la kuzima kunapoendelea](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Uchunguzi wa Kitaalamu wa Vifaa vya Hifadhi vya USB kwa Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Aina za Kuingia kwenye Windows za Kushangaza](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Kichunguzi cha Kumbukumbu ya Matukio](https://eventlogxp.com)
- [19] [Tukio la 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
