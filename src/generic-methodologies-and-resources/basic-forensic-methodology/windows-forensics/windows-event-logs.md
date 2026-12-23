# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Windows-gebeurtenislogboekontleding

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Logboekliggings en -kykers

Afhangend van die verskaffer kan Windows-gebeurtenisse die volgende bevat:

- Wat gebeur het
- ’n `TimeCreated`-tydstempel wat met inagneming van die gebeurtenisskema en die gasheer se tydkonteks geïnterpreteer moet word
- Betrokke gebruikers
- Betrokke gashere (gasheernaam, IP)
- Bates waartoe toegang verkry is (lêers, vouers, drukkers of dienste).<sup>[[6]](#references)</sup>

Voor Windows Vista het gebeurtenislogboeke gewoonlik die verouderde binêre formaat in `C:\Windows\System32\config` gebruik; Vista en nuwer weergawes gebruik die Windows-gebeurtenislogboekformaat, gewoonlik in `C:\Windows\System32\winevt\Logs`, met `.evtx`-lêers wat XML-gerenderde gebeurtenisdata bevat.<sup>[[3]](#references)[[4]](#references)</sup>

Die SYSTEM-register stoor kanaalkonfigurasie onder **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, insluitend die opgestelde lêerpad en bewaarbeleidinstellings.<sup>[[4]](#references)</sup>

Dit kan met Windows Event Viewer (**`eventvwr.msc`**) of nutsmiddels soos [**Event Log Explorer**](https://eventlogxp.com) en [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md) bekyk word.<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Verstaan van Windows-sekuriteitsgebeurtenisregistrasie

Op Vista en later word die Security-kanaal gewoonlik gestoor by `C:\Windows\System32\winevt\Logs\Security.evtx`. Die maksimum grootte en behoudbeleid daarvan kan opgestel word; met sirkelvormige registrasie kan ouer rekords oorskryf word wanneer die lêer sy limiet bereik. Die kanaal kan verifikasie-, afmeld-, voorreg-, ouditbeleid- en objektoeganggebeurtenisse aanteken wanneer die toepaslike ouditering geaktiveer is.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Belangrike gebeurtenis-ID's vir gebruikersverifikasie:

- **Gebeurtenis-ID 4624**: ’n Suksesvolle rekeningaanmelding.<sup>[[7]](#references)</sup>
- **Gebeurtenis-ID 4625**: ’n Mislukte rekeningaanmelding.<sup>[[8]](#references)</sup>
- **Gebeurtenis-ID 4634**: ’n Aanmeldingsessie is beëindig.<sup>[[9]](#references)</sup>
- **Gebeurtenis-ID 4647**: ’n Gebruiker het ’n afmelding begin.<sup>[[10]](#references)</sup>
- **Gebeurtenis-ID 4672**: Spesiale voorregte is aan ’n nuwe aanmelding toegeken; dit is algemeen vir stelsel- en administrateurrekeninge en is dus nie op sigself bewys van kwaadwillige aktiwiteit nie.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Aanmeldingstipes wat algemeen in 4624, 4625, 4634 en 4647 aangeteken word:

- **Interaktief (2)**: 'n Interaktiewe plaaslike aanmelding.
- **Netwerk (3)**: Toegang tot 'n gedeelde hulpbron.
- **Bondel (4)**: 'n Bondelprosesaanmelding.
- **Diens (5)**: 'n Diensaanmelding.
- **Ontsluit (7)**: Die ontsluiting van 'n werkstasie.
- **NetworkCleartext (8)**: 'n Netwerkaanmelding wat geloofsbriewe in gewone teks aan die verifikasiepakket verskaf.
- **NewCredentials (9)**: 'n Aanmelding wat verskafte alternatiewe geloofsbriewe vir uitgaande verbindings gebruik.
- **Afgeleë interaktief (10)**: 'n Aanmelding via Remote Desktop of Terminal Services.
- **Gekasde interaktief (11)**: 'n Interaktiewe aanmelding wat gekasde domeingeloofsbriewe gebruik.
- **Gekasde afgeleë interaktief (12)**: 'n Gekasde afgeleë-interaktiewe aanmelding.
- **CachedUnlock (13)**: ’n Ontsluiting met behulp van kasbewyse.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Status- en substatuskodes vir EventID 4625:

- **0xC0000064**: Geen sodanige gebruiker nie.
- **0xC000006A**: Gebruikersnaam korrek, maar wagwoord verkeerd.
- **0xC0000234**: Rekening gesluit.
- **0xC0000072**: Rekening gedeaktiveer.
- **0xC000006F**: Aanmelding buite toegelate ure.
- **0xC0000070**: Oortreding van werkstasiebeperking.
- **0xC0000193**: Rekening het verval.
- **0xC0000071**: Wagwoord het verval.
- **0xC0000133**: Die tydsverskil tussen die kliënt en bediener is te groot.
- **0xC0000224**: Die rekening moet sy wagwoord verander.
- **0xC0000225**: `STATUS_NOT_FOUND`; die kode alleen dui nie op ’n stelselfout of ’n aanval nie.
- **0xC000015B**: Die aangevraagde aanmeldtipe word nie aan die rekening toegestaan nie.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Gebeurtenis-ID 4616:

- **Tydsverandering**: Die stelseltyd is verander. Baie gebeurtenisse weerspieël roetine-korreksies deur die tyddiens; korreleer dus die akteur en tydbron voordat jy dit as peutery beskou.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Gebeurtenis-ID’s 12, 13, 1074, 6005, 6006, 6008 en 6009:

- **Krag- en diensverband**: Gebeurtenis 12 teken die begin van die bedryfstelsel aan, 13 teken die afskakeling van die bedryfstelsel aan, 1074 teken ’n beplande afskakeling of herbegin aan, 6008 dui op ’n onverwagte afskakeling, en 6009 teken die Windows-weergawe tydens selflaai aan. Gebeurtenisse 6005 en 6006 dui onderskeidelik aan dat die Gebeurtenislogboek-diens begin en gestop het; hulle bewys nie op sigself dat die bedryfstelsel begin of afgeskakel is nie.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Gebeurtenis-ID 1102:

- **Logboekskraping**: Gebeurtenis 1102 teken aan dat die Sekuriteitsouditlogboek skoongemaak is; ondersoek die akteur en omliggende gebeurtenisse eerder as om op grond van hierdie gebeurtenis alleen ’n bedoeling te veronderstel.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Gebeurtenis-ID’s vir USB-toestelnasporing:

- **20001 / 20003**: `UserPnp`-gebeurtenisse vir toestelinstallasie wat kan help om eerste gebruik of installasie-aktiwiteit vas te stel.
- **10000 / 10100**: `DriverFrameworks-UserMode`-gebeurtenisse wat met toestelaktiwiteit kan saamval.
- **Gebeurtenis-ID 112**: `DeviceSetupManager/Admin`-aktiwiteit wat tydstempels kan verskaf wat met invoeging verband hou.
- Verskaffer-, kanaal- en gebeurtenisbetekenisse verskil volgens Windows-weergawe; ondersoek die verskaffernaam en gebeurtenislas voordat jy betekenis daaraan toeken.<sup>[[16]](#references)</sup>

Vir praktiese voorbeelde van aanmeldingstipes en die gepaardgaande geloofsbriewemateriaal, sien [Altered Security se gedetailleerde gids](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Gebeurtenisbesonderhede, insluitend die aanmeldingstipe, status, substatus, bronadres en prosesvelde, verskaf konteks vir Gebeurtenis-ID 4625; ’n statuskode of herhaalde mislukkingspatroon is ’n leidraad vir ondersoek, nie ’n gevolgtrekking nie.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Herstel van Windows-gebeurtenisse

Omdat gebeurtenislogboeke dikwels sirkelvormig is, kan rekords wat deur die logboekdiens oorskryf is, onherstelbaar wees. Bewaar ’n forensiese beeld of werkkopie voordat jy met ’n lewendige stelsel omgaan; gebruik ’n bekragtigde ontleder of dataherwinner soos **Bulk_extractor** eers nadat jy bevestig het dat die nutsmiddelweergawe die teiken-`.evtx`-data ondersteun, en moenie ’n lopende stelsel ontkoppel bloot om gebeurtenisse te probeer herwin nie.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identifisering van algemene aanvalle met Windows-gebeurtenisse

Vir ’n praktiese verwysing na gebeurtenis-ID’s, sien die bestaande [Red Team Recipe](https://redteamrecipe.com/event-codes/)-skakel en bevestig die voorbeelde aan die hand van die verskafferdokumentasie hierbo.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Brute-mag-aanvalle

Korreleer herhaalde mislukkings met Gebeurtenis-ID 4625 met ’n latere sukses met 4624, die aanmeldingstipe, status, bron en rekeningkonteks; die volgorde is ’n aanduiding wat ondersoek moet word, nie ’n bewys van ’n aanval nie.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Tydsverandering

Gebeurtenis-ID 4616 teken stelseltydveranderings aan, wat tydlynontleding kan bemoeilik; vergelyk dit met tydsdiens- en gasheerbewyse.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB-toestelnasporing

USB-gebeurtenis-ID's is verskafferspesifiek; korreleer `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 en `DeviceSetupManager/Admin` 112 met [SetupAPI](README.md#setupapi) en [registerartefakte](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Stelselkraggebeurtenisse

Gebruik 12/13/1074/6008/6009 vir konteks oor OS-begin, afskakeling, herbegin en onverwagte kragverlies; 6005/6006 dui aan wanneer die Gebeurtenislog-diens begin/stop.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Verwydering van logboeke

Sekuriteitsgebeurtenis-ID 1102 teken aan dat die sekuriteitsouditlogboek skoongemaak is en moet met die verantwoordelike rekening en proses gekorreleer word.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Verwante Windows-artefakte

Vir lêerstelsel-, toepassings- en registerbewyse, gebruik die [Windows-artefakkatalogus](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Eric Zimmerman-forensiese nutsgoed](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI-toestelinstallasieloginskrywings](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Gebeurtenisloglêerformaat](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Eventlog-registersleutel](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [TimeCreated-gebeurteniseienskap](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Gebeurtenis 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Gebeurtenis 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Gebeurtenis 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Gebeurtenis 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Gebeurtenis 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS-waardes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Gebeurtenis 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Los onverwagte herbegin op deur stelselgebeurtenislogboeke te gebruik](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Los afskakeling tydens proses op](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Forensiese ondersoek van USB-bergingstoestelle vir Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Fantastiese Windows-aanmeldtipes](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Gebeurtenislogboekverkenner](https://eventlogxp.com)
- [19] [Gebeurtenis 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
