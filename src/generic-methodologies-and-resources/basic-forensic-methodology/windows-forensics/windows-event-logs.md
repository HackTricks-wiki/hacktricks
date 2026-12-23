# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Анализа евиденције догађаја у Windows-у

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Локације евиденција и прегледачи

У зависности од добављача, Windows догађаји могу садржати:

- Шта се догодило
- Временску ознаку `TimeCreated`, коју треба тумачити у складу са шемом догађаја и временским контекстом хоста
- Укључене кориснике
- Укључене хостове (назив хоста, IP адресу)
- Приступљена средства (датотеке, фасцикле, штампачи или услуге).<sup>[[6]](#references)</sup>

Пре Windows Vista, евиденције догађаја су углавном користиле застарели бинарни формат у директоријуму `C:\Windows\System32\config`; Vista и новије верзије користе формат Windows Event Log, обично у директоријуму `C:\Windows\System32\winevt\Logs`, где датотеке `.evtx` садрже податке о догађајима приказане у XML формату.<sup>[[3]](#references)[[4]](#references)</sup>

Регистар SYSTEM чува конфигурацију канала на локацији **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, укључујући подешену путању до датотеке и подешавања задржавања.<sup>[[4]](#references)</sup>

Могу се прегледати помоћу Windows Event Viewer-а (**`eventvwr.msc`**) или алата као што су [**Event Log Explorer**](https://eventlogxp.com) и [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Razumevanje evidentiranja bezbednosnih događaja u operativnom sistemu Windows

U sistemu Vista i novijim verzijama, kanal Security se obično čuva na lokaciji `C:\Windows\System32\winevt\Logs\Security.evtx`. Maksimalna veličina i smernice za zadržavanje mogu se podešavati; uz kružno evidentiranje, stariji zapisi mogu biti prepisani kada datoteka dostigne ograničenje. Канал може да бележи догађаје аутентификације, одјављивања, привилегија, политике надзора и приступа објектима када је омогућен одговарајући надзор.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Važni ID-jevi događaja za autentifikaciju korisnika:

- **ИД догађаја 4624**: Успешно пријављивање налога.<sup>[[7]](#references)</sup>
- **ИД догађаја 4625**: Неуспешно пријављивање налога.<sup>[[8]](#references)</sup>
- **ИД догађаја 4634**: Сесија пријаве је прекинута.<sup>[[9]](#references)</sup>
- **ИД догађаја 4647**: Корисник је покренуо одјављивање.<sup>[[10]](#references)</sup>
- **ИД догађаја 4672**: Посебне привилегије су додељене новој пријави; то је уобичајено за системске и администраторске налоге, па само по себи не представља доказ злонамерне активности.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Tipovi prijave koji se obično beleže u događajima 4624, 4625, 4634 i 4647:

- **Interaktivna (2)**: Lokalna interaktivna prijava.
- **Mrežna (3)**: Pristup deljenom resursu.
- **Paketna (4)**: Prijava paketnog procesa.
- **Servisna (5)**: Prijava servisa.
- **Otključavanje (7)**: Otključavanje radne stanice.
- **NetworkCleartext (8)**: Mrežna prijava koja autentifikacionom paketu prosleđuje akreditive u čistom tekstu.
- **NewCredentials (9)**: Prijava uz korišćenje dostavljenih alternativnih akreditiva za odlazne veze.
- **RemoteInteractive (10)**: Prijava preko udaljene radne površine ili terminalskih servisa.
- **CachedInteractive (11)**: Interaktivna prijava uz korišćenje keširanih akreditiva domena.
- **CachedRemoteInteractive (12)**: Keširana udaljena interaktivna prijava.
- **CachedUnlock (13)**: Otključavanje pomoću keširanih akreditiva.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Kodovi statusa i podstatusa za događaj 4625:

- **0xC0000064**: Korisnik ne postoji.
- **0xC000006A**: Tačno korisničko ime, ali pogrešna lozinka.
- **0xC0000234**: Nalog je zaključan.
- **0xC0000072**: Nalog je onemogućen.
- **0xC000006F**: Prijavljivanje van dozvoljenog vremena.
- **0xC0000070**: Kršenje ograničenja radne stanice.
- **0xC0000193**: Nalog je istekao.
- **0xC0000071**: Lozinka je istekla.
- **0xC0000133**: Vremenska razlika između klijenta i servera je prevelika.
- **0xC0000224**: Nalog mora da promeni lozinku.
- **0xC0000225**: `STATUS_NOT_FOUND`; sam kod ne ukazuje na sistemsku grešku niti na napad.
- **0xC000015B**: Zahtevani tip prijavljivanja nije odobren za ovaj nalog.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID događaja 4616:

- **Promena vremena**: Sistemsko vreme je promenjeno. Mnogi događaji odražavaju rutinsku korekciju vremena putem vremenskog servisa, zato proverite aktera i izvor vremena pre nego što promenu smatrate neovlašćenim menjanjem.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>ID-jevi događaja 12, 13, 1074, 6005, 6006, 6008 i 6009:

- **Kontekst napajanja i servisa**: Događaj 12 beleži pokretanje operativnog sistema, 13 njegovo gašenje, 1074 planirano gašenje ili ponovno pokretanje, 6008 ukazuje na neočekivano gašenje, a 6009 beleži verziju sistema Windows pri pokretanju. Događaji 6005 i 6006 ukazuju na to da je usluga Evidencije događaja pokrenuta, odnosno zaustavljena; oni sami po sebi ne dokazuju pokretanje i isključivanje operativnog sistema.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID događaja 1102:

- **Brisanje evidencije**: Događaj 1102 beleži da je bezbednosni revizorski dnevnik obrisan; istražite aktera i okolne događaje, umesto da samo na osnovu ovog događaja pretpostavite nameru.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>ID-jevi događaja za praćenje USB uređaja:

- **20001 / 20003**: Događaji instalacije uređaja `UserPnp` koji mogu pomoći u utvrđivanju prve upotrebe ili aktivnosti instalacije.
- **10000 / 10100**: Događaji `DriverFrameworks-UserMode` koji mogu pratiti aktivnost uređaja.
- **ID događaja 112**: Aktivnost `DeviceSetupManager/Admin` koja može pružiti vremenske oznake povezane sa priključivanjem uređaja.
- Značenje dobavljača, kanala i događaja razlikuje se u zavisnosti od verzije operativnog sistema Windows; proverite naziv dobavljača i sadržaj događaja pre nego što mu pripišete značenje.<sup>[[16]](#references)</sup>

Praktične primere tipova prijavljivanja i odgovarajućih podataka o akreditivima potražite u [detaljnom vodiču kompanije Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Detalji događaja, uključujući tip prijavljivanja, status, podstatus, izvornu adresu i polja procesa, pružaju kontekst za ID događaja 4625; statusni kôd ili ponavljani obrazac neuspeha predstavljaju trag za istragu, a ne zaključak.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Oporavak Windows događaja

Pošto su evidencije događaja obično kružne, zapisi koje je zapisivač prebrisao možda se ne mogu oporaviti. Sačuvajte forenzičku sliku ili radnu kopiju pre interakcije sa aktivnim sistemom; koristite provereni parser ili alat za izdvajanje podataka, kao što je **Bulk_extractor** , tek nakon što proverite da verzija alata podržava ciljane podatke `.evtx`, i nemojte isključivati sistem koji radi samo da biste pokušali da povratite događaje.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Prepoznavanje čestih napada pomoću Windows događaja

Za praktični referentni vodič za ID-jeve događaja pogledajte postojeću vezu [Red Team Recipe](https://redteamrecipe.com/event-codes/) i proverite primere u njoj u odnosu na gorenavedenu dokumentaciju dobavljača.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Napadi grubom silom

Povežite ponovljene neuspešne pokušaje sa ID-om događaja 4625 sa kasnijim uspešnim prijavljivanjem 4624, tipom prijavljivanja, statusom, izvorom i kontekstom naloga; takav sled je pokazatelj za istragu, a ne dokaz napada.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Promena vremena

ID događaja 4616 beleži promene sistemskog vremena, što može da oteža analizu vremenske linije; uporedite ga sa dokazima o vremenskom servisu i računaru.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Praćenje USB uređaja

ID-jevi USB događaja zavise od dobavljača; povežite `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 i `DeviceSetupManager/Admin` 112 sa zapisima [SetupAPI](README.md#setupapi) i [registratora](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Događaji napajanja sistema

Koristite 12/13/1074/6008/6009 za kontekst pokretanja, gašenja i ponovnog pokretanja operativnog sistema, kao i neočekivanog nestanka napajanja; 6005/6006 označavaju pokretanje/zaustavljanje usluge Event Log.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Brisanje evidencije

Bezbednosni događaj ID 1102 beleži da je bezbednosni dnevnik nadzora obrisan i treba ga povezati sa odgovornim nalogom i procesom.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Povezani Windows artefakti

Za dokaze iz sistema datoteka, aplikacija i registratora koristite [katalog Windows artefakata](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Forenzički alati Erica Zimmermana](https://ericzimmerman.github.io/#!index.md)
- [2] [Unosi u evidenciji instalacije uređaja SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Format datoteke Event Log](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Ključ registratora Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Svojstvo događaja TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Događaj 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Događaj 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Događaj 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Događaj 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Događaj 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS vrednosti](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Događaj 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Rešavanje problema neočekivanih ponovnih pokretanja pomoću sistemskih evidencija događaja](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Rešavanje problema pri gašenju u toku](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Forenzika USB uređaja za skladištenje podataka u operativnom sistemu Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Izvanredni tipovi prijavljivanja u Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Istraživač evidencije događaja](https://eventlogxp.com)
- [19] [Događaj 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
