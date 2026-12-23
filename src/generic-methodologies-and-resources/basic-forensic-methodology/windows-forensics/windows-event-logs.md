# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Analiza dzienników zdarzeń systemu Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Lokalizacje dzienników i przeglądarki

Zależnie od dostawcy zdarzenia systemu Windows mogą zawierać:

- Co się wydarzyło
- Znacznik czasu `TimeCreated`, który należy interpretować z uwzględnieniem schematu zdarzenia i kontekstu czasu na hoście
- Zaangażowani użytkownicy
- Zaangażowane hosty (nazwa hosta, adres IP)
- Uzyskano dostęp do zasobów (plików, folderów, drukarek lub usług).<sup>[[6]](#references)</sup>

Przed systemem Windows Vista dzienniki zdarzeń zazwyczaj korzystały ze starszego formatu binarnego w lokalizacji `C:\Windows\System32\config`; system Vista i nowsze wersje używają formatu Dziennika zdarzeń systemu Windows, zwykle w lokalizacji `C:\Windows\System32\winevt\Logs`, a pliki `.evtx` zawierają dane zdarzeń renderowane jako XML.<sup>[[3]](#references)[[4]](#references)</sup>

Rejestr SYSTEM przechowuje konfigurację kanałów w lokalizacji **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, w tym skonfigurowaną ścieżkę pliku i ustawienia przechowywania.<sup>[[4]](#references)</sup>

Można je wyświetlić za pomocą Podglądu zdarzeń systemu Windows (**`eventvwr.msc`**) lub narzędzi takich jak [**Event Log Explorer**](https://eventlogxp.com) oraz [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Zrozumienie rejestrowania zdarzeń zabezpieczeń systemu Windows

W systemie Vista i nowszych kanał Security jest zwykle przechowywany w lokalizacji `C:\Windows\System32\winevt\Logs\Security.evtx`. Maksymalny rozmiar i zasady przechowywania można skonfigurować; przy rejestrowaniu cyklicznym starsze rekordy mogą zostać nadpisane, gdy plik osiągnie limit. Kanał może rejestrować zdarzenia uwierzytelniania, wylogowania, uprawnień, zasad inspekcji i dostępu do obiektów, jeśli włączono odpowiednie inspekcje.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Najważniejsze identyfikatory zdarzeń dotyczące uwierzytelniania użytkowników:

- **Identyfikator zdarzenia 4624**: Pomyślne logowanie na konto.<sup>[[7]](#references)</sup>
- **Identyfikator zdarzenia 4625**: Nieudane logowanie na konto.<sup>[[8]](#references)</sup>
- **Identyfikator zdarzenia 4634**: Sesja logowania została zakończona.<sup>[[9]](#references)</sup>
- **Identyfikator zdarzenia 4647**: Użytkownik zainicjował wylogowanie.<sup>[[10]](#references)</sup>
- **Identyfikator zdarzenia 4672**: Do nowego logowania przypisano specjalne uprawnienia; jest to częste w przypadku kont systemowych i administratorów, więc samo w sobie nie stanowi dowodu złośliwej aktywności.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Typy logowania często rejestrowane w zdarzeniach 4624, 4625, 4634 i 4647:

- **Interaktywne (2)**: Interaktywne logowanie lokalne.
- **Sieciowe (3)**: Dostęp do zasobu udostępnionego.
- **Wsadowe (4)**: Logowanie procesu wsadowego.
- **Usługa (5)**: Logowanie usługi.
- **Odblokowanie (7)**: Odblokowanie stacji roboczej.
- **NetworkCleartext (8)**: Logowanie sieciowe przekazujące poświadczenia w postaci jawnego tekstu do pakietu uwierzytelniającego.
- **NewCredentials (9)**: Logowanie z użyciem podanych alternatywnych poświadczeń dla połączeń wychodzących.
- **Zdalne interaktywne (10)**: Logowanie za pomocą Pulpitu zdalnego lub usług terminalowych.
- **Interaktywne z buforowanymi poświadczeniami (11)**: Interaktywne logowanie z użyciem buforowanych poświadczeń domeny.
- **Zdalne interaktywne z buforowanymi poświadczeniami (12)**: Zdalne logowanie interaktywne z użyciem buforowanych poświadczeń.
- **CachedUnlock (13)**: Odblokowanie przy użyciu buforowanych poświadczeń.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Kody stanu i podstanu dla zdarzenia 4625:

- **0xC0000064**: Nie ma takiego użytkownika.
- **0xC000006A**: Prawidłowa nazwa użytkownika, ale nieprawidłowe hasło.
- **0xC0000234**: Konto jest zablokowane.
- **0xC0000072**: Konto jest wyłączone.
- **0xC000006F**: Logowanie poza dozwolonymi godzinami.
- **0xC0000070**: Naruszenie ograniczeń dotyczących stacji roboczej.
- **0xC0000193**: Konto wygasło.
- **0xC0000071**: Hasło wygasło.
- **0xC0000133**: Różnica czasu między klientem a serwerem jest zbyt duża.
- **0xC0000224**: Konto musi zmienić hasło.
- **0xC0000225**: `STATUS_NOT_FOUND`; sam kod nie wskazuje na błąd systemu ani atak.
- **0xC000015B**: Żądany typ logowania nie jest przyznany temu kontu.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Identyfikator zdarzenia 4616:

- **Zmiana czasu**: Zmieniono czas systemowy. Wiele zdarzeń odzwierciedla rutynową korektę czasu przez usługę synchronizacji, dlatego przed uznaniem tego za manipulację skoreluj osobę wykonującą zmianę ze źródłem czasu.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Identyfikatory zdarzeń 12, 13, 1074, 6005, 6006, 6008 i 6009:

- **Kontekst zasilania i usług**: Zdarzenie 12 rejestruje uruchomienie systemu operacyjnego, 13 — jego zamknięcie, 1074 — zaplanowane zamknięcie lub ponowne uruchomienie, 6008 wskazuje nieoczekiwane zamknięcie, a 6009 rejestruje wersję systemu Windows podczas rozruchu. Zdarzenia 6005 i 6006 wskazują odpowiednio uruchomienie i zatrzymanie usługi Dziennik zdarzeń; same w sobie nie stanowią dowodu uruchomienia ani zamknięcia systemu operacyjnego.<sup>[[14]](#references)[[15]](#references)</sup>

#### EventID 1102:

- **Usunięcie dziennika**: Zdarzenie 1102 odnotowuje wyczyszczenie dziennika inspekcji zabezpieczeń; zbadaj osobę wykonującą tę czynność i zdarzenia z nią powiązane, zamiast zakładać jej intencje na podstawie samego tego zdarzenia.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Identyfikatory zdarzeń związanych ze śledzeniem urządzeń USB:

- **20001 / 20003**: Zdarzenia instalacji urządzeń `UserPnp`, które mogą pomóc ustalić pierwsze użycie lub aktywność związaną z instalacją.
- **10000 / 10100**: Zdarzenia `DriverFrameworks-UserMode`, które mogą towarzyszyć aktywności urządzenia.
- **Identyfikator zdarzenia 112**: Aktywność `DeviceSetupManager/Admin`, która może dostarczyć znaczników czasu związanych z podłączeniem urządzenia.
- Znaczenie dostawcy, kanału i zdarzenia różni się w zależności od wersji systemu Windows; przed interpretacją sprawdź nazwę dostawcy i ładunek zdarzenia.<sup>[[16]](#references)</sup>

Praktyczne przykłady typów logowania i powiązanych z nimi danych uwierzytelniających znajdziesz w [szczegółowym przewodniku Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Szczegóły zdarzenia, w tym typ logowania, stan, podstan, adres źródłowy i pola procesu, dostarczają kontekstu dla identyfikatora zdarzenia 4625; kod stanu lub powtarzający się wzorzec niepowodzeń to wskazówka do zbadania, a nie wniosek.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Odzyskiwanie zdarzeń systemu Windows

Ponieważ dzienniki zdarzeń są zwykle cykliczne, rekordów nadpisanych przez rejestrator może nie dać się odzyskać. Przed interakcją z działającym systemem zachowaj obraz kryminalistyczny lub kopię roboczą; użyj sprawdzonego parsera lub narzędzia do odzyskiwania danych, takiego jak **Bulk_extractor** , dopiero po potwierdzeniu, że dana wersja narzędzia obsługuje docelowe dane `.evtx`, i nie odłączaj działającego systemu wyłącznie po to, by spróbować odzyskać zdarzenia.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identyfikowanie typowych ataków na podstawie zdarzeń systemu Windows

Praktyczne zestawienie identyfikatorów zdarzeń znajdziesz w istniejącym odnośniku [Red Team Recipe](https://redteamrecipe.com/event-codes/); zweryfikuj podane tam przykłady na podstawie powyższej dokumentacji dostawcy.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Ataki siłowe

Skoreluj powtarzające się niepowodzenia logowania o identyfikatorze zdarzenia 4625 z późniejszym udanym logowaniem 4624, typem logowania, stanem, źródłem i kontekstem konta; taka sekwencja jest przesłanką do zbadania, a nie dowodem ataku.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Zmiana czasu

Zdarzenie o identyfikatorze 4616 odnotowuje zmiany czasu systemowego, które mogą utrudniać analizę osi czasu; porównaj je z danymi usługi synchronizacji czasu i informacjami o hoście.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Śledzenie urządzeń USB

Identyfikatory zdarzeń USB zależą od dostawcy; koreluj `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 oraz `DeviceSetupManager/Admin` 112 z [SetupAPI](README.md#setupapi) i [artefaktami rejestru](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Zdarzenia zasilania systemu

Użyj zdarzeń 12/13/1074/6008/6009, aby ustalić kontekst uruchomienia, zamknięcia i ponownego uruchomienia systemu operacyjnego oraz nieoczekiwanej utraty zasilania; zdarzenia 6005/6006 oznaczają uruchomienie/zatrzymanie usługi Dziennik zdarzeń.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Usuwanie dziennika

Zdarzenie zabezpieczeń o identyfikatorze 1102 odnotowuje wyczyszczenie dziennika inspekcji zabezpieczeń i powinno być skorelowane z odpowiedzialnym kontem i procesem.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Powiązane artefakty systemu Windows

W przypadku dowodów z systemu plików, aplikacji i rejestru skorzystaj z [katalogu artefaktów systemu Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Narzędzia kryminalistyczne Erica Zimmermana](https://ericzimmerman.github.io/#!index.md)
- [2] [Wpisy dziennika instalacji urządzeń SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Format pliku dziennika zdarzeń](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Klucz rejestru Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Właściwość zdarzenia TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Zdarzenie 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Zdarzenie 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Zdarzenie 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Zdarzenie 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Zdarzenie 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: wartości NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Zdarzenie 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Rozwiązywanie problemów z nieoczekiwanym ponownym uruchomieniem za pomocą dzienników zdarzeń systemowych](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Rozwiązywanie problemów z zamykaniem systemu w toku](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Kryminalistyczna analiza urządzeń pamięci masowej USB w systemie Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Rodzaje logowania do systemu Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Eksplorator dziennika zdarzeń](https://eventlogxp.com)
- [19] [Zdarzenie 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
