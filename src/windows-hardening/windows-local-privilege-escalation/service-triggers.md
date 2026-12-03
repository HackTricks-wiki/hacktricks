# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Wyzwalacze usług Windows: enumeracja i nadużycia

{{#include ../../banners/hacktricks-training.md}}

Wyzwalacze usług Windows pozwalają Menedżerowi sterowania usługami (SCM) uruchomić lub zatrzymać usługę po wystąpieniu określonego warunku (np. gdy adres IP stanie się dostępny, zostanie podjęta próba połączenia z nazwanym potokiem lub opublikowane zostanie zdarzenie ETW). Nawet jeśli nie masz uprawnień SERVICE_START do usługi docelowej, możesz być w stanie ją uruchomić, powodując aktywację jej wyzwalacza.<sup>[[1]](#references)</sup>

Ta strona skupia się na enumeracji przydatnej dla atakujących oraz łatwych sposobach aktywowania popularnych wyzwalaczy.

> Wskazówka: uruchomienie uprzywilejowanej, wbudowanej usługi (np. RemoteRegistry, WebClient/WebDAV, EFS) może udostępnić nowe nasłuchujące interfejsy RPC/nazwane potoki i otworzyć drogę do dalszych nadużyć.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Enumerowanie wyzwalaczy usług

- sc.exe (lokalnie)
  - Wyświetl wyzwalacze usługi: `sc.exe qtriggerinfo <ServiceName>`
- Rejestr (lokalnie)
  - Wyzwalacze znajdują się w: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Zrzut rekurencyjny: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Interfejs API Win32 (lokalnie)
  - Wywołaj QueryServiceConfig2 z SERVICE_CONFIG_TRIGGER_INFO (8), aby pobrać SERVICE_TRIGGER_INFO.
    - Dokumentacja: QueryServiceConfig2[W/A] oraz SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC przez MS‑SCMR (zdalnie)
  - Można zdalnie odpytować SCM o informacje o wyzwalaczach za pomocą MS‑SCMR. Udostępnia to narzędzie Titanis firmy TrustedSec: `Scm.exe qtriggers`.
  - Impacket definiuje te struktury w msrpc MS-SCMR; można za ich pomocą zaimplementować zdalne zapytanie.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (enumeracja zbiorcza)
  - Szybko wyświetl wszystkie usługi udostępniające klucz `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programistycznie)
  - Moduł `NtObjectManager` autorstwa Jamesa Forshawa udostępnia polecenie `Get-Win32ServiceTrigger`, które analizuje metadane wyzwalaczy bez przetwarzania wyjścia `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Wysokowartościowe typy wyzwalaczy i sposoby ich aktywowania

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Wyzwalacze punktów końcowych sieci

Uruchamiają usługę, gdy klient próbuje komunikować się z punktem końcowym IPC. Są przydatne dla użytkowników o niskich uprawnieniach, ponieważ SCM automatycznie uruchomi usługę, zanim klient będzie mógł się z nią połączyć.<sup>[[1]](#references)</sup>

- Wyzwalacz nazwanej potoki
  - Działanie: Próba połączenia klienta z \\.\pipe\<PipeName> powoduje uruchomienie usługi przez SCM, aby mogła rozpocząć nasłuchiwanie.
  - Aktywacja (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Uwaga dotycząca działania wewnętrznego: wyzwalacze nazwanych potoków są obsługiwane przez `npsvctrig.sys`, minifiltr systemu plików monitorujący próby otwarcia zarejestrowanych nazw potoków wyzwalających. Dlatego próba otwarcia może uruchomić usługę, zanim sama usługa utworzy potok lub zacznie na nim nasłuchiwać.<sup>[[5]](#references)</sup>
  - Zobacz też: Podszywanie się pod klienta nazwanego potoku — nadużycia po uruchomieniu usługi.

- Wyzwalacz punktu końcowego RPC (Maper punktów końcowych)
  - Działanie: Wysłanie do Mapera punktów końcowych (EPM, TCP/135) zapytania o identyfikator UUID interfejsu skojarzony z usługą powoduje jej uruchomienie przez SCM, aby mogła zarejestrować swój punkt końcowy.
  - Aktywacja (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Niestandardowe wyzwalacze (ETW)

Usługa może zarejestrować wyzwalacz powiązany z dostawcą lub zdarzeniem ETW. Jeśli nie skonfigurowano dodatkowych filtrów (słowo kluczowe/poziom/binarny/ciąg znaków), dowolne zdarzenie tego dostawcy uruchomi usługę.<sup>[[1]](#references)</sup>

- Przykład (WebClient/WebDAV): dostawca {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Wyświetl wyzwalacz: `sc.exe qtriggerinfo webclient`
  - Sprawdź, czy dostawca jest zarejestrowany: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Emitowanie pasujących zdarzeń zazwyczaj wymaga kodu rejestrującego zdarzenia u tego dostawcy; jeśli nie ustawiono filtrów, wystarczy dowolne zdarzenie.
  - Minimalny szablon kodu C do wygenerowania zdarzenia dostawcy (gdy nie skonfigurowano dodatkowych filtrów ETW):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Wyzwalacze zasad grupy

Podtypy: komputer/użytkownik. Na komputerach przyłączonych do domeny, na których istnieją odpowiednie zasady, wyzwalacz uruchamia się podczas rozruchu. Samo polecenie `gpupdate` nie wyzwoli go, jeśli nie wprowadzono zmian, ale:<sup>[[1]](#references)</sup>

- Aktywacja: `gpupdate /force`
  - Jeśli istnieje zasada odpowiedniego typu, niezawodnie powoduje to uruchomienie wyzwalacza i usługi.

### <span class="translation-source-anchor" id="ip-address-available"></span>Dostępność adresu IP

Wyzwalacz uruchamia się po uzyskaniu pierwszego adresu IP (lub utracie ostatniego). Często uruchamia się podczas rozruchu.<sup>[[1]](#references)</sup>

- Aktywacja: przełącz łączność, aby ponownie wywołać wyzwalacz, np.:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Pojawienie się interfejsu urządzenia

Uruchamia usługę po pojawieniu się pasującego interfejsu urządzenia. Jeśli nie określono elementu danych, wyzwalacz uruchomi każde urządzenie pasujące do identyfikatora GUID podtypu wyzwalacza. Sprawdzane podczas rozruchu i po podłączeniu urządzenia.<sup>[[1]](#references)</sup>

- Aktywacja: Podłącz/włóż urządzenie (fizyczne lub wirtualne) zgodne z klasą/identyfikatorem sprzętu określonym w podtypie wyzwalacza.

### <span class="translation-source-anchor" id="domain-join-state"></span>Stan dołączenia do domeny

Mimo mylącego sformułowania w dokumentacji MSDN sprawdza to stan domeny podczas rozruchu:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → uruchamia usługę, jeśli komputer jest dołączony do domeny
- DOMAIN_LEAVE_GUID → uruchamia usługę tylko wtedy, gdy komputer NIE jest dołączony do domeny

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Zmiana stanu systemu – WNF (nieudokumentowane)

Niektóre usługi używają nieudokumentowanych wyzwalaczy opartych na WNF (SERVICE_TRIGGER_TYPE 0x7). Aktywacja wymaga opublikowania odpowiedniego stanu WNF; szczegóły zależą od nazwy stanu. Informacje wprowadzające: wewnętrzne mechanizmy Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Zagregowane wyzwalacze usług (nieudokumentowane)

Zaobserwowano je w systemie Windows 11 w przypadku niektórych usług (np. CDPSvc). Zagregowana konfiguracja jest przechowywana w:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Wartość Trigger usługi jest identyfikatorem GUID; podklucz o tym identyfikatorze GUID definiuje zagregowane zdarzenie. Wywołanie dowolnego zdarzenia składowego uruchamia usługę.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Zdarzenie portu zapory (nietypowe zachowanie i ryzyko DoS)

Zaobserwowano, że wyzwalacz ograniczony do określonego portu/protokołu uruchamia się przy każdej zmianie reguły zapory (wyłączeniu/usunięciu/dodaniu), a nie tylko dla określonego portu. Co gorsza, skonfigurowanie portu bez protokołu może uszkodzić uruchamianie BFE po ponownym rozruchu, powodując kaskadowo awarie wielu usług i uniemożliwiając zarządzanie zaporą. Należy zachować szczególną ostrożność.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Praktyczny przebieg pracy

1) Wyświetl wyzwalacze interesujących usług (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Jeśli istnieje wyzwalacz punktu końcowego sieci:
- Potok nazwany → spróbuj otworzyć połączenie klienta z \\.\pipe\<PipeName>
- Punkt końcowy RPC → wykonaj wyszukiwanie w Endpoint Mapper dla UUID interfejsu

3) Jeśli istnieje wyzwalacz ETW:
- Sprawdź dostawcę i filtry za pomocą `sc.exe qtriggerinfo`; jeśli nie ma filtrów, każde zdarzenie od tego dostawcy uruchomi usługę

4) W przypadku wyzwalaczy zasad grupy/IP/urządzenia/domeny:
- Wykorzystaj dostępne mechanizmy środowiskowe: `gpupdate /force`, przełącz karty sieciowe, podłącz urządzenia podczas pracy itd.

## <span class="translation-source-anchor" id="related"></span>Powiązane

- Po uruchomieniu uprzywilejowanej usługi za pomocą wyzwalacza Named Pipe można być w stanie się pod nią podszyć:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Podsumowanie szybkich poleceń

- Wyświetlanie wyzwalaczy (lokalnie): `sc.exe qtriggerinfo <Service>`
- Widok rejestru: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- Zdalne RPC (Titanis): `Scm.exe qtriggers`
- Sprawdzenie dostawcy ETW (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Pułapki / uwagi operatora

- Najpierw sprawdź typ uruchamiania usługi za pomocą `sc.exe qc <Service>`. Jeśli jest ustawiony na `DISABLED`, samo wywołanie wyzwalacza nie wystarczy; najpierw musisz znaleźć sposób na zmianę konfiguracji.
- Usługi uruchamiane wyzwalaczem mogą ponownie się zatrzymać po przejściu w stan bezczynności. Jeśli dalsze działanie zależy od krótkotrwałego nasłuchu (RPC/nazwany potok/WebDAV), wyzwól usługę i natychmiast z niego skorzystaj.
- `sc.exe qtriggerinfo` nie rozpoznaje w pełni wszystkich nieudokumentowanych typów wyzwalaczy. W przypadku wyzwalaczy agregujących w nowszych kompilacjach systemu Windows potwierdź bazowy identyfikator GUID i zdarzenia składowe w `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Uwagi dotyczące wykrywania i wzmacniania zabezpieczeń

- Ustal wartości bazowe i audytuj TriggerInfo we wszystkich usługach. Sprawdź też HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents pod kątem wyzwalaczy agregujących.
- Monitoruj podejrzane zapytania EPM dotyczące identyfikatorów UUID uprzywilejowanych usług oraz próby połączeń z nazwanymi potokami poprzedzające uruchomienie usług.
- Ogranicz możliwość modyfikowania wyzwalaczy usług; nieoczekiwane awarie BFE po zmianach wyzwalaczy traktuj jako podejrzane.

## <span class="translation-source-anchor" id="references"></span>Źródła
- [1] [Istnieje więcej niż jeden sposób wyzwalania usługi Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Funkcja QueryServiceConfig2 (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Zdalny protokół Menedżera sterowania usługami – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (wyliczanie wyzwalaczy SCM)](https://github.com/trustedsec/Titanis)
- [5] [Analiza wsteczna npsvctrig.sys — wyzwalacze usług Named Pipe (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Programowe uruchamianie usługi WebClient (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
