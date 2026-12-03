# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Zapis dowolnego DWORD do RCE przez Telephony tapsrv (tryb serwera TAPI)

{{#include ../../banners/hacktricks-training.md}}

Gdy usługa telefonii Windows (TapiSrv, `tapisrv.dll`) jest skonfigurowana jako **serwer TAPI**, udostępnia **interfejs MSRPC `tapsrv` przez nazwany potok `\pipe\tapsrv`** uwierzytelnionym klientom SMB. CVE-2026-20931 w asynchronicznym dostarczaniu zdarzeń pozwala atakującemu zamienić rzekomy uchwyt mailslotu w **kontrolowany 4-bajtowy zapis do istniejącego pliku, który można zapisywać jako `NETWORK SERVICE`**. Opublikowany łańcuch ataku nadpisuje listę administratorów telefonii, a następnie umożliwia załadowanie biblioteki DLL dostępne tylko administratorowi i wykonanie kodu jako `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Powierzchnia ataku

- **Zdalna ekspozycja tylko po włączeniu**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` musi zezwalać na udostępnianie (lub zostać skonfigurowane przez `TapiMgmt.msc` / `tcmsetup /c <server>`). Domyślnie `tapsrv` jest dostępny tylko lokalnie.
- Interfejs: MS-TRP (`tapsrv`) przez **nazwany potok SMB**, więc atakujący potrzebuje prawidłowych danych uwierzytelniających SMB.
- Konto usługi: `NETWORK SERVICE` (uruchamianie ręczne, na żądanie).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Mechanizm: pomylenie ścieżki mailslotu → dowolny zapis DWORD
- `ClientAttach(pszDomainUser, pszMachine, ...)` inicjuje asynchroniczne dostarczanie zdarzeń. W trybie pobierania usługa wykonuje:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  bez sprawdzania, czy `pszDomainUser` jest ścieżką mailslotu (`\\*\MAILSLOT\...`). Akceptowana jest dowolna **istniejąca ścieżka systemu plików** , do której zapis ma `NETWORK SERVICE`.
- Każdy asynchroniczny zapis zdarzenia zapisuje pojedynczą wartość **`DWORD` = `InitContext`** (kontrolowaną przez atakującego w kolejnym żądaniu `Initialize`) do otwartego uchwytu, dając możliwość **zapisu dowolnej wartości w dowolnym miejscu (4 bajty)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Wymuszanie deterministycznych zapisów
1. **Otwórz plik docelowy**: `ClientAttach` ze `pszDomainUser = <existing writable path>` (np. `C:\Windows\TAPI\tsec.ini`).
2. Dla każdego zapisywanego `DWORD` wykonaj następującą sekwencję RPC wobec `ClientRequest`:
   - `Initialize` (`Req_Func 47`): ustaw `InitContext = <4-byte value>` oraz `pszModuleName = DIALER.EXE` (lub inną pozycję z początku listy priorytetów użytkownika).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (rejestruje aplikację linii i ponownie oblicza odbiorcę o najwyższym priorytecie).
   - `TRequestMakeCall` (`Req_Func 121`): wymusza `NotifyHighestPriorityRequestRecipient`, generując zdarzenie asynchroniczne.
   - `GetAsyncEvents` (`Req_Func 0`): pobiera z kolejki / kończy zapis.
   - Ponownie `LRegisterRequestRecipient`, tym razem z `bEnable = 0` (wyrejestrowanie).
   - `Shutdown` (`Req_Func 86`) w celu zamknięcia aplikacji linii.
- Kontrola priorytetu: odbiorca o „najwyższym priorytecie” jest wybierany przez porównanie `pszModuleName` z `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (odczytywanym podczas podszywania się pod klienta). W razie potrzeby wstaw nazwę swojego modułu za pomocą `LSetAppPriority` (`Req_Func 69`).
- Plik **musi już istnieć** , ponieważ używana jest opcja `OPEN_EXISTING`. Typowe pliki zapisywalne przez `NETWORK SERVICE`: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Od zapisu DWORD do RCE wewnątrz TapiSrv
1. **Przyznaj sobie uprawnienia „admin” w usłudze telefonicznej**: wskaż `C:\Windows\TAPI\tsec.ini` i dopisz `[TapiAdministrators]\r\n<DOMAIN\\user>=1` za pomocą opisanych wyżej zapisów 4-bajtowych. Rozpocznij **nową** sesję (`ClientAttach`), aby usługa ponownie odczytała plik INI i ustawiła `ptClient->dwFlags |= 9` dla Twojego konta.
2. **Ładowanie biblioteki DLL tylko dla administratorów**: wyślij `GetUIDllName` z `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` i podaj ścieżkę za pomocą `dwProviderFilenameOffset`. W przypadku administratorów usługa wykonuje `LoadLibrary(path)`, a następnie wywołuje eksport `TSPI_providerUIIdentify`:
   - Działa ze ścieżkami UNC do rzeczywistego udziału SMB w systemie Windows; niektóre serwery SMB kontrolowane przez atakujących zwracają błąd `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Alternatywnie: powoli zapisz lokalną bibliotekę DLL, używając tej samej prymitywnej operacji zapisu 4-bajtowego, a następnie ją załaduj.
3. **Ładunek**: eksport jest wykonywany w kontekście `NETWORK SERVICE`. Minimalna biblioteka DLL może uruchomić `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` i zwrócić wartość niezerową (np. `0x1337`), aby usługa zwolniła bibliotekę DLL, potwierdzając wykonanie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Uwagi dotyczące zabezpieczeń i wykrywania
- Zainstaluj aktualizację zabezpieczeń firmy Microsoft dotyczącą CVE-2026-20931. Niezależnie od tego wyłącz tryb serwera TAPI, o ile nie jest wymagany, i zablokuj zdalny dostęp do `\pipe\tapsrv`.
- Przed otwarciem ścieżek podanych przez klienta weryfikuj przestrzeń nazw mailslotów (`\\*\MAILSLOT\`).
- Zabezpiecz listy ACL pliku `C:\Windows\TAPI\tsec.ini` i monitoruj zmiany; zgłaszaj alerty dotyczące wywołań `GetUIDllName` ładujących ścieżki inne niż domyślne.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Kto jest na linii? Wykorzystanie zdalnego wykonania kodu w usłudze telefonicznej Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Centrum reagowania zabezpieczeń firmy Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
