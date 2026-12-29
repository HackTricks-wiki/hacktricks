# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>LPE przez propagację rejestru ułatwień dostępu pulpitu bezpiecznego (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Omówienie

Ta strona opisuje **zachowanie sprzed poprawki**: MDSec poinformował, że RegPwn naprawiono w ramach **aktualizacji z wtorku z poprawkami z marca 2026 r.**.<sup>[[1]](#references)</sup>

Funkcje ułatwień dostępu systemu Windows przechowują konfigurację użytkownika w HKCU i propagują ją do lokalizacji HKLM właściwych dla sesji. Podczas przejścia na **pulpit bezpieczny** (ekran blokady lub monit UAC) składniki **SYSTEM** ponownie kopiują te wartości. Jeśli **klucz HKLM właściwy dla sesji jest zapisywalny przez użytkownika**, staje się uprzywilejowanym punktem zapisu, który można przekierować za pomocą **symbolicznych dowiązań rejestru**, uzyskując **możliwość dowolnego zapisu do rejestru jako SYSTEM**.<sup>[[1]](#references)</sup>

Technika RegPwn wykorzystuje ten łańcuch propagacji i niewielkie okno wyścigu, którego stabilność zapewnia **blokada oportunistyczna (oplock)** na pliku używanym przez `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Łańcuch propagacji rejestru (ułatwienia dostępu -> pulpit bezpieczny)

Przykładowa funkcja: **klawiatura ekranowa** (`osk`). Odpowiednie lokalizacje:

- **Lista funkcji dla całego systemu**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Konfiguracja użytkownika (zapisywalna przez użytkownika)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Konfiguracja HKLM właściwa dla sesji (tworzona przez `winlogon.exe`, zapisywalna przez użytkownika)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Ul ga profilu LocalSystem (kontekst SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` to **ul ga profilu LocalSystem**, a nie szablon profilu domyślnego używany do tworzenia profili nowych użytkowników (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Uproszczona propagacja podczas przejścia na pulpit bezpieczny:

1. **Użytkownik `atbroker.exe`** kopiuje `HKCU\...\ATConfig\osk` do `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** kopiuje `HKLM\...\Session<session id>\ATConfig\osk` do `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** kopiuje `HKU\.DEFAULT\...\ATConfig\osk` z powrotem do `HKLM\...\Session<session id>\ATConfig\osk`.

Jeśli poddrzewo HKLM sesji jest zapisywalne przez użytkownika, kroki 2 i 3 umożliwiają zapis jako SYSTEM w lokalizacji, którą użytkownik może podmienić.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Mechanizm: dowolny zapis do rejestru jako SYSTEM za pomocą dowiązań rejestru

Zastąp zapisywalny przez użytkownika klucz właściwy dla sesji **symbolem dowiązania rejestru** wskazującym wybrane przez atakującego miejsce docelowe. Podczas kopiowania wykonywanego jako SYSTEM nastąpi podążenie za dowiązaniem i zapisanie wartości kontrolowanych przez atakującego w dowolnym kluczu docelowym.

Najważniejsza idea:

- Miejsce docelowe zapisu ofiary (zapisywalne przez użytkownika):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Atakujący zastępuje ten klucz **dowiązaniem rejestru** do dowolnego innego klucza.
- SYSTEM wykonuje kopiowanie i zapisuje dane pod kluczem wybranym przez atakującego z uprawnieniami SYSTEM.

Daje to możliwość **dowolnego zapisu w rejestrze z uprawnieniami SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Wygrywanie wyścigu czasowego za pomocą oplocków

Między uruchomieniem **`osk.exe` z uprawnieniami SYSTEM** a zapisem klucza dla danej sesji istnieje krótkie okno czasowe. Aby zapewnić niezawodne działanie, exploit ustawia **oplock** na:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Gdy zadziała oplock, atakujący zamienia klucz HKLM dla danej sesji na dowiązanie do rejestru, pozwala na wykonanie zapisu przez SYSTEM, a następnie usuwa dowiązanie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Przykładowy przebieg exploita (ogólny)

1. Pobierz bieżący **identyfikator sesji** z tokenu dostępu.
2. Uruchom ukrytą instancję `osk.exe` i odczekaj chwilę (aby mieć pewność, że zadziała oplock).
3. Zapisz wartości kontrolowane przez atakującego w:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Ustaw **oplock** na `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Wywołaj **bezpieczny pulpit** (`LockWorkstation()`), co spowoduje uruchomienie przez SYSTEM procesów `atbroker.exe` / `osk.exe`.
6. Po zadziałaniu oplocka zastąp `HKLM\...\Session<session id>\ATConfig\osk` **dowiązaniem do rejestru** wskazującym dowolny cel.
7. Odczekaj chwilę, aż kopiowanie przez SYSTEM dobiegnie końca, a następnie usuń dowiązanie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Przekształcenie prymitywu w wykonanie kodu z uprawnieniami SYSTEM

Prosty łańcuch działań polega na nadpisaniu wartości **konfiguracji usługi** (np. `ImagePath`), a następnie uruchomieniu usługi. PoC RegPwn nadpisuje `ImagePath` usługi **`msiserver`** i uruchamia ją przez utworzenie instancji **obiektu COM MSI**, co skutkuje wykonaniem kodu z uprawnieniami **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Powiązane

Informacje o zasadach sterujących monitami o podwyższenie uprawnień UAC znajdziesz w artykule [UAC - Kontrola konta użytkownika](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Informacje o innych zachowaniach bezpiecznego pulpitu / UIAccess znajdziesz w:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Żegnaj, RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [Użytkownik .Default nie jest użytkownikiem domyślnym - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Dostosowywanie domyślnego profilu użytkownika za pomocą CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
