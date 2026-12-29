# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>LPE preko propagacije registra pristupačnosti na bezbednoj radnoj površini (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Pregled

Ova stranica opisuje **ponašanje pre ispravke**: MDSec je izvestio da je RegPwn ispravljen u **martovskim ažuriranjima za Patch Tuesday 2026.**<sup>[[1]](#references)</sup>

Funkcije pristupačnosti operativnog sistema Windows čuvaju korisničku konfiguraciju u HKCU i prenose je na HKLM lokacije specifične za sesiju. Tokom prelaska na **bezbednu radnu površinu** (zaključani ekran ili UAC upit), komponente **SYSTEM** ponovo kopiraju ove vrednosti. Ako korisnik može da upisuje u **HKLM ključ specifičan za sesiju**, on postaje tačka za privilegovano upisivanje koja se može preusmeriti pomoću **sistemskih veza registra**, čime se omogućava **proizvoljno upisivanje u registar kao SYSTEM**.<sup>[[1]](#references)</sup>

Tehnika RegPwn zloupotrebljava taj lanac propagacije pomoću kratkog prozora trke koji se stabilizuje preko **oportunističke brave (oplock)** na datoteci koju koristi `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Lanac propagacije registra (pristupačnost -> bezbedna radna površina)

Primer funkcije: **tastatura na ekranu** (`osk`). Relevantne lokacije su:

- **Lista funkcija za ceo sistem**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Konfiguracija po korisniku (korisnik može da je menja)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **HKLM konfiguracija po sesiji (kreira je `winlogon.exe`, korisnik može da je menja)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Profilna košnica LocalSystem (kontekst SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` je **profilna košnica LocalSystem**, a ne predložak podrazumevanog profila koji se koristi za kreiranje novih korisničkih profila (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Propagacija tokom prelaska na bezbednu radnu površinu (pojednostavljeno):

1. **Korisnički `atbroker.exe`** kopira `HKCU\...\ATConfig\osk` u `HKLM\...\Session<session id>\ATConfig\osk`.
2. **`atbroker.exe` u kontekstu SYSTEM** kopira `HKLM\...\Session<session id>\ATConfig\osk` u `HKU\.DEFAULT\...\ATConfig\osk`.
3. **`osk.exe` u kontekstu SYSTEM** kopira `HKU\.DEFAULT\...\ATConfig\osk` nazad u `HKLM\...\Session<session id>\ATConfig\osk`.

Ako korisnik može da upisuje u podstablo HKLM-a za sesiju, koraci 2/3 omogućavaju SYSTEM-u da upisuje na lokaciju koju korisnik može da zameni.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Primitiv: proizvoljno upisivanje u registar kao SYSTEM putem veza registra

Zamenite ključ specifičan za sesiju, u koji korisnik može da upisuje, **simboličkom vezom registra** koja pokazuje na odredište po izboru napadača. Kada SYSTEM izvrši kopiranje, prati vezu i upisuje vrednosti pod kontrolom napadača u proizvoljni ciljni ključ.

Кључна идеја:

- Cilj upisivanja žrtve (korisnik može da upisuje):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Napadač zamenjuje taj ključ **vezom registra** ka bilo kom drugom ključu.
- SYSTEM obavlja kopiranje i upisuje u ključ koji je izabrao napadač, sa SYSTEM dozvolama.

Time se dobija mogućnost **proizvoljnog upisa u SYSTEM registar** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Dobijanje trke u vremenskom prozoru pomoću oplock mehanizma

Postoji kratak vremenski prozor između pokretanja procesa **SYSTEM `osk.exe`** i upisa ključa za sesiju. Da bi eksploatacija bila pouzdana, napadač postavlja **oplock** na:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Kada se oplock aktivira, napadač zamenjuje HKLM ključ za sesiju vezom registra, dopušta da se upis koji obavlja SYSTEM izvrši, a zatim uklanja vezu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Primer toka eksploatacije (na visokom nivou)

1. Preuzmi trenutni **ID sesije** iz pristupnog tokena.
2. Pokreni skrivenu instancu procesa `osk.exe` i kratko sačekaj (da bi se osiguralo aktiviranje oplock mehanizma).
3. Upiši vrednosti pod kontrolom napadača u:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Postavi **oplock** na `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Pokreni **bezbednu radnu površinu** (`LockWorkstation()`), čime se pokreće SYSTEM `atbroker.exe` / `osk.exe`.
6. Kada se oplock aktivira, zameni `HKLM\...\Session<session id>\ATConfig\osk` **vezom registra** ka proizvoljnom cilju.
7. Kratko sačekaj da se SYSTEM kopiranje dovrši, a zatim ukloni vezu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Pretvaranje mogućnosti u SYSTEM izvršavanje koda

Jedan jednostavan lanac je prepisivanje vrednosti **konfiguracije usluge** (npr. `ImagePath`), a zatim pokretanje usluge. RegPwn PoC prepisuje `ImagePath` usluge **`msiserver`** i pokreće je instanciranjem **MSI COM objekta**, čime se postiže izvršavanje koda sa **SYSTEM** privilegijama.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Повезано

Više informacija o smernicama koje kontrolišu UAC upite za podizanje privilegija potražite u članku [UAC - Kontrola korisničkog naloga](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Više informacija o drugim ponašanjima funkcija Secure Desktop / UIAccess potražite u:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwn PoC](https://github.com/mdsecactivebreach/RegPwn)
- [3] [Korisnik .Default nije podrazumevani korisnik - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Prilagođavanje podrazumevanog korisničkog profila pomoću opcije CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
