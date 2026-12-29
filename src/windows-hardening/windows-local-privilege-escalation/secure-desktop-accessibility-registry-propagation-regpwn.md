# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>RegPwn: LPE deur toeganklikheidsregisterpropagasie op die beveiligde werkskerm

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig

Hierdie bladsy beskryf **gedrag voor die regstelling**: MDSec het berig dat RegPwn in die **Maart 2026 se Patch Tuesday-opdaterings** reggestel is.<sup>[[1]](#references)</sup>

Windows se toeganklikheidskenmerke stoor gebruikerskonfigurasie onder HKCU en propageer dit na HKLM-liggings per sessie. Tydens ’n **oorgang na die beveiligde werkskerm** (die sluitskerm of ’n UAC-aanvraag), kopieer **SYSTEM** -komponente hierdie waardes weer. As die **HKLM-sleutel per sessie deur die gebruiker geskryf kan word**, word dit ’n bevoorregte skryfpunt wat met **registersimboliese skakels** herlei kan word, wat ’n **arbitrêre SYSTEM-registerskrywing** moontlik maak.<sup>[[1]](#references)</sup>

Die RegPwn-tegniek misbruik hierdie propagasieketting met ’n kort wedloopvenster wat gestabiliseer word deur ’n **opportunistiese slot (oplock)** op ’n lêer wat deur `osk.exe` gebruik word.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Registerpropagasieketting (Toeganklikheid -> Beveiligde werkskerm)

Voorbeeldkenmerk: **Sleutelbord op die skerm** (`osk`). Die relevante liggings is:

- **Stelselwye kenmerklys**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Pergebruikerkonfigurasie (skryfbaar deur die gebruiker)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **HKLM-konfigurasie per sessie (geskep deur `winlogon.exe`, skryfbaar deur die gebruiker)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **LocalSystem-profielkorf (SYSTEM-konteks)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` is die **LocalSystem-profielkorf**, nie die verstekprofielsjabloon wat gebruik word om nuwe gebruikersprofiele te skep nie (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Propagasie tydens ’n oorgang na die beveiligde werkskerm (vereenvoudig):

1. **Gebruiker se `atbroker.exe`** kopieer `HKCU\...\ATConfig\osk` na `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM se `atbroker.exe`** kopieer `HKLM\...\Session<session id>\ATConfig\osk` na `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM se `osk.exe`** kopieer `HKU\.DEFAULT\...\ATConfig\osk` terug na `HKLM\...\Session<session id>\ATConfig\osk`.

As die HKLM-subboom vir die sessie deur die gebruiker geskryf kan word, maak stap 2/3 ’n SYSTEM-skrywing moontlik via ’n ligging wat die gebruiker kan vervang.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Primitief: Arbitrêre SYSTEM-registerskrywing via registerskakels

Vervang die sleutel per sessie wat deur die gebruiker geskryf kan word met ’n **registersimboliese skakel** wat na ’n bestemming van die aanvaller se keuse wys. Wanneer die SYSTEM-kopieeraksie plaasvind, volg dit die skakel en skryf dit waardes wat deur die aanvaller beheer word na die arbitrêre teikensleutel.

Kernidee:

- Teiken vir slagofferskrywing (skryfbaar deur die gebruiker):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Die aanvaller vervang daardie sleutel met ’n **registerskakel** na enige ander sleutel.
- SYSTEM voer die kopie uit en skryf met SYSTEM-toestemmings na die sleutel wat die aanvaller gekies het.

Dit lewer ’n **willekeurige SYSTEM-registerskryfprimitief** op.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Wen die tydsvenster met oplocks

Daar is ’n kort tydsvenster tussen wanneer **SYSTEM `osk.exe`** begin en wanneer dit die per-sessie-sleutel skryf. Om dit betroubaar te maak, plaas die uitbuiting ’n **oplock** op:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Wanneer die oplock aktiveer, vervang die aanvaller die HKLM-sleutel per sessie met ’n registerskakel, laat die SYSTEM-skrywing plaasvind en verwyder dan die skakel.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Voorbeeld van die uitbuitingsvloei (hoë vlak)

1. Kry die huidige **sessie-ID** uit die toegangstoken.
2. Begin ’n versteekte `osk.exe`-instansie en wag kortliks (sodat die oplock sal aktiveer).
3. Skryf aanvallerbeheerde waardes na:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Stel ’n **oplock** op `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Aktiveer **Secure Desktop** (`LockWorkstation()`), wat SYSTEM `atbroker.exe` / `osk.exe` laat begin.
6. Vervang `HKLM\...\Session<session id>\ATConfig\osk` wanneer die oplock aktiveer met ’n **registerskakel** na ’n willekeurige teiken.
7. Wag kortliks totdat die SYSTEM-kopie voltooi is en verwyder dan die skakel.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Omskakeling van die primitief na SYSTEM-uitvoering

Een eenvoudige ketting is om ’n **dienskonfigurasie** -waarde (bv. `ImagePath`) te oorskryf en dan die diens te begin. Die RegPwn-PoC oorskryf die `ImagePath` van **`msiserver`** en aktiveer dit deur die **MSI COM-objek** te instansieer, wat lei tot **SYSTEM** -kode-uitvoering.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Verwant

Vir die beleide wat UAC-verhogingsboodskappe beheer, sien [UAC - Gebruikersrekeningbeheer](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Vir ander Secure Desktop-/UIAccess-gedrag, sien:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwn-PoC](https://github.com/mdsecactivebreach/RegPwn)
- [3] [Die .Default-gebruiker is nie die verstekgebruiker nie - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Pas die verstekgebruikersprofiel aan met CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
