# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Uenezaji wa Usajili wa Ufikiaji wa Eneo-kazi Salama LPE (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Ukurasa huu unaeleza **tabia kabla ya marekebisho**: MDSec iliripoti kuwa RegPwn ilirekebishwa katika **masasisho ya Patch Tuesday ya Machi 2026**.<sup>[[1]](#references)</sup>

Vipengele vya Ufikiaji wa Windows huhifadhi usanidi wa mtumiaji chini ya HKCU na kuunakili kwenye maeneo ya HKLM ya kila kipindi. Wakati wa mpito wa **Eneo-kazi Salama** (skrini ya kufunga au kidokezo cha UAC), vipengele vya **SYSTEM** hunakili upya thamani hizi. Ikiwa **ufunguo wa HKLM wa kila kipindi unaweza kuandikwa na mtumiaji**, unakuwa sehemu ya kuandika yenye mapendeleo inayoweza kuelekezwa upya kwa **viungo vya ishara vya usajili**, na hivyo kuruhusu **uandikaji wowote kwenye usajili wa SYSTEM**.<sup>[[1]](#references)</sup>

Mbinu ya RegPwn hutumia vibaya mnyororo huo wa uenezaji kwa kutumia kipindi kifupi cha mbio kinachodhibitiwa kwa **kufuli la fursa (oplock)** kwenye faili inayotumiwa na `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Mnyororo wa Uenezaji wa Usajili (Ufikiaji -> Eneo-kazi Salama)

Mfano wa kipengele: **Kibodi ya Skrini** (`osk`). Maeneo yanayohusika ni:

- **Orodha ya vipengele vya mfumo mzima**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Usanidi wa kila mtumiaji (mtumiaji anaweza kuandika)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Usanidi wa HKLM wa kila kipindi (huundwa na `winlogon.exe`, mtumiaji anaweza kuandika)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Hive ya wasifu wa LocalSystem (muktadha wa SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` ni **hive ya wasifu wa LocalSystem**, si kiolezo cha wasifu chaguomsingi kinachotumiwa kuunda wasifu mpya wa watumiaji (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Uenezaji wakati wa mpito wa eneo-kazi salama (muhtasari):

1. **Mtumiaji `atbroker.exe`** hunakili `HKCU\...\ATConfig\osk` hadi `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** hunakili `HKLM\...\Session<session id>\ATConfig\osk` hadi `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** hunakili `HKU\.DEFAULT\...\ATConfig\osk` kurudi hadi `HKLM\...\Session<session id>\ATConfig\osk`.

Ikiwa sehemu ya HKLM ya kipindi inaweza kuandikwa na mtumiaji, hatua ya 2/3 huruhusu kuandika kwa SYSTEM kupitia eneo ambalo mtumiaji anaweza kubadilisha.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Mbinu ya msingi: Uandikaji Wowote kwenye Usajili wa SYSTEM kupitia Viungo vya Usajili

Badilisha ufunguo wa kila kipindi ambao mtumiaji anaweza kuandika kwa **kiungo cha ishara cha usajili** kinachoelekeza kwenye lengwa lililochaguliwa na mshambulizi. Nakala ya SYSTEM inapofanyika, hufuata kiungo hicho na kuandika thamani zinazodhibitiwa na mshambulizi kwenye ufunguo wowote lengwa.

Wazo kuu:

- Lengwa la uandikaji wa mwathiriwa (mtumiaji anaweza kuandika):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Mshambulizi hubadilisha ufunguo huo na kuweka **kiungo cha usajili** kinachoelekeza kwenye ufunguo mwingine wowote.
- SYSTEM hutekeleza kunakili na kuandika kwenye ufunguo uliochaguliwa na mshambuliaji kwa ruhusa za SYSTEM.

Hii hutoa uwezo wa **kuandika kiholela kwenye sajili kwa ruhusa za SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Kushinda Kipindi cha Muda wa Mashindano kwa Kutumia Oplock

Kuna kipindi kifupi cha muda kati ya **SYSTEM `osk.exe`** kuanza na kuandika ufunguo wa kila kipindi. Ili kufanya hili liwe la kuaminika, unyonyaji huweka **oplock** kwenye:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Oplock inapowashwa, mshambuliaji hubadilisha ufunguo wa HKLM wa kila kipindi na kuwa kiungo cha sajili, huruhusu SYSTEM kukamilisha uandishi, kisha huondoa kiungo hicho.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Mtiririko wa Mfano wa Unyonyaji (Muhtasari wa Juu)

1. Pata **kitambulisho cha kipindi** cha sasa kutoka kwenye tokeni ya ufikiaji.
2. Anzisha mfano fiche wa `osk.exe` na usubiri kwa muda mfupi (hakikisha kuwa oplock itawashwa).
3. Andika thamani zinazodhibitiwa na mshambuliaji kwenye:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Weka **oplock** kwenye `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Washa **Eneo-kazi Salama** (`LockWorkstation()`), na kusababisha SYSTEM kuanzisha `atbroker.exe` / `osk.exe`.
6. Oplock inapowashwa, badilisha `HKLM\...\Session<session id>\ATConfig\osk` na kuweka **kiungo cha sajili** kinachoelekeza kwenye lengwa lolote.
7. Subiri kwa muda mfupi ili SYSTEM ikamilishe kunakili, kisha ondoa kiungo hicho.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Kubadilisha Uwezo Huu kuwa Utekelezaji kwa Ruhusa za SYSTEM

Mlolongo mmoja wa moja kwa moja ni kubadilisha thamani ya **usanidi wa huduma** (kwa mfano, `ImagePath`) kisha kuanzisha huduma hiyo. PoC ya RegPwn hubadilisha `ImagePath` ya **`msiserver`** na kuianzisha kwa kuunda mfano wa **kitu cha MSI COM**, na hivyo kusababisha utekelezaji wa msimbo kwa ruhusa za **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Vinavyohusiana

Kwa sera zinazodhibiti vidokezo vya uinuaji wa UAC, angalia [UAC - Udhibiti wa Akaunti ya Mtumiaji](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Kwa tabia nyingine za Eneo-kazi Salama / UIAccess, angalia:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC ya RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [.Default si mtumiaji chaguomsingi - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Geuza kukufaa wasifu wa mtumiaji chaguomsingi kwa kutumia CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
