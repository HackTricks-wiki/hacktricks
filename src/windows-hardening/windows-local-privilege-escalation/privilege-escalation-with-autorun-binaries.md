# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Kupandisha Haki kwa Kutumia Autoruns

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** inaweza kutumiwa kuendesha programu wakati wa **kuanzisha**. Angalia ni faili zipi za programu zilizopangwa kuendeshwa wakati wa kuanzisha kwa kutumia:

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>Kazi Zilizopangwa

**Kazi** zinaweza kupangwa kuendeshwa kwa **marudio maalum**. Tumia amri zifuatazo kuona ni faili zipi za programu zilizopangwa kuendeshwa:

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

Kazi iliyoundwa kwa kutumia `/sc ONLOGON /rl HIGHEST` huomba kiwango cha juu zaidi cha kuendesha **kinachopatikana kwa mkuu wake aliyesajiliwa**; swichi hiyo pekee haibadilishi mkuu huyo wala kukwepa UAC. Mchakato wenye haki za chini hauwezi kusajili kazi ya kiwango cha juu zaidi cha kuendesha au kuchagua SYSTEM kama utambulisho wa kazi. Chukulia mfano ulio hapo juu kama kitendo cha mtumiaji ambaye tayari amepewa haki za juu, wala si njia ya kutoka kwa mtumiaji wa kawaida hadi SYSTEM.<sup>[[8]](#references)</sup>

Kazi iliyowezeshwa inayoendeshwa kama SYSTEM inastahili kukaguliwa hata kama ufafanuzi wa kazi na faili lake la kitendo vinalindwa. [Kipanga Kazi kinahitaji ruhusa ya kutekeleza kazi ili kuiendesha unapohitaji](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks). Ikiwa mtumiaji mwenye haki za chini ana ruhusa hiyo, kagua kitendo halisi, hasa hati za PowerShell zinazorekebisha ACL za Active Directory au kuweka upya mipangilio ya ulinzi wa akaunti. Kagua mpangilio wa kazi wa `AllowDemandStart` na uthibitishe ingizo na athari za hati; ruhusa ya kuanzisha kazi isiyobadilika pekee haimaanishi kwamba mtu anaweza kutekeleza msimbo wowote kiholela.

## <span class="translation-source-anchor" id="folders"></span>Folda

Faili zote za programu zilizo katika **folda za Kuanzisha zitatekelezwa wakati wa kuanzisha**. Folda za kawaida za kuanzisha ni zile zilizoorodheshwa katika mwendelezo, lakini folda ya kuanzisha imeonyeshwa kwenye sajili. [Soma hapa ili ujifunze ilipo.](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

Ingizo la Kuanzisha la mtumiaji mwenye haki za juu linaweza kuanzisha hati iliyolindwa ambayo hufungua mara kwa mara faili kutoka kwenye saraka ambayo mtumiaji mwingine anaweza kuandika. Kagua **utambulisho halisi wa kuingia** wa ingizo hilo, saraka ya ingizo na ACL za hati, pamoja na kitendo halisi, kabla ya kuchukulia saraka hiyo kuwa njia ya kupandisha haki. Hasa, [`hh.exe` hufungua faili za HTML Help zilizokusanywa (`.chm`)](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program); hati inayopitisha faili zilizotolewa na mpigaji wa programu kwa hiyo huvuka mpaka wa uaminifu wa maudhui hata ikikagua jina la faili au baiti za kwanza. [Sera za HTML Help zinaweza kuzuia njia za mkato zinazotekelezeka](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands), kwa hiyo thibitisha sera iliyosakinishwa na tabia ya maudhui yanayoweza kufikiwa. Kiendelezi cha `.chm` au baiti za utambulisho pekee hazithibitishi utekelezaji wa msimbo wenye haki za juu. Kagua autorun, mstari wa amri wa mchakato na ruhusa za njia bila kufungua faili isiyoaminika wakati wa kuorodhesha.

Mpaka huo huo wa maudhui upo mtu mwenye haki za juu **anapofungua mwenyewe** faili ya `.chm` kutoka kwenye folda ya nyaraka ambayo mtumiaji mwingine anaweza kubadilisha. Thibitisha faili halisi na haki za kuandika za saraka yake kuu, utambulisho halisi wa kitazamaji na tukio la kufungua, pamoja na sera inayotumika ya HTML Help. Folda inayoweza kuandikwa au ombi la kukagua nyaraka havithibitishi kwamba utambulisho wenye haki za juu ulifungua maudhui yaliyodhibitiwa na mshambulizi.

> **Kwa taarifa yako**: Athari za *path traversal* wakati wa kutoa faili kwenye kumbukumbu (kama ile iliyotumiwa vibaya katika WinRAR kabla ya toleo la 7.13 – CVE-2025-8088) zinaweza kutumiwa **kuweka faili hasidi moja kwa moja ndani ya folda hizi za Kuanzisha wakati wa uchimbuaji**, na kusababisha msimbo kutekelezwa mtumiaji atakapoingia tena. Kwa maelezo ya kina kuhusu mbinu hii, tazama:


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>Sajili

> [!TIP]
> [Dokezo kuanzia hapa](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f): Ingizo la sajili la **Wow6432Node** linaonyesha kuwa unatumia toleo la Windows la biti 64. Mfumo wa uendeshaji hutumia ufunguo huu kuonyesha mwonekano tofauti wa HKEY_LOCAL_MACHINE\SOFTWARE kwa programu za biti 32 zinazoendeshwa kwenye matoleo ya Windows ya biti 64.

### <span class="translation-source-anchor" id="runs"></span>Huendeshwa

Sajili ya AutoRun **inayojulikana kwa kawaida** :

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

Vifunguo vya sajili vinavyojulikana kama **Run** na **RunOnce** vimeundwa ili kutekeleza programu kiotomatiki kila mtumiaji anapoingia kwenye mfumo. Mstari wa amri uliowekwa kama thamani ya data ya ufunguo una kikomo cha herufi 260 au chini ya hapo.<sup>[[2]](#references)</sup>

**Uendeshaji wa huduma** (unaweza kudhibiti uanzishaji otomatiki wa huduma wakati wa kuwasha mfumo):

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx:**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

Katika Windows Vista na matoleo mapya zaidi, funguo za sajili za **Run** na **RunOnce** hazitengenezwi kiotomatiki. Maingizo katika funguo hizi yanaweza kuanzisha programu moja kwa moja au kuzibainisha kama vitegemezi. Kwa mfano, ili kupakia faili ya DLL wakati wa kuingia, mtu anaweza kutumia ufunguo wa sajili wa **RunOnceEx** pamoja na ufunguo wa "Depend". Hili linaonyeshwa kwa kuongeza ingizo la sajili ili kutekeleza "C:\temp\evil.dll" wakati wa kuwasha mfumo:<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **Matumizi mabaya 1**: Ikiwa unaweza kuandika ndani ya mojawapo ya funguo za sajili zilizotajwa chini ya **HKLM** , unaweza kuongeza mapendeleo unapoingia mtumiaji mwingine.

> [!TIP]
> **Matumizi mabaya 2**: Ikiwa unaweza kubadilisha faili yoyote ya programu iliyobainishwa katika mojawapo ya funguo za sajili chini ya **HKLM** , unaweza kuibadilisha faili hiyo iwe na mlango wa nyuma mtumiaji mwingine anapoingia na kuongeza mapendeleo.

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>Njia ya Kuanzisha

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

Njia za mkato zilizowekwa kwenye folda ya **Startup** husababisha huduma au programu kuanza kiotomatiki mtumiaji anapoingia au mfumo unapowashwa upya. Mahali pa folda ya **Startup** hubainishwa kwenye sajili kwa maeneo ya **Kompyuta ya Ndani** na **Mtumiaji wa Sasa** . Hii inamaanisha kuwa njia yoyote ya mkato iliyoongezwa kwenye maeneo haya maalum ya **Startup** itahakikisha huduma au programu iliyounganishwa inaanza baada ya mtumiaji kuingia au mfumo kuwashwa upya, na hivyo kuwa njia rahisi ya kupanga programu ziendeshwe kiotomatiki.<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> Ukiweza kubadilisha \[User] Shell Folder yoyote chini ya **HKLM**, utaweza kuelekeza kwenye folda unayoidhibiti na kuweka mlango wa nyuma ambao utatekelezwa kila mtumiaji anapoingia kwenye mfumo, na hivyo kuongeza mapendeleo.

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

Thamani hii ya sajili ya kila mtumiaji inaweza kuelekeza kwenye hati au amri itakayotekelezwa mtumiaji huyo anapoingia. Kimsingi ni primitive ya **kudumu** kwa sababu huendeshwa tu katika muktadha wa mtumiaji aliyeathiriwa, lakini bado inafaa kuikagua wakati wa ukaguzi wa baada ya unyonyaji na wa programu zinazojiendesha.<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> Ikiwa unaweza kuandika thamani hii kwa mtumiaji wa sasa, unaweza kuanzisha utekelezaji tena mtumiaji anapoingia kwa njia shirikishi wakati mwingine, bila kuhitaji haki za msimamizi. Ikiwa unaweza kuiandika katika hive ya mtumiaji mwingine, unaweza kupata uwezo wa kutekeleza msimbo mtumiaji huyo anapoingia.

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- Pendelea kutumia njia kamili za faili za `.bat`, `.cmd`, `.ps1`, au faili nyingine za kuzindua ambazo tayari zinaweza kusomwa na mtumiaji lengwa.
- Hii hudumu hata baada ya kutoka au kuwasha upya hadi thamani hiyo iondolewe.
- Tofauti na `HKLM\...\Run`, hii **haitoi** haki za juu yenyewe; ni udumishaji unaohusu mtumiaji.

### <span class="translation-source-anchor" id="winlogon-keys"></span>Vifunguo vya Winlogon

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

Kwa kawaida, ufunguo wa **Userinit** huwekwa kuwa **userinit.exe**. Hata hivyo, ufunguo huu ukibadilishwa, kitekelezi kilichobainishwa pia kitazinduliwa na **Winlogon** mtumiaji anapoingia. Vivyo hivyo, ufunguo wa **Shell** unakusudiwa kuelekeza kwenye **explorer.exe**, ambayo ndiyo ganda chaguomsingi la Windows.<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> Ukiweza kubatilisha thamani ya sajili au faili jozi, utaweza kuongeza mapendeleo yako.

### <span class="translation-source-anchor" id="policy-settings"></span>Mipangilio ya Sera

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

Angalia ufunguo wa **Run** .

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### <span class="translation-source-anchor" id="alternateshell"></span>Alternativt skal

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>Kubadilisha Amri Prompt ya Hali Salama

Katika Sajili ya Windows chini ya `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`, kuna thamani ya **`AlternateShell`** ambayo kwa chaguomsingi imewekwa kuwa `cmd.exe`. Hii ina maana kwamba unapochagua "Hali Salama yenye Amri Prompt" wakati wa kuwasha (kwa kubonyeza F8), hutumika `cmd.exe`. Hata hivyo, inawezekana kusanidi kompyuta yako iwake kiotomatiki katika hali hii bila kuhitaji kubonyeza F8 na kuichagua mwenyewe.

Hatua za kuunda chaguo la kuwasha kompyuta katika "Hali Salama yenye Amri Prompt" kiotomatiki:<sup>[[5]](#references)</sup>

1. Badilisha sifa za faili ya `boot.ini` ili kuondoa alama za kusomeka tu, mfumo na iliyofichwa: `attrib c:\boot.ini -r -s -h`
2. Fungua `boot.ini` ili kuhariri.
3. Ingiza mstari kama huu: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. Hifadhi mabadiliko kwenye `boot.ini`.
5. Rejesha sifa za awali za faili: `attrib c:\boot.ini +r +s +h`

- **Unyonyaji 1:** Kubadilisha ufunguo wa sajili wa **AlternateShell** huruhusu kusanidi ganda maalum la amri, jambo linaloweza kutumiwa kupata ufikiaji usioidhinishwa.
- **Unyonyaji wa 2 (Ruhusa za Kuandika za PATH):** Kuwa na ruhusa za kuandika katika sehemu yoyote ya kigezo cha mfumo cha **PATH** , hasa kabla ya `C:\Windows\system32`, hukuwezesha kutekeleza `cmd.exe` maalum, ambayo inaweza kuwa mlango wa nyuma mfumo unapowashwa katika Hali Salama.
- **Unyonyaji wa 3 (Ruhusa za Kuandika za PATH na boot.ini):** Ruhusa ya kuandika kwenye `boot.ini` huwezesha kuwasha mfumo kiotomatiki katika Hali Salama, na kurahisisha ufikiaji usioidhinishwa mfumo utakapowashwa upya.

Ili kuangalia mpangilio wa sasa wa **AlternateShell** , tumia amri hizi:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>Kijenzi Kilichosakinishwa

Active Setup ni kipengele cha Windows ambacho **huanzishwa kabla mazingira ya eneo-kazi hayajapakiwa kikamilifu**. Hutanguliza utekelezaji wa amri fulani, ambazo lazima zikamilike kabla ya kuendelea na kuingia kwa mtumiaji. Mchakato huu hufanyika hata kabla ya maingizo mengine ya uanzishaji, kama yale yaliyo katika sehemu za usajili za Run au RunOnce, kuanzishwa.

Active Setup inadhibitiwa kupitia funguo zifuatazo za usajili:

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

Ndani ya funguo hizi, kuna funguo ndogo mbalimbali, kila moja ikihusishwa na kijenzi maalum. Thamani za funguo zinazovutia hasa ni pamoja na:

- **Imesakinishwa:**
  - `0` inaashiria kuwa amri ya kijenzi haitatekelezwa.
  - `1` inamaanisha kuwa amri itatekelezwa mara moja kwa kila mtumiaji; huu ndio utendaji chaguomsingi ikiwa thamani ya `IsInstalled` haipo.
- **StubPath:** Hubainisha amri itakayotekelezwa na Active Setup. Inaweza kuwa mstari wowote halali wa amri, kama vile kuwasha `notepad`.

**Maarifa ya Usalama:**

- Kurekebisha au kuandika kwenye ufunguo ambapo **`IsInstalled`** imewekwa kuwa `"1"` pamoja na **`StubPath`** maalum kunaweza kusababisha utekelezaji wa amri usioidhinishwa, na huenda kuinua haki za ufikiaji.
- Kubadilisha faili ya mfumo inayorejelewa na thamani yoyote ya **`StubPath`** kunaweza pia kuinua haki za ufikiaji, iwapo kuna ruhusa za kutosha.

Ili kukagua mipangilio ya **`StubPath`** katika vijenzi vya Active Setup, amri hizi zinaweza kutumiwa:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>Vitu Saidizi vya Kivinjari

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>Muhtasari wa Vitu Saidizi vya Kivinjari (BHO)

Vitu Saidizi vya Kivinjari (BHO) ni moduli za DLL zinazoongeza vipengele vya ziada kwenye Internet Explorer ya Microsoft. Hupakiwa kwenye Internet Explorer na Windows Explorer kila zinapoanzishwa. Hata hivyo, utekelezaji wake unaweza kuzuiwa kwa kuweka ufunguo wa **NoExplorer** kuwa 1, hivyo kuvizuia kupakiwa katika matukio ya Windows Explorer.<sup>[[1]](#references)</sup>

BHO zinaoana na Windows 10 kupitia Internet Explorer 11, lakini hazitumiki katika Microsoft Edge, kivinjari chaguomsingi katika matoleo mapya zaidi ya Windows.

Ili kuchunguza BHO zilizosajiliwa kwenye mfumo, unaweza kukagua funguo zifuatazo za usajili:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

Kila BHO huwakilishwa na **CLSID** yake kwenye sajili, ambayo hutumika kama kitambulisho cha kipekee. Maelezo ya kina kuhusu kila CLSID yanaweza kupatikana chini ya `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`.

Amri hizi zinaweza kutumika kuuliza kuhusu BHO kwenye sajili:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Viendelezi vya Internet Explorer

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

Kumbuka kuwa sajili itakuwa na ingizo jipya la sajili kwa kila DLL, na litawakilishwa na **CLSID**. Unaweza kupata maelezo ya CLSID katika `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`

### <span class="translation-source-anchor" id="font-drivers"></span>Viendeshi vya fonti

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>Amri ya kufungua

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>Vishikizi vya COM vya menyu ya muktadha

Vishikizi vya menyu ya muktadha vya Explorer ni viendelezi vya ganda vilivyosajiliwa chini ya vitufe kama vile `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` na `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`. Thamani chaguomsingi ya kishikizi, au wakati mwingine jina la kitufe chake, ni CLSID. Fuatilia CLSID hiyo hadi `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`; thamani yake chaguomsingi hutaja DLL inayopakiwa kishikizi kinapoombwa.

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

Kagua mitazamo ya sajili ya biti 32 na biti 64. `HKCR` huunganisha usajili wa madarasa wa kila mtumiaji na wa kompyuta nzima, kwa hivyo hakikisha ni kitufe gani cha msingi ambacho mchakato utatatua. Utambulisho wenye mapendeleo ya chini unaoweza kubadilisha thamani ya `InprocServer32` ya kompyuta nzima unaweza kuelekeza mchakato wenye mapendeleo zaidi kwenye DLL nyingine, lakini kupandisha mapendeleo kunahitaji mchakato huo kuomba kishikizi. Njia ya DLL inayoweza kuandikwa inaweza kuleta hatari sawa hata thamani ya sajili yenyewe ikiwa imelindwa.

### <span class="translation-source-anchor" id="image-file-execution-options"></span>Chaguo za Utekelezaji wa Faili za Picha

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

Kumbuka kuwa tovuti zote ambako unaweza kupata autoruns **tayari zimepekuliwa na**[ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe). Hata hivyo, kwa **orodha pana zaidi ya faili zinazotekelezwa kiotomatiki** , unaweza kutumia [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)kutoka Sysinternals:

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>Zaidi

**Pata maelezo zaidi kuhusu Autoruns kama vile sajili katika** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Taratibu za kawaida za programu hasidi kudumu kwenye mfumo](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – Utekelezaji wa kujiendesha wakati wa kuwasha au kuingia: Vifunguo vya Run vya sajili / Folda ya Startup](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – Hati za uanzishaji wakati wa kuwasha au kuingia: Hati ya kuingia (Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – Kategoria za uanzishaji otomatiki (Utatuzi wa matatizo kwa kutumia Zana za Windows Sysinternals, Toleo la 2)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [Ninawezaje kuongeza chaguo la kuwasha linaloanzisha ganda mbadala?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Muhtasari wa Metasploit 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [PR ya Metasploit #21032 – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – Miktadha ya Usalama kwa Kazi](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
