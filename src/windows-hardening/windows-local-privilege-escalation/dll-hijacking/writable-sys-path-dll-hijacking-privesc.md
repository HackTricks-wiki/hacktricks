# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Повишење привилегија путем уписиве системске PATH путање и отмице DLL-а

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Uvod

Ако можете **да уписујете у директоријум у системској `PATH` путањи** (не само у корисничкој `PATH` путањи), можда ћете моћи да **повисите привилегије** на систему.

Ово се може злоупотребити путем **отмице DLL-а** када сервис или процес са вишим привилегијама покуша да учита DLL који не постоји на ранијим локацијама претраге и на крају потражи DLL у уписивом директоријуму системске `PATH` путање.

Уписиви унос у системској `PATH` путањи је само **основни предуслов**, а не доказ извршавања кода. Код непаковане апликације која користи стандардни редослед претраге, до `PATH` путање долази се након преусмеравања, API скупова, SxS-а, листе учитаних модула, KnownDLLs-а, директоријума апликације и Windows-а, као и тренутног директоријума. Пуна путања или смерница `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` може потпуно да искључи `PATH` путању.<sup>[[4]](#references)</sup>

Више информација о **отмици DLL-а** потражите у:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Повишење привилегија отмицом DLL-а

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Проналажење недостајућег DLL-а

Прво, **идентификујте процес** који ради са **вишим привилегијама** и покушава да **учита DLL из уписивог системског директоријума у `PATH` путањи**.

Имајте у виду да ова техника зависи од уноса у **Machine/System PATH** путањи, а не само од **User PATH** путање. Зато, пре него што посветите време алатки Procmon, вреди набројати уносе у **Machine PATH** путањи и проверити који су уписиви:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

Текст ACL-а може да завара јер чланство у групама, ACE-ови за одбијање и наслеђене дозволе утичу на резултат. У овлашћеном тесту, проба креирања и брисања проверава **ефективан приступ тренутног токена** (инвазивна је и може да генерише упозорења):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Потврдите ефективну `PATH` путању циљног процеса

Machine `PATH` путања очитана из регистра представља конфигурационе податке; учитавач користи блок окружења **циљног процеса**. Сваки процес има сопствени блок окружења, а дете обично наслеђује копију окружења свог родитеља. Због тога, дуготрајно покренут сервис може задржати старију вредност, а сервис покренут са прилагођеним окружењем може да се разликује од вредности коју видите у својој љусци. Посматрану Procmon пробу циљног PID-а за тачан директоријум сматрајте коначним доказом; након измене `PATH` путање у лабораторијском окружењу, поново покрените релевантно стабло процеса или рачунар пре него што закључите да до претраге не долази.<sup>[[5]](#references)</sup>

Проблем у овим случајевима је што су ти процеси вероватно већ покренути. Да бисте утврдили које DLL-ове сервиси покушавају да учитају, али не успевају, покрените Procmon што је раније могуће (пре покретања процеса), а затим:

> [!WARNING]
> Додавање директоријума у који корисник може да уписује у Machine `PATH` путању **ствара рањиво стање**. Урадите ово само у изолованој истраживачкој виртуелној машини како бисте открили који привилеговани процеси приступају `PATH` путањи; на хосту који се процењује, надгледајте постојећи уписиви унос без измене системске конфигурације.<sup>[[1]](#references)</sup>

- **Направите** фасциклу `C:\privesc_hijacking` и додајте путању `C:\privesc_hijacking` у **системску променљиву окружења Path**. То можете урадити **ручно** или помоћу **PS-а**:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Покрените **`procmon`** и отворите **`Options`** --> **`Enable boot logging`** , па у дијалогу притисните **`OK`** .
- Затим **поново покрените рачунар**. Када се рачунар поново покрене, **`procmon`** ће почети да **бележи** догађаје што је пре могуће.
- Када се **Windows** **покрене, поново извршите `procmon`** ; обавестиће вас да је већ био покренут и **питаће вас да ли желите да сачувате** догађаје у датотеку. Одговорите са **да** и **сачувајте догађаје у датотеку**.
- **Када** се **датотека** **направи**, **затворите** отворени прозор **`procmon`** и **отворите датотеку догађаја**.
- Додајте ове **филтере** да бисте пронашли све DLL-ове које је **процес покушао да учита** из уписиве фасцикле System Path:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **Евидентирање покретања потребно је само за услуге које се покрећу прерано** да би се иначе могле посматрати. Ако можете **да покренете циљну услугу/програм на захтев** (на пример, интеракцијом са његовим COM интерфејсом, поновним покретањем услуге или поновним покретањем планираног задатка), обично је брже обавити уобичајено Procmon снимање са филтерима као што су **`Path contains .dll`**, **`Result is NAME NOT FOUND`** и **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>Пропуштени DLL-ови

Када сам ово покренуо у бесплатној **виртуелној Windows 11 машини (VMware)** , добио сам следеће резултате:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

У овом случају занемарите резултате за `.exe`. Упити за DLL-ове који недостају потицали су од:

| Услуга                         | DLL                | CMD линија                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Планер задатака (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Услуга дијагностичких смерница (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

Следећи пример користи технику описану у овом чланку о [**злоупотреби библиотеке `WptsExtensions.dll` ради ескалације привилегија**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Други кандидати вредни даље анализе

`WptsExtensions.dll` је добар пример, али није једини понављајући **фантомски DLL** који се појављује у услугама са повишеним привилегијама. Савремена правила за претрагу и јавни каталози отмица и даље прате имена као што су:<sup>[[2]](#references)</sup>

| Услуга / сценарио | DLL који недостаје | Napomene |
| --- | --- | --- |
| Планер задатака (`Schedule`) | `WptsExtensions.dll` | Класичан кандидат за **SYSTEM** на клијентским системима. Добар избор када се уписиви директоријум налази у **Machine PATH** , а услуга испитује DLL током покретања. |
| NetMan на Windows Server-у | `wlanhlp.dll` / `wlanapi.dll` | Zanimljivo kod **serverskih izdanja** , jer servis radi kao **SYSTEM** i u nekim verzijama **običan korisnik može da ga pokrene na zahtev** , što je bolje nego u slučajevima kada je potrebno samo ponovno pokretanje. |
| Servis platforme za povezane uređaje (`CDPSvc`) | `cdpsgshims.dll` | Obično prvo dobija **`NT AUTHORITY\LOCAL SERVICE`** . To je često i dalje dovoljno jer token ima **`SeImpersonatePrivilege`**, pa možete da ga povežete sa [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Ove nazive smatrajte **naznakama za trijažu**, a ne garantovanim uspehom: zavise od **izdanja i verzije međuverzije**, a Microsoft može da promeni ponašanje između izdanja. Važno je da tražite **nedostajuće DLL-ove u privilegovanim servisima koji prolaze kroz putanju Machine PATH**, naročito ako servis može ponovo da se **pokrene bez ponovnog pokretanja računara**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Proverite kandidata pre nego što ga pretvorite u oružje

Sam događaj `NAME NOT FOUND` nije dovoljan. Pre postavljanja korisnog sadržaja proverite ceo lanac:<sup>[[1]](#references)[[4]](#references)</sup>

1. Događaj pripada očekivanom **PID-u, komandnoj liniji, servisnom nalogu i nivou integriteta**, a putanja koja nedostaje jeste tačan direktorijum Machine `PATH` sa dozvolom za upis.
2. Za istu osnovu imena DLL-a, nijedan raniji direktorijum ne vraća `SUCCESS`, a modul nije pronađen na listi učitanih modula, u KnownDLLs, preusmeravanju ili SxS manifestu.
3. Provera se ponavlja kada korisnik sa niskim privilegijama pokrene predviđeni okidač. Pretraga koja se obavlja samo pri pokretanju sistema može da se iskoristi, ali je operativno mnogo nepovoljnija od one na zahtev.
4. Arhitektura korisnog sadržaja odgovara procesu. Ako aplikacija kasnije razrešava izvoze, napravite proksi za legitimni DLL ili izvezite očekivane simbole; pogledajte [Pravljenje i kompajliranje DLL-ova](README.md#creating-and-compiling-dlls).
5. Najpre upotrebite bezopasnu DLL-sondu koja beleži PID, identitet i vremensku oznaku. U Procmon-u zahtevajte uspešan događaj **`Load Image`** sa postavljene putanje, umesto da pretpostavite kako je prethodna provera datoteke dovela do izvršavanja.

### <span class="translation-source-anchor" id="exploitation"></span>Eksploatacija

Da biste **povećali privilegije**, otmite **`WptsExtensions.dll`**. Kada saznate **putanju** i **ime** , generišite zlonamerni DLL.

Možete [**pokušati da upotrebite bilo koji od ovih primera**](README.md#creating-and-compiling-dlls). Možete da pokrenete korisne sadržaje kao što su: otvaranje obrnute ljuske, dodavanje korisnika, izvršavanje beacona...

> [!WARNING]
> Imajte na umu da se **ne pokreću svi servisi** kao **`NT AUTHORITY\SYSTEM`**. Neki se pokreću kao **`NT AUTHORITY\LOCAL SERVICE`**, koji ima **manje privilegija**, pa zloupotreba jednog od ovih servisa možda neće omogućiti kreiranje novog korisnika.\
> Međutim, taj nalog ima korisničko pravo **`SeImpersonatePrivilege`** , pa možete da upotrebite [**skup Potato za povećanje privilegija**](../roguepotato-and-printspoofer.md). U ovom slučaju je obrnuta ljuska bolja opcija od pokušaja kreiranja korisnika.

Servis **Task Scheduler** obično se pokreće kao **`NT AUTHORITY\SYSTEM`**, ali proverite stvarnu konfiguraciju i nemojte zaključivati o identitetu izvršavanja samo na osnovu naziva servisa:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Pošto ste **generisali zlonamerni DLL** (_u mom slučaju sam koristio x64 obrnutu ljusku i dobio ljusku, ali ju je Defender prekinuo jer je poticala iz msfvenom-a_), sačuvajte ga u direktorijumu System Path koji dozvoljava upis pod nazivom **WptsExtensions.dll** i **ponovo pokrenite** računar (ili ponovo pokrenite servis, ili uradite šta god je potrebno da biste ponovo pokrenuli pogođeni servis/program).

Kada se servis ponovo pokrene, **DLL bi trebalo da se učita i izvrši** (možete **ponovo da upotrebite** trik sa **Procmon-om** da proverite da li je **biblioteka učitana kako je očekivano**).

> [!NOTE]
> Планирајте чишћење пре покретања. Сервис може задржати DLL мапиран у меморији и закључати датотеку док се не заустави; за `WptsExtensions.dll`, заустављање Планера задатака захтева повишене привилегије. Након што добијете жељени контекст, безбедно зауставите циљни процес, уклоните корисни терет и вратите све измене `PATH` променљиве које су биле намењене само лабораторијском окружењу.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Отклањање проблема / откривање

Уклоните слабе дозволе за упис из свих директоријума Machine `PATH` променљиве и избришите застареле уносе. Програмери би требало да учитавају поуздане библиотеке помоћу пуне путање или да ограниче резолуцију помоћу ознака за претрагу `SetDefaultDllDirectories` / `LoadLibraryEx`. Браниоци могу повезати измене Machine `PATH` променљиве са привилегованим процесима који учитавају DLL-ове из директоријума који нису системски и у које корисници могу да уписују.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Отмица Windows DLL-ова — надамо се, разјашњена](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [Сумњиво учитан DLL ради постојаности или ескалације привилегија](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [Отмица DLL-ова — ескалација привилегија у Windows-у](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Редослед претраге библиотека динамичких веза](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Променљиве окружења](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
