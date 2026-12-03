# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Kuongezeka kwa Haki kwa Kutumia PATH ya Mfumo Inayoweza Kuandikwa + Utekaji wa DLL

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Utangulizi

Ukiweza **kuandika kwenye saraka iliyo ndani ya `PATH` ya mfumo mzima** (si `PATH` ya mtumiaji wako tu), huenda ukaweza **kuongeza haki zako** kwenye mfumo.

Hili linaweza kutumiwa vibaya kupitia **utekaji wa DLL** wakati huduma au mchakato wenye haki za juu zaidi unapojaribu kupakia DLL ambayo haipo katika maeneo ya awali ya utafutaji, kisha hatimaye kutafuta kwenye saraka ya mfumo inayoweza kuandikwa iliyo kwenye `PATH`.

Ingizo la Machine `PATH` linaloweza kuandikwa ni **mbinu ya msingi** tu, si uthibitisho wa utekelezaji wa msimbo. Kwa programu isiyofungashwa inayotumia mpangilio wa kawaida wa utafutaji, `PATH` hufikiwa baada ya uelekezaji upya, API sets, SxS, orodha ya moduli zilizopakiwa, KnownDLLs, saraka za programu na Windows, na saraka ya sasa. Njia kamili au sera ya `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` inaweza kuondoa kabisa `PATH` kwenye utafutaji.<sup>[[4]](#references)</sup>

Kwa maelezo zaidi kuhusu **utekaji wa DLL**, tazama:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Kupata Haki za Juu kwa Kutumia Utekaji wa DLL

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Kutafuta DLL Inayokosekana

Kwanza, **tambua mchakato** unaoendeshwa ukiwa na **haki za juu zaidi** na unaojaribu **kupakia DLL kutoka kwenye saraka ya mfumo inayoweza kuandikwa iliyo kwenye `PATH`**.

Kumbuka kwamba mbinu hii hutegemea ingizo la **Machine/System PATH** , si **User PATH** yako pekee. Kwa hiyo, kabla ya kutumia muda kwenye Procmon, ni vyema kuorodhesha maingizo ya **Machine PATH** na kuangalia ni yapi yanayoweza kuandikwa:<sup>[[1]](#references)</sup>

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

Maandishi ya ACL yanaweza kupotosha kwa sababu uanachama wa vikundi, ACE za kukataa ufikiaji na ruhusa zilizorithiwa huathiri matokeo. Katika jaribio lililoidhinishwa, kujaribu kuunda/kufuta hukagua **ufikiaji halisi wa tokeni ya sasa** (huingilia mfumo na kunaweza kutoa arifa):<sup>[[1]](#references)</sup>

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

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Thibitisha `PATH` halisi inayotumiwa na lengwa

`PATH` ya Machine inayosomwa kutoka kwenye sajili ni data ya usanidi; kipakiaji hutumia kizuizi cha mazingira cha **mchakato lengwa**. Kila mchakato huwa na kizuizi chake cha mazingira, na kwa kawaida mtoto hurithi nakala ya mazingira ya mzazi wake. Kwa hiyo, huduma inayofanya kazi kwa muda mrefu inaweza kubaki na thamani ya zamani, na huduma iliyoanzishwa kwa mazingira maalum inaweza kuwa na thamani tofauti na ile inayoonekana kwenye ganda lako. Chukulia uchunguzi wa Procmon unaoonyesha PID lengwa ikijaribu kufikia saraka husika kuwa uthibitisho wa moja kwa moja; baada ya kubadilisha `PATH` kwenye maabara, anzisha upya mti wa michakato husika au washa upya kompyuta kabla ya kuhitimisha kuwa utafutaji huo haufanyiki.<sup>[[5]](#references)</sup>

Tatizo katika hali hizi ni kwamba huenda michakato hiyo tayari inaendeshwa. Ili kutambua DLL ambazo huduma hujaribu kupakia lakini hushindwa, anzisha Procmon mapema iwezekanavyo (kabla ya michakato kuanza), kisha:

> [!WARNING]
> Kuongeza saraka inayoweza kuandikwa na mtumiaji kwenye Machine `PATH` **huunda hali inayoweza kudhulumiwa**. Fanya hivi katika mashine pepe ya utafiti iliyotengwa pekee ili kubaini ni michakato gani yenye haki za juu inayofikia `PATH`; kwenye mashine inayofanyiwa tathmini, fuatilia ingizo lililopo linaloweza kuandikwa bila kubadilisha usanidi wa mfumo.<sup>[[1]](#references)</sup>

- **Unda** folda `C:\privesc_hijacking` na uongeze njia `C:\privesc_hijacking` kwenye **kigezo cha mazingira cha System Path**. Unaweza kufanya hivyo **kwa mkono** au kwa kutumia **PS**:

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

- Fungua **`procmon`** na uende kwenye **`Options`** --> **`Enable boot logging`** , kisha ubofye **`OK`** kwenye ujumbe unaotokea.
- Kisha, **washa upya kompyuta**. Kompyuta ikishaanzishwa upya, **`procmon`** itaanza **kurekodi** matukio mara moja.
- Mara tu **Windows** **itakapokuwa imeanza, tekeleza `procmon`** tena. Itakuambia kwamba imekuwa ikiendeshwa na **kukuuliza ikiwa ungependa kuhifadhi** matukio kwenye faili. Jibu **ndiyo** na **uhifadhi matukio kwenye faili**.
- **Baada ya** **faili** **kuundwa**, **funga** dirisha la **`procmon`** lililofunguliwa na **ufungue faili ya matukio**.
- Ongeza **vichujio** hivi ili kupata DLL zote ambazo **mchakato ulijaribu kupakia** kutoka kwenye folda inayoweza kuandikika ya System Path:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **Kuweka kumbukumbu ya uanzishaji kunahitajika tu kwa huduma zinazoanza mapema mno** kiasi kwamba haziwezi kuangaliwa kwa njia nyingine. Ikiwa unaweza **kuanzisha huduma/programu lengwa unapohitaji** (kwa mfano, kwa kutumia kiolesura chake cha COM, kuwasha upya huduma, au kuendesha tena kazi iliyoratibiwa), kwa kawaida ni haraka zaidi kuweka rekodi ya kawaida ya Procmon yenye vichujio kama vile **`Path contains .dll`**, **`Result is NAME NOT FOUND`**, na **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>DLL Zilizokosekana

Nilipoendesha hili kwenye **mashine pepe ya Windows 11 (vmware) isiyolipishwa** , nilipata matokeo haya:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

Katika hali hii, puuza matokeo ya `.exe`. Uchunguzi wa DLL zilizokosekana ulitoka kwa:

| Huduma                         | DLL                | Mstari wa amri wa CMD                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Kiratibu Kazi (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Huduma ya Sera ya Uchunguzi (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

Mfano ufuatao unatumia mbinu iliyoelezwa katika makala hii kuhusu [**kutumia vibaya `WptsExtensions.dll` ili kuongeza marupurupu**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Wagombea wengine wanaostahili kuchunguzwa

`WptsExtensions.dll` ni mfano mzuri, lakini si **DLL ya kinadharia** pekee inayojitokeza mara kwa mara katika huduma zenye marupurupu ya juu. Kanuni za kisasa za utafutaji na katalogi za umma za utekaji wa DLL bado hufuatilia majina kama vile:<sup>[[2]](#references)</sup>

| Huduma / Hali | DLL Inayokosekana | Vidokezo |
| --- | --- | --- |
| Kiratibu Kazi (`Schedule`) | `WptsExtensions.dll` | Chaguo la kawaida la **SYSTEM** kwenye mifumo ya wateja. Hufaa wakati folda inayoweza kuandikika iko kwenye **PATH ya mashine** na huduma hukagua DLL wakati wa uanzishaji. |
| NetMan kwenye Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Inavutia katika **matoleo ya seva** kwa sababu huduma huendeshwa kama **SYSTEM** na katika baadhi ya matoleo inaweza **kuanzishwa inapohitajika na mtumiaji wa kawaida** , jambo linaloifanya iwe bora kuliko hali zinazohitaji kuwasha upya pekee. |
| Huduma ya Jukwaa la Vifaa Vilivyounganishwa (`CDPSvc`) | `cdpsgshims.dll` | Kwa kawaida kwanza hupata **`NT AUTHORITY\LOCAL SERVICE`** . Mara nyingi hii bado inatosha kwa sababu tokeni ina **`SeImpersonatePrivilege`**, hivyo unaweza kuiunganisha na [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Zichukulie majina haya kama **dokezo za uchunguzi wa awali**, si mafanikio yaliyohakikishwa: hutegemea **toleo la SKU/miundo**, na Microsoft inaweza kubadilisha tabia kati ya matoleo. Jambo muhimu la kukumbuka ni kutafuta **DLL zinazokosekana katika huduma zenye upendeleo wa juu zinazopitia Machine PATH**, hasa ikiwa huduma inaweza **kuanzishwa tena bila kuwasha upya**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Thibitisha mgombea kabla ya kumtumia kwa mashambulizi

Tukio la `NAME NOT FOUND` pekee halitoshi. Kabla ya kuweka payload, thibitisha mnyororo mzima:<sup>[[1]](#references)[[4]](#references)</sup>

1. Tukio linahusiana na **PID, mstari wa amri, akaunti ya huduma na kiwango cha uadilifu** kinachotarajiwa, na njia inayokosekana ni saraka halisi ya Machine `PATH` inayoweza kuandikika.
2. Kwa jina moja la msingi la DLL, hakuna saraka ya awali inayorejesha `SUCCESS`, na moduli haipatikani katika orodha ya moduli zilizopakiwa, KnownDLLs, uelekezaji upya, au manifest ya SxS.
3. Uchunguzi hujirudia mtumiaji asiye na upendeleo mkubwa anapoanzisha kichocheo kilichokusudiwa. Utafutaji unaofanyika wakati wa kuwasha tu unaweza kutumiwa, lakini ni mbaya zaidi kiutendaji kuliko ule wa kuanzisha unapohitaji.
4. Usanifu wa payload unalingana na mchakato. Ikiwa programu itatafuta exports baadaye, tumia DLL halali kama proksi au toa alama zinazotarajiwa; tazama [Kuunda na kukompaili DLL](README.md#creating-and-compiling-dlls).
5. Kwanza tumia DLL ya majaribio isiyo na madhara inayorekodi PID, utambulisho na muhuri wa muda. Katika Procmon, hakikisha kuna **`Load Image`** yenye mafanikio kutoka kwenye njia iliyopandikizwa, badala ya kudhani kwamba uchunguzi wa awali wa faili ulisababisha utekelezaji.

### <span class="translation-source-anchor" id="exploitation"></span>Unyonyaji

Ili **kuongeza upendeleo**, teka nyara **`WptsExtensions.dll`**. Ukishajua **njia** na **jina** , tengeneza DLL hasidi.

Unaweza [**kujaribu kutumia mojawapo ya mifano hii**](README.md#creating-and-compiling-dlls). Unaweza kuendesha payload kama vile: kupata ganda la mbali, kuongeza mtumiaji, kutekeleza beacon...

> [!WARNING]
> Kumbuka kwamba **si huduma zote zinazoendeshwa** kama **`NT AUTHORITY\SYSTEM`**. Baadhi huendeshwa kama **`NT AUTHORITY\LOCAL SERVICE`**, ambayo ina **upendeleo mchache zaidi**, kwa hiyo kutumia vibaya mojawapo ya huduma hizi huenda kusikuruhusu kuunda mtumiaji mpya.\
> Hata hivyo, akaunti hiyo ina haki ya mtumiaji ya **`SeImpersonatePrivilege`** , kwa hiyo unaweza kutumia [**seti ya Potato kuongeza upendeleo**](../roguepotato-and-printspoofer.md). Katika hali hii, ganda la nyuma ni chaguo bora kuliko kujaribu kuunda mtumiaji.

Huduma ya **Task Scheduler** kwa kawaida huendeshwa kama **`NT AUTHORITY\SYSTEM`**, lakini thibitisha usanidi halisi na usikisie utambulisho wa utekelezaji kwa kutegemea jina la huduma pekee:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Baada ya **kutengeneza DLL hasidi** (_kwa upande wangu nilitumia ganda la nyuma la x64 na nikapata ganda, lakini Defender aliliua kwa sababu lilitoka kwa msfvenom_), ihifadhi katika System Path inayoweza kuandikika kwa jina **WptsExtensions.dll** kisha **washa upya** kompyuta (au anzisha upya huduma, au fanya chochote kinachohitajika ili kuendesha tena huduma/programu iliyoathiriwa).

Huduma inapoanzishwa tena, **DLL inapaswa kupakiwa na kutekelezwa** (unaweza **kutumia tena** mbinu ya **Procmon** kuangalia ikiwa **maktaba ilipakiwa kama ilivyotarajiwa**).

> [!NOTE]
> Panga mapema jinsi ya kufanya usafishaji kabla ya kuanzisha. Huenda huduma ikaendelea kuweka DLL kwenye kumbukumbu na kufunga faili hadi itakaposimama; kwa `WptsExtensions.dll`, kusimamisha Kipanga Kazi kunahitaji haki za juu. Baada ya kupata muktadha uliokusudiwa, simamisha mchakato lengwa kwa usalama, ondoa mzigo, na urejeshe mabadiliko yoyote ya `PATH` yaliyofanywa kwa ajili ya maabara pekee.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Urekebishaji / ugunduzi

Ondoa ruhusa dhaifu za kuandika kutoka kila saraka ya Machine `PATH` na uondoe maingizo yaliyopitwa na wakati. Wasanidi wanapaswa kupakia maktaba zinazoaminika kwa kutumia njia kamili au kuwekea mipaka utatuzi wa njia kwa kutumia alama za utafutaji za `SetDefaultDllDirectories` / `LoadLibraryEx`. Walinzi wanaweza kulinganisha mabadiliko kwenye Machine `PATH` na michakato yenye mapendeleo inayopakia DLL kutoka kwenye saraka zisizo za mfumo ambazo watumiaji wanaweza kuandikia.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kutekwa kwa DLL za Windows (kwa matumaini) kumefafanuliwa](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [DLL inayotiliwa shaka imepakiwa kwa ajili ya kudumu au kupandisha mapendeleo](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [Kutekwa kwa DLL – Kupandisha Mapendeleo katika Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Mpangilio wa utafutaji wa maktaba zinazounganishwa kwa nguvu](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Vigeu vya mazingira](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
