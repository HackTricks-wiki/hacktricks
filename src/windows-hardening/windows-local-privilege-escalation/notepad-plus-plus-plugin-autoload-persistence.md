# <span class="translation-source-anchor" id="notepad-plugin-autoload-persistence--execution"></span>Uendelevu na Utekelezaji wa Upakiaji Otomatiki wa Programu-jalizi za Notepad++

{{#include ../../banners/hacktricks-training.md}}

Notepad++ **hupakia kiotomatiki kila DLL ya programu-jalizi inayopatikana ndani ya folda zake ndogo za `plugins`** inapoanzishwa. Kuweka programu-jalizi hasidi kwenye **usakinishaji wowote wa Notepad++ unaoweza kuandikiwa** huwezesha utekelezaji wa msimbo ndani ya `notepad++.exe` kila mara kihariri kinapoanzishwa; hali hii inaweza kutumiwa kwa **uendelevu**, **utekelezaji wa awali** wa siri, au kama **kipakiaji ndani ya mchakato** iwapo kihariri kimeanzishwa kwa ruhusa za juu.<sup>[[1]](#references)</sup>

Tangu **Notepad++ 7.6+** , mpangilio unaotarajiwa wa usakinishaji wa mikono ni **folda moja ndogo kwa kila programu-jalizi** (`plugins\<PluginName>\<PluginName>.dll`). Katika **hali ya kubebeka** (ikiwa `doLocalConf.xml` ipo karibu na `notepad++.exe`), mti mzima wa programu hubaki ndani ya saraka hiyo, jambo ambalo mara nyingi hugeuza vifurushi vya zana vilivyonakiliwa/vya msimamizi kuwa sehemu rahisi ya utekelezaji inayoweza kuandikiwa na mtumiaji.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="writable-plugin-locations"></span>Maeneo ya programu-jalizi yanayoweza kuandikiwa

- Usakinishaji wa kawaida: `C:\Program Files\Notepad++\plugins\<PluginName>\<PluginName>.dll` (kwa kawaida huhitaji ruhusa za msimamizi ili kuandika).<sup>[[1]](#references)</sup>
- Chaguo zinazoweza kuandikiwa na waendeshaji wenye ruhusa ndogo:<sup>[[1]](#references)</sup>
  - Tumia **toleo la Notepad++ linalobebeka** kwenye folda ambayo mtumiaji anaweza kuandikia.
  - Nakili `C:\Program Files\Notepad++` hadi kwenye njia inayodhibitiwa na mtumiaji (k.m. `%LOCALAPPDATA%\npp\`) na uendeshe `notepad++.exe` kutoka hapo.
  - Tafuta **vifurushi vya zana za msimamizi**, nakala za faili za zip zilizofunguliwa, au vifaa vya zana vya dawati la usaidizi ambavyo tayari vina `doLocalConf.xml` na vipo nje ya `Program Files`.
- Kila programu-jalizi hupewa folda yake ndogo chini ya `plugins` na hupakiwa kiotomatiki wakati wa kuwasha; vipengee vya menyu huonekana chini ya **Programu-jalizi**.<sup>[[2]](#references)</sup>

Tathmini ya haraka:

```cmd
where /r C:\ notepad++.exe 2>nul
for /d %D in ("%ProgramFiles%\Notepad++" "%ProgramFiles(x86)%\Notepad++" "%LOCALAPPDATA%\*notepad*" "%USERPROFILE%\Desktop\*notepad*") do @if exist "%~fD\plugins" echo [*] %~fD
icacls "C:\Program Files\Notepad++\plugins" 2>nul
```

## <span class="translation-source-anchor" id="plugin-load-points-execution-primitives"></span>Sehemu za kupakia programu-jalizi (mbinu za utekelezaji)
Notepad++ hutegemea **vitendaji maalum vinavyosafirishwa nje**. Vyote huitwa wakati wa uanzishaji, hivyo kutoa sehemu nyingi za utekelezaji:<sup>[[1]](#references)</sup>
- **`DllMain`** — huendeshwa mara tu DLL inapopakiwa (sehemu ya kwanza ya utekelezaji).
- **`setInfo(NppData)`** — huitwa mara moja wakati wa upakiaji ili kutoa vipini vya Notepad++; kwa kawaida hapa ndipo vipengee vya menyu husajiliwa.
- **`getName()`** — hurejesha jina la programu-jalizi linaloonyeshwa kwenye menyu.
- **`getFuncsArray(int *nbF)`** — hurejesha amri za menyu; hata ikiwa hakuna, huitwa wakati wa kuwasha.
- **`beNotified(SCNotification*)`** — hupokea matukio ya Notepad++ / Scintilla (ni muhimu kuahirisha mizigo hadi kitendo cha mtumiaji au tukio la kihariri litokee).
- **`messageProc(UINT, WPARAM, LPARAM)`** — kidhibiti cha ujumbe, muhimu kwa ubadilishanaji mkubwa zaidi wa data.
- **`isUnicode()`** — alama ya uoanifu inayokaguliwa wakati wa upakiaji.

Uwezo wa vitendaji vingi vinavyosafirishwa nje unaweza kutekelezwa kama **vitendaji-tupu**; utekelezaji unaweza kufanyika kutoka `DllMain` au kwenye mwito wowote wa kurudi hapo juu wakati wa upakiaji otomatiki.

## <span class="translation-source-anchor" id="minimal-malicious-plugin-skeleton"></span>Muundo msingi wa programu-jalizi hasidi
Kompilisha DLL yenye exports zinazotarajiwa na uiweke katika `plugins\\MyNewPlugin\\MyNewPlugin.dll` ndani ya folda ya Notepad++ inayoweza kuandikiwa:<sup>[[1]](#references)</sup>

```c
BOOL APIENTRY DllMain(HMODULE h, DWORD r, LPVOID) { if (r == DLL_PROCESS_ATTACH) MessageBox(NULL, TEXT("Hello from Notepad++"), TEXT("MyNewPlugin"), MB_OK); return TRUE; }
extern "C" __declspec(dllexport) void setInfo(NppData) {}
extern "C" __declspec(dllexport) const TCHAR *getName() { return TEXT("MyNewPlugin"); }
extern "C" __declspec(dllexport) FuncItem *getFuncsArray(int *nbF) { *nbF = 0; return NULL; }
extern "C" __declspec(dllexport) void beNotified(SCNotification *) {}
extern "C" __declspec(dllexport) LRESULT messageProc(UINT, WPARAM, LPARAM) { return TRUE; }
extern "C" __declspec(dllexport) BOOL isUnicode() { return TRUE; }
```

1. Tengeneza DLL (Visual Studio/MinGW).
2. Unda folda ndogo ya programu-jalizi ndani ya `plugins` kisha uweke DLL humo.
3. Anzisha upya Notepad++; DLL hupakiwa kiotomatiki, na kutekeleza `DllMain` pamoja na callback zinazofuata.

## <span class="translation-source-anchor" id="low-noise-trigger-pattern-via-benotified"></span>Muundo wa kichochezi usiovutia sana kupitia `beNotified`
Kwa ajili ya OPSEC, payload nyingi **hazipaswi** kuwashwa kutoka `DllMain`. Mbinu isiyo na kelele nyingi ni kuiacha programu-jalizi ipakie bila matatizo, kisha kuitekeleza tu baada ya tukio halisi la kihariri kama vile **kukamilika kwa uanzishaji**, **uamilishaji wa bafa**, au **herufi ya kwanza kuandikwa**.

```c
static bool fired = false;
extern "C" __declspec(dllexport) void beNotified(SCNotification *n) {
  if (fired) return;
  if (n->nmhdr.code == NPPN_READY ||
      n->nmhdr.code == NPPN_BUFFERACTIVATED ||
      n->nmhdr.code == SCN_CHARADDED) {
    fired = true;
    WinExec("powershell -w hidden -nop -c <payload>", SW_HIDE);
  }
}
```

Hii inalingana vyema zaidi na utafiti wa wazi wa mashambulizi kuliko beacon yenye kelele ya `DllMain`: DLL bado hupakiwa kiotomatiki wakati wa kuanza, lakini kitendo hasidi hucheleweshwa hadi Notepad++ ionekane inatumika kweli.

## <span class="translation-source-anchor" id="using-the-plugin-config-directory-as-secondary-storage"></span>Kutumia saraka ya usanidi wa programu-jalizi kama hifadhi ya ziada
Notepad++ hutoa `NPPM_GETPLUGINSCONFIGDIR`, ambayo hurudisha **saraka ya usanidi wa programu-jalizi ya mtumiaji wa sasa**.<sup>[[3]](#references)</sup> Programu-jalizi hasidi inaweza kutumia hili kuweka DLL iliyo kwenye diski kuwa ndogo, huku ikihifadhi usanidi uliosimbwa kwa njia fiche, payload zilizowekwa tayari, au faili za kazi katika njia inayofanana na hali ya kawaida ya programu-jalizi.

```c
wchar_t cfg[MAX_PATH] = {0};
SendMessage(nppData._nppHandle, NPPM_GETPLUGINSCONFIGDIR, MAX_PATH, (LPARAM)cfg);
// Example result: %AppData%\Notepad++\plugins\config
```

Kwa mtazamo wa kiutendaji, hili linafaa unapotaka:
- DLL ndogo ya bootstrap inayopakiwa kiotomatiki;
- maelekezo ya kazi kwa kila mtumiaji bila kugusa tena faili kuu la programu-jalizi;
- kutenganisha **kichochezi cha upakiaji otomatiki** na hatua ya pili nzito zaidi.

## <span class="translation-source-anchor" id="reflective-loader-plugin-pattern"></span>Muundo wa programu-jalizi ya kipakiaji cha kutafakari
Programu-jalizi iliyobadilishwa kuwa silaha inaweza kugeuza Notepad++ kuwa **kipakiaji cha DLL cha kutafakari**:<sup>[[1]](#references)</sup>
- Wasilisha kiolesura/kipengee cha menyu cha msingi (kwa mfano, "LoadDLL").
- Kubali **njia ya faili** au **URL** ili kupata DLL ya payload.
- Ramani DLL hiyo kwa kutafakari ndani ya mchakato wa sasa na uite sehemu yake ya kuingilia iliyosafirishwa (kwa mfano, kitendaji cha kipakiaji ndani ya DLL iliyopatikana).
- Faida: tumia tena mchakato wa GUI unaoonekana kuwa halali badala ya kuanzisha kipakiaji kipya; payload hurithi kiwango cha uadilifu cha `notepad++.exe` (pamoja na mazingira yaliyoinuliwa).
- Mabadilishano: kuweka **DLL ya programu-jalizi isiyotiwa saini** kwenye diski huvutia umakini; mbadala wa vitendo ni kutumia programu-jalizi inayopakiwa kiotomatiki kama ganda tupu tu na kuweka implant halisi ikiwa imesimbwa kwa njia fiche/imewekwa kando.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Vidokezo kuhusu utambuzi na uimarishaji
- Zuia au fuatilia **maandishi kwenye saraka za programu-jalizi za Notepad++** (ikiwemo nakala zinazobebeka kwenye wasifu wa watumiaji); washa ufikiaji unaodhibitiwa wa folda au orodha ya programu zinazoruhusiwa.
- Toa arifa kuhusu **DLL mpya zisizosainiwa** ndani ya `plugins`, mabadiliko kwenye miti ya Notepad++ inayobebeka, na **michakato saidizi/shughuli za mtandao zisizo za kawaida** kutoka kwa `notepad++.exe`.
- Weka rekodi ya programu-jalizi halali na uchunguze DLL yoyote mpya inayotoa kiolesura cha kawaida cha programu-jalizi za Notepad++ lakini pia inazindua ganda la amri, PowerShell au viashiria vya mawasiliano ya mtandao.
- Lazimisha usakinishaji wa programu-jalizi kupitia **Usimamizi wa Programu-jalizi** pekee, na uzuie utekelezaji wa nakala zinazobebeka kutoka kwenye njia zisizoaminika.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [TrustedSec - Programu-jalizi za Notepad++: Kizibo na Mzigo Hatari](https://trustedsec.com/blog/notepad-plugins-plug-and-payload)
- [2] [Mwongozo wa Mtumiaji wa Notepad++ - Programu-jalizi](https://npp-user-manual.org/docs/plugins/)
- [3] [Mwongozo wa Mtumiaji wa Notepad++ - Mawasiliano ya Programu-jalizi](https://npp-user-manual.org/docs/plugin-communication/)

{{#include ../../banners/hacktricks-training.md}}
