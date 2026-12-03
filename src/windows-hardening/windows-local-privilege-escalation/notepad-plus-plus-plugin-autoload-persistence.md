# <span class="translation-source-anchor" id="notepad-plugin-autoload-persistence--execution"></span>Notepad++-inprop-outomatiese laai, volharding en uitvoering

{{#include ../../banners/hacktricks-training.md}}

Notepad++ sal **elke inpro-DLL wat in sy `plugins`-subvouers gevind word, outomaties laai** wanneer dit begin. As ’n kwaadwillige inprop in enige **skryfbare Notepad++-installasie** geplaas word, kan kode binne `notepad++.exe` uitgevoer word elke keer wanneer die redigeerder begin. Dit kan misbruik word vir **volharding**, sluipende **aanvanklike uitvoering**, of as ’n **inproseslaaier** as die redigeerder met verhoogde voorregte begin word.<sup>[[1]](#references)</sup>

Sedert **Notepad++ 7.6+** is die verwagte uitleg vir handmatige installering **een subvouer per inprop** (`plugins\<PluginName>\<PluginName>.dll`). In **draagbare modus** (wanneer `doLocalConf.xml` langs `notepad++.exe` teenwoordig is), bly die hele toepassingstruktuur plaaslik in daardie gids. Dit maak gekopieerde bondels met administrasienutsgoed dikwels ’n maklike uitvoeringsoppervlak wat deur gebruikers geskryf kan word.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="writable-plugin-locations"></span>Skryfbare inpropliggings

- Standaardinstallasie: `C:\Program Files\Notepad++\plugins\<PluginName>\<PluginName>.dll` (skryfwerk vereis gewoonlik administrateurregte).<sup>[[1]](#references)</sup>
- Skryfbare opsies vir gebruikers met lae voorregte:<sup>[[1]](#references)</sup>
  - Gebruik die **draagbare Notepad++-bou** in ’n vouer waarin die gebruiker kan skryf.
  - Kopieer `C:\Program Files\Notepad++` na ’n pad onder gebruikersbeheer (bv. `%LOCALAPPDATA%\npp\`) en voer `notepad++.exe` daarvandaan uit.
  - Soek na **bondels met administrasienutsgoed**, uitgepakte zip-kopieë of gereedskapstelle van hulptoonbanke wat reeds `doLocalConf.xml` bevat en buite `Program Files` geleë is.
- Elke inprop kry sy eie subvouer onder `plugins` en word outomaties tydens opstart gelaai; kieslysinskrywings verskyn onder **Inproppe**.<sup>[[2]](#references)</sup>

Vinnige triage:

```cmd
where /r C:\ notepad++.exe 2>nul
for /d %D in ("%ProgramFiles%\Notepad++" "%ProgramFiles(x86)%\Notepad++" "%LOCALAPPDATA%\*notepad*" "%USERPROFILE%\Desktop\*notepad*") do @if exist "%~fD\plugins" echo [*] %~fD
icacls "C:\Program Files\Notepad++\plugins" 2>nul
```

## <span class="translation-source-anchor" id="plugin-load-points-execution-primitives"></span>Inproplaai-punte (uitvoeringsprimitiewe)
Notepad++ verwag spesifieke **uitgevoerde funksies**. Hulle word almal tydens inisialisering aangeroep, wat verskeie uitvoeringsoppervlakke bied:<sup>[[1]](#references)</sup>
- **`DllMain`** — loop onmiddellik wanneer die DLL gelaai word (eerste uitvoeringspunt).
- **`setInfo(NppData)`** — word een keer tydens laai aangeroep om Notepad++-handvatsels te verskaf; ’n gewone plek om kieslysitems te registreer.
- **`getName()`** — gee die inpropnaam terug wat in die kieslys vertoon word.
- **`getFuncsArray(int *nbF)`** — gee kieslysopdragte terug; selfs as die lys leeg is, word dit tydens opstart aangeroep.
- **`beNotified(SCNotification*)`** — ontvang Notepad++-/Scintilla-gebeurtenisse (nuttig om loonvragte uit te stel totdat ’n gebruikeraksie of redigeerdergebeurtenis plaasvind).
- **`messageProc(UINT, WPARAM, LPARAM)`** — boodskaphanteerder, nuttig vir groter data-uitruilings.
- **`isUnicode()`** — versoenbaarheidsvlag wat tydens laai nagegaan word.

Die meeste uitgevoerde funksies kan as **stompfunksies** geïmplementeer word; uitvoering kan vanuit `DllMain` of enige van die bogenoemde terugroepe tydens outomatiese laai plaasvind.

## <span class="translation-source-anchor" id="minimal-malicious-plugin-skeleton"></span>Minimale kwaadwillige inprop-skelet
Stel ’n DLL saam met die verwagte uitvoere en plaas dit in `plugins\\MyNewPlugin\\MyNewPlugin.dll` onder ’n skryfbare Notepad++-gids:<sup>[[1]](#references)</sup>

```c
BOOL APIENTRY DllMain(HMODULE h, DWORD r, LPVOID) { if (r == DLL_PROCESS_ATTACH) MessageBox(NULL, TEXT("Hello from Notepad++"), TEXT("MyNewPlugin"), MB_OK); return TRUE; }
extern "C" __declspec(dllexport) void setInfo(NppData) {}
extern "C" __declspec(dllexport) const TCHAR *getName() { return TEXT("MyNewPlugin"); }
extern "C" __declspec(dllexport) FuncItem *getFuncsArray(int *nbF) { *nbF = 0; return NULL; }
extern "C" __declspec(dllexport) void beNotified(SCNotification *) {}
extern "C" __declspec(dllexport) LRESULT messageProc(UINT, WPARAM, LPARAM) { return TRUE; }
extern "C" __declspec(dllexport) BOOL isUnicode() { return TRUE; }
```

1. Bou die DLL (Visual Studio/MinGW).
2. Skep die inprop-subgids onder `plugins` en plaas die DLL daarin.
3. Herbegin Notepad++; die DLL word outomaties gelaai, wat `DllMain` en daaropvolgende terugroepe uitvoer.

## <span class="translation-source-anchor" id="low-noise-trigger-pattern-via-benotified"></span>Lae-geraas-snellerpatroon via `beNotified`
Vir OPSEC behoort baie loonvragte **nie** vanuit `DllMain` afgevuur te word nie. ’n Minder opvallende patroon is om die inprop skoon te laat laai en dan eers uit te voer ná ’n realistiese redigeerdergebeurtenis, soos **opstart voltooi**, **bufferaktivering** of die **eerste getikte karakter**.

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

Dit stem beter ooreen met openbare aanstootlike navorsing as ’n opvallende `DllMain`-sein: die DLL word steeds tydens opstart outomaties gelaai, maar die kwaadwillige handeling word uitgestel totdat dit lyk asof Notepad++ werklik gebruik word.

## <span class="translation-source-anchor" id="using-the-plugin-config-directory-as-secondary-storage"></span>Gebruik die inprop-konfigurasiegids as sekondêre berging
Notepad++ stel `NPPM_GETPLUGINSCONFIGDIR` beskikbaar, wat die **huidige gebruiker se inprop-konfigurasiegids** teruggee.<sup>[[3]](#references)</sup> ’n Kwaadwillige inprop kan dit gebruik om die DLL op skyf minimaal te hou terwyl geïnkripteerde konfigurasie gestoor word, gefaseerde loonvragte of taaklêers in ’n pad wat by die normale inpropstatus inskakel.

```c
wchar_t cfg[MAX_PATH] = {0};
SendMessage(nppData._nppHandle, NPPM_GETPLUGINSCONFIGDIR, MAX_PATH, (LPARAM)cfg);
// Example result: %AppData%\Notepad++\plugins\config
```

Operasioneel is dit nuttig wanneer jy die volgende wil hê:
- ’n piepklein outomaties gelaaide aanvangs-DLL;
- taaktoewysing per gebruiker sonder om weer aan die hoof-inpropbinêre lêer te raak;
- om die **outomatiese laai-sneller** van die swaarder tweede fase te skei.

## <span class="translation-source-anchor" id="reflective-loader-plugin-pattern"></span>Patroon vir ’n reflektiewe laaier-inprop
’n Gewapende inprop kan Notepad++ in ’n **reflektiewe DLL-laaier** omskep:<sup>[[1]](#references)</sup>
- Bied ’n minimale gebruikerskoppelvlak-/kieslysinskrywing aan (bv. "LoadDLL").
- Aanvaar ’n **lêerpad** of **URL** om ’n loonvrag-DLL te gaan haal.
- Kaart die DLL reflektief in die huidige proses in en roep ’n uitgevoerde toegangspunt aan (bv. ’n laaierfunksie binne die gehaalde DLL).
- Voordeel: hergebruik ’n GUI-proses wat onskuldig lyk in plaas daarvan om ’n nuwe laaier te begin; die loonvrag erf die integriteitsvlak van `notepad++.exe` (insluitend verhoogde kontekste).
- Kompromieë: om ’n **ongetekende inprop-DLL** na skyf te skryf, is opvallend; ’n praktiese variasie is om die outomaties gelaaide inprop slegs as ’n stub te gebruik en die werklike inplanting elders geënkripteer/gefaseer te hou.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Notas oor opsporing en verharding
- Blokkeer of monitor **skrywery na Notepad++-inpropgidse** (insluitend draagbare kopieë in gebruikersprofiele); aktiveer beheerde vouertoegang of laat toepassings toe via ’n toestemmingslys.
- Waarsku oor **nuwe ongetekende DLL’s** onder `plugins`, veranderinge aan draagbare Notepad++-bome, en ongewone **kindprosesse/netwerkaktiwiteit** van `notepad++.exe`.
- Stel ’n basislyn van wettige inproppe op en ondersoek enige nuwe DLL wat die normale Notepad++-inprop-koppelvlak uitvoer, maar ook skulpe, PowerShell of netwerkbakenboodskappe begin.
- Dwing inpropinstallasie slegs via **Plugins Admin** af, en beperk die uitvoering van draagbare kopieë vanaf onvertroude paaie.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [TrustedSec - Notepad++-inproppe: Inprop en loonvrag](https://trustedsec.com/blog/notepad-plugins-plug-and-payload)
- [2] [Notepad++-gebruikershandleiding - Inproppe](https://npp-user-manual.org/docs/plugins/)
- [3] [Notepad++-gebruikershandleiding - Inpropkommunikasie](https://npp-user-manual.org/docs/plugin-communication/)

{{#include ../../banners/hacktricks-training.md}}
