# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Zana za Uhandisi wa Kinyume na Mbinu za Msingi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Zana za Uhandisi wa Kinyume Zinazotegemea ImGui

Programu:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Uendeshaji otomatiki wa WinDbg katika hali ya mtumiaji

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Uchambuzi wa macro za nyaraka za Office

Kwa nyaraka za Office zinazotia shaka, kagua [msimbo usio na maana wa macro za VBA na vidhibiti vya UserForm vilivyofichwa](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Mtiririko wa udhibiti wa Windows unaoendeshwa na exceptions

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Utatuzi wa hitilafu wa kernel ya Windows

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Decompiler ya Wasm / compiler ya Wat

Mtandaoni:

- Tumia [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) **kutenganua msimbo uliokompiliwa** kutoka wasm (binary) hadi wat (maandishi yanayosomeka)
- Tumia [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) **kukompili** kutoka wat hadi wasm
- Unaweza pia kujaribu [web-wasmdec](https://wwwg.github.io/web-wasmdec/) kwa utenganuzaji wa msimbo uliokompiliwa.

Programu:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Bytecode iliyohifadhiwa kwenye cache ya Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Payloads zilizowekewa uhalisia pepe na VM maalum

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>Decompiler ya .NET

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek ni decompiler ambayo **hutenganua msimbo uliokompiliwa na kuchunguza miundo mingi**, ikiwemo **maktaba** (.dll), **faili ya metadata ya Windows** za aina ya .winmd, na **faili zinazotekelezeka** (.exe). Baada ya kutenganuliwa, assembly inaweza kuhifadhiwa kama mradi wa Visual Studio (.csproj).

Faida hapa ni kwamba, ikiwa msimbo chanzo uliopotea unahitaji kurejeshwa kutoka kwenye assembly ya zamani, hatua hii inaweza kuokoa muda. Zaidi ya hayo, dotPeek hurahisisha usogezaji katika msimbo uliotenganuliwa, jambo linaloifanya iwe mojawapo ya zana bora kwa **uchambuzi wa algoriti za Xamarin.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Ikiwa na muundo mpana wa add-in na API inayopanua zana ili ikidhi mahitaji yako mahususi, .NET Reflector huokoa muda na kurahisisha uendelezaji. Hebu tuangalie huduma nyingi za uhandisi wa kinyume zinazotolewa na zana hii:

- Hutoa ufahamu wa jinsi data inavyopita katika maktaba au kijenzi
- Hutoa ufahamu wa utekelezaji na matumizi ya lugha na frameworks za .NET
- Hupata utendaji ambao haujaandikwa kwenye nyaraka na ambao haujawekwa wazi ili kupata manufaa zaidi kutoka kwa API na teknolojia zinazotumiwa.
- Hupata utegemezi na assemblies mbalimbali
- Hutambua mahali hasa pa hitilafu katika msimbo wako, vijenzi vya wahusika wengine, na maktaba.
- Huwezesha utatuzi wa hitilafu hadi kwenye msimbo chanzo wa msimbo wote wa .NET unaoufanyia kazi.

### [ILSpy](https://github.com/icsharpcode/ILSpy) & [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Plugin ya ILSpy ya Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): Unaweza kuitumia kwenye OS yoyote (unaweza kuisakinisha moja kwa moja kutoka VSCode, bila kuhitaji kupakua git. Bofya **Extensions** kisha **tafuta ILSpy**).\
Ikiwa unahitaji **kutenganua msimbo uliokompiliwa**, **kuurekebisha** na **kuukompili upya**, unaweza kutumia [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) au tawi lake linaloendelezwa kikamilifu, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Bofya Kulia -> Rekebisha Method** ili kubadilisha kitu ndani ya function).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Ukaguzi wa msimbo unaosimamiwa bila kuutekeleza kwa kutumia REA

**REA** inaweza kukagua metadata ya PE/CLI na CIL bila kupakia assembly. Anza kwa kubaini utambulisho wa artifact, kisha kagua members na mipaka ya native iliyotangazwa; hii ni muhimu unapopitia calls zinazotia shaka kabla ya kutumia decompiler au kuendesha programu.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Kwa kulinganisha tofauti kati ya matoleo, `compare_managed_members` hutumia utambulisho wa CIL/signature ghafi na alama za utambuzi za maagizo yaliyotafsiriwa badala ya kuchukulia metadata tokens kuwa thabiti katika build tofauti. Tamko la P/Invoke si uthibitisho kwamba native code iliendeshwa; `verify_managed_native_boundaries` inahitaji Evidence inayolingana ya native export au function ili kukagua mpaka huo. Hifadhi digest ya artifact, MVID na mappings ambazo hazijatatuliwa pamoja na matokeo.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Uwekaji wa kumbukumbu wa DNSpy

Ili kufanya **DNSpy iandike taarifa fulani kwenye faili**, unaweza kutumia snippet hii:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Kutatua Hitilafu kwa DNSpy

Ili kutatua hitilafu za msimbo kwa kutumia DNSpy, unahitaji kufanya yafuatayo:

Kwanza, badilisha **sifa za Assembly** zinazohusiana na **utatuzi wa hitilafu**:

![Kumbukumbu za DNSpy - Kutatua Hitilafu kwa DNSpy: Kwanza, badilisha sifa za Assembly zinazohusiana na utatuzi wa hitilafu](<../../images/image (973).png>)

Kutoka:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

Kwa:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Na ubofye **Kusanya**:

![DNSpy Logging - DNSpy Debugging: Na ubofye Kusanya](<../../images/image (314) (1).png>)

Kisha hifadhi faili jipya kupitia _**Faili >> Hifadhi moduli...**_:

![DNSpy Logging - DNSpy Debugging: Kisha hifadhi faili jipya kupitia Faili Hifadhi moduli](<../../images/image (602).png>)

Hii ni muhimu kwa sababu usipofanya hivyo, wakati wa **utekelezaji** **uboreshaji** kadhaa utatumika kwenye code, na inawezekana kwamba unapofanya debugging **break-point haifikiwi kamwe** au baadhi ya **vigeu havipo**.

Kisha, ikiwa programu yako ya .NET **inaendeshwa** na **IIS**, unaweza **kuianzisha upya** kwa kutumia:

```
iisreset /noforce
```

Kisha, ili kuanza utatuzi wa hitilafu, unapaswa kufunga faili zote zilizofunguliwa na, ndani ya **kichupo cha Debug**, uchague **Attach to Process...**:

![DNSpy Logging - Utatuzi wa hitilafu kwa DNSpy: Kisha, ili kuanza utatuzi wa hitilafu, unapaswa kufunga faili zote zilizofunguliwa na, ndani ya kichupo cha Debug, uchague Attach to Process](<../../images/image (318).png>)

Kisha chagua **w3wp.exe** ili kuambatanisha kwenye **seva ya IIS** na ubofye **attach**:

![DNSpy Logging - Utatuzi wa hitilafu kwa DNSpy: Kisha chagua w3wp.exe ili kuambatanisha kwenye seva ya IIS na ubofye attach](<../../images/image (113).png>)

Kwa kuwa sasa tunafanya utatuzi wa hitilafu wa mchakato, ni wakati wa kuusimamisha na kupakia moduli zote. Kwanza bofya _Debug >> Break All_ kisha ubofye _**Debug >> Windows >> Modules**_:

![DNSpy Logging - Utatuzi wa hitilafu kwa DNSpy: Kwa kuwa sasa tunafanya utatuzi wa hitilafu wa mchakato, ni wakati wa kuusimamisha na kupakia moduli zote. Kwanza bofya Debug Break All kisha ubofye Debug Windows Modules](<../../images/image (132).png>)

![DNSpy Logging - Utatuzi wa hitilafu kwa DNSpy: Kwa kuwa sasa tunafanya utatuzi wa hitilafu wa mchakato, ni wakati wa kuusimamisha na kupakia moduli zote. Kwanza bofya Debug Break All kisha ubofye Debug Windows Modules](<../../images/image (834).png>)

Bofya moduli yoyote kwenye **Modules** na uchague **Open All Modules**:

![DNSpy Logging - Utatuzi wa hitilafu kwa DNSpy: Bofya moduli yoyote kwenye Modules na uchague Open All Modules](<../../images/image (922).png>)

Bofya moduli yoyote kwa kitufe cha kulia kwenye **Assembly Explorer** na ubofye **Sort Assemblies**:

![DNSpy Logging - Utatuzi wa hitilafu kwa DNSpy: Bofya moduli yoyote kwa kitufe cha kulia kwenye Assembly Explorer na ubofye Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Decompiler ya Java

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Utatuzi wa hitilafu wa DLL

### <span class="translation-source-anchor" id="using-ida"></span>Kwa kutumia IDA

- **Pakia rundll32** (toleo la biti 64 katika C:\Windows\System32\rundll32.exe na toleo la biti 32 katika C:\Windows\SysWOW64\rundll32.exe)
- Chagua debugger ya **Windbg**
- Chagua "**Suspend on library load/unload**"

![Utatuzi wa hitilafu wa DLL - Kwa kutumia IDA: Chagua " Suspend on library load/unload "](<../../images/image (868).png>)

- Sanidi **vigezo** vya utekelezaji kwa kuweka **njia ya faili ya DLL** na function unayotaka kuita:

![Utatuzi wa hitilafu wa DLL - Kwa kutumia IDA: Sanidi vigezo vya utekelezaji kwa kuweka njia ya faili ya DLL na function unayotaka kuita](<../../images/image (704).png>)

Kisha, unapoanza utatuzi wa hitilafu, **utekelezaji utasimamishwa kila DLL inapopakiwa**; hivyo, rundll32 inapopakia DLL yako, utekelezaji utasimamishwa.

Mbinu hii husimamisha utekelezaji kwenye matukio ya upakiaji wa moduli, lakini kufikia sehemu ya kuingilia ya DLL iliyopakiwa si kwa njia ya moja kwa moja kama ilivyo katika utaratibu wa x64dbg ulio hapa chini.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Kwa kutumia x64dbg/x32dbg

- **Pakia rundll32** (toleo la biti 64 katika C:\Windows\System32\rundll32.exe na toleo la biti 32 katika C:\Windows\SysWOW64\rundll32.exe)
- **Badilisha Command Line** ( _File --> Change Command Line_ ) na uweke njia ya faili ya dll na function unayotaka kuita, kwa mfano: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- Badilisha _Options --> Settings_ na uchague "**DLL Entry**".
- Kisha **anza utekelezaji**; debugger itasimama kwenye sehemu kuu ya kila dll, na wakati fulani **utasimama kwenye sehemu ya kuingilia ya dll yako**. Kutoka hapo, tafuta tu sehemu unazotaka kuweka breakpoint.

Kumbuka kwamba utekelezaji unaposimamishwa kwa sababu yoyote katika win64dbg, unaweza kuona **uko kwenye msimbo gani** kwa kutazama **sehemu ya juu ya dirisha la win64dbg**:

![Kwa kutumia IDA - Kwa kutumia x64dbg/x32dbg: Kumbuka kwamba utekelezaji unaposimamishwa kwa sababu yoyote katika win64dbg, unaweza kuona uko kwenye msimbo gani kwa kutazama sehemu ya juu ya dirisha la win64dbg](<../../images/image (842).png>)

Kiashiria hiki huthibitisha utekelezaji unaposimama ndani ya DLL unayotaka kufanyia utatuzi wa hitilafu.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>Programu zenye GUI / Michezo ya video

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) ni programu muhimu ya kutafuta mahali ambapo thamani muhimu zimehifadhiwa ndani ya kumbukumbu ya mchezo unaoendeshwa na kuzibadilisha. Maelezo zaidi katika:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) ni zana ya kiolesura cha mbele/uchanganuzi wa nyuma kwa GNU Project Debugger (GDB), inayolenga michezo. Hata hivyo, inaweza kutumika kwa kazi yoyote inayohusiana na uchanganuzi wa nyuma

[**Decompiler Explorer**](https://dogbolt.org/) ni kiolesura cha mbele cha wavuti kwa decompiler kadhaa. Huduma hii ya wavuti hukuwezesha kulinganisha matokeo ya decompiler tofauti kwenye faili ndogo zinazotekelezeka.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Usimbuaji fiche wa Godot PCK na urejeshaji wa mradi

Kwa mchezo wa Godot uliosambazwa, tafuta PCK yake katika faili ya `.pck` inayojitegemea, kifurushi kilichoongezwa mwishoni mwa faili inayotekelezeka au kilichopachikwa ndani yake, au saraka ya `assets` ya APK. [gore](https://github.com/figurophobia/gore) inaweza kukagua na kutoa yaliyomo kwenye kifurushi, ilhali uundaji upya kamili wa script na rasilimali unahitaji GDRE Tools (`gore setup` huisakinisha, au tumia `--gdre`). Zana hii inasaidia miundo ya PCK ya Godot 4.x ya v2–v4 kwa utaratibu huu; inaweza kutambua vichwa vya v1 lakini inahitaji key iliyotolewa kwa v1.<sup>[[25]](#references)</sup>

Urejeshaji wa key kiotomatiki unahitaji jedwali la faili lililosimbwa kwa njia fiche; ikiwa ni maudhui ya faili pekee yaliyosimbwa kwa njia fiche, badala yake toa key unayoijua. Kushindwa kurejesha key hakuthibitishi kwamba kifurushi hakijasimbwa kwa njia fiche.<sup>[[28]](#references)</sup>

Utafutaji wa key **si** shambulio dhidi ya nafasi nzima ya key za AES-256. Jedwali la faili lililosimbwa kwa njia fiche hufichua MD5 ya maudhui yake ambayo hayajasimbwa kwa njia fiche, urefu wa maudhui hayo, IV na ciphertext ya AES-256-CFB.<sup>[[27]](#references)</sup> `gore` hujaribu sehemu za baiti 32 za faili inayotekelezeka ya mchezo au faili zilizo karibu nayo kama key zinazowezekana. Huchuja key zinazowezekana kwa kutumia urefu na kiambishi awali vinavyowezekana vya njia ya faili iliyofumbuliwa, kisha huthibitisha matokeo yaliyopatikana kwa kuchanganua faili za binary kwa kufumbua jedwali lote na kukagua MD5 yake.<sup>[[26]](#references)[[28]](#references)</sup> Hutafuta kwanza katika sehemu za data zilizoanzishwa za PE/ELF na, isipofanikiwa, huchanganua faili nzima; `--scan` huongeza faili nyingine zinazoweza kuwa na key.<sup>[[28]](#references)</sup>

Ikiwa hakuna key iliyopachikwa inayopatikana, orodha ndogo ya nywila iliyojumuishwa ndani ya zana hujaribiwa; `--wordlist` hutoa nywila nyingine zinazowezekana. Kila nywila hujaribiwa katika umbo la key linalotokana na nywila linalotumiwa na engine, kama thamani halisi iliyoongezewa sufuri hadi urefu unaohitajika, au kama key ya herufi 64 za heksadesimali. Tofauti na matokeo ya uchanganuzi wa faili za binary, matokeo ya wordlist hupita tu kichujio cha muundo wa njia ya faili katika utekelezaji huu. Yathibitishe kwa kufungua kifurushi na kuhakiki rasilimali zilizotolewa.<sup>[[26]](#references)[[28]](#references)</sup>

Ukiwa na faili ya mchezo inayopatikana kwenye mfumo wako, chagua hatua inayohitajika kwa uchanganuzi. `recover` huanzisha GDRE ili kuunda upya mradi unaoweza kufunguliwa, ilhali `extract` hufungua kifurushi na kutoa tu faili ghafi. `key` huchapisha key inayowezekana kwa matumizi na zana nyingine.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Uchunguzi wa programu asilia unaotegemea ushahidi kwa kutumia REA

**REA** huwezesha uchanganuzi wa Hopper, Ghidra na IDA kupitia CLI na MCP. Inahitaji Node.js 22.x (angalau 22.19), 24.x (angalau 24.11), au 26+, pamoja na npm. Sanidi kwanza mtoa huduma wa native aliyepo; kagua `rea providers --json` na uchague mtoa huduma waziwazi ikiwa zaidi ya mmoja anaweza kuchanganua lengwa. Tumia jina la function au anwani iliyobainika kwenye orodha ya vipengele badala ya `0x1000` iliyo hapa chini.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Anza na mfuatano wa herufi wa kipengele au alama, fuatilia marejeo na vitendaji vinavyoita, kisha kagua taarifa za kina za kitendaji ulichochagua na pseudocode yake kwa kutumia `rea decompile`. REA hufungamanisha kipindi na mtoa huduma aliyechaguliwa badala ya kumbadilisha kimyakimya baada ya hitilafu. Kwa hoja zinazoweza kurudiwa, `--snapshot PATH` hutumia tena tu byte za artifact, mtoa huduma, mipangilio, operesheni na vigezo vinavyolingana; snapshot ni cache ya ndani, si database ya mtoa huduma iliyohifadhiwa. Hifadhi Evidence iliyorejeshwa na mambo yaliyobainishwa wazi kuwa hayajulikani badala ya kuchukulia njia zilizokisiwa au maandishi ya decompiler kuwa msimbo chanzo asilia.<sup>[[16]](#references)[[18]](#references)</sup>

Kwa sehemu za kuingilia za JavaScript/Electron zinazoelekea kwenye add-on za native, angalia [Programu za Desktop za Electron](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Uchambuzi wa IDA na Ghidra kwa script kupitia daraja la ndani la TCP

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) huendeshwa ndani ya database ya IDA au programu ya Ghidra CodeBrowser ambayo **tayari imefunguliwa** na huruhusu script tofauti kuuliza na kurekebisha database hiyo ya uchambuzi. Endesha `ID_Server.py` kutoka Python CLI ya IDA (`import ID_Server`) au `Ghidra_Server.py` kutoka Script Manager ya Ghidra. IDA hufungamanisha na `127.0.0.1` kuanzia port `5073` na hutafuta kwenye port za juu zaidi. Script ya sasa ya Ghidra huanza kwenye port `5093` na hujaribu port kumi hadi `5102`; soketi yake ya Java hufungamanisha na anwani ya wildcard, si loopback pekee. Kagua port iliyochapishwa na instance kabla ya kuunganisha. Tofauti na analyzer isiyo na GUI, daraja hili hufanya kazi kwenye programu iliyofunguliwa kwa sasa katika instance hiyo ya GUI.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Tuma **amri moja inayomalizika kwa mstari mpya kwa kila muunganisho** na usome jibu linalomalizika kwa mstari mpya. Matokeo kwa kawaida huwa JSON. Kwa mfano, baada ya kupata API iliyoingizwa ambayo inahusiana na njia ya ingizo, `IMPORTXREF` hupata sehemu zinazoita API hiyo; kisha `DECOMP_XREF` hufanya decompilation kwa pamoja kwa vitendaji vinavyoita anwani iliyochaguliwa. `FUNC` hukagua kitendaji, ilhali `PCODE` hurejesha uwakilishi wa kati wa decompiler. Tumia anwani kutoka database inayotumika, si anwani iliyonakiliwa kutoka binary ambayo anwani zake za msingi zimebadilishwa kwa namna tofauti. Mfano ulio hapa chini unatumia port chaguomsingi ya IDA; kwa Ghidra, tumia port iliyochapishwa na script yake.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Chaneli hiyo hiyo inaweza **kubadilisha hifadhidata ya uchanganuzi**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC`, na `PATCH` hubadilisha majina, aina, ufafanuzi wa miundo, mipaka ya vitendaji, au baiti zilizohifadhiwa. `PATCH` ni uhariri wa hifadhidata, **si** ushahidi wa kiraka kwenye mchakato unaoendeshwa. Hakuna kati ya listener hizo mbili inayoeleza utaratibu wa uthibitishaji. IDA inapatikana kupitia loopback pekee, lakini Ghidra inaweza kufikiwa kupitia miingiliano ya mtandao; dhibiti ufikiaji wa listener ya Ghidra unapoitumia. `QUIT` husimamisha listener yoyote kati ya hizo mbili, na IDA pia hutoa `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## ARM & MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Shellcode

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Kutatua hitilafu za shellcode kwa kutumia blobrunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) hutenga nafasi kwa ajili ya **shellcode**, huonyesha **anwani yake ya kumbukumbu**, na husitisha utekelezaji kwa muda.\
Unganisha debugger kama IDA au x64dbg, weka breakpoint kwenye anwani iliyoonyeshwa, kisha endeleza utekelezaji ili kutatua hitilafu za shellcode.

Ukurasa wa matoleo wa GitHub una faili za zip zenye matoleo yaliyokusanywa: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Unaweza kupata toleo la Blobrunner lililobadilishwa kidogo kwenye kiungo kifuatacho. Ili kulikusanya, **unda tu mradi wa C/C++ katika Visual Studio Code, nakili na ubandike msimbo, kisha ujenge mradi**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Kutatua hitilafu za shellcode kwa kutumia jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) inafanana na BlobRunner. Hutenga nafasi kwa ajili ya shellcode na kuingia kwenye kitanzi kisicho na mwisho. Unganisha debugger, endeleza utekelezaji kwa **sekunde 2–5**, sitisha ukiwa ndani ya kitanzi hicho, kisha pitia hatua kwa hatua hadi kwenye mwito unaofuata unaohamisha utekelezaji kwenda kwenye shellcode iliyotengewa nafasi.

![Debugger imesitishwa kwenye kitanzi kisicho na mwisho cha jmp2it kabla tu ya mwito wa kwenda kwenye shellcode iliyotengewa nafasi](<../../images/image (509).png>)

Unaweza kupakua toleo lililokusanywa la [jmp2it kwenye ukurasa wa matoleo](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Kutatua hitilafu za shellcode kwa kutumia Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) ni kiolesura cha picha cha radare. Kwa kutumia Cutter, unaweza kuiga utekelezaji wa shellcode na kuichunguza wakati wa utekelezaji.

Kumbuka kwamba Cutter hukuruhusu kuchagua "Open File" na "Open Shellcode". Kwa upande wangu, nilipoifungua shellcode kama faili, ilifanyiwa decompilation kwa usahihi, lakini nilipoifungua kama shellcode, haikuwa hivyo:

![Cutter ikionyesha matokeo tofauti ya uchanganuzi wakati baiti zilezile zinafunguliwa kama faili au kama shellcode](<../../images/image (562).png>)

Ili kuanza uigaji wa utekelezaji mahali unapotaka, weka bp hapo na inaonekana Cutter itaanza uigaji kiotomatiki kutoka hapo:

![Kuweka breakpoint kwenye sehemu inayotakiwa ya kuingilia shellcode kabla ya kuanza uigaji wa utekelezaji katika Cutter](<../../images/image (589).png>)

![Kiigaji cha Cutter kimesitishwa kwenye breakpoint iliyochaguliwa ya shellcode](<../../images/image (387).png>)

Kwa mfano, unaweza kuona stack ndani ya hex dump:

![Kuangalia stack ya shellcode inayoigizwa katika hex dump ya Cutter](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Kuondoa ufichaji wa shellcode na kupata vitendaji vinavyotekelezwa

Unapaswa kujaribu [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Itakuambia mambo kama **vitendaji vipi** vinavyotumiwa na shellcode na kama shellcode **inajisimbua** yenyewe kwenye kumbukumbu.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg pia ina kizindua cha kielelezo ambacho unaweza kuchagua chaguo unazotaka na kutekeleza shellcode.

![Kizindua cha kielelezo cha scDbg cha kuchagua chaguo za kuiga na kufuatilia shellcode](<../../images/image (258).png>)

Chaguo la **Create Dump** litahifadhi dump ya shellcode ya mwisho ikiwa shellcode imebadilishwa kwa njia yoyote ndani ya kumbukumbu wakati wa utekelezaji (hii ni muhimu kwa kupata shellcode iliyosimbuliwa). Chaguo la **start offset** linaweza kuwa muhimu kwa kuanza shellcode katika nafasi maalumu. Chaguo la **Debug Shell** ni muhimu kwa kutatua hitilafu za shellcode kwa kutumia terminali ya scDbg (hata hivyo, ninaona chaguo lolote lililoelezwa hapo awali kuwa bora zaidi kwa kazi hii, kwa kuwa utaweza kutumia Ida au x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Kufanya disassembly kwa kutumia CyberChef

Pakia faili yako ya shellcode kama ingizo na utumie mfuatano ufuatao wa hatua ili kuifanyia disassembly: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Kuondoa ufichaji wa MBA

Ufichaji wa **Mixed Boolean-Arithmetic (MBA)** huficha semi rahisi kama `x + y` nyuma ya fomula zinazochanganya opereta za aritmetiki (`+`, `-`, `*`) na opereta za kiwango cha biti (`&`, `|`, `^`, `~`, uhamishaji wa biti). Jambo muhimu ni kwamba usawa huu kwa kawaida huwa sahihi tu chini ya **aritmetiki ya moduli yenye upana usiobadilika**, hivyo ubebaji na kuzidi kwa thamani vina umuhimu:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Ukirahisisha aina hii ya usemi kwa kutumia zana za kawaida za aljebra, unaweza kupata matokeo yasiyo sahihi kwa urahisi kwa sababu semantiki za upana wa biti zimepuuzwa.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Mtiririko wa kazi wa vitendo

1. **Hifadhi upana wa awali wa biti** kutoka kwenye msimbo ulioinuliwa/IR/matokeo ya decompiler (biti `8/16/32/64`).
2. **Ainisha usemi** kabla ya kujaribu kuurahisisha:
   - **Linear**: jumla zenye uzani za vipengele vya operesheni za biti
   - **Semilinear**: linear pamoja na mask za thamani zisizobadilika kama `x & 0xFF`
   - **Polynomial**: kuna kuzidisha
   - **Mixed**: kuzidisha na mantiki ya biti vimechanganywa, mara nyingi kukiwa na sehemu za usemi zinazojirudia
3. **Thibitisha kila pendekezo la kuandika upya** kwa majaribio ya nasibu au uthibitisho wa SMT. Ikiwa usawa hauwezi kuthibitishwa, hifadhi usemi wa awali badala ya kubahatisha.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Pita mtiririko wa udhibiti uliosawazishwa kwa kufuatilia sehemu ndogo ya utekelezaji

Mara nyingi si lazima kurejesha grafu nzima ya mtiririko wa udhibiti. Unapokabiliwa na usawazishaji wa mtiririko wa udhibiti, masharti fiche, dispatchers kubwa, au msimbo wenye MBA nyingi, fuata marejeleo kutoka kwenye blok za data zilizosimbwa kwa njia fiche na bafa za matokeo hadi kwenye utaratibu mdogo zaidi unaozibadilisha. Kisha zalisha upya sehemu hiyo tu ya mtiririko wa data, au itekeleze kwa kujitegemea; dispatcher si sehemu ya suluhisho linalohitajika ikiwa hali husika inaweza kuanzishwa moja kwa moja.<sup>[[7]](#references)</sup>

Mtiririko wa kazi wa vitendo ni huu:<sup>[[7]](#references)</sup>

1. Orodhesha sehemu za kutekelezeka na za data, relocations, na marejeleo mtambuka. Toa majedwali yanayowezekana kutoka `.rodata` huku ukihifadhi mpangilio wa baiti na upana wa kila kipengele.
2. Tambua utaratibu wa mwisho unaoandika maandishi yasiyosimbwa kwa njia fiche au bafa ya matokeo. Rekodi ingizo zake, majedwali inayorejelea, miito iliyoingizwa, na hali ya kimataifa inayohitajika.
3. Hamisha operesheni hizo pekee kwenye modeli ya Python yenye upana maalumu wa biti. Ikiwa sehemu hiyo bado inategemea hali nyingi mno, endesha utaratibu huo chini ya Unicorn, QEMU, au debugger na uweke hooks kwenye imports zisizohusika badala ya kuiga programu nzima.
4. Hakikisha kwamba extractor inapata matokeo yake kutoka kwenye faili ya binary iliyotolewa: ondoa njia mbadala za kimya kimya, ikague ili kutafuta majibu yaliyopachikwa, na uiendeshe dhidi ya matoleo ambayo haijawahi kuona yenye strings, funguo, identifiers, mipangilio, na mbegu za obfuscation zilizobadilishwa.

Amri muhimu kwa uchunguzi wa kwanza ni hizi:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Tambua misemo ya MBA ambayo ni konstanti zilizofichwa

Usemi wa baiti unaoonekana kutegemea ingizo unaweza kuondoa kabisa athari ya ingizo hilo. Baada ya kutoa majedwali yake, tathmini usemi huo kwa thamani zote zinazowezekana za biti 8; seti ya matokeo yenye thamani moja tu inathibitisha kuwa baiti hiyo ni konstanti bila kurejesha mashine ya hali inayoizunguka.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Hifadhi mask ya mwisho kwa sababu operesheni ya awali ya kuongeza ina wraparound ya upana wa baiti. Kwa domain yenye upana mkubwa zaidi, uliza SMT solver kama `f(x1) != f(x2)` inaweza kutimizwa kwa ingizo mbili za kisimbuli zenye upana sawa: `unsat` inathibitisha kuwa matokeo hayabadiliki, ilhali `sat` hutoa mfano unaokanusha hilo na kumaanisha kuwa ingizo haliwezi kuondolewa.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Tambua decoding inayotegemea mazingira

Ukaguzi wa kuzuia uchanganuzi si lazima ufanye branch au kusababisha programu kuanguka. Decoder inaweza kuchanganya matokeo ya sensor kwenye biti ya ufunguo, thamani isiyobadilika ya opaque predicate, au hali ya flattened dispatcher, kisha kuendelea kama kawaida na kutoa plaintext inayoonekana kuwa sahihi lakini si ya kweli kwenye emulator. Kwa hiyo, kurekebisha branch zinazoonekana za kushindwa pekee hakutoshi; fuatilia utegemezi wa data kutoka kwa uchunguzi wa mazingira hadi kwenye hali ya decoder, linganisha sehemu hiyo hiyo kwenye kifaa halisi na emulator, na jaribu jinsi kulazimisha kila matokeo ya sensor kunavyobadilisha buffer ya mwisho.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) ni zana ya vitendo ya kurahisisha MBA kwa uchanganuzi wa malware na reverse engineering ya faili za binary zilizolindwa. Huainisha usemi na kuuelekeza kwenye michakato maalumu badala ya kutumia hatua moja ya jumla ya kuandika upya kwa kila kitu.<sup>[[2]](#references)</sup>

Matumizi ya haraka:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Matumizi yanayofaa:

- **MBA ya linear**: CoBRA hutathmini usemi kwa kutumia ingizo za Boolean, hutengeneza saini, na huendesha kwa ushindani mbinu kadhaa za kurejesha, kama vile kulinganisha ruwaza, ubadilishaji wa ANF, na ukadiriaji wa coefficients.
- **MBA ya semilinear**: vipengele vyenye masks za thamani thabiti hujengwa upya kwa kugawa biti katika sehemu ili maeneo yaliyofunikwa yaendelee kuwa sahihi.
- **MBA ya polynomial/mchanganyiko**: bidhaa hutenganishwa katika viini, na semi ndogo zinazojirudia zinaweza kuhamishwa kwenye vigeu vya muda kabla ya kurahisisha uhusiano wa nje.

Mfano wa utambulisho mchanganyiko ambao mara nyingi inafaa kujaribu kuurejesha:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Hii inaweza kufupishwa kuwa:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Madokezo ya uhandisi wa kinyume

- Pendelea kuendesha CoBRA kwenye **semi za IR zilizoinuliwa** au matokeo ya decompiler baada ya kutenga hesabu husika hasa.
- Tumia `--bitwidth` kwa uwazi wakati semi imetokana na hesabu iliyotumia mask au rejista zenye upana mdogo.
- Ikiwa unahitaji hatua imara zaidi ya uthibitisho, angalia madokezo ya Z3 ya hapa:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA pia inapatikana kama **programu-jalizi ya LLVM pass** (`libCobraPass.so`), ambayo ni muhimu unapotaka kusawazisha LLVM IR yenye MBA nyingi kabla ya hatua za uchanganuzi zinazofuata.
- Sehemu za semi zilizobaki zinazochanganya aina tofauti za hesabu na kutegemea carry, ambazo hazitumiki, zichukuliwe kama ishara ya kubakiza semi ya awali na kuchambua njia ya carry mwenyewe.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Kurejesha mtiririko wa udhibiti uliosawazishwa kwa kutumia hali ya XOR

Mbinu ya kusawazisha mtiririko wa udhibiti ya mtindo wa OLLVM inaweza kuhifadhi hali ya sasa ya basic block katika rejista mbili za biti 64 na kuijenga upya kwa XOR kwenye dispatcher. Kila block ya awali huandika jozi inayowakilisha hali yake inayofuata na kuruka kurudi kwenye dispatcher. Block yenye sharti inaweza kutumia `CMOVcc` kubadilisha nusu moja ya jozi kulingana na alama za CPU, kwa hivyo kufuata maagizo ya branch yanayoonekana pekee hukosa block mbili zinazoweza kufuata. Tofauti na dispatcher inayotumia kuruka kwa njia isiyo ya moja kwa moja, muundo huu unaweza kutumia njia za kurudi za moja kwa moja kote.<sup>[[19]](#references)[[20]](#references)</sup>

Ili kurejesha grafu, tambua mti wa ulinganishaji wa dispatcher na rejista mbili za hali, husisha kila hali ya XOR inayolinganishwa na block inayolengwa, kisha fuatilia maandiko yanayofikia jozi ya rejista katika kila block ya awali. Kwa maandiko yenye sharti, jumuisha agizo linaloweka alama na matokeo yote mawili ya `CMOVcc`. Andika upya njia ya kutoka ya kila block kuelekea dispatcher ili ielekee kwa block inayofuata ya moja kwa moja iliyobainishwa au branch yenye sharti; hapo dispatcher haiwezi tena kufikiwa bila kurekebisha faili ya binary. Hii ni mbinu ya CFG nzima; ikiwa decoder moja tu ndiyo muhimu, [utaratibu wa sehemu finyu ya utekelezaji](#bypass-flattened-control-flow-with-a-narrow-execution-slice) ulio hapo juu unaweza kuwa wa haraka zaidi.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) huendesha uchanganuzi wa muundo huu kiotomatiki katika Binary Ninja. Nakili `plugins/DispatchThis` kwenye saraka ya programu-jalizi za mtumiaji ya Binary Ninja, kisha iwashe upya. Kwenye function iliyoathiriwa, fungua **Mipangilio ya Function** na uchague `OLLVM_XOR_64`; ikiwa uchanganuzi hauanzi, tumia **Uchanganuzi → Changanua Upya Function Zote**. Modi hii huandika upya miunganisho ya mtiririko wa udhibiti ya MLIL, si baiti za faili, na haihitaji Z3 wala kitatuzi cha kuruka kwa njia isiyo ya moja kwa moja. Imejaribiwa kwenye Binary Ninja 5.3.9757+; haiondoi maandiko ya hali ya kila block ambayo hayatumiki tena, kwa hivyo usiyachukulie kimakosa kuwa miishio inayotumika bado.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Zana hii ya kuficha msimbo hubadilisha operesheni za programu kuwa mfuatano wa maagizo yanayotegemea `mov` na hutumia ushughulikiaji wa signal/exception kubadilisha mtiririko wa udhibiti. Kwa maelezo zaidi:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Kwa faili za binary zinazotumika, [demovfuscator](https://github.com/kirschju/demovfuscator) inaweza kuondoa ufichaji huo. Ina mahitaji kadhaa ya ziada.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

Na [sakinisha keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Ikiwa unashiriki katika **CTF, mbinu hii mbadala ya kupata flag** inaweza kuwa na manufaa sana: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Ili kupata **sehemu ya kuingilia**, tafuta functions kwa `::main` kama inavyoonyeshwa hapa:

![Kupata sehemu ya kuingilia ya Rust katika Ghidra kwa kutafuta main yenye koloni mbili katika majina ya functions](<../../images/image (1080).png>)

Katika hali hii, binary iliitwa authenticator, kwa hiyo ni wazi kabisa kwamba hii ndiyo main function inayovutia.\
Ukiwa na **majina** ya **functions** zinazoitwa, zitafute kwenye **Intaneti** ili ujifunze kuhusu **inputs** na **outputs** zake.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Kurejesha strings za Rust kutoka firmware ya ELF

Katika binaries za **Rust ELF**, strings nyingi tuli hazirejelewi kama pointers zilizomaliziwa kwa NUL kwa mtindo wa C. Mpangilio wa kawaida wa `rustc` ni **jozi ya pointer na urefu** ndani ya **`.data.rel.ro`** inayoelekeza kwenye mkusanyiko halisi wa strings uliohifadhiwa katika **`.rodata`**:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Hii inamaanisha kuwa `strings` au uchanganuzi wa chaguo-msingi wa Ghidra unaweza kuunganisha tungo zilizo karibu au kukosa kabisa marejeo mtambuka.<sup>[[3]](#references)</sup>

Mtiririko wa haraka wa kazi:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Pata anwani pepe na ukubwa wa **`.rodata`**.
2. Pitia **`.data.rel.ro`** neno moja baada ya jingine.
3. Chukulia thamani yoyote iliyo ndani ya masafa ya anwani za `.rodata` kuwa kiashiria kinachoweza kuelekeza kwenye mfuatano wa herufi.
4. Chukulia neno linalofuata kuwa urefu unaowezekana.
5. Tumia vichujio vya kubaini thamani zinazokubalika (kwa mfano, bakiza urefu wa kati ya baiti **4** na **100**).
6. Soma baiti `length` hasa kutoka `.rodata` badala ya kuchanganua hadi `0x00`.

Mantiki ya msingi ya kutoa data:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Hili linafaa hasa katika reverse engineering ya firmware kwa sababu string za Rust zilizorejeshwa mara nyingi hufichua **njia za HTTP, majina ya RPC, ujumbe wa logi, assertions, majina ya faili, funguo za usanidi, vishughulikiaji vya amri, na mantiki inayohusiana na uthibitishaji**.

Ikiwa Ghidra haioni string hizo, endesha script au plugin maalumu inayotumia heuristic hiyo hiyo na kuunda data ya string kwenye offset za `.rodata` zinazorejelewa. Zana zilizochapishwa za `rust-strings` na `RustStrings.py` kutoka Pen Test Partners ni marejeo mazuri ya kurekebisha mbinu hii kwa **ukubwa tofauti wa word, endianness, na mipangilio ya sehemu**.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Kwa binary zilizotengenezwa kwa Delphi, unaweza kutumia [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Ikiwa unahitaji kufanya reverse engineering ya binary ya Delphi, ningependekeza utumie plugin ya IDA [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Bonyeza **Alt+F7** katika IDA ili kupakia plugin ya Python, kisha chagua faili ya plugin.

Plugin hii itaendesha binary na kubaini majina ya function kwa njia ya dynamic mwanzoni mwa debugging. Baada ya kuanza debugging, bonyeza tena kitufe cha Start (kile cha kijani au f9), na breakpoint itafikiwa mwanzoni mwa code halisi.

Ukibonyeza kitufe katika programu yenye kiolesura cha picha, debugger inaweza kusimama kwenye function inayoitwa na kitufe hicho.

## Golang

Kwa binary za kawaida za Go, [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) inaweza kurejesha miundo ya runtime na kuboresha majina ya function katika IDA. Pakia plugin yake ya Python kwa **Alt+F7**.

Ikiwa unahitaji kufanya reverse engineering ya binary ya Golang, ningependekeza utumie plugin ya IDA [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Bonyeza **Alt+F7** katika IDA ili kupakia plugin ya Python, kisha chagua faili ya plugin.

Hii itabaini majina ya function.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Rejesha metadata bila jedwali la alama

Faili tekelezi ya Go iliyoondolewa alama bado inahitaji metadata ya runtime ili kuhusisha anwani za program counter na function. [GoReSym](https://github.com/mandiant/GoReSym) hutafuta na kuchanganua miundo kama `pclntab` na `moduledata` kwa kutumia code inayotokana na runtime ya Go. Hii inaweza kurejesha mipaka ya function, majina, njia za faili za chanzo, aina na maelezo ya build bila kutegemea jedwali la kawaida la alama.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Obfuscator inaweza kuyaacha miundo hiyo katika hali inayoweza kutumika huku ikibadilisha majina yaliyorejeshwa. Kwa mfano, Garble hubadilisha identifiers na njia za packages kuwa hash na huondoa taarifa za build, module na debug.<sup>[[12]](#references)</sup> Token ya package iliyofichwa lazima ibaki ileile katika functions zote za package hiyo. Panga functions katika makundi kulingana na token inayojirudia, baini package moja kutokana na functions inazoziita, strings na APIs zake, kisha tumia lebo ya package hiyo kwa kundi zima.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Rejesha majina yaliyofichwa na Garble kwa kutumia GoResolver

[GoResolver](https://github.com/volexity/GoResolver) huunganisha uchimbaji wa runtime symbols na uundaji wa marejeleo safi pamoja na ulinganishaji wa control-flow graph (CFG). Tumia mfuatano huu:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Baini toleo la compiler.** Kwanza jaribu `BuildInfo` na strings za toleo zilizopachikwa. Ikiwa obfuscator imeziondoa, linganisha sehemu za Go runtime iliyojumuishwa na runtime za marejeleo za matoleo mbalimbali. Katika majaribio ya Volexity, takribani `2%` ya runtime ilitosha kutofautisha matoleo makuu ya Go. Chukulia hili kama mbinu ya kuboresha utendaji iliyothibitishwa kwa majaribio, si kiwango kinachotumika kila mahali.<sup>[[13]](#references)</sup>
2. **Unda marejeleo yanayolingana.** Tengeneza binaries safi kwa toleo la Go lililobainishwa, target architecture na libraries zinazowezekana. Kutumia toolchain inayolingana hupunguza tofauti za CFG zinazosababishwa na compiler.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Linganisha functions.** GoGrapher hulinganisha CFG za functions na kutoa alama zilizosanifishwa kutoka `0.0` hadi `1.0`. Ulinganishaji wake wa basic blocks hutegemea ulinganishaji wenye uzani wa instructions zinazofanana. Ulinganifu wenye uhakika wa juu huunganisha functions zilizopewa majina nasibu na utekelezaji safi. Ulinganifu wenye uhakika mdogo bado unaweza kutambulisha package au module.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Thibitisha na uingize.** Thibitisha majina yaliyopendekezwa kwa kuchunguza uhusiano wa calls, constants, strings na athari za utekelezaji, kisha ingiza ripoti ya JSON kwa kutumia plugin ya GoResolver ya IDA au Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Sakinisha toolchain na uendeshe extractor na graph matcher zilizounganishwa:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

Kizingiti chaguomsingi cha ulinganifu wenye umuhimu ni `0.9`. Chaguo za `--extract` na `--graph` zinaweza kutenga hatua yoyote kati ya hizo mbili, ilhali kwa chaguomsingi hatua zote mbili huendeshwa kwa sababu metadata ya runtime iliyorejeshwa na ushahidi wa CFG hukamilishana.<sup>[[10]](#references)</sup> Alama za CFG ni za makadirio: inlining, mipangilio ya build, tofauti za usanifu na za matoleo ya maktaba zinaweza kubadilisha umbo la graph, kwa hivyo acha functions ambazo hazijatatuliwa badala ya kuzilazimishia majina yenye kiwango kidogo cha uhakika.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Kurejesha jedwali la strings la Go

Binary za Go huweka bytes za strings kutoka kila package iliyounganishwa katika jedwali moja linaloendelea bila mapengo. Entries hazihitimishwi kwa NUL, na miundo ya runtime haionyeshi anwani ya mwanzo wala ukubwa wa jedwali. Hata hivyo, compiler hupanga entries kwanza kwa urefu na kisha kialfabeti katika mifumo mbalimbali ya uendeshaji na usanifu. Baada ya kupata entry moja, mchambuzi anaweza kufuatilia entries zilizo jirani na kutumia marejeleo mtambuka ya data kuhusisha strings na code.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) huendesha mchakato huu kiotomatiki katika IDA Pro na Ghidra. Ruhusu uchanganuzi wa kiotomatiki ukamilike kwanza kwa sababu plugin hutegemea marejeleo mtambuka ya sehemu ya data. String ya runtime inayotumia kama sehemu ya kuanzia kwa chaguomsingi ni `entersyscall`; baada ya hapo inaweza kuchanganua kuelekea upande wowote, kufafanua strings zilizorejeshwa kwenye database, na kusafirisha mapping ya JSON inayounganisha strings na functions zinazozirejelea.<sup>[[14]](#references)</sup>

Chuja ripoti kwa package ya function inayorejelea ili kutenganisha code ya programu au malware na taarifa zisizohusika kutoka maktaba zilizounganishwa. Mbinu hii haiwezi kurejesha literals zilizoharibiwa na obfuscation, kama mabadiliko ya Garble ya `-literals`. Bado inaweza kupanga strings za runtime ambazo hazijafichwa kwa obfuscation.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Kurejesha aina za runtime za Go

Go hupachika taarifa za aina za runtime zinazotumiwa na vipengele kama garbage collection. Taarifa za build zinapoondolewa au disassembler inaposhindwa kuchanganua metadata hii, instructions zinaweza kuonekana kupakia anwani zozote za data na eneo lengwa hubaki bila aina iliyobainishwa. Kurejesha metadata hiyo hubadilisha anwani hizo kuwa marejeleo ya aina yanayosomeka na kurahisisha kuelewa uwezo wa package.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) inaweza kutoa symbols na kuchanganua aina za runtime katika ripoti ya JSON. CLI ya sasa hutumia subcommand ya `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

Chaguo la `-y`/`--types` huwezesha uchanganuzi wa aina. Ingiza ripoti kwa kutumia plugin ya GoResolver ya IDA Pro au Ghidra ili kufafanua aina zilizorejeshwa na kutumia marejeo yake katika hifadhidata ya uchanganuzi. Katika muundo wa ripoti ulioanzishwa pamoja na kipengele hiki, kuacha `-y` hufanya anwani ya RTTI na washiriki wa aina zilizorejeshwa kuwa null.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver inasaidia sampuli za PE, ELF, na Mach-O kwa x86, AMD64, ARM, na ARM64, hivyo mtiririko huohuo wa kazi unatumika kwa binary za Go kutoka Windows, Linux, na macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Python Iliyokompailiwa

Katika ukurasa huu unaweza kupata maelekezo ya jinsi ya kupata msimbo wa Python kutoka kwa binary ya ELF/EXE iliyokompailiwa kutoka Python:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## GBA - Game Boy Advance

Ukipata **binary** ya mchezo wa GBA, unaweza kutumia zana mbalimbali **kuuiga** na **kuisahihisha**:

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Pakua toleo la utatuzi_) - Ina debugger yenye kiolesura
- [**mgba** ](https://mgba.io)- Ina debugger ya CLI
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Plugin ya Ghidra
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Plugin ya Ghidra

Katika [**no$gba**](https://problemkaputt.de/gba.htm), kwenye _**Options --> Emulation Setup --> Controls**_ unaweza kuona jinsi ya kubonyeza **vitufe** vya Game Boy Advance

![usanidi wa vidhibiti vya no$gba unaoonyesha jinsi vitufe vya Game Boy Advance vilivyopangiwa](<../../images/image (581).png>)

Kinapobonyezwa, kila **kitufe kina thamani** ya kukitambulisha:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Kwa hiyo, katika aina hii ya programu, sehemu ya kuvutia itakuwa **jinsi programu inavyoshughulikia ingizo la mtumiaji**. Katika anwani **0x4000130** utapata kitendakazi kinachopatikana mara nyingi: **KEYINPUT**.

![Mwonekano wa Ghidra wa faili ya binary ya GBA inayoelekeza kwenye KEYINPUT katika anwani 0x4000130](<../../images/image (447).png>)

Katika picha iliyotangulia, unaweza kuona kwamba kitendakazi hicho kinaitwa kutoka **FUN_080015a8** (anwani: _0x080015fa_ na _0x080017ac_).

Katika kitendakazi hicho, baada ya baadhi ya shughuli za uanzishaji (zisizo na umuhimu):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Imepata msimbo huu:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

Kauli ya mwisho ya if inakagua ikiwa **`uVar4`** imo kwenye **Keys za mwisho** na si kitufe cha sasa; hali hii pia huitwa kuachia kitufe (kitufe cha sasa kimehifadhiwa kwenye **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

Katika msimbo uliotangulia, unaweza kuona kwamba tunalinganisha **uVar1** (mahali ambapo **thamani ya kitufe kilichobonyezwa** ipo) na baadhi ya thamani:

- Kwanza, inalinganishwa na **thamani 4** (kitufe cha **SELECT**): Katika changamoto hii, kitufe hicho husafisha skrini
- Kisha inalinganisha thamani hiyo na **8** (kitufe cha **START**); katika changamoto hii, njia hiyo hukagua kama msimbo ulioingizwa ni halali.
  - Katika hali hii, kigeu **`DAT_030000d8`** kinalinganishwa na 0xf3 na, ikiwa thamani ni sawa, baadhi ya msimbo hutekelezwa.
- Katika hali nyingine zote, kaunta (`DAT_030000d4`) hukaguliwa na kuongezwa.\
  Wakati kaunta iko chini ya 8, thamani za vitufe vilivyobonyezwa hujumlishwa katika `DAT_030000d8`.

Kwa hiyo, katika changamoto hii, ukijua thamani za vitufe, ulihitaji **kubonyeza mfuatano wa vitufe wenye urefu wa chini ya 8 ambao jumla yake ni 0xf3.**

**Marejeleo ya mafunzo haya:** [maelezo ya utatuzi wa changamoto ya Nostalgia yaliyohifadhiwa kwenye kumbukumbu](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Kozi

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Kuondoa ufichaji wa binary)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kurahisisha ufichaji wa MBA kwa kutumia CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Hifadhi ya CoBRA ya Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Kusimbua string za Rust - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering - rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - mafunzo ya reverse engineering ya GBA (yaliyohifadhiwa kwenye kumbukumbu)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Kushinda reverse engineering inayosaidiwa na AI, au angalau kujaribu kufanya hivyo](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Mbinu ya kulinganisha grafu za mtiririko wa udhibiti kwa kuoanisha basic block](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Hifadhi ya Volexity GoResolver](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Utaratibu wa ufichaji wa Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: Kutumia ufanano wa grafu za mtiririko wa udhibiti kuondoa kiotomatiki ufichaji wa binary za Golang](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Hifadhi ya Volexity GoStringExtractor](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: Masasisho ya zana za Golang za Volexity](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: Fanya reverse engineering ya kitu chochote](https://github.com/morluto/rea)
- [17] [Uchambuzi wa msimbo unaosimamiwa wa REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Mwongozo wa CLI na ushahidi wa REA](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: Mtiririko wa kazi wa kuondoa ufichaji wa mtiririko wa udhibiti katika Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: Uvamizi wa PaperCut MF kwa kutumia udhaifu wa zero-day, Java Loader, Web Shell, na AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [README ya IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Utekelezaji wa seva ya daraja la IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Utekelezaji wa seva ya daraja la Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) hujifunga kwenye anwani ya wildcard](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: mkusanyiko wa zana za reverse engineering za Godot](https://github.com/figurophobia/gore)
- [26] [Utekelezaji wa kurejesha funguo wa gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [Muundo wa blob iliyosimbwa kwa njia fiche wa gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [Utekelezaji wa amri na urejeshaji wa gore](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
