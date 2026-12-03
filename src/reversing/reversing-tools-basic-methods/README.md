# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Omkeernutsgoed en basiese metodes

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>ImGui-gebaseerde omkeernutsgoed

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>WinDbg-outomatisering in gebruikersmodus

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Ontleding van makro’s in Office-dokumente

Vir verdagte Office-dokumente, ondersoek [VBA-makro-rommelkode en versteekte UserForm-kontroles](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Windows-beheervloei wat deur uitsonderings aangedryf word

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Windows-kernontfouting

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Wasm-dekompileerder / Wat-samesteller

Online:

- Gebruik [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) om wasm (binêr) na wat (duidelike teks) te **dekompileer**
- Gebruik [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) om wat na wasm te **saam te stel**
- Jy kan ook [web-wasmdec](https://wwwg.github.io/web-wasmdec/) vir dekompilering probeer.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Node.js / V8-gekasde greepkode

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Gevirtualiseerde loonvragte en pasgemaakte VM’s

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>.NET-dekompileerder

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek is ’n dekompileerder wat **verskeie formate dekompileer en ondersoek**, insluitend **biblioteke** (.dll), **Windows-metadatabestand**e (.winmd) en **uitvoerbare lêers** (.exe). Sodra dit gedekompileer is, kan ’n samestelling as ’n Visual Studio-projek (.csproj) gestoor word.

Die voordeel hiervan is dat hierdie handeling tyd kan bespaar indien verlore bronkode uit ’n ou samestelling herstel moet word. Verder bied dotPeek handige navigasie deur die gedekompileerde kode, wat dit een van die ideale nutsgoed vir **Xamarin-algoritme-ontleding.** maak

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Met ’n omvattende byvoegmodel en ’n API wat die nutsding uitbrei om by jou presiese behoeftes te pas, bespaar .NET Reflector tyd en vereenvoudig dit ontwikkeling. Kom ons kyk na die talle omgekeerde-ingenieursdienste wat hierdie nutsding bied:

- Bied insig in hoe data deur ’n biblioteek of komponent vloei
- Bied insig in die implementering en gebruik van .NET-tale en -raamwerke
- Vind ongedokumenteerde en nie-blootgestelde funksionaliteit om meer uit die gebruikte API’s en tegnologieë te haal.
- Vind afhanklikhede en verskillende samestellings
- Vind die presiese ligging van foute in jou kode, derdepartykomponente en biblioteke op.
- Ontfout tot in die bronkode van al die .NET-kode waarmee jy werk.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) en [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[ILSpy-inprop vir Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): Jy kan dit op enige bedryfstelsel gebruik (jy kan dit direk vanaf VSCode installeer; jy hoef nie die git af te laai nie. Klik op **Uitbreidings** en **soek na ILSpy**).\
As jy weer moet **dekompileer**, **wysig** en **herkompileer** , kan jy [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) of ’n aktief onderhoude vurk daarvan gebruik, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Regskliek -> Wysig metode** om iets binne ’n funksie te verander).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Inspeksie van bestuurde kode sonder uitvoering met REA

**REA** kan PE/CLI-metadata en CIL inspekteer sonder om die samestelling te laai. Begin by die artefak se identiteit en inspekteer dan die lede en verklaarde oorspronklike kodegrense; dit is nuttig wanneer verdagte oproepe nagegaan word voordat ’n dekompileerder gebruik word of die program uitgevoer word.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Vir weergawevergelykings gebruik `compare_managed_members` rou CIL-/handtekeningidentiteit en vingerafdrukke van gedekodeerde instruksies, eerder as om metadata-tokens as stabiel tussen bouwe te beskou. ’n P/Invoke-verklaring bewys nie dat oorspronklike kode uitgevoer is nie; `verify_managed_native_boundaries` vereis ’n ooreenstemmende oorspronklike uitvoerfunksie of funksiegetuienis om dié grens na te gaan. Bewaar die artefakdigest, MVID en onopgeloste kartering saam met die resultaat.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>DNSpy-registrasie

Om **DNSpy sekere inligting in ’n lêer te laat aanteken**, kan jy hierdie kodegreep gebruik:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>DNSpy-ontfouting

Om kode met DNSpy te ontfout, moet jy:

Verander eers die **samestellingskenmerke** wat met **ontfouting** verband hou:

![DNSpy-registrasie - DNSpy-ontfouting: Verander eers die samestellingskenmerke wat met ontfouting verband hou](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Klik dan op **kompileer**:

![DNSpy-registrasie - DNSpy-ontfouting: Klik dan op kompileer](<../../images/image (314) (1).png>)

Stoor dan die nuwe lêer via _**Lêer >> Stoor module...**_:

![DNSpy-registrasie - DNSpy-ontfouting: Stoor dan die nuwe lêer via Lêer Stoor module](<../../images/image (602).png>)

Dit is nodig, want as jy dit nie doen nie, sal verskeie **optimaliserings** tydens **uitvoering** op die kode toegepas word. Dit kan veroorsaak dat ’n **breekpunt nooit getref word nie** of dat sommige **veranderlikes nie bestaan nie** terwyl jy ontfout.

As jou .NET-toepassing dan deur **IIS** **uitgevoer** word, kan jy dit **herbegin** met:

```
iisreset /noforce
```

Om dan met ontfouting te begin, moet jy alle oop lêers toemaak en in die **Ontfouting-oortjie** **Koppel aan proses...** kies:

![DNSpy Logging - DNSpy-ontfouting: Om dan te begin ontfout, moet jy al die oopgemaakte lêers sluit en in die Debug-oortjie Attach to Process kies](<../../images/image (318).png>)

Kies dan **w3wp.exe** om aan die **IIS-bediener** te koppel en klik **attach**:

![DNSpy Logging - DNSpy-ontfouting: Kies dan w3wp.exe om aan die IIS-bediener te koppel en klik attach](<../../images/image (113).png>)

Noudat ons die proses ontfout, is dit tyd om dit te stop en al die modules te laai. Klik eers op _Debug >> Break All_ en klik dan op _**Debug >> Windows >> Modules**_:

![DNSpy Logging - DNSpy-ontfouting: Noudat ons die proses ontfout, is dit tyd om dit te stop en al die modules te laai. Klik eers op Debug Break All en klik dan op Debug Windows Modules](<../../images/image (132).png>)

![DNSpy Logging - DNSpy-ontfouting: Noudat ons die proses ontfout, is dit tyd om dit te stop en al die modules te laai. Klik eers op Debug Break All en klik dan op Debug Windows Modules](<../../images/image (834).png>)

Klik op enige module in **Modules** en kies **Open All Modules**:

![DNSpy Logging - DNSpy-ontfouting: Klik op enige module in Modules en kies Open All Modules](<../../images/image (922).png>)

Regsklik op enige module in **Assembly Explorer** en klik op **Sort Assemblies**:

![DNSpy Logging - DNSpy-ontfouting: Regsklik op enige module in Assembly Explorer en klik op Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Java-dekompileerder

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Ontfouting van DLL's

### <span class="translation-source-anchor" id="using-ida"></span>Gebruik van IDA

- **Laai rundll32** (64-bis in C:\Windows\System32\rundll32.exe en 32-bis in C:\Windows\SysWOW64\rundll32.exe)
- Kies die **Windbg** -ontfouter
- Kies "**Laat wag wanneer biblioteek gelaai/ontlaai word**"

![Ontfouting van DLL's - Gebruik van IDA: Kies " Laat wag wanneer biblioteek gelaai/ontlaai word "](<../../images/image (868).png>)

- Stel die **parameters** van die uitvoering in deur die **pad na die DLL** en die funksie wat jy wil aanroep, in te voer:

![Ontfouting van DLL's - Gebruik van IDA: Stel die parameters van die uitvoering in deur die pad na die DLL en die funksie wat jy wil aanroep, in te voer](<../../images/image (704).png>)

Wanneer jy dan begin ontfout, **sal die uitvoering gestop word wanneer elke DLL gelaai word**; wanneer rundll32 jou DLL laai, sal die uitvoering dus stop.

Hierdie metode stop by modulelaaigebeurtenisse, maar dit is minder direk om die ingangspunt van die gelaaide DLL te bereik as met die x64dbg-werkvloei hieronder.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Gebruik van x64dbg/x32dbg

- **Laai rundll32** (64-bis in C:\Windows\System32\rundll32.exe en 32-bis in C:\Windows\SysWOW64\rundll32.exe)
- **Verander die opdragreël** (_File --> Change Command Line_ ) en stel die pad na die dll en die funksie wat jy wil aanroep, in. Byvoorbeeld: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- Verander _Options --> Settings_ en kies "**DLL Entry**".
- **Begin dan die uitvoering**; die ontfouter sal by elke DLL-hooffunksie stop. Op ’n sekere punt sal jy **by die ingangspunt van jou DLL stop**. Soek van daar af bloot na die punte waar jy ’n breekpunt wil plaas.

Let daarop dat wanneer die uitvoering om enige rede in win64dbg gestop word, jy kan sien **na watter kode jy kyk** boaan die **win64dbg-venster**:

![Gebruik IDA - Gebruik x64dbg/x32dbg: Let daarop dat wanneer die uitvoering om enige rede in win64dbg gestop word, jy kan sien na watter kode jy kyk boaan die win64dbg-venster](<../../images/image (842).png>)

Hierdie aanduiding bevestig wanneer die uitvoering binne die DLL wat jy wil ontfout, gestop het.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>GUI-toepassings / videospeletjies

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) is ’n nuttige program om te vind waar belangrike waardes in die geheue van ’n speletjie wat loop, gestoor word, en om hulle te verander. Meer inligting by:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) is ’n koppelvlak- en omgekeerde-ingenieurswesehulpmiddel vir die GNU Project Debugger (GDB), met die fokus op speletjies. Dit kan egter vir enige omgekeerde-ingenieurswerk gebruik word.

[**Decompiler Explorer**](https://dogbolt.org/) is ’n webkoppelvlak vir ’n aantal dekompileerders. Hierdie webdiens laat jou toe om die uitvoer van verskillende dekompileerders op klein uitvoerbare lêers te vergelyk.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Godot PCK-dekripsie en projekherstel

Vir ’n verspreide Godot-speletjie, soek die PCK in ’n losstaande `.pck`, ’n aangehegte of ingebedde uitvoerbare pakket, of in ’n APK se `assets`-gids. [gore](https://github.com/figurophobia/gore) kan die pakket ondersoek en uitpak, terwyl GDRE Tools nodig is om skrifte en hulpbronne volledig te rekonstrueer (`gore setup` installeer dit, of gebruik `--gdre`). Die hulpmiddel ondersteun Godot 4.x PCK-formate v2–v4 vir hierdie werkvloei; dit kan v1-opskrifte opspoor, maar vereis ’n verskafte sleutel vir v1.<sup>[[25]](#references)</sup>

Outomatiese sleutelherwinning vereis ’n geënkripteerde lêertabel; as net lêerinhoud geënkripteer is, verskaf eerder ’n bekende sleutel. ’n Mislukte herwinning bewys nie dat ’n pakket ongeënkripteer is nie.<sup>[[28]](#references)</sup>

Die sleut soektog is **nie** ’n aanval op die AES-256-sleutelruimte nie. ’n Geënkripteerde lêertabel maak die MD5 van sy gewone teks en die lengte van die gewone teks bekend, sowel as die IV en AES-256-CFB-syferteks.<sup>[[27]](#references)</sup> `gore` toets vensters van 32 grepe uit die speletjie se uitvoerbare lêer of aangrensende lêers as kandidaatsleutels. Dit filtreer kandidate volgens ’n aanneemlike lengte en voorvoegsel vir die ontsleutelde pad, en bevestig dan treffers van die binêre skandering deur die hele tabel te ontsleutel en die MD5 daarvan na te gaan.<sup>[[26]](#references)[[28]](#references)</sup> Dit soek eers in geïnisialiseerde PE/ELF-datadele en val dan terug op ’n skandering van die hele lêer; `--scan` voeg ander kandidaat-lêers by.<sup>[[28]](#references)</sup>

As geen ingebedde sleutel gevind word nie, word ’n klein ingeboude wagwoordlys probeer; `--wordlist` verskaf ander kandidate. Elke wagwoord word getoets as die enjin se wagwoordafgeleide sleutelvoorstelling, ’n nul-opgevulde letterlike waarde of ’n sleutel van 64 heksadesimale karakters. Anders as treffers van die binêre skandering, slaag treffers uit die woordelys in hierdie implementering slegs die padstruktuurfilter. Bevestig hulle deur die pakket oop te maak en die onttrekte bates te valideer.<sup>[[26]](#references)[[28]](#references)</sup>

Wanneer die speletjie-artefak plaaslik beskikbaar is, kies die stadium wat vir die ontleding nodig is. `recover` roep GDRE aan om ’n projek te rekonstrueer wat oopgemaak kan word, terwyl `extract` slegs die rou lêers uitpak. `key` druk ’n kandidaatsleutel uit om saam met ’n ander hulpmiddel te gebruik.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Bewysgerigte inheemse ondersoek met REA

**REA** bied Hopper-, Ghidra- en IDA-ontleding via CLI en MCP. Dit vereis Node.js 22.x (minstens 22.19), 24.x (minstens 24.11), of 26+, plus npm. Stel eers ’n bestaande inheemse verskaffer op; kontroleer `rea providers --json` en kies ’n verskaffer uitdruklik wanneer meer as een die teiken ondersteun. Gebruik hieronder ’n waargenome funksienaam of adres uit die inventaris in die plek van `0x1000`.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Begin met ’n kenmerkstring of simbool, volg verwysings en oproepers, en inspekteer dan die gekose funksiedossier en pseudokode met `rea decompile`. REA bind ’n sessie aan die gekose verskaffer, eerder as om dit ná ’n fout stilweg te vervang. Vir herhaalbare navrae hergebruik `--snapshot PATH` slegs ooreenstemmende artefakgrepe, verskaffer, instellings, bewerking en parameters; ’n momentopname is ’n plaaslike kas, nie ’n gestoorde verskafferdatabasis nie. Bewaar die teruggelewerde Bewyse en uitdruklike onbekendes, eerder as om afgeleide paaie of dekompileerderteks as oorspronklike bronkode te beskou.<sup>[[16]](#references)[[18]](#references)</sup>

Sien [Electron-rekenaartoepassings](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea) vir JavaScript-/Electron-ingangspunte wat na inheemse byvoegings lei.

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Geskripte IDA- en Ghidra-ontleding met ’n plaaslike TCP-brug

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) loop binne ’n **reeds oop** IDA-databasis of Ghidra CodeBrowser-program en laat ’n aparte skrip toe om daardie ontledingsdatabasis te raadpleeg en te wysig. Voer `ID_Server.py` uit IDA se Python-CLI uit (`import ID_Server`) of `Ghidra_Server.py` vanaf Ghidra se Script Manager. IDA bind aan `127.0.0.1` vanaf poort `5073` en skandeer hoër poorte. Die huidige Ghidra-skrip begin by poort `5093` en probeer tien poorte tot en met `5102`; sy Java-soket bind aan die wildcard-adres, nie net loopback nie. Kontroleer die poort wat deur die instansie gedruk word voordat jy koppel. Anders as ’n koplose ontleder werk hierdie brug op die program wat tans in daardie GUI-instansie oop is.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Stuur **een opdrag wat met ’n nuwe reël eindig per verbinding** en lees die antwoord wat met ’n nuwe reël eindig. Die resultaat is gewoonlik JSON. Byvoorbeeld, nadat ’n ingevoerde API gevind is wat verband hou met ’n invoerpad, vind `IMPORTXREF` sy oproepwerwe; `DECOMP_XREF` dekompileer dan oproepers van ’n gekose adres in bondels. `FUNC` inspekteer ’n funksie, terwyl `PCODE` die dekompileerder se intermediêre voorstelling teruggee. Gebruik die adres uit die aktiewe databasis, nie ’n adres wat uit ’n binêre lêer met ’n ander herbasering gekopieer is nie. Die voorbeeld hieronder gebruik IDA se verstekpoort; gebruik vir Ghidra die poort wat deur sy skrip gedruk word.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Dieselfde kanaal kan **die ontledingsdatabasis verander**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` en `PATCH` verander name, tipes, struktuurdefinisies, funksiegrense of gestoorde grepe. `PATCH` is ’n databasiswysiging, **nie** bewys van ’n pleister op ’n lewendige proses nie. Geen van die luisteraars dokumenteer verifikasie nie. IDA is slegs vir loopback beskikbaar, maar Ghidra kan dalk via netwerkkoppelvlakke bereik word; beperk toegang tot die Ghidra-luisteraar wanneer jy dit gebruik. `QUIT` stop enige van die luisteraars, en IDA stel ook `ida_bridge_stop()` beskikbaar.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM en MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Skelkodes

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Ontfouting van shellcode met blobrunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) allokeer die **shellcode**, druk sy **geheueadres** af en onderbreek die uitvoering.\
Koppel ’n ontfouter soos IDA of x64dbg aan, stel ’n breekpunt by die afgedrukte adres en hervat die uitvoering om die shellcode te ontfout.

Die vrystellingsbladsy op GitHub bevat zip-lêers met die saamgestelde vrystellings: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Jy kan ’n effens aangepaste weergawe van Blobrunner by die volgende skakel vind. Om dit saam te stel, **skep eenvoudig ’n C/C++-projek in Visual Studio Code, kopieer en plak die kode en bou dit**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Ontfouting van shellcode met jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) is soortgelyk aan BlobRunner. Dit allokeer die shellcode en gaan ’n oneindige lus binne. Koppel die ontfouter aan, hervat die uitvoering vir **2–5 sekondes**, onderbreek dit binne daardie lus en stap na die daaropvolgende oproep wat die uitvoering na die geallokeerde shellcode oordra.

![Ontfouter onderbreek in jmp2it se oneindige lus, net voor die oproep na die geallokeerde shellcode](<../../images/image (509).png>)

Jy kan ’n saamgestelde weergawe van [jmp2it op die vrystellingsbladsy aflaai](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Ontfouting van shellcode met Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) is die GUI van radare. Met Cutter kan jy die shellcode emuleer en dit dinamies inspekteer.

Let daarop dat Cutter jou toelaat om “Open File” en “Open Shellcode” te kies. In my geval het dit die shellcode korrek gedekompileer toe ek dit as ’n lêer oopgemaak het, maar nie toe ek dit as shellcode oopgemaak het nie:

![Cutter wys verskillende ontledingsresultate wanneer dieselfde grepe as ’n lêer of as shellcode oopgemaak word](<../../images/image (562).png>)

Om die emulasie te begin op die plek waar jy wil, stel daar ’n bp in; blykbaar sal Cutter dan outomaties die emulasie daarvandaan begin:

![’n Breekpunt by die verlangde shellcode-inskrywing instel voordat Cutter-emulasie begin word](<../../images/image (589).png>)

![Cutter-emulator onderbreek by die gekose shellcode-breekpunt](<../../images/image (387).png>)

Jy kan byvoorbeeld die stapel in ’n heksadesimale storting bekyk:

![Die geëmuleerde shellcode-stapel in Cutter se heksadesimale storting bekyk](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Deobfuskeer van shellcode en verkryging van uitgevoerde funksies

Jy behoort [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152) te probeer.\
Dit sal jou dinge vertel soos **watter funksies** die shellcode gebruik en of die shellcode homself in die geheue **dekodeer** .

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg beskik ook oor ’n grafiese lanseerder waarmee jy die gewenste opsies kan kies en die shellcode kan uitvoer

![scDbg-grafiese lanseerder om shellcode-emulasie- en naspooropsies te kies](<../../images/image (258).png>)

Die **Create Dump** -opsie stoor die finale shellcode as daar dinamies enige verandering aan die shellcode in die geheue aangebring word (nuttig om die gedekodeerde shellcode af te laai). Die **start offset** kan nuttig wees om die shellcode by ’n spesifieke offset te begin. Die **Debug Shell** -opsie is nuttig om die shellcode met die scDbg-terminaal te ontfout (ek vind egter enige van die opsies wat hierbo verduidelik is beter hiervoor, aangesien jy Ida of x64dbg sal kan gebruik).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Disassemblering met CyberChef

Laai jou shellcode-lêer as invoer op en gebruik die volgende resep om dit te dekompileer: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Deofuskeer van MBA-ofussering

**Gemengde Booleaanse rekenkunde (MBA)** -ofussering verberg eenvoudige uitdrukkings soos `x + y` agter formules wat rekenkundige (`+`, `-`, `*`) en bisgewyse operatore (`&`, `|`, `^`, `~`, skuiwe) kombineer. Die belangrike punt is dat hierdie identiteite gewoonlik slegs korrek is onder **modulêre rekenkunde met ’n vaste woordwydte**, dus maak oordragte en oorlope saak:

```c
(x ^ y) + 2 * (x & y) == x + y
```

As jy hierdie soort uitdrukking met generiese algebra-instrumente vereenvoudig, kan jy maklik ’n verkeerde resultaat kry omdat die semantiek van die biswydte geïgnoreer is.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Praktiese werksvloei

1. **Behou die oorspronklike biswydte** van die geligte kode/IR/dekompila uitvoer (`8/16/32/64` bis).
2. **Klassifiseer die uitdrukking** voordat jy dit probeer vereenvoudig:
   - **Lineêr**: geweegde somme van bisgewyse atome
   - **Semilineêr**: lineêr plus konstante maskers soos `x & 0xFF`
   - **Polinoom**: produkte kom voor
   - **Gemeng**: produkte en bisgewyse logika word ineengevleg, dikwels met herhaalde subuitdrukkings
3. **Verifieer elke kandidaat-herskrywing** met ewekansige toetsing of ’n SMT-bewys. As die ekwivalensie nie bewys kan word nie, behou eerder die oorspronklike uitdrukking as om te raai.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Omseil afgeplatte beheervloei met ’n beperkte uitvoeringsnit

Dit is dikwels onnodig om die volledige beheervloeigrafiek te herwin. Met afgeplatte beheervloei, ondeursigtige predikate, groot verspreiders of kode met baie MBA, volg verwysings vanaf geënkripteerde blokke en uitvoerbuffers na die kleinste roetine wat dit transformeer. Reproduseer dan slegs daardie datavloeisnit, of voer dit onafhanklik uit; die verspreider is nie deel van die vereiste oplossing as die relevante toestand direk geïnitialiseer kan word nie.<sup>[[7]](#references)</sup>

’n Praktiese werkvloei is:<sup>[[7]](#references)</sup>

1. Inventariseer uitvoerbare en dataseksies, relokasies en kruisverwysings. Gooi kandidaat-tabelle uit `.rodata` terwyl die bytevolgorde en elementwydte behoue bly.
2. Identifiseer die laaste roetine wat die gewone teks of uitsetbuffer skryf. Teken die insette, tabelle waarna verwys word, ingevoerde oproepe en vereiste globale toestand aan.
3. Lig slegs daardie bewerkings in ’n Python-model met vaste breedte uit. As die skyfie steeds van te veel toestand afhanklik is, roep die roetine onder Unicorn, QEMU of ’n ontfouter aan en haak irrelevante invoere in plaas daarvan om die hele program na te boots.
4. Valideer dat die onttrekker sy uitset werklik uit die verskafde binêre lêer aflei: verwyder stille terugvalopsies, soek daarin na ingebedde antwoorde en laat dit loop teen ongeëvalueerde bouweergawes met veranderde stringe, sleutels, identifiseerders, uitlegte en verduisteringsaadsels.

Nuttige eerste-pass-opdragte is:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Bespeur MBA-uitdrukkings wat vermomde konstantes is

’n Byte-uitdrukking wat oënskynlik van die inset afhang, kan die inset heeltemal kanselleer. Nadat jy die tabelle onttrek het, evalueer die uitdrukking oor die volledige 8-bis-domein; ’n enkeluitsetversameling bewys dat daardie byte konstant is sonder dat jy die omliggende toestandsmasjien hoef te herwin.<sup>[[7]](#references)</sup>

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

Behou die finale masker, want die oorspronklike optelling rol oor by bytewydte. Vra vir ’n wyer domein ’n SMT-oplosser of `f(x1) != f(x2)` bevredigbaar is vir twee simboliese insette met dieselfde wydte: `unsat` bewys invariansie, terwyl `sat` ’n teenvoorbeeld oplewer en beteken dat die inset nie weggelaat kan word nie.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Herken omgewingsgebonde dekodering

Anti-ontledingskontroles hoef nie ’n vertakking te veroorsaak of die program te laat omval nie. ’n Dekodeerder kan ’n sensorsresultaat in ’n sleutelbis, ’n konstante van ’n ondeursigtige predikaat of die toestand van ’n platgemaakte verspreider meng, normaal voortgaan en geloofwaardige maar verkeerde gewone teks in ’n emulator produseer. Daarom is dit onvoldoende om slegs sigbare mislukkingsvertakkings te herstel; volg datav afhanklikhede vanaf omgewingsondersoeke na dekodeerdertoestand, vergelyk dieselfde skyfie op die egte toestel en emulator, en toets hoe die afdwing van elke sensorsresultaat die finale buffer verander.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) is ’n praktiese MBA-vereenvoudiger vir wanware-ontleding en omkering van beskermde binêre lêers. Dit klassifiseer die uitdrukking en stuur dit deur gespesialiseerde pyplyne, eerder as om een generiese herskryfpas op alles toe te pas.<sup>[[2]](#references)</sup>

Vinnige gebruik:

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

Nuttige gevalle:

- **Lineêre MBA**: CoBRA evalueer die uitdrukking op Booleaanse insette, lei ’n handtekening af en laat verskeie herwinningsmetodes met mekaar meeding, soos patroonpassing, ANF-omskakeling en koëffisiëntinterpolasie.
- **Semilineêre MBA**: Atome met konstante maskers word herbou met bitgepartisioneerde rekonstruksie sodat gemaskerde streke korrek bly.
- **Polinomiale/gemengde MBA**: Produkte word in kerne ontbind, en herhaalde subuitdrukkings kan in tydelike veranderlikes opgelig word voordat die buitenste relasie vereenvoudig word.

Voorbeeld van ’n gemengde identiteit wat dikwels die moeite werd is om te probeer herwin:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Dit kan vereenvoudig tot:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Notas oor omgekeerde ontleding

- Gebruik CoBRA verkieslik op **uitgeligte IR-uitdrukkings** of dekompilaatoruitset nadat jy die presiese berekening geïsoleer het.
- Gebruik `--bitwidth` uitdruklik wanneer die uitdrukking afkomstig is van gemaskerde rekenkunde of smal registers.
- As jy ’n sterker bewysstap nodig het, kyk hier na die plaaslike Z3-aantekeninge:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA word ook as ’n **LLVM-pas-inprop** (`libCobraPass.so`) versprei, wat nuttig is wanneer jy MBA-swaar LLVM IR wil normaliseer voor latere ontledingspasse.
- Ongesteunde gemengde-domein-residu’s wat sensitief is vir oordragte, moet beskou word as ’n teken om die oorspronklike uitdrukking te behou en die oordragpad handmatig te ontleed.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Herwinning van XOR-toestandbeheer-vloei-ontv vouing

’n OLLVM-styl ontv vouer kan die huidige basiese-bloktoestand in twee 64-bis-registers hou en dit met XOR by ’n verspreider herkonstrueer. Elke oorspronklike blok skryf die paar vir sy volgende toestand en spring terug na die verspreider. ’n Voorwaardelike blok kan `CMOVcc` gebruik om een helfte van die paar volgens SVE-vlae te vervang, dus mis jy die twee opvolgers as jy net die sigbare vertakkingsinstruksies volg. Anders as ’n indirekte-sprongverspreider kan hierdie vorm deurgaans direkte terugkante gebruik.<sup>[[19]](#references)[[20]](#references)</sup>

Om die grafiek te herwin, identifiseer die verspreider se vergelykingboom en die twee toestandregisters, koppel elke vergelykte XOR-toestand aan sy teikenblok, en volg dan die skrywings na die registerpaar in elke oorspronklike blok. Sluit vir voorwaardelike skrywings die vlagstellende instruksie en albei `CMOVcc`-uitkomste in. Herskryf elke blok se verspreider-uitgang na sy opgeloste direkte opvolger of voorwaardelike vertakking; daarna word die verspreider onbereikbaar, sonder dat die binêre lêer reggemaak hoef te word. Dit is ’n benadering vir die volledige CFG; as net een dekodeerder saak maak, kan die [werkvloei vir ’n nou uitvoeringsnit](#bypass-flattened-control-flow-with-a-narrow-execution-slice) hierbo vinniger wees.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) outomatiseer hierdie vorm in Binary Ninja. Kopieer `plugins/DispatchThis` na die Binary Ninja-gebruikersinpropgids en herbegin. Maak op die betrokke funksie **Funksie-instellings** oop en kies `OLLVM_XOR_64`; as ontleding nie begin nie, gebruik **Ontleding → Ontleed alle funksies weer**. Hierdie modus herskryf MLIL-beheervloeirande, nie lêergrepe nie, en benodig nie Z3 of die indirekte-sprongoplosser nie. Dit is getoets op Binary Ninja 5.3.9757+; dit verwyder nie die dooie toestandinskrywings per blok nie, moet hulle dus nie met oorblywende aktiewe oorgange verwar nie.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Hierdie verduisteraar vervang programbewerkings met `mov`-gebaseerde instruksiereekse en gebruik sein-/uitsonderingshantering om die beheervloei te verander. Vir meer inligting:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Vir ondersteunde binêre lêers kan [demovfuscator](https://github.com/kirschju/demovfuscator) die resultaat de-verduister. Dit het verskeie afhanklikhede.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

En [installeer keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

As jy aan ’n **CTF deelneem, kan hierdie oplossing om die vlag te vind** baie nuttig wees: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Om die **ingangspunt** te vind, soek die funksies vir `::main`, soos in:

![Vind ’n Rust-ingangspunt in Ghidra deur na funksiename vir dubbelkolon-main te soek](<../../images/image (1080).png>)

In hierdie geval is die binêre lêer authenticator genoem, so dit is redelik duidelik dat dit die interessante hooffunksie is.\
Met die **name** van die **funksies** wat aangeroep word, kan jy daarna op die **internet** soek om meer oor hul **invoere** en **afvoere** te wete te kom.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Herstel van Rust-stringe uit ELF-firmware

In **Rust-ELF** -binêre lêers word baie statiese stringe nie as C-styl-NUL-terminerende wysers verwys nie. ’n Algemene `rustc`-uitleg is ’n **wyser-/lengte-tupel** binne **`.data.rel.ro`** wat na die werklike stringblok wys wat in **`.rodata`** gestoor is:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Dit beteken dat `strings` of Ghidra se verstekontleding aangrensende stringe kan saamsmelt of kruisverwysings heeltemal kan miskyk.<sup>[[3]](#references)</sup>

Vinnige werkvloei:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Kry die virtuele adres en grootte van **`.rodata`**.
2. Tel **`.data.rel.ro`** woord vir woord op.
3. Behandel enige waarde binne die adresreeks van `.rodata` as ’n kandidaat-stringwyser.
4. Behandel die volgende woord as die kandidaat-lengte.
5. Pas redelikheidsfilters toe (hou byvoorbeeld lengtes tussen **4** en **100** grepe).
6. Lees presies `length` grepe vanaf `.rodata`, in plaas daarvan om te skandeer totdat `0x00` voorkom.

Minimale onttrekkingslogika:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Dit is veral nuttig wanneer firmware omgekeerd ontleed word, omdat herstelde Rust-stringe dikwels **HTTP-roetes, RPC-name, logboodskappe, bewerings, lêername, konfigurasiesleutels, opdragverwerkers en logika wat met verifikasie verband hou** onthul.

As Ghidra hierdie stringe miskyk, voer ’n pasgemaakte skrip/inprop uit wat dieselfde heuristiek toepas en stringdata by die verwysde `.rodata`-afwykings skep. Die gepubliseerde nutsmiddels `rust-strings` en `RustStrings.py` van Pen Test Partners is goeie verwysings om die idee by ander **woordgroottes, endianness en seksie-uitlegte** aan te pas.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Vir Delphi-saamgestelde binêre lêers kan jy [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR) gebruik

As jy ’n Delphi-binêre lêer moet omgekeerd ontleed, stel ek voor dat jy die IDA-inprop [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi) gebruik

Druk **Alt+F7** in IDA om ’n Python-inprop te laai en kies dan die inproplêer.

Hierdie inprop voer die binêre lêer uit en bepaal funksiename dinamies wanneer ontfouting begin. Nadat jy die ontfouting begin het, druk weer die Start-knoppie (die groen een of F9), waarna ’n breekpunt aan die begin van die werklike kode sal aktiveer.

As jy ’n knoppie in die grafiese toepassing druk, kan die ontfouter stop in die funksie wat deur daardie knoppie aangeroep word.

## Golang

Vir gewone Go-binêre lêers kan [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) looptydstrukture herwin en funksiename in IDA verbeter. Laai die Python-inprop met **Alt+F7**.

As jy ’n Golang-binêre lêer moet omgekeerd ontleed, sal ek voorstel dat jy die IDA-inprop [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) gebruik.

Druk **Alt+F7** in IDA om ’n Python-inprop te laai, en kies dan die inprop-lêer.

Dit sal die name van die funksies oplos.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Herwin metadata sonder die simbooltabel

’n Gestroopte Go-uitvoerbare lêer benodig steeds looptydmetadata om programtellers aan funksies te koppel. [GoReSym](https://github.com/mandiant/GoReSym) vind en ontleed strukture soos `pclntab` en `moduledata` met behulp van kode wat van die Go-looptyd afgelei is. Dit kan funksiegrense, name, bronpaaie, tipes en boubesonderhede herwin sonder om op die konvensionele simbooltabel staat te maak.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

’n Verduisteraar kan daardie strukture bruikbaar laat, terwyl dit die herwonne name vervang. Garble hasjeer byvoorbeeld identifiseerders en pakketpaaie en verwyder bou-, module- en ontfoutinligting.<sup>[[12]](#references)</sup> Die verduisterde pakkettoken moet konsekwent bly vir funksies uit daardie pakket. Groepeer funksies volgens die herhaalde token, lei een pakket af uit sy opgeroepte funksies, stringe en API’s, en ken dan daardie pakketetiket aan die hele groep toe.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Herwin Garble-name met GoResolver

[GoResolver](https://github.com/volexity/GoResolver) kombineer onttrekking van looptydsimbole met die generering van skoon verwysings en die passing van beheervloei-grafieke (CFG’s). Gebruik hierdie volgorde:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Identifiseer die samestellerweergawe.** Probeer eers `BuildInfo` en ingebedde weergawe-stringe. As die verduisteraar dit verwyder het, vergelyk gedeeltes van die saamgebondelde Go-looptyd met weergawe-beheerde verwysingslooptye. In Volexity se toetse was ongeveer `2%` van die looptyd genoeg om groot Go-weergawes van mekaar te onderskei. Beskou dit as ’n empiriese optimalisering, nie as ’n universele drempel nie.<sup>[[13]](#references)</sup>
2. **Stel passerende verwysings saam.** Genereer skoon binêre lêers vir die geïdentifiseerde Go-weergawe, teikenargitektuur en waarskynlike biblioteke. As die gereedskapketting ooreenstem, is daar minder verskille in die CFG’s wat deur die samesteller gegenereer word.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Vergelyk funksies.** GoGrapher pas funksie-CFG’s en lewer genormaliseerde tellings van `0.0` tot `1.0`. Die passing van basiese blokke berus op ’n geweegde vergelyking van soortgelyke instruksies. Passings met hoë sekerheid koppel ewekansig benoemde funksies aan die skoon implementering. Swakker passings kan steeds ’n pakket of module identifiseer.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Valideer en voer in.** Bevestig voorgestelde name met oproepverhoudings, konstantes, stringe en newe-effekte, en voer dan die JSON-verslag in met die GoResolver-inprop vir IDA of Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Installeer die gereedskapketting en voer die gekombineerde onttrekker en grafiekvergelyker uit:<sup>[[10]](#references)</sup>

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

Die verstekdrempel vir beduidende ooreenkomste is `0.9`. Die `--extract`- en `--graph`-skakelaars kan enige van die twee fases afsonderlik uitvoer, terwyl die verstek albei uitvoer omdat die herwonne looptydmetadata en CFG-bewyse mekaar aanvul.<sup>[[10]](#references)</sup> CFG-tellings is heuristies: inlining, bouvlae, argitektuur- en biblioteekweergaweverskille kan die grafiekvorm verander. Behou dus onopgeloste funksies eerder as om name met lae vertroue af te dwing.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Herwinning van die Go-stringtabel

Go-binêres plaas stringgrepe van elke gekoppelde pakket in een aaneenlopende tabel. Die inskrywings eindig nie met NUL nie, en looptydstrukture stel nie die tabel se basis of grootte beskikbaar nie. Die samesteller rangskik inskrywings egter eers volgens lengte en dan alfabeties, oor bedryfstelsels en argitekture heen. Nadat ’n inskrywing gevind is, kan ’n ontleder dus aangrensende inskrywings deurloop en datakruisverwysings gebruik om stringe met kode te verbind.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) outomatiseer hierdie werkvloei in IDA Pro en Ghidra. Laat eers die outomatiese ontleding voltooi, want die inprop maak staat op datasegmentkruisverwysings. Die verstekanker is die looptydstring `entersyscall`. Daarna kan dit in enige rigting skandeer, die herwonne stringe in die databasis definieer en ’n JSON-kartering van stringe na verwysende funksies uitvoer.<sup>[[14]](#references)</sup>

Filtreer die verslag volgens die pakket van die verwysende funksie om toepassings- of wanwarekode van gekoppelde biblioteekgeraas te skei. Hierdie tegniek kan nie letterlike waardes herwin wat deur verduistering vernietig is nie, soos met Garble se `-literals`-transformasie. Dit kan steeds looptydstringe organiseer wat nie verduister is nie.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Herwinning van Go-looptydtipes

Go bevat looptydtipe-inligting wat deur kenmerke soos vullisversameling gebruik word. Wanneer bouinligting verwyder is of die disassembler hierdie metadata nie ontleed nie, kan dit lyk asof instruksies willekeurige dataadresse laai, terwyl die teikenstreek ongetipeer bly. Deur die metadata te herwin, word hierdie adresse leesbare tipeverwysings, wat dit makliker maak om pakkette se vermoëns te verstaan.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) kan simbole onttrek en looptydtipes ontleed om ’n JSON-verslag te skep. Die huidige CLI gebruik die `resolve`-subopdrag:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

Die `-y`/`--types`-opsie aktiveer tipeontleding. Voer die verslag in met GoResolver se IDA Pro- of Ghidra-inprop om die herwonne tipes te definieer en hul verwysings in die ontledingsdatabasis toe te pas. In die verslagformaat wat met hierdie kenmerk bekendgestel is, bly die RTTI-adres- en herwonne-tipes-lede null as `-y` weggelaat word.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver ondersteun PE-, ELF- en Mach-O-monsters vir x86, AMD64, ARM en ARM64. Dieselfde werkvloei geld dus vir Go-binêres van Windows, Linux en macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Saamgestelde Python

Op hierdie bladsy kan jy lees hoe om die Python-kode uit ’n ELF-/EXE-binêre lêer te verkry wat met Python saamgestel is:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA – Gevorderde Game Boy

As jy die **binêre lêer** van ’n GBA-speletjie kry, kan jy verskillende nutsgoed gebruik om dit te **emuleer** en te **ontfout** :

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Laai die ontfoutingsweergawe af_) - Bevat ’n ontfouter met ’n koppelvlak
- [**mgba** ](https://mgba.io)- Bevat ’n CLI-ontfouter
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Ghidra-inprop
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Ghidra-inprop

In [**no$gba**](https://problemkaputt.de/gba.htm) kan jy onder _**Options --> Emulation Setup --> Controls**_ sien hoe om die Game Boy Advance-**knoppies** te druk

![no$gba-beheerinstellings wat Game Boy Advance-knoppie-karterings wys](<../../images/image (581).png>)

Wanneer dit gedruk word, het elke **sleutel ’n waarde** waarmee dit geïdentifiseer kan word:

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

In hierdie soort program is die interessante deel dus **hoe die program die gebruiker se invoer hanteer**. By adres **0x4000130** vind jy die funksie wat algemeen voorkom: **KEYINPUT**.

![Ghidra-aansig van ’n GBA-binêre lêer wat na KEYINPUT by adres 0x4000130 verwys](<../../images/image (447).png>)

In die vorige beeld kan jy sien dat die funksie vanuit **FUN_080015a8** geroep word (adresse: _0x080015fa_ en _0x080017ac_).

In daardie funksie, ná ’n paar inisialiseringsbewerkings (wat nie belangrik is nie):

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

Hierdie kode word gevind:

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

Die laaste if kontroleer of **`uVar4`** onder die **vorige sleutels** is en nie die huidige sleutel is nie; dit beteken ook dat ’n knoppie losgelaat word (die huidige sleutel word in **`uVar1`** gestoor).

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

In die vorige kode kan jy sien dat ons **uVar1** (die plek waar die **waarde van die gedrukte knoppie** is) met sekere waardes vergelyk:

- Eers word dit met die **waarde 4** (**SELECT** -knoppie) vergelyk: In die uitdaging maak hierdie knoppie die skerm skoon
- Dan vergelyk dit die waarde met **8** (die **START** -knoppie); in hierdie uitdaging kontroleer daardie pad of die ingevoerde kode geldig is.
  - In hierdie geval word die veranderlike **`DAT_030000d8`** met 0xf3 vergelyk, en as die waarde dieselfde is, word sekere kode uitgevoer.
- In alle ander gevalle word ’n teller (`DAT_030000d4`) nagegaan en verhoog.\
 Terwyl die teller minder as 8 is, word die gedrukte-sleutelwaardes in `DAT_030000d8` opgetel.

In hierdie uitdaging moes jy dus, deur die waardes van die knoppies te ken, **’n kombinasie korter as 8 druk waarvan die som 0xf3 is.**

**Verwysing vir hierdie tutoriaal:** [geargiveerde Nostalgia-uitdagingsbeskrywing](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Kursusse

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Binêre deobfuskering)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Vereenvoudiging van MBA-obfuskering met CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Trail of Bits se CoBRA-bewaarplek](https://github.com/trailofbits/CoBRA)
- [3] [Rust-stringe dekodeer - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/omgekeerde-ingenieurswese - Rust-stringe](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - GBA-omkeeringenieurswese-tutoriaal (geargiveer)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Om KI-ondersteunde omkeeringenieurswese te verydel, of dit ten minste te probeer](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] ['n Benadering tot die vergelyking van beheervloeigrafieke op grond van basiese blokpassing](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Volexity GoResolver-bewaarplek](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Garble-obfuskasiemeganisme](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: Gebruik beheervloeigraaf-ooreenkoms om Golang-binêre lêers outomaties te deobfuskiseer](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Volexity GoStringExtractor-bewaarplek](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: Opdaterings aan Volexity se Golang-gereedskap](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: Om enigiets omgekeerd te ingenieur](https://github.com/morluto/rea)
- [17] [REA-ontleding van bestuurde kode](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [REA CLI- en bewysgids](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: Binary Ninja-werkvloei vir die ontvouing van beheervloei](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: PaperCut MF-nuldagindringing, Java-laaier, webdop en AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [IDA-Ghidra-bridge LEESMY](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Implementering van die IDA-brugbediener](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Implementering van die Ghidra-brugbediener](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) bind aan die jokeradres](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: Godot-omgekeerde-ingenieurswese-nutsgoedstel](https://github.com/figurophobia/gore)
- [26] [gore-sleutelherwinningsimplementering](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [gore-geënkripteerde-blobjformaat](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [gore-opdrag- en herwinningsimplementering](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
