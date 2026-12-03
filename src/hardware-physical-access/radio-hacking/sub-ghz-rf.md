# Sub-GHz RF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Гаражна врата

Даљински управљачи за гаражна врата користе различите опсеге испод 1 GHz, зависно од региона и производа. Користе се фреквенције као што су 300, 310, 315, 390 и 433,92 MHz, али не постоји универзални опсег „300–190 MHz” за гаражна врата. Пре емитовања утврдите ознаку циљног уређаја, регулаторни регион и уочени сигнал.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Аутомобилска врата

Многи привесци за кључеве аутомобила користе **315 MHz или 433,92 MHz**, а избор зависи од регионалних правила и конструкције возила. Сама фреквенција не значи да 433 MHz има већи домет од 315 MHz: важни су и снага емитовања, ефикасност антене, модулација, осетљивост пријемника, простирање сигнала и локални прописи. У Европи се најчешће користи 433,92 MHz, док су 315 MHz уобичајене у Северној Америци и Јапану.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Напад грубом силом**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

У приказаном систему са фиксним кодом, слање сваког кода једном уместо пет пута скраћује процењено време на шест минута:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Уклањање паузе од 2 ms између сигнала скраћује трајање овог примера на приближно три минута.

Коришћењем Де Бројновог низа за преклапање потенцијалних битских низова, напад у овом примеру траје приближно осам секунди, под условом да пријемник прихвата непрекидни низ без обавезног уводног сигнала или поновног постављања оквира.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame изводи овај напад на компатибилним системима са фиксним кодом.<sup>[[5]](#references)</sup>

Захтев за **уводним сигналом спречиће оптимизацију Де Бројновим низом** , а **кôдови који се мењају спречиће овај напад** (под претпоставком да је код довољно дугачак да се не може провалити грубом силом).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Напад на фреквенцијама испод 1 GHz

Да бисте помоћу Flipper Zero-а напали ове сигнале, проверите:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Заштита кодовима који се мењају

Аутоматски отварачи гаражних врата обично користе бежични даљински управљач за отварање и затварање гаражних врата. Даљински управљач **шаље радио-фреквенцијски (RF) сигнал** отварачу гаражних врата, који покреће мотор да отвори или затвори врата.

Неко може да употреби уређај познат као хватач кодова како би пресрео RF сигнал и снимио га за каснију употребу. То се назива **напад поновним емитовањем**. Да би се спречила ова врста напада, многи савремени отварачи гаражних врата користе безбеднији метод шифровања познат као систем **кода који се мења** .

**RF сигнал се обично преноси помоћу кода који се мења**, што значи да се код мења при свакој употреби. Због тога је **теже** некоме да **пресретне** сигнал и **употреби** га за **неовлашћен** приступ гаражи.

У систему са кодом који се мења, даљински управљач и отварач гаражних врата деле **заједнички алгоритам** који **генерише нови код** сваки пут када се употреби даљински управљач. Отварач гаражних врата реагује само на **исправан код**, па је некоме много теже да добије неовлашћен приступ гаражи само снимањем кода.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Napad uskraćivanjem veze**

U suštini, osluškujete signal dugmeta i **snimate signal dok je daljinski van dometa** uređaja (recimo, automobila ili garaže). Zatim prilazite uređaju i **koristite snimljeni kod da ga otvorite**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Napad potpunim ometanjem veze

> [!CAUTION]
> Namerno radiofrekventno ometanje je nezakonito u mnogim jurisdikcijama i može da poremeti sisteme važne za bezbednost. Testove ometanja sprovodite samo u oklopljenoj, ovlašćenoj laboratoriji i u skladu sa važećim propisima o radio-frekvencijama.<sup>[[6]](#references)</sup>

Napadač bi mogao da **ometa signal u blizini vozila ili prijemnika** , tako da prijemnik ne može da dekodira kod, da zasebno snimi blokirani prenos, prekine ometanje, a zatim ponovo emituje snimljeni kod.<sup>[[2]](#references)</sup>

Žrtva će u nekom trenutku upotrebiti **ključeve da zaključa automobil**, ali će napadač do tada **snimiti dovoljno kodova za „zatvaranje vrata“** koji bi, nadamo se, mogli ponovo da se pošalju kako bi se vrata otvorila (možda će biti potrebna **promena frekvencije** jer postoje automobili koji koriste iste kodove za otključavanje i zaključavanje, ali osluškuju te dve komande na različitim frekvencijama).

> [!WARNING]
> **Ometanje funkcioniše**, ali je primetno: ako **osoba koja zaključava automobil jednostavno proveri vrata** da bi se uverila da su zaključana, primetiće da je automobil otključan. Pored toga, ako bi znali za takve napade, mogli bi da obrate pažnju na to da se pri pritisku na dugme „zaključaj“ nije čuo **zvuk** zaključavanja vrata niti su **svetla** automobila zatreperila.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Napad hvatanjem koda (poznat i kao „RollJam“)**

Ovo je **prikrivenija tehnika ometanja**. Napadač ometa signal, tako da žrtva ne može da zaključa vrata kada to pokuša, ali napadač **snima ovaj kod**. Zatim će žrtva **ponovo pokušati da zaključa automobil** pritiskom na dugme, a automobil će **snimiti ovaj drugi kod**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Odmah nakon toga, **napadač može da pošalje prvi kod** i **automobil će se zaključati** (žrtva će misliti da ga je zaključao drugim pritiskom). Zatim će napadač moći da **pošalje drugi ukradeni kod kako bi otključao** automobil (pod pretpostavkom da se **kod za „zaključavanje automobila“ može upotrebiti i za njegovo otključavanje**). Možda će biti potrebna promena frekvencije (jer postoje automobili koji koriste iste kodove za otključavanje i zaključavanje, ali osluškuju te dve komande na različitim frekvencijama).

Jedna implementacija napada RollJam iskorišćava širinu frekventnog opsega prijemnika: ometač emituje na frekvenciji dovoljno bliskoj nosećoj frekvenciji daljinskog upravljača da smanji osetljivost šireg prijemnika u vozilu, dok uži prijemnik napadača ostaje podešen na frekvenciju daljinskog i može da ga snimi. Tačno odstupanje i širina frekventnog opsega zavise od ciljnog hardvera.<sup>[[2]](#references)</sup>

> [!WARNING]
> Imajte na umu da je, prema nekim specifikacijama, **promenljivi kod samo deo** ukupnog koda koji se šalje. Na primer, poslati kod je **24-bitni ključ** , pri čemu prvih **12 bitova čini promenljivi kod**, **narednih 8 predstavlja komandu** (kao što su zaključavanje ili otključavanje), a poslednja 4 su **kontrolna suma**. Vozila koja koriste ovaj tip sistema takođe su podložna napadu, jer napadač samo treba da zameni segment sa promenljivim kodom kako bi mogao da **koristi bilo koji promenljivi kod na obe frekvencije**.

> [!CAUTION]
> Imajte na umu da će prvi i drugi kod biti poništeni ako žrtva pošalje treći kod dok napadač šalje prvi.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Napad ometanjem aktiviranja alarma

Prilikom testiranja sistema sa promenljivim kodom koji je naknadno ugrađen u automobil, **slanje istog koda dva puta** odmah je **aktiviralo alarm** i imobilajzer, stvarajući jedinstvenu priliku za **uskraćivanje usluge** . Иронично, начин за **искључивање аларма** и имобилајзера био је да се **притисне** **даљински управљач**, што је нападачу омогућавало да **непрекидно изводи DoS нападе**. Ili kombinujte ovaj napad sa **prethodnim kako biste dobili više kodova** , jer bi žrtva želela da što pre zaustavi napad.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Dokumentacija za Flipper Zero – regionalne frekvencije ispod 1 GHz](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Zaobilaženje sistema s promenljivim kodom – Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar – DEF CON 23: Vozi kao da si ga hakovao (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Kako hakovati automobil – rekonstrukcija napada RollJam pomoću uređaja YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [Izvorni kod za OpenSesame](https://github.com/samyk/opensesame)
- [6] [Upozorenje FCC-a o sprovođenju propisa – suzbijanje upotrebe ometača](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
