# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Analiza memorijskog dump-a

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Izaberite prema dokazima ili zadatku

Izaberite putanju analize za dokaze koje već imate ili pratite veze za prikupljanje specifične za platformu. Preduslovi i ograničenja prikupljanja navedeni su u svakom postupku.

| Dokaz ili zadatak | Počnite ovde |
| --- | --- |
| Pribavljena slika sistemske memorije | [Pregled Volatility-ja](#volatility) i [simboli i profili operativnih sistema](volatility-cheatsheet.md#os-profiles) |
| Mali ispis pada sistema | [Pregled izveštaja o padu sistema u formatu minidump](#mini-dump-crash-report) |
| Pribavljanje memorije sa aktivnog Linux sistema | [Pribavljanje pomoću LiME-a, odgovarajuća zaglavlja kernela i izlazni formati](../linux-forensics.md#memory-dump) |
| Pribavljanje fizičke memorije Android uređaja | [Pribavljanje pomoću LiME-a i preduslovi za uređaj/kernel](../android-forensics.md#memory) |
| Pribavljanje fizičke memorije sa podržanog starijeg Intel Mac računara | [Postupak za osxpmem i ograničenja savremenog macOS-a](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Pravljenje snimka jezgra macOS procesa | [LLDB dump procesa i preduslovi za njegovo povezivanje](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Pravljenje ili pregled snimka hipa/virtuelne memorije macOS-a | [Pravljenje snimka `.memgraph`, pregled van mreže i diferencijalna trijaža](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility je okvir otvorenog koda za analizu memorijskih dump-ova**. Ovaj Python alat analizira dump-ove iz eksternih izvora ili VMware virtuelnih mašina i identifikuje podatke kao što su procesi i lozinke na osnovu profila operativnog sistema iz dump-a. Može se proširivati dodacima, što ga čini veoma svestranim za forenzičke istrage.<sup>[[1]](#references)[[2]](#references)</sup>

[**Ovde pronađite podsetnik**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Извештај о паду у облику мини-дампа

Када је дамп мали (само неколико KB, можда неколико MB), можда је реч о извештају о паду у облику мини-дампа, а не о комплетном дампу меморије.<sup>[[3]](#references)</sup>

![Volatility — извештај о паду у облику мини-дампа: мала датотека дампа препозната као извештај о паду типа Mini DuMP](<../../../images/image (532).png>)

Ако имате инсталиран Visual Studio, можете да отворите ову датотеку и погледате основне информације, као што су назив процеса, архитектура, детаљи о изузетку и учитани модули:<sup>[[4]](#references)</sup>

![Volatility — извештај о паду у облику мини-дампа: ако имате инсталиран Visual Studio, можете да отворите ову датотеку и видите неке основне информације, попут назива процеса, архитектуре, информација о изузетку и...](<../../../images/image (263).png>)

Такође можете да прегледате изузетак и видите асемблерски код модула.<sup>[[4]](#references)</sup>

![Панел Actions у програму Visual Studio за мини-дамп, са опцијама за изворно отклањање грешака и подешавање путања симбола](<../../../images/image (142).png>)

![Асемблерски код инструкција из изузетка мини-дампа у програму Visual Studio](<../../../images/image (610).png>)

У сваком случају, Visual Studio није најбољи алат за детаљну анализу дампа.

Требало би да га **отворите** помоћу програма **IDA** или **Radare** да бисте га детаљно **анализирали**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Повезани PCAP докази

Почните да **тражите** **малвер** унутар PCAP датотеке. Користите **алате** наведене у одељку [**Анализа малвера**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Употреба програма Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Датотеке мини-дампа](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Коришћење датотека дампа у програму за отклањање грешака Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
