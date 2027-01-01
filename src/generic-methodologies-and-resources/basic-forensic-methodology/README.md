# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Основна форензичка методологија

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Izaberite prema vrsti dokaza

Koristite odeljak **Digitalna forenzika** u navigaciji knjige ili izaberite početnu tačku za dokaze koje već imate. Odeljci u nastavku sadrže i veze ka artefaktima specifičnim za određene platforme i analizi zlonamernog softvera.

| Dokaz ili zadatak | Počnite ovde |
| --- | --- |
| Uređaj ili slika diska koju treba pribaviti | [Pribavljanje i verifikacija slike](image-acquisition-and-mount.md#acquisition) |
| Slika koju treba montirati radi ispitivanja | [Montiranje slika i rukovanje neprijateljskim sistemima datoteka](image-acquisition-and-mount.md#mount) |
| Prikupljanje memorije iz sistema uživo | [Tačke za pokretanje prikupljanja memorije po platformama](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Slika memorije | [Analiza memorijskih ispisa i Volatility](memory-dump-analysis/README.md#volatility) |
| Mali ispis pada sistema | [Pregled izveštaja o padu sistema u formatu minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Mrežni zapis | [Pregled PCAP zapisa i izdvajanje informacija](pcap-inspection/README.md#extract-information) |
| Zeek dnevnici | [Analiza Zeek dnevnika veza i DNS-a](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Dokazi iz Windows sistema datoteka, aplikacija ili registra | [Katalog Windows artefakata](windows-forensics/README.md#choose-by-evidence-type) |
| Windows dnevnici događaja (EVTX) | [Lokacije dnevnika, pregledači i analiza događaja](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux sistemski/evidencioni dnevnici i istorija | [Linux datoteke dnevnika i artefakti istorije](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux systemd dnevnici ili zapisi revizije | [Čuvanje dnevnika, pregledanje van mreže i filtriranje](linux-log-analysis.md#systemd-journal-triage-journalctl); [pripisivanje događaja u auditd-u i pretrage po ključu](linux-log-analysis.md#audit-framework-triage-auditd) |
| Promene datoteka ili odstupanje od osnovne vrednosti | [Praćenje integriteta datoteka (FIM) i poređenje sa osnovnom vrednošću](file-integrity-monitoring.md#baseline) |
| Oporavljeni artefakt aplikacije ili formata datoteke | [Pregled specifičan za softver i tip datoteke](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Прављење и монтирање слике


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Analiza zlonamernog softvera

Ово **није нужно први корак који треба предузети када већ имате слику**. Али ове технике анализе злонамерног софтвера можете користити и независно ако имате датотеку, слику система датотека, меморијску слику, PCAP... зато је добро да **имате ове поступке на уму**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Преглед слике

ако вам је дата **форензичка слика** уређаја, можете почети да **анализирате партиције и коришћени систем датотека** и да **опорављате** потенцијално **занимљиве датотеке** (чак и обрисане). Сазнајте како:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

У зависности од оперативних система, па чак и платформе, треба тражити различите занимљиве артефакте:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

За закључан Android уређај, начине прибављања података и прављење меморијске слике погледајте [форензику Android уређаја](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Детаљан преглед одређених типова датотека и софтвера

Ако имате веома **сумњиву** **датотеку**, онда, **у зависности од типа датотеке и софтвера** који ју је направио, може бити корисно применити неколико **трикова** .\
Прочитајте следећу страницу да бисте сазнали неке занимљиве трикове:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

За слику, аудио-запис, документ или другу опорављену датотеку у којој се можда крију подаци, користите [ток рада за почетну проверу стеганографије](../../stego/workflow/README.md#quick-triage-checklist) пре издвајања података специфичног за формат.

Желим посебно да истакнем страницу:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Преглед меморијског дампа


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Преглед PCAP-а


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Антифорензичке технике**

Имајте на уму могућу употребу антифорензичких техника:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Nadgledanje integriteta datoteka i osnovne vrednosti


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Literatura

{{#include ../../banners/hacktricks-training.md}}
