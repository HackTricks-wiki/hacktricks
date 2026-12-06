# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Основна форензичка методологија

{{#include ../../banners/hacktricks-training.md}}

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

## <span class="translation-source-anchor" id="threat-hunting"></span>Проактивно тражење претњи


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Literatura

{{#include ../../banners/hacktricks-training.md}}
