# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Basiese forensiese metodologie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Kies volgens bewystipe

Gebruik die **Digitale Forensika** -afdeling in die boeknavigasie, of kies ’n beginpunt vir die bewyse wat jy reeds het. Die afdelings hieronder skakel ook na platformspesifieke artefakte en wanware-ontleding.

| Bewyse of taak | Begin hier |
| --- | --- |
| Toestel- of skyfbeeld om te bekom | [Verkryging en verifiëring van beelde](image-acquisition-and-mount.md#acquisition) |
| Beeld om vir ondersoek te monteer | [Montering van beelde en hantering van vyandige lêerstelsels](image-acquisition-and-mount.md#mount) |
| Geheuestelselgeheue om te verkry | [Geheue-verkrygingsingangspunte volgens platform](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Geheuebeeld | [Ontleding van geheuestortings en Volatility](memory-dump-analysis/README.md#volatility) |
| Klein omvalstorting | [Inspeksie van minidump-omvalverslae](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Netwerkvaslegging | [PCAP-inspeksie en inligtingonttrekking](pcap-inspection/README.md#extract-information) |
| Zeek-logboeke | [Ontleding van Zeek-verbindings- en DNS-logboeke](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Windows-lêerstelsel-, toepassings- of registerbewyse | [Windows-artefakkatalogus](windows-forensics/README.md#choose-by-evidence-type) |
| Windows-gebeurtenislogboeke (EVTX) | [Logboekliggings, kykers en gebeurtenisontleding](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux-stelsel-/stawingslogboeke en -geskiedenisse | [Linux-loglêers en geskiedenisartefakte](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux systemd-joernale of ouditrekords | [Bewaring van joernale, vanlyn inspeksie en filtering](linux-log-analysis.md#systemd-journal-triage-journalctl); [auditd-toeskrywing en soektogte volgens sleutel](linux-log-analysis.md#audit-framework-triage-auditd) |
| Lêerveranderinge of basislyn-afwyking | [Lêerintegriteitsmonitering (FIM) en basislynvergelyking](file-integrity-monitoring.md#baseline) |
| Herwonne toepassing- of lêerformaatartefak | [Inspeksie volgens sagteware- en lêertipe](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Skep en monteer ’n beeld


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Wanware-analise

Dit **is nie noodwendig die eerste stap wat jy moet uitvoer sodra jy die beeld het nie**. Maar jy kan hierdie wanware-ontledingstegnieke onafhanklik gebruik as jy ’n lêer, ’n lêerstelselbeeld, ’n geheuebeeld, ’n pcap... het, daarom is dit goed om **hierdie aksies in gedagte te hou**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Inspekteer ’n beeld

as jy ’n **forensiese beeld** van ’n toestel kry, kan jy begin om die partisies en lêerstelsel wat gebruik word te **ontleed** en moontlik **te herwin** **interessante lêers** (selfs dié wat uitgevee is). Lees hoe by:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Afhangend van die bedryfstelsels en selfs die platform, moet daar na verskillende interessante artefakte gesoek word:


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

Vir ’n geslote Android-toestel, verkrygingsroetes en geheuebeelding, sien [Android-forensiese ondersoek](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Diepgaande ondersoek van spesifieke lêertipes en sagteware

As jy ’n baie **verdagte** **lêer** het, kan verskeie **truuks** nuttig wees, **afhangend van die lêertipe en sagteware** waarmee dit geskep is.\
Lees die volgende bladsy om ’n paar interessante truuks te leer:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Vir ’n beeld, oudiolêer, dokument of ander herwinde lêer wat moontlik data versteek, gebruik die [triage-werkvloei vir steganografie](../../stego/workflow/README.md#quick-triage-checklist) voordat jy formaatspesifieke onttrekking uitvoer.

Ek wil spesiale vermelding maak van die bladsy:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Inspeksie van geheuestorting


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap-inspeksie


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Anti-forensiese tegnieke**

Hou die moontlike gebruik van anti-forensiese tegnieke in gedagte:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Lêerintegriteitmonitering en basislyne


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

{{#include ../../banners/hacktricks-training.md}}
