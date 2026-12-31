# <span class="translation-source-anchor" id="network-information"></span>Netwerkinligting

{{#include ../../banners/hacktricks-training.md}}

Plaaslike luisterdienste, Unix-sokke en netwerkgerigte sagteware kan paaie blootstel wat nie vanaf ’n eksterne skandering sigbaar is nie. Begin met die gasheer se luisterdienste en die proses wat elke eindpunt besit.

- [Verkeersvaslegging-, brandmuur- en uitgaande-verkeer-triage](traffic-capture-and-firewall-egress.md) dek pakkievaslegging, filtering, instaanbedieners en verbindingstoetse.
- [Iptables-brandmuur en Suricata IDS/IPS](iptables-and-suricata.md) dek reëlvoorbeelde, volharding, handtekeninge en inlyninspeksie.
- [Triagering van plaaslike netwerke en sokke](local-network-and-socket-triage.md) dek teruglusdienste, Unix-sokke en houernetwerke.
- [Opdrag-inspuiting via sokke](socket-command-injection.md) dek opdragte wat deur blootgestelde plaaslike sokke aanvaar word.
- Vir Cisco SD-WAN Manager-toestelfootholds, sien [vManage plaaslike voorregteverhoging](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); die ConfD-CLI, REST-API en invoerpaaie in root se besit verskil van algemene sokketriage.

Karteer ook [sokgeaktiveerde dienste](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): ’n onaktiewe daemon kan steeds bereikbaar wees via ’n luisteraansluiting wat deur systemd gehou word.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [systemd.socket — Sokkeenheidkonfigurasie](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
