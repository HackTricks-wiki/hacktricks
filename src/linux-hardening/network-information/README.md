# <span class="translation-source-anchor" id="network-information"></span>Informacije o mreži

{{#include ../../banners/hacktricks-training.md}}

Lokalni procesi koji osluškuju, Unix soketi i softver dostupan preko mreže mogu otkriti putanje koje nisu vidljive pri spoljašnjem skeniranju. Počnite od servisa koji osluškuju na hostu i procesa koji je vlasnik svake krajnje tačke.

- [Trijaža hvatanja saobraćaja, zaštitnog zida i izlaznog saobraćaja](traffic-capture-and-firewall-egress.md) obuhvata hvatanje paketa, filtriranje, proksije i testove povezivanja.
- [Iptables zaštitni zid i Suricata IDS/IPS](iptables-and-suricata.md) obrađuje primere pravila, trajnost, potpise i inspekciju u liniji.
- [Trijaža lokalne mreže i soketa](local-network-and-socket-triage.md) obuhvata loopback servise, Unix sokete i mreže kontejnera.
- [Ubrizgavanje komandi preko soketa](socket-command-injection.md) obuhvata komande koje se prihvataju preko izloženih lokalnih soketa.
- Za uporišta na Cisco SD-WAN Manager uređajima pogledajte [eskalaciju lokalnih privilegija u vManage-u](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); njegov ConfD CLI, REST API i putanje za uvoz u vlasništvu root-a razlikuju se od opšte trijaže utičnica.

Mapirajte i [usluge aktivirane preko utičnica](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): neaktivni demon i dalje može biti dostupan preko slušaoca koji drži systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [systemd.socket — konfiguracija socket jedinice](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
