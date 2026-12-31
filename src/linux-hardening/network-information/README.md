# <span class="translation-source-anchor" id="network-information"></span>Netzwerkinformationen

{{#include ../../banners/hacktricks-training.md}}

Lokale Listener, Unix-Sockets und netzwerkseitig erreichbare Software können Pfade offenlegen, die bei einem externen Scan nicht sichtbar sind. Beginnen Sie mit den lauschenden Diensten des Hosts und dem Prozess, dem jeder Endpunkt gehört.

- [Analyse von Datenverkehr, Firewall und ausgehendem Datenverkehr](traffic-capture-and-firewall-egress.md) behandelt Paketerfassung, Filterung, Proxys und Verbindungstests.
- [Iptables-Firewall und Suricata-IDS/IPS](iptables-and-suricata.md) behandelt Regelbeispiele, Persistenz, Signaturen und Inline-Inspektion.
- [Analyse lokaler Netzwerke und Sockets](local-network-and-socket-triage.md) behandelt Loopback-Dienste, Unix-Sockets und Containernetzwerke.
- [Befehlsinjektion über Sockets](socket-command-injection.md) behandelt Befehle, die über exponierte lokale Sockets angenommen werden.
- Für Angriffswege über Cisco-SD-WAN-Manager-Appliances siehe [vManage: lokale Rechteausweitung](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); die ConfD-CLI, die REST-API und root-eigene Importpfade unterscheiden sich von der allgemeinen Socket-Analyse.

Ordne auch [socket-aktivierte Dienste](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access) ein: Ein inaktiver Daemon kann weiterhin über einen von systemd gehaltenen Listener erreichbar sein.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [systemd.socket – Konfiguration der Socket-Unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
