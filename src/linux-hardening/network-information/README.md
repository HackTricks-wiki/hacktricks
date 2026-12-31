# <span class="translation-source-anchor" id="network-information"></span>Informations réseau

{{#include ../../banners/hacktricks-training.md}}

Les services en écoute localement, les sockets Unix et les logiciels accessibles depuis le réseau peuvent exposer des chemins invisibles lors d’une analyse externe. Commencez par examiner les services en écoute de l’hôte et le processus propriétaire de chaque point de terminaison.

- [Capture du trafic, pare-feu et diagnostic de la sortie réseau](traffic-capture-and-firewall-egress.md) couvre la capture de paquets, le filtrage, les proxys et les tests de connectivité.
- [Pare-feu iptables et IDS/IPS Suricata](iptables-and-suricata.md) couvre des exemples de règles, la persistance, les signatures et l’inspection en ligne.
- [Diagnostic du réseau local et des sockets](local-network-and-socket-triage.md) couvre les services de bouclage, les sockets Unix et les réseaux de conteneurs.
- [Injection de commandes via des sockets](socket-command-injection.md) couvre les commandes acceptées par des sockets locaux exposés.
- Pour les accès initiaux aux appliances Cisco SD-WAN Manager, voir [Élévation de privilèges locale dans vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md) ; son interface de ligne de commande ConfD, son API REST et ses chemins d’importation détenus par root sont distincts du triage général des sockets.

Faites également l’inventaire des [services activés par socket](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access) : un démon inactif peut tout de même être accessible via un écouteur géré par systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [systemd.socket — Configuration d’une unité socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
