# <span class="translation-source-anchor" id="network-information"></span>Informazioni di rete

{{#include ../../banners/hacktricks-training.md}}

I listener locali, i socket Unix e i software accessibili dalla rete possono esporre percorsi invisibili da una scansione esterna. Inizia dai servizi in ascolto sull’host e dal processo proprietario di ciascun endpoint.

- [Analisi del traffico, del firewall e dell’uscita](traffic-capture-and-firewall-egress.md) tratta l’acquisizione dei pacchetti, il filtraggio, i proxy e i test di connettività.
- [Firewall Iptables e IDS/IPS Suricata](iptables-and-suricata.md) tratta esempi di regole, persistenza, firme e ispezione in linea.
- [Analisi della rete locale e dei socket](local-network-and-socket-triage.md) tratta i servizi di loopback, i socket Unix e le reti dei container.
- [Iniezione di comandi tramite socket](socket-command-injection.md) tratta i comandi accettati tramite socket locali esposti.
- Per gli accessi iniziali agli appliance Cisco SD-WAN Manager, consulta [l’escalation dei privilegi locali in vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); la sua CLI ConfD, l’API REST e i percorsi di importazione di proprietà di root sono distinti dall’analisi generale dei socket.
{{#include ../../banners/hacktricks-training.md}}
