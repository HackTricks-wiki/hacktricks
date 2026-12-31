# <span class="translation-source-anchor" id="network-information"></span>Informazioni di rete

{{#include ../../banners/hacktricks-training.md}}

I listener locali, i socket Unix e i software accessibili dalla rete possono esporre percorsi invisibili da una scansione esterna. Inizia dai servizi in ascolto sull’host e dal processo proprietario di ciascun endpoint.

- [Analisi del traffico, del firewall e dell’uscita](traffic-capture-and-firewall-egress.md) tratta l’acquisizione dei pacchetti, il filtraggio, i proxy e i test di connettività.
- [Firewall Iptables e IDS/IPS Suricata](iptables-and-suricata.md) tratta esempi di regole, persistenza, firme e ispezione in linea.
- [Analisi della rete locale e dei socket](local-network-and-socket-triage.md) tratta i servizi di loopback, i socket Unix e le reti dei container.
- [Iniezione di comandi tramite socket](socket-command-injection.md) tratta i comandi accettati tramite socket locali esposti.
- Per i punti d’appoggio sull’appliance Cisco SD-WAN Manager, consulta [vManage local privilege escalation](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); la sua CLI ConfD, l’API REST e i percorsi di importazione di proprietà di root sono distinti dall’analisi generale dei socket.

Mappa anche i [servizi attivati tramite socket](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): un demone inattivo può comunque essere raggiungibile tramite un listener mantenuto da systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [systemd.socket — Configurazione delle unità socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
