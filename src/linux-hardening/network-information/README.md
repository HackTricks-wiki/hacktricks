# <span class="translation-source-anchor" id="network-information"></span>Informacje o sieci

{{#include ../../banners/hacktricks-training.md}}

Lokalne usługi nasłuchujące, gniazda Unix i oprogramowanie udostępniające usługi w sieci mogą ujawniać ścieżki niewidoczne podczas skanowania z zewnątrz. Zacznij od sprawdzenia usług nasłuchujących na hoście oraz procesów obsługujących poszczególne punkty końcowe.

- [Przechwytywanie ruchu, zapora sieciowa i analiza ruchu wychodzącego](traffic-capture-and-firewall-egress.md) obejmuje przechwytywanie pakietów, filtrowanie, serwery proxy i testy łączności.
- [Zapora Iptables i system IDS/IPS Suricata](iptables-and-suricata.md) obejmuje przykłady reguł, trwałość konfiguracji, sygnatury i inspekcję inline.
- [Analiza lokalnej sieci i gniazd](local-network-and-socket-triage.md) obejmuje usługi dostępne przez interfejs loopback, gniazda Unix i sieci kontenerów.
- [Wstrzykiwanie poleceń przez gniazda](socket-command-injection.md) obejmuje polecenia przyjmowane przez udostępnione lokalnie gniazda.
- W przypadku uzyskania dostępu do urządzenia Cisco SD-WAN Manager zapoznaj się z tematem [eskalacja uprawnień lokalnych w vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); interfejs CLI ConfD, interfejs REST API i ścieżki importu należące do użytkownika root różnią się od typowej analizy gniazd.
{{#include ../../banners/hacktricks-training.md}}
