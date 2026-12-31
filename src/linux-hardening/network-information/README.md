# <span class="translation-source-anchor" id="network-information"></span>Informacje o sieci

{{#include ../../banners/hacktricks-training.md}}

Lokalne usługi nasłuchujące, gniazda Unix i oprogramowanie udostępniające usługi w sieci mogą ujawniać ścieżki niewidoczne podczas skanowania z zewnątrz. Zacznij od sprawdzenia usług nasłuchujących na hoście oraz procesów obsługujących poszczególne punkty końcowe.

- [Przechwytywanie ruchu, zapora sieciowa i analiza ruchu wychodzącego](traffic-capture-and-firewall-egress.md) obejmuje przechwytywanie pakietów, filtrowanie, serwery proxy i testy łączności.
- [Zapora Iptables i system IDS/IPS Suricata](iptables-and-suricata.md) obejmuje przykłady reguł, trwałość konfiguracji, sygnatury i inspekcję inline.
- [Analiza lokalnej sieci i gniazd](local-network-and-socket-triage.md) obejmuje usługi dostępne przez interfejs loopback, gniazda Unix i sieci kontenerów.
- [Wstrzykiwanie poleceń przez gniazda](socket-command-injection.md) obejmuje polecenia przyjmowane przez udostępnione lokalnie gniazda.
- W przypadku footholdów na urządzeniach Cisco SD-WAN Manager zobacz [eskalację uprawnień lokalnie w vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); jego interfejs CLI ConfD, REST API i ścieżki importu należące do roota różnią się od ogólnej analizy gniazd.

Uwzględnij też [usługi aktywowane przez gniazda](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): nieaktywny demon może być nadal osiągalny przez nasłuchiwany port utrzymywany przez systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [systemd.socket — konfiguracja jednostki gniazda](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
