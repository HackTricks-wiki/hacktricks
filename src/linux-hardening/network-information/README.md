# <span class="translation-source-anchor" id="network-information"></span>Мережева інформація

{{#include ../../banners/hacktricks-training.md}}

Локальні служби, що очікують на підключення, сокети Unix і програмне забезпечення, доступне з мережі, можуть відкривати шляхи, непомітні під час зовнішнього сканування. Почніть зі служб, що очікують на підключення на хості, та процесу, якому належить кожна кінцева точка.

- [Збір мережевого трафіку, брандмауер і аналіз вихідного трафіку](traffic-capture-and-firewall-egress.md) охоплюють перехоплення пакетів, фільтрацію, проксі-сервери та перевірки з’єднання.
- [Брандмауер Iptables і IDS/IPS Suricata](iptables-and-suricata.md) охоплює приклади правил, збереження налаштувань, сигнатури та перевірку трафіку в режимі inline.
- [Аналіз локальної мережі та сокетів](local-network-and-socket-triage.md) охоплює служби loopback, сокети Unix і мережі контейнерів.
- [Ін’єкція команд через сокети](socket-command-injection.md) охоплює команди, що приймаються через відкриті локальні сокети.
- Щодо закріплення в системі через пристрої Cisco SD-WAN Manager див. [підвищення привілеїв у vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); його CLI ConfD, REST API та шляхи імпорту, що належать root, відрізняються від загального аналізу сокетів.

Також перевірте [служби, активовані через сокети](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): неактивний демон усе ще може бути доступний через прослуховувач, який утримує systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [systemd.socket — налаштування сокетного модуля](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
