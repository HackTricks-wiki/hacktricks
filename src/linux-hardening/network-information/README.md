# <span class="translation-source-anchor" id="network-information"></span>Información de red

{{#include ../../banners/hacktricks-training.md}}

Los servicios de escucha locales, los sockets Unix y el software expuesto a la red pueden revelar rutas invisibles desde un análisis externo. Empieza por los servicios en escucha del host y el proceso propietario de cada punto de conexión.

- [Captura de tráfico, firewall y análisis del tráfico saliente](traffic-capture-and-firewall-egress.md) abarca la captura de paquetes, el filtrado, los proxies y las pruebas de conectividad.
- [Firewall Iptables y Suricata IDS/IPS](iptables-and-suricata.md) abarca ejemplos de reglas, persistencia, firmas e inspección en línea.
- [Análisis de redes locales y sockets](local-network-and-socket-triage.md) abarca los servicios de loopback, los sockets Unix y las redes de contenedores.
- [Inyección de comandos mediante sockets](socket-command-injection.md) abarca los comandos aceptados a través de sockets locales expuestos.
- Para los puntos de apoyo en dispositivos Cisco SD-WAN Manager, consulta [escalada local de privilegios en vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); su CLI de ConfD, API REST y rutas de importación propiedad de root son distintos del análisis general de sockets.

También identifica los [servicios activados por sockets](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): un daemon inactivo aún puede ser accesible a través de un socket de escucha que mantiene systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [systemd.socket — Configuración de unidades de socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
