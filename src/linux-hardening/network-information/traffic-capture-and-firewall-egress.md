# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Captura de tráfico, firewall y análisis de salida

{{#include ../../banners/hacktricks-training.md}}

Después de localizar [los servicios de escucha locales y los sockets Unix](local-network-and-socket-triage.md), inspecciona qué interfaces transportan su tráfico y qué reglas de firewall o proxy afectan su accesibilidad. Un servicio limitado a loopback puede transportar encabezados HTTP confidenciales aunque no sea accesible desde otro host.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Comprueba los permisos de captura y elige una interfaz

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

Es posible que `dumpcap` tenga capacidades de captura de paquetes aunque el usuario actual no tenga acceso a sudo. Comprueba las capacidades reales del ejecutable y los permisos del grupo. Captura solo la interfaz, la duración y el filtro estrictamente necesarios; una captura puede contener credenciales o datos personales.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` reconstruye flujos TCP en texto sin cifrar; `tshark` puede filtrar y extraer campos de una captura. Para el tráfico TLS, el descifrado requiere claves del extremo o un cliente compatible configurado con `SSLKEYLOGFILE` antes de establecer la conexión. La [página de análisis de la red local](local-network-and-socket-triage.md#tls-key-logging) muestra ese flujo de trabajo. No consideres que una captura cifrada sea texto sin cifrar legible.

Los artefactos de incidentes almacenados pueden cambiar esa evaluación. Un [volcado de memoria de Linux es una imagen de la memoria del proceso](https://man7.org/linux/man-pages/man5/core.5.html), que puede conservar una clave de sesión; si un volcado legible y una captura de paquetes proceden del mismo proceso y de la misma sesión, un analista podría descifrar ese tráfico. Primero inventaría las rutas y los permisos de los artefactos; después verifica por separado la identidad del proceso, la hora de la captura, el protocolo y el formato de la clave. El tráfico descifrado o un archivo recuperado son indicios de divulgación, no pruebas de acceso a otra cuenta: cualquier fragmento de clave SSH aún debe reconstruirse, cotejarse con la clave pública correspondiente y ser aceptado por la política SSH de esa cuenta. Evita incluir volcados del contenido de la memoria o cargas útiles de capturas en resultados generales de enumeración.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Identifica las capas del firewall

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` y `iptables` pueden estar disponibles mediante herramientas envoltorio de la distribución, como UFW o firewalld. Lee las reglas activas y la configuración persistente de la herramienta envoltorio; una regla visible en una representación puede haber sido generada por otra herramienta. Antes de atribuir el bloqueo de un servicio a una regla concreta, inspecciona la interfaz, la dirección, el origen, el destino, el protocolo, el puerto y el estado de la conexión. Consulta [revisión de reglas de nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) para ver un ejemplo específico.

Para consultar las reglas, ve a [cadenas, filtrado y persistencia de iptables](iptables-and-suricata.md#iptables). Para la instalación, configuración en línea y firmas de IDS/IPS, consulta [configuración y reglas de Suricata](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Prueba el tráfico de salida y el comportamiento del proxy

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Distingue los fallos de DNS de los fallos de TCP, TLS o del proxy. Prueba el destino y el protocolo específicos pertinentes para la evaluación; la accesibilidad mediante ICMP no implica que se permita TCP o UDP. Si hay un proxy configurado, compara la solicitud que debería pasar por el proxy con una solicitud al mismo destino que aplique las reglas de `no_proxy`. Un reenvío de puerto local también puede hacer que un servicio de loopback esté disponible en otro lugar, así que revisa los servicios de escucha activos y los túneles SSH cuando la información del firewall no coincida con la exposición observada.
{{#include ../../banners/hacktricks-training.md}}
