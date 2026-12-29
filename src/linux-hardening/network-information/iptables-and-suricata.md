# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Firewall de iptables e IDS/IPS de Suricata

{{#include ../../banners/hacktricks-training.md}}

Para filtrar paquetes en Linux y realizar inspecciones en línea, consulta las secciones sobre iptables y Suricata a continuación. Para comprobar la accesibilidad del host, empieza por [el análisis del firewall y del tráfico de salida](traffic-capture-and-firewall-egress.md#identify-firewall-layers); para las capturas almacenadas, usa [la inspección sin conexión de PCAP con Suricata](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata).

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Cadenas

En iptables, cada cadena es una lista secuencial de reglas que comparan paquetes. La tabla `filter` predeterminada tiene las cadenas integradas `INPUT`, `FORWARD` y `OUTPUT`; puede haber otras tablas, como `nat`, según la configuración del kernel y los módulos cargados.<sup>[[1]](#references)</sup>

- **Cadena de entrada**: se utiliza para gestionar el comportamiento de las conexiones entrantes.
- **Cadena de reenvío**: se utiliza para gestionar las conexiones entrantes que no están destinadas al sistema local. Esto es habitual en los dispositivos que actúan como routers, donde los datos recibidos deben reenviarse a otro destino. Esta cadena es relevante principalmente cuando el sistema participa en el enrutamiento, la traducción NAT u otras actividades similares.
- **Cadena de salida**: se dedica a regular las conexiones salientes.

Estas cadenas garantizan el procesamiento ordenado del tráfico de red y permiten especificar reglas detalladas que rigen el flujo de datos hacia un sistema, a través de él y desde él.

Los ejemplos de coincidencia de cadenas usan la coincidencia estándar `string`; la coincidencia distingue entre mayúsculas y minúsculas, a menos que se indique `--icase`, y `--algo` selecciona la estrategia de búsqueda BM o KMP.<sup>[[2]](#references)</sup>

```bash
# Delete all rules
iptables -F

# List all rules
iptables -L
iptables -S

# Block IP addresses & ports
iptables -I INPUT -s ip1,ip2,ip3 -j DROP
iptables -I INPUT -p tcp --dport 443 -j DROP
iptables -I INPUT -s ip1,ip2 -p tcp --dport 443 -j DROP

# String based drop
## Strings are case sensitive (pretty easy to bypass if you want to check an SQLi for example)
iptables -I INPUT -p tcp --dport <port_listening> -m string --algo bm --string '<payload>' -j DROP
iptables -I OUTPUT -p tcp --sport <port_listening> -m string --algo bm --string 'CTF{' -j DROP
## You can also check for the hex, base64 and double base64 of the expected CTF flag chars

# Drop every input port except some
iptables -P INPUT DROP # Default to drop
iptables -I INPUT -p tcp --dport 8000 -j ACCEPT
iptables -I INPUT -p tcp --dport 443 -j ACCEPT


# Persist Iptables
## Debian/Ubuntu:
apt-get install iptables-persistent
iptables-save > /etc/iptables/rules.v4
ip6tables-save > /etc/iptables/rules.v6
iptables-restore < /etc/iptables/rules.v4
##RHEL/CentOS:
iptables-save > /etc/sysconfig/iptables
ip6tables-save > /etc/sysconfig/ip6tables
iptables-restore < /etc/sysconfig/iptables
```

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Loopback, estado de la conexión y políticas predeterminadas

```bash
#Delete curent rules and chains
iptables --flush
iptables --delete-chain

#allow loopback
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

#drop ICMP
iptables -A INPUT -p icmp -m icmp --icmp-type any -j DROP
iptables -A OUTPUT -p icmp -j DROP

#allow established connections
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT

#allow ssh, http, https, dns
iptables -A INPUT -s 10.10.10.10/24 -p tcp -m tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 443 -j ACCEPT
iptables -A INPUT -p udp -m udp --sport 53 -j ACCEPT
iptables -A INPUT -p tcp -m tcp --sport 53 -j ACCEPT
iptables -A OUTPUT -p udp -m udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp -m tcp --dport 53 -j ACCEPT

#default policies
iptables -P INPUT DROP
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
```

## Suricata

### <span class="translation-source-anchor" id="install--config"></span>Instalación y configuración

Los comandos de paquetes que aparecen a continuación varían según la distribución y su versión; la guía oficial de instalación documenta el PPA de Ubuntu, los backports de Debian, los paquetes RPM y la gestión del servicio systemd.<sup>[[3]](#references)</sup>

```bash
# Package installation details vary by distribution and release; see References.
# Ubuntu
add-apt-repository ppa:oisf/suricata-stable
apt-get update
apt-get install suricata

# Debian
echo "deb http://http.debian.net/debian buster-backports main" > \
    /etc/apt/sources.list.d/backports.list
apt-get update
apt-get install suricata -t buster-backports

# CentOS
yum install epel-release
yum install suricata

# Get rules
suricata-update update-sources
suricata-update list-sources #List sources of the rules
suricata-update enable-source et/open #Add et/open rulesets
suricata-update
## To use the dowloaded rules update the following line in /etc/suricata/suricata.yaml
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

# Run
## Add rules in /etc/suricata/rules/suricata.rules
systemctl start suricata
suricata -c /etc/suricata/suricata.yaml -i eth0


# Reload rules
suricatasc -c ruleset-reload-nonblocking

# Validate suricata config
suricata -T -c /etc/suricata/suricata.yaml -v

# Configure Suricata as an IPS
## Config drop to generate alerts
## Search for the following lines in /etc/suricata/suricata.yaml and remove comments:
- drop:
    alerts: yes
    flows: all

## Forward all packages to the queue where suricata can act as IPS
iptables -I INPUT -j NFQUEUE
iptables -I OUTPUT -j NFQUEUE

## Start suricata in IPS mode
suricata -c /etc/suricata/suricata.yaml  -q 0
### or modify the service config file as:
systemctl edit suricata.service

[Service]
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid -q 0 -vvv
Type=simple

systemctl daemon-reload
```

La secuencia de `suricata-update` sigue el flujo de trabajo documentado de Suricata para obtener, enumerar, habilitar y cargar fuentes de reglas.<sup>[[4]](#references)</sup> El comando `suricatasc` anterior es un método documentado para recargar reglas de forma no bloqueante mediante un socket Unix.<sup>[[8]](#references)</sup> Las reglas de NFQUEUE envían a Suricata el tráfico local de entrada y salida, mientras que `-q 0` selecciona la cola 0 para el procesamiento en línea.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Definiciones de reglas

Una regla o firma de Suricata consta de tres partes.<sup>[[5]](#references)</sup>

- La **acción** especifica qué ocurre cuando coincide la firma.
- El **encabezado** selecciona el protocolo, las direcciones IP, los puertos y la dirección.
- Las **opciones de la regla** definen los detalles específicos de la coincidencia.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Las acciones válidas son**

- alert - generar una alerta
- pass - detener la inspección adicional del paquete
- **drop** - descartar el paquete y generar una alerta
- **reject** - enviar un error RST/ICMP de destino inaccesible al remitente del paquete coincidente.
- rejectsrc - igual que _reject_
- rejectdst - enviar un paquete de error RST/ICMP al destinatario del paquete coincidente.
- rejectboth - enviar paquetes de error RST/ICMP a ambos lados de la comunicación.

#### <span class="translation-source-anchor" id="protocols"></span>**Protocolos**

- tcp (para tráfico tcp)
- udp
- icmp
- ip (ip significa «todos» o «cualquiera»)
- _protocolos de capa 7_: http, ftp, tls, smb, dns, ssh y otros.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Direcciones de origen y destino

Suricata admite rangos de IP, negación y listas de direcciones agrupadas.<sup>[[5]](#references)</sup>

| Ejemplo                       | Significado                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | Todas las direcciones IP excepto 1.1.1.1             |
| !\[1.1.1.1, 1.1.1.2]          | Todas las direcciones IP excepto 1.1.1.1 y 1.1.1.2 |
| $HOME_NET                     | Tu configuración de HOME_NET en yaml         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET y no HOME_NET            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24 excepto 10.0.0.5          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Puertos de origen y destino

Suricata admite rangos de puertos, negación y listas de puertos.<sup>[[5]](#references)</sup>

| Ejemplo         | Significado                                |
| --------------- | -------------------------------------- |
| cualquiera             | cualquier dirección                            |
| \[80, 81, 82]   | puertos 80, 81 y 82                     |
| \[80: 82]       | Rango del 80 al 82                  |
| \[1024: ]       | Del 1024 hasta el número de puerto más alto |
| !80             | Todos los puertos excepto el 80                      |
| \[80:100,!99]   | Rango del 80 al 100, excepto el 99 |
| \[1:80,!\[2,4]] | Rango del 1 al 80, excepto los puertos 2 y 4  |

#### <span class="translation-source-anchor" id="direction"></span>Dirección

Las reglas de Suricata pueden especificar la dirección de comunicación que se evalúa.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Palabras clave

Los ejemplos siguientes utilizan palabras clave de reglas de Suricata, incluidos metadatos y opciones de IP, ICMP, carga útil y capa de aplicación; la documentación oficial de reglas enumera estas familias y su sintaxis.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
# Meta Keywords
msg: "description"; #Set a description to the rule
sid:123 #Set a unique ID to the rule
rev:1 #Rule revision number
config classification: not-suspicious,Not Suspicious Traffic,3 #Classify
reference: url, www.info.com #Reference
priority:1; #Set a priority
metadata: key value, key value; #Extra metadata

# Filter by geolocation
geoip: src,RU;

# ICMP type & Code
itype:<10;
icode:0

# Filter by string
content: "something"
content: |61 61 61| #Hex: AAA
content: "http|3A|//" #Mix string and hex
content: "abc"; nocase; #Case insensitive
reject tcp any any -> any any (msg: "php-rce"; content: "eval"; nocase; metadata: tag php-rce; sid:101; rev: 1;)

# Replaces string
## Content and replace string must have the same length
## The replace modifier is IPS-only and operates on individual packets
content:"abc"; replace: "def"
alert tcp any any -> any any (msg: "flag replace"; content: "CTF{a6st"; replace: "CTF{u798"; nocase; sid:100; rev: 1;)
## The replace works in both input and output packets
## But it only modifies the first match

# Filter by regex
pcre:"/<regex>/opts"
pcre:"/NICK .*USA.*[0-9]{3,}/i"
drop tcp any any -> any any (msg:"regex"; pcre:"/CTF\{[\w]{3}/i"; sid:10001;)

# Other examples
## Drop by port
drop tcp any any -> any 8000 (msg:"8000 port"; sid:1000;)
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [iptables(8) — página del manual de Linux](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — página del manual de Linux](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Instalación — documentación de Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Administración de reglas con Suricata-Update — documentación de Suricata 8.0.1](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Formato de las reglas — documentación de Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Palabras clave de carga útil — Documentación de Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Configuración de IPS/en línea para Linux — Documentación de Suricata 7.0.15](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Recargas de reglas — Documentación de Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Reglas de Suricata — Documentación de Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
