# <span class="translation-source-anchor" id="pcap-inspection"></span>Inspección de archivos pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** y **PCAPNG** son formatos de captura distintos; **PCAPNG es un sucesor flexible y extensible de PCAP**, pero la compatibilidad varía según la herramienta. Si una herramienta no puede leer PCAPNG, conviértelo a PCAP con Wireshark u otra herramienta compatible.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Herramientas en línea para archivos pcap

- Si el encabezado de tu pcap está **dañado**, deberías intentar **repararlo** con: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Extrae **información** y busca **malware** dentro de un pcap en [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Busca **actividad maliciosa** con [**www.virustotal.com**](https://www.virustotal.com) y [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Análisis completo de pcap desde el navegador en** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Análisis completo de pcap/PCAPNG desde el navegador con análisis local** en [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Extraer información

Las siguientes herramientas son útiles para extraer estadísticas, archivos, etc.

### Wireshark

> [!TIP]
> **Si vas a analizar un PCAP, básicamente debes saber cómo usar Wireshark**

Puedes encontrar algunos trucos de Wireshark en:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Análisis de pcap desde el navegador.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Framework Xplico

[**Xplico**](https://github.com/xplico/xplico) es una herramienta de análisis forense de redes para sistemas tipo Unix que decodifica archivos PCAP y puede extraer correos electrónicos mediante POP/IMAP/SMTP, contenido HTTP, llamadas VoIP SIP, datos FTP y datos TFTP.<sup>[[6]](#references)</sup>

**Instalar**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Ejecutar**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Accede a _**127.0.0.1:9876**_ con las credenciales _**xplico:xplico**_

Luego crea un **caso nuevo**, crea una **sesión nueva** dentro del caso y **carga el archivo pcap** .

### NetworkMiner

Al igual que Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) analiza el tráfico PCAP para extraer artefactos como archivos, imágenes, correos electrónicos y contraseñas, y agrupa información sobre los hosts; su edición gratuita está pensada principalmente para Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Puedes descargar [**NetWitness Investigator desde aquí**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Funciona en Windows)**.\
El proveedor describe el programa gratuito como una herramienta interactiva de análisis de sesiones de red para la clasificación inicial de actividades maliciosas y actualmente ofrece acceso mediante un formulario de contacto.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Los módulos documentados de BruteShark pueden analizar credenciales de HTTP, FTP, Telnet, IMAP y SMTP; exportar hashes de autenticación Kerberos, NTLM, CRAM-MD5 y HTTP-Digest para Hashcat; asignar nodos y usuarios de la red; extraer consultas DNS; reconstruir sesiones TCP/UDP y recuperar archivos.<sup>[[9]](#references)</sup>

### Capinfos

`capinfos` de Wireshark imprime por defecto un informe extenso de un archivo de captura.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` busca en las cargas útiles de los paquetes mediante expresiones regulares y acepta filtros BPF; `-I` lee un archivo de captura compatible con pcap.<sup>[[11]](#references)</sup> El ejemplo combina estas funciones para buscar una solicitud HTTP en el tráfico seleccionado.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Recuperación de archivos

El uso de técnicas habituales de recuperación de archivos puede ser útil para extraer archivos e información del pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Captura de credenciales

Puedes usar [PCredz](https://github.com/lgandx/PCredz) para analizar credenciales de un archivo PCAP almacenado o de una interfaz activa.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Comprobar exploits y malware

### Suricata

**Instalación y configuración**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Comprobar pcap**

La opción `-r` de Suricata reproduce un PCAP en modo sin conexión; en este ejemplo, `-k none` desactiva las comprobaciones de suma de verificación, `-v` aumenta el registro y `-l` selecciona el directorio de registros.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Para configurar la interfaz en vivo, la configuración IPS integrada y la sintaxis de las firmas, consulta [Instalación de Suricata y reglas](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). El flujo de trabajo con PCAP sin conexión anterior permanece aquí.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) procesa flujos HTTP de archivos PCAP, descomprime opcionalmente los flujos gzip, analiza los archivos extraídos con YARA, escribe `report.txt` y puede guardar los archivos coincidentes en un directorio.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Análisis de malware

Comprueba si puedes encontrar algún indicio de malware conocido:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Para registros estructurados en lugar de un PCAP, usa [Zeek y el análisis de conexiones de RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) y [el análisis de registros DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Otros trucos para analizar archivos pcap

Para ver una captura que contiene **exfiltración de datos sin cifrar mediante DNSCat**, consulta [Decodificación de consultas de DNSCat y recuperación de flujos](dnscat-exfiltration.md). La configuración del túnel DNSCat es una tarea aparte.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Guía del usuario de Wireshark: abrir archivos de captura](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - servicio en línea para reparar archivos pcap/pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Descripción general de VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Análisis híbrido](https://www.hybrid-analysis.com/)
- [5] [Analizador de PCAP de A-Packets](https://apackets.com/)
- [6] [Xplico - Acerca de](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Versión gratuita de NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Repositorio de BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Manual de Wireshark `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Documentación de ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Repositorio de PCredz](https://github.com/lgandx/PCredz)
- [13] [Opciones de línea de comandos de Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Repositorio de YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Documentación de `editcap` de Wireshark](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Anuncio de la API de carga de PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
