# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Análisis de pcap de DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Si tienes un PCAP con datos **exfiltrados mediante DNSCat** (sin cifrar), quizá puedas recuperar el contenido exfiltrado.

Para la tarea independiente de configurar un túnel de comando y control con DNSCat2, consulta [Túnel DNS con DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). La decodificación que se muestra a continuación se aplica al tráfico capturado sin cifrar.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Decodificar consultas de clientes sin cifrar

El [análisis de BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) recuperó un PNG decodificando etiquetas de consulta, omitiendo metadatos del protocolo y eliminando retransmisiones. La comparación de cargas útiles adyacentes era un atajo específico de esa captura, no un reensamblado general del flujo.<sup>[[2]](#references)</sup>

En un paquete **`MSG` sin cifrar (`message_type = 0x01`)**, los primeros 9 bytes decodificados son `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) y `ack` (2); todos los campos multibyte usan el orden de bytes de red. Solo los bytes posteriores a esta cabecera son datos del flujo. No apliques esta disposición a `SYN`, `FIN` ni a cuerpos cifrados.<sup>[[1]](#references)[[4]](#references)</sup>

Primero, aísla el tráfico de un cliente con el [flujo de trabajo de filtrado de Wireshark](wireshark-tricks.md#filters) y, después, establece la ruta de captura y el dominio del túnel más abajo. El ejemplo de Python 3 genera un **inventario de fragmentos** separado por tabuladores, conserva las cargas útiles binarias en formato hexadecimal y selecciona las consultas con `DNS.qr == 0`, en lugar de inferir la dirección por la ausencia de registros de respuesta.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: inspeccionar fragmentos MSG sin cifrar sin descartar retransmisiones</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

Este ejemplo presupone mensajes DNS completos y el formato de consulta `<encoded-data>.<domain>`. Las consultas en modo directo pueden usar en su lugar `dnscat.<encoded-data>`. La extracción exclusiva de consultas no recupera los datos del servidor al cliente incluidos en las respuestas DNS, cuyo encuadre depende del tipo de registro.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Reensamblar antes de extraer archivos

Las cargas útiles idénticas pueden ser válidas en distintos desplazamientos del flujo, por lo que deduplicar solo por contenido puede corromper un archivo recuperado.<sup>[[6]](#references)</sup> Usa en su lugar los campos de sesión y secuencia del protocolo:<sup>[[1]](#references)[[8]](#references)</sup>

- Mantén separados cada extremo/dominio, período de actividad de la sesión y dirección. Usa el intercambio `SYN` para identificar los números de secuencia iniciales y las opciones de sesión.
- Coloca los bytes de la carga útil en sus desplazamientos de secuencia. Incrementa la secuencia esperada según la longitud de la carga útil, módulo 65536. Ten en cuenta el desbordamiento en lugar de ordenar numéricamente todos los valores de 16 bits y marca los rangos faltantes en vez de unir datos a través de los huecos.
- Compara los rangos de bytes superpuestos para identificar retransmisiones. Conserva el contenido idéntico que aparezca en distintos desplazamientos. El valor aleatorio de `packet_id` sirve para evitar el almacenamiento en caché de DNS, no para ordenar el flujo ni deduplicar.
- Usa el `ack` de la dirección opuesta para comprobar qué bytes se reconocieron. Distingue los huecos de captura de los bytes cuya entrega está confirmada.

Cuando el `SYN` del cliente tiene `OPT_COMMAND` (`0x20`), los datos del flujo reensamblado contienen paquetes de comandos: una longitud big-endian de 4 bytes (sin incluir el campo de longitud), un `packed_id` de 2 bytes, un `command_id` de 2 bytes y, después, campos específicos del comando. Un comando puede abarcar varios paquetes `MSG`. Una respuesta `COMMAND_DOWNLOAD` (`0x0003`) contiene bytes del archivo después de esta cabecera de comando; por eso, analiza la longitud del comando después de reensamblar el flujo, en lugar de quitar otra cabecera fija de cada paquete DNS.<sup>[[7]](#references)</sup>

Para flujos de consola sin procesar u otros artefactos incrustados, aplica la [extracción de archivos](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) solo después de reconstruir el flujo. La muestra de BSidesSF contenía una firma PNG después de metadatos adicionales de la aplicación, no inmediatamente después de cada cabecera de DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Decodificador orientado al texto

El repositorio [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) ofrece una herramienta auxiliar de Python 3 que extrae texto legible de nombres de consulta DNS para un dominio especificado. Omite los fragmentos que no se pueden decodificar como UTF-8, filtra los caracteres no imprimibles y elimina los duplicados según el contenido del texto, por lo que **no es un decodificador de flujo sin pérdida para archivos binarios ni tiene en cuenta las secuencias**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [documentación del protocolo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Análisis forense de un pcap de DNSCat2: CTF de BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Decodificador de DNScat](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [Analizador y serializador de paquetes de dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Referencia de la capa DNS de Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [CTF de BSidesSF: guía de DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [Protocolo de comandos de dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [Gestión de sesiones y vuelta al inicio de la secuencia en dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
