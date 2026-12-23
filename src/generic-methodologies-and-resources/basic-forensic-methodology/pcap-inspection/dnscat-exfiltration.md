# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat-PCAP-Analyse

{{#include ../../../banners/hacktricks-training.md}}

Wenn Sie einen PCAP-Mitschnitt haben, in dem Daten **mit DNSCat exfiltriert** werden (ohne Verschlüsselung), können Sie den exfiltrierten Inhalt möglicherweise wiederherstellen.

Informationen zur separaten Aufgabe, einen DNSCat2-Command-and-Control-Tunnel einzurichten, finden Sie unter [DNS-Tunneling mit DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Die folgende Dekodierung gilt für erfassten, unverschlüsselten Datenverkehr.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Unverschlüsselte Client-Abfragen dekodieren

Der [Bericht zu BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) stellte durch Dekodieren der Abfrage-Labels, Überspringen von Protokollmetadaten und Entfernen von Wiederholungen eine PNG-Datei wieder her. Der Vergleich benachbarter Nutzdaten war eine capture-spezifische Abkürzung und keine allgemeine Stream-Reassemblierung.<sup>[[2]](#references)</sup>

Bei einem **unverschlüsselten `MSG`-Paket (`message_type = 0x01`)** sind die ersten 9 dekodierten Bytes `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) und `ack` (2); alle mehrbyteigen Felder verwenden die Netzwerk-Byte-Reihenfolge. Nur die Bytes nach diesem Header sind Stream-Daten. Dieses Layout darf nicht auf `SYN`, `FIN` oder verschlüsselte Inhalte angewendet werden.<sup>[[1]](#references)[[4]](#references)</sup>

Isolieren Sie zunächst den Datenverkehr eines einzelnen Clients mithilfe des [Wireshark-Filterworkflows](wireshark-tricks.md#filters) und legen Sie anschließend unten den Pfad zur Aufzeichnung und die Tunnel-Domain fest. Das Beispiel für Python 3 gibt ein tabulatorgetrenntes **Chunk-Inventar** aus, behält binäre Nutzdaten als Hexadezimalwerte bei und wählt Abfragen mit `DNS.qr == 0` aus, anstatt die Richtung aus dem Fehlen von Antwortdatensätzen abzuleiten.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: Unverschlüsselte MSG-Chunks untersuchen, ohne Wiederholungen zu verwerfen</summary>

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

Dieses Beispiel setzt vollständige DNS-Nachrichten und die Abfrageform `<encoded-data>.<domain>` voraus. Abfragen im Direktmodus können stattdessen `dnscat.<encoded-data>` verwenden. Die Extraktion ausschließlich von Abfragen stellt keine Daten vom Server zum Client aus DNS-Antworten wieder her, deren Rahmung vom Datensatztyp abhängt.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Vor dem Extrahieren rekonstruieren

Identische Nutzdaten können an unterschiedlichen Stream-Offsets gültig sein; eine Deduplizierung allein anhand des Inhalts kann daher eine wiederhergestellte Datei beschädigen.<sup>[[6]](#references)</sup> Verwenden Sie stattdessen die Sitzungs- und Sequenzfelder des Protokolls:<sup>[[1]](#references)[[8]](#references)</sup>

- Halten Sie jeden Endpunkt bzw. jede Domain, jede Sitzungsdauer und jede Richtung getrennt. Verwenden Sie den `SYN`-Austausch, um die anfänglichen Sequenznummern und Sitzungsoptionen zu ermitteln.
- Platzieren Sie Nutzdatenbytes an ihren Sequenz-Offsets. Erhöhen Sie die erwartete Sequenz um die Länge der Nutzdaten modulo 65536. Berücksichtigen Sie den Überlauf, statt alle 16-Bit-Werte numerisch zu sortieren, und kennzeichnen Sie fehlende Bereiche, anstatt Lücken zu überbrücken.
- Vergleichen Sie überlappende Bytebereiche, um Wiederholungen zu erkennen. Behalten Sie identische Inhalte an unterschiedlichen Offsets bei. Die randomisierte `packet_id` dient dazu, DNS-Caching zu vermeiden, nicht der Stream-Reihenfolge oder Deduplizierung.
- Verwenden Sie das `ack` der Gegenrichtung, um zu prüfen, welche Bytes bestätigt wurden. Unterscheiden Sie Lücken in der Aufzeichnung von Bytes, deren Zustellung bestätigt wurde.

Wenn das `SYN` des Clients `OPT_COMMAND` (`0x20`) enthält, umfassen die reassemblierten Stream-Daten Befehlspakete: eine 4 Byte lange Big-Endian-Länge (ohne das Längenfeld), eine 2 Byte lange `packed_id`, eine 2 Byte lange `command_id` und anschließend befehlsspezifische Felder. Ein Befehl kann sich über mehrere `MSG`-Pakete erstrecken. Eine `COMMAND_DOWNLOAD`-Antwort (`0x0003`) enthält Dateibytes nach diesem Befehlskopf. Parsen Sie daher die Befehlslänge nach der Stream-Reassemblierung, statt aus jedem DNS-Paket einen weiteren festen Header zu entfernen.<sup>[[7]](#references)</sup>

Bei unformatierten Konsolenstreams oder anderen eingebetteten Artefakten sollte [Datei-Carving](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) erst nach der Rekonstruktion des Streams angewendet werden. Das BSidesSF-Beispiel enthielt eine PNG-Signatur nach zusätzlichen Anwendungsmetadaten, nicht unmittelbar nach jedem DNSCat-Header.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Textorientierter Decoder

Das Repository [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) stellt ein Python-3-Hilfsprogramm bereit, das lesbaren Text aus DNS-Abfragenamen für eine angegebene Domain extrahiert. Es überspringt Blöcke, die sich nicht als UTF-8 decodieren lassen, filtert nicht druckbare Zeichen heraus und entfernt Duplikate anhand des Textinhalts. Daher **ist es kein verlustfreier Decoder für Binärdateien oder sequenzbewusste Datenströme**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [dnscat2-Protokolldokumentation](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2-PCAP-Forensik-Analyse – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2-Paketparser und -Serialisierer](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy-Referenz zur DNS-Schicht](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap-Walkthrough](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2-Befehlsprotokoll](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2-Sitzungsverwaltung und Sequenzüberlauf](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
