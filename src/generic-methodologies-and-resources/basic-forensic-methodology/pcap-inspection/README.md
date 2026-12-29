# <span class="translation-source-anchor" id="pcap-inspection"></span>Untersuchung von PCAP-Dateien

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** und **PCAPNG** sind unterschiedliche Aufzeichnungsformate; **PCAPNG ist ein flexibler, erweiterbarer Nachfolger von PCAP**, aber die Unterstützung variiert je nach Tool. Wenn ein Tool PCAPNG nicht lesen kann, konvertieren Sie es mit Wireshark oder einem anderen kompatiblen Tool in PCAP.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Online-Tools für PCAP-Dateien

- Wenn der Header Ihrer PCAP-Datei **beschädigt** ist, sollten Sie versuchen, ihn mit [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php) zu **reparieren**.<sup>[[2]](#references)</sup>
- Extrahieren Sie **Informationen** und suchen Sie in einer PCAP-Datei mit [**PacketTotal**](https://packettotal.com) nach **Malware** .<sup>[[16]](#references)</sup>
- Suchen Sie nach **böswilligen Aktivitäten** mithilfe von [**www.virustotal.com**](https://www.virustotal.com) und [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Vollständige PCAP-Analyse im Browser mit** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Vollständige pcap/PCAPNG-Analyse im Browser mit lokaler Verarbeitung** in [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Informationen extrahieren

Die folgenden Tools eignen sich zum Extrahieren von Statistiken, Dateien usw.

### Wireshark

> [!TIP]
> **Wenn Sie eine PCAP-Datei analysieren möchten, müssen Sie im Grunde wissen, wie man Wireshark verwendet**

Einige Wireshark-Tricks finden Sie unter:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

PCAP-Analyse im Browser.<sup>[[5]](#references)</sup>

### Xplico-Framework

[**Xplico**](https://github.com/xplico/xplico) ist ein netzwerkanalytisches Forensik-Tool für Unix-ähnliche Systeme, das PCAP-Dateien dekodiert und E-Mails über POP/IMAP/SMTP, HTTP-Inhalte, SIP-VoIP-Anrufe, FTP-Daten und TFTP-Daten extrahieren kann.<sup>[[6]](#references)</sup>

**Installieren**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Ausführen**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Rufen Sie _**127.0.0.1:9876**_ mit den Zugangsdaten _**xplico:xplico**_ auf.

Erstellen Sie dann einen **neuen Fall**, darin eine **neue Sitzung** und **laden Sie die PCAP-Datei hoch** .

### NetworkMiner

Wie Xplico analysiert [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) PCAP-Datenverkehr, um Artefakte wie Dateien, Bilder, E-Mails und Passwörter zu extrahieren, und sammelt Informationen über Hosts; die kostenlose Edition ist in erster Linie für Windows gedacht.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Sie können [**NetWitness Investigator hier herunterladen**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Funktioniert unter Windows)**.\
Der Anbieter beschreibt die Freeware als interaktives Tool zur Analyse von Netzwerksitzungen für die Triage bösartiger Aktivitäten und bietet den Zugriff derzeit über ein Kontaktformular an.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Die dokumentierten Module von BruteShark können Zugangsdaten aus HTTP, FTP, Telnet, IMAP und SMTP auslesen, Kerberos-, NTLM-, CRAM-MD5- und HTTP-Digest-Authentifizierungs-Hashes für Hashcat exportieren, Netzwerkknoten und Benutzer zuordnen, DNS-Abfragen extrahieren, TCP-/UDP-Sitzungen rekonstruieren und Dateien extrahieren.<sup>[[9]](#references)</sup>

### Capinfos

Wiresharks `capinfos` gibt standardmäßig einen ausführlichen Bericht zu einer Capture-Datei aus.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` durchsucht Paketnutzdaten mithilfe regulärer Ausdrücke und akzeptiert BPF-Filter; mit `-I` wird eine pcap-kompatible Capture-Datei eingelesen.<sup>[[11]](#references)</sup> Das Beispiel kombiniert diese Funktionen, um in ausgewähltem Datenverkehr nach einer HTTP-Anfrage zu suchen.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Dateiextraktion

Gängige Methoden zur Dateiextraktion können nützlich sein, um Dateien und Informationen aus der pcap-Datei zu gewinnen:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Anmeldedaten erfassen

Mit [PCredz](https://github.com/lgandx/PCredz) können Sie Zugangsdaten aus einer gespeicherten PCAP-Datei oder einer Live-Schnittstelle auslesen.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Exploits/Malware überprüfen

### Suricata

**Installation und Einrichtung**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**PCAP überprüfen**

Suricatas Option `-r` spielt eine PCAP-Datei im Offline-Modus erneut ab; in diesem Beispiel deaktiviert `-k none` die Prüfsummenprüfung, `-v` erhöht die Protokollierung und `-l` legt das Protokollverzeichnis fest.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Informationen zur Einrichtung der Live-Schnittstelle, zur Inline-IPS-Konfiguration und zur Syntax der Signaturen finden Sie unter [Suricata-Installation und Regeln](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Der oben beschriebene Offline-PCAP-Workflow bleibt hier.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) verarbeitet HTTP-Datenströme aus PCAP-Dateien, dekomprimiert optional gzip-Datenströme, scannt extrahierte Dateien mit YARA, schreibt `report.txt` und kann übereinstimmende Dateien in einem Verzeichnis speichern.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Malware-Analyse

Prüfen Sie, ob Sie einen Fingerabdruck bekannter Malware finden können:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Verwenden Sie für strukturierte Protokolle anstelle eines PCAP [die Verbindungsanalyse mit Zeek und RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) sowie die [DNS-Protokollanalyse](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Weitere Tricks zur PCAP-Analyse

Informationen zu einer Aufzeichnung mit **unverschlüsselter DNSCat-Exfiltration** finden Sie unter [DNSCat-Abfragen decodieren und Datenströme wiederherstellen](dnscat-exfiltration.md). Das Einrichten des DNSCat-Tunnels ist eine separate Aufgabe.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Wireshark-Benutzerhandbuch: Aufzeichnungsdateien öffnen](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix – Online-Dienst zur Reparatur von pcap-/pcapng-Dateien](https://f00l.de/hacking/pcapfix.php)
- [3] [Überblick über VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
- [5] [A-Packets-PCAP-Analyzer](https://apackets.com/)
- [6] [Xplico – Über](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator – kostenlose Software](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark-Repository](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark-Handbuch zu `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrep-Dokumentation](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz-Repository](https://github.com/lgandx/PCredz)
- [13] [Suricata-Befehlszeilenoptionen](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap-Repository](https://github.com/kevthehermit/YaraPcap)
- [15] [Wireshark-Dokumentation zu `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Ankündigung der PacketTotal-Upload-API](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
