# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Triage von Traffic-Erfassung, Firewall und ausgehendem Datenverkehr

{{#include ../../banners/hacktricks-training.md}}

Nachdem Sie [lokale Listener und Unix-Sockets](local-network-and-socket-triage.md) gefunden haben, prüfen Sie, über welche Schnittstellen deren Datenverkehr läuft und welche Firewall- oder Proxyregeln die Erreichbarkeit beeinflussen. Ein ausschließlich an Loopback gebundener Dienst kann sensible HTTP-Header übertragen, auch wenn er von einem anderen Host aus nicht erreichbar ist.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Berechtigungen für die Erfassung prüfen und eine Schnittstelle auswählen

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap` verfügt möglicherweise über Paketaufzeichnungsfunktionen, auch wenn der aktuelle Benutzer keinen sudo-Zugriff hat. Prüfen Sie die tatsächlichen Fähigkeiten der ausführbaren Datei und die Gruppenberechtigungen. Erfassen Sie nur die kleinste sinnvolle Schnittstelle und wählen Sie eine möglichst kurze Dauer und einen passenden Filter; eine Aufzeichnung kann Anmeldedaten oder personenbezogene Daten enthalten.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` rekonstruiert Klartext-TCP-Datenströme; mit `tshark` lassen sich Aufzeichnungen filtern und Felder daraus extrahieren. Bei TLS-Datenverkehr erfordert die Entschlüsselung Endpunktschlüssel oder einen unterstützten Client, der vor dem Verbindungsaufbau für `SSLKEYLOGFILE` konfiguriert wurde. Der [Leitfaden zur Triage lokaler Netzwerke](local-network-and-socket-triage.md#tls-key-logging) beschreibt diesen Ablauf. Behandeln Sie eine verschlüsselte Aufzeichnung nicht als lesbaren Klartext.

Gespeicherte Vorfallsartefakte können die Einschätzung verändern. Ein [Linux-Core-Dump ist ein Abbild des Prozessspeichers](https://man7.org/linux/man-pages/man5/core.5.html) und kann einen Sitzungsschlüssel enthalten; wenn ein lesbarer Dump und eine Paketaufzeichnung aus demselben Prozess und derselben Sitzung stammen, kann ein Analyst möglicherweise diesen Datenverkehr entschlüsseln. Erfassen Sie zuerst die Pfade und Berechtigungen der Artefakte und überprüfen Sie anschließend separat die Prozessidentität, den Erfassungszeitpunkt, das Protokoll und das Schlüsselformat. Entschlüsselter Datenverkehr oder ein wiederhergestelltes Archiv ist ein Hinweis auf eine mögliche Offenlegung, aber kein Beweis für den Zugriff auf ein anderes Konto: Noch muss jegliches unvollständige SSH-Schlüsselmaterial rekonstruiert, dem zugehörigen öffentlichen Schlüssel zugeordnet und von der SSH-Richtlinie dieses Kontos akzeptiert werden. Geben Sie Core-Dump-Inhalte oder Nutzdaten aus Aufzeichnungen nicht in umfangreichen Auflistungen aus.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Firewall-Ebenen ermitteln

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` und `iptables` können über Distributions-Wrapper wie UFW oder firewalld verfügbar sein. Lesen Sie die aktiven Regeln und die gespeicherte Konfiguration des Wrappers; eine in einer Darstellung sichtbare Regel kann von einem anderen Werkzeug erzeugt worden sein. Prüfen Sie Schnittstelle, Richtung, Quelle, Ziel, Protokoll, Port und Verbindungsstatus, bevor Sie einen blockierten Dienst einer bestimmten Regel zuordnen. Ein gezieltes Beispiel finden Sie unter [nftables-Regeln prüfen](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes).

Eine Referenz zu den Regeln finden Sie unter [iptables-Ketten, Filterung und Persistenz](iptables-and-suricata.md#iptables). Informationen zur Installation von IDS/IPS, zur Inline-Konfiguration und zu Signaturen finden Sie unter [Suricata einrichten und Regeln konfigurieren](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Ausgehenden Datenverkehr und Proxyverhalten testen

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Unterscheiden Sie zwischen DNS-, TCP-, TLS- und Proxyfehlern. Testen Sie das für die Bewertung relevante Ziel und Protokoll; eine Erreichbarkeit über ICMP bedeutet nicht, dass TCP oder UDP zugelassen ist. Wenn ein Proxy konfiguriert ist, vergleichen Sie die vorgesehene Anfrage über den Proxy mit derselben Anfrage an dasselbe Ziel unter Anwendung der entsprechenden `no_proxy`-Regeln. Eine lokale Portweiterleitung kann einen Loopback-Dienst auch an anderer Stelle verfügbar machen. Prüfen Sie daher aktive Listener und SSH-Tunnel, wenn die Firewall-Ansicht und die beobachtete Erreichbarkeit voneinander abweichen.
{{#include ../../banners/hacktricks-training.md}}
