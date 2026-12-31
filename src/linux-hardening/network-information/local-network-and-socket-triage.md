# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Lokales Netzwerk und Socket-Triage

{{#include ../../banners/hacktricks-training.md}}

Nachdem du eine Shell auf einem Linux-Host erhalten hast, sind die interessantesten Netzwerkziele oft nicht extern erreichbar. Nur an Loopback gebundene Dienste, veth-Netzwerke, Unix-Sockets, temporäre Listener, Paketmitschnitte und lokale Firewall-Regeln können Zugangsdaten oder nur lokal erreichbare Angriffsflächen offenlegen.

Diese Seite behandelt praktische lokale Post-Exploitation-Techniken, nicht allgemeine Remote-Netzwerk-Pentests. Weitere Informationen zu den verwandten Abläufen findest du unter [Netzwerkinformationen](./).

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Aufzählung von Loopback- und lokalen Diensten

Ermittle zunächst die lauschenden Dienste, ihre Bind-Adressen und – sofern die Berechtigungen dies erlauben – den zugehörigen Prozess.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Wichtige Muster:

- `127.0.0.1:<port>` oder `[::1]:<port>`: standardmäßig nur vom Host aus erreichbar.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: auf allen IPv4-Schnittstellen erreichbar, sofern nicht gefiltert.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` oder `192.168.0.0/16` auf `veth*`, `docker*`, `br-*` oder `cni*`: wahrscheinlich Container- oder lokale Labornetzwerke.<sup>[[23]](#references)[[24]](#references)</sup>
- Unix-Sockets unter `/run`, `/var/run`, `/tmp` oder in Anwendungsverzeichnissen: lokale IPC-Angriffsflächen.<sup>[[5]](#references)</sup>

Zum historischen [Fehler bei der Socket-Auswertung von snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing): Untersuche den laufenden Daemon, seinen lokalen API-Socket und die installierte Paket- oder Snap-Revision und vergleiche sie mit dem Fix für die jeweilige Distribution. Der Fehler lag in der Validierung der Socket-Adresse eines Peers durch snapd, nicht in `snap-confine`; eine Datei `snap-confine` mit Set-User-ID-Bit oder eine Upstream-Versionszeichenfolge allein belegt keine Betroffenheit. Ubuntu lieferte Fixes mit release-spezifischen Paketversionen aus, und snapd kann unabhängig vom Distributionspaket über einen Snap aktualisiert worden sein. Überprüfe den tatsächlich laufenden Build und die Erreichbarkeit des lokalen Sockets, bevor du die privilegierte API-Grenze bewertest. Die passive Aufzählung sollte weder eine speziell präparierte Socket-Anfrage senden noch einen Snap installieren.

Ein über [`socat` mit `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) gestarteter Loopback-Listener kann lokale Client-Eingaben an ein separates Programm weiterleiten. Beziehe den Befehl des Listeners, den Pfad der ausführbaren Datei, die effektive Identität des Kindprozesses, die lokale Erreichbarkeit und die Authentifizierung in die Bewertung ein, bevor du einen benutzerdefinierten Dienst mit Root-Eigentümer als Ansatzpunkt für eine Rechteausweitung einstufst. Ein Speicherfehler oder ein unsicherer Pfad von Eingaben zu Befehlen muss anhand der konkreten Binärdatei und des Builds belegt werden; die Portnummer, der `socat`-Prozess oder der Root-Eigentümer allein reichen dafür nicht aus. Die passive Aufzählung sollte sich auf Prozess-, Socket- und Dateimetadaten beschränken, statt Eingaben an den Dienst zu senden.

Ein lokaler Salt-Master kann auf TCP 4505 und 4506 lauschen, auch auf Loopback oder einem über einen Container veröffentlichten Host-Port. In den [Versionshinweisen zu Salt 3000.2](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) wird eine Schwachstelle beim nicht authentifizierten Methoden-Zugriff beschrieben, CVE-2020-11651, die in den Upstream-Versionen 2019.2.4 und 3000.2 behoben wurde. Ordne den Listener dem tatsächlichen `salt-master`-Prozess, der erreichbaren Schnittstelle, dem installierten Paket und den Hersteller-Patches sowie der effektiven Container- oder Host-Identität zu, bevor du ihn als Ansatzpunkt für eine Rechteausweitung einstufst; ein Port oder eine Upstream-Version allein ist kein Beleg. Wenn ein Master in einem Container läuft, ist eine Auswirkung auf Root-Rechte des Hosts eine separate Grenze: Überprüfe, ob ein nutzbarer API-Socket der Host-Runtime in den Container eingebunden und von dort zugänglich ist. Die passive Aufzählung sollte weder den Salt-Request-Server abfragen noch einen Container erstellen, um die Betroffenheit festzustellen. Siehe die [Port-Dokumentation von Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) und die [Triage der Laufzeit-API](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Erfasse lokale Ports mit leichtgewichtigen Prüfungen.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Verwende lokal `nmap`, sofern verfügbar.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Socket-aktivierte Dienste und geerbter Netzwerkzugriff

Ein von systemd verwalteter Listener kann beim ersten Verbindungsversuch einen derzeit inaktiven Dienst starten. Verwirf einen Endpunkt nicht allein deshalb, weil sein Daemon in `ps` nicht erscheint.<sup>[[29]](#references)</sup>

Ordne Socket-Adressen den Units zu, die sie aktivieren. `--all` schließt inaktive Socket-Units ein; gleiche die Ausgabe daher mit `ActiveState` und aktiven Listenern ab. Der Befehl für den Benutzer-Manager erfasst den Manager des aktuellen Benutzers, nicht die Sockets aller Benutzer.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Ersetze `app.socket` durch eine ermittelte Unit und verfolge deren Ziel `ACTIVATES`/`Triggers`. Bei `Accept=yes` prüfe die passende `app@.service`-Vorlage und alle aktiven Instanzen, anstatt von `app.service` auszugehen.<sup>[[29]](#references)</sup> Lies beide Unit-Dateien und Drop-ins mit `cat`, vergleiche dann die geladenen Eigenschaften mit `show`: Dateien, die ohne Neuladen des Managers bearbeitet wurden, können von der geladenen Konfiguration abweichen.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Achte auf Maßnahmen, die an der falschen Stelle greifen:

- **`PrivateNetwork=yes` für den Dienst:** Aktivierungssockets stammen normalerweise aus dem Netzwerk-Namespace des Hosts und bleiben für den isolierten Dienst nutzbar. Teste aus dem Namespace des Sockets, nicht über das private Loopback des Dienstes; prüfe, ob die Socket-Unit selbst einen anderen Namespace festlegt.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` für den Dienst:** Dies verhindert kein geerbtes TCP-Socket. Die Einstellung beschränkt die Erstellung von Sockets, nicht die Nutzung von Socket-Aktivierungsdeskriptoren.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` nur für den Dienst:** Die IP-Zugriffsliste filtert keine über Socket-Aktivierung empfangenen Deskriptoren. Prüfe die eigenen Zulassungs-/Sperrlisten der Socket-Unit und ihre übergeordneten Slices, bevor du zu dem Schluss kommst, dass der Endpunkt blockiert ist. Diese IP-Filter erfassen keine Unix-Sockets.<sup>[[32]](#references)</sup>

Nachdem du einen HTTP-Listener identifiziert hast, teste seine Erreichbarkeit als Foothold-Konto, ohne Units oder Firewall-Regeln zu ändern. Die Anfrage kann den Dienst aktivieren.<sup>[[29]](#references)</sup> Deaktiviere für diesen direkten Test die Proxy-Nutzung und begrenze die Dauer.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Eine Antwort bestätigt die Erreichbarkeit, nicht die Berechtigung, privilegierte API-Vorgänge auszuführen. Fahre je nach Situation mit [Interaktion mit Unix-Sockets](#unix-socket-interaction-and-command-injection) oder [Command Injection über Sockets](socket-command-injection.md) fort. [Beschreibbare Service-/Socket-Units](../interesting-files-permissions/write-to-root.md#service--socket-files) sind ein separater Eskalationspfad.

Ubuntu 24.04 LTS ist ein praktisches Beispiel für eine generierte Listener-Konfiguration: Sein SSH-Socket-Generator leitet Port- und Adresseinstellungen aus der SSH-Daemon-Konfiguration ab. Prüfe Socket-Drop-ins und geladene Listener, statt dich allein auf die Konfigurationsdatei des Daemons zu verlassen.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Versteckte veth-Schnittstellen und Container-Subnetze

Container- oder Laborumgebungen stellen Dienste oft nur über ein Bridge- oder veth-Subnetz bereit. Ermittle Schnittstellen und Routen, bevor du davon ausgehst, dass ein Dienst nicht erreichbar ist.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Ermittle wahrscheinliche lokale Subnetze.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Prüfe ein ermitteltes Subnetz vorsichtig.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Die Technik ist nützlich, wenn ein Webpanel, ein Debug-Endpunkt oder ein Hilfsdienst bei externen Scans verborgen bleibt, aber vom kompromittierten Host oder Container-Netzwerk aus erreichbar ist.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Notebook-Service-Tokens über Benutzergrenzen hinweg

Ein an Loopback gebundener Notebook-Dienst kann sich mit einem beim Start in der Prozessausgabe ausgegebenen Token authentifizieren. Wird diese Ausgabe in eine Protokolldatei umgeleitet, die für ein anderes lokales Konto lesbar ist, kann der Token eine Benutzergrenze überschreiten und die Ausführung von Code unter dem Konto des Notebook-Servers ermöglichen. Prüfen Sie vor der Einstufung eines Protokollpfads als Ansatzpunkt für eine Rechteausweitung gemeinsam den Eigentümer des lauschenden Prozesses, das Protokollziel und dessen Berechtigungen, die aktuelle Token-Konfiguration sowie die Notebook-Zugriffskontrollen. Erfassen Sie bei der passiven Erkundung Protokollmetadaten; geben Sie keine Tokens aus und verbinden Sie sich nicht allein zur Klassifizierung des Hosts mit dem Dienst.

Ein Jupyter-Lab-Dienst kann seinen Token auch in einem lesbaren systemd-`ExecStart` oder in der laufenden Befehlszeile (`ps auxww`) offenlegen, nicht nur in Startprotokollen. Im beschriebenen Beispiel identifizierten `User=analyst` und `--ServerApp.token` sowohl den Zugangsschlüssel als auch das Konto hinter einem Listener auf `127.0.0.1:8888`. Mit Hostzugriff ermöglichten der Token und `ssh -L 8888:127.0.0.1:8888 user@host` den Zugriff auf das Terminal von Jupyter Lab als dieser Dienstbenutzer. Prüfen Sie gemeinsam den effektiven Benutzer der Unit, die Prozessargumente, den Listener und die Gültigkeit des Tokens; eine Loopback-Bindung allein ist keine Autorisierungsgrenze.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Lokales Pivoting mit socat oder SSH

Wenn ein Dienst an Loopback gebunden ist, machen Sie ihn über einen zulässigen Kanal zugänglich, statt den Dienst selbst zu ändern.

Einen nur lokal erreichbaren HTTP-Dienst per SSH weiterleiten.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Einen lokalen Port mit `socat` überbrücken, wenn Sie bereits Shell-Zugriff haben.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Einen Unix-Socket für lokale Tests auf TCP weiterleiten.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Das ist für sich genommen keine Ausnutzung. Dadurch wird eine nur lokal erreichbare Angriffsfläche über Ihre Werkzeuge zugänglich, sodass Sie wie mit einem normalen Dienst damit interagieren können.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Banner-Grabbing und einfache Protokolle

Nicht jeder Dienst verwendet HTTP. Viele lokale Dienste geben über ein Banner oder ein Einzeilenprotokoll genügend Informationen preis.

Einfache Prüfungen.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

HTTP-Prüfung ohne Browser.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Für TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Ziel ist es, Protokoll, Authentifizierungsverfahren und Version zu ermitteln sowie festzustellen, ob der Dienst lokalen Clients vertraut.

Bei einem aiohttp-Listener sollten Sie neben der Version auch die Konfiguration statischer Routen prüfen. CVE-2024-23334 betrifft aiohttp-Versionen vor 3.9.2, wenn eine statische Route `follow_symlinks=True` aktiviert: Anfragen an diese Route können Dateien außerhalb des statischen Stammverzeichnisses lesen. Läuft der Dienst als root, kann er möglicherweise Dateien zugänglich machen, die für root lesbar sind, sofern die Route erreichbar ist. Ein Versionsbanner oder eine Loopback-Bindung allein belegt weder eine verwundbare Konfiguration noch Dateizugriff.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Loopback-Datenverkehr erfassen

Lokaler Datenverkehr kann Header, Bearer-Tokens, Basic-Auth-Anmeldedaten oder anwendungsspezifische Geheimnisse offenlegen.<sup>[[17]](#references)[[25]](#references)</sup> Erfasse Datenverkehr nur in autorisierten Umgebungen.

HTTP-Datenverkehr über Loopback erfassen.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Einen bestimmten lokalen Dienst erfassen.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Basic Auth aus einem erfassten oder protokollierten Header decodieren.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Nützliche Zeichenfolgen, nach denen in Texterfassungen gesucht werden kann:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>TLS-Schlüsselprotokollierung

Wenn du in einer Laborumgebung den Prozess des Clients steuern kannst, ermöglicht `SSLKEYLOGFILE` die Entschlüsselung von TLS-Sitzungen in Wireshark oder kompatiblen Tools.<sup>[[19]](#references)[[20]](#references)</sup> Das ist nützlich, um lokalen HTTPS-Datenverkehr zu verstehen, ohne TLS selbst anzugreifen.

Einen Client mit aktivierter Schlüsselprotokollierung ausführen.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Gleichzeitig den Datenverkehr erfassen.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Lade anschließend `/tmp/tls.pcap` und `/tmp/sslkeys.log` in Wireshark. Das funktioniert nur, wenn die Clientbibliothek die Schlüsselprotokollierung im NSS-Stil unterstützt und du die Umgebung festlegen kannst, bevor die Verbindung hergestellt wird.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Interaktion mit Unix-Sockets und Command Injection

Unix-Sockets sind lokale IPC-Endpunkte.<sup>[[5]](#references)</sup> Sie können HTTP-APIs, benutzerdefinierte Protokolle oder unsichere Befehlshandler bereitstellen.<sup>[[12]](#references)[[14]](#references)</sup>

Ein Socket im Besitz von root mit Schreibberechtigung für die Gruppe ist eine Autorisierungsgrenze, aber für sich genommen keine Sicherheitslücke. Vergleiche Gruppe und Modus mit dem aktuellen Konto, ermittle den lauschenden Prozess und prüfe, welche Eingaben er von Clients annimmt, bevor du das Risiko bewertest. Insbesondere kann ein privilegierter Dienst, der übermitteltes PHP ausführt, eine zweite Grenze überschreiten, wenn er außerdem einem vom Aufrufer ausgewählten Pfad zu `php.ini` vertraut oder dem Aufrufer erlaubt, `disable_functions` oder `open_basedir` zu ändern; prüfe die wirksame Konfiguration und den Validierungspfad des Dienstes. Der [PHP-Konfigurationsleitfaden](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) erläutert diese Direktiven. Socket-Metadaten allein belegen keine Codeausführung.

Sockets finden.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Über einen Unix-Socket mit HTTP interagieren.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Mit einem Raw-Socket interagieren.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Wenn vom Benutzer kontrollierte Socket-Eingaben an eine Shell oder einen privilegierten Hilfsprozess weitergegeben werden, kann daraus Command Injection entstehen.<sup>[[26]](#references)</sup> Ein gezieltes Beispiel findest du unter [Command Injection über Sockets](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>nftables prüfen und Regeln autorisiert ändern

Lokale Firewall-Regeln können erklären, warum ein Dienst lokal sichtbar, aber remote blockiert ist, oder warum ein hoher Port über eine Schnittstelle nicht erreichbar zu sein scheint.<sup>[[22]](#references)</sup>

Regeln überprüfen.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Nach verworfenen Paketen für einen Zielport suchen.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

In einer autorisierten Testumgebung eine bestimmte blockierende Regel anhand ihres Handles entfernen.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Löschen Sie lieber das genaue Handle, statt ganze Tabellen zu leeren. Dabei wird der konkrete Filter ermittelt, der das Verhalten verursacht, und nur diese Regel geändert.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Schneller Arbeitsablauf

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Priorisieren Sie Dienste, die nur lokal verfügbar sind, unter einem privilegierteren Benutzer ausgeführt werden, Admin-/Debug-Funktionen bereitstellen oder Clients aus dem Loopback- bzw. Container-Netzwerk vertrauen.



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [ss(8) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: Architektur für die Adressierung von IP Version 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Umleitungen (Bash-Referenzhandbuch)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [Aufruf von timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Port-Scan-Techniken (Nmap-Referenzhandbuch)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Host-Erkennung (Nmap-Referenzhandbuch)](https://nmap.org/book/man-host-discovery.html)
- [10] [Portangabe und Scan-Reihenfolge (Nmap-Referenzhandbuch)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) – Linux-Handbuchseite](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) – OpenBSD-Handbuchseite](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client – OpenSSL-Dokumentation](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: Das HTTP-Authentifizierungsschema „Basic“](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [Aufruf von base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL-Dokumentation](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark-Wiki](https://wiki.wireshark.org/tls)
- [21] [Wireshark-Benutzerhandbuch](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables-Handbuch](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Adresszuweisung für private Internets (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux-Handbuchseite](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Das OAuth-2.0-Autorisierungsframework: Verwendung von Bearer-Tokens (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Unsachgemäße Neutralisierung von Sonderzeichen in einem Betriebssystembefehl](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Sicherheitshinweis der aiohttp-Maintainer: Traversierung statischer Routen mit follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — Jupyter-Token über systemd und Prozessargumente offengelegt](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Konfiguration der Socket-Unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Units, Sockets und geladene Eigenschaften untersuchen](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Netzwerk-Namespaces und Einschränkungen von Adressfamilien](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — IP-Zugriffslisten für Sockets und Dienste](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd verwendet jetzt Socket-basierte Aktivierung](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: Einstellung RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
