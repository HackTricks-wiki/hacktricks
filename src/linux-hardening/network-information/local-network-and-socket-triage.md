# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Triaje de red local y sockets

{{#include ../../banners/hacktricks-training.md}}

Tras obtener una shell en un host Linux, los objetivos de red más útiles a menudo no están expuestos externamente. Los servicios solo de loopback, las redes veth, los sockets Unix, los listeners temporales, las capturas de paquetes y las reglas locales del firewall pueden revelar credenciales o superficies de ataque accesibles únicamente desde el host.

Esta página se centra en técnicas prácticas de postexplotación local, no en pruebas de penetración de redes remotas en general. Consulta [Información de red](./) para ver los flujos de trabajo relacionados.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Enumeración de loopback y servicios locales

Empieza por identificar los servicios en escucha, sus direcciones de enlace y el proceso propietario, cuando los permisos lo permitan.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Patrones importantes:

- `127.0.0.1:<port>` o `[::1]:<port>`: accesibles solo desde el host de forma predeterminada.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: accesible en todas las interfaces IPv4, salvo que se filtre.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` o `192.168.0.0/16` en `veth*`, `docker*`, `br-*`, `cni*`: probablemente redes de contenedores o laboratorios locales.<sup>[[23]](#references)[[24]](#references)</sup>
- Sockets Unix en `/run`, `/var/run`, `/tmp` o directorios de aplicaciones: superficies de IPC locales.<sup>[[5]](#references)</sup>

Para el problema histórico de análisis de sockets de [snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), inspecciona el daemon en ejecución, su socket API local y la revisión del paquete o snap instalado, y compáralos con la corrección correspondiente a esa distribución. El error estaba en la validación que hacía snapd de la dirección del socket de un par, no en `snap-confine`; que un archivo `snap-confine` tenga el bit set-user-ID o que su cadena de versión coincida con una versión upstream no basta para confirmar que el sistema esté expuesto. Ubuntu publicó correcciones en versiones de paquete específicas de cada versión del sistema, y snapd pudo haberse actualizado desde un snap de manera independiente al paquete de la distribución. Confirma la compilación que realmente está en ejecución y la accesibilidad del socket local antes de evaluar el límite de la API privilegiada. La enumeración pasiva no debe enviar una solicitud de socket manipulada ni instalar un snap.

Un listener de loopback iniciado mediante [`socat` con `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) puede pasar la entrada del cliente local a un programa independiente. Relaciona el comando del listener, la ruta del ejecutable, la identidad efectiva del proceso hijo, la accesibilidad local y la autenticación antes de considerar un servicio personalizado propiedad de root como una posible vía de escalada de privilegios. Un fallo de seguridad de memoria o una ruta insegura desde la entrada hasta un comando requieren pruebas de ese binario y compilación específicos; el número de puerto, el proceso `socat` o que el propietario sea root no bastan para demostrarlo. La enumeración pasiva debe limitarse a los metadatos del proceso, el socket y los archivos, sin enviar entradas al servicio.

Un Salt master local puede escuchar en TCP 4505 y 4506, incluso en loopback o en un puerto del host publicado por un contenedor. Las [notas de la versión 3000.2 de Salt](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) describen un fallo que permitía acceder a métodos sin autenticación, CVE-2020-11651, corregido en las versiones upstream 2019.2.4 y 3000.2. Relaciona el listener con el proceso `salt-master` real, la interfaz accesible, el paquete instalado y las correcciones del proveedor, así como la identidad efectiva del contenedor o del host, antes de considerarlo una posible vía de escalada; un puerto o una versión upstream por sí solos no son prueba. Si un master se ejecuta dentro de un contenedor, el impacto sobre root del host es un límite aparte: confirma que el contenedor tenga montado un socket de la API del runtime del host y que pueda acceder a él. La enumeración pasiva no debe consultar el servidor de solicitudes de Salt ni crear un contenedor para determinar la exposición. Consulta la [documentación de puertos de Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) y el [triaje de la API en tiempo de ejecución](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Identifica los puertos locales con sondeos ligeros.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Usa `nmap` localmente cuando esté disponible.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Servicios activados por sockets y acceso a la red heredado

Un socket de escucha administrado por systemd puede iniciar un servicio que esté inactivo en ese momento al recibir la primera conexión. No descartes un punto de conexión solo porque su demonio no aparezca en `ps`.<sup>[[29]](#references)</sup>

Asocia las direcciones de los sockets con las unidades que activan. `--all` incluye las unidades de socket inactivas, así que relaciona el listado con `ActiveState` y los sockets de escucha activos. El comando del administrador de usuario abarca el administrador del usuario actual, no los sockets de todos los usuarios.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Sustituye `app.socket` por una unidad detectada y sigue su destino `ACTIVATES`/`Triggers`. Con `Accept=yes`, inspecciona la plantilla `app@.service` correspondiente y cualquier instancia activa, en lugar de dar por hecho que se trata de `app.service`.<sup>[[29]](#references)</sup> Lee ambos archivos de unidad y los archivos complementarios con `cat`, luego compara las propiedades cargadas con `show`: los archivos editados sin recargar el administrador pueden diferir de la configuración cargada.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Busca controles aplicados al límite equivocado:

- **`PrivateNetwork=yes` en el servicio:** los sockets de activación normalmente se originan en el espacio de nombres de red del host y siguen siendo utilizables por el servicio aislado. Prueba desde el espacio de nombres del socket, no desde el bucle local privado del servicio; comprueba si la unidad del socket selecciona otro espacio de nombres.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` en el servicio:** esto no prohíbe un socket TCP heredado. Restringe la creación de sockets, no el uso de descriptores de activación de sockets.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` solo en el servicio:** su lista de acceso IP no filtra los descriptores recibidos mediante la activación de sockets. Inspecciona las listas propias de permitidos y denegados de la unidad del socket y sus segmentos principales antes de concluir que el punto de conexión está bloqueado. Estos filtros IP no abarcan los sockets Unix.<sup>[[32]](#references)</sup>

Después de identificar un socket HTTP de escucha, prueba su accesibilidad como la cuenta de acceso inicial, sin modificar unidades ni reglas del cortafuegos. La solicitud puede activar el servicio.<sup>[[29]](#references)</sup> Desactiva el uso de proxies para esta prueba directa y limita su duración.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Una respuesta confirma que se puede acceder al servicio, no que se tenga permiso para realizar operaciones privilegiadas de la API. Continúa con la [interacción con sockets Unix](#unix-socket-interaction-and-command-injection) o la [inyección de comandos mediante sockets](socket-command-injection.md), según corresponda. Las [unidades de servicio o socket modificables](../interesting-files-permissions/write-to-root.md#service--socket-files) son una vía de escalada independiente.

Ubuntu 24.04 LTS es un ejemplo práctico de configuración de escucha generada: su generador de sockets SSH obtiene la configuración de puerto y dirección de la configuración del demonio SSH. Inspecciona los archivos complementarios del socket y los sockets de escucha cargados, en lugar de basarte únicamente en el archivo de configuración del demonio.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Subredes ocultas de veth y contenedores

Los entornos de laboratorio o con contenedores suelen exponer servicios solo en una subred de puente o veth. Enumera las interfaces y las rutas antes de dar por hecho que no se puede acceder a un servicio.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Busca posibles subredes locales.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Sondea con cuidado una subred detectada.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Esta técnica resulta útil cuando un panel web, un punto de depuración o un servicio auxiliar está oculto a los escaneos externos, pero se puede acceder a él desde el host comprometido o la red del contenedor.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Tokens de servicios de notebooks entre límites de usuario

Un servicio de notebook en loopback puede autenticarse con un token de inicio que aparece en la salida del proceso. Si esa salida se redirige a un registro que puede leer otra cuenta local, el token puede cruzar un límite de usuario y permitir la ejecución de código con la cuenta del servidor de notebooks. Antes de considerar una ruta de registro como indicio de escalada, correlaciona el propietario del proceso que escucha, el destino y los permisos del registro, la configuración actual del token y los controles de acceso al notebook. Enumera los metadatos del registro durante la enumeración pasiva; no muestres tokens ni te conectes al servicio solo para clasificar el host.

Un servicio de Jupyter Lab también puede exponer su token en un `ExecStart` de systemd legible o en la línea de comandos del proceso en ejecución (`ps auxww`), en lugar de hacerlo únicamente en los registros de inicio. En el ejemplo descrito, `User=analyst` y `--ServerApp.token` permitieron identificar tanto la credencial como la cuenta asociada a un proceso que escucha en `127.0.0.1:8888`. Con acceso al host, el token y `ssh -L 8888:127.0.0.1:8888 user@host` permitieron acceder al Terminal de Jupyter Lab como ese usuario del servicio. Comprueba en conjunto el usuario efectivo de la unidad, los argumentos del proceso, el proceso que escucha y la validez del token; la vinculación a loopback por sí sola no es un límite de autorización.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Pivote local con socat o SSH

Si un servicio está vinculado a loopback, expónlo a través de un canal permitido en lugar de modificar el propio servicio.

Reenvía un servicio HTTP solo local mediante SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Conecta un puerto local mediante `socat` si ya tienes acceso al shell.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Reenvía un socket Unix a TCP para realizar pruebas locales.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Esto no explota nada por sí solo. Hace que una superficie solo local sea accesible desde tus herramientas para que puedas interactuar con ella como con un servicio normal.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Obtención de banners y protocolos sencillos

No todos los servicios son HTTP. Muchos servicios locales filtran información suficiente mediante un banner o un protocolo de una sola línea.

Sondeos básicos.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Comprobación HTTP sin navegador.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Para TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

El objetivo es identificar el protocolo, el esquema de autenticación, la versión y si el servicio confía en los clientes locales.

Para un proceso que escucha con aiohttp, revisa su configuración de rutas estáticas además de su versión. CVE-2024-23334 afecta a aiohttp en versiones anteriores a la 3.9.2 cuando una ruta estática habilita `follow_symlinks=True`: las solicitudes a esa ruta pueden leer archivos fuera de la raíz estática. Si el servicio se ejecuta como root, puede exponer archivos que root pueda leer, siempre que se pueda acceder a la ruta. Un banner de versión o una vinculación a loopback por sí solos no demuestran que exista una configuración vulnerable ni acceso a archivos.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Captura de tráfico de loopback

El tráfico local puede exponer encabezados, tokens bearer, credenciales de autenticación básica o secretos específicos de la aplicación.<sup>[[17]](#references)[[25]](#references)</sup> Captura tráfico solo en entornos autorizados.

Capturar tráfico HTTP de loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Capturar un servicio local específico.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Decodificar la autenticación básica de un encabezado capturado o registrado.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Cadenas útiles que conviene buscar en las capturas de texto:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Registro de claves TLS

Si puedes controlar el entorno del proceso cliente en un laboratorio, `SSLKEYLOGFILE` puede permitir descifrar sesiones TLS en Wireshark o herramientas compatibles.<sup>[[19]](#references)[[20]](#references)</sup> Esto resulta útil para comprender el tráfico HTTPS local sin atacar TLS directamente.

Ejecutar un cliente con el registro de claves activado.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Capturar el tráfico al mismo tiempo.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Luego, carga `/tmp/tls.pcap` y `/tmp/sslkeys.log` en Wireshark. Esto solo funciona cuando la biblioteca del cliente admite el registro de claves al estilo NSS y puedes establecer el entorno antes de que se realice la conexión.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Interacción con sockets Unix e inyección de comandos

Los sockets Unix son puntos de conexión IPC locales.<sup>[[5]](#references)</sup> Pueden exponer API HTTP, protocolos personalizados o controladores de comandos inseguros.<sup>[[12]](#references)[[14]](#references)</sup>

Un socket propiedad de root con permiso de escritura para el grupo constituye un límite de autorización, no una vulnerabilidad por sí mismo. Compara su grupo y modo con la cuenta actual, identifica el proceso que escucha y revisa qué acepta ese proceso de los clientes antes de evaluar el riesgo. En particular, un servicio privilegiado que ejecuta PHP enviado por el usuario puede cruzar un segundo límite si también confía en una ruta de `php.ini` elegida por quien realiza la llamada o permite que esta persona cambie `disable_functions` o `open_basedir`; inspecciona la configuración efectiva y la ruta de validación del servicio. La [guía de configuración de PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) explica esas directivas. Los metadatos del socket por sí solos no demuestran la ejecución de código.

Buscar sockets.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Interactuar con HTTP a través de un socket Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Interactuar con un socket sin procesar.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Si la entrada del socket controlada por el usuario se pasa a un shell o a un auxiliar con privilegios, puede convertirse en una inyección de comandos.<sup>[[26]](#references)</sup> Para ver un ejemplo concreto, consulta [Inyección de comandos mediante sockets](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Revisión de nftables y cambios autorizados en las reglas

Las reglas del cortafuegos local pueden explicar por qué un servicio está visible localmente, pero bloqueado de forma remota, o por qué un puerto alto parece inaccesible desde una interfaz.<sup>[[22]](#references)</sup>

Revisa las reglas.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Busca reglas que descarten el tráfico dirigido a un puerto de destino.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

En un laboratorio autorizado, elimina una regla de bloqueo específica mediante su identificador.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Es preferible eliminar la regla exacta por su identificador en vez de vaciar tablas enteras. La técnica consiste en identificar el filtro preciso que causa el comportamiento y cambiar solo esa regla.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Flujo de trabajo rápido

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Da prioridad a los servicios que solo son accesibles localmente, se ejecutan con un usuario con más privilegios, exponen funciones de administración o depuración, o confían en clientes de loopback o de la red de contenedores.



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [ss(8) — página del manual de Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — página del manual de Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — página del manual de Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: arquitectura de direccionamiento de IP versión 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — página del manual de Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Redirecciones (manual de referencia de Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [invocación de timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Técnicas de escaneo de puertos (guía de referencia de Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Detección de hosts (guía de referencia de Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Especificación de puertos y orden de escaneo (guía de referencia de Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — página del manual de Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — página del manual de Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — página del manual de OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — documentación de OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — página del manual de Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: el esquema de autenticación HTTP «Basic»](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [invocación de base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — Documentación de OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wiki de Wireshark](https://wiki.wireshark.org/tls)
- [21] [Guía del usuario de Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Manual de nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Asignación de direcciones para redes privadas (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — página del manual de Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [El marco de autorización OAuth 2.0: uso de tokens de portador (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Neutralización incorrecta de elementos especiales usados en un comando del sistema operativo](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Aviso del mantenedor de aiohttp: recorrido de rutas estáticas con follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — token de Jupyter expuesto a través de systemd y argumentos de proceso](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Configuración de unidades de socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Inspeccionar unidades, sockets y propiedades cargadas](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Espacios de nombres de red y restricciones de familias de direcciones](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — Listas de acceso IP para sockets y servicios](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd ahora usa activación basada en sockets](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: configuración de RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
