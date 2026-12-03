# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Servicios y protocolos de red de macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Servicios de acceso remoto

Estos son servicios comunes para el acceso remoto a sistemas macOS.<sup>[[11]](#references)</sup>\
Puedes activar o desactivar estos servicios en `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, conocido como «Compartir pantalla» (tcp:5900)
- **SSH**, llamado «Inicio de sesión remoto» (tcp:22)
- **Apple Remote Desktop** (ARD), o «Gestión remota» (tcp:3283, tcp:5900)
- **AppleEvent**, conocido como «Evento Apple remoto» (tcp:3031)

Comprueba si alguno está habilitado ejecutando:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Enumerar localmente la configuración de uso compartido

Cuando ya tienes ejecución de código local en un Mac, **comprueba el estado configurado**, no solo los sockets en escucha. `systemsetup` y `launchctl` suelen indicar si el servicio está habilitado administrativamente, mientras que `kickstart` y `system_profiler` ayudan a confirmar la configuración efectiva de ARD/Compartir:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Pruebas de penetración de ARD

Apple Remote Desktop (ARD) es una versión mejorada de [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) adaptada a macOS, que ofrece funciones adicionales. Una vulnerabilidad destacable de ARD es su método de autenticación para la contraseña de control de pantalla, que solo utiliza los primeros 8 caracteres de la contraseña, lo que la hace susceptible a [ataques de fuerza bruta](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) con herramientas como Hydra o [GoRedShell](https://github.com/ahhh/GoRedShell/), ya que no hay límites de velocidad predeterminados.<sup>[[2]](#references)</sup>

Las instancias vulnerables pueden identificarse mediante el script `vnc-info` de **nmap**. Los servicios que admiten `VNC Authentication (2)` son especialmente susceptibles a ataques de fuerza bruta debido al truncamiento de la contraseña a 8 caracteres.

Para habilitar ARD para diversas tareas administrativas, como la escalada de privilegios, el acceso a la interfaz gráfica o la supervisión de usuarios, utiliza el siguiente comando:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD ofrece varios niveles de control, como observación, control compartido y control total, y las sesiones persisten incluso después de cambiar las contraseñas de usuario. Permite enviar comandos de Unix directamente y ejecutarlos como root para los usuarios administradores. La programación de tareas y la búsqueda remota con Spotlight son funciones destacables que permiten realizar búsquedas remotas de bajo impacto de archivos confidenciales en varios equipos.

Desde la perspectiva de un operador, **Monterey 12.1+ cambió los flujos de trabajo para habilitar el acceso remoto** en flotas gestionadas. Si ya tienes el control del MDM de la víctima, el comando `EnableRemoteDesktop` de Apple suele ser la forma más sencilla de activar la funcionalidad de escritorio remoto en los sistemas más recientes. Si ya tienes acceso inicial al host, `kickstart` sigue siendo útil para inspeccionar o reconfigurar los privilegios de ARD desde la línea de comandos.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Abuso de copia de archivos previa a la autenticación en Apple Screen Sharing (RFB 003.889 / tipo de seguridad 36)

Investigaciones recientes sobre `screensharingd` demostraron que Apple Screen Sharing no siempre utiliza solo la autenticación VNC clásica: las versiones más recientes utilizan **RFB `003.889`** y anuncian el **tipo de seguridad `36`**, donde **SRP** autentica primero y **ChaCha20-Poly1305** solo se activa después de que `ccsrp_server_verify_session` se ejecuta correctamente. El informe público indica que el error se corrigió en **macOS Tahoe 26.6** (**27 de julio de 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Un patrón útil que conviene recordar es la **omisión del analizador por estado obsoleto**: tras una lectura correcta de una longitud de 4 bytes, todas las ramas de error o de tamaño excesivo deben devolver un error nuevo. En las versiones afectadas, una longitud de trama SRP en orden big-endian **`>= 32768`** hace que la ruta de rechazo reutilice el éxito anterior de `NetBufferRead` (`0`), por lo que el llamador establece la sesión como autenticada aunque no se haya verificado ninguna contraseña ni instalado ningún cifrado de transporte. Como los bytes no leídos permanecen en el búfer compartido del socket, un atacante puede **canalizar datos SRP malformados y mensajes RFB posteriores a la autenticación en la misma ráfaga TCP** y lograr que se analicen como **tráfico autenticado sin cifrar**.<sup>[[8]](#references)</sup>

Tras la omisión, el mensaje propietario de Apple para **copiar archivos** **`0x22`** se convierte en una **primitiva de lectura y escritura de archivos como root** , porque `screensharingd` se ejecuta como root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: lectura arbitraria de archivos
- `kind=2` / `StartFileReceive`: escritura arbitraria de archivos
- Los distintos valores de `sid` permiten canalizar varias transacciones en una conexión
- En `kind=101` (`NewItem`), establece el byte `14` / `arg[0]` en `0x01` para un archivo normal, el desplazamiento de carga útil `+42` en un tamaño de archivo big-endian **distinto de cero** y el desplazamiento de carga útil `+0x5a` en el modo Unix deseado (`0600` si el objetivo es un crontab)

Entre las interesantes vías de escalada posteriores a la escritura en rutas con permisos de escritura están **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** y **`/var/root/.ssh/authorized_keys`**. **SIP no impide la omisión de autenticación ni la lectura de archivos como root**, pero sí bloquea algunos destinos de escritura, como **`/var/at`**, por lo que la ejecución mediante cron solo funciona con SIP desactivado. En los equipos con SIP activado de forma predeterminada, piensa en términos de **«escritura de archivos como root en archivos privilegiados que se consumen automáticamente»** , en lugar de ejecución inmediata de código.<sup>[[8]](#references)</sup>

Otro problema de SRP señalado en la misma investigación: los servidores deben validar **`A mod N != 0`** (según RFC 5054), no solo `A > 0`. Aceptar **`A = N`** puede forzar que el secreto compartido sea cero y debilitar la verificación de la contraseña.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Ideas para la detección**

- Sesiones del tipo de seguridad `36` en las que la longitud de la primera trama SRP es **`>= 32768`**
- Sesiones que empiezan a procesar tráfico de copia de archivos en texto sin cifrar **`0x22`** antes de que se complete correctamente la prueba SRP o se instale el cifrado
- Reintentos repetidos y de corta duración contra **TCP/5900** , junto con varios valores de `sid` de copia de archivos en una sola ráfaga
- Creación inesperada de **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, o **`/var/root/.ssh/authorized_keys`** tras la exposición de Compartir Pantalla

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Pruebas de penetración de Apple Events remotos (RAE / EPPC)

Apple denomina a esta función **Secuencias de comandos de aplicaciones remotas** en los Ajustes del Sistema actuales. Internamente, expone de forma remota el **Apple Event Manager** mediante **EPPC** en **TCP/3031** a través del servicio `com.apple.AEServer`. Palo Alto Unit 42 volvió a destacarla como una práctica primitiva de **movimiento lateral en macOS** , porque unas credenciales válidas y el servicio RAE activado permiten a un operador controlar aplicaciones programables en un Mac remoto.<sup>[[6]](#references)</sup>

Comprobaciones útiles:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Si ya tienes permisos de administrador/root en el equipo de destino y quieres habilitarlo:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Prueba básica de conectividad desde otro Mac:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

En la práctica, el caso de abuso no se limita al Finder. Cualquier **aplicación programable** que acepte los eventos de Apple necesarios se convierte en una superficie de ataque remota, lo que hace que RAE resulte especialmente interesante tras el robo de credenciales en redes internas de macOS.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Vulnerabilidades recientes de Compartir pantalla/ARD (2023-2025)

| Año | CVE | Componente | Impacto | Corregido en |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Compartir pantalla|Una representación incorrecta de la sesión podía hacer que se transmitiera el escritorio o la ventana *equivocados* , lo que provocaba la filtración de información confidencial|macOS Sonoma 14.2.1 (dic. de 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Servidor de Compartir pantalla|Debido a un problema de gestión del estado, un usuario con acceso a Compartir pantalla podría ver la **pantalla de otro usuario**|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (oct.-dic. de 2024) <sup>[[7]](#references)</sup>|

**Consejos de refuerzo de seguridad**

* Desactiva *Compartir pantalla*/*Gestión remota* cuando no sea estrictamente necesario.
* Mantén macOS completamente actualizado (Apple suele ofrecer correcciones de seguridad para las tres últimas versiones principales).
* Usa una **contraseña segura** *y* , cuando sea posible, asegúrate de que la opción *«Los visores VNC pueden controlar la pantalla con una contraseña»* esté **desactivada** .
* Coloca el servicio detrás de una VPN en lugar de exponer los puertos TCP 5900/3283 a Internet.
* Añade una regla al cortafuegos de aplicaciones para limitar `ARDAgent` a la subred local:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Protocolo Bonjour

Bonjour, una tecnología diseñada por Apple, permite que los **dispositivos de una misma red detecten los servicios que ofrecen entre sí**. También conocido como Rendezvous, **Zero Configuration** o Zeroconf, permite que un dispositivo se una a una red TCP/IP, **elija automáticamente una dirección IP** y difunda sus servicios a otros dispositivos de la red.

La configuración de red sin intervención, proporcionada por Bonjour, garantiza que los dispositivos puedan:

- **Obtener automáticamente una dirección IP** , incluso cuando no hay un servidor DHCP.
- Realizar la **traducción de nombres a direcciones** sin necesidad de un servidor DNS.
- **Detectar los servicios** disponibles en la red.

Los dispositivos que usan Bonjour se asignan una **dirección IP del rango 169.254/16** y verifican que sea única en la red. Los Mac mantienen una entrada en la tabla de enrutamiento para esta subred, que puede comprobarse con `netstat -rn | grep 169`.

Para DNS, Bonjour utiliza el **protocolo DNS multidifusión (mDNS)**. mDNS funciona a través del **puerto 5353/UDP**, empleando **consultas DNS estándar** , pero dirigidas a la **dirección de multidifusión 224.0.0.251**. Este enfoque garantiza que todos los dispositivos de la red que estén a la escucha puedan recibir y responder a las consultas, lo que facilita la actualización de sus registros.

Al unirse a la red, cada dispositivo elige un nombre, que normalmente termina en **.local** y que puede derivarse del nombre del host o generarse aleatoriamente.

La detección de servicios en la red se facilita mediante **DNS Service Discovery (DNS-SD)**. Al aprovechar el formato de los registros DNS SRV, DNS-SD usa **registros DNS PTR** para permitir la enumeración de varios servicios. Un cliente que busca un servicio específico solicitará un registro PTR para `<Service>.<Domain>`, y recibirá a cambio una lista de registros PTR con el formato `<Instance>.<Service>.<Domain>` si el servicio está disponible en varios hosts.

La utilidad `dns-sd` puede utilizarse para **detectar y anunciar servicios de red**. Estos son algunos ejemplos de uso:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Buscar servicios SSH

Para buscar servicios SSH en la red, se utiliza el siguiente comando:

```bash
dns-sd -B _ssh._tcp
```

Este comando inicia la búsqueda de servicios \_ssh.\_tcp y muestra detalles como la marca de tiempo, las marcas, la interfaz, el dominio, el tipo de servicio y el nombre de la instancia.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Anunciar un servicio HTTP

Para anunciar un servicio HTTP, puedes usar:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Este comando registra un servicio HTTP llamado "Index" en el puerto 80 con la ruta `/index.html`.

A continuación, para buscar servicios HTTP en la red:

```bash
dns-sd -B _http._tcp
```

Cuando se inicia un servicio, anuncia su disponibilidad a todos los dispositivos de la subred difundiendo su presencia mediante multidifusión. Los dispositivos interesados en estos servicios no tienen que enviar solicitudes, sino que simplemente escuchan estos anuncios.

Para disponer de una interfaz más intuitiva, la app **Discovery - DNS-SD Browser** , disponible en el Apple App Store, permite visualizar los servicios ofrecidos en la red local.

Como alternativa, se pueden escribir scripts personalizados para explorar y descubrir servicios con la biblioteca `python-zeroconf`. El script [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) muestra cómo crear un explorador de servicios para los servicios `_http._tcp.local.` e imprimir los servicios añadidos o eliminados:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Búsqueda de Bonjour específica de macOS

En las redes macOS, Bonjour suele ser la forma más sencilla de encontrar **interfaces de administración remota** sin interactuar directamente con el objetivo. Apple Remote Desktop puede descubrir clientes mediante Bonjour, por lo que esos mismos datos de descubrimiento resultan útiles para un atacante.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Para conocer más técnicas de **suplantación de mDNS, suplantación de identidad y descubrimiento entre subredes** , consulta la página específica:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Enumeración de Bonjour en la red

* **Nmap NSE** : descubre los servicios anunciados por un único host:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  El script `dns-service-discovery` envía una consulta `_services._dns-sd._udp.local` y, a continuación, enumera cada tipo de servicio anunciado. 

* **mdns_recon** : herramienta de Python que analiza rangos completos en busca de respondedores mDNS *mal configurados* que responden a consultas unicast (útil para encontrar dispositivos accesibles a través de subredes o de la WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Esto devolverá los hosts que exponen SSH mediante Bonjour fuera del enlace local. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Consideraciones de seguridad y vulnerabilidades recientes (2024-2025)

| Año | CVE | Gravedad | Problema | Corregido en |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Media|Un error lógico en *mDNSResponder* permitía que un paquete manipulado provocara una **denegación de servicio**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (sep. de 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Alta|Un problema de corrección en *mDNSResponder* podía aprovecharse para lograr una **escalada local de privilegios**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (may. de 2025) <sup>[[5]](#references)</sup>|

**Recomendaciones de mitigación**

1. Restringe UDP 5353 al ámbito *de enlace local* : bloquéalo o limita su velocidad en controladores inalámbricos, routers y firewalls basafos en hosts.
2. Desactiva Bonjour por completo en los sistemas que no requieran la detección de servicios:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. En entornos donde Bonjour sea necesario internamente, pero nunca deba atravesar los límites de la red, usa las restricciones de perfil de *AirPlay Receiver* (MDM) o un proxy mDNS.
4. Activa **System Integrity Protection (SIP)** y mantén macOS actualizado: ambas vulnerabilidades anteriores se corrigieron rápidamente, pero para obtener una protección completa era necesario que SIP estuviera activado.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Desactivar Bonjour

Si hay inquietudes de seguridad u otras razones para desactivar Bonjour, puedes hacerlo con el siguiente comando:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [El manual del hacker de Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - Red Teaming en macOS 206: ARD (protocolo Apple Remote Desktop)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Movimiento lateral en macOS: técnicas únicas y populares y ejemplos reales](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Soporte de Apple - Acerca del contenido de seguridad de macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Ejecución remota de código previa a la autenticación en Apple Screen Sharing](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Soporte de Apple - Acerca del contenido de seguridad de macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Uso del protocolo Secure Remote Password (SRP) para la autenticación TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [El arte del malware en Mac, volumen I: Análisis - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
