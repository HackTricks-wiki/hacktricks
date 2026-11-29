# <span class="translation-source-anchor" id="forensics-de-linux"></span><span class="translation-source-anchor" id="linux-forensics"></span>Análisis forense de Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Recopilación inicial de información

### <span class="translation-source-anchor" id="basic-information"></span>Información básica

Antes que nada, se recomienda tener una **unidad USB** con **binarios y bibliotecas de confianza** (puedes usar Ubuntu y copiar las carpetas _/bin_, _/sbin_, _/lib,_ y _/lib64_). Después, monta la unidad USB y modifica las variables de entorno para utilizar esos binarios:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Una vez que hayas configurado el sistema para usar binarios conocidos y fiables, puedes empezar a **extraer información básica**:

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Información sospechosa

Al obtener la información básica, debes comprobar si hay cosas extrañas, como:

- Los **procesos de root** suelen ejecutarse con PID bajos, así que, si encuentras un proceso de root con un PID alto, puede resultar sospechoso
- Comprueba los **inicios de sesión registrados** de usuarios sin shell en `/etc/passwd`
- Comprueba si hay **hashes de contraseñas** en `/etc/shadow` para usuarios sin shell

### <span class="translation-source-anchor" id="memory-dump"></span>Volcado de memoria

Para obtener la memoria del sistema en ejecución, se recomienda usar [**LiME**](https://github.com/504ensicsLabs/LiME).\
Para **compilarlo**, necesitas usar el **mismo kernel** que utiliza la máquina víctima.

> [!TIP]
> Recuerda que **no puedes instalar LiME ni ninguna otra cosa** en la máquina víctima, ya que esto provocaría varios cambios en ella

Por tanto, si tienes una versión idéntica de Ubuntu, puedes usar `apt-get install lime-forensics-dkms`\
En otros casos, debes descargar [**LiME**](https://github.com/504ensicsLabs/LiME) de GitHub y compilarlo con los encabezados del kernel correctos. Para **obtener los encabezados exactos del kernel** de la máquina víctima, puedes simplemente **copiar el directorio** `/lib/modules/<kernel version>` a tu máquina y luego **compilar** LiME usándolos:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME admite 3 **formatos**:

- Raw (todos los segmentos concatenados)
- Padded (igual que Raw, pero con ceros en los bits de la derecha)
- Lime (formato recomendado con metadatos

LiME también puede utilizarse para **enviar el volcado a través de la red** en lugar de almacenarlo en el sistema, usando algo como: `path=tcp:4444`

### <span class="translation-source-anchor" id="creación-de-imágenes-de-disco"></span><span class="translation-source-anchor" id="disk-imaging"></span>Creación de una imagen del disco

#### <span class="translation-source-anchor" id="shutting-down"></span>Apagado

En primer lugar, tendrás que **apagar el sistema**. Esto no siempre es posible, ya que a veces el sistema será un servidor de producción que la empresa no puede permitirse apagar.\
Hay **2 formas** de apagar el sistema: un **apagado normal** y un **apagado «desenchufando el equipo»**. La primera permitirá que los **procesos terminen de la forma habitual** y que el **sistema de archivos** quede **sincronizado**, pero también permitirá que el posible **malware** **destruya pruebas**. El método de «desenchufar el equipo» puede conllevar **cierta pérdida de información** (no se perderá mucha información, puesto que ya hemos tomado una imagen de la memoria) y el **malware no tendrá ninguna oportunidad** de hacer nada al respecto. Por lo tanto, si **sospechas** que puede haber **malware**, ejecuta el **comando** **`sync`** en el sistema y desenchúfalo.

#### <span class="translation-source-anchor" id="tomar-una-imagen-del-disco"></span><span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Obtención de una imagen del disco

Es importante tener en cuenta que, **antes de conectar tu ordenador a cualquier elemento relacionado con el caso**, debes asegurarte de que se **montará en modo de solo lectura** para evitar modificar cualquier información.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="preanálisis-de-la-imagen-de-disco"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Análisis previo de la imagen de disco

Obtención de una imagen de disco sin más datos.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Buscar malware conocido

### <span class="translation-source-anchor" id="modified-system-files"></span>Archivos del sistema modificados

Linux ofrece herramientas para comprobar la integridad de los componentes del sistema, algo fundamental para detectar archivos potencialmente problemáticos.<sup>[[1]](#references)</sup>

- **Sistemas basados en RedHat**: Usa `rpm -Va` para realizar una comprobación exhaustiva.
- **Sistemas basados en Debian**: Usa `dpkg --verify` para una verificación inicial, seguido de `debsums | grep -v "OK$"` (después de instalar `debsums` con `apt-get install debsums`) para identificar cualquier problema.

### <span class="translation-source-anchor" id="detectores-de-malwarerootkit"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Detectores de malware/rootkits

Lee la siguiente página para conocer herramientas que pueden ser útiles para encontrar malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Buscar programas instalados

Para buscar eficazmente programas instalados tanto en sistemas Debian como RedHat, considera utilizar los registros y las bases de datos del sistema, además de realizar comprobaciones manuales en directorios habituales.<sup>[[1]](#references)</sup>

- En Debian, examina _**`/var/lib/dpkg/status`**_ y _**`/var/log/dpkg.log`**_ para obtener detalles sobre la instalación de paquetes; usa `grep` para filtrar información específica.
- Los usuarios de RedHat pueden consultar la base de datos RPM con `rpm -qa --root=/mntpath/var/lib/rpm` para enumerar los paquetes instalados.

Para descubrir software instalado manualmente o fuera de estos gestores de paquetes, explora directorios como _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ y _**`/sbin`**_. Combina los listados de directorios con comandos específicos del sistema para identificar ejecutables que no estén asociados a paquetes conocidos y ampliar así la búsqueda de todos los programas instalados.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Recuperar binarios en ejecución eliminados

Imagina un proceso que se ejecutó desde /tmp/exec y cuyo archivo ejecutable se eliminó después. Es posible recuperarlo.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="triage-de-trazas-de-syscall-con-sqlite-y-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Análisis preliminar de trazas de llamadas al sistema con SQLite y FTS5

Cuando un proceso sigue en ejecución o puede volver a ejecutarse en un entorno de laboratorio, **`strace`** puede proporcionar rápidamente una traza de comportamiento sin necesidad de módulos del kernel ni de telemetría EDR completa. Para trazas grandes, evita leer directamente el registro sin procesar o pegarlo en un LLM: guárdalo en una base de datos **SQLite** y consulta solo el subconjunto mínimo que necesites.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Asociar `strace` a un proceso altera sus tiempos de ejecución y puede afectar a las condiciones de carrera u otros errores sensibles. Siempre que sea posible, es preferible reproducir el comportamiento en una copia o en un sistema de laboratorio.

### <span class="translation-source-anchor" id="capture"></span>Captura

Para un proceso nuevo:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Para un proceso en ejecución:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Opciones útiles:

- `-ff`: seguir los procesos bifurcados y los hilos, y mantener salidas separadas por proceso
- `-ttt`: marcas de tiempo de época para facilitar la correlación de eventos en la línea de tiempo
- `-yy`: asociar los descriptores de archivo con las rutas o sockets subyacentes cuando sea posible
- `-s 4096`: evitar que se trunquen las rutas y los argumentos de búfer largos

### <span class="translation-source-anchor" id="normalize"></span>Normalizar

Un esquema práctico es una fila por llamada al sistema y una fila por argumento:

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Esto evita intentar convertir líneas de llamadas al sistema heterogéneas en una única tabla ancha y mantiene predecibles las relaciones entre datos durante el triaje.

### <span class="translation-source-anchor" id="indexa-los-argumentos-con-mucho-texto-con-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indexar argumentos con mucho texto mediante FTS5

La búsqueda ingenua de rutas con `LIKE "%...%"` se vuelve muy lenta en trazas grandes. Crea un índice FTS5 para el texto de los argumentos y busca en él en su lugar:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Ejemplo: recuperar la actividad de archivos en `/tmp` sin examinar cada fila:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="investigaciones-de-alta-señal"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Investigaciones de alto valor

- **Secuestro de PATH / sudo falso**: busca escrituras y actividad de `chmod`/`rename` en `~/.local/bin/` y, después, relaciónalas con llamadas posteriores a `execve` con nombres que parecen corresponder a comandos privilegiados, como `sudo`.
- **TOCTOU en archivos temporales**: sigue la misma ruta `/tmp/...` a través de `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` y `execve` para identificar intervalos entre la comprobación y el uso.
- **Causa raíz de un fallo**: relaciona el `mmap` de un archivo con escrituras o truncamientos del mismo inode o de la misma ruta por parte de otro proceso y, después, examina la secuencia de señales y salida en busca de `SIGBUS`.
- **Recuperación de destinos de red**: filtra `connect`, `sendto`, `sendmsg`, `recvfrom` y los argumentos relacionados con sockets para extraer las direcciones IP y los puertos de los pares.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Análisis de trazas asistido por LLM

Si quieres que un LLM te ayude, proporciónale una conexión SQLite de **solo lectura** y el esquema completo. Deja que ejecute SQL sin procesar en lugar de colocar la base de datos detrás de funciones auxiliares limitadas. Esto suele funcionar mejor para las uniones, la correlación temporal y las búsquedas FTS.

Reglas prácticas:

- Mantén la base de datos en modo de solo lectura, por ejemplo, con `sqlite3 'file:trace.db?mode=ro'`.
- Dale al modelo ejemplos de consultas válidas con `JOIN` y `FTS5 MATCH`.
- **No** pegues registros de `strace` de varios GB sin procesar en el prompt.
- Haz preguntas concretas, como:
  - «Enumera los archivos persistentes en los que escribió este programa».
  - «¿Creó o reemplazó ejecutables en directorios de PATH controlados por el usuario?».
  - «Explica por qué esta traza termina en SIGBUS».

## <span class="translation-source-anchor" id="inspeccionar-ubicaciones-de-inicio-automático"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Inspeccionar las ubicaciones de inicio automático

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tareas programadas

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="búsqueda-abuso-de-cronanacron-mediante-0anacron-y-stubs-sospechosos"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Detección: abuso de Cron/Anacron mediante 0anacron y archivos auxiliares sospechosos
Los atacantes suelen modificar el archivo auxiliar 0anacron presente en cada directorio /etc/cron.*/ para garantizar su ejecución periódica.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-rollback-de-hardening-de-ssh-y-shells-backdoor"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Búsqueda: reversión del endurecimiento de SSH y shells de puerta trasera
Los cambios en sshd_config y en los shells de las cuentas del sistema son habituales tras la explotación para conservar el acceso.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-indicadores-de-cloud-c2-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Búsqueda: indicadores de C2 en la nube (Dropbox/Cloudflare Tunnel)
- Las balizas de la API de Dropbox suelen usar api.dropboxapi.com o content.dropboxapi.com a través de HTTPS con tokens Authorization: Bearer.
  - Busque en proxy/Zeek/NetFlow tráfico saliente inesperado hacia Dropbox desde servidores.
- Cloudflare Tunnel (`cloudflared`) proporciona un C2 de respaldo a través del puerto 443 saliente.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Servicios

Rutas donde un malware podría instalarse como servicio:

- **/etc/inittab**: Llama a scripts de inicialización como rc.sysinit, que a su vez remiten a scripts de arranque.
- **/etc/rc.d/** y **/etc/rc.boot/**: Contienen scripts para iniciar servicios; el segundo se encuentra en versiones antiguas de Linux.
- **/etc/init.d/**: Se utiliza en ciertas versiones de Linux, como Debian, para almacenar scripts de arranque.
- Los servicios también pueden activarse mediante **/etc/inetd.conf** o **/etc/xinetd/**, según la variante de Linux.
- **/etc/systemd/system**: Directorio para scripts del administrador del sistema y de servicios.
- **/etc/systemd/system/multi-user.target.wants/**: Contiene enlaces a servicios que deben iniciarse en un nivel de ejecución multiusuario.
- **/usr/local/etc/rc.d/**: Para servicios personalizados o de terceros.
- **\~/.config/autostart/**: Para aplicaciones de inicio automático específicas del usuario; puede ser un lugar donde se oculte malware dirigido a usuarios.
- **/lib/systemd/system/**: Archivos de unidad predeterminados para todo el sistema, proporcionados por los paquetes instalados.

#### <span class="translation-source-anchor" id="búsqueda-timers-de-systemd-y-unidades-transitorias"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Búsqueda: temporizadores de systemd y unidades transitorias

La persistencia mediante systemd no se limita a los archivos `.service`. Investiga las unidades `.timer`, las unidades de usuario y las **unidades transitorias** creadas durante la ejecución.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

Las unidades transitorias son fáciles de pasar por alto porque `/run/systemd/transient/` **no es persistente**. Si está recopilando una imagen de un sistema en ejecución, cópielo antes de apagarlo.

### <span class="translation-source-anchor" id="kernel-modules"></span>Módulos del kernel

Los módulos del kernel de Linux, que el malware suele utilizar como componentes de rootkits, se cargan durante el arranque del sistema. Los directorios y archivos esenciales para estos módulos son:

- **/lib/modules/$(uname -r)**: Contiene los módulos de la versión del kernel en ejecución.
- **/etc/modprobe.d**: Contiene archivos de configuración para controlar la carga de módulos.
- **/etc/modprobe** y **/etc/modprobe.conf**: Archivos de configuración global de los módulos.

### <span class="translation-source-anchor" id="otras-ubicaciones-de-autostart"></span><span class="translation-source-anchor" id="other-autostart-locations"></span>Otras ubicaciones de inicio automático

Linux utiliza diversos archivos para ejecutar programas automáticamente cuando un usuario inicia sesión, y estos pueden albergar malware:

- **/etc/profile.d/**\*, **/etc/profile** y **/etc/bash.bashrc**: Se ejecutan cuando cualquier usuario inicia sesión.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** y **\~/.config/autostart**: Archivos específicos del usuario que se ejecutan cuando inicia sesión.
- **/etc/rc.local**: Se ejecuta después de que se hayan iniciado todos los servicios del sistema y marca el final de la transición a un entorno multiusuario.

## <span class="translation-source-anchor" id="examinar-los-logs"></span><span class="translation-source-anchor" id="examine-logs"></span>Examinar los registros

Los sistemas Linux registran las actividades de los usuarios y los eventos del sistema en diversos archivos de registro. Estos registros son fundamentales para identificar accesos no autorizados, infecciones de malware y otros incidentes de seguridad.<sup>[[2]](#references)</sup> Entre los archivos de registro principales se encuentran:

- **/var/log/syslog** (Debian) o **/var/log/messages** (RedHat): Registran mensajes y actividades de todo el sistema.
- **/var/log/auth.log** (Debian) o **/var/log/secure** (RedHat): Registran los intentos de autenticación y los inicios de sesión correctos y fallidos.
  - Utilice `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` para filtrar los eventos de autenticación pertinentes.
- **/var/log/boot.log**: Contiene mensajes de arranque del sistema.
- **/var/log/maillog** o **/var/log/mail.log**: Registran las actividades del servidor de correo electrónico y son útiles para rastrear los servicios relacionados con el correo electrónico.
- **/var/log/kern.log**: Almacena mensajes del kernel, incluidos errores y advertencias.
- **/var/log/dmesg**: Contiene mensajes de los controladores de dispositivos.
- **/var/log/faillog**: Registra los intentos fallidos de inicio de sesión y ayuda en las investigaciones de vulneraciones de seguridad.
- **/var/log/cron**: Registra las ejecuciones de tareas cron.
- **/var/log/daemon.log**: Registra las actividades de los servicios en segundo plano.
- **/var/log/btmp**: Documenta los intentos fallidos de inicio de sesión.
- **/var/log/httpd/**: Contiene los registros de errores y accesos de Apache HTTPD.
- **/var/log/mysqld.log** o **/var/log/mysql.log**: Registran las actividades de la base de datos MySQL.
- **/var/log/xferlog**: Registra las transferencias de archivos por FTP.
- **/var/log/**: Compruebe siempre si hay registros inesperados aquí.

> [!TIP]
> Los registros del sistema Linux y los subsistemas de auditoría pueden deshabilitarse o eliminarse durante una intrusión o un incidente de malware. Dado que los registros de los sistemas Linux suelen contener parte de la información más útil sobre las actividades maliciosas, los intrusos los eliminan habitualmente. Por lo tanto, al examinar los archivos de registro disponibles, es importante buscar lagunas o entradas fuera de orden que puedan indicar que se han eliminado o manipulado registros.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Triaje de journald (`journalctl`)

En los sistemas Linux modernos, el **journal de systemd** suele ser la fuente de mayor valor para la **ejecución de servicios**, los **eventos de autenticación**, las **operaciones de paquetes** y los **mensajes del kernel y del espacio de usuario**. Durante la respuesta en un sistema en ejecución, intente conservar tanto el journal **persistente** (`/var/log/journal/`) como el journal **de tiempo de ejecución** (`/run/log/journal/`), porque la actividad de corta duración de un atacante puede existir solo en este último.<sup>[[5]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Los campos del journal útiles para el análisis inicial incluyen `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` y `MESSAGE`. Si journald se configuró sin almacenamiento persistente, es de esperar que solo haya datos recientes en `/run/log/journal/`.

### <span class="translation-source-anchor" id="triaje-del-framework-de-auditoría-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Análisis inicial del sistema de auditoría (`auditd`)

Si `auditd` está habilitado, úsalo preferentemente siempre que necesites **atribuir procesos** a cambios en archivos, ejecución de comandos, actividad de inicio de sesión o instalación de paquetes.<sup>[[6]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Cuando se hayan desplegado reglas con claves, pivota a partir de ellas en lugar de buscar directamente en los registros sin procesar:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux mantiene un historial de comandos para cada usuario**, almacenado en:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Además, el comando `last -Faiwx` proporciona una lista de inicios de sesión de usuarios. Revísala para detectar inicios de sesión desconocidos o inesperados.

Revisa los archivos que pueden otorgar privilegios adicionales:

- Revisa `/etc/sudoers` para detectar privilegios de usuario inesperados que puedan haberse concedido.
- Revisa `/etc/sudoers.d/` para detectar privilegios de usuario inesperados que puedan haberse concedido.
- Examina `/etc/groups` para identificar pertenencias a grupos o permisos inusuales.
- Examina `/etc/passwd` para identificar pertenencias a grupos o permisos inusuales.

Algunas aplicaciones también generan sus propios registros:

- **SSH**: Examina _\~/.ssh/authorized_keys_ y _\~/.ssh/known_hosts_ para detectar conexiones remotas no autorizadas.
- **Gnome Desktop**: Consulta _\~/.recently-used.xbel_ para ver los archivos a los que se ha accedido recientemente mediante aplicaciones de Gnome.
- **Firefox/Chrome**: Revisa el historial del navegador y las descargas en _\~/.mozilla/firefox_ o _\~/.config/google-chrome_ para detectar actividades sospechosas.
- **VIM**: Revisa _\~/.viminfo_ para obtener detalles de uso, como las rutas de los archivos a los que se ha accedido y el historial de búsquedas.
- **Open Office**: Comprueba los accesos recientes a documentos que puedan indicar que se han comprometido archivos.
- **FTP/SFTP**: Revisa los registros en _\~/.ftp_history_ o _\~/.sftp_history_ para detectar transferencias de archivos que puedan no estar autorizadas.
- **MySQL**: Investiga _\~/.mysql_history_ para ver las consultas MySQL ejecutadas, que podrían revelar actividades no autorizadas en la base de datos.
- **Less**: Analiza _\~/.lesshst_ para consultar el historial de uso, incluidos los archivos visualizados y los comandos ejecutados.
- **Git**: Examina _\~/.gitconfig_ y los archivos _.git/logs_ de los proyectos para detectar cambios en los repositorios.

### <span class="translation-source-anchor" id="registros-usb"></span><span class="translation-source-anchor" id="usb-logs"></span>Registros de USB

[**usbrip**](https://github.com/snovvcrash/usbrip) es un pequeño programa escrito íntegramente en Python 3 que analiza archivos de registro de Linux (`/var/log/syslog*` o `/var/log/messages*`, según la distribución) para construir tablas con el historial de eventos USB.

Es interesante **conocer todos los dispositivos USB que se han utilizado**, y resultará aún más útil si dispones de una lista de dispositivos USB autorizados para detectar «eventos de infracción» (el uso de dispositivos USB que no figuran en esa lista).

### <span class="translation-source-anchor" id="installation"></span>Instalación

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Ejemplos

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Más ejemplos e información en GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Revisar las cuentas de usuario y las actividades de inicio de sesión

Examine _**/etc/passwd**_, _**/etc/shadow**_ y los **registros de seguridad** en busca de nombres inusuales o cuentas creadas o utilizadas en fechas próximas a eventos no autorizados conocidos. Compruebe también si hubo posibles ataques de fuerza bruta contra sudo.\
Además, revise archivos como _**/etc/sudoers**_ y _**/etc/groups**_ para detectar privilegios inesperados concedidos a usuarios.\
Por último, busque cuentas **sin contraseña** o con contraseñas **fáciles de adivinar**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Examinar el sistema de archivos

### <span class="translation-source-anchor" id="analizar-las-estructuras-del-sistema-de-archivos-en-una-investigación-de-malware"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Análisis de las estructuras del sistema de archivos en una investigación de malware

Al investigar incidentes de malware, la estructura del sistema de archivos es una fuente crucial de información, ya que revela tanto la secuencia de los eventos como el contenido del malware. Sin embargo, los autores de malware están desarrollando técnicas para dificultar este análisis, como modificar las marcas de tiempo de los archivos o evitar el uso del sistema de archivos para almacenar datos.<sup>[[1]](#references)</sup>

Para contrarrestar estos métodos antiforenses, es esencial:

- **Realizar un análisis cronológico exhaustivo** con herramientas como **Autopsy** para visualizar las cronologías de eventos o `mactime` de **Sleuth Kit** para obtener datos cronológicos detallados.
- **Investigar los scripts inesperados** en el $PATH del sistema, que podrían incluir scripts de shell o PHP utilizados por atacantes.
- **Examinar `/dev` en busca de archivos atípicos**, ya que tradicionalmente contiene archivos especiales, pero podría albergar archivos relacionados con malware.
- **Buscar archivos o directorios ocultos** con nombres como «.. » (dos puntos y un espacio) o «..^G» (dos puntos y control-G), que podrían ocultar contenido malicioso.
- **Identificar los archivos setuid root** con el comando: `find / -user root -perm -04000 -print` Esto encuentra archivos con permisos elevados que los atacantes podrían aprovechar.
- **Revisar las marcas de tiempo de eliminación** en las tablas de inodos para detectar eliminaciones masivas de archivos, que podrían indicar la presencia de rootkits o troyanos.
- **Inspeccionar los inodos consecutivos** en busca de archivos maliciosos cercanos después de identificar uno, ya que podrían haberse colocado juntos.
- **Comprobar los directorios habituales de archivos binarios** (_/bin_, _/sbin_) en busca de archivos modificados recientemente, ya que el malware podría haberlos alterado.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Ten en cuenta que un **atacante** puede **modificar** la **hora** para hacer que **los archivos parezcan** **legítimos**, pero **no puede** modificar el **inode**. Si descubres que un **archivo** indica que se creó y modificó al **mismo tiempo** que los demás archivos de la misma carpeta, pero su **inode** es **inesperadamente mayor**, entonces **se modificaron las marcas de tiempo de ese archivo**.

### <span class="translation-source-anchor" id="triage-rápido-centrado-en-inodes"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triaje rápido centrado en inodes

Si sospechas que se han empleado técnicas antiforenses, realiza estas comprobaciones centradas en inodes cuanto antes:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Cuando un inode sospechoso se encuentre en una imagen o dispositivo con un sistema de archivos EXT, inspecciona directamente sus metadatos:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Campos útiles:
- **Links**: si es `0`, ninguna entrada de directorio hace referencia actualmente al inode.
- **dtime**: marca de tiempo de eliminación que se establece cuando se desvinculó el inode.
- **ctime/mtime**: ayuda a correlacionar los cambios en los metadatos y el contenido con la cronología del incidente.

### <span class="translation-source-anchor" id="capacidades-xattrs-y-rootkits-de-userland-basados-en-preload"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capacidades, atributos extendidos y rootkits de espacio de usuario basados en precarga

La persistencia en sistemas Linux modernos suele evitar los binarios `setuid` evidentes y, en su lugar, abusa de las **capacidades de archivo**, los **atributos extendidos** y el cargador dinámico.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

Presta especial atención a las bibliotecas a las que se hace referencia desde rutas con permisos de **escritura**, como `/tmp`, `/dev/shm`, `/var/tmp`, o desde ubicaciones inusuales bajo `/usr/local/lib`. Comprueba también si hay binarios con capacidades fuera de la gestión habitual de paquetes y correlaciónalos con los resultados de la verificación de paquetes (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="comparar-archivos-de-diferentes-versiones-del-filesystem"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Comparar archivos de diferentes versiones del sistema de archivos

### <span class="translation-source-anchor" id="resumen-de-la-comparación-de-versiones-del-filesystem"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Resumen de la comparación de versiones del sistema de archivos

Para comparar versiones del sistema de archivos e identificar los cambios, usamos comandos `git diff` simplificados:<sup>[[3]](#references)</sup>

- **Para encontrar archivos nuevos**, compara dos directorios:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Para el contenido modificado**, enumera los cambios ignorando líneas específicas:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Para detectar archivos eliminados**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- Las **opciones de filtrado** (`--diff-filter`) ayudan a limitar los resultados a cambios específicos, como archivos añadidos (`A`), eliminados (`D`) o modificados (`M`).
  - `A`: Archivos añadidos
  - `C`: Archivos copiados
  - `D`: Archivos eliminados
  - `M`: Archivos modificados
  - `R`: Archivos renombrados
  - `T`: Cambios de tipo (p. ej., de archivo a enlace simbólico)
  - `U`: Archivos sin fusionar
  - `X`: Archivos desconocidos
  - `B`: Archivos dañados

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Guía de campo de análisis forense de malware para sistemas Linux: guías de campo de análisis forense digital – Capítulo 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Explicación de los registros de Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Documentación de git diff – opción --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Aplicación de parches para la persistencia: cómo el malware DripDropper para Linux se desplaza por la nube](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Análisis forense de los diarios de Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Auditoría del sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [¡Saluda a Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Extensión FTS5 de SQLite](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
