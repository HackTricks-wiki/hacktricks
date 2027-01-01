# <span class="translation-source-anchor" id="linux-forensics"></span>Informática forense en Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Elige según la evidencia o la tarea

| Evidencia o tarea | Empieza aquí |
| --- | --- |
| Host Linux en ejecución | [Recopilación inicial de información](#initial-information-gathering) |
| Programas o mapas BPF inesperados | [Telemetría eBPF y búsqueda de rootkits](#ebpf-telemetry-and-rootkit-hunting) |
| Archivos de registro del sistema o de autenticación | [Análisis de registros de Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Journals de systemd, activos o copiados | [Conservación del journal e inspección sin conexión](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Registros de auditoría | [Atribución con auditd y búsquedas por clave](linux-log-analysis.md#audit-framework-triage-auditd) |
| Traza de llamadas al sistema de un proceso | [Triaje con strace, SQLite y FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Imagen de disco | [Análisis preliminar de una imagen de disco](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Recopilación inicial de información

### <span class="translation-source-anchor" id="basic-information"></span>Información básica

En primer lugar, se recomienda tener una **memoria USB** con **binarios y bibliotecas de confianza** (puedes obtener Ubuntu y copiar las carpetas _/bin_, _/sbin_, _/lib,_ y _/lib64_); luego, monta la memoria USB, y modifica las variables de entorno para usar esos binarios:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Una vez que hayas configurado el sistema para usar binarios de confianza, puedes empezar a **extraer información básica**:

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

Mientras obtienes la información básica, debes buscar cosas extrañas como:

- **Los procesos de root** suelen ejecutarse con PIDS bajos, así que si encuentras un proceso de root con un PID alto, puedes sospechar
- Comprueba los **inicios de sesión registrados** de usuarios sin shell en `/etc/passwd`
- Busca **hashes de contraseñas** en `/etc/shadow` de usuarios sin shell

### <span class="translation-source-anchor" id="memory-dump"></span>Volcado de memoria

Para obtener la memoria del sistema en ejecución, se recomienda usar [**LiME**](https://github.com/504ensicsLabs/LiME).\
Para **compilarlo** , debes usar el **mismo kernel** que utiliza la máquina víctima.

> [!TIP]
> Recuerda que **no puedes instalar LiME ni ninguna otra cosa** en la máquina víctima, ya que esto provocaría varios cambios en ella

Por lo tanto, si tienes una versión idéntica de Ubuntu, puedes usar `apt-get install lime-forensics-dkms`\
En los demás casos, debes descargar [**LiME**](https://github.com/504ensicsLabs/LiME) de GitHub y compilarlo con los encabezados correctos del kernel. Para **obtener los encabezados exactos del kernel** de la máquina víctima, basta con **copiar el directorio** `/lib/modules/<kernel version>` a tu máquina y luego **compilar** LiME usándolos:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME admite 3 **formatos**:

- Sin formato (todos los segmentos concatenados)
- Con relleno (igual que sin formato, pero con ceros en los bits correspondientes)
- Lime (formato recomendado, con metadatos

LiME también se puede usar para **enviar el volcado por red** en lugar de guardarlo en el sistema, usando algo como: `path=tcp:4444`

Para analizar la imagen de memoria del sistema adquirida, continúa con [Símbolos y perfiles de SO de Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Creación de imágenes de disco

#### <span class="translation-source-anchor" id="shutting-down"></span>Apagado

En primer lugar, tendrás que **apagar el sistema**. Esto no siempre es posible, ya que a veces el sistema será un servidor de producción que la empresa no puede permitirse apagar.\
Hay **2 maneras** de apagar el sistema: un **apagado normal** y un apagado de **«desenchufar el cable»**. La primera permitirá que los **procesos terminen como de costumbre** y que el **sistema de archivos** se **sincronice**, pero también dará la oportunidad al posible **malware** de **destruir pruebas**. El método de «desenchufar el cable» puede provocar **cierta pérdida de información** (no se perderá mucha información, ya que ya hemos hecho una imagen de la memoria) y el **malware no tendrá oportunidad** de hacer nada al respecto. Por lo tanto, si **sospechas** que puede haber **malware**, simplemente ejecuta el **`sync`** **comando** en el sistema y desenchufa el cable.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Crear una imagen del disco

Es importante tener en cuenta que **antes de conectar tu computadora a cualquier elemento relacionado con el caso**, debes asegurarte de que esté **montada en modo de solo lectura** para evitar modificar información.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Análisis preliminar de una imagen de disco

Crear una imagen de disco sin más datos.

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

Linux ofrece herramientas para garantizar la integridad de los componentes del sistema, algo fundamental para detectar archivos potencialmente problemáticos.<sup>[[1]](#references)</sup>

- **Sistemas basados en RedHat**: usa `rpm -Va` para realizar una comprobación exhaustiva.
- **Sistemas basados en Debian**: usa `dpkg --verify` para una verificación inicial, seguida de `debsums | grep -v "OK$"` (después de instalar `debsums` con `apt-get install debsums`) para identificar posibles problemas.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Telemetría eBPF y búsqueda de rootkits

Las investigaciones sobre rootkits han demostrado la existencia tanto de implantes basados en eBPF, como TripleCross, como de puertas traseras basadas en BPF, como las variantes de BPFDoor. Considera los programas, las conexiones o los mapas BPF inesperados como pistas para la investigación, no como prueba de vulneración.<sup>[[8]](#references)[[9]](#references)</sup> Establece una línea de base de los sistemas autorizados con `bpftool` o `eBPFmon`: `bpftool` puede enumerar programas y mapas, volcar las instrucciones de los programas y consultar las funciones compatibles, mientras que eBPFmon presenta esa información en una TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

Correlaciona la salida de `bpftool` con las conexiones previstas de la NIC o de cgroups; un programa `xdp` o `kprobe` inesperado, propiedad de un PID no autorizado, es una pista para la investigación, no una prueba concluyente de una carga útil inyectada.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Detectores de malware y rootkits

Lee la siguiente página para conocer herramientas que pueden ser útiles para encontrar malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Buscar programas instalados

Para buscar eficazmente programas instalados en sistemas Debian y RedHat, considera consultar los registros y las bases de datos del sistema, además de revisar manualmente los directorios habituales.<sup>[[1]](#references)</sup>

- En Debian, consulta _**`/var/lib/dpkg/status`**_ y _**`/var/log/dpkg.log`**_ para obtener detalles sobre las instalaciones de paquetes, usando `grep` para filtrar información específica.
- Los usuarios de RedHat pueden consultar la base de datos de RPM con `rpm -qa --root=/mntpath/var/lib/rpm` para listar los paquetes instalados.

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

Imagina un proceso que se ejecutó desde /tmp/exec y luego se eliminó. Es posible extraerlo

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Clasificación de trazas de llamadas al sistema con SQLite y FTS5

Cuando un proceso sigue en ejecución o se puede volver a ejecutar en un laboratorio, **`strace`** puede proporcionar rápidamente una traza de comportamiento sin necesidad de módulos del kernel ni de telemetría EDR completa. En el caso de trazas grandes, evita leer directamente el registro sin procesar o pegarlo en un LLM: almacénalo en una base de datos **SQLite** y consulta solo el subconjunto mínimo que necesites.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Adjuntar `strace` modifica los tiempos del proceso y puede afectar las condiciones de carrera u otros errores frágiles. Si es posible, prefiere reproducirlo en una copia o en un sistema de laboratorio.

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

- `-ff`: sigue los procesos bifurcados y los hilos, y mantiene salidas por proceso
- `-ttt`: marcas de tiempo Unix para facilitar la correlación de la cronología
- `-yy`: resuelve los descriptores de archivo a las rutas o sockets asociados cuando es posible
- `-s 4096`: evita que se trunquen las rutas largas y los argumentos de búfer

### <span class="translation-source-anchor" id="normalize"></span>Normalización

Un esquema práctico consiste en una fila por llamada al sistema y una fila por argumento:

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

Así se evita intentar aplanar líneas heterogéneas de llamadas al sistema en una sola tabla ancha y se mantienen predecibles las uniones durante la clasificación.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indexar argumentos con mucho texto mediante FTS5

La búsqueda ingenua de rutas con `LIKE "%...%"` se vuelve muy lenta en trazas grandes. Crea un índice FTS5 para el texto de los argumentos y busca allí:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Ejemplo: recuperar la actividad de archivos en `/tmp` sin recorrer todas las filas:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Investigaciones con señales de alta confianza

- **Secuestro de PATH / sudo falso**: busca escrituras y actividad de `chmod`/`rename` en `~/.local/bin/`, y luego correlaciónalas con llamadas posteriores a `execve` de nombres que parecen privilegiados, como `sudo`.
- **TOCTOU en archivos temporales**: rastrea la misma ruta `/tmp/...` en `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` y `execve` para identificar brechas entre la comprobación y el uso.
- **Causa raíz de un fallo**: correlaciona el `mmap` de un archivo con escrituras o truncamientos del mismo inodo o ruta por parte de otro proceso; luego examina la secuencia de señales y salida en busca de `SIGBUS`.
- **Recuperación de destinos de red**: filtra `connect`, `sendto`, `sendmsg`, `recvfrom` y los argumentos relacionados con sockets para extraer las IP y los puertos de los pares.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Análisis de trazas asistido por LLM

Si quieres que un LLM te ayude, expón un identificador de SQLite **de solo lectura** y proporciónale el esquema completo. Deja que ejecute SQL sin procesar en lugar de envolver la base de datos en funciones auxiliares limitadas. Esto suele funcionar mejor para las uniones, la correlación temporal y las búsquedas FTS.

Reglas prácticas:

- Mantén la base de datos en modo de solo lectura, por ejemplo, con `sqlite3 'file:trace.db?mode=ro'`.
- Proporciona al modelo ejemplos de consultas válidas `JOIN` y `FTS5 MATCH`.
- **No** pegues registros `strace` sin procesar de varios GB en la solicitud.
- Haz preguntas concretas, como:
  - «Enumera los archivos persistentes escritos por este programa».
  - «¿Creó o reemplazó ejecutables en directorios PATH controlados por el usuario?»
  - «Explica por qué esta traza termina en SIGBUS».

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Inspecciona las ubicaciones de inicio automático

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Búsqueda: abuso de Cron/Anacron mediante 0anacron y archivos auxiliares sospechosos
Los atacantes suelen modificar el archivo auxiliar 0anacron presente en cada directorio /etc/cron.*/ para garantizar una ejecución periódica.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Búsqueda: reversión del endurecimiento de SSH y shells de puerta trasera
Los cambios en sshd_config y en los shells de las cuentas del sistema son habituales después de una intrusión para conservar el acceso.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Búsqueda: indicadores de C2 en la nube (Dropbox/Cloudflare Tunnel)
- Las señales periódicas de la API de Dropbox suelen usar api.dropboxapi.com o content.dropboxapi.com mediante HTTPS con tokens Authorization: Bearer.
  - Busca en los registros de proxy, Zeek o NetFlow tráfico saliente inesperado hacia Dropbox desde servidores.
- Cloudflare Tunnel (`cloudflared`) proporciona una vía de respaldo para C2 a través del puerto 443 saliente.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Servicios

Rutas donde se podría instalar malware como servicio:

- **/etc/inittab**: llama a scripts de inicialización como rc.sysinit, que a su vez redirigen a otros scripts de arranque.
- **/etc/rc.d/** y **/etc/rc.boot/**: contienen scripts para iniciar servicios; el segundo se encuentra en versiones antiguas de Linux.
- **/etc/init.d/**: se utiliza en algunas versiones de Linux, como Debian, para almacenar scripts de inicio.
- Los servicios también pueden activarse mediante **/etc/inetd.conf** o **/etc/xinetd/**, según la variante de Linux.
- **/etc/systemd/system**: directorio para scripts del administrador del sistema y de servicios.
- **/etc/systemd/system/multi-user.target.wants/**: contiene enlaces a los servicios que deben iniciarse en un nivel de ejecución multiusuario.
- **/usr/local/etc/rc.d/**: para servicios personalizados o de terceros.
- **\~/.config/autostart/**: para aplicaciones de inicio automático específicas del usuario, que pueden servir de escondite para malware dirigido a usuarios.
- **/lib/systemd/system/**: archivos de unidad predeterminados para todo el sistema, proporcionados por los paquetes instalados.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Búsqueda: temporizadores de systemd y unidades transitorias

La persistencia de systemd no se limita a los archivos `.service`. Investigue las unidades `.timer`, las unidades a nivel de usuario y las **unidades transitorias** creadas durante la ejecución.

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

Es fácil pasar por alto las unidades transitorias porque `/run/systemd/transient/` es **no persistente**. Si está recopilando una imagen en vivo, cópiela antes de apagar el sistema.

### <span class="translation-source-anchor" id="kernel-modules"></span>Módulos del kernel

Los módulos del kernel de Linux, que el malware suele utilizar como componentes de rootkits, se cargan al iniciar el sistema. Entre los directorios y archivos fundamentales para estos módulos se incluyen:

- **/lib/modules/$(uname -r)**: contiene los módulos de la versión del kernel en ejecución.
- **/etc/modprobe.d**: contiene archivos de configuración para controlar la carga de módulos.
- **/etc/modprobe** y **/etc/modprobe.conf**: archivos para la configuración global de módulos.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Otras ubicaciones de inicio automático

Linux utiliza varios archivos para ejecutar programas automáticamente cuando un usuario inicia sesión, que podrían albergar malware:

- **/etc/profile.d/**\*, **/etc/profile** y **/etc/bash.bashrc**: se ejecutan al iniciar sesión cualquier usuario.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** y **\~/.config/autostart**: archivos específicos del usuario que se ejecutan cuando este inicia sesión.
- **/etc/rc.local**: se ejecuta después de que se hayan iniciado todos los servicios del sistema y marca el final de la transición a un entorno multiusuario.

## <span class="translation-source-anchor" id="examine-logs"></span>Examine los registros

Para consultar los registros del sistema y de autenticación, journald, auditd, los historiales de comandos y aplicaciones y el historial de eventos USB, consulte [análisis de registros de Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Revise las cuentas de usuario y las actividades de inicio de sesión

Examina _**/etc/passwd**_, _**/etc/shadow**_ y los **registros de seguridad** en busca de nombres inusuales o cuentas creadas o utilizadas cerca de eventos no autorizados conocidos. Además, comprueba si hay posibles ataques de fuerza bruta contra sudo.\
Asimismo, revisa archivos como _**/etc/sudoers**_ y _**/etc/groups**_ para detectar privilegios inesperados concedidos a usuarios.\
Por último, busca cuentas **sin contraseña** o con contraseñas **fáciles de adivinar** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Examinar el sistema de archivos

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Análisis de las estructuras del sistema de archivos en la investigación de malware

Al investigar incidentes de malware, la estructura del sistema de archivos es una fuente de información crucial que revela tanto la secuencia de los eventos como el contenido del malware. Sin embargo, los autores de malware desarrollan técnicas para dificultar este análisis, como modificar las marcas de tiempo de los archivos o evitar el sistema de archivos para almacenar datos.<sup>[[1]](#references)</sup>

Para contrarrestar estos métodos antiforenses, es esencial:

- **Realizar un análisis exhaustivo de la cronología** con herramientas como **Autopsy** , para visualizar cronologías de eventos, o **Sleuth Kit** `mactime`, para obtener datos cronológicos detallados.
- **Investigar los scripts inesperados** en la variable $PATH del sistema, que podrían incluir scripts de shell o PHP utilizados por atacantes.
- **Examinar `/dev` en busca de archivos atípicos**, ya que tradicionalmente contiene archivos especiales, pero también puede albergar archivos relacionados con malware.
- **Buscar archivos o directorios ocultos** con nombres como «.. » (dos puntos y un espacio) o «..^G» (dos puntos y control-G), que podrían ocultar contenido malicioso.
- **Identificar archivos setuid de root** mediante el comando: `find / -user root -perm -04000 -print` Esto encuentra archivos con permisos elevados que los atacantes podrían aprovechar.
- **Revisar las marcas de tiempo de eliminación** en las tablas de inodos para detectar eliminaciones masivas de archivos, que podrían indicar la presencia de rootkits o troyanos.
- **Inspeccionar los inodos consecutivos** para buscar archivos maliciosos cercanos después de identificar uno, ya que podrían haberse colocado juntos.
- **Revisar los directorios binarios habituales** (_/bin_, _/sbin_) en busca de archivos modificados recientemente, ya que el malware podría haberlos alterado.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Ten en cuenta que un **atacante** puede **modificar** la **hora** para hacer que los **archivos parezcan** **legítimos**, pero no **puede** modificar el **inodo**. Si observas que un **archivo** indica que se creó y modificó al **mismo tiempo** que el resto de los archivos de la misma carpeta, pero su **inodo** es **inesperadamente grande**, significa que se **modificaron las marcas de tiempo de ese archivo**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triaje rápido centrado en inodos

Si sospechas que se están empleando técnicas antiforenses, realiza cuanto antes estas comprobaciones centradas en inodos:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Cuando un inodo sospechoso se encuentre en una imagen o dispositivo con un sistema de archivos EXT, inspecciona directamente los metadatos del inodo:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Campos útiles:
- **Enlaces**: si es `0`, ninguna entrada de directorio hace referencia actualmente al inodo.
- **dtime**: marca de tiempo de eliminación establecida cuando se desvinculó el inodo.
- **ctime/mtime**: ayuda a correlacionar los cambios de metadatos y contenido con la cronología del incidente.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capacidades, atributos extendidos y rootkits de espacio de usuario basados en precarga

La persistencia moderna en Linux suele evitar los binarios `setuid` evidentes y, en su lugar, abusa de las **capacidades de archivo**, los **atributos extendidos** y el cargador dinámico.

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

Presta especial atención a las bibliotecas referenciadas desde rutas **con permisos de escritura** , como `/tmp`, `/dev/shm`, `/var/tmp` o ubicaciones inusuales dentro de `/usr/local/lib`. Comprueba también si hay binarios con capacidades fuera de los paquetes habituales y compáralos con los resultados de la verificación de paquetes (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Comparar versiones diferentes del sistema de archivos

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Resumen de la comparación de versiones del sistema de archivos

Para comparar versiones del sistema de archivos e identificar cambios, usamos comandos simplificados de `git diff`:<sup>[[2]](#references)</sup>

- **Para encontrar archivos nuevos**, compara dos directorios:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Para ver contenido modificado**, enumera los cambios ignorando líneas específicas:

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

- [1] [Guía práctica de análisis forense de malware para sistemas Linux: Guías prácticas de informática forense digital – Capítulo 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary: aplicar parches para lograr persistencia: cómo el malware Linux DripDropper se desplaza por la nube](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Saluda a Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Extensión SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: una nueva herramienta para explorar e interactuar con aplicaciones eBPF](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor en redes de telecomunicaciones](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Documentación de BPF — Documentación del kernel de Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
