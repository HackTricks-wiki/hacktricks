# <span class="translation-source-anchor" id="macos-fs-tricks"></span>Trucos de FS en macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>Combinaciones de permisos POSIX

Para un **directorio**, los tres bits de permisos significan algo distinto que en un archivo normal. `chmod(1)` llama «**búsqueda**» al bit de ejecución cuando se aplica a un directorio:<sup>[[2]](#references)</sup>

> `0100` En los archivos, permite que el propietario los ejecute. En los directorios, permite que el propietario **busque** en el directorio.

- **lectura** : puedes **enumerar** las entradas del directorio (listar sus nombres).
- **escritura** : puedes **crear, cambiar el nombre y eliminar entradas** del directorio. Ten en cuenta que esto es una propiedad del directorio *contenedor* , no del archivo: puedes eliminar un archivo que no puedes leer ni modificar, siempre que puedas escribir en su directorio principal.
  - Para eliminar un **subdirectorio** , este debe estar vacío, lo cual a su vez requiere tener suficientes permisos para eliminar todo lo que contiene.
  - Si el directorio tiene el **bit sticky** (`S_ISVTX`, como `/tmp`), esto está restringido: POSIX establece que un proceso solo puede eliminar o cambiar el nombre de archivos en él si es propietario del archivo, propietario del directorio o tiene los privilegios adecuados.<sup>[[1]](#references)</sup>
- **ejecución / búsqueda** : tienes **permiso para recorrer** el directorio. La resolución de nombres de ruta localiza cada componente «en el directorio especificado por su predecesor», por lo que **perder los permisos de búsqueda en cualquier componente individual del prefijo de la ruta hace que todo lo que haya por debajo sea inaccesible mediante la ruta**, incluso si el archivo final es legible por todos.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>Combinaciones peligrosas

**Cómo sobrescribir un archivo o carpeta propiedad de root**, pero:

- El **propietario del directorio** principal de la ruta es el usuario
- El **propietario del directorio** principal de la ruta es un **grupo de usuarios** con **acceso de escritura**
- Un **grupo** de usuarios tiene acceso de **escritura** al **archivo**

Con cualquiera de las combinaciones anteriores, un atacante podría **inyectar** un **enlace simbólico o duro** en la ruta esperada para conseguir escritura arbitraria con privilegios.

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>Caso especial: R+X en la carpeta raíz

Esto se desprende directamente de la regla de resolución de nombres de ruta anterior. Si un **directorio solo concede R+X a root**, los archivos que contiene son inaccesibles *mediante una ruta* para todos los demás — pero los **bits de permisos propios de los archivos pueden seguir siendo permisivos**. El directorio es lo único que se interpone.

Así que cualquier mecanismo que permita sacar el archivo **de ese directorio** —un proceso con privilegios que **mueva, cambie el nombre o copie** una ruta elegida por un atacante a una ubicación que tú *puedas* recorrer— permite leer archivos arbitrarios sin tener que eludir nunca los permisos propios del archivo:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

Busca procesos privilegiados que muevan archivos (instaladores, rotadores de registros, recolectores de datos de fallos y diagnósticos, funciones de copia de seguridad y de «exportación») y que acepten una ruta de origen de un usuario con menos privilegios.

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>Enlace simbólico / enlace duro

### <span class="translation-source-anchor" id="permissive-filefolder"></span>Archivo/carpeta con permisos permisivos

Si un proceso con privilegios escribe datos en un **archivo** que podría estar **controlado** por un **usuario con menos privilegios**, o que podría haber sido **creado previamente** por un usuario con menos privilegios. El usuario podría simplemente **hacer que apunte a otro archivo** mediante un enlace simbólico o duro, y el proceso privilegiado escribirá en ese archivo.

Revisa las otras secciones para ver dónde un atacante podría **abusar de una escritura arbitraria para escalar privilegios**.

### <span class="translation-source-anchor" id="open-o_nofollow"></span>Abrir `O_NOFOLLOW`

Según [`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html): *«Si se usa `O_NOFOLLOW` en la máscara y el archivo de destino pasado a `open()` es un enlace simbólico, la llamada a `open()` fallará».* Solo se comprueba el componente **final** : todos los componentes **intermedios** se resuelven y siguen igualmente. Por tanto, un desarrollador que haya «protegido» una escritura con `O_NOFOLLOW` aún puede ser víctima de un ataque si se coloca un enlace simbólico en cualquier **directorio padre** de la ruta de destino.<sup>[[3]](#references)</sup>

La misma página del manual documenta las opciones que realmente cierran esa brecha:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *«si ... algún componente de la ruta pasada a `open()` es un enlace simbólico, la llamada a `open()` fallará».*
- **`O_RESOLVE_BENEATH`** — *«si ... la resolución de la ruta especificada sale del directorio asociado al descriptor de archivo, la llamada a `openat()` fallará».*

De lo contrario, las opciones restantes para impedir cambios de enlaces simbólicos a mitad de la ruta son usar `openat()` en relación con un descriptor de archivo de directorio que ya hayas validado, o `realpath()` y volver a validar.

## .fileloc

Los archivos con la extensión **`.fileloc`** pueden apuntar a otras aplicaciones o binarios, de modo que, al abrirlos, se ejecutará la aplicación o el binario.\
Ejemplo:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>Descriptores de archivo

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>Filtración de FD (sin `O_CLOEXEC`)

Si una llamada a `open` no incluye la opción `O_CLOEXEC`, el proceso hijo heredará el descriptor de archivo. Así que, si un proceso privilegiado abre un archivo privilegiado y ejecuta un proceso controlado por el atacante, este **heredará el FD del archivo privilegiado**.

El ejemplo clásico es la **LPE de `DYLD_PRINT_TO_FILE` en OS X 10.10** ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld` respetaba `DYLD_PRINT_TO_FILE=/path` incluso en **binarios restringidos (suid root)**, porque esa variable en particular se analizaba fuera de `processDyldEnvironmentVariable()`.
- Ejecutaba `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)`, por lo que **creaba un archivo propiedad de root en una ruta arbitraria**.
- El FD **nunca se cerraba y no tenía la opción close-on-exec**, así que todos los procesos hijos del binario suid heredaban un **FD de escritura a un archivo propiedad de root**.
- Por ejemplo, ejecutar `DYLD_PRINT_TO_FILE=/etc/target suid_binary` y luego leer el número de FD heredado en el proceso hijo permitía realizar escrituras arbitrarias en archivos propiedad de root; incluso `fcntl(fd, F_SETFL, 0)` eliminaba `O_APPEND` para permitir sobrescribir en lugar de añadir.

El mismo patrón aparece siempre que un proceso privilegiado abre un archivo **antes** de ejecutar mediante `exec` algo que tú controlas (herramientas auxiliares, editores al estilo de `crontab` invocados mediante `$EDITOR`, archivos de registro o depuración abiertos desde una ruta definida por una variable de entorno...). Enumera los FD que has heredado con:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

Cualquier FD superior a `2` que apunte a un archivo que no puedas abrir tú mismo constituye una primitiva de escritura arbitraria (o de lectura arbitraria).

## <span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>Evita los trucos con atributos extendidos de cuarentena

### <span class="translation-source-anchor" id="remove-it"></span>Eliminarlo

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>Marca uchg / uchange / uimmutable

Si un archivo o carpeta tiene este atributo inmutable, no será posible asignarle un atributo extendido (xattr).

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>Sistemas de archivos sin compatibilidad con xattr

No todos los sistemas de archivos que macOS puede montar almacenan de forma nativa los **atributos extendidos** . HFS+ y APFS sí lo hacen; **FAT32, exFAT y (la mayoría de los montajes NFS) no** — macOS los emula escribiendo un archivo auxiliar **AppleDouble** llamado `._<filename>` ([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)).<sup>[[5]](#references)</sup>

Esto es importante para la cuarentena, porque el atributo extendido solo persiste si realmente se puede escribir **y volver a leer** desde el mismo volumen:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

Si más adelante se lee el volumen mediante una ruta que ignora el archivo complementario `._` (o este se elimina o se borra), el archivo llega **sin una marca de cuarentena** — y una aplicación `.app` sin cuarentena basta para escapar de App Sandbox, como se explica en [Depuración y evasión de App Sandbox en macOS](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute).

### <span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>Comportamiento de cuarentena de writeextattr, ACL y AppleDouble

Para ver el ejemplo de ACL `writeextattr`, el mecanismo AppleDouble `com.apple.acl.text` y los pasos para crear y validar el archivo auxiliar, consulta [Reproducción de la evasión de cuarentena mediante AppleDouble/ACL](macos-appledouble-acl-quarantine-bypass.md).

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>Eludir las comprobaciones de firma

### <span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>Eludir las comprobaciones de binarios de la plataforma

Algunas comprobaciones de seguridad verifican si el binario es un **binario de la plataforma**, por ejemplo, para permitir la conexión a un servicio XPC. Sin embargo, como se muestra en una evasión en https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/, es posible eludir esta comprobación obteniendo un binario de la plataforma (como /bin/ls) e inyectando el exploit mediante dyld usando una variable de entorno variable de entorno `DYLD_INSERT_LIBRARIES`.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>Eludir las marcas `CS_REQUIRE_LV` y `CS_FORCED_LV`

Un binario en ejecución puede modificar sus propias marcas para eludir las comprobaciones con un código como el siguiente:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>Eludir las firmas de código

Los paquetes contienen el archivo **`_CodeSignature/CodeResources`** , que contiene el **hash** de todos los **archivos** del **paquete**. Ten en cuenta que el hash de CodeResources también está **integrado en el ejecutable**, así que tampoco podemos modificarlo.

Sin embargo, hay algunos archivos cuya firma no se comprobará; estos tienen la clave omit en el plist, por ejemplo:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

Es posible calcular la firma de un recurso desde la línea de comandos con:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>Montar imágenes DMG

Un usuario puede montar una imagen DMG personalizada, incluso encima de algunas carpetas existentes. Así se puede crear un paquete DMG personalizado con contenido personalizado:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

Normalmente, macOS monta los discos comunicándose con el servicio Mach `com.apple.DiskArbitrarion.diskarbitrariond` (proporcionado por `/usr/libexec/diskarbitrationd`). Si se añade el parámetro `-d` al archivo plist de LaunchDaemons y se reinicia, almacenará los registros en `/var/log/diskarbitrationd.log`.\
Sin embargo, es posible usar herramientas como `hdik` y `hdiutil` para comunicarse directamente con la kext `com.apple.driver.DiskImages`.

## <span class="translation-source-anchor" id="arbitrary-writes"></span>Escrituras arbitrarias

### <span class="translation-source-anchor" id="periodic-sh-scripts"></span>Scripts sh periódicos

Si tu script pudiera interpretarse como un **script de shell** , podrías sobrescribir el script de shell **`/etc/periodic/daily/999.local`** , que se ejecuta todos los días.

Puedes **simular** la ejecución de este script con: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>Demonios

Escribe un **LaunchDaemon** arbitrario, como **`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** , con un plist que ejecute un script arbitrario, por ejemplo:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

Solo tienes que generar el script `/Applications/Scripts/privesc.sh` con los **comandos** que quieras ejecutar como root.

### <span class="translation-source-anchor" id="sudoers-file"></span>Archivo sudoers

Si tienes **permisos de escritura arbitrarios**, podrías crear un archivo en la carpeta **`/etc/sudoers.d/`** para otorgarte privilegios de **sudo** .

### <span class="translation-source-anchor" id="path-files"></span>Archivos PATH

El archivo **`/etc/paths`** es uno de los principales lugares donde se define la variable de entorno PATH. Debes ser root para sobrescribirlo, pero si un script de un **proceso privilegiado** ejecuta algún **comando sin la ruta completa**, quizá puedas **secuestrarlo** modificando este archivo.

También puedes escribir archivos en **`/etc/paths.d`** para cargar nuevas carpetas en la variable de entorno `PATH`.

### cups-files.conf

Esta técnica se usó en [este informe](https://www.kandji.io/blog/macos-audit-story-part1).<sup>[[8]](#references)</sup>

Crea el archivo `/etc/cups/cups-files.conf` con el siguiente contenido:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

Esto creará el archivo `/etc/sudoers.d/lpe` con permisos 777. El texto basura adicional al final sirve para provocar la creación del registro de errores.

Luego, escribe en `/etc/sudoers.d/lpe` la configuración necesaria para escalar privilegios, como `%staff ALL=(ALL) NOPASSWD:ALL`.

Luego, modifica de nuevo el archivo `/etc/cups/cups-files.conf` e indica `LogFilePerm 700` para que el nuevo archivo sudoers sea válido al invocar `cupsctl`.

### <span class="translation-source-anchor" id="sandbox-escape"></span>Escape del sandbox

Es posible escapar del sandbox de macOS mediante una escritura arbitraria en el sistema de archivos. Para ver algunos ejemplos, consulta la página [Inicio automático en macOS](../../../../macos-auto-start-locations.md); uno habitual consiste en escribir un archivo de preferencias de Terminal en `~/Library/Preferences/com.apple.Terminal.plist` que ejecute un comando al iniciar y llamarlo mediante `open`.

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>Generar archivos escribibles como otros usuarios

Una técnica muy común de escalada de privilegios consiste en hacer que un **proceso privilegiado cree un archivo para ti** en un directorio que controlas y luego conservar **acceso de escritura** a ese archivo. Se necesitan dos elementos:

1. Un directorio de tu propiedad (o en el que puedas establecer una **ACL heredable**), para que todo lo que se cree dentro herede tus permisos.
2. Un proceso privilegiado/`suid` al que se le pueda indicar **dónde** crear un archivo, normalmente mediante una variable de entorno de depuración o registro, un archivo de configuración o la API XPC de un auxiliar.

La parte de la **ACL heredable** es lo que hace que el archivo creado sea escribible por ti, aunque pertenezca a otro usuario. Las marcas de herencia `file_inherit` / `directory_inherit` están documentadas en [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html):<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

Ahora, cualquier archivo que cree un proceso privilegiado dentro de `$DIRNAME` será **escribible por ti**. Si ese directorio también es una ubicación desde la que más adelante se **ejecuta como root** (`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, un directorio de LaunchDaemon...), esto permite una escalada directa a root. Consulta las secciones [Archivo sudoers](#sudoers-file) y [cups-files.conf](#cups-filesconf) anteriores para saber qué escribir una vez que tengas el archivo.

Para ver un ejemplo completo de la cadena «una variable de entorno hace que un proceso root cree un archivo y el FD se filtra hasta ti», consulta arriba [Filtrar FD (sin `O_CLOEXEC`)](#leak-fd-no-o_cloexec).

## <span class="translation-source-anchor" id="posix-shared-memory"></span>Memoria compartida POSIX

La **memoria compartida POSIX** permite que los procesos de sistemas operativos compatibles con POSIX accedan a una zona de memoria común, lo que facilita una comunicación más rápida que otros métodos de comunicación entre procesos. Consiste en crear o abrir un objeto de memoria compartida con `shm_open()`, establecer su tamaño con `ftruncate()` y asignarlo al espacio de direcciones del proceso mediante `mmap()`. Después, los procesos pueden leer y escribir directamente en esta zona de memoria. Para gestionar el acceso simultáneo y evitar la corrupción de datos, suelen utilizarse mecanismos de sincronización como mutexes o semáforos. Por último, los procesos desasignan y cierran la memoria compartida con `munmap()` y `close()`, y, opcionalmente, eliminan el objeto de memoria con `shm_unlink()`. Este sistema es especialmente eficaz para lograr una IPC rápida y eficiente en entornos donde varios procesos necesitan acceder rápidamente a datos compartidos.

<details>

<summary>Ejemplo de código del productor</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>Ejemplo de código del consumidor</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>Descriptores protegidos de macOS

Los **descriptores protegidos de macOS** son una función de seguridad introducida en macOS para mejorar la seguridad y fiabilidad de las **operaciones con descriptores de archivo** en las aplicaciones de usuario. Estos descriptores protegidos permiten asociar restricciones o «protecciones» específicas a los descriptores de archivo, que el kernel hace cumplir.

Esta función resulta especialmente útil para prevenir ciertas clases de vulnerabilidades de seguridad, como el **acceso no autorizado a archivos** o las **condiciones de carrera**. Estas vulnerabilidades se producen, por ejemplo, cuando un hilo accede a una descripción de archivo y da **a otro hilo vulnerable acceso a ella** , o cuando un proceso hijo vulnerable **hereda** un descriptor de archivo. Algunas funciones relacionadas con esta funcionalidad son:

- `guarded_open_np`: abre un descriptor de archivo con una protección
- `guarded_close_np`: lo cierra
- `change_fdguard_np`: Cambiar las marcas de protección de un descriptor (incluso eliminar la protección)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [POSIX.1-2024 — Definiciones básicas, cap. 4 (permisos de acceso a archivos, protección de directorios y resolución de nombres de ruta)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [Página del manual de `chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html) (bit de búsqueda/ejecución de directorios, marcas de herencia de ACL)
- [3] [Página del manual de `open(2)`](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins - Escalada local de privilegios de DYLD_PRINT_TO_FILE en OS X 10.10](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (descriptor de archivo filtrado sin cierre al ejecutar)
- [5] [The Eclectic Light Company - ¿Qué sistemas de archivos y servicios en la nube conservan los atributos extendidos?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) - Una nueva era de las evasiones del sandbox de macOS](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji - Descubrimiento de vulnerabilidades de Apple: la auditoría de diskarbitrationd y storagekitd, parte 1](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
