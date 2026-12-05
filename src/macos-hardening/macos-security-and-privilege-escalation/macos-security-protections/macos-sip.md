# <span class="translation-source-anchor" id="macos-sip"></span>SIP de macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Información básica**

**La protección de integridad del sistema (SIP)** en macOS es un mecanismo diseñado para impedir que incluso los usuarios con más privilegios realicen cambios no autorizados en carpetas clave del sistema. Esta función desempeña un papel fundamental en el mantenimiento de la integridad del sistema, ya que restringe acciones como añadir, modificar o eliminar archivos en áreas protegidas. Las principales carpetas protegidas por SIP son:

- **/Sistema**
- **/bin**
- **/sbin**
- **/usr**

Las reglas que rigen el comportamiento de SIP se definen en el archivo de configuración ubicado en **`/System/Library/Sandbox/rootless.conf`**. En este archivo, las rutas precedidas por un asterisco (\*) se indican como excepciones a las estrictas restricciones de SIP.

Considera el siguiente ejemplo:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Este fragmento indica que, aunque SIP protege en general el directorio **`/usr`** , hay subdirectorios específicos (`/usr/libexec/cups`, `/usr/local` y `/usr/share/man`) en los que se permiten modificaciones, como indica el asterisco (\*) que precede a sus rutas.

Para comprobar si un directorio o archivo está protegido por SIP, puedes usar el comando **`ls -lOd`** y verificar si aparece la marca **`restricted`** o **`sunlnk`** . Por ejemplo:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

En este caso, la marca **`sunlnk`** indica que el propio directorio `/usr/libexec/cups` **no se puede eliminar**, aunque sí es posible crear, modificar o eliminar archivos en su interior.

Por otro lado:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Aquí, la marca **`restricted`** indica que el directorio `/usr/libexec` está protegido por SIP. En un directorio protegido por SIP, no se pueden crear, modificar ni eliminar archivos.

Además, si un archivo contiene el **atributo** extendido **`com.apple.rootless`** , también estará **protegido por SIP**.

> [!TIP]
> Ten en cuenta que el hook de **Sandbox** **`hook_vnode_check_setextattr`** impide cualquier intento de modificar el atributo extendido **`com.apple.rootless`.**

**SIP también limita otras acciones de root** , como:

- Cargar extensiones del kernel que no sean de confianza
- Obtener puertos de tareas para procesos firmados por Apple
- Modificar variables NVRAM
- Permitir la depuración del kernel

Las opciones se mantienen en la variable nvram como una máscara de bits (`csr-active-config` en Intel; en ARM se lee `lp-sip0` del árbol de dispositivos de arranque). Puedes encontrar las marcas en el código fuente de XNU, en `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Estado de SIP

Puedes comprobar si SIP está habilitado en tu sistema con el siguiente comando:

```bash
csrutil status
```

Si necesitas deshabilitar SIP, debes reiniciar el ordenador en modo de recuperación (pulsando Command+R durante el inicio) y, a continuación, ejecutar el siguiente comando:

```bash
csrutil disable
```

Si quieres mantener SIP habilitado pero eliminar las protecciones de depuración, puedes hacerlo con:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Otras restricciones

- **Impide la carga de extensiones del kernel sin firma** (kexts), lo que garantiza que solo las extensiones verificadas interactúen con el kernel del sistema.
- **Impide la depuración** de los procesos del sistema macOS y protege los componentes esenciales del sistema frente al acceso y la modificación no autorizados.
- **Impide que herramientas** como dtrace inspeccionen los procesos del sistema, lo que protege aún más la integridad de su funcionamiento.

[**Más información sobre SIP en esta charla**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Entitlements relacionados con SIP**

- `com.apple.rootless.xpc.bootstrap`: Controlar launchd
- `com.apple.rootless.install[.heritable]`: Acceder al sistema de archivos
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Gestionar UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: Capacidades de configuración de XPC
- `com.apple.rootless.xpc.effective-root`: Acceso root mediante XPC de launchd
- `com.apple.rootless.restricted-block-devices`: Acceso a dispositivos de bloques sin procesar
- `com.apple.rootless.internal.installer-equivalent`: Acceso irrestricto al sistema de archivos
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Acceso completo a NVRAM
- `com.apple.rootless.storage.label`: Modificar archivos restringidos por el atributo extendido com.apple.rootless con la etiqueta correspondiente
- `com.apple.rootless.volume.VM.label`: Mantener el intercambio de VM en el volumen

## <span class="translation-source-anchor" id="sip-bypasses"></span>Formas de eludir SIP

Eludir SIP permite a un atacante:

- **Acceder a los datos del usuario**: Leer datos confidenciales de los usuarios, como correos, mensajes e historial de Safari, de todas las cuentas de usuario.
- **Eludir TCC**: Manipular directamente la base de datos TCC (Transparencia, Consentimiento y Control) para obtener acceso no autorizado a la cámara web, el micrófono y otros recursos.
- **Establecer persistencia**: Colocar malware en ubicaciones protegidas por SIP, haciendo que sea resistente a la eliminación, incluso con privilegios de root. Esto también incluye la posibilidad de manipular la herramienta de eliminación de malware (MRT).
- **Cargar extensiones del kernel**: Aunque existen medidas de protección adicionales, omitir SIP simplifica el proceso de carga de extensiones del kernel sin firmar.

### <span class="translation-source-anchor" id="installer-packages"></span>Paquetes de instalación

**Los paquetes de instalación firmados con el certificado de Apple** pueden eludir sus protecciones. Esto significa que se bloquearán incluso los paquetes firmados por desarrolladores estándar si intentan modificar directorios protegidos por SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Archivo de SIP inexistente

Una posible laguna es que, si un archivo se especifica en **`rootless.conf` pero no existe actualmente**, se puede crear. El malware podría aprovechar esto para **establecer persistencia** en el sistema. Por ejemplo, un programa malicioso podría crear un archivo .plist en `/System/Library/LaunchDaemons` si aparece en `rootless.conf` pero no está presente.

### com.apple.rootless.install.heritable

> [!CAUTION]
> La autorización **`com.apple.rootless.install.heritable`** permite eludir SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Se descubrió que era posible **intercambiar el paquete de instalación después de que el sistema verificara su firma de** código y, a continuación, el sistema instalaba el paquete malicioso en lugar del original. Como estas acciones las realizaba **`system_installd`**, esto permitía eludir SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Si se instalaba un paquete desde una imagen montada o una unidad externa, el **instalador** **ejecutaba** el binario desde **ese sistema de archivos** (en lugar de hacerlo desde una ubicación protegida por SIP), lo que hacía que **`system_installd`** ejecutara un binario arbitrario.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Los investigadores de esta publicación**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) descubrieron una vulnerabilidad en el mecanismo de protección de la integridad del sistema (SIP) de macOS, denominada vulnerabilidad «Shrootless». Esta vulnerabilidad gira en torno al daemon **`system_installd`** , que tiene una autorización, **`com.apple.rootless.install.heritable`**, que permite a cualquiera de sus procesos secundarios eludir las restricciones del sistema de archivos de SIP.<sup>[[4]](#references)</sup>

El daemon **`system_installd`** instala paquetes firmados por **Apple**.

Los investigadores descubrieron que, durante la instalación de un paquete firmado por Apple (un archivo .pkg), **`system_installd`** **ejecuta** cualquier script de **posinstalación** incluido en el paquete. Estos scripts los ejecuta el shell predeterminado, **`zsh`**, que **ejecuta** automáticamente los comandos del archivo **`/etc/zshenv`** , si existe, incluso en modo no interactivo. Los atacantes podrían aprovechar este comportamiento: al crear un archivo malicioso `/etc/zshenv` y esperar a que **`system_installd` invoque a `zsh`**, podrían realizar operaciones arbitrarias en el dispositivo.<sup>[[4]](#references)</sup>

Además, se descubrió que **`/etc/zshenv` podía utilizarse como técnica general de ataque**, no solo para eludir SIP. Cada perfil de usuario tiene un archivo `~/.zshenv`, que funciona igual que `/etc/zshenv`, pero no requiere permisos de root. Este archivo podría utilizarse como mecanismo de persistencia, activándose cada vez que se inicia `zsh`, o como mecanismo de elevación de privilegios. Si un usuario administrador obtiene privilegios de root mediante `sudo -s` o `sudo <command>`, se activaría el archivo `~/.zshenv`, lo que le otorgaría efectivamente privilegios de root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

En [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) se descubrió que el mismo proceso **`system_installd`** aún podía explotarse porque colocaba el **script posterior a la instalación dentro de una carpeta con un nombre aleatorio, protegida por SIP dentro de `/tmp`**. El problema es que **`/tmp` en sí no está protegido por SIP**, por lo que era posible **montar** una **imagen virtual en él**; luego, el **instalador** colocaba allí el **script posterior a la instalación**, **desmontaba** la imagen virtual, **recrear** todas las **carpetas** y **añadir** el script de **posinstalación** con la **carga útil** que se ejecutaría.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[utilidad fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Se identificó una vulnerabilidad en la que **`fsck_cs`** era inducido a dañar un archivo crucial, debido a su capacidad para seguir **enlaces simbólicos**. En concreto, los atacantes crearon un enlace desde _`/dev/diskX`_ al archivo `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. La ejecución de **`fsck_cs`** en _`/dev/diskX`_ provocó la corrupción de `Info.plist`. La integridad de este archivo es vital para SIP (Protección de la integridad del sistema) del sistema operativo, que controla la carga de extensiones del kernel. Una vez dañado, se ve comprometida la capacidad de SIP para gestionar las exclusiones del kernel.<sup>[[6]](#references)</sup>

Los comandos para explotar esta vulnerabilidad son:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

La explotación de esta vulnerabilidad tiene graves consecuencias. El archivo `Info.plist`, que normalmente se encarga de gestionar los permisos de las extensiones del kernel, deja de ser efectivo. Esto incluye la imposibilidad de incluir ciertas extensiones en la lista negra, como `AppleHWAccess.kext`. Por consiguiente, al quedar fuera de servicio el mecanismo de control de SIP, esta extensión puede cargarse y otorgar acceso no autorizado de lectura y escritura a la RAM del sistema.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Montar sobre carpetas protegidas por SIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Era posible montar un nuevo sistema de archivos sobre **carpetas protegidas por SIP para eludir la protección**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Elusión del actualizador (2016)](https://objective-see.org/blog/blog_0x14.html)

El sistema está configurado para arrancar desde una imagen de disco del instalador integrada en `Install macOS Sierra.app` para actualizar el sistema operativo mediante la utilidad `bless`. El comando utilizado es el siguiente:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

La seguridad de este proceso puede verse comprometida si un atacante modifica la imagen de actualización (`InstallESD.dmg`) antes del arranque. La estrategia consiste en sustituir un cargador dinámico (dyld) por una versión maliciosa (`libBaseIA.dylib`). Este reemplazo hace que se ejecute el código del atacante cuando se inicia el instalador.<sup>[[7]](#references)</sup>

El código del atacante obtiene el control durante el proceso de actualización y aprovecha la confianza del sistema en el instalador. El ataque consiste en modificar la imagen `InstallESD.dmg` mediante el intercambio de métodos, dirigiéndose en particular al método `extractBootBits`. Esto permite inyectar código malicioso antes de utilizar la imagen de disco.<sup>[[7]](#references)</sup>

Además, dentro de `InstallESD.dmg` hay un `BaseSystem.dmg`, que sirve como sistema de archivos raíz del código de actualización. La inyección de una biblioteca dinámica en este sistema permite que el código malicioso se ejecute dentro de un proceso capaz de modificar archivos del sistema operativo, lo que aumenta significativamente el riesgo de que el sistema se vea comprometido.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

En esta charla de [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk), se muestra cómo **`systemmigrationd`** (que puede eludir SIP) ejecuta un script de **bash** y uno de **perl** , que pueden explotarse mediante las variables de entorno **`BASH_ENV`** y **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Como se [**detalla en esta entrada del blog**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), se ejecutaba un script `postinstall` de los paquetes `InstallAssistant.pkg` permitidos:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

y era posible crear un enlace simbólico en `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` que permitiría a un usuario **desproteger cualquier archivo y eludir la protección SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> El derecho **`com.apple.rootless.install`** permite eludir SIP

Se sabe que el derecho `com.apple.rootless.install` permite eludir la Protección de Integridad del Sistema (SIP) en macOS. Se mencionó especialmente en relación con [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

En este caso concreto, el servicio XPC del sistema ubicado en `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` cuenta con este derecho. Esto permite que el proceso correspondiente eluda las restricciones de SIP. Además, cabe destacar que este servicio expone un método que permite mover archivos sin aplicar ninguna medida de seguridad.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Instantáneas selladas del sistema

Las instantáneas selladas del sistema son una función que Apple introdujo en **macOS Big Sur (macOS 11)** como parte de su mecanismo de **Protección de Integridad del Sistema (SIP)** para proporcionar una capa adicional de seguridad y estabilidad al sistema. En esencia, son versiones de solo lectura del volumen del sistema.

Veamos más detalles:

1. **Sistema inmutable**: Las instantáneas selladas del sistema hacen que el volumen del sistema macOS sea «inmutable», es decir, que no se pueda modificar. Esto evita cambios no autorizados o accidentales en el sistema que podrían comprometer la seguridad o la estabilidad del sistema.
2. **Actualizaciones del software del sistema**: Al instalar actualizaciones o mejoras de macOS, el sistema crea una nueva instantánea. A continuación, el volumen de arranque de macOS utiliza **APFS (Apple File System)** para cambiar a esta nueva instantánea. Todo el proceso de aplicación de actualizaciones se vuelve más seguro y fiable, ya que el sistema siempre puede volver a la instantánea anterior si algo sale mal durante la actualización.
3. **Separación de datos**: En combinación con el concepto de separación de los volúmenes de datos y del sistema introducido en macOS Catalina, la función de instantánea sellada del sistema garantiza que todos tus datos y ajustes se almacenen en un volumen «**Datos**» independiente. Esta separación hace que tus datos sean independientes del sistema, lo que simplifica el proceso de actualización del sistema y mejora su seguridad.

Recuerda que macOS administra estas instantáneas automáticamente y que no ocupan espacio adicional en el disco, gracias a las capacidades de uso compartido del espacio de APFS. También es importante tener en cuenta que estas instantáneas son distintas de las **instantáneas de Time Machine**, que son copias de seguridad de todo el sistema accesibles para el usuario.

### <span class="translation-source-anchor" id="check-snapshots"></span>Comprobar instantáneas

El comando **`diskutil apfs list`** muestra los **detalles de los volúmenes APFS** y su disposición:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

En el resultado anterior se puede ver que las **ubicaciones accesibles para el usuario** están montadas en `/System/Volumes/Data`.

Además, la **instantánea del volumen del sistema macOS** está montada en `/` y está **sellada** (firmada criptográficamente por el sistema operativo). Por tanto, si se elude SIP y se modifica, el **sistema operativo ya no podrá arrancar**.

También se puede **verificar que el sello esté habilitado** ejecutando:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Además, el disco de la instantánea también está montado como **solo lectura**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [SyScan360 - Stefan Esser - El hundimiento de S\H/IP en OS X El Capitan](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Blog de Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: «Unauthd» (tres) errores de lógica ftw! - Blog de Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft descubre una nueva vulnerabilidad de macOS, Shrootless, que podría eludir la protección de integridad del sistema](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Análisis técnico: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [La seguridad rootless de Apple, que parecía irrompible, vulnerada por código que cabe en un tuit - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Eludir la protección de integridad del sistema de Apple - Blog de Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Provocando una migraña - Elusión única de SIP en macOS - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple mitiga vulnerabilidades en los scripts del instalador - Blog de Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: La prueba de concepto para eludir SIP cabe incluso en un tuit](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
