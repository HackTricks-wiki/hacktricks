# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Extensiones del kernel y cachés del kernel de macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Información básica

Las extensiones del kernel (kexts) son **paquetes** con una extensión **`.kext`** que se **cargan directamente en el espacio del kernel de macOS** y proporcionan funcionalidades adicionales al sistema operativo principal.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Estado de obsolescencia y DriverKit / extensiones del sistema  
A partir de **macOS Catalina (10.15)** , Apple marcó la mayoría de los KPI heredados como *obsoletos* e introdujo los frameworks **System Extensions y DriverKit** , que se ejecutan en el **espacio de usuario**. A partir de **macOS Big Sur (11)** , el sistema operativo *se negará a cargar* kexts de terceros que dependan de KPI obsoletos, a menos que el equipo se inicie en el modo **Seguridad reducida** . En los Apple Silicon, habilitar kexts también requiere que el usuario:

1. Reinicie en **Recuperación** → *Utilidad de Seguridad de Arranque*.
2. Seleccione **Seguridad reducida** y marque **«Permitir la gestión por parte del usuario de las extensiones del kernel de desarrolladores identificados»**.
3. Reinicie y apruebe la kext desde **Ajustes del Sistema → Privacidad y seguridad**.

Los controladores de espacio de usuario escritos con DriverKit/System Extensions **reducen drásticamente la superficie de ataque** , ya que los fallos o la corrupción de memoria quedan confinados a un proceso en un entorno aislado, en lugar de al espacio del kernel.<sup>[[1]](#references)</sup>  

> 📝 A partir de macOS Sequoia (15), Apple ha eliminado por completo varios KPI heredados de redes y USB: la única solución compatible con versiones futuras para los proveedores es migrar a System Extensions.

### <span class="translation-source-anchor" id="requirements"></span>Requisitos

Obviamente, esto es tan potente que **cargar una extensión del kernel es complicado**. Estos son los **requisitos** que debe cumplir una extensión del kernel para cargarse:

- Al **entrar en el modo de recuperación**, se debe **permitir la carga de extensiones del kernel** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- La extensión del kernel debe estar **firmada con un certificado de firma de código del kernel**, que solo puede **conceder Apple**. Apple revisará detalladamente la empresa y los motivos por los que se necesita.
- La extensión del kernel también debe estar **notarizada**; Apple podrá comprobar si contiene malware.
- Después, el usuario **root** es quien puede **cargar la extensión del kernel** y los archivos del paquete deben **pertenecer a root**.
- Durante el proceso de carga, el paquete debe prepararse en una **ubicación protegida que no sea propiedad de root**: `/Library/StagedExtensions` (requiere la autorización `com.apple.rootless.storage.KernelExtensionManagement`).
- Por último, al intentar cargarla, el usuario [**recibirá una solicitud de confirmación**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) y, si la acepta, será necesario **reiniciar** el equipo para cargarla.

### <span class="translation-source-anchor" id="loading-process"></span>Proceso de carga

En Catalina era así: resulta interesante observar que el proceso de **verificación** se lleva a cabo en el **espacio de usuario**. Sin embargo, solo las aplicaciones con la autorización **`com.apple.private.security.kext-management`** pueden **solicitar al kernel que cargue una extensión**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. La CLI **`kextutil`** **inicia** el proceso de **verificación** para cargar una extensión
   - Se comunicará con **`kextd`** enviando una solicitud mediante un **servicio Mach**.
2. **`kextd`** comprobará varias cosas, como la **firma**
   - Se comunicará con **`syspolicyd`** para **comprobar** si se puede **cargar** la extensión.
3. **`syspolicyd`** **preguntará** al **usuario** si la extensión no se había cargado anteriormente.
   - **`syspolicyd`** comunicará el resultado a **`kextd`**
4. **`kextd`** finalmente podrá **indicarle al kernel que cargue** la extensión

Si **`kextd`** no está disponible, **`kextutil`** puede realizar las mismas comprobaciones.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Enumeración y administración (kexts cargadas)

`kextstat` era la herramienta histórica, pero está **obsoleta** en las versiones recientes de macOS. La interfaz moderna es **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

La sintaxis antigua sigue disponible como referencia:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

También se puede usar `kmutil inspect` para **volcar el contenido de una colección del kernel (KC)** o verificar que una kext resuelva todas las dependencias de símbolos:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>Caché del kernel

> [!CAUTION]
> Aunque se espera que las extensiones del kernel estén en `/System/Library/Extensions/`, si vas a esta carpeta **no encontrarás ningún binario**. Esto se debe a la **caché del kernel** y, para analizar una `.kext`, necesitas encontrar la manera de obtenerla.

La **caché del kernel** es una **versión precompilada y preenlazada del kernel XNU**, junto con **controladores** de dispositivos esenciales y **extensiones del kernel**. Se almacena en un formato **comprimido** y se descomprime en memoria durante el proceso de arranque. La caché del kernel permite **reducir el tiempo de arranque** al tener disponible una versión del kernel y de los controladores esenciales lista para ejecutarse, lo que reduce el tiempo y los recursos que, de otro modo, se dedicarían a cargar y enlazar dinámicamente estos componentes durante el arranque.

Las principales ventajas de la caché del kernel son la **velocidad de carga** y que todos los módulos están preenlazados (sin retrasos de carga). Además, una vez preenlazados todos los módulos, se puede eliminar KXLD de la memoria, por lo que **XNU no puede cargar nuevas KEXT.**

> [!TIP]
> La herramienta [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) descifra los contenedores AEA de Apple (Apple Encrypted Archive / recurso AEA), el formato de contenedor cifrado que Apple usa para los recursos OTA y algunos componentes de IPSW, y puede generar el archivo .dmg o el archivo del recurso subyacente, que luego puedes extraer con las herramientas aastuff proporcionadas.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Caché local del kernel
  
En iOS se encuentra en **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** ; en macOS puedes encontrarla con: **`find / -name "kernelcache" 2>/dev/null`** \
En mi caso, en macOS la encontré en:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Encuentra también aquí la [**caché del kernel de la versión 14 con símbolos**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Comprimido en IMG4 / BVX2 (LZFSE)

El formato de archivo IMG4 es un formato contenedor que Apple utiliza en sus dispositivos iOS y macOS para **almacenar y verificar de forma segura** componentes del firmware (como la **caché del kernel**). El formato IMG4 incluye un encabezado y varias etiquetas que encapsulan diferentes piezas de datos, como la carga útil propiamente dicha (por ejemplo, un kernel o un gestor de arranque), una firma y un conjunto de propiedades del manifiesto. El formato admite la verificación criptográfica, lo que permite al dispositivo confirmar la autenticidad y la integridad del componente de firmware antes de ejecutarlo.

Suele estar compuesto por los siguientes componentes:

- **Carga útil (IM4P)**:
  - A menudo comprimida (LZFSE4, LZSS, …)
  - Cifrada de forma opcional
- **Manifiesto (IM4M)**:
  - Contiene la firma
  - Diccionario adicional de clave/valor
- **Información de restauración (IM4R)**:
  - También conocida como APNonce
  - Evita la repetición de algunas actualizaciones
  - OPCIONAL: Por lo general, no se encuentra

Descomprimir el Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Desarmar los símbolos del kernel

**`Disarm`** permite simbolicar funciones del kernelcache mediante comparadores. Estos comparadores son simplemente reglas de patrones sencillas (líneas de texto) que indican a disarm cómo reconocer y simbolicar automáticamente funciones, argumentos y cadenas de pánico o registro dentro de un binario.

Básicamente, indicas la cadena que utiliza una función y disarm la encuentra y la **simbolica**.

Puedes encontrar algunos `xnu.matchers` en [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html), en la sección **`Matchers`** . También puedes crear tus propios comparadores.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Descargar

Un **IPSW (software para iPhone/iPad)** es el formato de paquete de firmware de Apple que se utiliza para restaurar y actualizar dispositivos, así como para distribuir paquetes de firmware completos. Entre otras cosas, contiene el **kernelcache**.

- [**GitHub de KernelDebugKit**](https://github.com/dortania/KdkSupportPkg/releases)

En [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) es posible encontrar todos los kits de depuración del kernel. Puedes descargarlo, montarlo, abrirlo con la herramienta [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), acceder a la carpeta **`.kext`** y **extraerlo**.

Comprueba si contiene símbolos con:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

En ocasiones, Apple publica **kernelcache** con **símbolos**. Puedes descargar algunos firmwares con símbolos siguiendo los enlaces de esas páginas. Los firmwares incluirán el **kernelcache** , entre otros archivos.

Para **extraer** la caché del kernel, puedes hacer lo siguiente:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Otra opción para **extraer** los archivos es empezar cambiando la extensión de `.ipsw` a `.zip` y **descomprimirlo** .

Después de extraer el firmware, obtendrás un archivo como: **`kernelcache.release.iphone14`**. Está en formato **IMG4** ; puedes extraer la información de interés con:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Inspeccionar la caché del kernel

Comprueba si la caché del kernel tiene símbolos con

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Con esto, ahora podemos **extraer todas las extensiones** o **la que te interese:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Vulnerabilidades recientes y técnicas de explotación

| Año | CVE | Resumen |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Un fallo lógico en **`storagekitd`** permitió a un atacante *root* registrar un paquete de sistema de archivos malicioso que acabó cargando un **kext sin firmar**, **eludiendo la Protección de Integridad del Sistema (SIP)** y permitiendo la persistencia de rootkits. Corregido en macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Se podía abusar del daemon de instalación con el derecho `com.apple.rootless.install` para ejecutar scripts arbitrarios posteriores a la instalación, desactivar SIP y cargar kexts arbitrarios. <sup>[[3]](#references)</sup> |

**Conclusiones para equipos red team**

1. **Busca daemons con derechos (`codesign -dvv /path/bin | grep entitlements`) que interactúen con Disk Arbitration, Installer o la gestión de kexts.**  
2. **Abusar de las omisiones de SIP casi siempre permite cargar un kext → ejecutar código en el kernel**.

**Consejos de defensa**

*Mantén SIP habilitada*, supervisa las invocaciones de `kmutil load`/`kmutil create -n aux` procedentes de binarios que no sean de Apple y genera alertas ante cualquier escritura en `/Library/Extensions`. Los eventos de Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` ofrecen visibilidad casi en tiempo real.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Depuración del kernel y las extensiones del kernel de macOS

El flujo de trabajo recomendado por Apple consiste en crear un **Kernel Debug Kit (KDK)** que coincida con la compilación en ejecución y, después, conectar **LLDB** mediante una sesión de red **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Depuración local puntual de un pánico

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Depuración remota en vivo desde otro Mac

1. Descarga e instala la versión exacta del **KDK** para el equipo de destino.
2. Conecta el Mac de destino y el Mac anfitrión con un **cable USB-C o Thunderbolt**.
3. En el **destino**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. En el **anfitrión**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Conectar LLDB a una extensión del kernel específica que esté cargada

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP solo expone una interfaz de **solo lectura** . Para la instrumentación dinámica, tendrás que aplicar parches al binario en disco, aprovechar la **interceptación de funciones del kernel** (p. ej., `mach_override`) o migrar el controlador a un **hipervisor** para obtener acceso completo de lectura y escritura.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Seguridad de DriverKit para macOS - Guía de seguridad de las plataformas Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Análisis de CVE-2024-44243, una vulnerabilidad que permite eludir la protección de integridad del sistema mediante extensiones del kernel de macOS - Blog de seguridad de Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft descubre una nueva vulnerabilidad de macOS, Shrootless, que podría eludir la protección de integridad del sistema - Blog de seguridad de Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
