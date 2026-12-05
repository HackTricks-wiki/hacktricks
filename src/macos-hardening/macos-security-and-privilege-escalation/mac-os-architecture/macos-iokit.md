# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Información básica

I/O Kit es un **marco de controladores de dispositivos** de código abierto y orientado a objetos en el núcleo XNU, que gestiona **controladores de dispositivos cargados dinámicamente**. Permite añadir código modular al núcleo sobre la marcha y es compatible con diversos tipos de hardware.

Los controladores de IOKit básicamente **exportan funciones del núcleo**. Los **tipos** de parámetros de estas funciones están **predefinidos** y se verifican. Además, al igual que XPC, IOKit es simplemente otra capa **sobre los mensajes de Mach**.

Apple publica como código abierto el **código del núcleo XNU de IOKit** en [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Además, los componentes de IOKit del espacio de usuario también son de código abierto [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Sin embargo, **ningún controlador de IOKit** es de código abierto. Aun así, de vez en cuando se publica un controlador con símbolos que facilitan su depuración. Consulta aquí cómo [**obtener las extensiones de controlador del firmware**](macos-kernel-extensions.md#download).

Está escrito en **C++**. Puedes obtener los símbolos de C++ con los nombres desmanglados mediante:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Las **funciones expuestas** por IOKit podrían realizar **comprobaciones de seguridad adicionales** cuando un cliente intenta llamar a una función, pero ten en cuenta que las aplicaciones suelen tener **limitado** por el **entorno aislado** a qué funciones de IOKit pueden acceder.

## <span class="translation-source-anchor" id="drivers"></span>Controladores

En macOS se encuentran en:

- **`/System/Library/Extensions`**
  - Archivos KEXT integrados en el sistema operativo OS X.
- **`/Library/Extensions`**
  - Archivos KEXT instalados por software de terceros

En iOS se encuentran en:

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

Hasta el número 9, los controladores enumerados se **cargan en la dirección 0**. Esto significa que no son controladores reales, sino que **forman parte del núcleo y no se pueden descargar**.

Para encontrar extensiones específicas, puedes usar:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Para cargar y descargar extensiones del núcleo, ejecuta:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

El **IORegistry** es una parte fundamental del marco IOKit en macOS e iOS, que sirve como base de datos para representar la configuración y el estado del hardware del sistema. Es una **colección jerárquica de objetos que representan todo el hardware y los controladores** cargados en el sistema, así como las relaciones entre ellos.

Puedes obtener el IORegistry mediante la herramienta de línea de comandos **`ioreg`** para inspeccionarlo desde la consola (especialmente útil en iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Puedes descargar **`IORegistryExplorer`** desde **Herramientas adicionales de Xcode** en [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) e inspeccionar el **IORegistry de macOS** mediante una interfaz **gráfica** .

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

En IORegistryExplorer, los «planos» se usan para organizar y mostrar las relaciones entre los distintos objetos del IORegistry. Cada plano representa un tipo específico de relación o una vista particular de la configuración del hardware y los controladores del sistema. Estos son algunos de los planos comunes que podrías encontrar en IORegistryExplorer:

1. **Plano IOService**: Es el plano más general y muestra los objetos de servicio que representan controladores y nubs (canales de comunicación entre controladores). Muestra las relaciones proveedor-cliente entre estos objetos.
2. **Plano IODeviceTree**: Este plano representa las conexiones físicas entre los dispositivos tal como están conectados al sistema. A menudo se utiliza para visualizar la jerarquía de dispositivos conectados mediante buses como USB o PCI.
3. **Plano IOPower**: Muestra los objetos y sus relaciones en lo que respecta a la administración de energía. Puede mostrar qué objetos afectan al estado de energía de otros, lo que resulta útil para depurar problemas relacionados con la energía.
4. **Plano IOUSB**: Se centra específicamente en los dispositivos USB y sus relaciones, y muestra la jerarquía de concentradores USB y dispositivos conectados.
5. **Plano IOAudio**: Este plano representa los dispositivos de audio y sus relaciones dentro del sistema.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Ejemplo de código de comunicación con controladores

El siguiente código se conecta al servicio de IOKit `YourServiceNameHere` y llama al selector 0:

- Primero llama a **`IOServiceMatching`** y a **`IOServiceGetMatchingServices`** para obtener el servicio.
- Luego establece una conexión llamando a **`IOServiceOpen`**.
- Por último, llama a una función con **`IOConnectCallScalarMethod`** , indicando el selector 0 (el selector es el número asignado a la función que quieres llamar).

<details>
<summary>Ejemplo de llamada desde el espacio de usuario a un selector del controlador</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

Hay **otras** funciones que se pueden usar para llamar a funciones de IOKit, además de **`IOConnectCallScalarMethod`** , como **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Ingeniería inversa del punto de entrada del controlador

Podrías obtenerlos, por ejemplo, de una [**imagen de firmware (ipsw)**](macos-kernel-extensions.md#download). Luego, cárgala en tu descompilador favorito.

Podrías empezar por descompilar la función **`externalMethod`** , ya que es la función del controlador que recibirá la llamada y llamará a la función correspondiente:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Esa horrible llamada desmanglada significa:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Fíjate en que en la definición anterior falta el parámetro **`self`** ; la definición correcta sería:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

En realidad, puedes encontrar la definición real en [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Con esta información, puedes usar Ctrl+Derecha → `Edit function signature` y establecer los tipos conocidos:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

El nuevo código descompilado tendrá este aspecto:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Para el siguiente paso, necesitamos haber definido la estructura **`IOExternalMethodDispatch2022`** . Es de código abierto en [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176); podrías definirla así:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Ahora, siguiendo `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, puedes ver muchos datos:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Cambia el tipo de datos a **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

después del cambio:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Y como ahora estamos ahí, tenemos un **arreglo de 7 elementos** (consulta el código descompilado final); haz clic para crear un arreglo de 7 elementos:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Una vez creado el arreglo, puedes ver todas las funciones exportadas:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Si recuerdas, para **llamar** a una función **exportada** desde el espacio de usuario no necesitamos llamar a la función por su nombre, sino por el **número del selector**. Aquí puedes ver que el selector **0** corresponde a la función **`initializeDecoder`**, el selector **1** corresponde a **`startDecoder`**, y el selector **2** a **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Superficie de ataque reciente de IOKit (2023–2025)

- **Captura de pulsaciones de teclas mediante IOHIDFamily** – CVE-2024-27799 (14.5) demostró que un cliente permisivo de `IOHIDSystem` podía capturar eventos HID incluso con la entrada segura activada; asegúrate de que los controladores de `externalMethod` verifiquen los derechos en lugar de basarse únicamente en el tipo de cliente de usuario.<sup>[[2]](#references)</sup>
- **Corrupción de memoria en IOGPUFamily** – CVE-2024-44197 y CVE-2025-24257 corrigieron escrituras fuera de límites (OOB) accesibles desde aplicaciones en sandbox que pasan datos de longitud variable malformados a clientes de usuario de GPU; el error habitual son las comprobaciones de límites insuficientes en los argumentos de `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Supervisión heredada de pulsaciones de teclas** – CVE-2023-42891 (14.2) confirmó que los clientes de usuario HID siguen siendo una vía para escapar del sandbox; somete a pruebas de fuzzing cualquier controlador que exponga colas de teclado/eventos.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Consejos rápidos para el triaje y el fuzzing

- Enumera desde el espacio de usuario todos los métodos externos de un cliente de usuario para usarlos como base de un fuzzer:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- Al hacer ingeniería inversa, presta atención a los recuentos de `IOExternalMethodDispatch2022`. Un patrón de error común en CVE recientes es la incoherencia entre `structureInputSize`/`structureOutputSize` y la longitud real de `copyin`, que provoca accesos fuera de límites (OOB) en el heap en `IOConnectCallStructMethod`.
- La posibilidad de acceso desde el sandbox sigue dependiendo de los derechos. Antes de dedicar tiempo a un objetivo, comprueba si se permite el acceso al cliente desde una aplicación de terceros:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- En los errores de GPU/iomfb, pasar arreglos de tamaño excesivo mediante `IOConnectCallMethod` suele bastar para provocar errores en las comprobaciones de límites. Harness mínimo (selector X) para provocar una confusión de tamaños:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit: controladores en espacio de usuario

### <span class="translation-source-anchor" id="driverkit-basics"></span>Conceptos básicos de DriverKit

**DriverKit** es el reemplazo de Apple en espacio de usuario para las extensiones del kernel (kexts), introducido en macOS 10.15. Los binarios de DriverKit (paquetes `.dext`) se ejecutan como procesos en espacio de usuario, pero se comunican directamente con el kernel mediante una interfaz IOKit privilegiada.<sup>[[4]](#references)</sup>

Las extensiones de DriverKit administran hardware:
- Controladores y dispositivos **USB**
- Dispositivos **Thunderbolt** / PCIe
- Dispositivos **HID** (teclados, ratones, mandos de juego)
- Hardware de **audio**
- Interfaces de **red**
- Dispositivos **serie** y de **almacenamiento en bloque**

A diferencia de las extensiones del kernel (kext), que requerían arrancar con SIP desactivado o contar con notarización, las extensiones DriverKit se instalan mediante `SystemExtensions.framework` y solo requieren **la aprobación del usuario una vez**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Detección y enumeración

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>Implicaciones de seguridad

> [!WARNING]
> Los binarios de DriverKit tienen un **canal de comunicación directo con el kernel**. Enviar mensajes malformados a través de este canal puede activar vulnerabilidades del kernel. Cada controlador registra clases de cliente de usuario específicas, y las llamadas malformadas a `IOConnectCallMethod` pueden provocar corrupción de memoria del kernel.

**Superficie de ataque:**
1. **Fuzzing de mensajes IOKit del kernel** : cada cliente de usuario de DriverKit expone selectores a los que se puede llamar desde el espacio de usuario. Los argumentos malformados activan errores del kernel.
2. **Suplantación de dispositivos USB** : un binario de DriverKit USB comprometido puede presentar un perfil de dispositivo USB malicioso (por ejemplo, emular un teclado para inyectar eventos HID).
3. **Ataques DMA** : las extensiones DriverKit para PCIe/Thunderbolt pueden tener acceso DMA a la memoria física.
4. **Persistencia** : una vez instalados como extensión del sistema, los binarios de DriverKit persisten tras los reinicios y las actualizaciones de las apps.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing de clientes de usuario IOKit de DriverKit

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE de DriverKit

| CVE | Descripción |
|---|---|
| CVE-2022-26766 | Vulnerabilidad en la pila USB de DriverKit: ejecución de código en el kernel |
| CVE-2021-30838 | Confusión de tipos en el cliente de usuario IOKit de los controladores gráficos |
| CVE-2024-44197 | Escritura fuera de límites en IOGPUFamily mediante argumentos DriverKit malformados |

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Actualizaciones de seguridad de Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Resumen de IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Actualizaciones de seguridad de Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Extensiones del sistema](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
