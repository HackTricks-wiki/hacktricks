# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Derechos peligrosos de macOS y permisos TCC

{{#include ../../../banners/hacktricks-training.md}}

Los derechos declaran capacidades y excepciones de seguridad que el sistema operativo concede al código firmado. Las entradas siguientes se centran en los que resultan especialmente útiles durante una revisión ofensiva.<sup>[[13]](#references)</sup>

> [!WARNING]
> Ten en cuenta que los derechos que empiezan por **`com.apple`** no están disponibles para terceros; solo Apple puede concederlos... O, si usas un certificado empresarial, en realidad podrías crear tus propios derechos que empiecen por **`com.apple`** y eludir así las protecciones basadas en esto.

## <span class="translation-source-anchor" id="high"></span>Alto

### `com.apple.rootless.install.heritable`

El derecho **`com.apple.rootless.install.heritable`** permite que un proceso **eluda SIP**. Consulta [esto para obtener más información](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

El derecho **`com.apple.rootless.install`** permite que un proceso **eluda SIP**. Consulta [esto para obtener más información](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (antes llamado `task_for_pid-allow`)**

Este derecho permite que un proceso obtenga el **puerto de tarea de cualquier** proceso, excepto el del kernel. Consulta [**esto para obtener más información**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Este derecho permite que otros procesos que tengan el derecho **`com.apple.security.cs.debugger`** obtengan el puerto de tarea del proceso ejecutado por el binario con este derecho y **inyecten código en él**. Consulta [**esto para obtener más información**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.cs.debugger`

Las aplicaciones con el derecho de herramienta de depuración pueden llamar a `task_for_pid()` para obtener un puerto de tarea válido de aplicaciones sin firmar y de terceros que tengan el derecho `Get Task Allow` establecido en `true`. Sin embargo, incluso con el derecho de herramienta de depuración, un depurador **no puede obtener los puertos de tarea** de procesos que **no tienen el derecho `Get Task Allow`** y que, por lo tanto, están protegidos por la Protección de integridad del sistema. Consulta [**esto para obtener más información**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger).<sup>[[3]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Este derecho permite que una aplicación **cargue frameworks, complementos o bibliotecas sin exigir que estén firmados por Apple o con el mismo ID de equipo** que el ejecutable principal, por lo que un atacante podría aprovechar la carga de una biblioteca arbitraria para inyectar código. Consulta [**esto para obtener más información**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Este derecho es muy parecido a **`com.apple.security.cs.disable-library-validation`** , pero, **en lugar de** **deshabilitar directamente** la validación de bibliotecas, permite que el proceso **llame a una llamada al sistema `csops` para deshabilitarla** en tiempo de ejecución.

El nombre del derecho está codificado de forma fija en XNU, junto a la operación `csops` que lo utiliza:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

El controlador del kernel para `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) muestra exactamente lo limitado que es este mecanismo:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Por tanto, la operación:

- Es exclusiva de **macOS** (`ENOTSUP` en todas las demás plataformas).
- Solo funciona en el **propio proceso** (`forself == 1`): no se puede eliminar la validación de bibliotecas de otro proceso con ella.
- Requiere que el proceso realmente **tenga el derecho** y lo rechaza si está marcado como `CS_INSTALLER` o se ejecuta bajo una ruta raíz de subsistema.
- Elimina **`CS_REQUIRE_LV | CS_FORCED_LV`** de las marcas de firma de código del proceso.

El comentario de XNU explica el caso de uso previsto y también por qué resulta interesante para un atacante:

> Esta opción se usa para eliminar la validación de bibliotecas de un proceso en ejecución. Se utiliza en arquitecturas de complementos cuando un programa necesita cargar bibliotecas que no son de confianza. [...] Una vez que un proceso ha cargado la biblioteca que no es de confianza, confiar en la validación de bibliotecas en el futuro no será eficaz.

En otras palabras, **cualquier binario que tenga este derecho es un objetivo de inyección de dylib**: consigue ejecutar código dentro de él (o convéncelo para que cargue tu complemento) después de que haya eliminado `CS_REQUIRE_LV`, y heredarás todo lo que el proceso anfitrión tenga permiso para hacer.

### `com.apple.security.cs.allow-dyld-environment-variables`

Este derecho permite **usar variables de entorno de DYLD** que podrían utilizarse para inyectar bibliotecas y código. Consulta [**esto para obtener más información**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` o `com.apple.rootless.storage`.`TCC`

[**Según este blog**](https://objective-see.org/blog/blog_0x4C.html) **y** [**este blog**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), estos derechos permiten que un proceso **modifique** la base de datos **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Los derechos de autorización **`system.install.apple-software`** y **`system.install.apple-software.standard-user`**

Estos derechos de Authorization Services regulan la instalación del software proporcionado por Apple. Un proceso autorizado para obtenerlos puede omitir el flujo de autorización habitual, lo que puede resultar útil para la **escalada de privilegios**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Derecho necesario para pedir al **kernel que cargue una extensión del kernel**.

### **`com.apple.private.icloud-account-access`**

El derecho **`com.apple.private.icloud-account-access`** permite comunicarse con el servicio XPC **`com.apple.iCloudHelper`** , que **proporcionará tokens de iCloud**.

**iMovie** y **Garageband** tenían este derecho.

Para obtener más **información** sobre el exploit que permite **obtener tokens de iCloud** mediante ese derecho, consulta la charla: [**#OBTS v5.0: «¿Lo que pasa en tu Mac se queda en el iCloud de Apple?!» - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

PENDIENTE: No sé qué permite hacer esto.

### `com.apple.private.apfs.revert-to-snapshot`

PENDIENTE: [**Este informe**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) menciona que este derecho podría utilizarse para actualizar contenido protegido por SSV después de reiniciar. Si sabes cómo hacerlo, envía una PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

PENDIENTE: [**El mismo informe**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) menciona que crear una instantánea sellada podría utilizarse para actualizar contenido protegido por SSV después de reiniciar. Si sabes cómo hacerlo, envía una PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Esta lista de derechos agrupa los grupos de **llavero** a los que la aplicación tiene acceso:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Concede permisos de **acceso total al disco** , uno de los permisos más altos de TCC que se pueden obtener.

### **`kTCCServiceAppleEvents`**

Permite que la aplicación envíe eventos a otras aplicaciones, que suelen usarse para **automatizar tareas**. Al controlar otras aplicaciones, puede abusar de los permisos concedidos a estas.

Por ejemplo, hacer que pidan al usuario su contraseña:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

O hacer que realicen **acciones arbitrarias**.

### **`kTCCServiceEndpointSecurityClient`**

Permite, entre otros permisos, **escribir en la base de datos TCC del usuario**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Permite **cambiar** el atributo **`NFSHomeDirectory`** de un usuario, lo que cambia la ruta de su carpeta de inicio y, por tanto, permite **omitir TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Permite modificar archivos dentro del paquete de una aplicación (dentro de app.app), algo **no permitido de forma predeterminada**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Es posible comprobar quién tiene este acceso en _Ajustes del Sistema_ > _Privacidad y seguridad_ > _Gestión de apps._

### `kTCCServiceAccessibility`

El proceso podrá **abusar de las funciones de accesibilidad de macOS**, lo que significa que, por ejemplo, podrá pulsar teclas. Así que podría solicitar permiso para controlar una app como Finder y aprobar el diálogo con ese permiso.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Entitlements relacionados con Trustcache/CDhash

Hay algunos entitlements que podrían utilizarse para eludir las protecciones de Trustcache/CDhash, que impiden la ejecución de versiones degradadas de los binarios de Apple.

## <span class="translation-source-anchor" id="medium"></span>Medio

### `com.apple.security.cs.allow-jit`

Este entitlement permite a un proceso **crear memoria que sea escribible y ejecutable** pasando la marca `MAP_JIT` a la función del sistema `mmap()`. Consulta [**esto para obtener más información**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Este entitlement permite **anular o parchear código C**, usar **`NSCreateObjectFileImageFromMemory`** , obsoleto desde hace mucho tiempo (y fundamentalmente inseguro), o usar el framework **DVDPlayback** . Consulta [**esto para obtener más información**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Incluir este entitlement expone tu app a vulnerabilidades comunes en lenguajes de programación con gestión de memoria insegura. Considera detenidamente si tu app necesita esta excepción.

### `com.apple.security.cs.disable-executable-page-protection`

Este entitlement permite **modificar secciones de sus propios archivos ejecutables** en el disco para forzar su cierre. Consulta [**esto para obtener más información**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection).<sup>[[12]](#references)</sup>

> [!CAUTION]
> El entitlement Disable Executable Memory Protection es un entitlement extremo que elimina una protección de seguridad fundamental de tu app, lo que permite que un atacante reescriba el código ejecutable de tu app sin ser detectado. Si es posible, prefiere entitlements más específicos.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

Este entitlement permite montar un sistema de archivos nullfs (prohibido de forma predeterminada). Herramienta: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Según esta publicación de blog, este permiso de TCC suele encontrarse en la forma:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Permite que el proceso **solicite todos los permisos de TCC**.

### **`kTCCServicePostEvent`**

Permite **inyectar eventos sintéticos de teclado y ratón** en todo el sistema mediante `CGEventPost()`. Un proceso con este permiso puede simular pulsaciones de teclas, clics del ratón y eventos de desplazamiento en cualquier aplicación, lo que permite **controlar el escritorio de forma remota** .

Esto es especialmente peligroso si se combina con `kTCCServiceAccessibility` o `kTCCServiceListenEvent`, ya que permite tanto leer como inyectar entradas.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Permite **interceptar todos los eventos de teclado y ratón** en todo el sistema (monitorización de entrada/registro de pulsaciones de teclas). Un proceso puede registrar un `CGEventTap` para capturar cada tecla pulsada en cualquier aplicación, incluidas contraseñas, números de tarjetas de crédito y mensajes privados.

Para consultar técnicas detalladas de explotación, visita:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Permite **leer el búfer de pantalla** : hacer capturas de pantalla y grabar vídeo de la pantalla de cualquier aplicación, incluidos los campos de texto seguros. Combinado con el OCR, esto puede extraer automáticamente contraseñas y datos confidenciales de la pantalla.

> [!WARNING]
> A partir de macOS Sonoma, la captura de pantalla muestra un indicador persistente en la barra de menús. En versiones anteriores, la grabación de pantalla puede ser completamente silenciosa.

### **`kTCCServiceCamera`**

Permite **capturar fotos y vídeo** con la cámara integrada o cámaras USB conectadas. La inyección de código en un binario con permiso para usar la cámara permite la vigilancia visual encubierta.

### **`kTCCServiceMicrophone`**

Permite **grabar audio** desde todos los dispositivos de entrada. Los demonios en segundo plano con acceso al micrófono permiten una vigilancia ambiental de audio persistente sin que haya una ventana de aplicación visible.

### **`kTCCServiceLocation`**

Permite consultar la **ubicación física** del dispositivo mediante triangulación Wi-Fi o balizas Bluetooth. La monitorización continua revela domicilios y lugares de trabajo, patrones de viaje y rutinas diarias.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Acceso a **Contactos** (nombres, correos electrónicos, teléfonos — útiles para el spear phishing), **Calendario** (horarios de reuniones, listas de asistentes) y **Fotos** (fotos personales, capturas de pantalla que pueden contener credenciales y metadatos de ubicación).

Para conocer técnicas completas de explotación para el robo de credenciales mediante permisos de TCC, consulta:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Entitlements de sandbox y firma de código

### `com.apple.security.temporary-exception.mach-lookup.global-name`

Las **excepciones temporales de sandbox** debilitan App Sandbox al permitir la comunicación con servicios Mach/XPC de todo el sistema que normalmente bloquea la sandbox. Este es el **mecanismo principal para escapar de la sandbox** : una aplicación comprometida dentro de la sandbox puede usar excepciones de mach-lookup para acceder a daemons con privilegios y explotar sus interfaces XPC.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Para ver una cadena detallada de explotación: aplicación en sandbox → excepción de mach-lookup → daemon vulnerable → escape de la sandbox, consulta:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Los **entitlements de DriverKit** permiten que los binarios de controladores en espacio de usuario se comuniquen directamente con el kernel mediante interfaces de IOKit. Los binarios de DriverKit gestionan hardware: dispositivos USB, Thunderbolt, PCIe e HID, así como audio y redes.

Comprometer un binario de DriverKit permite:
- **Superficie de ataque del kernel** mediante llamadas `IOConnectCallMethod` malformadas
- **Suplantación de dispositivos USB** (emular un teclado para inyectar entradas HID)
- **Ataques DMA** a través de interfaces PCIe/Thunderbolt

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Para obtener información detallada sobre la explotación de IOKit/DriverKit, consulta:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [XNU — `bsd/sys/codesign.h` (operaciones `CS_OPS_*` y `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (controlador `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Entitlement de herramienta de depuración (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Entitlement para desactivar la validación de bibliotecas](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Entitlement para permitir variables de entorno DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: Cómo eludir TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Reproduce música y elude TCC, también conocido como CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: «Lo que pasa en tu Mac, ¿se queda en el iCloud de Apple?!» - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [La pesadilla de la actualización OTA de Apple: cómo eludir la verificación de firmas y comprometer el kernel](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Entitlement para permitir la ejecución de código compilado JIT (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Entitlement para permitir memoria ejecutable sin firma](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Entitlement para desactivar la protección de memoria ejecutable](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Derechos](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Archivo para desarrolladores de Apple — Guía de programación de servicios de autorización](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)

{{#include ../../../banners/hacktricks-training.md}}
