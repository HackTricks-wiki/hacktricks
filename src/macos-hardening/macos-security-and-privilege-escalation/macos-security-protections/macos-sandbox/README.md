# <span class="translation-source-anchor" id="macos-sandbox"></span>Sandbox de macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Información básica

El Sandbox de macOS (llamado inicialmente Seatbelt) **limita las aplicaciones** que se ejecutan dentro del entorno aislado a las **acciones permitidas especificadas en el perfil de Sandbox** con el que se ejecuta la aplicación. Esto ayuda a garantizar que **la aplicación solo acceda a los recursos previstos**.

Cualquier aplicación con la **autorización** **`com.apple.security.app-sandbox`** se ejecutará dentro del entorno aislado. Los **binarios de Apple** suelen ejecutarse dentro de un Sandbox, y todas las aplicaciones de la **App Store cuentan con esa autorización**. Por lo tanto, varias aplicaciones se ejecutarán dentro del entorno aislado.<sup>[[4]](#references)</sup>

Para controlar lo que un proceso puede o no puede hacer, el **Sandbox tiene hooks** en casi cualquier operación que un proceso pueda intentar (incluidas la mayoría de las llamadas al sistema), mediante **MACF**. Sin embargo, d**ependiendo** de las **autorizaciones** de la aplicación, el Sandbox puede ser más permisivo con el proceso.

Algunos componentes importantes del Sandbox son:

- La **extensión del kernel** `/System/Library/Extensions/Sandbox.kext`
- El **framework privado** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- Un **daemon** que se ejecuta en el espacio de usuario `/usr/libexec/sandboxd`
- Los **contenedores** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Contenedores

Cada aplicación aislada tendrá su propio contenedor en `~/Library/Containers/{CFBundleIdentifier}` :

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

Dentro de cada carpeta de ID de paquete puedes encontrar el **plist** y el **directorio de datos** de la aplicación, con una estructura que imita la carpeta de inicio:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Ten en cuenta que, aunque los enlaces simbólicos estén ahí para «escapar» del Sandbox y acceder a otras carpetas, la aplicación sigue necesitando **tener permisos** para acceder a ellas. Estos permisos están en el **`.plist`** , en `RedirectablePaths`.

**`SandboxProfileData`** son los datos CFData del perfil de Sandbox compilado, codificados en B64.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Todo lo que crea o modifica una aplicación aislada recibe el **atributo de cuarentena**. Esto puede impedir una salida del Sandbox al activar Gatekeeper si la aplicación aislada intenta ejecutar algo con **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Perfiles de Sandbox

Los perfiles de Sandbox son archivos de configuración que indican lo que está **permitido/prohibido** en ese **Sandbox**. Utiliza el **lenguaje de perfiles de Sandbox (SBPL)**, que usa el lenguaje de programación [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Aquí puedes encontrar un ejemplo:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Consulta esta [**investigación**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) **para conocer más acciones que podrían permitirse o denegarse.**<sup>[[5]](#references)</sup>
>
> Ten en cuenta que, en la versión compilada de un perfil, los nombres de las operaciones se sustituyen por sus entradas en una matriz conocida por la dylib y el kext, lo que hace que la versión compilada sea más corta y difícil de leer.

Algunos **servicios del sistema** importantes también se ejecutan dentro de su propio **Sandbox** personalizado, como el servicio `mdnsresponder`. Puedes ver estos **perfiles de Sandbox** personalizados en:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Se pueden consultar otros perfiles de sandbox en [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- En iOS, el perfil de la plataforma se encuentra dentro del sandbox `.kext`, en `_platform_profile_data`, dentro del binario.

Las apps de **App Store** usan el **perfil** **`/System/Library/Sandbox/Profiles/application.sb`**. Puedes consultar en este perfil cómo los derechos, como **`com.apple.security.network.server`** , permiten que un proceso use la red.

A continuación, algunos **servicios daemon de Apple** usan perfiles distintos ubicados en `/System/Library/Sandbox/Profiles/*.sb` o `/usr/share/sandbox/*.sb`. Estos sandboxes se aplican en la función principal, que llama a la API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** es un perfil de sandbox llamado platform_profile en `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Ejemplos de perfiles de sandbox

Para iniciar una aplicación con un **perfil de sandbox específico** , puedes usar:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Ten en cuenta que el **software** **desarrollado por Apple** que se ejecuta en **Windows** **no cuenta con medidas de seguridad adicionales**, como el aislamiento de aplicaciones en un sandbox.

Ejemplos de formas de eludirlo:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (pueden escribir archivos fuera del sandbox cuyos nombres empiecen por `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Seguimiento del sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>Mediante un perfil

Es posible registrar todas las comprobaciones que realiza el sandbox cada vez que se verifica una acción. Para ello, basta con crear el siguiente perfil:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Después, basta con ejecutar algo usando ese perfil:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

En `/tmp/trace.out` podrás ver cada comprobación del sandbox que se realizó cada vez que se llamó (por lo que habrá muchos duplicados).

También es posible registrar la actividad del sandbox usando el parámetro **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Mediante la API

La función `sandbox_set_trace_path`, exportada por `libsystem_sandbox.dylib`, permite especificar el nombre de un archivo en el que se escribirán las comprobaciones del sandbox.\
También es posible hacer algo similar llamando a `sandbox_vtrace_enable()` y obtener después los errores del registro desde el búfer llamando a `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Inspección del sandbox

`libsandbox.dylib` exporta una función llamada sandbox_inspect_pid que proporciona una lista del estado del sandbox de un proceso (incluidas las extensiones). Sin embargo, solo los binarios de la plataforma pueden usar esta función.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Perfiles de sandbox de macOS e iOS

macOS almacena los perfiles de sandbox del sistema en dos ubicaciones: **/usr/share/sandbox/** y **/System/Library/Sandbox/Profiles**.

Y si una aplicación de terceros tiene el derecho _**com.apple.security.app-sandbox**_ , el sistema aplica a ese proceso el perfil **/System/Library/Sandbox/Profiles/application.sb** .

En iOS, el perfil predeterminado se llama **container** y no tenemos la representación textual SBPL. En memoria, este entorno aislado se representa como un árbol binario de permitir/denegar para cada permiso del entorno aislado.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>SBPL personalizado en las apps del App Store

Es posible que las empresas hagan que sus apps se ejecuten **con perfiles de Sandbox personalizados** (en lugar de usar el perfil predeterminado). Deben usar el derecho **`com.apple.security.temporary-exception.sbpl`** , que Apple debe autorizar.

Es posible consultar la definición de este derecho en **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Esto **evaluará la cadena que sigue a este derecho** como un perfil de Sandbox.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Compilar y descompilar un perfil de Sandbox

La herramienta **`sandbox-exec`** usa las funciones `sandbox_compile_*` de `libsandbox.dylib`. Las principales funciones exportadas son: `sandbox_compile_file` (espera una ruta de archivo, parámetro `-f`), `sandbox_compile_string` (espera una cadena, parámetro `-p`), `sandbox_compile_name` (espera el nombre de un contenedor, parámetro `-n`), `sandbox_compile_entitlements` (espera un plist de derechos).

Esta versión de ingeniería inversa y [**de código abierto de la herramienta sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) permite que **`sandbox-exec`** escriba en un archivo el perfil de Sandbox compilado.

Además, para confinar un proceso dentro de un contenedor, puede llamar a `sandbox_spawnattrs_set[container/profilename]` y pasar un contenedor o un perfil existente.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Depurar y eludir el Sandbox

En macOS, a diferencia de iOS, donde el kernel aplica el aislamiento a los procesos desde el inicio, **los procesos deben optar por el Sandbox por sí mismos**. Esto significa que, en macOS, un proceso no está restringido por el Sandbox hasta que decide activarlo, aunque las apps del App Store siempre están aisladas.

Los procesos quedan aislados automáticamente desde el espacio de usuario al iniciarse si tienen el derecho: `com.apple.security.app-sandbox`. Para obtener una explicación detallada de este proceso, consulta:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Extensiones de Sandbox**

Las extensiones permiten conceder privilegios adicionales a un objeto y se obtienen llamando a una de las siguientes funciones:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Las extensiones se almacenan en la segunda ranura de etiqueta MACF, a la que se puede acceder desde las credenciales del proceso. La siguiente herramienta **`sbtool`** puede acceder a esta información.

Ten en cuenta que las extensiones suelen concederlas los procesos autorizados. Por ejemplo, `tccd` concederá el token de extensión `com.apple.tcc.kTCCServicePhotos` cuando se autorice el acceso de un proceso a las fotos mediante un mensaje XPC. Luego, el proceso tendrá que consumir el token de extensión para que se le añada.\
Ten en cuenta que los tokens de extensión son cadenas hexadecimales largas que codifican los permisos concedidos. Sin embargo, no tienen codificado de forma fija el PID autorizado, lo que significa que varios procesos podrían **consumirlos** si tienen acceso al token.

Ten en cuenta que las extensiones también están muy relacionadas con los derechos, así que tener determinados derechos podría conceder automáticamente ciertas extensiones.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Comprobar los privilegios del PID**

[**Según esto**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), las funciones **`sandbox_check`** (que son un `__mac_syscall`) pueden comprobar **si el Sandbox permite o no una operación** para un PID determinado, un token de auditoría o un ID único.<sup>[[8]](#references)</sup>

La [**herramienta sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (puedes encontrarla [compilada aquí](https://newosxbook.com/articles/hitsb.html)) permite comprobar si un PID puede realizar determinadas acciones:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[suspender]reanudar

También es posible suspender y reanudar el entorno aislado mediante las funciones `sandbox_suspend` y `sandbox_unsuspend` de `libsystem_sandbox.dylib`.

Ten en cuenta que, para llamar a la función de suspensión, se comprueban algunos derechos de autorización para autorizar al llamante a invocarla, como:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Esta llamada al sistema (#381) espera una cadena como primer argumento, que indicará el módulo que se ejecutará, y luego un código en el segundo argumento, que indicará la función que se ejecutará. El tercer argumento dependerá de la función ejecutada.<sup>[[2]](#references)</sup>

La llamada a la función `___sandbox_ms` envuelve `mac_syscall` e indica `"Sandbox"` en el primer argumento, igual que `___sandbox_msp` envuelve `mac_set_proc` (#387). A continuación, esta tabla muestra algunos de los códigos compatibles con `___sandbox_ms`:

- **set_profile (#0)**: Aplica un perfil compilado o con nombre a un proceso.
- **platform_policy (#1)**: Aplica comprobaciones de políticas específicas de la plataforma (varían entre macOS e iOS).
- **check_sandbox (#2)**: Realiza una comprobación manual de una operación específica del entorno aislado.
- **note (#3)**: Añade una anotación a un entorno aislado.
- **container (#4)**: Añade una anotación a un entorno aislado, normalmente con fines de depuración o identificación.
- **extension_issue (#5)**: Genera una nueva extensión para un proceso.
- **extension_consume (#6)**: Consume una extensión determinada.
- **extension_release (#7)**: Libera la memoria asociada a una extensión consumida.
- **extension_update_file (#8)**: Modifica los parámetros de una extensión de archivo existente dentro del entorno aislado.
- **extension_twiddle (#9)**: Ajusta o modifica una extensión de archivo existente (por ejemplo, TextEdit, rtf, rtfd).
- **suspend (#10)**: Suspende temporalmente todas las comprobaciones del entorno aislado (requiere los derechos de autorización adecuados).
- **unsuspend (#11)**: Reanuda todas las comprobaciones del entorno aislado suspendidas anteriormente.
- **passthrough_access (#12)**: Permite el acceso directo a un recurso, sin pasar por las comprobaciones del entorno aislado.
- **set_container_path (#13)**: (Solo iOS) Establece una ruta de contenedor para un grupo de apps o un ID de firma.
- **container_map (#14)**: (Solo iOS) Recupera una ruta de contenedor de `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Establece metadatos del modo de usuario en el entorno aislado.
- **inspect (#16)**: Proporciona información de depuración sobre un proceso aislado.
- **dump (#18)**: (macOS 11) Vuelca el perfil actual de un entorno aislado para su análisis.
- **vtrace (#19)**: Rastrea las operaciones del sandbox para supervisarlas o depurarlas.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Desactiva los perfiles indicados por nombre (p. ej., `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Realiza varias operaciones `sandbox_check` en una sola llamada.
- **reference_retain_by_audit_token (#28)**: Crea una referencia a un token de auditoría para usarla en comprobaciones del sandbox.
- **reference_release (#29)**: Libera una referencia a un token de auditoría retenida previamente.
- **rootless_allows_task_for_pid (#30)**: Comprueba si se permite `task_for_pid` (similar a las comprobaciones de `csr`).
- **rootless_whitelist_push (#31)**: (macOS) Aplica un archivo de manifiesto de Protección de la integridad del sistema (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Comprueba el archivo de manifiesto de SIP antes de la ejecución.
- **rootless_protected_volume (#33)**: (macOS) Aplica las protecciones de SIP a un disco o una partición.
- **rootless_mkdir_protected (#34)**: Aplica la protección de SIP/DataVault a un proceso de creación de directorios.

## Sandbox.kext

Ten en cuenta que, en iOS, la extensión del kernel contiene **todos los perfiles codificados de forma fija** en el segmento `__TEXT.__const` para evitar que se modifiquen. Estas son algunas funciones interesantes de la extensión del kernel:

- **`hook_policy_init`**: Intercepta `mpo_policy_init` y se llama después de `mac_policy_register`. Realiza la mayoría de las inicializaciones del sandbox. También inicializa SIP.
- **`hook_policy_initbsd`**: Configura la interfaz sysctl registrando `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` y `security.mac.sandbox.debug_mode` (si se inicia con `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: `mac_syscall` la llama con «Sandbox» como primer argumento y un código que indica la operación como segundo argumento. Se usa una instrucción switch para determinar qué código ejecutar según el código solicitado.

### <span class="translation-source-anchor" id="macf-hooks"></span>Hooks de MACF

**`Sandbox.kext`** utiliza más de cien hooks mediante MACF. La mayoría de los hooks solo comprueba algunos casos triviales que permiten realizar la acción si no se cumple la condición, en cuyo caso llama a **`cred_sb_evalutate`** con las **credenciales** de MACF, un número correspondiente a la **operación** que se debe realizar y un **búfer** para la salida.<sup>[[1]](#references)</sup>

Un buen ejemplo es la función **`_mpo_file_check_mmap`** , que intercepta **`mmap`** y empieza comprobando si la nueva memoria será escribible (y, si no lo es, permite la ejecución), después comprueba si se utiliza para la caché compartida de dyld y, de ser así, permite la ejecución; por último, llama a **`sb_evaluate_internal`** (o a uno de sus envoltorios) para realizar comprobaciones adicionales de permisos.

Además, entre los cientos de hooks que utiliza Sandbox, hay tres particularmente interesantes:

- `mpo_proc_check_for`: Aplica el perfil si es necesario y si no se había aplicado previamente.
- `mpo_vnode_check_exec`: Se llama cuando un proceso carga el binario asociado; entonces se comprueba el perfil y también se verifica que no se ejecuten archivos SUID/SGID.
- `mpo_cred_label_update_execve`: Se llama cuando se asigna la etiqueta. Es la función más larga, ya que se llama cuando el binario se ha cargado por completo, pero aún no se ha ejecutado. Realiza acciones como crear el objeto sandbox, asociar la estructura sandbox a las credenciales de kauth y retirar el acceso a los puertos de Mach...

Ten en cuenta que **`_cred_sb_evalutate`** es un contenedor de **`sb_evaluate_internal`** y esta función recibe las credenciales y luego realiza la evaluación mediante la función **`eval`** , que normalmente evalúa el **perfil de la plataforma** , que se aplica de forma predeterminada a todos los procesos, y luego el **perfil específico del proceso**. Ten en cuenta que el perfil de la plataforma es uno de los componentes principales de **SIP** en macOS.

## Sandboxd

Sandbox también cuenta con un daemon de usuario en ejecución que expone el servicio XPC Mach `com.apple.sandboxd` y vincula el puerto especial 14 (`HOST_SEATBELT_PORT`), que la extensión del kernel utiliza para comunicarse con él. Expone algunas funciones mediante MIG.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [XNU — `security/mac_policy.h` (ganchos MACF que registra la extensión kext de Sandbox)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, el punto de entrada detrás de `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [página de manual de `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Entorno aislado de la app](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Guía de Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Escape de sandbox de Mac](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Escape de sandbox de Office365 para MacOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - El entorno aislado de Apple: más a fondo en el cenagal - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
