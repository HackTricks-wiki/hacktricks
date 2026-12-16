# <span class="translation-source-anchor" id="macos-process-abuse"></span>Abuso de procesos en macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Información básica sobre los procesos

Un proceso es una instancia de un ejecutable en ejecución; sin embargo, los procesos no ejecutan código: lo hacen los hilos. Por lo tanto, **los procesos son simplemente contenedores para los hilos en ejecución** que proporcionan memoria, descriptores, puertos, permisos...

Tradicionalmente, los procesos se iniciaban dentro de otros procesos (excepto el PID 1) mediante una llamada a **`fork`** , que creaba una copia exacta del proceso actual; después, el **proceso hijo** generalmente llamaba a **`execve`** para cargar el nuevo ejecutable y ejecutarlo. Después, se introdujo **`vfork`** para acelerar este proceso sin copiar memoria.\
Después, se introdujo **`posix_spawn`** , que combina **`vfork`** y **`execve`** en una sola llamada y acepta indicadores:

- `POSIX_SPAWN_RESETIDS`: Restablece los ID efectivos a los ID reales
- `POSIX_SPAWN_SETPGROUP`: Establece la pertenencia al grupo de procesos
- `POSUX_SPAWN_SETSIGDEF`: Establece el comportamiento predeterminado de las señales
- `POSIX_SPAWN_SETSIGMASK`: Establece la máscara de señales
- `POSIX_SPAWN_SETEXEC`: Ejecuta en el mismo proceso (como `execve`, con más opciones)
- `POSIX_SPAWN_START_SUSPENDED`: Inicia el proceso suspendido
- `_POSIX_SPAWN_DISABLE_ASLR`: Inicia sin ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Usa el asignador Nano de libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Permite `rwx` en los segmentos de datos
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Cierra de forma predeterminada todos los descriptores de archivo al ejecutar exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Aleatoriza los bits altos del desplazamiento de ASLR

Además, `posix_spawn` acepta ajustes de **`posix_spawnattr`** que controlan aspectos del proceso creado y entradas de **`posix_spawn_file_actions`** que modifican los descriptores de archivo.

Cuando un proceso termina, envía el **código de retorno al proceso padre** (si el padre terminó, el nuevo padre es el PID 1) mediante la señal `SIGCHLD`. El padre debe obtener este valor llamando a `wait4()` o `waitid()`; hasta que lo haga, el hijo permanece en estado zombi: sigue apareciendo en la lista, pero no consume recursos.

### <span class="translation-source-anchor" id="pids"></span>PID

Los PID, o identificadores de proceso, identifican un proceso único. En XNU, los **PID** son de **64 bits** , aumentan monótonamente y **nunca se reinician** (para evitar abusos).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Grupos de procesos, sesiones y coaliciones

Los **procesos** pueden organizarse en **grupos** para facilitar su gestión. Por ejemplo, los comandos de un script de shell estarán en el mismo grupo de procesos, por lo que es posible **enviarles una señal a todos juntos** usando, por ejemplo, kill.\
También es posible **agrupar procesos en sesiones**. Cuando un proceso inicia una sesión (`setsid(2)`), los procesos secundarios se incluyen en ella, salvo que inicien su propia sesión.

Las coaliciones son otra forma de agrupar procesos en Darwin. Un proceso que se une a una coalición puede acceder a recursos del conjunto, compartir un libro mayor o estar sujeto a Jetsam. Las coaliciones tienen distintos roles: líder, servicio XPC y extensión.

### <span class="translation-source-anchor" id="credentials--personae"></span>Credenciales y personas

Cada proceso posee **credenciales** que **identifican sus privilegios** en el sistema. Cada proceso tiene un `uid` principal y un `gid` principal (aunque puede pertenecer a varios grupos).\
También es posible cambiar el ID de usuario y de grupo si el binario tiene el bit `setuid/setgid`.\
Hay varias funciones para **establecer nuevos uid/gid**.

La llamada al sistema **`persona`** proporciona un conjunto **alternativo** de **credenciales**. Adoptar una persona implica asumir su uid, gid y pertenencia a grupos **de una sola vez**. En el [**código fuente**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) es posible encontrar la estructura:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Información básica sobre los hilos

1. **Hilos POSIX (pthreads):** macOS admite los hilos POSIX (`pthreads`), que forman parte de una API estándar de gestión de hilos para C/C++. La implementación de pthreads en macOS se encuentra en `/usr/lib/system/libsystem_pthread.dylib`, que proviene del proyecto `libpthread`, disponible públicamente. Esta biblioteca proporciona las funciones necesarias para crear y gestionar hilos.
2. **Creación de hilos:** La función `pthread_create()` se utiliza para crear hilos nuevos. Internamente, esta función llama a `bsdthread_create()`, una llamada al sistema de bajo nivel específica del kernel XNU (el kernel en el que se basa macOS). Esta llamada al sistema recibe varias marcas derivadas de `pthread_attr` (atributos) que especifican el comportamiento del hilo, incluidas las políticas de planificación y el tamaño de la pila.
   - **Tamaño de pila predeterminado:** El tamaño de pila predeterminado de los hilos nuevos es de 512 KB, suficiente para las operaciones habituales, pero se puede ajustar mediante los atributos del hilo si se necesita más o menos espacio.
3. **Inicialización de hilos:** La función `__pthread_init()` es fundamental durante la configuración del hilo y utiliza el argumento `env[]` para analizar las variables de entorno, que pueden incluir información sobre la ubicación y el tamaño de la pila.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Finalización de hilos en macOS

1. **Salida de los hilos:** Los hilos suelen finalizar llamando a `pthread_exit()`. Esta función permite que un hilo termine correctamente, realice las tareas de limpieza necesarias y devuelva un valor a los hilos que esperen su finalización.
2. **Limpieza de hilos:** Al llamar a `pthread_exit()`, se invoca la función `pthread_terminate()`, que se encarga de eliminar todas las estructuras asociadas al hilo. Desasigna los puertos de hilos de Mach (Mach es el subsistema de comunicación del kernel XNU) y llama a `bsdthread_terminate`, una llamada al sistema que elimina las estructuras del kernel asociadas al hilo.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Mecanismos de sincronización

Para gestionar el acceso a los recursos compartidos y evitar condiciones de carrera, macOS proporciona varias primitivas de sincronización. Estas son fundamentales en entornos multihilo para garantizar la integridad de los datos y la estabilidad del sistema:

1. **Mutex:**
   - **Mutex normal (firma: 0x4D555458):** Mutex estándar con una huella de memoria de 60 bytes (56 bytes para el mutex y 4 bytes para la firma).
   - **Mutex rápido (firma: 0x4d55545A):** Similar a un mutex normal, pero optimizado para operaciones más rápidas; también ocupa 60 bytes.
2. **Variables de condición:**
   - Se utilizan para esperar a que se produzcan determinadas condiciones y ocupan 44 bytes (40 bytes más una firma de 4 bytes).
   - **Atributos de variables de condición (firma: 0x434e4441):** Atributos de configuración para las variables de condición, con un tamaño de 12 bytes.
3. **Variable once (firma: 0x4f4e4345):**
   - Garantiza que un fragmento de código de inicialización se ejecute una sola vez. Su tamaño es de 12 bytes.
4. **Bloqueos de lectura y escritura:**
   - Permiten varios lectores o un escritor a la vez, lo que facilita el acceso eficiente a los datos compartidos.
   - **Bloqueo de lectura y escritura (firma: 0x52574c4b):** Tiene un tamaño de 196 bytes.
   - **Atributos del bloqueo de lectura y escritura (firma: 0x52574c41):** Atributos para los bloqueos de lectura y escritura, con un tamaño de 20 bytes.

> [!TIP]
> Los últimos 4 bytes de esos objetos se utilizan para detectar desbordamientos.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Variables locales de subproceso (TLV)

Las **variables locales de subproceso (TLV)** en el contexto de los archivos Mach-O (el formato de los ejecutables en macOS) se utilizan para declarar variables específicas de **cada subproceso** en una aplicación multihilo. Esto garantiza que cada subproceso tenga su propia instancia independiente de una variable, lo que permite evitar conflictos y mantener la integridad de los datos sin necesidad de mecanismos de sincronización explícitos, como los mutexes.

En C y lenguajes relacionados, puedes declarar una variable local de subproceso con la palabra clave **`__thread`** . Así es como funciona en tu ejemplo:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Este fragmento define `tlv_var` como una variable local de subproceso. Cada subproceso que ejecute este código tendrá su propio `tlv_var`, y los cambios que haga un subproceso en `tlv_var` no afectarán a `tlv_var` en otro subproceso.

En el binario Mach-O, los datos relacionados con las variables locales de subproceso se organizan en secciones específicas:

- **`__DATA.__thread_vars`**: Esta sección contiene los metadatos de las variables locales de subproceso, como sus tipos y su estado de inicialización.
- **`__DATA.__thread_bss`**: Esta sección se utiliza para las variables locales de subproceso que no se inicializan explícitamente. Es una parte de la memoria reservada para datos inicializados a cero.

Mach-O también proporciona una API específica llamada **`tlv_atexit`** para gestionar las variables locales de subproceso cuando este termina. Esta API permite **registrar destructores**: funciones especiales que limpian los datos locales del subproceso cuando este finaliza.

### <span class="translation-source-anchor" id="threading-priorities"></span>Prioridades de los hilos

Para comprender las prioridades de los hilos, hay que analizar cómo decide el sistema operativo qué hilos ejecutar y cuándo. Esta decisión está influida por el nivel de prioridad asignado a cada hilo. En macOS y en los sistemas tipo Unix, esto se gestiona mediante conceptos como `nice`, `renice` y las clases de Calidad de servicio (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice y Renice

1. **Bien:**
   - El valor `nice` de un proceso es un número que afecta a su prioridad. Cada proceso tiene un valor nice que va de -20 (la prioridad más alta) a 19 (la más baja). El valor nice predeterminado al crear un proceso suele ser 0.
   - Un valor nice más bajo (más cercano a -20) hace que un proceso sea más «egoísta» y le asigna más tiempo de CPU que a otros procesos con valores nice más altos.
2. **Volver a ajustar la prioridad:**
   - `renice` es un comando que se utiliza para cambiar el valor nice de un proceso que ya está en ejecución. Esto permite ajustar dinámicamente la prioridad de los procesos, aumentando o disminuyendo el tiempo de CPU que se les asigna según los nuevos valores nice.
   - Por ejemplo, si un proceso necesita temporalmente más recursos de CPU, se puede reducir su valor nice mediante `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Clases de Calidad de servicio (QoS)

Las clases de QoS son un enfoque más moderno para gestionar las prioridades de los hilos, especialmente en sistemas como macOS, que admiten **Grand Central Dispatch (GCD)**. Las clases de QoS permiten a los desarrolladores **clasificar** el trabajo en distintos niveles según su importancia o urgencia. macOS gestiona automáticamente la prioridad de los hilos en función de estas clases de QoS:

1. **Interactivo con el usuario:**
   - Esta clase es para las tareas que interactúan en ese momento con el usuario o que requieren resultados inmediatos para ofrecer una buena experiencia. Estas tareas reciben la máxima prioridad para que la interfaz siga respondiendo (por ejemplo, las animaciones o la gestión de eventos).
2. **Iniciado por el usuario:**
   - Tareas que inicia el usuario y para las que espera resultados inmediatos, como abrir un documento o hacer clic en un botón que requiere cálculos. Tienen alta prioridad, pero inferior a la de las tareas interactivas con el usuario.
3. **Utilidad:**
   - Son tareas de larga duración que normalmente muestran un indicador de progreso (por ejemplo, descargar archivos o importar datos). Tienen menos prioridad que las tareas iniciadas por el usuario y no es necesario que terminen de inmediato.
4. **En segundo plano:**
   - Esta clase es para las tareas que se ejecutan en segundo plano y no son visibles para el usuario. Pueden ser tareas como la indexación, la sincronización o las copias de seguridad. Tienen la prioridad más baja y un impacto mínimo en el rendimiento del sistema.

Al utilizar clases de QoS, los desarrolladores no necesitan gestionar los valores de prioridad exactos, sino que pueden centrarse en la naturaleza de la tarea; el sistema optimiza los recursos de CPU en consecuencia.

Además, existen distintas **políticas de planificación de hilos** que permiten especificar un conjunto de parámetros de planificación que el planificador tendrá en cuenta. Esto se puede hacer mediante `thread_policy_[set/get]`. Esto podría ser útil en ataques que aprovechan condiciones de carrera.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Abuso de procesos en macOS

macOS ofrece muchos mecanismos para que los **procesos interactúen, se comuniquen y compartan datos**. Aunque estos mecanismos son esenciales para el funcionamiento normal del sistema, los atacantes pueden aprovecharlos para inyectar código, ejecutarlo o acceder a datos.

### <span class="translation-source-anchor" id="library-injection"></span>Inyección de bibliotecas

La inyección de bibliotecas es una técnica en la que un atacante **obliga a un proceso a cargar una biblioteca maliciosa**. Una vez inyectada, la biblioteca se ejecuta en el contexto del proceso objetivo, lo que proporciona al atacante los mismos permisos y acceso que tiene el proceso.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Carga reflectiva de Mach-O

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Enganche de funciones

El enganche de funciones consiste en **interceptar llamadas a funciones** o mensajes dentro del código de un software. Al enganchar funciones, un atacante puede **modificar el comportamiento** de un proceso, observar datos confidenciales o incluso tomar el control del flujo de ejecución.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Suplantación de la pila de llamadas ARM64/ARM64e

Esta página trata los metadatos de desenrollado de ARM64, las restricciones PAC de arm64e y las cadenas de llamadas sintéticas.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Comunicación entre procesos

La comunicación entre procesos (IPC) hace referencia a los distintos métodos por los que procesos separados **comparten e intercambian datos**. Aunque la IPC es fundamental para muchas aplicaciones legítimas, también puede utilizarse indebidamente para vulnerar el aislamiento entre procesos, filtrar información confidencial o realizar acciones no autorizadas.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Inyección en aplicaciones Electron

Las aplicaciones Electron ejecutadas con determinadas variables de entorno pueden ser vulnerables a la inyección de procesos:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Inyección en Chromium

Es posible usar las opciones `--load-extension` y `--use-fake-ui-for-media-stream` para realizar un **ataque de intermediario en el navegador** que permita robar pulsaciones de teclas, tráfico y cookies, e inyectar scripts en páginas...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>NIB malicioso

Los archivos NIB **definen elementos de la interfaz de usuario (UI)** y sus interacciones dentro de una aplicación. Sin embargo, pueden **ejecutar comandos arbitrarios** y **Gatekeeper no impide** que se vuelva a ejecutar una aplicación ya ejecutada si se **modifica un archivo NIB**. Por lo tanto, podrían utilizarse para hacer que programas arbitrarios ejecuten comandos arbitrarios:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Inyección en aplicaciones Java

Es posible inyectar opciones de la JVM mediante **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** o **`JDK_JAVA_OPTIONS`** y cargar un agente Java o nativo antes de que se inicie la aplicación.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Inyección en Node.js

**`NODE_OPTIONS`** precarga JavaScript del atacante mediante `--require` (archivo) o `--import data:text/javascript,…` (sin archivo, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** carga un módulo en un REPL interactivo, y **`ELECTRON_RUN_AS_NODE`** vuelve a habilitar todo esto en los binarios de Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Inyección en aplicaciones .NET

Es posible inyectar código en aplicaciones .NET mediante **`DOTNET_STARTUP_HOOKS`** antes de `Main`, o abusando de la funcionalidad de depuración de .NET cuando se cumplen los requisitos previos.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Inyección de shell

Bash no interactivo lee **`BASH_ENV`**; los shells POSIX interactivos leen **`ENV`**; zsh lee **`$ZDOTDIR/.zshenv`**; y fish lee la configuración ubicada en **`XDG_CONFIG_HOME`** o **`XDG_DATA_DIRS`**. Cada uno puede ejecutar un archivo de inicio controlado antes del comando previsto. Bash también ejecuta una sustitución de comandos ubicada en **`PS4`** cada vez que se habilita xtrace (p. ej., mediante **`SHELLOPTS=xtrace`** heredado):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Si un servicio con privilegios inserta una ruta de evento del sistema de archivos en un comando de shell, consulta [rutas del sistema de archivos pasadas a una shell de root](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Esto es distinto de la inyección en archivos de inicio de la shell.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Inyección de comandos por la entrada estándar del shell

Al iniciar `/bin/zsh -s`, el shell lee un programa desde la entrada estándar. Por lo tanto, un descargador que copia un documento estructurado no confiable en la entrada estándar del proceso hijo sin analizarlo primero convierte todo el documento en código fuente del shell. Un cargador observado alimentó un archivo iCalendar público línea por línea a través de una tubería anónima. Los metadatos del calendario no se pudieron ejecutar como comandos, pero zsh continuó hasta llegar a las líneas ejecutables colocadas después de `DESCRIPTION:`. Esas líneas descargaron e iniciaron el siguiente paquete de aplicaciones. El tipo de contenido esperado del archivo transportador y su alojamiento confiable no lo hacían seguro; el límite peligroso era pasar sus bytes a un intérprete.<sup>[[5]](#references)</sup>

Las etapas relacionadas se tratan en [Superposiciones Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper y cuarentena](../macos-security-protections/macos-gatekeeper.md) y [Ubicaciones de inicio automático de macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Inyección de PHP

**`PHPRC`** o **`PHP_INI_SCAN_DIR`** pueden cargar una configuración de PHP controlada cuyo **`auto_prepend_file`** se ejecuta antes del script de destino.

[Configuración de PHP e inyección de inicio mediante `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Inyección de Lua

El intérprete independiente de Lua ejecuta código o un `@file` de **`LUA_INIT`** (o de su variante específica de versión) antes de procesar el script de destino.

[Inyección de inicio de Lua mediante `LUA_INIT` (archivo y código en línea)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Inyección de R

**`R_PROFILE_USER`** y **`R_PROFILE`** redirigen los perfiles de inicio que contienen código R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** , junto con una ruta de biblioteca de R, pueden cargar automáticamente un paquete instalado.

[Perfiles de inicio de R y carga de paquetes](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Inyección de Julia

**`JULIA_DEPOT_PATH`** redirige el depósito cuyo `config/startup.jl` se ejecuta automáticamente.

[Inyección mediante `JULIA_DEPOT_PATH` y `startup.jl` en Julia](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Inyección en Erlang y Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** o **`ERL_ZFLAGS`** pueden inyectar una expresión **`-eval`** en una VM de Erlang sin necesidad de un archivo de carga útil ; las cargas de trabajo de Elixir suelen iniciar la misma VM.

[Inyección de opciones de la VM de Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Inyección en GNU Octave

**`OCTAVE_SITE_INITFILE`** y **`OCTAVE_VERSION_INITFILE`** redirigen los scripts de inicio de Octave.

[Inyección mediante archivos de inicio de GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Inyección en PowerShell

`pwsh` es una aplicación .NET multiplataforma, por lo que varias variables de entorno permiten ejecutar código antes de los comandos: **`XDG_CONFIG_HOME`** redirige los scripts de perfil que se ejecutan al inicio, **`PSModulePath`** secuestra la carga automática de módulos (un archivo `.psm1` colocado allí se ejecuta al importarse y puede suplantar los cmdlets integrados), y las variables .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** y **`DOTNET_STARTUP_HOOKS`** cargan código del atacante en el proceso antes de `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Inyección en Perl

Consulta las distintas opciones para hacer que un script de Perl ejecute código arbitrario en:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Inyección en Ruby

También es posible aprovechar las variables de entorno de Ruby (**`RUBYOPT`**, **`RUBYLIB`**) para hacer que scripts arbitrarios ejecuten código arbitrario:


[Opciones del cargador de Ruby: `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Inyección en Python

La cadena de bibliotecas estándar **`PYTHONWARNINGS`** y **`BROWSER`** puede ejecutar un comando al analizar los filtros de advertencias. Una alternativa basada en archivos consiste en colocar `sitecustomize.py` en **`PYTHONPATH`** para que la inicialización normal de `site` lo importe antes del script de destino. **`PYTHONBREAKPOINT`** ejecuta una función o módulo elegido cuando el código llega a `breakpoint()`.

En CPython 3.13 o posterior, **`PYTHONINSPECT`** también puede ejecutar un archivo **`PYTHONSTARTUP`** después de un script cuando PyREPL se inicia en una terminal.<sup>[[6]](#references)</sup>

Ten en cuenta que los ejecutables compilados con **`pyinstaller`** no usarán estas variables de entorno, aunque se ejecuten con un Python integrado.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Inyección en Vim/Neovim

**`VIMINIT`** (y su alternativa `EXINIT`) se ejecutan como comandos Ex durante un inicio normal, por lo que `:!cmd` / `:call system(...)` permiten ejecutar código cuando una víctima abre Vim/Neovim con un entorno controlado:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Por separado, Homebrew suele instalar Python en `/opt/homebrew`, donde los miembros del grupo local `admin` pueden tener permiso para reemplazar el lanzador. Se trata de un secuestro de binario escribible, no de una inyección mediante variables de entorno; verifica la propiedad y las ACL antes de considerarlo explotable.


## <span class="translation-source-anchor" id="detection"></span>Detección

### <span class="translation-source-anchor" id="shield"></span>Escudo

[**Shield**](https://github.com/theevilbit/Shield) es una aplicación de código abierto basada en **EndpointSecurity** que detecta y bloquea la inyección de procesos. Es una buena referencia para saber qué señales se pueden observar mediante Endpoint Security, ya que genera alertas sobre:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Variables de entorno de inyección** al ejecutar un proceso: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` y `ELECTRON_RUN_AS_NODE`.
- Llamadas a **`task_for_pid`** : un proceso solicita el puerto de tarea de otro, requisito previo para inyectar código en él.
- **Argumentos de depuración de Electron** : `--inspect`, `--inspect-brk` y `--remote-debugging-port`, que inician una aplicación de Electron en modo de depuración y permiten que cualquiera se conecte y ejecute código en ella.<sup>[[3]](#references)</sup>
- **Creación de enlaces simbólicos/duros entre niveles de privilegio** : el clásico mecanismo de «crear un enlace como usuario normal y apuntarlo a una ubicación privilegiada». Ten en cuenta que **se pueden generar alertas por los enlaces simbólicos, pero no bloquearlos**: EndpointSecurity no expone el destino del enlace antes de que se cree.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Llamadas realizadas por otros procesos

En [**esta entrada del blog**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) puedes encontrar cómo es posible usar la función **`task_name_for_pid`** para obtener información sobre otros **procesos que inyectan código en un proceso** y luego obtener información sobre ese otro proceso.<sup>[[4]](#references)</sup>

Ten en cuenta que para llamar a esa función debes tener **el mismo UID** que el proceso en ejecución o ser **root** (y devuelve información sobre el proceso; no permite inyectar código).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Shield: detección de inyección de procesos en macOS de código abierto (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer: framework EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew: por qué las aplicaciones Electron no pueden almacenar tus secretos de forma confidencial: opción --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight: detección de modificaciones de tareas](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist: una nueva versión del ladrón de información MacSync para macOS apunta a los entusiastas de las criptomonedas y a los desarrolladores](https://securelist.com/macsync-new-version/121383/)
- [6] [Línea de comandos y entorno de Python — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
