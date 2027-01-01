# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Volcado de memoria en macOS

{{#include ../../../banners/hacktricks-training.md}}

Para imágenes de memoria del sistema adquiridas o volcados pequeños de fallos, usa el [índice multiplataforma de análisis de memoria](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Esta página reúne la adquisición de macOS y la inspección de procesos y montículos.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Artefactos de memoria

### <span class="translation-source-anchor" id="swap-files"></span>Archivos de intercambio

Los archivos de intercambio, como `/private/var/vm/swapfile0`, sirven como **cachés cuando la memoria física está llena**. Cuando ya no queda espacio en la memoria física, sus datos se transfieren a un archivo de intercambio y luego se recuperan en la memoria física según sea necesario. Puede haber varios archivos de intercambio, con nombres como swapfile0, swapfile1, etc.

### <span class="translation-source-anchor" id="hibernate-image"></span>Imagen de hibernación

El archivo ubicado en `/private/var/vm/sleepimage` es fundamental durante el **modo de hibernación**. **Cuando OS X hiberna, los datos de la memoria se almacenan en este archivo**. Al reactivar el ordenador, el sistema recupera los datos de memoria de este archivo, lo que permite al usuario continuar donde lo dejó.

En los sistemas macOS modernos, este archivo suele estar cifrado, lo que dificulta su recuperación.

- Para comprobar si el cifrado está habilitado para sleepimage, se puede ejecutar el comando `sysctl vm.swapusage`. Esto mostrará si el archivo está cifrado.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Registros de presión de memoria

Otro artefacto relacionado con la memoria en macOS es el **registro de presión de memoria**. Estos registros contienen información sobre el uso de memoria y los eventos de presión, y pueden ayudar a explicar cómo el sistema gestionó la memoria a lo largo del tiempo. Las versiones antiguas pueden guardar archivos relevantes en `/var/log`; las versiones actuales también muestran información sobre la presión de memoria mediante el registro unificado y los informes de diagnóstico.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Volcado de memoria con osxpmem

Para volcar la memoria física en versiones antiguas de macOS compatibles, puedes usar [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Nota**: Actualmente, esto es principalmente un **flujo de trabajo heredado** . `osxpmem` depende de cargar una extensión del kernel; el proyecto [Rekall](https://github.com/google/rekall) está archivado, la versión más reciente es de **2017** y el binario publicado está destinado a **Macs con Intel**. En las versiones actuales de macOS, especialmente en **Apple Silicon**, las restricciones modernas de las extensiones del kernel, SIP y los requisitos de firma de la plataforma suelen impedir la adquisición completa de la RAM mediante kext. En la práctica, en los sistemas modernos es más probable que termines haciendo un **volcado limitado a un proceso** en lugar de una imagen de toda la RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Si encuentras este error: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Puedes solucionarlo haciendo lo siguiente:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

Es posible que otros **errores** se solucionen **permitiendo la carga de la kext** en «Seguridad y privacidad --> General»; simplemente **permítela** .

También puedes usar este **comando de una línea** para descargar la aplicación, cargar la kext y volcar la memoria:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Volcado de procesos en ejecución con LLDB

En **versiones recientes de macOS**, lo más práctico suele ser volcar la memoria de un **proceso específico** en lugar de intentar crear una imagen de toda la memoria física.

LLDB puede guardar un archivo core Mach-O de un destino activo:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

De forma predeterminada, esto suele crear un **core reducido**. Para obligar a LLDB a incluir toda la memoria asignada al proceso:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Comandos útiles para ejecutar antes del volcado:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Esto suele bastar cuando el objetivo es recuperar:

- Blobs de configuración descifrados
- Tokens, cookies o credenciales en memoria
- Secretos en texto sin formato protegidos solo cuando están almacenados
- Páginas Mach-O descifradas tras el desempaquetado, la compilación JIT o la aplicación de parches en tiempo de ejecución

Si el destino está protegido por el **entorno de ejecución reforzado**, o si `taskgated` deniega la conexión, normalmente se necesita una de estas condiciones:

- El destino incluye **`get-task-allow`**
- El depurador está firmado con el **derecho de depuración** adecuado
- Eres **root** y el destino es un proceso de terceros que no usa el entorno reforzado

Para obtener más información sobre cómo obtener un puerto de tarea y qué se puede hacer con él:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Comprobaciones rápidas antes de la conexión

Antes de dedicar tiempo a LLDB/Frida, comprueba rápidamente si es realmente posible **volcar** el destino:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

En la práctica, esto suele significar lo siguiente:

- A menudo se puede volcar directamente con LLDB una aplicación de terceros distribuida con **`get-task-allow`** , y el volcado resultante puede exponer datos protegidos por TCC a los que la aplicación ya haya accedido.<sup>[[1]](#references)</sup>
- Un destino **reforzado** sin `get-task-allow` suele rechazar las conexiones, incluso como `root`, a menos que controles los derechos del depurador o la política pertinente.
- Los procesos de terceros sin refuerzo siguen siendo los más fáciles para usar `lldb`, `vmmap`, Frida o lectores personalizados de `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Busca procesos auxiliares anidados que se puedan volcar

Las investigaciones recientes sobre aplicaciones de macOS notarizadas siguen encontrando **`get-task-allow`** en lugar de en el binario principal de la interfaz gráfica. Cuando una aplicación de nivel superior parece reforzada, enumera sus **servicios XPC**, **elementos de inicio de sesión**, **herramientas auxiliares** y CLI incluidas antes de darte por vencido:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Un ejecutable anidado con `get-task-allow` suele ser el lugar más fácil para conectarse con `lldb`, volcar un core o extraer memoria con un cliente personalizado de `task_for_pid`, incluso cuando la aplicación principal está mejor reforzada.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Volcados selectivos con Frida o herramientas de lectura en espacio de usuario

Cuando un volcado completo contiene demasiado ruido, suele ser más rápido volcar solo los **rangos legibles interesantes** . Frida resulta especialmente útil porque funciona bien para la **extracción dirigida** cuando puedes adjuntarte al proceso.

Enfoque de ejemplo:

1. Enumerar los rangos legibles y escribibles
2. Filtrar por módulo, montón, pila o memoria anónima
3. Volcar solo las regiones que contienen cadenas candidatas, claves, protobufs, bloques plist/XML o código/datos descifrados

Ejemplo mínimo de Frida para volcar todos los rangos anónimos legibles:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Esto resulta útil cuando quieres evitar archivos de volcado de memoria enormes y recopilar únicamente:

- Fragmentos del montón de la app que contienen secretos
- Regiones anónimas creadas por empaquetadores o cargadores personalizados
- Páginas de código JIT/desempaquetado después de cambiar los permisos

Cuando el objetivo sigue **asignando o liberando memoria** mientras haces el volcado, es preferible usar la primitiva **`readVolatile()`** de Frida en lugar de `readByteArray()` para los rangos inestables. Es más lenta, pero evita que el proceso objetivo termine si una página deja de ser legible a mitad de la lectura. Para adquisiciones más grandes, también puede ser más sencillo transmitir fragmentos de vuelta con `send(..., data)` y comprimirlos en el lado del controlador, en lugar de crear miles de archivos pequeños dentro del proceso objetivo.

También existen herramientas antiguas de espacio de usuario, como [`readmem`](https://github.com/gdbinit/readmem), pero son principalmente útiles como **referencias de código fuente** para volcados directos al estilo `task_for_pid`/`vm_read`, y no reciben un buen mantenimiento para los flujos de trabajo modernos con Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Instantáneas del montón/VM con `.memgraph`

Si lo que más te interesa son los **objetos del montón**, la **procedencia de las asignaciones** o una instantánea que puedas trasladar a otro equipo, un archivo `.memgraph` suele ser más práctico que un archivo core Mach-O enorme. La herramienta `leaks` puede generarlo a partir de un proceso activo:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Después, analízalo sin conexión con las herramientas estándar de Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` es el principal motivo para conservar una captura `-fullContent`, ya que las etiquetas que describen el contenido de la memoria se omiten en un `.memgraph` mínimo.

Esto resulta especialmente útil cuando:

- Quieres una **instantánea más pequeña y fácil de compartir** en lugar de un volcado completo
- Se habilitó `MallocStackLogging` y quieres obtener **trazas de pila de las asignaciones**
- Ya conoces una **dirección interesante del montón** y quieres investigar a partir de ella con `malloc_history`
- Necesitas un **desglose rápido de la VM/el montón** antes de decidir si vale la pena lidiar con el ruido de un volcado completo

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Triaje diferencial de memgraph

Si controlas cómo se inicia el objetivo, habilita el **registro histórico de asignaciones** antes del inicio para que las instantáneas posteriores conserven trazas útiles de asignación y liberación:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

A continuación, captura instantáneas alrededor de la acción de interés y compáralas sin conexión:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

Esta es una forma práctica de aislar **objetos posteriores a la autenticación**, **búferes grandes de `CFData`** o **regiones de VM anónimas** que solo aparecen después de una etapa de descifrado, desempaquetado o recuperación de secretos.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Objetivos con mucho Swift: `swift-inspect`

Para aplicaciones que mantienen datos de alto valor dentro de **objetos del entorno de ejecución de Swift**, `swift-inspect` puede complementar bien LLDB o Frida. En lugar de volcarlo todo primero, puedes consultar estructuras específicas del entorno de ejecución de Swift desde un proceso activo:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Esto resulta útil para identificar:

- Matrices grandes de Swift que almacenan datos de interés
- Asignaciones de metadatos que revelan tipos cargados durante la ejecución
- Estado de concurrencia de Swift (`Task`, relaciones entre actores e hilos) antes de realizar un volcado más específico

Para un triaje del entorno de ejecución a nivel de objeto cuando ya puedas inspeccionar el proceso, consulta [la página específica sobre objetos en memoria](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Notas rápidas de triaje

- `sysctl vm.swapusage` sigue siendo una forma rápida de comprobar el **uso de la memoria de intercambio** y si esta está **cifrada**.
- `sleepimage` sigue siendo relevante principalmente en situaciones de **hibernación/reposo seguro** , pero los sistemas modernos suelen protegerla, por lo que debe considerarse una **fuente de artefactos que conviene comprobar**, no un método de adquisición fiable.
- En las versiones recientes de macOS, el **volcado a nivel de proceso** suele ser más viable que la **captura completa de la memoria física** , a menos que controles la política de arranque, el estado de SIP y la carga de kexts.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Permitir o no get-task-allow: análisis de seguridad de macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [página del manual de leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
