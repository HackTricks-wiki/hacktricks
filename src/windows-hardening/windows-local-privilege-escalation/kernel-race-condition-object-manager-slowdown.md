# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Explotación de condiciones de carrera en el kernel mediante rutas lentas del Administrador de objetos

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Por qué importa ampliar la ventana de carrera

Muchas vulnerabilidades de elevación de privilegios locales (LPE) del kernel de Windows siguen el patrón clásico `check_state(); NtOpenX("name"); privileged_action();`. En el hardware moderno, resolver un nombre corto con una llamada en frío a `NtOpenEvent`/`NtOpenSection` lleva unos 2 µs, lo que deja casi nada de tiempo para cambiar el estado comprobado antes de que se ejecute la acción protegida. Al forzar deliberadamente que la búsqueda del Espacio de nombres del Administrador de objetos (OMNS) del paso 2 tarde decenas de microsegundos, el atacante obtiene tiempo suficiente para ganar de forma sistemática carreras que, de otro modo, serían poco fiables, sin necesitar miles de intentos.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>En pocas palabras: cómo funciona internamente la búsqueda del Administrador de objetos

* **Estructura del OMNS** – Los nombres, como `\BaseNamedObjects\Foo`, se resuelven directorio por directorio. Cada componente hace que el kernel busque y abra un *directorio de objetos* y compare cadenas Unicode. Durante el recorrido, pueden atravesarse vínculos simbólicos (por ejemplo, letras de unidad).
* **Límite de UNICODE_STRING** – Las rutas del OMNS se almacenan en una `UNICODE_STRING` cuyo `Length` es un valor de 16 bits. El límite absoluto es de 65 535 bytes (32 767 puntos de código UTF-16). Con prefijos como `\BaseNamedObjects\`, el atacante aún controla unos 32 000 caracteres.
* **Requisitos previos del atacante** – Cualquier usuario puede crear objetos dentro de directorios con permisos de escritura, como `\BaseNamedObjects`. Si el código vulnerable usa un nombre de ahí o sigue un vínculo simbólico que termina allí, el atacante controla el rendimiento de la búsqueda sin privilegios especiales.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Primitiva de ralentización n.º 1: un único componente de longitud máxima

El costo de resolver un componente es aproximadamente lineal respecto a su longitud, porque el kernel debe comparar en Unicode cada entrada del directorio principal. Crear un evento con un nombre de 32 kB aumenta de inmediato la latencia de `NtOpenEvent` de unos 2 µs a unos 35 µs en Windows 11 24H2 (plataforma de prueba Snapdragon X Elite).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Notas prácticas*

- Se puede alcanzar el límite de longitud con cualquier objeto del kernel con nombre (eventos, secciones, semáforos…).
- Los vínculos simbólicos o los puntos de reanálisis pueden hacer que un nombre corto de «víctima» apunte a este componente enorme, de modo que la ralentización se aplique de forma transparente.
- Como todo reside en espacios de nombres con permisos de escritura para el usuario, la carga útil funciona con un nivel de integridad de usuario estándar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Primitiva de ralentización n.º 2: directorios recursivos profundos

Una variante más agresiva asigna una cadena de miles de directorios (`\BaseNamedObjects\A\A\...\X`). Cada salto activa la lógica de resolución de directorios (comprobaciones de ACL, búsquedas hash, conteo de referencias), por lo que la latencia por nivel es mayor que la de una sola comparación de cadenas. Con unos 16 000 niveles (limitados por el mismo tamaño de `UNICODE_STRING`), las mediciones empíricas superan la barrera de 35 µs alcanzada con componentes únicos largos.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Alterna el carácter en cada nivel (`A/B/C/...`) si el directorio principal empieza a rechazar duplicados.
* Mantén una matriz de identificadores para poder eliminar la cadena limpiamente después de la explotación y evitar contaminar el espacio de nombres.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Primitiva de ralentización n.º 3: directorios sombra, colisiones hash y reanálisis de vínculos simbólicos (minutos en vez de microsegundos)

Los directorios de objetos admiten **directorios sombra** (búsquedas de respaldo) y tablas hash organizadas en cubetas para las entradas. Aprovecha ambos mecanismos, además del límite de reanálisis de 64 componentes de los vínculos simbólicos, para multiplicar la ralentización sin superar la longitud de `UNICODE_STRING`:

1. Crea dos directorios bajo `\BaseNamedObjects`, por ejemplo, `A` (sombra) y `A\A` (destino). Crea el segundo usando el primero como directorio sombra (`NtCreateDirectoryObjectEx`), de modo que las búsquedas fallidas en `A` continúen en `A\A`.
2. Llena cada directorio con miles de **nombres en colisión** que caigan en el mismo bloque hash (por ejemplo, variando los dígitos finales y manteniendo el mismo valor de `RtlHashUnicodeString`). Las búsquedas pasan a degradarse a recorridos lineales O(n) dentro de un único directorio.
3. Construye una cadena de ~63 **vínculos simbólicos del administrador de objetos** que vuelvan a analizarse repetidamente en el sufijo largo `A\A\…`, consumiendo el presupuesto de análisis. Cada nuevo análisis reinicia el proceso desde el principio, multiplicando el coste de las colisiones.
4. La búsqueda del componente final (`...\\0`) ahora tarda **minutos** en Windows 11 cuando hay 16 000 colisiones por directorio, lo que proporciona una victoria prácticamente garantizada en una carrera para ataques LPE de kernel de un solo intento.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Por qué importa*: una ralentización de varios minutos convierte los ataques LPE de un solo intento basados en carreras en exploits deterministas.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Notas de la reevaluación de 2025 y herramientas listas para usar

- James Forshaw volvió a publicar la técnica con tiempos actualizados en Windows 11 24H2 (ARM64). Las aperturas de referencia siguen rondando los 2 µs; un componente de 32 kB eleva el tiempo a ~35 µs, y las cadenas con directorio sombra, colisiones y 63 reanálisis siguen alcanzando ~3 minutos, lo que confirma que estas primitivas sobreviven en las compilaciones actuales. El código fuente y el arnés de rendimiento están en la publicación actualizada de Project Zero.<sup>[[1]](#references)</sup>
- Puedes automatizar la configuración con el paquete público `symboliclink-testing-tools`: usa `CreateObjectDirectory.exe` para crear el par de directorios sombra/destino y `NativeSymlink.exe` en un bucle para generar la cadena de 63 saltos. Así evitas escribir manualmente envoltorios de `NtCreate*` y mantienes coherentes las ACL.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Medición de la ventana de carrera

Incorpora un arnés rápido en tu exploit para medir cuánto se amplía la ventana en el hardware de la víctima. El fragmento siguiente abre el objeto de destino `iterations` veces y devuelve el coste promedio por apertura usando `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

Los resultados se incorporan directamente a tu estrategia de coordinación de la carrera (por ejemplo, la cantidad de subprocesos de trabajo necesarios, los intervalos de espera y con cuánta antelación debes cambiar el estado compartido).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Flujo de explotación

1. **Localiza la apertura vulnerable** – Rastrea la ruta del kernel (mediante símbolos, ETW, rastreo con hipervisor o ingeniería inversa) hasta encontrar una llamada a `NtOpen*`/`ObOpenObjectByName` que recorra un nombre controlado por el atacante o un vínculo simbólico en un directorio modificable por el usuario.
2. **Sustituye ese nombre por una ruta lenta**
   - Crea el componente largo o la cadena de directorios bajo `\BaseNamedObjects` (o en otra raíz del administrador de objetos con permisos de escritura).
   - Crea un vínculo simbólico para que el nombre que espera el kernel ahora se resuelva en la ruta lenta. Puedes dirigir la búsqueda de directorio del controlador vulnerable a tu estructura sin modificar el destino original.
3. **Provoca la carrera**
   - Subproceso A (víctima) ejecuta el código vulnerable y queda bloqueado durante la búsqueda lenta.
   - Subproceso B (atacante) cambia el estado protegido (por ejemplo, sustituye un identificador de archivo, reescribe un vínculo simbólico o alterna la seguridad del objeto) mientras el subproceso A está ocupado.
   - Cuando el subproceso A se reanuda y realiza la acción privilegiada, observa un estado obsoleto y ejecuta la operación controlada por el atacante.
4. **Limpieza** – Elimina la cadena de directorios y los vínculos simbólicos para no dejar artefactos sospechosos ni interrumpir a los usuarios legítimos de IPC.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Cadena aplicada: marcadores de posición mutables de Cloud Files + cambio de rutas del administrador de objetos

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), publicado como método para eludir RoguePlanet (CVE-2026-50656), demuestra un patrón de explotación más amplio: hacer que un escáner con privilegios clasifique una representación de un archivo lógico, y luego cambiar tanto sus bytes como la resolución de su espacio de nombres antes de que la corrección lo utilice. La prueba de concepto combina una condición TOCTOU durante la hidratación de Cloud Files, un mecanismo alternativo de directorio sombra del Administrador de objetos, la captura de un nombre generado por CLFS y un enlace a un recurso compartido administrativo local para convertir la limpieza de Defender en una escritura de DLL protegida.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Sustituir el contenido mediante la hidratación de Cloud Files

Registra un directorio modificable por un atacante como raíz de sincronización de Cloud Files, conecta una devolución de llamada `CF_CALLBACK_TYPE_FETCH_DATA` y crea un marcador de posición cuyo tamaño anunciado coincida con un desencadenante de detección determinista, como el ZIP de EICAR. La primera solicitud de datos devuelve el desencadenante y cambia el estado de la devolución de llamada; las solicitudes posteriores devuelven la carga útil. Una vez que el escáner haya clasificado la primera representación, obtén la clave de transferencia y reinicia la hidratación con metadatos del tamaño de la carga útil; luego, fuerza la hidratación hasta el EOF.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

El límite de seguridad falla si el análisis, el veredicto y la corrección se refieren únicamente a una ruta de acceso o a la identidad del marcador de posición: ninguno garantiza que una hidratación posterior devuelva los bytes inspeccionados.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Cambiar una ruta invariable mediante un mecanismo alternativo de directorio sombra

Crea un directorio del Administrador de objetos de destino y otro directorio con `NtCreateDirectoryObjectEx`, pasando el identificador del destino como su directorio sombra/alternativo. Añade una entrada `WD_SCAN` con el mismo nombre en ambas capas de resolución: la entrada visible apunta al directorio de trabajo normal, mientras que la entrada alternativa apunta a `\CLFS\??\<working-directory>`. Proporciona a Defender únicamente la ruta invariable que aparece a continuación; si se elimina el enlace visible mientras la operación está activa, la misma cadena acaba resolviéndose en la entrada respaldada por CLFS.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Esto se distingue del uso de directorios sombra únicamente para ralentizar las búsquedas: el atacante cambia el **significado** de una ruta aceptada anteriormente sin modificar su cadena.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Capturar el nombre generado e instalar un enlace específico para el nombre de archivo

Supervisa el directorio de trabajo con `ReadDirectoryChangesW`. Al recibir el primer `FILE_ACTION_ADDED`, elimina el enlace visible `WD_SCAN` para activar la búsqueda alternativa. Captura el segundo nombre de archivo generado, abre ese archivo relacionado con CLFS y bloquea el intervalo `0..MAXLONGLONG` con `LockFileEx`. Mientras la operación con privilegios está detenida, reemplaza `WD_SCAN` en el directorio visible por un directorio real del Administrador de objetos y crea un enlace simbólico secundario con el nombre del archivo observado (la prueba de concepto le quita los cuatro últimos caracteres). Apúntalo al destino protegido a través de SMB local:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

El proceso sin privilegios no puede escribir directamente en ese destino, pero el contexto SYSTEM de Defender puede acceder al recurso compartido administrativo de loopback. Combinar la observación del nombre generado con un enlace del Administrador de objetos específico para ese nombre de archivo evita tener que predecir de antemano el artefacto de corrección.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Estabilizar la condición de carrera durante la limpieza y activar un cargador con privilegios

Antes del análisis, la prueba de concepto almacena un PE válido (`ntdll.dll`) en el flujo de datos alternativo NTFS `:stream` del marcador de posición. Después de que la redirección cree el archivo base protegido, lo abre con acceso de ejecución como `phoneinfo.dll:stream` y mantiene activo un mapeo `PAGE_EXECUTE_READ | SEC_IMAGE` mientras se reanuda la limpieza; los objetos de archivo/sección activos limitan la eliminación o sustitución durante la condición de carrera final. La hidratación reiniciada ahora devuelve la DLL de carga útil en lugar de EICAR, por lo que el archivo base protegido contiene código controlado por el atacante.<sup>[[4]](#references)</sup>

Luego, una escritura protegida se convierte en ejecución como SYSTEM colocando un `Report.wer` manipulado en `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` e invocando `\Microsoft\Windows\Windows Error Reporting\QueueReporting` mediante la API COM del Programador de tareas. En esta cadena, el procesamiento privilegiado de WER carga el archivo `C:\Windows\System32\phoneinfo.dll` implantado; se utiliza una conexión de canalización con nombre como señal de ejecución de la carga útil.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Puntos de detección

Las correlaciones útiles son más específicas que cualquier nombre de archivo temporal individual y abarcan todas las transiciones de espacio de nombres de la cadena:<sup>[[4]](#references)</sup>

- Un proveedor de Cloud Files recién registrado, seguido de la detección de EICAR y de `CF_OPERATION_TYPE_RESTART_HYDRATION` en el mismo marcador de posición.
- Rutas de Object Manager que contienen `WD_TARGET_*`, `WD_SHADOW_*` o `WD_SCAN`, especialmente una ruta de análisis bajo `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Creación de un archivo CLFS, seguida de un bloqueo exclusivo de todo el archivo y acceso de loopback a `\\127.0.0.1\C$\Windows\System32\*.dll` desde un proceso de seguridad privilegiado.
- Creación de una DLL en System32 junto con un flujo de datos alternativo (ADS) de NTFS, seguida de la asignación del flujo como `SEC_IMAGE`.
- Una entrada de cola de WER creada por un atacante, seguida de una ejecución manual inusual de `\Microsoft\Windows\Windows Error Reporting\QueueReporting` y la carga de la imagen de la DLL implantada.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Cadena aplicada: cambio de punto de montaje condicionado por un oplock contra la corrección privilegiada

Un patrón reutilizable de LPE aparece cuando un analizador privilegiado comprueba un archivo controlado por el atacante y luego lo corrige volviendo a abrir la **ruta de acceso** , en lugar de continuar mediante identificadores validados. FalconFlank es un ejemplo público dirigido al flujo de trabajo de eliminación de macros de Office de CrowdStrike Falcon; el repositorio afirma haberlo probado en Windows 11 25H2 y Windows Server 2025 con la directiva pertinente habilitada, pero no publica ningún CVE, rango de compilaciones afectadas, aviso del proveedor ni estado de los parches, por lo que la afirmación específica sobre el producto debe considerarse no verificada y dependiente de la compilación.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Configuración de la carrera

1. Cree un árbol con permisos de escritura cuyo nombre relativo final sea útil en el destino previsto. El ejemplo usa `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, pero inicialmente escribe en `bcrypt.dll` un documento de macro OLE, no una DLL PE. La detección basada en el contenido activa la corrección mientras conserva el nombre base controlado por el atacante para la posterior carga lateral.<sup>[[5]](#references)</sup>
2. Abra los directorios con opciones amplias para compartir y `FILE_OPEN_REPARSE_POINT`, y luego solicite un oplock RH asíncrono en el archivo desencadenante con `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` y `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Espere al evento de la operación superpuesta y use su finalización como señal para cambiar la ruta. La notificación de ruptura de un oplock RH es indicativa, no demuestra que todas las operaciones en conflicto estén bloqueadas; por tanto, la explotabilidad sigue dependiendo de la secuencia exacta de apertura y corrección de la víctima.<sup>[[5]](#references)[[7]](#references)</sup>
3. Tras la ruptura, elimine el directorio hoja con `FileDispositionInformationEx` (clase de información 64), usando las opciones de eliminación y semántica POSIX; cierre su identificador y aplique un `IO_REPARSE_TAG_MOUNT_POINT` al directorio padre, ahora vacío, mediante `FSCTL_SET_REPARSE_POINT_EX`. El punto de montaje redirige el sufijo sin modificar a un árbol protegido, como `\\SystemRoot\\System32\\WindowsPowerShell`; establecer un punto de análisis falla si el directorio no está vacío, lo que explica el paso de eliminación anterior.<sup>[[5]](#references)[[8]](#references)</sup>
4. Reanude el flujo de trabajo privilegiado. Si vuelve a resolver la cadena sin comprobar que la cadena de directorios y el objeto final sean los que inspeccionó previamente, la misma ruta lógica llega ahora al directorio protegido elegido por el atacante. En el ejemplo, el éxito se comprueba volviendo a abrir `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` con permisos de lectura y escritura desde el proceso original; esto diferencia la primitiva de escritura por confusión del agente delegado de la fase posterior de ejecución de código.<sup>[[5]](#references)</sup>
5. Reemplaza el archivo resultante por la DLL real y activa un cargador con privilegios. El PoC usa `CreateTransaction` + `CreateFileTransacted`, trunca el archivo, asigna en memoria el reemplazo del tamaño de la DLL, copia el PE y confirma la transacción; TxF vincula el identificador del archivo y las operaciones posteriores basadas en identificadores a la transacción, pero es un mecanismo de reemplazo posterior a la carrera, no el origen del fallo en el límite de privilegios.<sup>[[5]](#references)[[9]](#references)</sup>
6. Por último, ejecuta una tarea programada existente con privilegios cuyo ejecutable sondea el nombre de archivo adyacente plantado. FalconFlank invoca `\\Microsoft\\Windows\\Application Experience\\MareBackup`, espera a que la DLL se conecte a `\\??\\pipe\\FALCONFLANK` y luego elimina el archivo plantado. No des por sentado un token específico como único resultado del nombre de la tarea: verifica el proceso iniciado, la ruta del módulo, el nivel de integridad y el token en la compilación probada.<sup>[[5]](#references)</sup>

Por lo tanto, la pregunta central de la auditoría no es «¿valida el servicio la ruta de entrada original?», sino «¿sigue vinculada cada modificación privilegiada a los mismos objetos de archivo y directorio abiertos que se validaron?». Mantener abiertos los identificadores durante la comprobación y el uso, abrir objetos secundarios respecto de un identificador de directorio de confianza, rechazar etiquetas de reanálisis inesperadas y volver a validar la identidad del archivo antes de modificarlo permite cerrar esta clase de errores de sustitución de rutas.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Detección y triaje del PoC

La detección de alta confianza correlaciona la transición del espacio de nombres con el consumidor privilegiado: un encabezado OLE bajo un nombre base de DLL en un árbol temporal con nombre GUID, una interrupción de oplock, la eliminación de estilo POSIX del directorio hoja, la creación de un punto de montaje que apunta a un directorio protegido de Windows y la creación o modificación del mismo nombre base en esa ubicación de destino. Para el ejemplo público, añade `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, la ejecución manual de `MareBackup` y la tubería con nombre `FALCONFLANK` como indicadores más específicos; ninguno basta por sí solo.<sup>[[5]](#references)</sup>

Al reproducir el PoC, ten en cuenta tres defectos de fiabilidad en el código fuente publicado: llama a `FlushFileBuffers` con el puntero a la matriz de bytes incrustada en lugar de con el identificador del archivo, comprueba un `HRESULT` obsoleto después de `GetFolder`, `GetTask` y `Run`, y usa bucles de reintento y espera sin límites para eliminar el directorio, crear el punto de reanálisis, esperar el evento del oplock y conectarse a la tubería.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Consideraciones operativas

- **Combinar primitivas** – Puedes usar un nombre largo *por nivel* en una cadena de directorios para aumentar aún más la latencia, hasta agotar el tamaño de `UNICODE_STRING`.
- **Errores de un solo intento** – La ampliación de la ventana (de decenas de microsegundos a minutos) hace viables los errores de «un solo disparo» si se combina con la fijación de afinidad de CPU o la apropiación preventiva asistida por hipervisor.
- **Efectos secundarios** – La ralentización solo afecta a la ruta maliciosa, por lo que el rendimiento general del sistema no se ve afectado; es poco probable que los defensores lo noten salvo que supervisen el crecimiento del espacio de nombres.
- **Limpieza** – Conserva los identificadores de cada directorio u objeto que crees para poder llamar después a `NtMakeTemporaryObject`/`NtClose`. De lo contrario, las cadenas de directorios sin límite podrían persistir tras los reinicios.
- **Carreras del sistema de archivos** – Si la ruta vulnerable termina resolviéndose a través de NTFS, puedes aplicar un Oplock (por ejemplo, `SetOpLock.exe` del mismo conjunto de herramientas) al archivo subyacente mientras se ejecuta la ralentización de OM, bloqueando al consumidor durante milisegundos adicionales sin alterar el grafo de OM.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Notas de defensa

- El código del kernel que depende de objetos con nombre debe volver a validar el estado sensible a la seguridad *después* de abrirlos, o tomar una referencia antes de la comprobación (cerrando la brecha TOCTOU).
- Establece límites superiores para la profundidad y la longitud de las rutas de OM antes de desreferenciar nombres controlados por el usuario. Rechazar nombres demasiado largos obliga a los atacantes a volver a la ventana de microsegundos.
- Instrumenta el crecimiento del espacio de nombres del administrador de objetos (ETW `Microsoft-Windows-Kernel-Object`) para detectar cadenas sospechosas de miles de componentes bajo `\BaseNamedObjects`.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Project Zero – Técnicas de explotación de Windows: ganar condiciones de carrera con búsquedas de rutas](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/herramientas-de-prueba-de-enlaces-simbólicos](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (confirmación be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (cambio 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn: FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn: FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - Cómo usar NTFS transaccional](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
