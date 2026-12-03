# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Metodología de fuzzing

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Fuzzing de gramáticas mutacionales: cobertura frente a semántica

En el **fuzzing de gramáticas mutacionales**, se mutan las entradas sin dejar de ser **válidas según la gramática**. En el modo guiado por cobertura, solo se guardan como semillas del corpus las muestras que activan **nueva cobertura** . En los **objetivos de lenguaje** (analizadores sintácticos, intérpretes, motores), esto puede pasar por alto errores que requieren **cadenas semánticas/de flujo de datos** , en las que la salida de una construcción se convierte en la entrada de otra.<sup>[[1]](#references)</sup>

**Modo de fallo:** el fuzzer encuentra semillas que ejercitan individualmente `document()` y `generate-id()` (o primitivas similares), pero **no conserva el flujo de datos encadenado**, por lo que se descarta la muestra «más cercana al error» porque no aporta cobertura. Con **3 o más pasos dependientes**, la recombinación aleatoria se vuelve costosa y la retroalimentación de cobertura no guía la búsqueda.<sup>[[1]](#references)</sup>

**Implicación:** para gramáticas con muchas dependencias, considera **combinar fases mutacionales y generativas** o sesgar la generación hacia patrones de **encadenamiento de funciones** (no solo hacia la cobertura).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Problemas de diversidad del corpus

La mutación guiada por cobertura es **voraz**: las muestras que aportan nueva cobertura se guardan de inmediato y suelen conservar grandes regiones sin cambios. Con el tiempo, los corpus se convierten en **casi duplicados** con poca diversidad estructural. Una minimización agresiva puede eliminar contexto útil, por lo que un compromiso práctico es la **minimización consciente de la gramática** , que **se detiene al alcanzar un umbral mínimo de tokens** (reduce el ruido y conserva suficiente estructura circundante para facilitar las mutaciones).<sup>[[1]](#references)</sup>

Una regla práctica para los corpus de fuzzing mutacional es: **preferir un conjunto pequeño de semillas estructuralmente distintas que maximicen la cobertura** en lugar de una gran colección de casi duplicados. En la práctica, esto suele implicar lo siguiente.<sup>[[1]](#references)[[3]](#references)</sup>

- Empieza con **muestras del mundo real** (corpus públicos, rastreo, tráfico capturado, conjuntos de archivos del ecosistema objetivo).
- Depúralas mediante la **minimización del corpus basada en cobertura** , en vez de conservar todas las muestras válidas.
- Procura que las semillas sean **lo bastante pequeñas** para que las mutaciones afecten a campos significativos, en lugar de dedicar la mayor parte de los ciclos a bytes irrelevantes.
- Vuelve a ejecutar la minimización del corpus después de cambios importantes en el harness o la instrumentación, porque el «mejor» corpus cambia cuando cambia la alcanzabilidad.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Programas generados grandes y sesgo de tiempo de espera

En el fuzzing de compiladores e intérpretes, puede que una entrada tenga que superar un **umbral de tamaño del código generado** en vez de activar una nueva rama del analizador sintáctico. En el [ejemplo del desplazamiento del manejador de excepciones de V8](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size), un caso de prueba válido necesitaba más de 256 MiB de bytecode para que importara el desplazamiento truncado del manejador. Las construcciones `yield*` repetidas podían alcanzar ese límite, pero compilar el caso de prueba tardaba varios segundos en una compilación de depuración. Las preferencias por entradas pequeñas y los tiempos de espera cortos de ejecución pueden perjudicar a esta clase de casos, incluso cuando la cobertura de la gramática es alta. Al auditar desplazamientos empaquetados u otros metadatos sensibles a la longitud, considera por separado los umbrales de tamaño y la política de tiempos de espera; este consejo para la campaña se infiere del modo de fallo descrito.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Mutación consciente de comparaciones para valores mágicos

Una razón habitual por la que los fuzzers se estancan no es la sintaxis, sino las **comparaciones difíciles**: bytes mágicos, comprobaciones de longitud, cadenas de enumeración, sumas de comprobación o valores de despacho del analizador protegidos por `memcmp`, tablas switch o comparaciones encadenadas. La mutación puramente aleatoria desperdicia ciclos intentando adivinar estos valores byte a byte.

Para estos objetivos, usa el **seguimiento de comparaciones** (por ejemplo, flujos de trabajo de tipo AFL++ `CMPLOG` / Redqueen) para que el fuzzer pueda observar los operandos de las comparaciones fallidas y orientar las mutaciones hacia valores que las satisfagan.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Notas prácticas:**

- Esto resulta especialmente útil cuando el objetivo bloquea la lógica profunda tras **firmas de archivo**, **verbos de protocolo**, **etiquetas de tipo** o **bits de características dependientes de la versión**.
- Combínalo con **diccionarios** extraídos de muestras reales, especificaciones de protocolos o registros de depuración. Un diccionario pequeño con tokens de gramática, nombres de fragmentos, verbos y delimitadores suele ser más valioso que una lista genérica enorme de palabras.
- Si el objetivo realiza muchas comprobaciones secuenciales, resuelve primero las comparaciones «mágicas» más tempranas y vuelve a minimizar el corpus resultante para que las etapas posteriores partan de prefijos ya válidos.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Pruebas de fuzzing de API de archivos que ocultan un lenguaje de nombres de archivo

Un parámetro llamado `filename`, `path` o `URL` puede ser un punto de entrada a un intérprete, en lugar de una búsqueda literal de archivos. Por ejemplo, la sintaxis de nombres de archivo extendida (EFS) de CFITSIO evalúa selectores entre corchetes, expresiones de filas/píxeles, columnas calculadas, histogramas y transformaciones antes de devolver el objeto abierto; algunas formas también crean copias temporales. Al mapear la superficie de ataque, clasifica cada API de apertura/importación como **ruta literal** o **ruta interpretada** y luego aplica fuzzing al punto de entrada de producción que realmente llaman las aplicaciones.<sup>[[20]](#references)[[22]](#references)</sup>

Para las primitivas de SSRF, copia de archivos y controladores de protocolos resultantes —y para las API de ruta literal más seguras—, consulta [Minilenguajes de nombres de archivo como primitivas de SSRF/archivos](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Mantén separado el objeto de respaldo del programa sometido a fuzzing

Cuando la gramática está en un sufijo del nombre de archivo, mutar solo los bytes del archivo referenciado no alcanza al analizador. En su lugar, un harness pequeño puede leer un caso de prueba como una cadena y pasarlo a la API de apertura interpretada; la campaña de CFITSIO alcanzó la mayoría de los analizadores y evaluadores de EFS llamando a `fits_open_file()` en modo de solo lectura. Mantén los archivos de respaldo válidos disponibles por separado para que las mutaciones puedan centrarse en el lenguaje de selectores/expresiones, en vez de estropear continuamente la ruta base.<sup>[[22]](#references)</sup>

Usa semillas que lleguen cada una a una familia gramatical diferente y luego deriva un diccionario compacto tanto de la especificación como del código fuente del analizador léxico/sintáctico. Si la cobertura se estanca mientras las entradas fallan repetidamente en la misma ruta de error de sintaxis, conserva los prefijos válidos y añade delimitadores, operadores, palabras clave, nombres de funciones y nombres de campo representativos, en lugar de limitarte a aumentar el tiempo de mutación aleatoria.<sup>[[22]](#references)</sup>

Ejecuta el harness con el diccionario gramatical, por ejemplo:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Contén los efectos secundarios del harness de «solo lectura»

Una opción de biblioteca de solo lectura no garantiza que los casos de prueba carezcan de efectos secundarios: el lenguaje de nombres de archivo puede reescribir la entrada, crear archivos de salida o materializar objetos temporales. La campaña de CFITSIO destruyó inicialmente archivos de semillas y dejó archivos inesperados por todo el sistema de archivos, por lo que fueron necesarios la limpieza y el aislamiento.<sup>[[22]](#references)</sup>

- Asigna a cada worker un directorio de trabajo desechable y un directorio temporal privado.
- Proporciona copias de los archivos de respaldo canónicos; nunca permitas que el objetivo modifique la única copia del corpus.
- Desactiva el acceso a la red, salvo que los backends remotos sean el objetivo previsto, y limita las rutas de escritura mediante un contenedor, un espacio de nombres de montajes o un entorno aislado equivalente.
- Restablece el directorio después de cada ejecución o lote de trabajadores y considera los cambios inesperados en el sistema de archivos como hallazgos adicionales.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Ciclo de fallo-parche-fuzzing

Agrupa los fallos antes de repararlos para que miles de artefactos no se conviertan en miles de tareas de parcheo. En la evaluación de CFITSIO, AFLTriage redujo el conjunto inicial de fallos a unas pocas causas raíz; el aviso resultante muestra fallos distintos, como comprobaciones incorrectas del tamaño del destino y punteros obsoletos después de `realloc()`, errores aritméticos y rutas inseguras de limpieza del analizador.<sup>[[21]](#references)[[22]](#references)</sup>

1. Minimiza una entrada representativa de cada grupo y reprodúcela con AddressSanitizer.
2. Registra el acceso exacto que falla, la ubicación en el código fuente, el historial de asignaciones y liberaciones y el estado del analizador que hizo que el invariante dejara de cumplirse.
3. Aplica un parche candidato de alcance limitado y vuelve a compilar con la misma instrumentación de cobertura y de sanitizadores.
4. Vuelve a reproducir el caso original **y todas las entradas de su grupo**; activa también la detección de fugas, porque una corrección de seguridad de memoria puede romper la gestión de la propiedad en una ruta de error.
5. Ejecuta pruebas funcionales con archivos reales y luego continúa desde la cola acumulada (o vuelve a importar esa cola si el motor requiere un directorio de salida nuevo después de cambiar el binario).
6. Repite el proceso: eliminar el primer fallo superficial suele permitir que las semillas existentes avancen a un estado más profundo del analizador.

Un LLM puede acelerar el paso 2 y redactar un borrador para el paso 3 si recibe la entrada que provoca el fallo, el informe del sanitizador, el arnés y el código fuente pertinente, pero su parche sigue sin ser de confianza. La reproducción con el sanitizador y las pruebas de regresión —no la explicación del modelo— determinan si se acepta la reparación.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Más información cuando la cobertura de aristas agrupa rutas distintas

La cobertura normal de aristas no permite distinguir dos ejecuciones que recorren la misma función auxiliar desde distintos puntos de llamada o toman distintas combinaciones de ramas dentro de una función. Esto importa en decodificadores compartidos, distribuidores de protocolos y funciones auxiliares de intérpretes, donde la **ruta** hasta una arista determina el estado activo. El seguimiento ingenuo de todos los contextos de llamada también es peligroso: el mapa de cobertura y la cola pueden crecer desmesuradamente. Por eso, la investigación sobre fuzzing sensible al contexto recomienda refinar solo los contextos prometedores, en lugar de tratar todo el grafo de llamadas como sensible al contexto.<sup>[[14]](#references)</sup>

Las versiones recientes de AFL++ ofrecen **cobertura de rutas por función de Ball-Larus** , además de la cobertura normal de aristas. Asigna una característica a cada ruta acíclica que atraviesa una función; se eliminan las aristas de retorno de los bucles, por lo que esta información distingue combinaciones de ramas, pero **no el número de iteraciones de los bucles**. Empieza con el nivel relajado `1` y luego limita los modos más estrictos al código sospechoso del analizador o de la máquina de estados, ya que el número de rutas puede crecer exponencialmente.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Para una función auxiliar invocada desde muchos puntos relevantes para la seguridad, el modo LTO puede combinar cada ruta de la función con el punto de llamada inmediato:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Recomendación para la campaña:** aplica la información de cobertura más detallada con prudencia y vigila el coste en el mapa de cobertura y la cola.<sup>[[13]](#references)[[14]](#references)</sup>

- Ejecuta en paralelo una instancia con cobertura de aristas normal; la información de cobertura más detallada solo resulta útil si el coste adicional en la cola y el mapa no reduce las ejecuciones por segundo.
- Usa `AFL_LLVM_ALLOWLIST` para restringir la instrumentación de rutas y sitios de llamada cuando las bibliotecas con muchas plantillas o el código de utilidades genéricas dominen el mapa.
- AFL++ puede omitir funciones con demasiadas rutas acíclicas; las advertencias durante la compilación indican que el objetivo necesita una lista de permitidos o un nivel menos estricto.
- La cobertura de llamador + ruta solo admite un nivel de llamador. No la combines con pilas de contexto más profundas.
- Los ID de ruta pueden cambiar entre versiones principales de LLVM. Mantén fija la cadena de herramientas durante una campaña y no sincronices corpus basados en PATH como si sus ID de características fueran estables entre compilaciones.
- Esta retroalimentación complementa `CMPLOG`: el rastreo de comparaciones resuelve **qué valor supera una guarda**, mientras que la retroalimentación de rutas/llamadores conserva **qué recorrido y combinación de ramas permitió llegar a ella**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Fuzzing con estado: las secuencias son semillas

Para **protocolos**, **flujos de trabajo autenticados** y **analizadores sintácticos de varias etapas**, la unidad interesante a menudo no es un único bloque de datos, sino una **secuencia de mensajes**. Concatenar toda la transcripción en un archivo y mutarla a ciegas suele ser ineficiente, porque el fuzzer muta cada paso por igual, incluso cuando solo el mensaje posterior alcanza el estado frágil.<sup>[[4]](#references)</sup>

Un patrón más eficaz consiste en tratar la **secuencia en sí como la semilla** y usar el **estado observable** (códigos de respuesta, estados del protocolo, fases del analizador y tipos de objetos devueltos) como retroalimentación adicional.<sup>[[4]](#references)</sup>

- Mantén estables los **mensajes de prefijo válidos** y centra las mutaciones en el mensaje que **impulsa la transición** .
- Almacena en caché los identificadores y los valores generados por el servidor en respuestas anteriores cuando el paso siguiente dependa de ellos.
- Prefiere mutar o combinar mensajes individuales en lugar de mutar toda la transcripción serializada como un bloque opaco.
- Si el protocolo expone códigos de respuesta significativos, úsalos como un **oráculo de estado de bajo coste** para dar prioridad a las secuencias que avanzan más.

Por esta misma razón, el fuzzing convencional basado en archivos suele pasar por alto los errores de autenticación, las transiciones ocultas o los errores del analizador que aparecen «solo después del protocolo de enlace»: el fuzzer debe preservar el **orden, el estado y las dependencias**, no solo la estructura.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: fuzzing de controladores con varios clientes

Una alta cobertura de aristas aún puede pasar por alto errores del controlador IPC, porque la cobertura no describe la **propiedad de los objetos, los recuentos de referencias, los mensajes pendientes, el orden de limpieza ni los intercalados de hilos**. La página sobre [los aspectos internos de Android Binder IPC](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) describe el modelo de objetos del controlador; este ejemplo se centra en el arnés del fuzzer. Android Binder es un modelo útil: alcanzar tanto las rutas de asignación como las de liberación no basta si el fuzzer no puede hacer que varios procesos operen sobre el mismo objeto del núcleo en el orden requerido.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Modela el protocolo, no búferes `ioctl` aislados

Representa cada caso de prueba como una gramática ordenada de **identidad del cliente + operación + argumentos estructurados**. El fuzzer Binder LKL usa protobuf y `libprotobuf-mutator`, con un cliente de gestor de contexto persistente y dos clientes ordinarios. Un arnés semántico conserva entonces las relaciones que la mutación ciega de bytes destruiría.<sup>[[15]](#references)</sup>

- Almacena en caché los valores devueltos por operaciones anteriores. Por ejemplo, `BC_FREE_BUFFER` debe reutilizar un puntero al búfer de transacción devuelto por un `ioctl` anterior.
- Genera respuestas predeterminadas válidas para que puedan completarse las transacciones síncronas y sigan siendo accesibles las operaciones posteriores.
- Rechaza transiciones imposibles, como las transacciones de un cliente consigo mismo o varias transacciones pendientes dirigidas al mismo destino.
- Mantén el estado de inicialización singleton fuera del reinicio por entrada. Binder permite registrar `BINDER_SET_CONTEXT_MGR` una sola vez por arranque, por lo que destruir y recrear repetidamente ese cliente invalidaría las entradas posteriores.

Una plantilla útil para probar carreras de ciclo de vida consiste en hacer que un cliente transfiera un objeto, iniciar la limpieza de un hilo o proceso y, al mismo tiempo, hacer que el cliente receptor libere el búfer de la transacción. En el ejemplo de CVE-2020-0423, una transferencia de `BINDER_TYPE_WEAK_BINDER` seguida de `BINDER_THREAD_EXIT` en carrera con `BC_FREE_BUFFER` podía liberar un `binder_work` incrustado mientras la ruta de limpieza del hilo que salía todavía lo utilizaba.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Reintroducir intercalaciones controladas en un kernel de espacio de usuario

[Linux Kernel Library (LKL)](https://github.com/lkl/linux) enlaza el código real del kernel en un entorno de pruebas de espacio de usuario y expone su interfaz de llamadas al sistema mediante `lkl_syscall`. Esto facilita coordinar el estado de protobuf, la cobertura y KASAN en un solo proceso. Sin embargo, normalmente LKL ejecuta una llamada al sistema sin que otro hilo del kernel la interrumpa. Para las campañas de pruebas de carreras, inserta puntos de `schedule()` alrededor de límites seleccionados de bloqueo/desbloqueo y ciclo de vida; después, deja que el entorno de pruebas elija aleatoriamente el siguiente cliente en cada cesión. Mantén estos puntos bien delimitados, porque cada uno multiplica el espacio de búsqueda de planificación. El planificador aleatorio descrito por los investigadores **no** forma parte del fuzzer de Binder de upstream.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Compilar y reproducir semillas de regresión serializadas

El entorno de pruebas de upstream fija una versión compatible de `libprotobuf-mutator`, habilita la instrumentación de fuzzing de LKL y KASAN con `LKL_FUZZING=1`, y habilita `CONFIG_MMU` para Binder con `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Tras cambiar a una revisión deliberadamente vulnerable o aplicar los parches de reversión documentados en upstream, una semilla serializada puede reproducir toda la transición de estado entre varios clientes sin reconstruirla en una prueba de concepto C improvisada:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Considera el use-after-free detectado por KASAN como confirmación de que la semilla alcanzó la ruta vulnerable del ciclo de vida. **No** demuestra las primitivas posteriores necesarias para ejecutar código en el kernel ni para escalar privilegios.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Truco de diversidad en una sola máquina (al estilo Jackalope)

Una forma práctica de combinar la **novedad generativa** con el **reaprovechamiento de la cobertura** es **reiniciar trabajadores de corta duración** frente a un servidor persistente. Cada trabajador comienza con un corpus vacío, sincroniza tras `T` segundos, ejecuta durante otros `T` segundos con el corpus combinado, vuelve a sincronizar y luego termina. Así se obtienen **estructuras nuevas en cada generación** sin dejar de aprovechar la cobertura acumulada.<sup>[[1]](#references)[[2]](#references)</sup>

**Servidor:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Trabajadores secuenciales (bucle de ejemplo):**

<details>
<summary>Bucle de reinicio de trabajadores de Jackalope</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Notas:**

- `-in empty` fuerza un **corpus nuevo** en cada generación.
- `-server_update_interval T` aproxima la **sincronización diferida** (primero novedad, luego reutilización).
- En el modo de fuzzing gramatical, **la sincronización inicial del servidor se omite de forma predeterminada** (no hace falta `-skip_initial_server_sync`).
- El valor óptimo de `T` **depende del objetivo**; suele funcionar mejor cambiarlo después de que el trabajador haya encontrado la mayor parte de la cobertura «fácil».

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Fuzzing con instantáneas para objetivos difíciles de instrumentar

Cuando el código que quieres probar solo se vuelve accesible **tras un costo de configuración elevado** (arrancar una máquina virtual, completar un inicio de sesión, recibir un paquete, analizar un contenedor, inicializar un servicio), una alternativa útil es el **fuzzing con instantáneas**: capturar el estado del proceso o de la máquina virtual cuando está listo, inyectar cada caso de prueba en la ruta de entrada del objetivo, ejecutarlo hasta que se produzca un fallo o se agote el tiempo de espera y restaurar la instantánea. Así se evita repetir la inicialización o los prefijos del protocolo, y resulta útil para **servicios de red**, **firmware**, **superficies de ataque posteriores a la autenticación** y **objetivos disponibles solo en binario**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Ejecuta el objetivo hasta que esté listo el estado de interés.
2. Guarda una instantánea de la **memoria y los registros** en ese punto.
3. Para cada caso de prueba, escribe la entrada mutada directamente en el búfer pertinente del proceso o del sistema invitado.
4. Ejecuta hasta que se produzca un fallo, se agote el tiempo de espera o se restablezca el sistema.
5. Restaura la instantánea; para los objetivos de máquina virtual, restaura solo las **páginas modificadas** si se admite esta función y, luego, repite el proceso.

Coloca la instantánea lo más cerca posible del primer paso costoso de análisis o despacho, por ejemplo, después de un punto `recv`/`read` o de deserialización de paquetes, y registra el búfer de entrada que usa el objetivo. Esto sigue el principio de ubicación adaptativa: desplazar la instantánea más adentro del procesamiento de entrada para evitar repetir trabajo.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Instantáneas incrementales para estados del protocolo

Una instantánea fija evita el costo de configuración, pero por sí sola no permite explorar transiciones que requieren varios mensajes válidos. Un arnés de LibAFL-Qemu puede vigilar las escrituras en un campo de estado del protocolo y guardar una instantánea nueva cuando cambia el estado. En el [arnés TCP de libslirp](https://github.com/quarkslab/slirp_snapshots_stateful), vigila `tcpcb.t_state`, calcula un hash del estado y de las marcas de respuesta para eliminar instantáneas duplicadas y almacena las páginas modificadas en relación con una instantánea principal. Antes de mutar el siguiente mensaje estructurado, restaura la instantánea seleccionada recorriendo su cadena de instantáneas principales. El caso de prueba conserva un `SnapshotId` y los bytes de entrada generados (`gen_bytes`); el administrador de instantáneas lleva un registro de la relación entre instantáneas principales necesaria para la reproducción.<sup>[[27]](#references)[[28]](#references)</sup>

El `SnapshotModule` de modo usuario de LibAFL-Qemu guarda las asignaciones y la memoria del objetivo, pero no los registros de la CPU; cuando sea necesario, consérvalos por separado. El administrador descrito admite un árbol de instantáneas con una sola raíz y no puede compartir identificadores de instantánea entre trabajadores. Su modo de instantáneas múltiples tampoco puede reutilizar directamente el estado sombra de QASAN. Para el análisis fuera de línea, reconstruye la cadena de entrada en un proceso instrumentado independiente. Al usar `AsanHostModule` y `DrCovModule`, `fuzzer.evaluate_input` ejecuta las devoluciones de llamada requeridas `pre_exec`/`post_exec`; `qemu.run` por sí solo no lo hace.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Detectar lecturas lógicas fuera de los límites del búfer circular

Una lectura más allá del *recuento de datos válidos* de un búfer puede permanecer dentro de la asignación que lo contiene y pasar inadvertida para ASAN convencional. El [ejemplo de datos urgentes de libslirp](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) también provoca un subdesbordamiento en un recuento de bytes sin signo. Si se dispone del código fuente, la instrumentación de desbordamientos de enteros con y sin signo puede detectar ese efecto secundario; antes de suprimir los informes, hay que distinguir el desbordamiento intencional del número de secuencia TCP. Un oráculo propuesto más sólido consiste en envenenar la asignación del búfer circular personalizado, quitar el envenenamiento solo de los rangos válidos a medida que avanza su asignador interno y volver a envenenar los rangos liberados. LibAFL-Qemu ofrece una API de envenenamiento ASAN para objetivos en los que la instrumentación del código fuente no resulta práctica.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Exploración de carreras en el kernel de Linux con MAccConc

[MAccConc](https://github.com/googleprojectzero/MAccConc) convierte las carreras del kernel de Linux sensibles a la temporización en secuencias repetibles de accesos a memoria. Puede enumerar automáticamente ejecuciones **A-B-A** de dos contextos o permitir que un analista imponga restricciones de orden mediante una interfaz de terminal o gráfica. Esta herramienta de investigación experimental no es un fuzzer de concurrencia completo: actualmente requiere LLVM 23 o posterior y el kernel parcheado del proyecto; las herramientas de línea de comandos admiten dos hilos de prueba, y la capa propuesta de fuzzing en espacio de usuario aún no está implementada.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Recopilar puntos de comunicación entre contextos

Compila el kernel instrumentado con las devoluciones de llamada outline de KASAN y la compatibilidad con registros de memoria de KCOV, añadida mediante parches. El archivo README del proyecto también recomienda desactivar la optimización de llamadas entre hermanos para que las pilas de llamadas sigan siendo útiles.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

El modo outline de KASAN (`asan-instrumentation-with-call-threshold=0`) convierte los accesos instrumentados en llamadas auxiliares. Los parches del kernel de MAccConc desactivan `asan-opt-same-temp` para evitar que se fusionen los accesos consecutivos; desactiva también la optimización `asan-opt-globals` cuando sea necesario que las carreras en variables globales sean visibles. KCOV lleva los registros resultantes al espacio de usuario. Compara los accesos de distintos contextos de ejecución y conserva los pares cuyos rangos de bytes se solapan y en los que al menos uno escribe; modela `kfree()` como una escritura para que las transiciones de ciclo de vida también sean candidatas.<sup>[[17]](#references)</sup>

Para el trabajo que se ejecuta fuera de la tarea que lo inicia, como el procesamiento de paquetes o las devoluciones de llamada de RCU, el subsistema debe propagar un identificador de cobertura remota de KCOV. La cobertura remota de KCOV en la versión upstream es optativa y no está disponible automáticamente para cualquier trabajo en segundo plano, por lo que la falta de propagación puede ocultar una interacción real.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Identificar el mismo acceso dinámico en cada ejecución

No reproduzcas la ejecución usando una dirección concreta del heap, que puede cambiar tras cada asignación, ni únicamente una dirección de instrucción, que resulta ambigua dentro de funciones auxiliares como `memcpy()` y `spin_lock()`. MAccConc utiliza una **traza de pila aumentada con recuentos**: cada marco identifica una función llamada y el número de veces que se ha invocado dentro de su llamador, y el elemento final identifica la instrucción de acceso a memoria. Los registros de entrada y salida de funciones de SanitizerCoverage permiten al espacio de usuario reconstruir este identificador dinámico, que permanece estable aunque cambien las direcciones o haya ruido de flujo de control no relacionado.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Convertir pares candidatos en secuencias forzadas

El ioctl parcheado `KCOV_SET_DI` asocia un identificador de acceso con contador a una acción de indicador compartido.<sup>[[17]](#references)</sup>

| Acción | Semántica |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Establece el indicador *N* inmediatamente antes del acceso seleccionado. |
| `DI_STACK_WAIT` | Antes del acceso seleccionado, espera en un bucle hasta que se establezca el indicador *N* o se agote el límite configurado. |
| `DI_STACK_WAKE_POST` | Establece el indicador *N* inmediatamente después del acceso seleccionado. |

Para una restricción parcial **A ocurre antes que B** , asigna `DI_STACK_WAKE_POST` a A y `DI_STACK_WAIT` a B usando el mismo indicador. Para una planificación de dos contextos completamente especificada, inicia B bloqueado; luego, haz que A despierte a B y espere en el primer punto de transferencia. B realiza la operación inversa en la siguiente transferencia. Esto último funciona como un cambio de contexto determinista y es lo que utiliza el explorador automático A-B-A.<sup>[[17]](#references)</sup>

Una campaña mínima consiste en compilar el caso de prueba de cuatro hooks (`test_setup`, dos funciones de hilo y `test_end`) como biblioteca compartida, recopilar una traza sin restricciones y, después, enumerar candidatos A-B-A o añadir restricciones manuales alrededor de accesos sospechosos.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Interpreta los tiempos de espera agotados por separado de las reordenaciones exitosas: puede que el orden solicitado sea imposible porque un bloqueo o una dependencia de inicialización/publicación impida que el segundo contexto alcance su punto de inyección. Ten también presentes los puntos ciegos de KASAN: los accesos directos a la pila normalmente no tienen hooks, salvo que puedan salirse de los límites; las variables globales se omiten con la optimización predeterminada, y los compiladores actuales no pueden emitir hooks de ASAN y TSAN simultáneamente. Por último, el prototipo pierde su búfer KCOV cuando se bloquea el sistema invitado, así que conserva una consola o un oráculo de fallos independiente.<sup>[[17]](#references)</sup>

Para la fuzzing guiada por concurrencia futura, registra resúmenes de accesos a memoria por entrada o por llamada al sistema, empareja las operaciones que formarían puntos de comunicación entre contextos y luego explora solo esas combinaciones. Las instantáneas de VM estabilizan el estado global y las direcciones; sin instantáneas, los metadatos del sitio de asignación pueden abstraer objetos entre ejecuciones. Esta es una extensión propuesta, no una función de las herramientas actuales de espacio de usuario de MAccConc.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Introspección del harness: detecta pronto los fuzzers superficiales

Cuando una campaña se estanca, el problema a menudo no está en el mutador, sino en el **harness**. Usa la **introspección de alcanzabilidad/cobertura** para encontrar funciones a las que se puede llegar estáticamente desde tu objetivo de fuzzing, pero que rara vez se cubren dinámicamente o nunca se cubren. Esas funciones suelen indicar uno de estos tres problemas.<sup>[[12]](#references)</sup>

- El harness entra en el objetivo demasiado pronto o demasiado tarde.
- Al corpus de semillas le falta toda una familia de funciones.
- El objetivo realmente necesita un **segundo harness** en lugar de un único harness sobredimensionado que «lo hace todo».

Si utilizas flujos de trabajo al estilo de OSS-Fuzz / ClusterFuzz, Fuzz Introspector puede comparar la alcanzabilidad estática con la cobertura en tiempo de ejecución y generar informes a partir de una ejecución cronometrada o de un corpus público.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Usa el informe para decidir si añadir un nuevo harness para una ruta del analizador que no se haya probado, ampliar el corpus para una función específica o dividir un harness monolítico en puntos de entrada más pequeños.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Selección de objetivos de fuzzing basada en grafos y clasificación de mutaciones

Si ya tienes **hallazgos del análisis estático**, **mutaciones supervivientes** y **informes de cobertura**, no los clasifiques como listas independientes. Primero crea un **grafo de llamadas** , anota los nodos con **complejidad ciclomática**, **alcanzabilidad desde puntos de entrada/entradas no confiables** y cualquier hallazgo externo; después, plantea preguntas sobre el grafo.<sup>[[5]](#references)[[6]](#references)</sup>

- ¿Qué funciones de alta complejidad son alcanzables desde entradas no confiables?
- ¿Qué mutaciones supervivientes se encuentran en rutas desde analizadores/manejadores hasta código crítico para la seguridad?
- ¿Qué funciones son cuellos de botella arquitectónicos con un **radio de impacto** inusualmente amplio?

Esto suele revelar mejores objetivos de fuzzing que fijarse únicamente en la «cobertura más baja». Un analizador/decodificador con **alta complejidad** y **alcanzabilidad externa** confirmada es un candidato más sólido para un harness que una función auxiliar interna aislada con poca cobertura, pero sin una ruta controlada por un atacante.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Flujo de trabajo práctico para la clasificación

1. Crea un **grafo del código** a partir del código base y extrae métricas de complejidad/ramificaciones por función.
2. Enumera los **puntos de entrada** que aceptan entradas controladas por un atacante: manejadores de solicitudes, decodificadores, importadores, analizadores de protocolos y lectores de CLI/archivos.
3. Ejecuta **consultas de rutas** desde esos puntos de entrada hasta las funciones candidatas para distinguir la superficie de ataque alcanzable del código inactivo o solo interno.
4. Da prioridad a los nodos que combinen:
   - **alta complejidad ciclomática**
   - **alcanzabilidad confirmada desde entradas no confiables**
   - **amplio radio de impacto** o muchos componentes dependientes posteriores
   - evidencias que lo corroboren, como hallazgos de **SARIF** , notas de auditoría o mutaciones supervivientes
5. Escribe primero harnesses específicos para los nodos con mejor puntuación, especialmente **analizadores/códecs** , como decodificadores de hex/Base64/IP/mensajes.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mutaciones supervivientes: equivalentes o procesables

Las pruebas de mutación suelen producir una lista ruidosa de supervivientes. Antes de considerar cada superviviente una brecha de seguridad, usa el grafo para preguntarte:

- ¿Es posible alcanzar la función mutada desde un punto de entrada controlado por un atacante?
- ¿Están todas las rutas de llamada restringidas por invariantes más sólidas que la comprobación mutada?
- ¿El nodo se encuentra en código inactivo, lógica que solo afecta al formato o una ruta aritmética/de análisis de alto impacto?

Los supervivientes que siguen siendo inalcanzables o están estructuralmente restringidos suelen ser **mutantes equivalentes**. Los casos que sobrevivan, sean **alcanzables** y afecten a **condiciones de contorno**, **rutas de desbordamiento/acarreo** o **aritmética/análisis sintáctico críticos para la seguridad** deberían convertirse en:

- nuevos harnesses de fuzzing
- pruebas directas de propiedades/invariantes
- vectores específicos para casos límite

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Correlacionar los hallazgos externos con el grafo

Si tu pipeline SAST exporta **SARIF**, proyecta los hallazgos sobre los nodos del grafo según el **archivo y el intervalo de líneas** , y usa el grafo para ampliar el análisis del impacto.<sup>[[6]](#references)</sup>

- calcular el **radio de impacto** de la función señalada
- comprobar si el hallazgo se encuentra en alguna ruta desde un punto de entrada
- agrupar los hallazgos cercanos que convergen en el mismo cuello de botella

Esto resulta útil para decidir si conviene dedicar tiempo al fuzzing de una función específica: un nodo **alcanzable**, **complejo** y que ya tenga **hallazgos de SAST** suele ser un objetivo mejor que un nodo meramente complejo sin ninguna ruta accesible para un atacante.

Flujo de trabajo de ejemplo con Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

La metodología clave es la intersección: **complejidad x exposición x impacto**. Usa el grafo para elegir los objetivos de fuzzing con el mayor valor de seguridad esperado y, después, usa los casos que sobrevivan a las mutaciones para decidir qué límites e invariantes debe poner a prueba tu harness.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Fuzzing diferencial de codificaciones de claves criptográficas

Parte de claves serializadas válidas o de vectores de prueba estándar. Modifica los campos codificados sin alterar la longitud ni la estructura necesarias para llegar a las rutas de importación y operación; después, envía los mismos bytes a implementaciones independientes. Compara la aceptación y los errores. Las firmas y los textos cifrados aleatorizados requieren oráculos de corrección, no comparaciones byte por byte: verifica las firmas o compara los secretos compartidos obtenidos en un ciclo de encapsulación/decapsulación. Los vectores de prueba establecen la conformidad para casos conocidos; las mutaciones diferenciales exploran codificaciones malformadas que van más allá de esos casos.<sup>[[23]](#references)[[26]](#references)</sup>

Para estos formatos de clave, usa oráculos específicos del formato:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Claves de firma expandidas ML-DSA:** modifica los coeficientes empaquetados `s1` o `s2` para que queden fuera de `[-η, η]`, pero mantén la clave en un formato que pueda analizarse. Comprueba si la importación o la firma lo rechazan y si se verifica alguna firma resultante. Las diferencias de aceptación por sí solas no constituyen infracciones de las normas, porque FIPS 204 no exige comprobaciones adicionales de las claves privadas. Consulta el [mecanismo de filtración condicional](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **Pares de claves ML-KEM:** distingue las comprobaciones obligatorias de la clave de encapsulación y de la entrada de decapsulación de la comprobación opcional de consistencia del par (PCT) al importar un par. Encapsula con la clave pública, decapsula con la clave privada y compara los secretos compartidos; una discrepancia puede interrumpir la comunicación cifrada, incluso cuando cada clave supera las comprobaciones de entrada. Comprueba si la API valida las entradas durante la operación o mediante una llamada separada; libcrux ofrece `validate_public_key(pk)` y `validate_private_key(sk, ct)`, que no sustituyen a una PCT.
- **Claves sin procesar XMSS/XMSSMT:** prueba las operaciones de **firma y verificación** serializadas de ida y vuelta en distintos conjuntos de parámetros, no solo las operaciones con claves en memoria. XMSS y XMSSMT tienen espacios de OID de cuatro bytes separados, por lo que un analizador que solo se base en el OID y pruebe primero XMSS puede clasificar erróneamente una clave XMSSMT con un OID coincidente y rechazar su importación. El analizador de RustCrypto del que se informó ilustra un fallo de interoperabilidad/disponibilidad, no una falsificación de firmas.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Fuzzing en Go con gosentry: motor más potente, entradas tipadas y comprobaciones diferenciales

Si un objetivo de Go ya tiene un arnés nativo `testing.F`, una vía práctica de actualización es ejecutar el mismo arnés con [gosentry](https://github.com/trailofbits/gosentry), una cadena de herramientas bifurcada de Go que conserva `go test -fuzz`, pero cambia el backend por **LibAFL**.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Esto resulta útil cuando el fuzzer nativo de Go se atasca con **comparaciones difíciles**, **entradas tipadas** o **formatos con muchos análisis sintácticos**. La metodología sigue siendo la misma:

- Sigue usando `f.Add(...)` para las semillas y `f.Fuzz(...)` para la función de retorno.
- Reutiliza el mismo arnés, pero ejecútalo con el binario `go` de gosentry en lugar de la cadena de herramientas estándar.
- Trata la campaña resultante como una ejecución normal guiada por cobertura, pero con la planificación y mutación de LibAFL y mejores detectores auxiliares.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Convierte los fallos silenciosos en hallazgos del fuzzing

Un problema recurrente en las evaluaciones de Go es que, por defecto, el comportamiento peligroso a menudo **no** provoca un fallo. Con gosentry, puedes convertir varias clases de estados «malos, pero silenciosos» en hallazgos.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` para hacer que las rutas seleccionadas de registro de eventos y errores se comporten como fallos (útil para rutas de código del estilo de `log.Fatal`, que de otro modo solo registran el evento y continúan).
- `--catch-races=true` para volver a ejecutar las entradas recién descubiertas de la cola con el detector de carreras de Go.
- `--catch-leaks=true` para volver a ejecutar las entradas nuevas de la cola con `goleak` y detenerse si hay fugas de gorutinas.
- Gestión de bloqueos de LibAFL para conservar los **bucles infinitos y las entradas muy lentas** como hallazgos del fuzzing, en lugar de dejarlos desaparecer como tiempos de espera agotados.
- Comprobaciones integradas de desbordamiento aritmético activadas de forma predeterminada, además de comprobaciones opcionales de truncamiento mediante instrumentación al estilo de go-panikint.

Esto es especialmente valioso para objetivos cuyo impacto en la seguridad consiste en un **fallo del analizador sin pánico**, un **error de concurrencia** o un **bloqueo que solo causa una denegación de servicio** , en lugar de corrupción de memoria.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Fuzzing consciente de las estructuras para las API tipadas de Go

El fuzzing nativo de Go espera principalmente valores escalares como `[]byte`, `string` y números. Si el código que se está probando consume objetos tipados, gosentry puede aplicar fuzzing directamente a **valores compuestos** (estructuras, segmentos, matrices y punteros) mientras sigue mutando los bytes subyacentes.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Úsalo cuando crear un formato de transmisión ficticio solo para el fuzzing ocultaría errores lógicos detrás de código de análisis sintáctico exclusivo del arnés. Para campañas diferenciales o basadas en gramáticas, mantén la entrada del arnés como un único `[]byte` o `string` y analiza el contenido dentro de la función de retorno.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Fuzzing basado en gramáticas para analizadores sintácticos y entradas de protocolos

Para analizadores sintácticos, formatos y lenguajes de entrada, gosentry puede ejecutar **fuzzing gramatical con Nautilus** sobre LibAFL. La gramática es una matriz JSON de reglas de producción, y el arnés normalmente debe aceptar un único argumento `[]byte` o `string`.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Notas sobre la metodología:

- Usa el modo de gramática cuando las mutaciones a nivel de bytes no suelen superar las primeras comprobaciones sintácticas.
- Mantén la gramática centrada en el **subconjunto del lenguaje/protocolo relevante para la seguridad** , en lugar de modelar la especificación completa.
- Usa valores límite grandes en terminales/no terminales para poner a prueba los límites de enteros, longitudes y máquinas de estados.
- El modo de gramática mantiene las entradas válidas según la gramática, pero el objetivo sigue recibiendo **bytes/cadenas**, por lo que el análisis sintáctico y las comprobaciones semánticas siguen ejecutándose dentro del código instrumentado.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Fuzzing diferencial: compara implementaciones, no solo fallos

Un patrón sólido para los ecosistemas de Go es el **fuzzing diferencial basado en gramáticas**: genera entradas estructuradas válidas y pásalas a dos analizadores sintácticos, clientes o motores de transición de estado.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Considera lo siguiente como hallazgos:

- una implementación entra en pánico mientras que la otra rechaza la entrada sin problemas
- discrepancias entre entradas aceptadas y rechazadas
- árboles de análisis sintáctico u objetos decodificados diferentes
- transiciones de estado, nonces, saldos o raíces de estado divergentes

Esta es una forma práctica de encontrar **discrepancias de consenso**, **ambigüedad en el análisis sintáctico** y **desviaciones entre la especificación y la implementación** que el fuzzing basado únicamente en fallos suele pasar por alto.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Reutiliza el corpus de la campaña para generar informes de cobertura

Después de una campaña, vuelve a reproducir el corpus de cola guardado para generar un informe de cobertura de Go, sin exportar manualmente un corpus aparte.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Ejecuta el comando desde el **mismo paquete** y con el **mismo objetivo `-fuzz`** para que gosentry encuentre el estado en caché correcto de la campaña.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Fuzzing de gramáticas mutacional](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [Fuzzing con AFL++ en profundidad](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet cinco años después: fuzzing de protocolos guiado por cobertura](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark convierte el código en grafos](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Al fuzzing de Go le faltaba la mitad del conjunto de herramientas. Creamos una bifurcación de la cadena de herramientas para solucionarlo.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: un fuzzer greybox rápido para protocolos de red con estado mediante instantáneas](https://arxiv.org/abs/2202.03643)
- [10] [Sin gramática no hay problema: hacia el fuzzing del kernel de Linux sin descripciones de llamadas al sistema](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: fuzzing eficiente con instantáneas adaptativas y mutables](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [Instrumentación de LLVM de AFL++: cobertura de rutas y llamadores](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Fuzzing predictivo sensible al contexto](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Blog de seguridad ofensiva de Android: fuzzing de Binder](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [Fuzzer de Binder de Android LKL: documentación de compilación y semillas de regresión](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: exploración de condiciones de carrera en el kernel de Linux mediante intercalaciones controladas de accesos a memoria](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: cobertura de código para fuzzing](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Sintaxis de nombres de archivo extendidos de CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Aviso de Doyensec: CFITSIO, cuarto trimestre de 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Fuzzing de la sintaxis de nombres de archivo extendidos de CFITSIO: 16 vulnerabilidades de seguridad de memoria y clasificación asistida por Codex](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Fuzzing diferencial para criptografía](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: estándar de mecanismo de encapsulación de claves basado en retículos modulares](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [Error de análisis de OID de XMSSMT: incidencia n.º 1442 de RustCrypto](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Estado de las implementaciones de criptografía poscuántica](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Cómo llegamos a CVE-2026-9539 mediante instantáneas](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [instantáneas con estado de slirp de Quarkslab](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero: fuzzers frente a IA: comparación de Fuzzilli y BigSleep en motores de JavaScript](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
