# <span class="translation-source-anchor" id="cgroup-namespace"></span>Espacio de nombres cgroup

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Descripción general

El espacio de nombres cgroup no reemplaza los cgroups ni impone límites de recursos por sí mismo. En cambio, cambia **cómo se muestra la jerarquía de cgroups** al proceso. En otras palabras, virtualiza la información visible de las rutas de cgroups para que la carga de trabajo vea una vista limitada al contenedor, en lugar de toda la jerarquía del host.

Se trata principalmente de una función de visibilidad y reducción de información. Ayuda a que el entorno parezca autónomo y revela menos información sobre la organización de cgroups del host. Puede parecer algo modesto, pero sigue siendo importante, porque la visibilidad innecesaria de la estructura del host puede facilitar el reconocimiento y simplificar cadenas de explotación que dependen del entorno.

## <span class="translation-source-anchor" id="operation"></span>Funcionamiento

Sin un espacio de nombres cgroup privado, un proceso puede ver rutas de cgroups relativas al host que exponen más partes de la jerarquía de la máquina de las necesarias. Con un espacio de nombres cgroup privado, `/proc/self/cgroup` y otras observaciones relacionadas quedan más limitadas a la vista propia del contenedor. Esto resulta especialmente útil en las pilas de ejecución modernas que buscan que la carga de trabajo vea un entorno más limpio y que revele menos información sobre el host.

La virtualización también afecta a `/proc/<pid>/mountinfo`, no solo a `/proc/<pid>/cgroup`. Al consultar otro proceso desde la perspectiva de un espacio de nombres cgroup distinto, las rutas que quedan fuera de la raíz de tu espacio de nombres se muestran con componentes `../` al principio, una pista útil de que estás observando más allá de tu subárbol delegado. Un matiz útil para los laboratorios y la fase posterior a la explotación es que un espacio de nombres cgroup recién creado suele necesitar que se **vuelva a montar cgroupfs desde dentro de ese espacio de nombres** antes de que `mountinfo` refleje claramente la nueva raíz. De lo contrario, es posible que sigas viendo una raíz de montaje como `/..`, lo que significa que el montaje heredado sigue exponiendo una vista cuya raíz es un ancestro, aunque el espacio de nombres en sí ya haya cambiado.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Laboratorio

Puedes inspeccionar un espacio de nombres cgroup con:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Si quieres que `mountinfo` muestre con más claridad la nueva raíz del espacio de nombres cgroup, vuelve a montar el sistema de archivos cgroup desde dentro del nuevo espacio de nombres y compara de nuevo:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Y compara el comportamiento en tiempo de ejecución con:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

El cambio tiene que ver principalmente con lo que el proceso puede ver, no con si existe la aplicación de límites de cgroup.

## <span class="translation-source-anchor" id="security-impact"></span>Impacto en la seguridad

El espacio de nombres cgroup se entiende mejor como una **capa de refuerzo de la privacidad**. Por sí solo, no impedirá una salida del contenedor si este tiene montajes de cgroup con permisos de escritura, capacidades amplias o un entorno cgroup v1 peligroso. Sin embargo, si se comparte el espacio de nombres cgroup del host, el proceso obtiene más información sobre cómo está organizado el sistema y puede resultarle más fácil relacionar rutas de cgroups relativas al host con otras observaciones.

En **cgroup v2**, el espacio de nombres empieza a tener algo más de importancia porque las reglas de delegación son más estrictas. Si la jerarquía se monta con `nsdelegate`, el kernel trata los espacios de nombres de cgroup como límites de delegación: se supone que los archivos de control de los ancestros quedan fuera del alcance del delegado, y las escrituras en la raíz del espacio de nombres se limitan a archivos seguros para la delegación, como `cgroup.procs`, `cgroup.threads` y `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Esto no convierte por sí solo el espacio de nombres en un mecanismo de escape, pero cambia qué puede inspeccionar una carga de trabajo comprometida y dónde puede crear subcgroups de forma segura.

Así que, aunque este espacio de nombres no suele ser el protagonista de los informes sobre escapes de contenedores, sigue contribuyendo al objetivo general de minimizar las filtraciones de información del host y restringir la delegación de cgroups.

## <span class="translation-source-anchor" id="abuse"></span>Uso indebido

El valor inmediato para el abuso es, sobre todo, el reconocimiento. Si se comparte el espacio de nombres de cgroup del host, compara las rutas visibles y busca detalles de la jerarquía que revelen información del host:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Si también hay rutas de cgroup con permiso de escritura expuestas, combina esa visibilidad con una búsqueda de interfaces heredadas peligrosas:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

El espacio de nombres rara vez permite escapar de inmediato, pero a menudo facilita cartografiar el entorno antes de probar primitivas de abuso basadas en cgroups.

Una comprobación rápida del entorno de ejecución también ayuda a priorizar la vía de ataque. Docker ofrece `--cgroupns=host|private`, mientras que Podman admite `host`, `private`, `container:<id>` y `ns:<path>`. En Podman, concretamente, el valor predeterminado suele ser **`host` en cgroup v1** y **`private` en cgroup v2**, así que con solo identificar la versión de cgroup ya puedes saber cuál es la configuración de espacio de nombres más probable, incluso antes de inspeccionar toda la configuración OCI.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Reconocimiento moderno de v2: ¿es un subárbol delegado?

En los hosts modernos, la pregunta interesante a menudo no es `release_agent`, sino si el proceso actual está dentro de un subárbol delegado de **cgroup v2** con suficiente visibilidad o acceso de escritura para crear grupos anidados:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Interpretación útil:

- `cgroup2fs` significa que estás en la jerarquía unificada v2, así que las cadenas clásicas de `release_agent`, exclusivas de v1, deberían dejar de ser tu primera hipótesis.
- `cgroup.controllers` muestra qué controladores están disponibles desde el padre y, por tanto, a cuáles podría propagarse el subárbol actual para sus hijos.
- `cgroup.subtree_control` muestra qué controladores están habilitados realmente para los descendientes.
- `cgroup.events` expone `populated=0/1`, lo que resulta útil para observar si un subárbol ha quedado vacío, pero **no** es una primitiva para ejecutar código en el host como `release_agent` de v1.

Si ya tienes privilegios suficientes para inspeccionar directamente el espacio de nombres de otro proceso, compara las vistas con:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Descriptores de migración de cgroup v2 heredados

Un **descriptor de archivo de `cgroup.procs` con permiso de escritura, abierto por un proceso con más privilegios** , puede conservar su autoridad de migración después de que cambien las credenciales; crear un espacio de nombres de cgroup privado no revoca ese descriptor. Ten esto en cuenta cuando un administrador entra en un espacio de nombres controlado por un atacante con `nsenter --join-cgroup` y ejecuta allí un programa: a diferencia de `nsenter -C`, `--join-cgroup` también mueve el nuevo proceso al cgroup del objetivo. En versiones de util-linux sin parchear, ese descriptor abierto con privilegios puede seguir disponible después de abandonar las credenciales y ejecutar el programa objetivo. El kernel comprueba la migración usando las credenciales del proceso que abrió el descriptor, almacenadas junto con este, y no simplemente el UID actual de quien escribe.<sup>[[3]](#references)[[4]](#references)</sup>

Desde el programa ejecutado, busca primero un descriptor heredado y luego prueba con un **PID desechable visible en el espacio de nombres de PID del proceso que escribe**. Escribe en el descriptor existente; volver a abrir `/proc/self/fd/N` o la ruta del cgroup usaría las credenciales actuales y podría fallar aunque el descriptor heredado funcione.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Si el destino está fuera del espacio de nombres de PID actual, un proceso del host debe recibir el descriptor (por ejemplo, mediante `SCM_RIGHTS`) y proporcionar un PID visible desde el host. Una migración satisfactoria puede someter un proceso del host a los controles de recursos o de congelación del cgroup de destino; **no** es ejecución de código en el host ni una escalada autónoma de privilegios. Esto requiere que un operador con privilegios invoque un helper que filtre el descriptor.<sup>[[3]](#references)</sup>

Con `nsdelegate`, cgroup v2 rechaza la migración a través del límite del espacio de nombres de cgroup desde dentro de ese espacio; para lograr el efecto entre espacios de nombres que se muestra, se necesita una retransmisión desde el host.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Ejemplo completo: espacio de nombres de cgroup compartido + cgroup v1 con permisos de escritura

Por sí solo, el espacio de nombres de cgroup no suele bastar para escapar. La escalada práctica se produce al combinar rutas de cgroup que revelan información del host con interfaces de cgroup v1 con permisos de escritura:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Si se puede acceder a esos archivos y escribir en ellos, pasa de inmediato al flujo completo de explotación de `release_agent` de [cgroups.md](../cgroups.md). El impacto es la ejecución de código en el host desde el contenedor.

Sin interfaces de cgroup con permisos de escritura, el impacto suele limitarse al reconocimiento.

## <span class="translation-source-anchor" id="checks"></span>Comprobaciones

El objetivo de estos comandos es comprobar si el proceso tiene una vista privada del espacio de nombres de cgroup o si está obteniendo más información sobre la jerarquía del host de la que realmente necesita.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Qué resulta interesante aquí:

- Si el identificador del espacio de nombres coincide con el de un proceso del host que te interesa, es posible que el espacio de nombres de cgroup sea compartido.
- Las rutas que revelan información del host en `/proc/self/cgroup` o las entradas de `mountinfo` ancladas en la raíz de un ancestro son útiles para el reconocimiento, aunque no se puedan explotar directamente.
- Si se usa `cgroup2fs`, céntrate en la delegación, los controladores visibles y los subárboles con permisos de escritura, en lugar de suponer que siguen existiendo las antiguas primitivas de v1.
- Si los montajes de cgroup también permiten escritura, la cuestión de la visibilidad cobra mucha más importancia.

El espacio de nombres de cgroup debe considerarse una capa de refuerzo de la privacidad, no un mecanismo principal para impedir escapes. Exponer innecesariamente la estructura de cgroup del host facilita las tareas de reconocimiento del atacante.



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [cgroup_namespaces(7) — página del manual de Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Grupo de control v2 — documentación del kernel de Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup filtra la autoridad de migración del cgroup raíz](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: cerrar el descriptor de cgroup.procs después de unirse para evitar filtrar autoridad](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
