# Namespace de IPC

{{#include ../../../../../banners/hacktricks-training.md}}

## Descripción general

El namespace de IPC aísla los **objetos IPC de System V** y las **colas de mensajes POSIX**. Esto incluye segmentos de memoria compartida, semáforos y colas de mensajes que, de otro modo, serían visibles para procesos no relacionados en el host. En términos prácticos, esto impide que un contenedor se conecte casualmente a objetos IPC pertenecientes a otras cargas de trabajo o al host. <sup>[[1]](#references)</sup>

En comparación con los namespaces de mount, PID o user, el namespace de IPC suele mencionarse con menos frecuencia, pero eso no debe confundirse con irrelevancia. La memoria compartida y los mecanismos IPC relacionados pueden contener información de estado muy útil. Si el namespace de IPC del host está expuesto, la carga de trabajo puede obtener visibilidad sobre objetos o datos de coordinación entre procesos que nunca estuvieron destinados a atravesar el límite del contenedor.

## Funcionamiento

Cuando el runtime crea un namespace de IPC nuevo, el proceso obtiene su propio conjunto aislado de identificadores IPC. Esto significa que comandos como `ipcs` muestran únicamente los objetos disponibles en ese namespace. Si el contenedor se une en su lugar al namespace de IPC del host, esos objetos pasan a formar parte de una vista global compartida. Los objetos de memoria compartida POSIX se exponen a través de un `tmpfs` que normalmente se monta en `/dev/shm`. <sup>[[1]](#references)</sup> <sup>[[2]](#references)</sup>

Esto es especialmente importante en entornos donde las aplicaciones o servicios utilizan mucho la memoria compartida. Aunque el contenedor no pueda escapar directamente mediante IPC por sí solo, el namespace puede hacer leak de información o permitir interferencias entre procesos que ayuden materialmente en un ataque posterior.

## Laboratorio

Puedes crear un namespace de IPC privado con:
```bash
sudo unshare --ipc --fork bash
ipcs
```
Y compara el comportamiento en tiempo de ejecución con:
```bash
docker run --rm debian:stable-slim ipcs
docker run --rm --ipc=host debian:stable-slim ipcs
```
## Uso en tiempo de ejecución

Docker y Podman aíslan IPC de forma predeterminada. Kubernetes normalmente proporciona al Pod su propio IPC namespace, compartido entre los containers del mismo Pod, pero no con el host de forma predeterminada. Compartir el IPC del host es posible, pero debe tratarse como una reducción significativa del aislamiento, no como una opción menor del runtime. En Kubernetes, el campo `hostIPC` controla esta opción. <sup>[[3]](#references)</sup>

## Configuraciones incorrectas

El error más evidente es `--ipc=host` o `hostIPC: true`. Esto puede hacerse por compatibilidad con software legacy o por conveniencia, pero cambia sustancialmente el modelo de confianza. Otro problema recurrente es simplemente pasar por alto IPC porque parece menos grave que host PID o host networking. En realidad, si el workload gestiona browsers, databases, workloads científicos u otro software que utiliza intensivamente la memoria compartida, la superficie de IPC puede ser muy relevante.

## Abuse

Cuando se comparte el IPC del host, un attacker puede inspeccionar o interferir con objetos de memoria compartida, obtener nuevos indicios sobre el comportamiento del host o de workloads vecinos, o combinar la información obtenida allí con la visibilidad de procesos y capacidades de estilo ptrace. Compartir IPC suele ser una supporting weakness y no la ruta completa de breakout, pero las supporting weaknesses son importantes porque acortan y estabilizan las attack chains reales.

El primer paso útil es enumerar qué objetos de IPC son visibles:
```bash
readlink /proc/self/ns/ipc
ipcs -a
ls -la /dev/shm 2>/dev/null | head -n 50
```
Si se comparte el IPC namespace del host, los segmentos de memoria compartida de gran tamaño o los propietarios de objetos interesantes pueden revelar inmediatamente el comportamiento de la aplicación:
```bash
ipcs -m -p
ipcs -q -p
```
En algunos entornos, los propios contenidos de `/dev/shm` pueden leakear filenames, artefactos o tokens que merece la pena revisar:
```bash
find /dev/shm -maxdepth 2 -type f 2>/dev/null -ls | head -n 50
strings /dev/shm/* 2>/dev/null | head -n 50
```
El uso compartido de IPC rara vez proporciona por sí solo acceso root instantáneo al host, pero puede exponer datos y canales de coordinación que facilitan mucho los ataques posteriores a procesos.

### Ejemplo completo: recuperación de secretos en `/dev/shm`

El caso de abuso completo más realista es el robo de datos, en lugar de un escape directo. Si se expone el IPC del host o una disposición amplia de memoria compartida, a veces pueden recuperarse directamente artefactos sensibles:
```bash
find /dev/shm -maxdepth 2 -type f 2>/dev/null -print
strings /dev/shm/* 2>/dev/null | grep -Ei 'token|secret|password|jwt|key'
```
Impacto:

- extracción de secrets o session material dejados en la memoria compartida
- información sobre las aplicaciones actualmente activas en el host
- mejor orientación para posteriores ataques basados en PID-namespace o ptrace

Por lo tanto, compartir IPC se entiende mejor como un **amplificador de ataques** que como una primitive independiente de escape del host.

## Comprobaciones

Estos comandos están pensados para determinar si la workload tiene una vista de IPC privada, si hay objetos significativos de memoria compartida o mensajes visibles y si `/dev/shm` expone artefactos útiles.
```bash
readlink /proc/self/ns/ipc   # Namespace identifier for IPC
ipcs -a                      # Visible SysV IPC objects
mount | grep shm             # Shared-memory mounts, especially /dev/shm
```
Qué es interesante aquí:

- Si `ipcs -a` revela objetos propiedad de usuarios o servicios inesperados, es posible que el namespace no esté tan aislado como se esperaba.
- Los segmentos de memoria compartida grandes o inusuales suelen merecer una investigación adicional.
- Un montaje amplio de `/dev/shm` no es automáticamente un bug, pero en algunos entornos filtra nombres de archivos, artifacts y secrets temporales.

Rara vez se presta tanta atención a IPC como a los tipos de namespace más importantes, pero en entornos que lo utilizan mucho, compartirlo con el host es claramente una decisión de seguridad.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Manual de Linux – `ipc_namespaces(7)`](https://man7.org/linux/man-pages/man7/ipc_namespaces.7.html)
- [2] [Manual de Linux – `shm_overview(7)`](https://man7.org/linux/man-pages/man7/shm_overview.7.html)
- [3] [Referencia de la API de Kubernetes – PodSpec `hostIPC`](https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#PodSpec)

{{#include ../../../../../banners/hacktricks-training.md}}
