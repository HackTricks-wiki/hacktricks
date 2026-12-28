# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Refuerzo de la inferencia de LLM autoalojados

{{#include ../banners/hacktricks-training.md}}

Ejecutar un servidor LLM local para datos confidenciales crea una superficie de ataque distinta a la de las API alojadas en la nube: los endpoints de inferencia y depuración pueden filtrar prompts, la pila de servicio suele exponer un proxy inverso y los nodos de dispositivos GPU dan acceso a amplias superficies de `ioctl()`. Si está evaluando o desplegando un servicio de inferencia local, revise al menos los siguientes puntos.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Filtración de prompts a través de endpoints de depuración y monitorización

Trate la API de inferencia como un **servicio sensible multiusuario**. Las rutas de depuración o monitorización pueden exponer el contenido de los prompts, el estado de las ranuras, los metadatos del modelo o información de las colas internas. En `llama.cpp`, el endpoint `/slots` es especialmente sensible porque expone el estado de cada ranura y está pensado únicamente para inspeccionar o gestionar ranuras.<sup>[[1]](#references)</sup>

Para la toma de huellas y las pruebas de caja negra de ejecutores de modelos expuestos y servicios de IA relacionados, consulte [Servicios de IA autoalojados expuestos](AI-Exposed-Self-Hosted-AI-Services.md).

- Coloque un proxy inverso delante del servidor de inferencia y **deniegue el acceso de forma predeterminada**.
- Incluya en la lista de permitidos únicamente las combinaciones exactas de método HTTP y ruta que necesite el cliente o la interfaz de usuario.
- Desactive los endpoints de introspección en el propio backend siempre que sea posible; por ejemplo, `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Vincule el proxy inverso a `127.0.0.1` y expóngalo mediante un transporte autenticado, como el reenvío local de puertos SSH, en lugar de publicarlo en la LAN.

Ejemplo de lista de permitidos con nginx:

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Contenedores sin privilegios de root, sin red y con sockets UNIX

Si el demonio de inferencia admite escuchar en un socket UNIX, prefiera esa opción frente a TCP y ejecute el contenedor **sin pila de red**:<sup>[[1]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` elimina la exposición TCP/IP entrante y saliente, y evita los auxiliares en modo usuario que, de otro modo, necesitarían los contenedores sin privilegios de root.
- Un socket UNIX permite usar permisos POSIX y listas de control de acceso (ACL) en la ruta del socket como primera capa de control de acceso.
- `--userns=keep-id` y Podman sin privilegios de root reducen el impacto de una fuga del contenedor, porque el root del contenedor no es el root del host.
- Los montajes de modelos de solo lectura reducen la posibilidad de manipular modelos desde dentro del contenedor.

En despliegues persistentes, las mismas restricciones pueden expresarse como unidades Quadlet de Podman. Si el acceso a la GPU se delega mediante la interfaz Container Device Interface, mantenga la especificación del dispositivo CDI lo más restringida posible, en lugar de exponer todos los nodos aceleradores.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Minimización de los nodos de dispositivos GPU

Para la inferencia acelerada por GPU, los archivos `/dev/nvidia*` son superficies de ataque locales de gran valor porque exponen amplios manejadores `ioctl()` del controlador y posibles rutas compartidas de gestión de memoria de la GPU.<sup>[[1]](#references)</sup>

- No deje `/dev/nvidia*` con permisos de escritura para todos.
- Restrinja `nvidia`, `nvidiactl` y `nvidia-uvm` mediante `NVreg_DeviceFileUID/GID/Mode`, reglas de udev y ACL, de modo que solo el UID asignado al contenedor pueda abrirlos.
- Incluya en la lista negra los módulos innecesarios, como `nvidia_drm`, `nvidia_modeset` y `nvidia_peermem`, en los hosts de inferencia sin interfaz gráfica.
- Precargue solo los módulos necesarios durante el arranque, en lugar de dejar que el entorno de ejecución los cargue oportunistamente con `modprobe` durante el inicio de la inferencia.

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Un punto importante que revisar es **`/dev/nvidia-uvm`**. Aunque la carga de trabajo no use explícitamente `cudaMallocManaged()`, es posible que los entornos de ejecución recientes de CUDA sigan necesitando `nvidia-uvm`. Como este dispositivo es compartido y gestiona la memoria virtual de la GPU, considérelo una superficie de exposición de datos entre inquilinos. Si el backend de inferencia lo admite, un backend de Vulkan puede ser una alternativa interesante, ya que podría evitar por completo exponer `nvidia-uvm` al contenedor.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Confinamiento LSM para los procesos de trabajo de inferencia

Se debe usar AppArmor/SELinux/seccomp como defensa en profundidad alrededor del proceso de inferencia:<sup>[[1]](#references)</sup>

- Permita únicamente las bibliotecas compartidas, las rutas de los modelos, el directorio de sockets y los nodos de dispositivos de GPU que sean realmente necesarios.
- Deniegue explícitamente capacidades de alto riesgo, como `sys_admin`, `sys_module`, `sys_rawio` y `sys_ptrace`.
- Mantenga el directorio del modelo como solo lectura y limite las rutas escribibles únicamente a los directorios de sockets y caché del entorno de ejecución.
- Supervise los registros de denegaciones, ya que proporcionan telemetría útil para la detección cuando el servidor del modelo o una carga útil posterior a la explotación intenta salir del comportamiento esperado.

Ejemplo de reglas de AppArmor para un proceso de trabajo con GPU:

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Synacktiv - Análisis en profundidad de la implementación de un servidor LLM local con privilegios bajos](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README del servidor llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlets de Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Especificación de la interfaz de dispositivos de contenedores (CDI) de CNCF](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)

{{#include ../banners/hacktricks-training.md}}
