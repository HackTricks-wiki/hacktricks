# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Refuerzo de la inferencia de LLM autoalojados

{{#include ../banners/hacktricks-training.md}}

Ejecutar un servidor LLM local para datos confidenciales crea una superficie de ataque distinta a la de las API alojadas en la nube: los endpoints de inferencia y depuración pueden filtrar prompts, la pila de servicio suele exponer un proxy inverso y los nodos de dispositivos GPU dan acceso a amplias superficies de `ioctl()`. Si está evaluando o desplegando un servicio de inferencia local, revise al menos los siguientes puntos.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Filtración de prompts a través de endpoints de depuración y monitorización

Trata la API de inferencia como un **servicio sensible multiusuario**. Las rutas de depuración o supervisión pueden exponer el contenido de las instrucciones, el estado de los espacios, los metadatos del modelo o información de las colas internas.<sup>[[1]](#references)</sup>

En la versión actual de `llama.cpp`, `GET /slots` está habilitado de forma predeterminada, pero normalmente devuelve métricas de procesamiento y ajustes de muestreo, no instrucciones completas.<sup>[[2]](#references)[[5]](#references)</sup> Si se establece `LLAMA_SERVER_SLOTS_DEBUG` en un valor distinto de cero, las respuestas de los espacios vuelven a exponer las instrucciones y el texto generado.<sup>[[6]](#references)</sup> En implementaciones compartidas, déjalo sin establecer o en cero; que la respuesta de `/slots` sea accesible no demuestra por sí solo que se hayan expuesto instrucciones.<sup>[[6]](#references)[[1]](#references)</sup>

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

Si el demonio de inferencia permite escuchar en un socket UNIX, es preferible usarlo en lugar de TCP y ejecutar el contenedor en un **espacio de nombres de red aislado y sin conectividad de red**.<sup>[[9]](#references)</sup>

El ejemplo de CUDA requiere una especificación CDI de NVIDIA generada y permisos de dispositivos del host para el usuario asignado al contenedor. Selecciona explícitamente una GPU en lugar de delegar todas las GPU.<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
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
- Usa `NVreg_DeviceFileUID/GID/Mode` y las ACL de usuarios asignados para `/dev/nvidia[0-9]*` y `/dev/nvidiactl`, pero aplica los permisos por separado en `/dev/nvidia-uvm` y `/dev/nvidia-uvm-tools`, porque la ruta de creación de `nvidia-modprobe` no lee esos parámetros del módulo.<sup>[[8]](#references)[[1]](#references)</sup>
- Incluya en la lista negra los módulos innecesarios, como `nvidia_drm`, `nvidia_modeset` y `nvidia_peermem`, en los hosts de inferencia sin interfaz gráfica.
- Precargue solo los módulos necesarios durante el arranque, en lugar de dejar que el entorno de ejecución los cargue oportunistamente con `modprobe` durante el inicio de la inferencia.

Ejemplo de `/etc/modprobe.d/nvidia-devices.conf` para los nodos principales de dispositivo NVIDIA:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

No des por sentado que los ajustes del módulo anteriores protegen los nodos UVM. Aplica por separado sus permisos de modo y las ACL de usuarios asignados mediante una regla o un servicio de creación de dispositivos; después, verifica los permisos efectivos tras recargar los controladores y reiniciar el sistema.<sup>[[8]](#references)[[1]](#references)</sup>

Un punto importante que revisar es **`/dev/nvidia-uvm`**. Aunque la carga de trabajo no use explícitamente `cudaMallocManaged()`, es posible que los entornos de ejecución recientes de CUDA sigan necesitando `nvidia-uvm`. Como este dispositivo es compartido y gestiona la memoria virtual de la GPU, considérelo una superficie de exposición de datos entre inquilinos. Si el backend de inferencia lo admite, un backend de Vulkan puede ser una alternativa interesante, ya que podría evitar por completo exponer `nvidia-uvm` al contenedor.<sup>[[1]](#references)</sup>

Para conocer los límites subyacentes de los espacios de nombres y del acceso a dispositivos, consulta [Seguridad de contenedores](../linux-hardening/containers-namespaces/container-security/).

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
- [5] [llama.cpp: habilitar de forma predeterminada la supervisión de slots con una respuesta solo de métricas](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp: serialización de slots y control del modo de depuración](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit: compatibilidad con CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe: inicialización de permisos de nodos de dispositivo y creación de UVM](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Ejecución de Podman: espacios de nombres de red y acceso a dispositivos](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
