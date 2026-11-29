# <span class="translation-source-anchor" id="descripción-general-de-las-protecciones-de-contenedores"></span><span class="translation-source-anchor" id="container-protections-overview"></span>Resumen de las protecciones de contenedores

{{#include ../../../../banners/hacktricks-training.md}}

La idea más importante del endurecimiento de contenedores es que no existe un único control llamado «seguridad de contenedores». Lo que se denomina aislamiento de contenedores es, en realidad, el resultado de varios mecanismos de seguridad y gestión de recursos de Linux que funcionan en conjunto. Si la documentación describe solo uno de ellos, los lectores tienden a sobreestimar su eficacia. Si la documentación los enumera todos sin explicar cómo interactúan, los lectores obtienen un catálogo de nombres, pero no un modelo real. Esta sección intenta evitar ambos errores.

En el centro del modelo están los **namespaces**, que aíslan lo que puede ver la carga de trabajo. Le proporcionan al proceso una vista privada o parcialmente privada de los montajes del sistema de archivos, los PID, las redes, los objetos IPC, los nombres de host, las asignaciones de usuarios y grupos, las rutas de cgroups y algunos relojes. Pero los namespaces, por sí solos, no determinan qué puede hacer un proceso. Ahí es donde entran las siguientes capas. <sup>[[1]](#references)</sup>

Los **cgroups** regulan el uso de recursos. No son principalmente un límite de aislamiento en el mismo sentido que los namespaces de montajes o PID, pero son cruciales desde el punto de vista operativo porque restringen la memoria, la CPU, los PID, la E/S y el acceso a dispositivos. También son relevantes para la seguridad, ya que técnicas históricas de escape abusaron de funciones de cgroup con permisos de escritura, especialmente en entornos con cgroup v1. <sup>[[2]](#references)</sup>

Las **capabilities** dividen el antiguo modelo de root con todos los privilegios en unidades de privilegio más pequeñas. Esto es fundamental para los contenedores porque muchas cargas de trabajo siguen ejecutándose como UID 0 dentro del contenedor. Por lo tanto, la pregunta no es simplemente «¿el proceso es root?», sino «¿qué capabilities conserva, dentro de qué namespaces y bajo qué restricciones de seccomp y MAC?». Por eso un proceso root en un contenedor puede estar relativamente limitado, mientras que un proceso root en otro contenedor puede ser, en la práctica, casi indistinguible de root en el host. <sup>[[3]](#references)</sup>

**seccomp** filtra las llamadas al sistema y reduce la superficie de ataque del kernel expuesta a la carga de trabajo. A menudo, este es el mecanismo que bloquea llamadas peligrosas como `unshare`, `mount`, `keyctl` y otras llamadas al sistema utilizadas en cadenas de escape cuando el perfil activo las deniega. Aunque un proceso tenga una capability que, de otro modo, permitiría una operación, seccomp puede bloquear igualmente la ruta de la llamada al sistema antes de que el kernel la procese por completo. <sup>[[4]](#references)</sup>

**AppArmor** y **SELinux** añaden un control de acceso obligatorio por encima de las comprobaciones habituales del sistema de archivos y de privilegios. Son especialmente importantes porque siguen siendo relevantes incluso cuando un contenedor tiene más capabilities de las que debería. Una carga de trabajo puede tener el privilegio teórico para intentar una acción, pero aun así se le puede impedir llevarla a cabo porque su etiqueta o perfil prohíbe el acceso a la ruta, el objeto o la operación correspondientes.

Por último, hay capas de endurecimiento adicionales que reciben menos atención, pero que suelen ser importantes en ataques reales: `no_new_privs`, rutas de procfs enmascaradas, rutas del sistema de solo lectura, sistemas de archivos raíz de solo lectura y valores predeterminados del runtime cuidadosamente configurados. Estos mecanismos suelen detener el «último paso» de un ataque, especialmente cuando un atacante intenta convertir la ejecución de código en una escalada de privilegios más amplia.

El resto de esta carpeta explica con más detalle cada uno de estos mecanismos, incluido lo que hace realmente la primitiva del kernel, cómo observarla localmente, cómo la utilizan los runtimes habituales y cómo los operadores la debilitan accidentalmente.

## <span class="translation-source-anchor" id="read-next"></span>Leer a continuación

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

Muchos escapes reales también dependen del contenido del host que se haya montado en la carga de trabajo, así que, después de leer sobre las protecciones principales, conviene continuar con:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [namespaces(7) - página del manual de Linux](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Control Group v2 - documentación del kernel de Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - página del manual de Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - documentación del kernel de Linux](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
