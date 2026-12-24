# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Monitorización de la integridad de archivos

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Línea base

Una línea base consiste en tomar una instantánea de ciertas partes de un sistema para **compararla con un estado futuro y destacar los cambios**.

Por ejemplo, puedes calcular y almacenar el hash de cada archivo del sistema de archivos para averiguar qué archivos se modificaron.\
También puedes hacerlo con las cuentas de usuario creadas, los procesos en ejecución, los servicios en ejecución y cualquier otra cosa que no debería cambiar mucho o no debería cambiar en absoluto.

Una **línea base útil** suele almacenar más que un simple resumen: también vale la pena hacer un seguimiento de los permisos, el propietario, el grupo, las marcas de tiempo, el inodo, el destino del enlace simbólico, las ACL y los atributos extendidos seleccionados.<sup>[[4]](#references)</sup> Desde la perspectiva de la búsqueda de atacantes, esto ayuda a detectar **manipulaciones que solo afectan a los permisos**, **reemplazos atómicos de archivos** y **persistencia mediante archivos de servicio o unidades modificados** , incluso cuando el hash del contenido no es lo primero que cambia.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Monitorización de la integridad de archivos

La monitorización de la integridad de archivos (FIM) es una técnica de seguridad fundamental que protege los entornos de TI y los datos mediante el seguimiento de los cambios en los archivos. Suele combinar:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Comparación con la línea base:** almacenar metadatos y sumas de comprobación criptográficas (preferiblemente `SHA-256` o superior) para comparaciones futuras.
2. **Notificaciones en tiempo real:** suscribirse a los eventos de archivos nativos del sistema operativo para saber **qué archivo cambió, cuándo y, de ser posible, qué proceso o usuario lo modificó**.
3. **Nuevo análisis periódico:** recuperar la confianza después de reinicios, eventos perdidos, interrupciones de agentes o actividades anti forenses deliberadas.

Para la búsqueda de amenazas, la FIM suele ser más útil si se centra en **rutas de alto valor** , como:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- unidades de `systemd`, ubicaciones de cron, material SSH, módulos PAM y raíces web
- ubicaciones de persistencia de Windows, binarios de servicios, archivos de tareas programadas y carpetas de inicio
- capas escribibles de contenedores y secretos/configuración montados mediante bind

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Backends en tiempo real y puntos ciegos

### Linux

El backend de recopilación importa:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: fácil de usar y común, pero se pueden agotar los límites de vigilancia y algunos casos límite pasan desapercibidos.
- **`auditd` / marco de auditoría**: mejor cuando necesitas saber **quién modificó el archivo** (UID de inicio de sesión, ID del proceso y nombre del proceso).
- **`eBPF` / `kprobes`**: opciones más recientes que usan las pilas FIM modernas para enriquecer los eventos y reducir algunos de los problemas operativos de las implementaciones de `inotify` sin modificaciones.

Algunos aspectos prácticos que conviene tener en cuenta:<sup>[[1]](#references)[[5]](#references)</sup>

- Si un programa **reemplaza** un archivo con `write temp -> rename`, puede que deje de ser útil vigilar el archivo en sí. **Vigila el directorio principal**, no solo el archivo.
- Los recopiladores basados en `inotify` pueden pasar por alto eventos o degradarse ante **árboles de directorios enormes**, **actividad de enlaces duros** o después de que **se elimine un archivo vigilado**.
- Los conjuntos de vigilancia recursiva muy grandes pueden fallar silenciosamente si `fs.inotify.max_user_watches`, `max_user_instances` o `max_queued_events` tienen valores demasiado bajos.
- En la supervisión basada en `inotify`, los sistemas de archivos de red son un punto ciego porque no se notifican los cambios remotos.

Ejemplo de configuración de referencia y verificación con AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Ejemplo de configuración de FIM de `osquery` centrada en las rutas de persistencia de los atacantes:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Si necesita **atribución de procesos** en lugar de limitarse a cambios a nivel de ruta, prefiera la telemetría respaldada por auditoría, como `osquery` `process_file_events` o el modo `whodata` de Wazuh.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: la telemetría de llamadas al sistema no es FIM

En Linux moderno, vigilar `openat(2)`, `write(2)` u otros puntos de entrada de llamadas al sistema **no equivale a supervisar la operación del sistema de archivos resultante**. La prueba de concepto **Curing** de 2025 encolaba solicitudes de archivos y de red mediante `io_uring`, por lo que los productos o las políticas vinculados únicamente a las entradas de llamadas al sistema correspondientes por operación perdían telemetría de procesos. En las mismas pruebas, un componente FIM con alcance limitado a rutas siguió observando las modificaciones de archivos, lo que demuestra que se trata de un **punto ciego en la ubicación de los hooks**, no de una elusión de permisos ni de una forma de derrotar todos los backends de FIM.<sup>[[10]](#references)</sup>

Al validar un sensor, modifique el mismo archivo canario mediante varias rutas: `write` normal, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, reemplazo atómico e `io_uring`. Compruebe no solo que se detecte la discrepancia en el hash final, sino también si el evento conserva el proceso responsable, el contenedor/cgroup, la ruta visible en el espacio de nombres, el inode y el par de renombrado. La ausencia de un evento en tiempo real seguida de una discrepancia en el análisis periódico debe tratarse como **pérdida de telemetría**, no como un cambio rutinario sin explicación.<sup>[[10]](#references)[[11]](#references)</sup>

Para la supervisión basada en eBPF, prefiera puntos de aplicación comunes del kernel en lugar de una lista de sondeos en la entrada de llamadas al sistema. Por ejemplo, la política de acceso a archivos de Tetragon usa `security_file_permission` para cubrir la E/S habitual, `sendfile`, `copy_file_range`, AIO e `io_uring`; por separado, cubre las asignaciones de memoria con `security_mmap_file` y los cambios de tamaño con `security_path_truncate`. Esto también ilustra por qué un solo hook rara vez ofrece una cobertura completa.<sup>[[11]](#references)</sup>

### Windows

En Windows, el FIM es más sólido cuando se combinan **diarios de cambios** con **telemetría de procesos y archivos de alta señal**:<sup>[[6]](#references)[[7]](#references)</sup>

- El **diario USN de NTFS** proporciona un registro persistente de los cambios de archivos por volumen.
- El **evento 11 de Sysmon** es útil para detectar la creación y sobrescritura de archivos.
- El **evento 2 de Sysmon** ayuda a detectar la **manipulación de marcas de tiempo**.
- El **evento 15 de Sysmon** es útil para detectar **flujos de datos alternativos con nombre (ADS)** , como `Zone.Identifier` o flujos de carga útil ocultos.

Ejemplos rápidos de triaje de USN:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Para profundizar en ideas de antiforense relacionadas con la **manipulación de marcas de tiempo**, el **abuso de ADS** y la **manipulación de USN**, consulte [Técnicas antiforenses](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Contenedores

La FIM de contenedores suele pasar por alto la ruta de escritura real. Con Docker `overlay2`, el sistema de archivos del contenedor combina capas de imagen de solo lectura `lowerdir` con una **capa superior** escribible (`upperdir`/`diff`), y los archivos de imagen modificados se copian a esa capa superior.<sup>[[8]](#references)</sup> Por lo tanto:

- Supervisar únicamente las rutas desde **dentro** de un contenedor de corta duración puede hacer que se pasen por alto los cambios cuando se vuelve a crear el contenedor.
- A menudo resulta más útil supervisar la **ruta del host** que respalda la capa escribible o el volumen montado mediante enlace pertinente.
- La FIM en las capas de imagen es distinta de la FIM en el sistema de archivos del contenedor en ejecución.

Para comparar instantáneas durante una investigación, consulta [Análisis de modificaciones de contenedores e imágenes de Docker](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Notas de investigación orientadas a los atacantes

- Haz un seguimiento de las **definiciones de servicios** y los **programadores de tareas** con el mismo cuidado que los binarios. Los atacantes suelen conseguir persistencia modificando un archivo de unidad, una entrada de cron o un XML de tarea, en lugar de parchear `/bin/sshd`.
- Un hash del contenido por sí solo no basta. Muchas intrusiones se manifiestan primero como **desviaciones de propietario/modo/xattr/ACL**.
- Si sospechas que se trata de una intrusión avanzada, haz ambas cosas: usa la **FIM en tiempo real** para detectar actividad reciente y realiza una **comparación con una línea base en frío** desde un medio de confianza.
- Si el atacante tiene acceso de root o ejecución en el kernel, considera que el agente de FIM y su base de datos no son de confianza. Siempre que sea posible, almacena los registros y las líneas base de forma remota o en medios de solo lectura.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Herramientas

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh FIM / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Módulo de integridad de archivos de Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Supervisión de la integridad de archivos con osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Tracing Linux: un caso de uso de supervisión de la integridad de archivos (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Supervisión de la integridad de archivos de Wazuh (Syscheck y modo whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Manual de AIDE, versión 0.16.2](https://aide.github.io/doc/)
- [5] [Página del manual de Linux inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Controlador de almacenamiento OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Configuración avanzada de FIM de Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [El rootkit io_uring elude las herramientas de seguridad de Linux (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Acceso a nombres de archivo: cobertura de rutas síncronas, asíncronas, mapeadas y de truncamiento (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
