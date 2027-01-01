# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Metodología forense básica

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Elegir según el tipo de evidencia

Usa la sección **Informática forense digital** en la navegación del libro o elige un punto de partida según la evidencia que ya tengas. Las secciones siguientes también enlazan a artefactos específicos de cada plataforma y al análisis de malware.

| Evidencia o tarea | Empieza aquí |
| --- | --- |
| Dispositivo o imagen de disco que adquirir | [Adquisición y verificación de imágenes](image-acquisition-and-mount.md#acquisition) |
| Imagen que montar para examinar | [Montaje de imágenes y manejo de sistemas de archivos hostiles](image-acquisition-and-mount.md#mount) |
| Adquisición de memoria del sistema en vivo | [Puntos de entrada para la adquisición de memoria por plataforma](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Imagen de memoria | [Análisis de volcados de memoria y Volatility](memory-dump-analysis/README.md#volatility) |
| Volcado pequeño de errores | [Inspección de informes de fallos minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Captura de red | [Inspección de PCAP y extracción de información](pcap-inspection/README.md#extract-information) |
| Registros de Zeek | [Análisis de registros de conexión y DNS de Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Evidencia del sistema de archivos, las aplicaciones o el registro de Windows | [Catálogo de artefactos de Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Registros de eventos de Windows (EVTX) | [Ubicaciones de registros, visores y análisis de eventos](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Registros y historiales del sistema y de autenticación de Linux | [Archivos de registro y artefactos de historial de Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Diarios de systemd o registros de auditoría de Linux | [Conservación del journal, inspección sin conexión y filtrado](linux-log-analysis.md#systemd-journal-triage-journalctl); [atribución de auditd y búsquedas por clave](linux-log-analysis.md#audit-framework-triage-auditd) |
| Cambios en archivos o desviación de la línea base | [Supervisión de la integridad de archivos (FIM) y comparación con la línea base](file-integrity-monitoring.md#baseline) |
| Artefacto recuperado de una aplicación o un formato de archivo | [Inspección específica de software y tipos de archivo](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Creación y montaje de una imagen


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Análisis de malware

Esto **no es necesariamente el primer paso que hay que realizar una vez que se tiene la imagen**. Pero puedes usar estas técnicas de análisis de malware de forma independiente si tienes un archivo, una imagen del sistema de archivos, una imagen de memoria, un archivo pcap... así que es buena idea **tener presentes estas acciones**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Inspección de una imagen

si te dan una **imagen forense** de un dispositivo, puedes empezar a **analizar las particiones y el sistema de archivos** utilizados y a **recuperar** posibles **archivos interesantes** (incluso los eliminados). Aprende cómo hacerlo en:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Según los sistemas operativos utilizados e incluso la plataforma, se deben buscar distintos artefactos de interés:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Para obtener información sobre la adquisición de un dispositivo Android bloqueado y la creación de imágenes de memoria, consulta [análisis forense de Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Inspección profunda de tipos de archivos y software específicos

Si tienes un **archivo** muy **sospechoso**, entonces, **según el tipo de archivo y el software** que lo haya creado, pueden resultar útiles varios **trucos** .\
Lee la siguiente página para conocer algunos trucos interesantes:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Para una imagen, audio, documento u otro archivo recuperado que pueda ocultar datos, utiliza el [flujo de trabajo de triaje de esteganografía](../../stego/workflow/README.md#quick-triage-checklist) antes de realizar la extracción específica del formato.

Quiero hacer una mención especial a la página:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Inspección de volcados de memoria


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Inspección de archivos pcap


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Técnicas antiforenses**

Ten en cuenta el posible uso de técnicas antiforenses:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Supervisión de la integridad de archivos y líneas de base


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

{{#include ../../banners/hacktricks-training.md}}
