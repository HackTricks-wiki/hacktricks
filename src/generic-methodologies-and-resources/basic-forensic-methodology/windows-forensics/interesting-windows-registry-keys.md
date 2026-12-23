# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Claves interesantes del Registro de Windows

{{#include ../../../banners/hacktricks-training.md}}

Las secciones del Registro de Windows son una de las formas más rápidas de pasar de _¿qué ocurrió?_ a _¿qué usuario, cuándo y desde dónde?_. Para el análisis en vivo, prefiere `CurrentControlSet`; para analizar una sección sin conexión, primero determina qué `ControlSet00x` estaba activo, en lugar de codificar directamente `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Información sobre la versión de Windows y el propietario

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: edición y compilación de Windows, hora de instalación, propietario registrado, nombre del producto y otros metadatos de la compilación.
- `SYSTEM\Select`: asigna `Current`, `Default` y `LastKnownGood` a los valores reales de `ControlSet00x` que utiliza el sistema.

### <span class="translation-source-anchor" id="computer-name"></span>Nombre del equipo

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: nombre de host actual.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Configuración de zona horaria

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: zona horaria configurada y valores relacionados con el horario de verano.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Seguimiento de la hora de acceso

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` indica si se actualizan las marcas de tiempo del último acceso de NTFS.
- Para habilitarlo, usa: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Detalles del apagado

- `SYSTEM\CurrentControlSet\Control\Windows`: hora del último apagado.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: los sistemas antiguos también pueden mostrar contadores de apagados.

### <span class="translation-source-anchor" id="network-configuration"></span>Configuración de red

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IP de las interfaces, concesiones DHCP, puerta de enlace y datos DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: nombre/SSID del perfil de red y horas de la primera y la última conexión.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` y `...\Unmanaged\{GUID}`: datos para correlacionar perfiles, como la dirección MAC de la puerta de enlace y el sufijo DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: carpetas compartidas locales publicadas por el host.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Historial de acceso remoto y recursos compartidos de red

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: lista MRU de conexiones RDP salientes (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: historial de conexiones RDP salientes por host. Las subclaves suelen almacenar `UsernameHint`, y la hora de `LastWrite` de la clave es un dato útil para orientar la investigación.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: unidades de red asignadas, recursos compartidos UNC y puntos de montaje de medios extraíbles asociados a un usuario específico.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programas que se inician automáticamente y persistencia programada

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` y `...\Tasks\{GUID}`: metadatos de tareas programadas. Si existe una tarea aquí, pero falta el valor `SD` en `Tree\<TaskName>`, sospecha una manipulación oculta de tareas al estilo Tarrask y correlaciónala con `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Búsquedas, rutas escritas y elementos usados recientemente

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: términos de búsqueda del Explorador de archivos.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: rutas del Explorador escritas manualmente.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: los últimos 26 comandos de `Win + R`. `MRUList` conserva su orden.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: documentos y carpetas abiertos recientemente.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: archivos recientes de Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Seguimiento de la actividad del usuario

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: historial de ejecución iniciada mediante la interfaz gráfica. Los nombres de los valores están codificados con ROT13, y los datos binarios incluyen contadores de ejecuciones y la hora de la última ejecución.<sup>[[1]](#references)</sup>
- Considera `UserAssist` como evidencia complementaria sólida, no como un veredicto por sí solo: principalmente registra aplicaciones o archivos `.lnk` iniciados mediante el Explorador y puede pasar por alto la ejecución desde la línea de comandos o de servicios. En Windows 10 y versiones posteriores, algunas entradas no necesariamente indican que el proceso se haya ejecutado por completo.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` y `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: rastros de ejecución de las versiones modernas de Windows 10/11, con atribución de SID y hora de la última ejecución. Son especialmente útiles para archivos binarios ejecutados localmente, pero las entradas antiguas pueden desaparecer rápidamente y los datos de ejecuciones desde recursos compartidos de red o medios extraíbles son menos fiables.
- Para consultar otros artefactos de ejecución, como Prefetch, Amcache, ShimCache y SRUM, visita la [guía general de análisis forense de Windows](./#programs-executed).

### Shellbags

- Los Shellbags se almacenan tanto en `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` como en `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Las entradas de `NTUSER.DAT` son especialmente útiles para la navegación por rutas UNC o de red, mientras que `UsrClass.dat` es donde Windows Vista y versiones posteriores suelen almacenar los Shellbags de carpetas locales o extraíbles.
- Pueden revelar la existencia y el recorrido por carpetas, así como las preferencias de vista de carpetas, incluso después de que estas se hayan eliminado. El acceso a archivos comprimidos mediante el Explorador o herramientas similares también puede dejar rastros de Shellbags.<sup>[[1]](#references)</sup>
- No todos los Shellbags demuestran que se haya accedido correctamente a una carpeta, así que corrobóralos con archivos LNK, listas de acceso rápido, marcas de tiempo o asignaciones de volúmenes.
- Usa **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** o **SBECmd** para analizarlos.

### <span class="translation-source-anchor" id="usb-information"></span>Información de USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: inventario principal de dispositivos de almacenamiento masivo USB (fabricante, producto, revisión y número de serie/instancia del dispositivo).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: inventario más amplio de dispositivos USB, incluidos los que no son de almacenamiento.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: en las versiones recientes de Windows 10/11, este es un lugar clave para encontrar marcas de tiempo del ciclo de vida de cada dispositivo, como la instalación, la primera instalación, la última conexión y la última desconexión.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: asigna volúmenes e identificadores de dispositivo a letras de unidad o GUID de volumen. Es posible que solo se conserve la última asignación de una letra de unidad determinada.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: punto de partida útil para buscar números de serie de volúmenes y metadatos de medios anteriores.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: historial de interacción con letras de unidad y recursos compartidos específico del usuario.<sup>[[2]](#references)</sup>
- Los teléfonos y tabletas modernos conectados mediante MTP/PTP pueden **no** aparecer en `USBSTOR`. Compruebe también `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` y `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Para vincular un dispositivo con un usuario, parta de los identificadores del dispositivo o del volumen y busque artefactos específicos del usuario, como shellbags, LNK, Jump Lists, `RecentDocs` y `MountPoints2`.<sup>[[2]](#references)</sup>

Para correlacionar con registros específicos del proveedor, consulte [Eventos de seguimiento de dispositivos USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Guía rápida de análisis forense del Registro de Windows 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Análisis forense de dispositivos USB en Windows 10 y 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
