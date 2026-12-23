# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Análisis del registro de eventos de Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Ubicaciones y visores de registros

Según el proveedor, los eventos de Windows pueden contener:

- Qué ocurrió
- Una marca de tiempo `TimeCreated` que debe interpretarse teniendo en cuenta el esquema del evento y el contexto horario del host
- Usuarios implicados
- Hosts implicados (nombre de host, IP)
- Recursos a los que se accedió (archivos, carpetas, impresoras o servicios).<sup>[[6]](#references)</sup>

Antes de Windows Vista, los registros de eventos generalmente usaban el formato binario heredado en `C:\Windows\System32\config`; Vista y las versiones posteriores usan el formato del registro de eventos de Windows, normalmente en `C:\Windows\System32\winevt\Logs`, con archivos `.evtx` que contienen datos de eventos representados en XML.<sup>[[3]](#references)[[4]](#references)</sup>

El registro SYSTEM almacena la configuración de los canales en **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, incluida la ruta del archivo configurada y los ajustes de retención.<sup>[[4]](#references)</sup>

Se pueden ver con el Visor de eventos de Windows (**`eventvwr.msc`**) o con herramientas como [**Event Log Explorer**](https://eventlogxp.com) y [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Comprender el registro de eventos de seguridad de Windows

En Vista y versiones posteriores, el canal Security suele almacenarse en `C:\Windows\System32\winevt\Logs\Security.evtx`. El tamaño máximo y la política de retención son configurables; con el registro circular, los registros más antiguos pueden sobrescribirse cuando el archivo alcanza su límite. El canal puede registrar eventos de autenticación, cierre de sesión, privilegios, directivas de auditoría y acceso a objetos cuando está habilitada la auditoría pertinente.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Identificadores de evento clave para la autenticación de usuarios:

- **Event ID 4624**: inicio de sesión correcto de una cuenta.<sup>[[7]](#references)</sup>
- **Event ID 4625**: inicio de sesión fallido de una cuenta.<sup>[[8]](#references)</sup>
- **Event ID 4634**: se finalizó una sesión de inicio de sesión.<sup>[[9]](#references)</sup>
- **Event ID 4647**: un usuario inició el cierre de sesión.<sup>[[10]](#references)</sup>
- **Event ID 4672**: se asignaron privilegios especiales a un nuevo inicio de sesión; esto es habitual en las cuentas del sistema y de administrador, por lo que no constituye por sí solo una prueba de actividad maliciosa.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Tipos de inicio de sesión que suelen registrarse en 4624, 4625, 4634 y 4647:

- **Interactivo (2)**: inicio de sesión interactivo local.
- **Red (3)**: acceso a un recurso compartido.
- **Por lotes (4)**: inicio de sesión de un proceso por lotes.
- **Servicio (5)**: inicio de sesión de un servicio.
- **Desbloqueo (7)**: desbloqueo de una estación de trabajo.
- **Texto sin cifrar en red (8)**: inicio de sesión en la red que proporciona credenciales en texto sin cifrar al paquete de autenticación.
- **Nuevas credenciales (9)**: inicio de sesión que utiliza credenciales alternativas proporcionadas para conexiones salientes.
- **Interactivo remoto (10)**: inicio de sesión mediante Escritorio remoto o Terminal Services.
- **Interactivo en caché (11)**: inicio de sesión interactivo que utiliza credenciales de dominio almacenadas en caché.
- **Interactivo remoto en caché (12)**: inicio de sesión interactivo remoto almacenado en caché.
- **CachedUnlock (13)**: Un desbloqueo mediante credenciales almacenadas en caché.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Códigos de estado y subestado del evento 4625:

- **0xC0000064**: no existe tal usuario.
- **0xC000006A**: Nombre de usuario correcto, pero contraseña incorrecta.
- **0xC0000234**: Cuenta bloqueada.
- **0xC0000072**: Cuenta deshabilitada.
- **0xC000006F**: Inicio de sesión fuera del horario permitido.
- **0xC0000070**: Incumplimiento de las restricciones de la estación de trabajo.
- **0xC0000193**: Cuenta caducada.
- **0xC0000071**: Contraseña caducada.
- **0xC0000133**: La diferencia horaria entre el cliente y el servidor es demasiado grande.
- **0xC0000224**: La cuenta debe cambiar su contraseña.
- **0xC0000225**: `STATUS_NOT_FOUND`; el código por sí solo no identifica un error del sistema ni un ataque.
- **0xC000015B**: No se concede al usuario el tipo de inicio de sesión solicitado.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID de evento 4616:

- **Cambio de hora**: Se cambió la hora del sistema. Muchos eventos reflejan una corrección rutinaria del servicio de hora, así que correlacione el actor y la fuente de hora antes de considerarlo una manipulación.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Identificadores de evento 12, 13, 1074, 6005, 6006, 6008 y 6009:

- **Contexto de energía y servicios**: El evento 12 registra el inicio del sistema operativo, el 13 registra su apagado, el 1074 registra un apagado o reinicio planificado, el 6008 indica un apagado inesperado y el 6009 registra la versión de Windows durante el arranque. Los eventos 6005 y 6006 indican que el servicio de registro de eventos se inició y se detuvo, respectivamente; por sí solos no prueban el inicio ni el apagado del sistema operativo.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID de evento 1102:

- **Eliminación de registros**: El evento 1102 registra que se borró el registro de auditoría de seguridad; investigue quién realizó la acción y los eventos circundantes, en lugar de dar por sentada una intención basándose únicamente en este evento.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>EventIDs para el seguimiento de dispositivos USB:

- **20001 / 20003**: Eventos de instalación de dispositivos de `UserPnp` que pueden ayudar a establecer la actividad de primer uso o instalación.
- **10000 / 10100**: Eventos de `DriverFrameworks-UserMode` que pueden acompañar a la actividad del dispositivo.
- **Event ID 112**: Actividad de `DeviceSetupManager/Admin` que puede proporcionar marcas de tiempo relacionadas con la conexión.
- El proveedor, el canal y la semántica de los eventos varían según la versión de Windows; inspeccione el nombre del proveedor y la carga útil del evento antes de asignarle un significado.<sup>[[16]](#references)</sup>

Para ver ejemplos prácticos de los tipos de inicio de sesión y los materiales de credenciales asociados, consulte [la guía detallada de Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Los detalles del evento, incluidos el tipo de inicio de sesión, el estado, el subestado, la dirección de origen y los campos del proceso, aportan contexto para el evento ID 4625; un código de estado o un patrón de fallos repetidos es una pista para investigar, no una conclusión.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Recuperación de eventos de Windows

Como los registros de eventos suelen ser circulares, es posible que los registros sobrescritos por el registrador no se puedan recuperar. Antes de interactuar con un sistema activo, conserve una imagen forense o una copia de trabajo; use un analizador o recuperador validado, como **Bulk_extractor** , solo después de confirmar que la versión de la herramienta admite los datos `.evtx` de destino, y no desconecte un sistema en funcionamiento con el único propósito de intentar recuperar eventos.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identificación de ataques comunes mediante eventos de Windows

Para consultar una referencia práctica de ID de eventos, vea el enlace existente a [Red Team Recipe](https://redteamrecipe.com/event-codes/) y valide sus ejemplos con la documentación del proveedor anterior.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Ataques de fuerza bruta

Correlacione los fallos repetidos del evento ID 4625 con un inicio de sesión posterior correcto del evento 4624, el tipo de inicio de sesión, el estado, el origen y el contexto de la cuenta; la secuencia es un indicio que investigar, no una prueba de ataque.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Cambio de hora

El evento ID 4616 registra los cambios en la hora del sistema, lo que puede complicar el análisis de la cronología; compárelo con la evidencia del servicio de hora y del host.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Seguimiento de dispositivos USB

Los ID de eventos USB son específicos del proveedor; correlacione `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 y `DeviceSetupManager/Admin` 112 con [SetupAPI](README.md#setupapi) y los [artefactos del registro](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Eventos de alimentación del sistema

Use 12/13/1074/6008/6009 para obtener contexto sobre el inicio, el apagado, el reinicio y los cortes de energía inesperados del sistema operativo; 6005/6006 marcan el inicio y la detención del servicio Registro de eventos.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Eliminación de registros

El ID de evento de seguridad 1102 registra que se borró el registro de auditoría de seguridad y debe correlacionarse con la cuenta y el proceso responsables.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Artefactos de Windows relacionados

Para obtener evidencia del sistema de archivos, las aplicaciones y el registro, use el [catálogo de artefactos de Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Herramientas forenses de Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [Entradas del registro de instalación de dispositivos SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Formato de archivo del registro de eventos](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Clave del registro de Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Propiedad de evento TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Evento 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Evento 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Evento 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Evento 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Evento 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: valores NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Evento 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Solucionar reinicios inesperados mediante los registros de eventos del sistema](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Solucionar problemas de apagado en curso](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Análisis forense de dispositivos de almacenamiento USB en Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Tipos de inicio de sesión de Windows explicados](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Explorador del registro de eventos](https://eventlogxp.com)
- [19] [Evento 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
