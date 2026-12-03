# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Desencadenadores de servicios de Windows: enumeración y abuso

{{#include ../../banners/hacktricks-training.md}}

Los desencadenadores de servicios de Windows permiten que el Administrador de control de servicios (SCM) inicie o detenga un servicio cuando se produce una condición (p. ej., cuando hay una dirección IP disponible, se intenta establecer una conexión con una canalización con nombre o se publica un evento ETW). Aunque no tengas derechos SERVICE_START sobre un servicio de destino, es posible que puedas iniciarlo haciendo que se active su desencadenador.<sup>[[1]](#references)</sup>

Esta página se centra en la enumeración práctica para atacantes y en formas sencillas de activar desencadenadores comunes.

> Consejo: iniciar un servicio integrado con privilegios (p. ej., RemoteRegistry, WebClient/WebDAV o EFS) puede exponer nuevos escuchas RPC o de canalizaciones con nombre y abrir la puerta a otras cadenas de abuso.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Enumeración de desencadenadores de servicios

- sc.exe (equipo local)
  - Mostrar los desencadenadores de un servicio: `sc.exe qtriggerinfo <ServiceName>`
- Registro (local)
  - Los desencadenadores se encuentran en: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Volcado recursivo: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- API de Win32 (local)
  - Llama a QueryServiceConfig2 con SERVICE_CONFIG_TRIGGER_INFO (8) para recuperar SERVICE_TRIGGER_INFO.
    - Documentación: QueryServiceConfig2[W/A] y SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC sobre MS‑SCMR (remoto)
  - Se puede consultar el SCM de forma remota para obtener información sobre los desencadenadores mediante MS‑SCMR. Titanis, de TrustedSec, ofrece esta función: `Scm.exe qtriggers`.
  - Impacket define las estructuras en msrpc MS-SCMR; puedes implementar una consulta remota usando esas estructuras.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (enumeración masiva)
  - Muestra rápidamente todos los servicios que exponen una clave `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (mediante programación)
  - El módulo `NtObjectManager` de James Forshaw ofrece `Get-Win32ServiceTrigger` para analizar los metadatos de los desencadenadores sin extraer la salida de `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Tipos de desencadenadores de alto valor y cómo activarlos

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Desencadenadores de puntos de conexión de red

Estos inician un servicio cuando un cliente intenta comunicarse con un punto de conexión IPC. Son útiles para usuarios con pocos privilegios porque el SCM inicia automáticamente el servicio antes de que el cliente pueda conectarse.<sup>[[1]](#references)</sup>

- Activador de canalización con nombre
  - Comportamiento: un intento de conexión de un cliente a \\.\pipe\<PipeName> hace que el SCM inicie el servicio para que pueda empezar a escuchar.
  - Activación (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Nota interna: los activadores de canalización con nombre se basan en `npsvctrig.sys`, un minifiltro del sistema de archivos que vigila las aperturas dirigidas a los nombres de canalización registrados como activadores. Por eso, el intento de apertura puede iniciar el servicio incluso antes de que el propio servicio haya creado la canalización o esté escuchando en ella.<sup>[[5]](#references)</sup>
  - Véase también: Suplantación de clientes de canalización con nombre para abusos posteriores al inicio.

- Activador de extremo RPC (asignador de extremos)
  - Comportamiento: consultar el asignador de extremos (EPM, TCP/135) para obtener un UUID de interfaz asociado a un servicio hace que el SCM lo inicie para que pueda registrar su extremo.
  - Activación (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Activadores personalizados (ETW)

Un servicio puede registrar un activador asociado a un proveedor o evento de ETW. Si no se configuran filtros adicionales (palabra clave, nivel, binario o cadena), cualquier evento de ese proveedor iniciará el servicio.<sup>[[1]](#references)</sup>

- Ejemplo (WebClient/WebDAV): proveedor {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Enumerar el activador: `sc.exe qtriggerinfo webclient`
  - Verificar que el proveedor esté registrado: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - La emisión de eventos coincidentes suele requerir código que registre eventos en ese proveedor; si no hay filtros, basta con cualquier evento.
  - Estructura mínima en C para activar el proveedor (si no se configuran filtros ETW adicionales):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Activadores de directiva de grupo

Subtipos: equipo/usuario. En los equipos unidos a un dominio donde exista la directiva correspondiente, el activador se ejecuta durante el arranque. `gpupdate` por sí solo no lo activará si no hay cambios, pero:<sup>[[1]](#references)</sup>

- Activación: `gpupdate /force`
  - Si existe el tipo de directiva pertinente, esto hace que el activador se dispare e inicie el servicio de forma fiable.

### <span class="translation-source-anchor" id="ip-address-available"></span>Dirección IP disponible

Se dispara cuando se obtiene la primera IP (o se pierde la última). Suele activarse durante el arranque.<sup>[[1]](#references)</sup>

- Activación: alterna la conectividad para volver a activarlo; por ejemplo:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Llegada de una interfaz de dispositivo

Inicia un servicio cuando llega una interfaz de dispositivo coincidente. Si no se especifica ningún elemento de datos, cualquier dispositivo que coincida con el GUID del subtipo del activador lo disparará. Se evalúa durante el arranque y al conectar dispositivos en caliente.<sup>[[1]](#references)</sup>

- Activación: conectar/insertar un dispositivo (físico o virtual) que coincida con el identificador de clase/hardware especificado por el subtipo del desencadenador.

### <span class="translation-source-anchor" id="domain-join-state"></span>Estado de unión al dominio

A pesar de la confusa redacción de MSDN, esto evalúa el estado del dominio durante el arranque:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → iniciar el servicio si está unido al dominio
- DOMAIN_LEAVE_GUID → iniciar el servicio solo si NO está unido al dominio

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Cambio del estado del sistema: WNF (sin documentar)

Algunos servicios usan desencadenadores basados en WNF sin documentar (SERVICE_TRIGGER_TYPE 0x7). Para activarlos, se debe publicar el estado WNF correspondiente; los detalles dependen del nombre del estado. Información de contexto: funcionamiento interno de Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Desencadenadores de servicio agregados (sin documentar)

Se han observado en Windows 11 en algunos servicios (por ejemplo, CDPSvc). La configuración agregada se almacena en:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

El valor Trigger de un servicio es un GUID; la subclave con ese GUID define el evento agregado. Cualquiera de los eventos que lo componen inicia el servicio.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Evento de puerto del firewall (peculiaridades y riesgo de DoS)

Se ha observado que un desencadenador asociado a un puerto/protocolo específico se activa con cualquier cambio en las reglas del firewall (deshabilitar, eliminar o agregar), no solo con el puerto especificado. Peor aún, configurar un puerto sin un protocolo puede corromper el inicio de BFE en cada reinicio, lo que provoca fallos en muchos servicios y dificulta la administración del firewall. Úselo con extrema precaución.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Flujo de trabajo práctico

1) Enumere los desencadenadores de los servicios de interés (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Si existe un desencadenador de punto de conexión de red:
- Canalización con nombre → intentar abrir una conexión de cliente a \\.\pipe\<PipeName>
- Punto de conexión RPC → realizar una consulta al Endpoint Mapper para buscar el UUID de la interfaz

3) Si existe un desencadenador ETW:
- Compruebe el proveedor y los filtros con `sc.exe qtriggerinfo`; si no hay filtros, cualquier evento de ese proveedor iniciará el servicio

4) Para los desencadenadores de directiva de grupo/IP/dispositivo/dominio:
- Use mecanismos del entorno: `gpupdate /force`, active o desactive las NIC, conecte dispositivos en caliente, etc.

## <span class="translation-source-anchor" id="related"></span>Relacionado

- Después de iniciar un servicio privilegiado mediante un desencadenador de Named Pipe, es posible que puedas suplantarlo:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Resumen rápido de comandos

- Enumerar desencadenadores (local): `sc.exe qtriggerinfo <Service>`
- Vista del Registro: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- API de Win32: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC remoto (Titanis): `Scm.exe qtriggers`
- Comprobación del proveedor ETW (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Advertencias y notas para el operador

- Comprueba primero el tipo de inicio del servicio con `sc.exe qc <Service>`. Si es `DISABLED`, activar el desencadenador no basta; primero debes encontrar la forma de cambiar la configuración.
- Los servicios que se inician mediante desencadenadores pueden detenerse de nuevo cuando quedan inactivos. Si la acción posterior depende de un listener de corta duración (RPC/named pipe/WebDAV), activa el desencadenador y úsalo inmediatamente.
- `sc.exe qtriggerinfo` no reconoce por completo todos los tipos de desencadenador no documentados. En el caso de los desencadenadores agregados de las versiones más recientes de Windows, confirma el GUID subyacente y los eventos que los componen en `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Notas sobre detección y refuerzo de seguridad

- Establece una línea base y audita TriggerInfo en todos los servicios. Revisa también HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents para los desencadenadores agregados.
- Supervisa las consultas EPM sospechosas de UUID de servicios privilegiados y los intentos de conexión a named pipes que precedan al inicio de servicios.
- Restringe quién puede modificar los desencadenadores de servicios; considera sospechosos los errores inesperados de BFE posteriores a cambios en los desencadenadores.

## <span class="translation-source-anchor" id="references"></span>Referencias
- [1] [Hay más de una forma de activar un servicio de Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Función QueryServiceConfig2 (API de Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Protocolo remoto del Administrador de control de servicios – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (enumeración de desencadenadores de SCM)](https://github.com/trustedsec/Titanis)
- [5] [Análisis inverso de npsvctrig.sys: desencadenadores de servicio Named Pipe (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Inicio programático del servicio WebClient (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
