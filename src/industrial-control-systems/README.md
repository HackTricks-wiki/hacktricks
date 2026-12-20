# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Hackeo de sistemas de control industrial

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Acerca de esta sección

Esta sección presenta los componentes, las arquitecturas, los protocolos y los métodos de evaluación de seguridad de los sistemas de control industrial (ICS). Los ICS forman parte del ámbito más amplio de la tecnología operativa (OT): sistemas y dispositivos programables que supervisan procesos físicos o provocan cambios en ellos. Entre los ejemplos habituales se incluyen los sistemas de control de supervisión y adquisición de datos (SCADA), los sistemas de control distribuido (DCS) y los controladores lógicos programables (PLC).<sup>[[1]](#references)</sup>

El trabajo de seguridad en estos entornos debe tener en cuenta requisitos distintos de los de la TI convencional, como la seguridad de los procesos, la fiabilidad, la disponibilidad, el funcionamiento determinista y los ciclos de vida de los equipos. Un control de seguridad técnicamente válido puede seguir siendo inadecuado si interrumpe el proceso físico, por lo que las pruebas y la corrección deben coordinarse con el propietario del sistema y el personal de operaciones.<sup>[[1]](#references)</sup>

Un compromiso o una interrupción accidental pueden detener la producción, dañar equipos, liberar materiales peligrosos, perjudicar el medio ambiente o causar lesiones y pérdidas de vidas. Este posible impacto físico explica por qué, antes de realizar pruebas activas, es necesario comprender el proceso controlado y sus límites de funcionamiento seguro.<sup>[[1]](#references)</sup>

Muchas instalaciones de OT conservan sistemas operativos, aplicaciones y protocolos heredados porque los equipos tienen una larga vida útil y los cambios requieren pruebas operativas y de seguridad. Algunos protocolos se diseñaron sin autenticación ni cifrado modernos, y la aplicación de parches puede verse limitada por el soporte del proveedor o los periodos de mantenimiento; cuando no sea viable actualizar directamente, compénselo con segmentación, control de acceso y supervisión.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Prioridades de evaluación

Empiece por comprender el proceso controlado, los límites del sistema, la topología de red, los activos, los flujos de datos, las relaciones de confianza y las conexiones externas. Dispositivos similares pueden cumplir funciones distintas en diferentes instalaciones, así que no dé por sentado que la arquitectura o el modelo de impacto de una instalación se aplica a otra.<sup>[[1]](#references)</sup>

Siempre que sea posible, dé prioridad al descubrimiento pasivo y a la documentación de ingeniería existente. Todo análisis activo o explotación debe ajustarse a un plan de pruebas aprobado que defina las restricciones de seguridad, los periodos de mantenimiento, los procedimientos de recuperación y las condiciones para detenerse. Los hallazgos deben evaluarse tanto por su impacto en la ciberseguridad como por sus posibles efectos en el proceso físico.<sup>[[1]](#references)</sup>

El mismo conocimiento de la arquitectura sirve de base para actividades defensivas como el inventario de activos, la segmentación de redes, la supervisión, la respuesta a incidentes y la gestión de vulnerabilidades basada en el riesgo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Abuso de controladores de refrigeración supervisados

Un gestor del sistema de refrigeración coordina los controladores de los compresores y de las vitrinas, pero no las enfría directamente. Por tanto, el acceso a su interfaz de gestión puede dar control sobre muchos dispositivos subordinados mediante la distribución normal de configuraciones. Esto es distinto de cambiar un termostato o accionar directamente un compresor.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Inicio de sesión con código de mantenimiento derivado de la fecha

En los gestores de sistema Danfoss afectados, un inicio de sesión XML alternativo acepta un código derivado de la fecha del controlador en lugar de la contraseña de una cuenta.<sup>[[2]](#references)[[3]](#references)</sup> En los SM800 y SC255, Synacktiv rastreó los atributos `eds_only` y `quantum_only` a través de `xml_load_file` y `check_authorize` hasta `check_code_of_day`. Su aviso también muestra que `read_date_time` en `xml.cgi` revela la fecha del controlador sin autenticación.<sup>[[2]](#references)</sup> Claroty encontró una ruta `getauth` correspondiente en el AK-SM 800A, pero ocultó sus atributos de activación; no debe suponerse que los nombres de atributos de los modelos más antiguos funcionen en esa plataforma.<sup>[[3]](#references)</sup>

Synacktiv documenta la consulta de fecha sin autenticación de la siguiente manera:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

El código no tiene ningún secreto específico del dispositivo: recuperar el algoritmo a partir del [firmware](../hardware-physical-access/firmware-analysis/) puede permitir obtener una credencial válida para la fecha en dispositivos con la misma implementación afectada <sup>[[2]](#references)[[3]](#references)</sup> Confirme primero el modelo y el firmware. Una respuesta con la fecha, por sí sola, no demuestra que el inicio de sesión alternativo esté disponible ni que se haya obtenido una sesión.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configuración masiva y uso indebido de los calentadores de desescarche

Tras obtener acceso administrativo, identifique los controladores de vitrinas asignados al gestor del sistema y determine si su función de distribución de configuración puede actualizarlos en conjunto. Un cambio del punto de consigna de una vitrina normalmente solo la calienta hasta alcanzar la temperatura ambiente. Para calentarla por encima de la temperatura ambiente, el control pertinente es el calentador eléctrico de desescarche del evaporador del controlador de la vitrina: el desescarche detiene la refrigeración y activa ese calentador hasta que un sensor o un temporizador finaliza el ciclo. En su lugar, se puede mantener activo el calentador cambiando el método de desescarche, la programación, la temperatura de finalización y el límite de tiempo. El gestor puede distribuir esos cambios a muchas vitrinas y suprimir las alarmas asociadas, convirtiendo el compromiso de un solo sistema de supervisión en un cambio de proceso que afecta a toda la tienda.<sup>[[4]](#references)</sup>

Esto representa un peligro para el proceso físico, no una prueba de concepto segura en un sistema en funcionamiento. Cuando existen, los limitadores térmicos pueden restringir el funcionamiento del calentador, pero el servicio continuo aún puede sobrecalentar una conexión eléctrica débil preexistente. Valide la configuración y el impacto únicamente en un laboratorio autorizado o de acuerdo con el plan de seguridad de procesos del operador.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Puntos de entrada de los protocolos

Los capítulos de pruebas específicas de cada protocolo se encuentran en Servicios de red; elija el protocolo observado en el objetivo en lugar de tratar este resumen de evaluación de OT como sustituto de las comprobaciones de sus servicios:

- [El descubrimiento y la suplantación de servicios de DDS/RTPS](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) abarcan los límites de confianza de participantes, temas y puertas de enlace de servicios en robótica y otros sistemas en tiempo real.
- [Modbus (variantes TCP y serie)](../network-services-pentesting/pentesting-modbus.md) abarca los códigos de función y el acceso a registros.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) abarca el servicio MMS y el tráfico GOOSE/SV relacionado.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) abarca la enumeración de servicios y los puntos de control.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) abarca los códigos de función y la semántica de control.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) abarca la identidad del dispositivo y la enumeración CIP.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) abarca DCP, RT y CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) abarca el servicio industrial de intercambio de datos.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) abarca redes de control de automatización de edificios.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [NIST SP 800-82 Rev. 3 - Guía de seguridad de la tecnología operativa (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Omisión de la autenticación en System-Managers SM800 y SC255 de Danfoss](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - Congelar el controlador, descongelar la comida](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - No hace falta ser un Estado nación para calentar un refrigerador](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
