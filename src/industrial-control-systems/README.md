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

Para ver un ejemplo específico de control supervisor de vitrinas frigoríficas, consulta [inicio de sesión con código de mantenimiento derivado de la fecha y abuso de la configuración masiva y los calentadores de descongelación](supervisory-refrigeration-controller-abuse.md).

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

{{#include ../banners/hacktricks-training.md}}
