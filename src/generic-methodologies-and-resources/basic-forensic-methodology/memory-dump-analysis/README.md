# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Análisis de volcados de memoria

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Elige según la evidencia o la tarea

Elige una vía de análisis para las pruebas que ya tienes o sigue los enlaces de adquisición específicos de cada plataforma. Los requisitos previos y las limitaciones de recopilación se indican en cada flujo de trabajo.

| Evidencia o tarea | Empieza aquí |
| --- | --- |
| Imagen de memoria del sistema adquirida | [Descripción general de Volatility](#volatility) y [símbolos y perfiles del sistema operativo](volatility-cheatsheet.md#os-profiles) |
| Volcado pequeño de errores | [Inspección de informes de fallos minidump](#mini-dump-crash-report) |
| Adquirir memoria de un sistema Linux en ejecución | [Adquisición con LiME, encabezados del kernel correspondientes y formatos de salida](../linux-forensics.md#memory-dump) |
| Adquirir memoria física de Android | [Adquisición con LiME y requisitos previos del dispositivo y del kernel](../android-forensics.md#memory) |
| Adquirir memoria física de un Mac Intel antiguo compatible | [Flujo de trabajo de osxpmem y limitaciones de las versiones modernas de macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Capturar el volcado de un proceso de macOS | [Volcado de procesos con LLDB y requisitos previos para adjuntarse al proceso](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Capturar o inspeccionar una instantánea del heap o de la memoria virtual de macOS | [Captura de `.memgraph`, inspección sin conexión y triaje diferencial](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility es un framework de código abierto para analizar volcados de memoria**. Esta herramienta de Python analiza volcados de fuentes externas o de máquinas virtuales VMware e identifica datos como procesos y contraseñas basándose en el perfil del sistema operativo del volcado. Se puede ampliar con complementos, lo que la hace muy versátil para las investigaciones forenses.<sup>[[1]](#references)[[2]](#references)</sup>

[**Consulta aquí una hoja de referencia rápida**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Informe de fallo de minivolcado

Cuando el volcado es pequeño (solo unos KB, quizá unos pocos MB), puede ser un informe de fallo de minivolcado en lugar de un volcado completo de memoria.<sup>[[3]](#references)</sup>

![Volatility - Informe de fallo de minivolcado: un archivo de volcado pequeño identificado como un informe de fallo Mini DuMP](<../../../images/image (532).png>)

Si tienes Visual Studio instalado, puedes abrir este archivo para ver información básica, como el nombre del proceso, la arquitectura, los detalles de la excepción y los módulos cargados:<sup>[[4]](#references)</sup>

![Volatility - Informe de fallo de minivolcado: si tienes Visual Studio instalado, puedes abrir este archivo y obtener información básica, como el nombre del proceso, la arquitectura, los detalles de la excepción y...](<../../../images/image (263).png>)

También puedes inspeccionar la excepción y ver el desensamblado del módulo.<sup>[[4]](#references)</sup>

![Panel de acciones de minivolcado de Visual Studio, con opciones para depurar de forma nativa y establecer rutas de símbolos](<../../../images/image (142).png>)

![Desensamblado en Visual Studio de instrucciones de la excepción del minivolcado](<../../../images/image (610).png>)

En cualquier caso, Visual Studio no es la mejor herramienta para realizar un análisis exhaustivo del volcado.

Deberías **abrirlo** con **IDA** o **Radare** para inspeccionarlo en **profundidad**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Evidencias PCAP relacionadas

Empieza a **buscar** **malware** en el PCAP. Usa las **herramientas** mencionadas en [**Análisis de malware**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Framework Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Uso de Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Archivos de minivolcado](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Usar archivos de volcado en el depurador de Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
