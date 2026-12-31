# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG y SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG y escaneo de límites

JTAG (IEEE 1149.1) permite realizar pruebas de escaneo de límites mediante celdas situadas alrededor de los pines de E/S de un dispositivo. Muchos procesadores también ofrecen funciones de depuración específicas del fabricante a través del mismo puerto de acceso de prueba (TAP); el escaneo de límites y la depuración de la CPU son usos relacionados de JTAG, pero no son sinónimos.<sup>[[7]](#references)</sup>

El estándar JTAG define **comandos específicos para realizar escaneos de límites**, entre ellos:

- **BYPASS** selecciona un registro de bypass de un bit para poder acceder a otros dispositivos de una cadena de escaneo con una sobrecarga mínima.
- **SAMPLE/PRELOAD** captura los valores de los pines durante el funcionamiento normal y puede precargar el registro de escaneo de límites antes de otra instrucción.
- **EXTEST** establece y lee los estados de los pines.

También puede admitir otros comandos, como:

- **IDCODE** para identificar un dispositivo
- **INTEST** para probar internamente el dispositivo

Es posible que encuentres estas instrucciones al usar una herramienta como JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>El puerto de acceso de prueba

El **puerto de acceso de prueba (TAP)** proporciona acceso a la lógica de prueba JTAG de un componente. Se necesitan cuatro señales y `TRST` es opcional:<sup>[[7]](#references)</sup>

- Entrada de reloj de prueba (**TCK**) TCK es el **reloj** que determina con qué frecuencia el controlador TAP realiza una acción (es decir, pasa al siguiente estado de la máquina de estados).
- Entrada de selección del modo de prueba (**TMS**) TMS controla la **máquina de estados finitos**. En cada pulso del reloj, el controlador TAP JTAG del dispositivo comprueba el voltaje en el pin TMS. Si el voltaje está por debajo de un determinado umbral, la señal se considera baja y se interpreta como 0; si está por encima de ese umbral, se considera alta y se interpreta como 1.
- Entrada de datos de prueba (**TDI**) desplaza instrucciones en serie o datos de prueba al registro TAP seleccionado. IEEE 1149.1 define el comportamiento de las transferencias TAP, mientras que los fabricantes definen instrucciones opcionales y registros de depuración.
- Salida de datos de prueba (**TDO**) TDO es el pin que envía **datos fuera del chip**.
- Entrada de reinicio de prueba (**TRST**) TRST, que es opcional, reinicia la máquina de estados finitos y la lleva a **un estado conocido y válido**. Como alternativa, si TMS se mantiene en 1 durante cinco ciclos de reloj consecutivos, se produce un reinicio igual que con el pin TRST; por eso TRST es opcional.

A veces podrás encontrar esos pines marcados en la placa de circuito impreso. En otros casos, puede que tengas que **localizarlos**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Depuración Serial Wire (SWD)

SWD es la interfaz de depuración de dos pines y basada en paquetes de Arm.<sup>[[10]](#references)</sup>

La interfaz utiliza **SWDIO** bidireccional para los datos y **SWCLK** para el reloj. Muchos dispositivos implementan un **puerto de depuración Serial Wire/JTAG (SWJ-DP)** que permite elegir entre SWD y JTAG en pines compartidos.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Búsqueda segura de pines y configuración del hardware

- Identifica primero Vtref y GND con un multímetro. Muchos adaptadores necesitan Vtref para establecer la tensión de E/S.
- Adaptación de nivel: prefiere adaptadores bidireccionales diseñados para señales push-pull (las líneas JTAG no son de drenador abierto). Evita los adaptadores I2C de dirección automática para JTAG.
- Adaptadores útiles: placas FT2232H/FT232H (p. ej., Tigard), CMSIS-DAP, J-Link, ST-LINK (específico del fabricante), ESP-USB-JTAG (en ESP32-Sx). Conecta como mínimo TCK, TMS, TDI, TDO, GND y Vtref; opcionalmente, TRST y SRST.

Si el conector no está documentado, identifica GND comprobando la continuidad con un plano de tierra conocido **mientras el dispositivo de destino está apagado**. Después de cambiar al modo de tensión y encenderlo, no clasifiques como Vtref todos los pines que estén en nivel alto: las entradas digitales en nivel alto pueden parecer similares en un multímetro. Sigue las pistas de las líneas de alimentación candidatas hasta los condensadores de desacoplamiento cercanos y compara sus formas de onda durante el encendido y el apagado con un osciloscopio. Una subida o bajada más lenta, con forma de curva de condensador, es indicio de una línea de alimentación o referencia, pero verifica la tensión y el cableado antes de conectar una sonda con adaptación de nivel. En PiFex, se puede seleccionar una referencia externa de menor tensión para el dispositivo de destino mediante `VCCA_IN`, en lugar de usar el ajuste predeterminado de 3,3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Identificación de pines JTAG

Una opción rápida y diseñada específicamente para detectar puertos JTAG, aunque comparativamente cara, es el **JTAGulator**, que también puede identificar la distribución de pines UART.<sup>[[8]](#references)</sup>

Tiene **24 canales** que se pueden conectar a puntos de prueba de la placa. Enumera combinaciones candidatas de pines mediante exploraciones de **IDCODE** y **BYPASS** e informa de los canales correspondientes a las señales JTAG detectadas.

Una forma más económica, pero mucho más lenta, de identificar la distribución de pines JTAG es usar [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) en un microcontrolador compatible con Arduino.

Con **JTAGenum**, primero define los pines del microcontrolador de sondeo que se usarán para la enumeración. Consulta su distribución de pines y conecta esos pines a los puntos de prueba candidatos de la placa de destino.<sup>[[9]](#references)</sup>

Una **tercera forma** de identificar los pines JTAG es **inspeccionar la PCB** para buscar una huella conocida. Algunas placas tienen una huella **Tag-Connect** , aunque Tag-Connect es un sistema de conectores que puede transportar JTAG, SWD, UART u otra interfaz; por sí solo, no demuestra que los pines sean JTAG. Las hojas de datos de los componentes y las mediciones de continuidad permiten identificar las señales reales.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** es una herramienta que puedes cargar en un microcontrolador compatible con Arduino o, de manera experimental, en una Raspberry Pi para probar por fuerza bruta distribuciones de pines JTAG desconocidas y enumerar registros de instrucciones.<sup>[[3]](#references)</sup>

- Arduino: conecta los pines digitales D2–D11 a un máximo de 10 pads o puntos de prueba JTAG sospechosos y conecta GND del Arduino a GND del dispositivo de destino. Alimenta el dispositivo de destino por separado, a menos que sepas que la línea de alimentación es segura. Prefiere lógica de 3,3 V (p. ej., Arduino Due) o usa un adaptador de nivel/resistencias en serie al sondear dispositivos de destino de 1,8–3,3 V.
- Raspberry Pi: la versión para Pi ofrece menos GPIO utilizables (por lo que las exploraciones son más lentas); consulta el repositorio para ver el mapa de pines y las limitaciones actuales.

Una vez cargado el firmware, abre el monitor serie a 115200 baudios y envía `h` para obtener ayuda. Flujo habitual:

- `l` busca bucles de retorno para evitar falsos positivos
- `r` activa o desactiva las resistencias pull-up internas si es necesario
- `s` escanea TCK/TMS/TDI/TDO (y, a veces, TRST/SRST)
- `y` fuerza IR para descubrir códigos de operación no documentados
- `x` captura de los estados de los pines mediante boundary scan

![JTAG - JTAGenum: x captura de los estados de los pines mediante boundary scan](<../../images/image (939).png>)

![JTAG - JTAGenum: x captura de los estados de los pines mediante boundary scan](<../../images/image (578).png>)

![JTAG - JTAGenum: x captura de los estados de los pines mediante boundary scan](<../../images/image (774).png>)



Si se encuentra un TAP válido, verás líneas que empiezan por `FOUND!` e indican los pines detectados.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Consejos de seguridad para JTAGenum

- Conecta siempre las masas y nunca apliques a pines desconocidos una tensión superior a Vtref del objetivo. En caso de duda, añade resistencias en serie de 100–470 Ω a los pines candidatos.
- Si el dispositivo usa SWD/SWJ en lugar de JTAG de 4 hilos, es posible que JTAGenum no lo detecte; prueba herramientas SWD o un adaptador compatible con SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Detección de pines GPIO con go-jtagenum

En un objetivo encendido, con una masa común verificada y una tensión de E/S compatible, `go-jtagenum` puede enumerar señales JTAG candidatas a partir de los GPIO de Raspberry Pi. El JSON de `-pins` asigna etiquetas a **números GPIO**, no a las posiciones físicas del conector.<sup>[[5]](#references)</sup> En el ejemplo del SSD, el primer escaneo de IDCODE también informó de una cadena de valores cambiantes de una longitud inverosímil: que una línea TDO candidata cambie por sí sola no demuestra que haya un TAP válido. Vuelve a comprobar un resultado plausible con un escaneo BYPASS, que desplaza un patrón de bits conocido desde TDI, a través del registro bypass de un bit, hasta TDO.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

En esa placa, BYPASS confirmó `TCK=10`, `TMS=14`, `TDI=9` y `TDO=15`; los pines adicionales eran solo candidatos **posibles** a nTRST. Si un candidato devuelve solo ceros o un patrón incoherente, comprueba el contacto, la alimentación del objetivo y las resistencias pull-up, así como los retardos del reloj y del reinicio antes de asignarle una señal.<sup>[[4]](#references)[[5]](#references)</sup> La herramienta también acepta `-known-pins` con `test_bypass` para volver a probar una asignación recuperada.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Caracterizar un TAP no documentado con UrJTAG

Conocer la asignación de pines no permite identificar los códigos de operación del registro de instrucciones (IR) ni los anchos de los registros de datos (DR) necesarios para la depuración. Con una compilación de UrJTAG compatible con el cable GPIO de Raspberry Pi, configura la asignación recuperada y ejecuta `idcode`, `detect` y luego `discover`. El ejemplo del SSD devolvió un TAP, un IR de cuatro bits y distintos anchos de DR según el valor de IR. Una longitud de DR de `-1` o el mensaje «TDO atascado en 0» no constituye una definición de registro válida; revisa la temporización, el cableado y la instrucción seleccionada en lugar de asignarle un ancho.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Esto es reconocimiento del TAP, no identificación automática de la CPU: compara el IDCODE obtenido con la documentación del dispositivo y los objetivos compatibles con OpenOCD. La base de datos local de fabricantes de UrJTAG puede marcar como desconocido un ID que, por lo demás, sea válido.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Primer contacto con OpenOCD (escaneo e IDCODE)

OpenOCD es el OSS de facto para JTAG/SWD. Con un adaptador compatible, puedes explorar la cadena y leer los IDCODE:<sup>[[1]](#references)</sup>

- Ejemplo genérico con un J-Link:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- USB-JTAG integrado del ESP32-S3 (no se necesita una sonda externa):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Notas

- Si obtienes un IDCODE de «todo unos o ceros», comprueba el cableado, la alimentación, Vtref y que los fusibles o bytes de opción no hayan bloqueado el puerto.
- Consulta `irscan`/`drscan` de bajo nivel de OpenOCD para interactuar manualmente con el TAP al poner en marcha cadenas desconocidas.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Añadir a OpenOCD un objetivo sin documentar

Una vez que conozcas el ID del TAP y la longitud del IR, revisa los scripts `cpu/`, `target/` y `board/` de OpenOCD para encontrar una **arquitectura de CPU compatible**, y crea configuraciones separadas para el adaptador y el objetivo.<sup>[[4]](#references)[[6]](#references)</sup> La asignación de GPIO de la Pi y el objetivo ARCv2 que aparecen a continuación son el ejemplo probado con el SSD, no una configuración JTAG universal. La elección del objetivo ARC y los ajustes de depuración fueron suposiciones que funcionaron con este dispositivo; en otra placa, sustitúyelos por el ID, la longitud del IR, la arquitectura y los números GPIO medidos del objetivo.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

Ejecuta `openocd -f raspberrypi-io.cfg -f target.cfg` y confirma que el examen del TAP se realiza correctamente antes de leer la memoria. El ejemplo abrió Telnet en el puerto `4444` y un servidor GDB en `3333`; que se reconozca un IDCODE no demuestra por sí solo que se pueda examinar o depurar el objetivo de CPU seleccionado.<sup>[[4]](#references)</sup> Los GPIO de Raspberry Pi no tienen por qué ser los pines marcados como JTAG en una placa de expansión cuando el adaptador permite reasignar `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Detener la CPU y volcar la memoria o la flash

Una vez reconocido el TAP y elegido un script de objetivo, puedes detener el núcleo y volcar regiones de memoria o la flash interna. Ejemplos (ajusta el objetivo, las direcciones base y los tamaños):<sup>[[1]](#references)</sup>

- Objetivo genérico tras la inicialización:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- SoC RISC-V (preferiblemente SBA cuando esté disponible):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3: programar o leer mediante el asistente de OpenOCD:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Consejos para volcar memoria

- Usa `mdw/mdh/mdb` para comprobar que la memoria parece correcta antes de hacer volcados largos.
- En cadenas con varios dispositivos, configura BYPASS en los que no sean el objetivo o usa un archivo de placa que defina todos los TAP.

Para un mapa de memoria sin documentar, en la investigación del SSD se comprobó un volcado de 1 MiB en busca de cadenas reconocibles del controlador; luego, se usó GDB con capacidad para la arquitectura a través de OpenOCD para inspeccionar `$pc`, el desensamblado y los registros. Esas direcciones activas guiaron el volcado de una segunda región, que se contrastó con instrucciones coincidentes en una compilación de Ghidra compatible con ARC. Las cadenas por sí solas solo sirven como comprobación de plausibilidad, no demuestran que la imagen esté completa ni que se haya asignado correctamente.<sup>[[4]](#references)</sup> Consulta el [análisis de firmware](../firmware-analysis/) para conocer pasos más amplios de análisis estático.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Trucos de boundary scan (EXTEST/SAMPLE)

Aunque el acceso de depuración de la CPU esté bloqueado, es posible que boundary scan siga expuesto. Con UrJTAG/OpenOCD puedes:<sup>[[1]](#references)</sup>
- Usar SAMPLE para capturar el estado de los pines mientras el sistema está en funcionamiento (detectar actividad en el bus y confirmar la asignación de pines).
- Usar EXTEST para accionar los pines (por ejemplo, controlar mediante bit-banging las líneas de una memoria flash SPI externa a través del MCU y leerla sin conexión, si el cableado de la placa lo permite).

Flujo mínimo de UrJTAG con un adaptador FT2232x:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Necesitas el BSDL del dispositivo para conocer el orden de los bits del registro boundary. Ten en cuenta que algunos fabricantes bloquean las celdas boundary-scan durante la producción.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Dispositivos modernos y notas

- ESP32-S3/C3 incluyen un puente USB-JTAG nativo; OpenOCD puede comunicarse directamente por USB sin una sonda externa. Muy práctico para una evaluación preliminar y para obtener volcados.<sup>[[2]](#references)</sup>
- La depuración de RISC-V (v0.13+) es ampliamente compatible con OpenOCD; prefiere SBA para acceder a la memoria cuando no sea seguro detener el núcleo.
- Muchos MCU implementan autenticación de depuración y estados de ciclo de vida. Si JTAG parece no funcionar, aunque la alimentación sea correcta, es posible que el dispositivo esté configurado mediante fusibles en un estado cerrado o que requiera una sonda autenticada.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Defensas y medidas de refuerzo (qué esperar en dispositivos reales)

- Desactivar o bloquear JTAG/SWD permanentemente durante la producción (por ejemplo, STM32 RDP nivel 2, eFuses de ESP que desactivan PAD JTAG, APPROTECT/DPAP de NXP/Nordic).
- Exigir depuración autenticada (ARMv8.2-A ADIv6 Debug Authentication, desafío-respuesta gestionado por el OEM) y, a la vez, mantener el acceso de fabricación.
- Evitar pistas de prueba de fácil acceso; ocultar las vías de prueba, retirar o montar resistencias para aislar TAP y usar conectores con guía o plantillas con pines pogo.
- Bloqueo de depuración al encender: proteger el TAP tras una ROM temprana que haga cumplir el arranque seguro.

Para otras interfaces de placa y tareas de análisis de señales, consulta la [introducción al hacking de hardware](README.md).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Guía del usuario de OpenOCD: comandos JTAG y configuración](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Depuración JTAG de Espressif ESP32-S3 (USB-JTAG, uso de OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum: escáner de pinout JTAG basado en Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Hacking de JTAG con una Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — enumeración de JTAG mediante GPIO](https://github.com/gremwell/go-jtagenum)
- [6] [Guía del usuario de OpenOCD — configuración del adaptador de depuración](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Grupo de trabajo IEEE 1149.1 — JTAG y boundary scan](https://sagroups.ieee.org/1149/1/)
- [8] [Documentación de JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — enumeración de pines JTAG con Arduino](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — interfaces de depuración de pocos pines para sistemas multidispositivo](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — huellas para cables de depuración y programación](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
