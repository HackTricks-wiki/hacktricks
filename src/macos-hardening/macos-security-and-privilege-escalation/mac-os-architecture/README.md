# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>Kernel y extensiones del sistema de macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>Kernel XNU

El **núcleo de macOS es XNU**, siglas de «X is Not Unix». Es un kernel híbrido que combina Mach, componentes de BSD y el framework de controladores I/O Kit, escrito en C++. Apple publica el árbol de código fuente de XNU, incluidos los subsistemas `osfmk`, `bsd` e `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Desde la perspectiva de un investigador de seguridad o un desarrollador de Unix, **macOS** puede parecer bastante **similar** a un sistema **FreeBSD** con una interfaz gráfica elegante y numerosas aplicaciones propias. La mayoría de las aplicaciones desarrolladas para BSD se compilan y ejecutan en macOS sin modificaciones, ya que macOS incluye las herramientas de línea de comandos habituales de Unix. Sin embargo, como el kernel XNU incorpora Mach, hay diferencias importantes entre macOS y un sistema tradicional de tipo Unix. Estas diferencias pueden plantear problemas o aportar ventajas particulares.

Las versiones de código abierto de XNU están disponibles en el repositorio oficial de Apple. <sup>[[1]](#references)</sup>

### Mach

Mach es un **microkernel** diseñado para ser **compatible con UNIX**. Uno de sus principios de diseño fundamentales era **minimizar** la cantidad de **código** que se ejecuta en el espacio del **kernel** y permitir que funciones habituales del kernel, como el sistema de archivos, las redes y la E/S, **se ejecutaran como tareas en el espacio de usuario**.

En XNU, Mach es **responsable de muchas de las operaciones críticas de bajo nivel** que normalmente gestiona un kernel, como la planificación del procesador, la multitarea y la gestión de la memoria virtual.

### BSD

El **kernel** XNU también **incorpora** una cantidad considerable de código derivado del proyecto **FreeBSD**. Este código **se ejecuta como parte del kernel junto con Mach**, en el mismo espacio de direcciones. Sin embargo, el código de FreeBSD incluido en XNU puede diferir considerablemente del original, ya que fue necesario adaptarlo para que funcionara con Mach. FreeBSD aporta varias funciones del kernel:

- Gestión de procesos
- Gestión de señales
- Mecanismos básicos de seguridad, incluida la gestión de usuarios y grupos
- Infraestructura de llamadas al sistema
- Pila TCP/IP y sockets
- Cortafuegos y filtrado de paquetes

La interacción entre BSD y Mach puede resultar difícil de entender porque ambos se basan en modelos distintos. Por ejemplo, BSD utiliza los procesos como unidad fundamental de ejecución, mientras que Mach opera con hilos. XNU concilia esta diferencia **asociando cada proceso de BSD con una tarea de Mach** que contiene exactamente un hilo de Mach. Cuando se invoca la llamada al sistema fork() de BSD, el código de BSD dentro del kernel utiliza funciones de Mach para crear una tarea y una estructura de hilo.

Además, **Mach y BSD mantienen modelos de seguridad diferentes**. El de Mach se basa en los derechos sobre puertos, mientras que el de BSD incluye las credenciales y la propiedad de los procesos. Las discrepancias en el límite entre estos modelos han dado lugar a oportunidades de escalada local de privilegios. El espacio de usuario interactúa con estas capas mediante traps de Mach y llamadas al sistema de BSD. Estos elementos conforman la arquitectura híbrida del kernel de macOS.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### I/O Kit - Drivers

I/O Kit es el framework de código abierto y orientado a objetos que XNU utiliza para los controladores de dispositivos. Tradicionalmente, las extensiones del kernel lo usaban para cargar dinámicamente código modular en el kernel. Las versiones modernas de macOS trasladan cada vez más controladores compatibles a extensiones DriverKit en el espacio de usuario. I/O Kit también expone interfaces de cliente de usuario que permiten a los procesos comunicarse con los controladores. La página dedicada a I/O Kit describe su registro, su modelo de correspondencia, sus clientes de usuario y su superficie de ataque.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span><span class="translation-source-anchor" id="coprocesadores-en-la-arquitectura-de-macos"></span>Coprocesadores y hardware de seguridad dedicado

Los Mac con Apple silicon o con chip T2 incluyen un **Secure Enclave** con su propia ROM de arranque y un motor AES. Este componente respalda la generación y el almacenamiento seguros de claves, el procesamiento biométrico y la jerarquía de claves que utilizan las funciones de protección de datos. Las plataformas de Apple también utilizan otros coprocesadores para descargar de los núcleos principales de la CPU las tareas sensibles a la latencia y aislar funciones críticas para la seguridad. Sus responsabilidades e interfaces varían según el modelo y la versión del sistema operativo. Los detalles de bajo nivel del firmware y de los buzones de comunicación dependen de la implementación y deben confirmarse en el dispositivo concreto. <sup>[[2]](#references)</sup>

En una revisión de seguridad, hay que tener en cuenta que la superficie de ataque de macOS va más allá de los procesos de usuario habituales y del kernel XNU. Los controladores, los analizadores de firmware, las interfaces de memoria compartida y los clientes de usuario de I/O Kit o DriverKit pueden mediar el acceso al hardware dedicado. Verifica el componente, la generación del hardware y el límite de confianza antes de sacar conclusiones sobre el impacto de una explotación.

La siguiente lista reúne aspectos de bajo nivel que conviene revisar, teniendo en cuenta que su aplicación varía entre modelos de Mac. Apple documenta el Secure Enclave y su límite de seguridad de hardware. Asahi Linux y `m1n1` ofrecen referencias de ingeniería inversa sobre dispositivos Apple silicon y la comunicación con sus coprocesadores. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Componente | Arquitectura y aspectos de la superficie de ataque que conviene verificar en el dispositivo | Posible impacto de un compromiso |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Procesador ARM dedicado con microkernel, ROM de arranque y cadena de arranque seguro propios. Suele describirse como un procesador que opera en un entorno seguro separado. El uso exacto de los niveles de excepción depende del SoC. Revisa las actualizaciones del firmware del SEP, los controladores que se comunican con sus buzones en macOS y los intermediarios en el espacio de usuario, como `seputil` y `securityd`. | Exposición de material criptográfico de larga duración, elusión de las políticas biométricas o debilitamiento de las protecciones de FileVault y Apple Pay. |
| **System Management Controller (SMC)** | Firmware propietario en un controlador que se encuentra fuera del modelo habitual de niveles de excepción ARM del procesador de aplicaciones. macOS accede a sus servicios mediante controladores de plataforma y de I/O Kit. Revisa la entrada de alimentación por USB-C, la gestión de los ventiladores y la batería, las interfaces de los sensores y los mecanismos de actualización del firmware. | Anulación de límites térmicos, manipulación de la alimentación, datos de sensores falsos, denegación de servicio o persistencia en el firmware o la NVRAM. |
| **Chips de seguridad T1/T2** | SoC independientes de Apple que ejecutan bridgeOS, con entornos de ejecución ARM y procesos de arranque seguro propios. Se comunican con macOS por canales de dispositivo que suelen describirse como similares a PCIe o USB y están mediados por controladores de I/O Kit. Revisa las rutas de DFU y restauración, la IPC relacionada con `tccd`, los canales multimedia que atraviesan el puente y los servicios de entrada. | Debilitamiento del arranque seguro, exposición de claves del SSD, abuso de los controles de acceso a la cámara o el micrófono, o emulación de entrada HID. |
| **Display Coprocessor (DCP)** | Los análisis de ingeniería inversa describen un firmware de pantalla que se ejecuta en un entorno aislado, con búferes de descriptores compartidos, interfaces de servicio DCP y protección de la IOMMU DART. Localiza las interfaces relacionadas con `DCPAVService` y los analizadores de imágenes de firmware. Confirma el SoC antes de atribuirle un nivel de excepción concreto. | Inyección de fotogramas arbitrarios, exposición del búfer de pantalla o denegación de servicio en el procesamiento de imagen. |
| **Apple Neural Engine (ANE)** | Clúster dedicado al aprendizaje automático que se distingue de un núcleo ARM de propósito general. macOS accede a él mediante Core ML, servicios de compilación como `ANECompilerService`, modelos `.ane` compilados, interfaces de I/O Kit y cargadores de firmware. | Exposición de modelos o datos de audio y vídeo procesados, manipulación de inferencias o escalada a través de un fallo en un analizador o controlador. |
| **GPU AGX** | El firmware se ejecuta en núcleos de GPU personalizados y cuenta con su propio planificador. Las aplicaciones en EL0 envían comandos Metal y búferes compartidos mediante interfaces que el kernel valida, entre ellas componentes de controladores y firmware AGX como `com.apple.AGXFirmware`. | Exposición de memoria accesible mediante DMA, escape del sandbox a través de un controlador de GPU o compromiso persistente del firmware. |
| **Apple Video Encoder y motores multimedia** | Las descripciones de ingeniería inversa sitúan el firmware multimedia en un entorno aislado similar a EL1. Los flujos de bits de los códecs, los conjuntos de parámetros, los búferes bajo control del usuario, VideoToolbox y familias de controladores como `AppleAVE2` son puntos de análisis relevantes. | Exposición de fotogramas sin comprimir, elusión de DRM o ejecución de código con acceso a motores DMA. |
| **Image Signal Processor (ISP)** | El firmware seguro de procesamiento de la cámara está asociado al clúster del motor multimedia, mientras que los controladores de cámara de macOS se ejecutan en el procesador de aplicaciones. Entre los elementos que conviene revisar se encuentran las HAL de cámara, los descriptores de fotogramas sin procesar, las colas de configuración del ISP, las interfaces de I/O Kit y las actualizaciones del firmware. | Captura silenciosa de imágenes sin procesar, elusión de los indicadores de privacidad, imágenes falsas o compromiso del controlador o el firmware. |
| **Unidades matriciales AMX** | Estas unidades de tipo coprocesador se exponen a través de instrucciones específicas de la arquitectura que pueden utilizar el código de usuario y el del kernel que se generen. Revisa la virtualización del estado AMX por parte del kernel, los cambios de contexto, `thread_set_state` y la generación de código en el espacio de usuario. | Filtración de registros matriciales entre procesos, identificación de cargas de trabajo o escalada a través de corrupción en la gestión del estado del kernel. |

Estos coprocesadores forman parte de la cadena de confianza de la plataforma. Apple documenta procesos independientes de arranque seguro para el chip T2 y el Secure Enclave, la autorización de actualizaciones de software firmadas por Apple y la protección de la integridad del firmware de los coprocesadores. Algunos componentes estudiados mediante ingeniería inversa pueden usar además protocolos autenticados en los buzones o controladores. Comprueba cualquier intercambio de desafío y respuesta en el hardware y el firmware concretos, ya que su implementación puede variar. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC - Comunicación entre procesos

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>Kernel Extensions de macOS

macOS **restringe mucho la carga de extensiones del kernel** (.kext) debido a los privilegios elevados con los que se ejecutaría el código. Con la configuración predeterminada, es prácticamente imposible sin eludir esas restricciones.

En la siguiente página también se explica cómo recuperar las extensiones `.kext` que macOS carga dentro de su **caché del kernel**:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>System Extensions de macOS

macOS ofrece extensiones del sistema y DriverKit para que muchos componentes de seguridad, red y controladores se ejecuten en el espacio de usuario en vez de hacerlo en el kernel. Apple recomienda estos mecanismos siempre que cubran la funcionalidad necesaria. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span><span class="translation-source-anchor" id="rapid-security-response-rsr"></span>Cryptexes y RSR (Rapid Security Response)

Un **cryptex** (extensión con sellado criptográfico) es una imagen de disco sellada que permite a Apple distribuir y montar determinados componentes del sistema operativo por separado del volumen sellado del sistema. Las Rapid Security Responses utilizaban este mecanismo para distribuir correcciones importantes entre actualizaciones completas en las versiones compatibles. La disposición exacta del cryptex, su integración con el arranque y la disponibilidad de las respuestas dependen de la versión. Verifícalas en el sistema correspondiente antes de asumir que coincide con una implementación histórica. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Estos son algunos detalles de implementación documentados en los sistemas operativos de Apple compatibles con RSR:

- Los frameworks, las bibliotecas compartidas y las aplicaciones que podían recibir una Rapid Security Response se trasladaron a imágenes de disco optimizadas y selladas criptográficamente en el volumen Preboot.
- Una RSR puede aplicar un parche a la imagen que respalda el cryptex sin volver a sellar todo el volumen del sistema.
- El contenido del cryptex se inicializa después del kernel. Los sellos del sistema de archivos, las mediciones y las cachés de confianza se representan en un ticket Image4 independiente.
- En tiempo de ejecución, el contenido validado del cryptex se monta o se incorpora al espacio de nombres del sistema operativo para que las aplicaciones encuentren las versiones que incluye. Las descripciones técnicas del arranque también documentan la validación del manifiesto y del hash raíz antes de que todos los servicios del sistema estén disponibles.
- Durante la instalación de una RSR, el dispositivo solicita al servicio de firma de Apple un manifiesto Image4 de Cryptex1 vinculado al dispositivo. El ticket de arranque existente del procesador de aplicaciones se conserva.
- En macOS, algunos componentes actualizados, como los de Safari, pueden activarse tras volver a abrir la aplicación, sin reiniciar por completo el equipo.
- Apple puede retirar una respuesta problemática. Un usuario también puede quitar una RSR y volver a aplicarla más adelante en un sistema compatible.
- Las descripciones técnicas de las primeras versiones de RSR llaman **antipatch** al componente de reversión, que restaura el contenido del cryptex a la versión base del sistema operativo.
- Las descargas de RSR suelen ser más pequeñas que las actualizaciones completas del sistema operativo. Históricamente, sus requisitos de instalación eran menos restrictivos, por ejemplo, en cuanto a la carga mínima de la batería. Estos requisitos pueden cambiar.


## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Seguridad de las plataformas Apple - Descripción general de la seguridad del hardware](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - Extensiones del sistema](https://developer.apple.com/documentation/systemextensions)
- [4] [Soporte de Apple - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Documentación de la plataforma Apple silicon](https://asahilinux.org/docs/)
- [8] [Asahi Linux - Herramientas de experimentación con `m1n1` para Apple silicon](https://github.com/AsahiLinux/m1n1)
- [9] [Seguridad de las plataformas Apple - Rapid Security Responses en los sistemas operativos de Apple](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Seguridad de las plataformas Apple - Actualizaciones de software seguras](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Seguridad de las plataformas Apple - Integridad del sistema operativo](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
