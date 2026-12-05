# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Particiones/Sistemas de archivos/Recuperación por carving

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>Particiones

Un disco puede contener varias **particiones**: rangos lógicos de bloques, no almacenamiento físicamente separado. Los inicios y las longitudes de las particiones se miden en **sectores lógicos**; no suponga que todas las imágenes usan sectores de 512 bytes, ya que también existen sectores lógicos de 4096 bytes.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR (registro de arranque maestro)

El MBR ocupa el primer sector lógico (LBA 0); sus cuatro entradas de partición de 16 bytes comienzan en el byte 446. El área anterior incluye código de arranque y puede incluir una firma de disco.<sup>[[4]](#references)</sup>\
Permite hasta **4 particiones** (como máximo, **solo 1** puede estar activa/**ser de arranque**). Sin embargo, si necesita más particiones, puede usar **particiones extendidas**. Los últimos **dos bytes** del MBR de 512 bytes son la firma de arranque **0x55 0xAA**. Solo se puede marcar una partición como activa.\
Con sectores lógicos de 512 bytes, los campos de sector de 32 bits del MBR limitan la capacidad de direccionamiento a unos **2 TiB** (2,2 TB).<sup>[[4]](#references)</sup>

![Particiones - MBR (registro de arranque maestro): el MBR permite un máximo de 2,2 TB](<../../../images/image (350).png>)

![Particiones - MBR (registro de arranque maestro): el MBR permite un máximo de 2,2 TB](<../../../images/image (304).png>)

En los **bytes del 440 al 443** del MBR se encuentra la **firma de disco de Windows** (si se usa Windows). La letra de unidad lógica del disco duro depende de la firma de disco de Windows. Cambiar esta firma podría impedir que Windows arranque (herramienta: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Particiones - MBR (registro de arranque maestro): en los bytes del 440 al 443 del MBR se encuentra la firma de disco de Windows (si se usa Windows). La letra de unidad lógica del disco duro...](<../../../images/image (310).png>)

**Formato**

| Desplazamiento      | Longitud     | Elemento                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Código de arranque           |
| 446 (0x1BE) | 16 (0x10)  | Primera partición     |
| 462 (0x1CE) | 16 (0x10)  | Segunda partición    |
| 478 (0x1DE) | 16 (0x10)  | Tercera partición     |
| 494 (0x1EE) | 16 (0x10)  | Cuarta partición    |
| 510 (0x1FE) | 2 (0x2)    | Firma 0x55 0xAA |

**Formato del registro de partición**

| Desplazamiento    | Longitud   | Elemento                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Indicador activo (0x80 = arrancable)                          |
| 1 (0x01)  | 1 (0x01) | Cabezal inicial                                             |
| 2 (0x02)  | 1 (0x01) | Sector de inicio (bits 0-5); bits superiores del cilindro (6- 7) |
| 3 (0x03)  | 1 (0x01) | 8 bits inferiores del cilindro de inicio                           |
| 4 (0x04)  | 1 (0x01) | Código de tipo de partición (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Cabezal final                                               |
| 6 (0x06)  | 1 (0x01) | Sector final (bits 0-5); bits superiores del cilindro (6- 7)   |
| 7 (0x07)  | 1 (0x01) | 8 bits inferiores del cilindro final                             |
| 8 (0x08)  | 4 (0x04) | Sectores anteriores a la partición (little endian)            |
| 12 (0x0C) | 4 (0x04) | Sectores en la partición                                   |

Para inspeccionar una partición en una imagen MBR de disco completo, primero obtén su LBA inicial y el tamaño del sector lógico. `mount` requiere un **desplazamiento en bytes**, no un LBA; el ejemplo siguiente solo es válido para una imagen con sectores de 512 bytes cuya partición comienza en el LBA 63. Para imágenes no confiables o sistemas de archivos con registro por diario, usa en su lugar el procedimiento aislado y de solo lectura de [Adquisición y montaje de imágenes](../image-acquisition-and-mount.md).<sup>[[5]](#references)[[11]](#references)</sup>

![Particiones - MBR (registro de arranque maestro): Para montar un MBR en Linux, primero necesitas obtener el desplazamiento inicial (puedes usar fdisk y el comando p)](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA (direccionamiento de bloques lógicos)**

El **direccionamiento de bloques lógicos** (**LBA**) es un esquema común que se usa para **especificar la ubicación de bloques** de datos almacenados en dispositivos de almacenamiento informático, generalmente sistemas de almacenamiento secundario, como los discos duros. LBA es un esquema de direccionamiento lineal particularmente sencillo: **los bloques se ubican mediante un índice entero**; el primer bloque es el LBA 0, el segundo el LBA 1, y así sucesivamente.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (tabla de particiones GUID)

La tabla de particiones GUID (GPT) almacena un GUID único para cada partición y utiliza metadatos primarios y de respaldo. Su diseño difiere del MBR en los siguientes aspectos:<sup>[[4]](#references)</sup>

- **Ubicación y tamaño**: El LBA 0 contiene un **MBR protector**. El encabezado GPT primario está en el LBA 1; a continuación se encuentra la matriz de entradas de partición, y la matriz y el encabezado de respaldo están al final del disco. GPT utiliza campos LBA de 64 bits, mientras que las entradas de partición MBR utilizan campos LBA de 32 bits.
- **Límites de particiones**: Una matriz de entradas común de 16 KiB contiene **128 entradas de 128 bytes**, pero la cantidad de entradas se registra en el encabezado y no está fijada por GPT. El tamaño direccionable también depende del tamaño del sector lógico (aproximadamente **9,4 ZB** con sectores de 512 bytes).<sup>[[4]](#references)</sup>
- **Nombres de particiones**: Permite asignar nombres a las particiones con hasta 36 caracteres Unicode.

**Resiliencia y recuperación de datos**:

- **Redundancia**: A diferencia del MBR, GPT no confina los datos de particionamiento y arranque a un único lugar. Replica estos datos en el disco, lo que mejora la integridad y la resiliencia de los datos.
- **Comprobación de redundancia cíclica (CRC)**: Tanto el encabezado como la matriz de entradas de partición tienen un CRC32. Un CRC detecta inconsistencias; no supervisa continuamente el disco ni lo repara por sí mismo. Si la copia primaria no es válida, valida la copia de respaldo en el último LBA antes de intentar cualquier recuperación en una copia de trabajo.<sup>[[4]](#references)</sup>

**MBR protector (LBA 0)**:

- GPT mantiene la compatibilidad con versiones anteriores mediante un MBR protector. Esta función se encuentra en el espacio del MBR heredado, pero está diseñada para evitar que las utilidades antiguas basadas en MBR sobrescriban por error los discos GPT, protegiendo así la integridad de los datos en discos con formato GPT.

![Diseño de disco GPT con un MBR protector, la tabla de particiones primaria y la tabla de respaldo al final del disco](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**MBR híbrido (LBA 0 + GPT)**

[De Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

En los sistemas operativos que admiten el **arranque basado en GPT mediante** servicios de BIOS en lugar de EFI, el primer sector también puede seguir utilizándose para almacenar la primera etapa del código del **cargador de arranque** , pero **modificado** para reconocer las **particiones** **GPT**. El cargador de arranque del MBR no debe presuponer que el tamaño del sector es de 512 bytes.

**Encabezado de la tabla de particiones (LBA 1)**

[De Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

El encabezado de la tabla de particiones define los bloques utilizables del disco. También define el número y el tamaño de las entradas de partición que componen la tabla de particiones (desplazamientos 80 y 84 en la tabla).

| Desplazamiento    | Longitud   | Contenido                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 bytes  | Firma ("EFI PART", 45h 46h 49h 20h 50h 41h 52h 54h o 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)en máquinas little-endian) |
| 8 (0x08)  | 4 bytes  | Revisión 1.0 (00h 00h 01h 00h) para UEFI 2.8                                                                                                                                  |
| 12 (0x0C) | 4 bytes  | Tamaño del encabezado en little-endian (en bytes, normalmente 5Ch 00h 00h 00h o 92 bytes)                                                                                                 |
| 16 (0x10) | 4 bytes  | [CRC32](https://en.wikipedia.org/wiki/CRC32) del encabezado (desde el desplazamiento +0 hasta el tamaño del encabezado) en little-endian, con este campo puesto a cero durante el cálculo                             |
| 20 (0x14) | 4 bytes  | Reservado; debe ser cero                                                                                                                                                       |
| 24 (0x18) | 8 bytes  | LBA actual (ubicación de esta copia del encabezado)                                                                                                                                   |
| 32 (0x20) | 8 bytes  | LBA de respaldo (ubicación de la otra copia del encabezado)                                                                                                                               |
| 40 (0x28) | 8 bytes  | Primer LBA utilizable para las particiones (último LBA de la tabla de particiones primaria + 1)                                                                                                       |
| 48 (0x30) | 8 bytes  | Último LBA utilizable (primer LBA de la tabla de particiones secundaria − 1)                                                                                                                    |
| 56 (0x38) | 16 bytes | GUID del disco en endianidad mixta                                                                                                                                                    |
| 72 (0x48) | 8 bytes  | LBA inicial de una matriz de entradas de partición (siempre 2 en la copia primaria)                                                                                                     |
| 80 (0x50) | 4 bytes  | Número de entradas de partición en la matriz                                                                                                                                         |
| 84 (0x54) | 4 bytes  | Tamaño de una sola entrada de partición (normalmente 80h o 128)                                                                                                                        |
| 88 (0x58) | 4 bytes  | CRC32 de la matriz de entradas de partición en endianidad little endian                                                                                                                            |
| 92 (0x5C) | \*       | Reservado; debe contener ceros en el resto del bloque (420 bytes para un tamaño de sector de 512 bytes, aunque puede ser más con tamaños de sector mayores)                                      |

**Entradas de partición (LBA 2–33)**

| Formato de entrada de partición GUID |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Desplazamiento                      | Longitud   | Contenido                                                                                                      |
| 0 (0x00)                    | 16 bytes | [GUID del tipo de partición](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (orden mixto de bytes) |
| 16 (0x10)                   | 16 bytes | GUID único de partición (orden mixto de bytes)                                                                          |
| 32 (0x20)                   | 8 bytes  | Primer LBA ([little endian](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8 bytes  | Último LBA (inclusive, normalmente impar)                                                                             |
| 48 (0x30)                   | 8 bytes  | Indicadores de atributos (p. ej., el bit 60 indica solo lectura)                                                               |
| 56 (0x38)                   | 72 bytes | Nombre de la partición (36 unidades de código [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE)                               |

**Tipos de particiones**

![MBR (registro de arranque maestro) - GPT (tabla de particiones GUID): 56 (0x38) | 72 bytes | Nombre de partición (36 unidades de código UTF-16LE)](<../../../images/image (83).png>)

Más tipos de particiones en [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>Inspección

Después de montar la imagen forense con [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/), puedes inspeccionar el primer sector con la herramienta de Windows [**Active Disk Editor**](https://www.disk-editor.org/index.html). En la siguiente imagen se detectó e interpretó un **MBR** en el **sector 0** :

![GPT (tabla de particiones GUID) - Inspección: Después de montar la imagen forense con ArsenalImageMounter, puedes inspeccionar el primer sector con la herramienta de Windows Active Disk Editor. En la...](<../../../images/image (354).png>)

Para GPT, busca la firma _EFI PART_ en el encabezado principal, en **LBA 1**; LBA 0 sigue conteniendo el MBR protector.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Búsqueda de datos fuera de las particiones enumeradas

Una entrada de partición eliminada o un espacio deliberadamente sin usar pueden dejar un sistema de archivos fuera del mapa de particiones actual. En una **copia de trabajo sin procesar verificada**, enumera los rangos no asignados y luego prueba un LBA de inicio candidato como sistema de archivos. `mmls` y `fsstat` usan **desplazamientos de sector**; proporciona a ambos el tamaño real del sector lógico. No confundas los sectores de metadatos GPT con un volumen oculto.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

Si `fsstat` no puede identificar un sistema de archivos al inicio del espacio, usa TestDisk **Analizar → Búsqueda rápida** y, si es necesario, **Búsqueda más profunda** . Pulsa `P` en una opción candidata para inspeccionar los archivos; no selecciones **Write** en la evidencia. En imágenes GPT, `sgdisk --verify disk.img` comprueba los CRC y la concordancia entre la tabla principal y la de respaldo, pero un encabezado de respaldo puede quedar obsoleto tras volver a particionar, así que corrobora los límites candidatos con las estructuras del sistema de archivos antes de la recuperación.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Sistemas de archivos

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Lista de sistemas de archivos de Windows

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

El sistema de archivos **FAT (tabla de asignación de archivos)** está diseñado en torno a su componente principal, la tabla de asignación de archivos, situada al comienzo del volumen. Un volumen suele tener **dos copias de la FAT**, aunque el BPB permite una. FAT12/16 ubica el directorio raíz en una región fija; FAT32 almacena su directorio raíz en el área de datos, en el clúster indicado por `BPB_RootClus`.<sup>[[7]](#references)</sup>

La unidad de asignación es un **clúster**: `BPB_BytsPerSec × BPB_SecPerClus`, que no necesariamente tiene 512 bytes. El tipo de FAT se determina por el número de clústeres de datos, no por una cadena de versión en el sector de arranque. Los límites de cantidad de clústeres son:<sup>[[7]](#references)</sup>

- **FAT12**: menos de 4.085 clústeres de datos.
- **FAT16**: de 4.085 a 65.524 clústeres de datos.
- **FAT32**: al menos 65.525 clústeres de datos; solo se usan 28 bits de cada entrada FAT de 32 bits para el número de clúster.

El campo de tamaño de archivo de 32 bits limita los archivos normales a **2³²−1 bytes** (poco menos de 4 GiB).<sup>[[7]](#references)</sup>

Entre los componentes clave del directorio raíz, particularmente en FAT12 y FAT16, se incluyen:

- **Nombre de archivo/carpeta** (hasta 8 caracteres)
- **Atributos**
- **Fechas de creación, modificación y último acceso**
- **Dirección de la tabla FAT** (indica el clúster inicial del archivo)
- **Tamaño del archivo**

### EXT

**Ext2** es el sistema de archivos más común para las particiones **sin registro por diario** (**particiones que no cambian mucho**), como la partición de arranque. **Ext3/4** usan **registro por diario** y suelen utilizarse para las **demás particiones**.

## <span class="translation-source-anchor" id="metadata"></span>**Metadatos**

Algunos archivos contienen metadatos. Esta información describe el contenido del archivo y, en ocasiones, puede resultar interesante para un analista, ya que, según el tipo de archivo, puede incluir información como:

- Título
- Versión de MS Office utilizada
- Autor
- Fechas de creación y última modificación
- Modelo de la cámara
- Coordenadas GPS
- Información de imagen

Puedes usar herramientas como [**exiftool**](https://exiftool.org) y [**Metadiver**](https://www.easymetadata.com/metadiver-2/) para obtener los metadatos de un archivo.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Recuperación de archivos eliminados**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Archivos eliminados registrados

Como se vio antes, hay varios lugares donde el archivo sigue guardado después de haber sido «eliminado». Esto se debe a que, por lo general, eliminar un archivo de un sistema de archivos solo lo marca como eliminado, pero no toca los datos. Entonces, es posible inspeccionar los registros de los archivos (como la MFT) y encontrar los archivos eliminados.<sup>[[2]](#references)</sup>

Además, el sistema operativo suele guardar mucha información sobre los cambios en el sistema de archivos y las copias de seguridad, por lo que es posible intentar usarlos para recuperar el archivo o tanta información como sea posible.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Tallado de archivos**

El **tallado de archivos** es una técnica que intenta **encontrar archivos en el conjunto de datos**. Hay 3 formas principales en las que funcionan herramientas de este tipo: **basándose en los encabezados y pies de archivo**, en las **estructuras** de los tipos de archivo y en el **contenido** en sí.

El tallado simple basado en encabezados y pies supone que los bloques son contiguos y puede devolver solo un fragmento si un archivo está dividido. Esto no es una limitación absoluta: PhotoRec tiene una opción **Paranoid → bruteforce** que exige mucho a la CPU para algunos JPEG fragmentados, mientras que la reensambladura de fragmentos con reconocimiento del formato puede recuperar otros tipos compatibles. Consulta [herramientas de tallado y recuperación de archivos](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving) para ver un flujo de trabajo actual de reensambladura de fragmentos.<sup>[[8]](#references)</sup>

Hay varias herramientas que puedes usar para el tallado de archivos, indicando los tipos de archivo que quieres buscar.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Tallado de **flujos de datos**

El tallado de flujos de datos es similar al tallado de archivos, pero **en lugar de buscar archivos completos, busca fragmentos de información interesantes** .\
Por ejemplo, en lugar de buscar un archivo completo que contenga URL registradas, esta técnica buscará URL.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Eliminación segura

Obviamente, hay formas de **eliminar «de forma segura» archivos y parte de los registros relacionados con ellos**. Por ejemplo, es posible **sobrescribir el contenido** de un archivo con datos basura varias veces y luego **eliminar** los **registros** del archivo en **$MFT** y **$LOGFILE** , y **eliminar las instantáneas de volumen**.<sup>[[3]](#references)</sup>\
Quizá notes que, incluso después de realizar esa acción, puede haber **otros lugares donde siga registrado que el archivo existió**, y es cierto: encontrarlos forma parte del trabajo de los profesionales de informática forense.



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Tabla de particiones GUID - Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [Cómo buscar evidencias de archivos eliminados en las entradas de directorio $I30 de NTFS](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Servicio de instantáneas de volumen (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [Especificación UEFI: esquema de disco GPT](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [Manual de mmls de The Sleuth Kit](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [Manual de fsstat de The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Especificación FAT de Microsoft](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [Opciones de recuperación de PhotoRec](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [Recuperación de particiones eliminadas con TestDisk](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [Manual de sgdisk](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [Manual de mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
