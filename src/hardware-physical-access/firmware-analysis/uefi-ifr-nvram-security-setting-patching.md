# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>Parcheo de IFR UEFI y ajustes de seguridad de NVRAM

{{#include ../../banners/hacktricks-training.md}}

Una contraseña de configuración protege la interfaz de usuario del firmware, pero no necesariamente autentica los bytes de configuración almacenados en la memoria flash SPI. Con acceso físico de escritura, un evaluador puede relacionar un ajuste oculto o bloqueado de UEFI, desde su **representación interna de formularios (IFR) de la infraestructura de interfaz humana (HII)** hasta la variable NVRAM correspondiente, modificar ese valor sin conexión y volver a flashearlo. En un sistema Dell afectado, esto cambió el estado de IOMMU previo al arranque mientras la configuración gráfica seguía mostrando la protección DMA como habilitada.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Las escrituras en el firmware pueden dejar el equipo inutilizable de forma permanente. Trabaje con un dispositivo de prueba autorizado y recuperable; conserve la imagen original y obtenga al menos tres lecturas independientes cuyos hashes criptográficos coincidan antes de modificar nada.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Adquirir la imagen del firmware

Lea solo la región de BIOS si el descriptor flash de Intel permite el acceso desde el host, o utilice un programador externo con el voltaje adecuado y una pinza para circuito integrado. Normalmente, se necesita un programador externo para restaurar una máquina que ya no arranca.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

No dé por sentado que una cápsula de actualización del fabricante equivale al contenido del chip: puede omitir NVRAM, contener encapsulación o estar cifrada. [UEFITool](https://github.com/LongSoft/UEFITool) puede analizar una imagen UEFI sin procesar y desglosarla en volúmenes de firmware, archivos y secciones.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>Relacionar una pregunta IFR con NVRAM

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS) convierte los paquetes de formularios HII en texto y muestra ajustes que la interfaz gráfica del fabricante oculta, cambia de nombre o suprime. Su salida puede identificar la pregunta, el almacén de variables, el desplazamiento en bytes, el ancho de almacenamiento, los valores válidos y la visibilidad condicional.<sup>[[8]](#references)</sup>

1. Abra el volcado en UEFITool, busque el archivo de firmware llamado `Setup`, expándalo hasta la sección de imagen PE32 y use **Extract body**.
2. Ejecute IFRExtractor-RS sobre el cuerpo EFI/PE32 extraído y, luego, busque en el texto generado controles como `DMA`, `IOMMU`, `VT-d`, `Secure Boot` o la etiqueta que muestra el fabricante.
3. Anote `VarStoreId`, `VarOffset`, `Size`, las opciones válidas y el ID de la pregunta. No deduzca el significado del valor basándose únicamente en `Flags`.
4. Busque la declaración `VarStore`/`VarStoreEfi` correspondiente y relacione el ID numérico del almacén con el **nombre y GUID** de su variable.
5. Busque ese GUID en UEFITool hasta llegar al objeto NVRAM correspondiente. Abra **Body hex view** y vaya a `VarOffset` con respecto al cuerpo de la variable, no a toda la imagen flash.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

Por ejemplo, en una imagen de Dell, la pregunta pertinente se describía como `Control Iommu Pre-boot Behavior`, con `VarStoreId: 0x1`, `VarOffset: 0x975` y un campo de 8 bits. El almacén `0x1` correspondía a la variable `Setup` y al GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9`; los volcados diferenciales confirmaron que `01` significaba habilitado y `00`, deshabilitado en ese firmware.<sup>[[3]](#references)</sup>

> [!WARNING]
> Los GUID, desplazamientos, diseños de estructuras, instancias de variables duplicadas y codificaciones de valores pueden cambiar entre modelos y versiones de firmware. Nunca reutilice el desplazamiento del ejemplo como un valor universal para Dell.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Validar con volcados diferenciales

Cuando la interfaz de configuración esté disponible en una unidad de prueba equivalente, cree un volcado con la opción habilitada y otro con la opción deshabilitada. Compare el cuerpo de la variable obtenido mediante IFR y confirme que solo cambie el campo esperado. Esto permite determinar la codificación real y distinguir una variable activa de copias obsoletas, predeterminadas o de recuperación. Modifique una copia de la imagen original verificada, vuelva a abrirla en UEFITool y confirme que la edición esté fuera de los rangos de código autenticados o medidos antes de volver a flashearla.<sup>[[3]](#references)[[4]](#references)</sup>

Una modificación específica puede tener menos efectos secundarios que borrar una contraseña de firmware, lo que puede restablecer la configuración de fábrica, exigir que se vuelvan a introducir datos específicos del dispositivo o cambiar las mediciones PCR del TPM. Sin embargo, una modificación específica sin conexión también puede crear una peligrosa **divergencia entre el estado mostrado y el estado efectivo**: la interfaz de usuario y las herramientas de administración pueden mostrar el valor anterior mientras el firmware temprano consume el byte modificado. El cambio demostrado no solicitó la recuperación de BitLocker y persistió tras una actualización de la BIOS del proveedor porque esta conservó el estado alterado de la NVRAM.<sup>[[3]](#references)</sup>

El [parcheador UEFI de Dell](https://github.com/craigsblackie/Dell_UEFI_Patcher) del autor muestra un parcheador específico para cada modelo que detecta los rangos del bloque de arranque inicial de Intel Boot Guard y rechaza las escrituras normales dentro de ellos. Usa su modo de análisis antes de `--apply`, inspecciona todas las coincidencias candidatas y considera sus valores predeterminados como ejemplos, no como desplazamientos portátiles.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Automatizar la asignación con NVRAMap

[NVRAMap](https://github.com/PN-Tester/NVRAMap) automatiza la extracción de IFR, resuelve el `VarStoreId` de una pregunta para determinar el GUID/nombre de la NVRAM, muestra los valores actuales de las opciones y puede editar el campo seleccionado. Puede trabajar con un volcado completo del firmware o con blobs EFI y NVRAM extraídos por separado.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

La automatización no elimina la necesidad de contar con volcados coincidentes, hardware de recuperación, comprobaciones de integridad de las regiones ni validación posterior al flasheo.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Encadenar una degradación previa al arranque de la IOMMU con el acceso DMA desde Windows

Si el valor modificado permite el acceso DMA por PCIe antes de ExitBootServices, [DMAReaper](https://github.com/PN-Tester/DMAReaper) puede recorrer las tablas raíz ACPI desde la tabla del sistema EFI, localizar la tabla `DMAR` y sobrescribirla antes de que Windows la analice. Sin datos DMAR utilizables, es posible que Windows no pueda inicializar la Protección DMA del kernel basada en IOMMU. DMAReaper **no** deshabilita VBS/HVCI por sí solo.<sup>[[1]](#references)</sup>

En la cadena demostrada, después se inició el sistema objetivo en Modo seguro para eliminar la barrera VBS restante, y [PCILeech](https://github.com/ufrisk/pcileech) modificó la memoria física con una firma de Sticky Keys:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Tras aplicar correctamente un parche compatible con la compilación, invocar Sticky Keys en la pantalla de inicio de sesión de Windows abrió un símbolo del sistema como `NT AUTHORITY\SYSTEM`. Las firmas y los rangos de memoria accesibles dependen del objetivo, la compilación y el hardware; una coincidencia notificada no demuestra que todas las versiones de Windows sean vulnerables.<sup>[[2]](#references)[[3]](#references)</sup>

No confíes en el menú del firmware para validar. Comprueba **Información del sistema (`msinfo32.exe`) → Protección DMA del kernel**, verifica VBS por separado, inspecciona si el sistema operativo recibió una tabla DMAR válida y prueba la accesibilidad DMA real. Windows informa sobre la Protección DMA del kernel solo cuando la plataforma y el firmware admiten la configuración IOMMU requerida.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [DMAReaper - Deshabilitar la Protección DMA del kernel mediante la sobrescritura previa al arranque de DMAR](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - Software de ataque de acceso directo a memoria](https://github.com/ufrisk/pcileech)
- [3] [MDSec - Deshabilitar funciones de seguridad en una BIOS bloqueada](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Parcheador UEFI de Dell - Modificación de NVRAM compatible con IBB](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - Asignar la configuración EFI a los valores de NVRAM](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - Protección DMA del kernel](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - Visor y analizador de imágenes de firmware UEFI](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS: extraer IFR de UEFI en texto legible](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [manual de flashrom: programadores y operaciones de lectura/escritura](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
