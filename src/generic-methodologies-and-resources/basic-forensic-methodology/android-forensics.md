# <span class="translation-source-anchor" id="android-forensics"></span>Análisis forense de Android

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Dispositivo bloqueado

Prefiera métodos de adquisición que preserven el estado del dispositivo y documente cada acción. Si el dispositivo está bloqueado, las opciones disponibles dependen del modelo, la versión de Android, el nivel de los parches y de si se configuró el acceso antes de la incautación. El NIST recomienda elegir un método según el dispositivo y la autorización para realizar el examen.<sup>[[1]](#references)</sup>

- Compruebe si la depuración por USB estaba habilitada y si la estación de trabajo de adquisición ya estaba autorizada. El acceso mediante ADB normalmente requiere que el usuario desbloquee el dispositivo y confirme la clave RSA de la estación de trabajo.<sup>[[3]](#references)</sup>
- Considere si el acceso biométrico sigue disponible conforme a las normas legales y procedimentales aplicables.
- Un **ataque por huellas de grasa** puede revelar un patrón gráfico de desbloqueo a partir de los residuos en la pantalla, aunque los toques posteriores y la limpieza reducen su fiabilidad.<sup>[[2]](#references)</sup>
- Cuando las herramientas autorizadas sean compatibles con el dispositivo y la compilación de software exactos, pueden intentar recuperar o descifrar por fuerza bruta el PIN, la contraseña o el patrón. La verificación de credenciales respaldada por hardware, los retrasos entre intentos y las políticas de borrado hacen que esto dependa mucho del dispositivo; por tanto, no sustituya una técnica o un resultado de iPhone por pruebas de que un dispositivo Android es compatible.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Adquisición de datos

En dispositivos antiguos, una [copia de seguridad de ADB](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) heredada puede generar un archivo `.backup` que Android Backup Extractor puede desempaquetar:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

No dé por sentado que esto captura todas las aplicaciones. ADB marca el comando como obsoleto y Android 12 excluye los datos de las aplicaciones que apuntan al nivel de API 31 o posterior, a menos que la aplicación sea depurable.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Acceso root o depuración física

Con acceso root en un dispositivo activo, primero haga un inventario de las particiones y los puntos de montaje; los comandos siguientes no se aplican directamente a una adquisición física mediante JTAG. El dispositivo de bloques correcto depende del hardware, así que no dé por sentado que siempre es `mmcblk0`. Cree una imagen solo de la fuente verificada y guárdela en un almacenamiento separado:<sup>[[1]](#references)</sup>

Una adquisición mediante JTAG utiliza, en cambio, la interfaz de acceso de prueba del hardware del dispositivo y equipos de adquisición compatibles para leer la memoria accesible. La asignación de pines, la compatibilidad del chipset, el estado del dispositivo y la distinción entre objetivos volátiles y no volátiles dependen del dispositivo; documente la vía de acceso al hardware y utilice un procedimiento validado para ese modelo.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Por ejemplo, si el inventario de particiones confirma que `/dev/block/mmcblk0` es el dispositivo flash completo y el destino tiene espacio suficiente, el comando de adquisición original pasa a ser:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

En este caso, `df /data` ayuda a asociar `/data` con su sistema de archivos montado; no debe considerarse una prueba de que `mmcblk0` sea la fuente correcta del dispositivo completo ni de que `4096` sea el único tamaño de bloque válido para `dd`.

Calcule el hash del resultado y registre el comando exacto, los identificadores de los dispositivos, la hora y cualquier cambio realizado durante la adquisición.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Memoria

LiME puede adquirir memoria física de Linux y de algunos dispositivos Android, pero su módulo del kernel debe compilarse para el kernel de destino y cargarse con privilegios suficientes. La firma de módulos, el bloqueo del kernel y las medidas de protección modernas de Android pueden impedir que se cargue.<sup>[[5]](#references)</sup>

El flujo de trabajo de Android del proyecto envía el módulo correspondiente con ADB, redirige un puerto TCP, carga el módulo desde una shell con privilegios de root y captura el flujo en el host de examen:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

En su lugar, LiME puede escribir en el almacenamiento del dispositivo con `path=/sdcard/ram.lime`, pero eso modifica el almacenamiento del dispositivo y requiere suficiente espacio libre. Registra ese efecto secundario y calcula el hash de la imagen adquirida.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Para consultar los puntos de entrada del libro sobre el análisis de imágenes de memoria y los volcados de fallos, ve a [Análisis de volcados de memoria](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [NIST SP 800-101 Rev. 1 - Directrices sobre informática forense de dispositivos móviles](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - Ataques Smudge a las pantallas táctiles de smartphones](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Desarrolladores de Android - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Desarrolladores de Android - Restricción de las copias de seguridad ADB en Android 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Extractor de memoria de Linux (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Extractor de copias de seguridad de Android](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
