# <span class="translation-source-anchor" id="local-cloud-storage"></span>Almacenamiento local en la nube

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Emuladores de almacenamiento local y claves de cuenta

Un emulador de Blob compatible con Azure que se ejecuta en un contenedor puede ser accesible desde su host o la red puente, incluso cuando el servicio de almacenamiento no está expuesto externamente. Revisa la configuración local legible y los metadatos de los archivos de copia de seguridad en busca de un nombre de cuenta y una clave, sin mostrar la clave durante la enumeración rutinaria. [Azurite admite claves de cuenta locales personalizadas](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); la [autorización de clave compartida](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) puede conceder un amplio acceso a los datos de la cuenta correspondiente. Un archivo de clave por sí solo no demuestra una escalada: confirma que el punto de conexión es accesible, que se aceptan la cuenta y la clave, y que el blob específico contiene realmente una credencial utilizable para una identidad con mayores privilegios. Si contiene una clave privada SSH, la clave pública correspondiente también debe estar autorizada para esa identidad y el acceso SSH debe estar permitido. Protege la clave y rótala una vez confirmada la exposición.

## OneDrive

En Windows, puedes encontrar la carpeta de OneDrive en `\Users\<username>\AppData\Local\Microsoft\OneDrive`. Y dentro de `logs\Personal` es posible encontrar el archivo `SyncDiagnostics.log`, que contiene algunos datos interesantes sobre los archivos sincronizados:<sup>[[3]](#references)</sup>

- Tamaño en bytes
- Fecha de creación
- Fecha de modificación
- Número de archivos en la nube
- Número de archivos en la carpeta
- **CID**: identificador único del usuario de OneDrive
- Hora de generación del informe
- Tamaño del disco duro del sistema operativo

Una vez que hayas encontrado el CID, se recomienda **buscar archivos que contengan este ID**. Es posible que encuentres archivos con el nombre _**\<CID>.ini**_ y _**\<CID>.dat**_ , que podrían contener información interesante, como los nombres de los archivos sincronizados con OneDrive.<sup>[[3]](#references)</sup>

## Google Drive

Para el cliente heredado Google Drive Backup and Sync en Windows, busca sus artefactos en `\Users\<username>\AppData\Local\Google\Drive\user_default`. El archivo `sync_log.log` registra las sesiones de sincronización del cliente y los eventos de creación, modificación y eliminación de archivos.<sup>[[4]](#references)[[6]](#references)</sup>

El archivo **`Cloud_graph\Cloud_graph.db`** es una base de datos SQLite.<sup>[[6]](#references)</sup> Contiene la tabla **`cloud_graph_entry`**. En esta tabla puedes encontrar el **nombre** de los **archivos** **sincronizados** , la fecha de modificación, el tamaño y la suma de comprobación MD5 de los archivos.

La tabla **`cloud_entry`** de la base de datos relacionada **`snapshot.db`** puede conservar registros eliminados con nombres de archivo, marcas de tiempo, tamaños y sumas de comprobación.<sup>[[4]](#references)</sup>

Los datos de la tabla de la base de datos **`Sync_config.db`** contienen la dirección de correo electrónico de la cuenta, la ruta de las carpetas compartidas y la versión de Google Drive.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox usa **bases de datos SQLite** para gestionar los archivos.<sup>[[2]](#references)</sup> En esta\
Puedes encontrar las bases de datos en las carpetas:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

Y las bases de datos principales son:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

La extensión «.dbx» significa que las **bases de datos** están **cifradas**. Dropbox usa **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Para comprender mejor el cifrado que usa Dropbox, puedes leer [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

Sin embargo, la información principal es:<sup>[[1]](#references)</sup>

- **Entropía**: d114a55212655f74bd772e37e64aee9b
- **Sal**: 0D638C092E8B82FC452883F95F355B8E
- **Algoritmo**: PBKDF2
- **Iteraciones**: 1066

Además de esa información, para descifrar las bases de datos aún necesitas:<sup>[[2]](#references)</sup>

- La **clave DPAPI cifrada**: puedes encontrarla en el registro, dentro de `NTUSER.DAT\Software\Dropbox\ks\client` (exporta estos datos como binarios)
- Las secciones del registro **`SYSTEM`** y **`SECURITY`**
- Las **claves maestras de DPAPI**: que se pueden encontrar en `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- El **nombre de usuario** y la **contraseña** del usuario de Windows

A continuación, puedes usar la herramienta [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:**

![Google Drive - Dropbox: A continuación, puedes usar la herramienta DataProtectionDecryptor](<../../../images/image (443).png>)

Si todo sale como se espera, la herramienta indicará la **clave principal** que necesitas **usar para recuperar la original**. Para recuperar la original, solo tienes que usar esta [receta de CyberChef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) e introducir la clave principal como «frase de contraseña» en la receta.

El valor hexadecimal resultante es la clave final que se usa para cifrar las bases de datos, que pueden descifrarse con:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

La base de datos **`config.dbx`** contiene:

- **Correo electrónico**: El correo electrónico del usuario
- **usernamedisplayname**: El nombre del usuario
- **dropbox_path**: Ruta donde se encuentra la carpeta de Dropbox
- **Host_id: Hash** usado para autenticarse en la nube. Solo se puede revocar desde la web.
- **Root_ns**: Identificador del usuario

La base de datos **`filecache.db`** contiene información sobre todos los archivos y carpetas sincronizados con Dropbox. La tabla `File_journal` es la que contiene la información más útil:<sup>[[5]](#references)</sup>

- **Server_path**: Ruta donde se encuentra el archivo en el servidor (esta ruta va precedida del `host_id` del cliente).
- **local_sjid**: Versión del archivo
- **local_mtime**: Fecha de modificación
- **local_ctime**: Fecha de creación

Otras tablas de esta base de datos contienen información más interesante:

- **block_cache**: Hash de todos los archivos y carpetas de Dropbox
- **block_ref**: Relaciona el ID del hash de la tabla `block_cache` con el ID del archivo en la tabla `file_journal`
- **mount_table**: Carpetas compartidas de Dropbox
- **deleted_fields**: Archivos eliminados de Dropbox
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Análisis crítico de la seguridad del software de Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Repaso del descifrado de DBX de Dropbox](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Análisis forense del almacenamiento en la nube (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [Caso de filtración de datos NIST CFReDS: respuestas sobre la filtración](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Análisis forense de Dropbox](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Artefactos del uso de Google Drive en Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
