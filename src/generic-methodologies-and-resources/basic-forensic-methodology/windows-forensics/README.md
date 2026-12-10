# <span class="translation-source-anchor" id="windows-artifacts"></span>Artefactos de Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Artefactos genéricos de Windows

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Notificaciones de Windows 10

La base de datos de notificaciones por usuario se encuentra en `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (por ejemplo, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Las primeras versiones de Windows 10 usaban `appdb.dat`; la Actualización de aniversario (1607) introdujo `wpndatabase.db`. La base de datos SQLite incluye una tabla `Notification` con cargas útiles de notificaciones y campos de tiempo, aunque la retención y los datos disponibles varían según la versión y la política de limpieza.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Cronología

Cronología de Windows es una función de historial de actividad que puede contener registros de aplicaciones compatibles, documentos y otras actividades del usuario; su cobertura depende de la aplicación y de la versión de Windows.<sup>[[4]](#references)</sup>

La base de datos se encuentra en `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Se puede abrir con SQLite o analizar con [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), y revisar su salida con [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Instantáneas de Windows Recall (PC Copilot+)

Recall es una función opcional en los PC Copilot+ compatibles con Windows 11. Las versiones actuales cifran las instantáneas y su índice con claves vinculadas a Windows Hello y a un enclave VBS. No se debe considerar una copia sin conexión del almacén como una base de datos SQLite en texto sin formato; la versión preliminar de 2024 y el diseño publicado tienen propiedades de acceso diferentes.<sup>[[77]](#references)</sup>

En una **sesión de Recall activa y habilitada**, el proceso de representación `AIXHost.exe` del mismo usuario ofrece una superficie de acceso distinta. La prueba de concepto TotalRecall Reloaded inyecta una DLL en ese proceso y llama a sus interfaces COM de Recall. La extracción del historial completo aún requiere que el usuario se autentique con Windows Hello; no se trata de un descifrado sin conexión ni de eludir Hello. El investigador documentó la herramienta en Windows 11 ARM64, así que comprueba la compatibilidad con la versión de destino antes de confiar en ella.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` usa `GetRecentCaptureThumbnail` para solicitar una versión grande de la captura más reciente sin usar Hello. Tras la autorización, `--wait` puede extraer capturas de pantalla, texto OCR y metadatos de cada captura, incluidos el contexto de la aplicación y de la ventana. La salida se escribe en un directorio `extraction_*` con marca de tiempo. Estos son hallazgos dependientes de la versión obtenidos con la prueba de concepto, no una garantía de que Recall esté habilitado o de que se haya capturado cada pantalla.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Estado de sesión de Bloc de notas de Windows 11 (texto sin guardar)

En las versiones de Windows 11 con la restauración de pestañas/sesiones habilitada, el Bloc de notas empaquetado mantiene el estado por usuario en `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` puede contener texto de una pestaña sin guardar o ediciones sin guardar de una pestaña asociada a un archivo, incluso cuando ese texto no aparece en el archivo guardado. `WindowState` identifica el orden de las pestañas abiertas y la pestaña activa. Esto hace que los archivos de estado sean una fuente útil tras obtener acceso para recuperar notas de borrador, scripts y secretos pegados por accidente; no es lo mismo que la antigua [extracción de volcados de memoria de Notepad](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[79]](#references)</sup>

Copia los directorios **completos** `TabState` y `WindowState` antes de abrir, cerrar o editar Notepad: esas acciones pueden volcar o eliminar fragmentos de edición sin guardar.<sup>[[79]](#references)</sup> Luego analiza las copias sin conexión con [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), que genera archivos CSV con el estado de las pestañas y las ventanas y, en su versión no mínima, visualizaciones de los fragmentos de edición.<sup>[[80]](#references)</sup> Inspecciona tanto el contenido recuperado de las pestañas como los fragmentos de edición: el texto eliminado puede permanecer en estos últimos aunque la pestaña actual parezca inofensiva.<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Comprueba la **versión de la aplicación y la configuración** de Notepad antes de interpretar la ausencia de datos: el almacenamiento del estado de sesión puede estar desactivado.<sup>[[79]](#references)</sup> En las pestañas con formato Markdown, el contenido actual se almacena sin los fragmentos anteriores de ediciones sin guardar de cada pulsación, por lo que no es posible reproducir las ediciones.<sup>[[82]](#references)</sup> Una investigación sobre Notepad 11.2508.38.0 también descubrió que las pestañas de archivos guardados ya no exponen los campos anteriores `file_content`, hash y fecha de última escritura; no des por sentado que todas las versiones conservan el archivo guardado completo.<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (flujos de datos alternativos)

Los archivos descargados desde fuera del límite de confianza local pueden contener el **flujo de datos alternativo `Zone.Identifier`**, que registra información de zona y puede incluir metadatos de origen, como una URL. Su presencia y sus campos dependen del productor y de la política del sistema.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Copias de seguridad de archivos**

### <span class="translation-source-anchor" id="recycle-bin"></span>Papelera de reciclaje

En Vista y versiones posteriores, la **Papelera de reciclaje** se encuentra en la carpeta **`$Recycle.bin`** , en la raíz de la unidad (por ejemplo, `C:\$Recycle.bin`).\
Al eliminar un archivo en esta carpeta, se crean 2 archivos específicos:

- `$I{id}`: información del archivo, incluida la hora de eliminación y la ruta original
- `$R{id}`: contenido del archivo

![Copias de seguridad de archivos - Papelera de reciclaje: $R{id}: contenido del archivo](<../../../images/image (1029).png>)

Con estos archivos, puedes usar [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) para extraer la ruta original y la hora de eliminación (usa la versión adecuada para la versión de Windows de destino).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Copias de seguridad de archivos - Papelera de reciclaje: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Copias instantáneas de volumen

El Servicio de instantáneas de volumen (VSS) puede crear instantáneas de volúmenes en un momento dado mientras los archivos están en uso; una instantánea no sustituye a una imagen forense.<sup>[[8]](#references)</sup>

Los metadatos de las copias suelen asociarse con `\System Volume Information` en la raíz del volumen, y sus identificadores varían según el sistema:

![Papelera de reciclaje - Copias instantáneas de volumen: Estas copias de seguridad suelen encontrarse en System Volume Information, en la raíz del sistema de archivos, y el nombre está compuesto por UID que se muestran en...](<../../../images/image (94).png>)

Tras montar una imagen con un montador forense adecuado, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) puede enumerar las instantáneas VSS disponibles y explorar o copiar archivos de ellas.<sup>[[9]](#references)</sup>

![Papelera de reciclaje - Copias instantáneas de volumen: Al montar la imagen forense con ArsenalImageMounter, se puede usar la herramienta ShadowCopyView para inspeccionar una instantánea e incluso extraer los archivos...](<../../../images/image (576).png>)

La configuración del escritor del Registro de VSS incluye `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, que puede especificar archivos y claves excluidos de la copia de seguridad:<sup>[[10]](#references)[[11]](#references)</sup>

![Papelera de reciclaje - Copias de sombra de volumen: la entrada del Registro HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore contiene los archivos y las claves que no se deben incluir en la copia de seguridad](<../../../images/image (254).png>)

La clave `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` también contiene la configuración del servicio VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Archivos guardados automáticamente de Office

Las ubicaciones de Autorrecuperación varían según la aplicación, la versión y la configuración de Office. Para Word, Microsoft documenta `%APPDATA%\Microsoft\Word` como ubicación predeterminada; consulta la configuración de la aplicación para ver la ruta activa.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Elementos del shell

Un elemento del shell es un elemento que contiene información sobre cómo acceder a otro archivo.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Documentos recientes (LNK)

Windows suele crear accesos directos a elementos recientes cuando un usuario abre un elemento o accede a él de otra manera:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

El acceso a una carpeta también puede crear vínculos a esa carpeta y a las carpetas principales relacionadas.

Estos archivos de vínculo pueden contener el tipo de destino, las marcas de tiempo MAC del destino, información del volumen y la ruta del destino. Esos metadatos pueden ayudar a identificar un destino eliminado, pero el artefacto en sí no demuestra que un usuario concreto haya abierto el destino.<sup>[[13]](#references)[[14]](#references)</sup>

Las marcas de tiempo del sistema de archivos del propio LNK y las marcas de tiempo del destino incrustadas son distintas. No interpretes la creación del vínculo como el primer uso ni su modificación como el último uso sin artefactos que lo corroboren; el formato almacena las marcas de tiempo del destino por separado de las del archivo de vínculo.<sup>[[13]](#references)[[14]](#references)</sup>

Se conserva el vínculo existente [**LinkParser**](http://4discovery.com/our-tools/) como opción histórica, pero su documentación no estaba disponible durante la revisión. Para un analizador de línea de comandos con documentación, usa [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Estas herramientas suelen exponer dos conjuntos de marcas de tiempo:

- **Marcas de tiempo del destino:**
  1. Fecha de modificación del archivo
  2. Fecha de acceso al archivo
  3. Fecha de creación del archivo
- **Marcas de tiempo del archivo de vínculo:**
  1. Fecha de modificación del enlace
  2. Fecha de acceso al enlace
  3. LinkCreationDate.

El primer conjunto hace referencia al destino; el segundo, al propio archivo LNK. Interprete ambos con la documentación del analizador y el contexto del sistema de archivos.<sup>[[14]](#references)[[15]](#references)</sup>

Puede obtener la misma información ejecutando la herramienta CLI de Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

En este caso, la información se guardará en un archivo CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Jump Lists

Las Jump Lists son listas por aplicación de elementos recientes o específicos de tareas, y pueden ser automáticas o personalizadas.<sup>[[13]](#references)</sup>

Las Jump Lists automáticas se almacenan en `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` y usan nombres como `{id}.automaticDestinations-ms`, donde el ID identifica la aplicación.

Las Jump Lists personalizadas se almacenan en `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; la aplicación controla qué entradas de tareas o elementos crea.

Las fechas de creación y modificación del sistema de archivos describen el archivo Jump List, no necesariamente el primer y último acceso a cada destino incluido. Correlacione las entradas analizadas con las marcas de tiempo del archivo y otros artefactos.<sup>[[13]](#references)</sup>

Puede inspeccionar las Jump Lists con [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Documentos recientes (LNK) - Jump Lists: puede inspeccionar las Jump Lists con JumplistExplorer](<../../../images/image (168).png>)

(_Tenga en cuenta que las marcas de tiempo proporcionadas por JumplistExplorer corresponden al propio archivo Jump List_)

### Shellbags

[**Siga este enlace para saber qué son los shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Uso de dispositivos USB en Windows

En ocasiones, el uso de USB puede corroborarse mediante artefactos creados al acceder a archivos desde medios extraíbles, entre ellos:

- Carpeta de elementos recientes de Windows
- Carpeta de elementos recientes de Microsoft Office
- Jump Lists

Herramientas como [**USBDetective**](https://usbdetective.com) correlacionan estos artefactos con los registros de dispositivos USB, pero la disponibilidad de los artefactos depende de la versión de Windows y de la aplicación.<sup>[[18]](#references)</sup>

En pruebas documentadas para flujos de trabajo MTP de Windows XP y Windows 7, algunos archivos LNK apuntaban a una carpeta `WPDNSE` en lugar de a la ruta original.<sup>[[16]](#references)</sup>

![Shellbags - Uso de dispositivos USB en Windows: tenga en cuenta que algunos archivos LNK, en lugar de apuntar a la ruta original, apuntan a la carpeta WPDNSE](<../../../images/image (218).png>)

Ese estudio observó copias en `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; en sus pruebas, el contenido temporal no persistía tras reiniciar, y el GUID podía correlacionarse con datos de shellbags. Considere esto un comportamiento dependiente del sistema operativo, el dispositivo y la aplicación, no una regla universal.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Información del Registro

[Consulta esta página para descubrir](interesting-windows-registry-keys.md#usb-information) qué claves del registro contienen información interesante sobre los dispositivos USB conectados.

### setupapi

En Vista y versiones posteriores, examina `C:\Windows\inf\setupapi.dev.log` para encontrar actividad de instalación de dispositivos. Los encabezados de sección incluyen marcas de tiempo de `Section start`; documentan el procesamiento de la instalación y deben correlacionarse con otras pruebas de conexión, en lugar de considerarse la hora exacta de conexión física.<sup>[[17]](#references)</sup>

![Información del registro - setupapi: Comprueba el archivo C: Windows inf setupapi.dev.log para obtener las marcas de tiempo de cuándo se produjo la conexión USB (busca Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) puede utilizarse para obtener información sobre los dispositivos USB que se han conectado a una imagen.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: USBDetective puede utilizarse para obtener información sobre los dispositivos USB que se han conectado a una imagen](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Limpieza de Plug and Play

La tarea programada conocida como `Plug and Play Cleanup` elimina las versiones obsoletas de los controladores. Una definición de tarea de Windows 10 documentada por Adam Harrison también apunta a los controladores que llevan 30 días inactivos, por lo que las pruebas de controladores de dispositivos extraíbles podrían eliminarse; confirma la definición de la tarea local y la compilación de Windows antes de generalizar este comportamiento.<sup>[[1]](#references)</sup>

La tarea se encuentra en la siguiente ruta: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Definición XML de la tarea programada Limpieza de Plug and Play de Windows](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Componentes y configuraciones clave de la tarea:**

- **pnpclean.dll**: Esta DLL es responsable del proceso de limpieza propiamente dicho.
- **UseUnifiedSchedulingEngine**: Se establece en `TRUE`, lo que indica el uso del motor genérico de programación de tareas.
- **Configuración de mantenimiento**:
  - **Period ('P1M')**: Indica al Programador de tareas que inicie la tarea de limpieza mensualmente durante el mantenimiento automático habitual.
  - **Deadline ('P2M')**: Indica al Programador de tareas que, si la tarea falla durante dos meses consecutivos, la ejecute durante el mantenimiento automático de emergencia.

Esta configuración programa el mantenimiento habitual y reintenta la tarea tras fallos consecutivos; el XML exacto y el comportamiento dependen de la versión.<sup>[[1]](#references)</sup>

**Para obtener más información, consulta:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Correos electrónicos

Los correos electrónicos contienen **2 partes interesantes: los encabezados y el contenido** del correo. En los **encabezados** puedes encontrar información como:

- **Quién** envió los correos electrónicos (dirección de correo electrónico, IP, servidores de correo que han redirigido el mensaje)
- **Cuándo** se envió el correo electrónico

Además, los encabezados `References` y `In-Reply-To` pueden incluir ID de mensajes que se usan para asociar las respuestas con una conversación.<sup>[[76]](#references)</sup>

![Limpieza plug and play - Correos electrónicos: Cuándo se envió el correo electrónico](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Aplicación Correo de Windows

Esta aplicación guarda el contenido de los correos electrónicos en archivos de texto o HTML auxiliares en rutas como `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; la estructura exacta de carpetas numeradas y archivos puede variar según el artefacto.<sup>[[75]](#references)</sup>

Los **metadatos** de los correos electrónicos y los **contactos** se pueden encontrar en la **base de datos ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[75]](#references)</sup>

`store.vol` usa el formato Extensible Storage Engine (ESE). Trabaje con una copia y use un analizador ESE como [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); si una herramienta requiere la extensión `.edb`, cambie el nombre solo a la copia, y verifique el esquema de las tablas antes de confiar en una tabla `Message`.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Al inspeccionar las propiedades MAPI de Outlook, las propiedades canónicas incluyen:

- `PidTagClientSubmitTime`: la hora UTC a la que el cliente envió el mensaje.
- `PidTagConversationIndex`: la posición relativa del mensaje en un hilo de conversación.
- `PidTagEntryId`: un identificador del objeto del mensaje.
- `PidTagMessageFlags`: indicadores de estado, como enviado, leído, no leído o con archivos adjuntos.
- `PidTagLastVerbExecuted`: la última operación registrada para el mensaje, como abrir, responder o reenviar.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Las ubicaciones de los archivos de datos de Outlook varían según la versión y el tipo de cuenta. Microsoft documenta estas ubicaciones comunes para los archivos PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

La ruta del registro `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` puede identificar el perfil de Outlook y la configuración asociada de los archivos de datos.

Los archivos PST pueden contener mensajes, contactos, datos del calendario y otros elementos de Outlook. Puede inspeccionar una copia con [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[67]](#references)</sup>

![Aplicación Correo de Windows - Microsoft Outlook: Puede abrir el archivo PST con la herramienta Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Archivos OST de Microsoft Outlook

Un **archivo OST** es una caché local para cuentas de Exchange o Microsoft 365; el modo Exchange en caché no se aplica a cuentas POP o IMAP. El período sin conexión se puede configurar y suele ser de 12 meses de forma predeterminada, mientras que los límites de tamaño de PST/OST son ajustes configurables independientes. Para ver un archivo OST, se puede utilizar [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Recuperación de archivos adjuntos

Es posible que se puedan recuperar los archivos adjuntos perdidos de:

- Para configuraciones antiguas de Outlook/IE: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Para configuraciones más recientes de Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Archivos MBOX de Thunderbird

**Thunderbird** almacena los datos del perfil en `%APPDATA%\Thunderbird\Profiles`; las carpetas de correo suelen usar archivos mbox sin extensión en los directorios `Mail` o `ImapMail` específicos de cada cuenta.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>Miniaturas de imágenes

- **Windows XP**: Las vistas previas en miniatura solían almacenarse en archivos `thumbs.db` específicos de cada carpeta.
- **Carpetas de red**: Es posible que se siga creando un archivo `thumbs.db` para una carpeta UNC cuando está habilitado el comportamiento de miniaturas correspondiente; no des por sentado que todas las versiones de Windows o políticas crean uno.
- **Windows Vista y versiones posteriores**: La caché de miniaturas del sistema está centralizada en `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`, con archivos como **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) puede analizar archivos `Thumbs.db` antiguos, mientras que [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) puede analizar bases de datos modernas de caché de miniaturas.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Información del Registro de Windows

El Registro de Windows, que almacena datos de configuración del sistema y del usuario, está contenido en archivos de subárbol ubicados en:

- `%WINDIR%\System32\Config` para los subárboles de la máquina que respaldan varias subclaves de `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` para el subárbol `HKEY_CURRENT_USER` de un usuario.
- Algunas instalaciones antiguas de Windows contienen copias en `%WINDIR%\System32\Config\RegBack\`; Windows 10, versión 1803 y posteriores, no llenan automáticamente este directorio a menos que se habilite la copia de seguridad periódica.<sup>[[34]](#references)[[35]](#references)</sup>
- En las versiones modernas de Windows, los datos de shell y registro de clases específicos de cada usuario también suelen almacenarse en `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Herramientas

Algunas herramientas son útiles para analizar los subárboles del Registro; confirma los formatos y versiones de subárbol compatibles con cada herramienta antes de confiar en los resultados:

- **Editor del Registro**: Está instalado en Windows. Es una interfaz gráfica para navegar por el Registro de Windows de la sesión actual.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Permite cargar el archivo del Registro y recorrerlo mediante una interfaz gráfica. También incluye marcadores que destacan claves con información interesante.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): También tiene una interfaz gráfica que permite recorrer el Registro cargado e incluye complementos que destacan información interesante dentro de él.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Otra aplicación con interfaz gráfica capaz de extraer información de un subárbol del Registro cargado.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Recuperación de elementos eliminados

Las celdas eliminadas de la hive pueden permanecer hasta que se reutilice su espacio, pero la recuperación depende del estado de la hive y del analizador; trata las claves eliminadas recuperadas como indicios que requieren validación, no como registros garantizados.

### <span class="translation-source-anchor" id="last-write-time"></span>Hora de última escritura

Las claves del Registro tienen una marca de tiempo de última escritura; Windows la expone para la clave o cualquiera de sus entradas de valor, por lo que un valor no necesariamente tiene su propia marca de tiempo de modificación independiente.<sup>[[69]](#references)</sup>

### SAM

La hive **SAM** contiene datos de cuentas de usuarios y grupos locales, incluidos hashes de contraseñas protegidos por el material de la clave de arranque del sistema.<sup>[[38]](#references)[[39]](#references)</sup>

En `SAM\Domains\Account\Users` puedes obtener identificadores de cuenta y algunos campos de inicio de sesión y directivas. La extracción de hashes sin conexión también requiere la hive `SYSTEM` para recuperar el material pertinente de la clave de arranque.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Entradas interesantes del Registro de Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Programas ejecutados

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Procesos básicos de Windows

Se conserva una [publicación sobre procesos comunes de Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) como lectura complementaria; corrobora cualquier afirmación sobre el comportamiento de los procesos con la documentación actual de Windows y las evidencias locales.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Aplicaciones recientes de Windows

En las versiones de Windows 10 que la incluyen, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` contiene subclaves por aplicación con campos como la hora del último uso y el recuento de ejecuciones; este artefacto se eliminó en versiones posteriores, así que valida la compilación analizada.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Moderador de actividad en segundo plano)

En los sistemas que incluyen el Moderador de actividad en segundo plano, inspecciona `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` o la ruta más reciente `...\bam\State\UserSettings\{SID}`. Los valores se organizan por SID de usuario y pueden contener rutas de ejecutables registradas y datos de ejecución similares a FILETIME; el artefacto depende de la versión y debe corroborarse con otras evidencias.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Prefetch de Windows

La precarga almacena en caché recursos y metadatos de inicio para que los programas se ejecuten más rápidamente.

Los archivos Prefetch se almacenan como archivos `.pf` en `C:\Windows\Prefetch`; el formato, la retención y los límites de cantidad de archivos varían según la versión de Windows. Microsoft documenta la conservación de las ocho últimas horas de ejecución y de hasta 1024 archivos en Windows 8 y versiones posteriores, por lo que no deben generalizarse los resúmenes antiguos basados en límites fijos.<sup>[[13]](#references)</sup>

El nombre del archivo suele usar el formato `{program_name}-{hash}.pf`, donde el hash se deriva del contexto de ejecución, como la ruta y los argumentos; Windows 10 y versiones posteriores pueden comprimir el archivo. La presencia constituye una evidencia útil de ejecución, pero por sí sola no demuestra que lo ejecutara un usuario y debe correlacionarse con otros artefactos.<sup>[[13]](#references)</sup>

Para inspeccionar estos archivos, puedes usar [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), que documenta el análisis de directorios, la generación de archivos CSV/HTML y la compatibilidad con la descompresión de los archivos Prefetch de Windows 10 correspondientes.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Moderador de actividad en segundo plano) - Prefetch de Windows: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** complementa Prefetch al usar patrones históricos de uso para mejorar la carga. En los sistemas que los generan, sus archivos de base de datos suelen encontrarse en `C:\Windows\Prefetch\Ag*.db`; el formato y la presencia dependen de la versión.<sup>[[41]](#references)</sup>

Estas bases de datos pueden contener nombres de aplicaciones, recuentos de uso, archivos o volúmenes a los que se accedió, rutas y rangos temporales, pero no deben tratarse como un registro exacto de ejecución.<sup>[[41]](#references)</sup>

Se conserva el enlace existente a [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) como posible analizador; antes de usarlo, verifica su disponibilidad actual y los formatos de salida admitidos en la documentación de la herramienta.

### SRUM

**System Resource Usage Monitor** (SRUM) registra el uso de recursos por parte de aplicaciones y usuarios. Se introdujo en Windows 8 y almacena datos en la base de datos ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Proporciona la siguiente información:

- AppID y ruta
- Usuario/SID asociado al registro
- Bytes enviados
- Bytes recibidos
- Interfaz de red
- Duración de la conexión
- Duración del proceso

La periodicidad de recopilación y la retención dependen de la implementación; no des por sentado que cada registro representa un intervalo exacto de ejecución de 60 minutos.<sup>[[13]](#references)</sup>

Puedes extraer y revisar datos con [**srum_dump**](https://github.com/MarkBaggett/srum-dump), usando las opciones documentadas para la versión actual de la herramienta.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, también conocido como **ShimCache**, forma parte de la infraestructura de compatibilidad de aplicaciones de Windows y registra metadatos de archivos para tomar decisiones de compatibilidad. La ruta de la sección del registro, el formato de los registros, la capacidad de retención y los campos varían según la versión de Windows; en las versiones modernas de Windows, ShimCache por sí solo no puede demostrar que un usuario haya ejecutado un archivo. Analiza la sección pertinente del registro `SYSTEM` con la [herramienta **AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) y corrobora sus resultados con artefactos de ejecución.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): Para analizar la información almacenada, se recomienda usar la herramienta AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

El archivo **Amcache.hve** es una sección del registro que inventaría aplicaciones y archivos detectados por Windows. Normalmente se encuentra en `C:\Windows\AppCompat\Programs\Amcache.hve`.

Puede contener entradas de archivos asociados y no asociados, rutas y valores SHA1, pero su presencia constituye evidencia de inventario y no demuestra por sí sola que se haya ejecutado un proceso.<sup>[[13]](#references)[[44]](#references)</sup>

Para extraer y analizar **Amcache.hve**, usa la herramienta [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Este comando analiza la hive y escribe la salida en formato CSV.<sup>[[44]](#references)</sup>

Por ejemplo:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Entre los archivos CSV generados, `Amcache_Unassociated file entries` puede ser útil al investigar archivos que no están asociados con un programa reconocido.<sup>[[44]](#references)</sup>

### RecentFileCache

En sistemas Windows 7, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` puede contener información sobre binarios observados recientemente; la disponibilidad y la semántica dependen de la versión.

Puedes usar [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) para analizar el archivo.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tareas programadas

La evidencia de tareas programadas puede encontrarse en `C:\Windows\System32\Tasks` para tareas modernas y en `C:\Windows\Tasks` con archivos `.job` para tareas heredadas; inspecciona el formato de definición de tareas adecuado para el sistema operativo.<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Servicios

La base de datos del Administrador de control de servicios se encuentra en `SYSTEM\CurrentControlSet\Services` (si se trata de una hive SYSTEM sin conexión, inspecciona la clave del conjunto de control correspondiente); contiene la configuración de servicios y controladores, como las rutas de los ejecutables y los tipos de inicio.<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Microsoft Store**

Las aplicaciones de Microsoft Store instaladas pueden estar representadas en `\ProgramData\Microsoft\Windows\AppRepository\`, incluida la base de datos **`StateRepository-Machine.srd`**. El esquema y las rutas varían según la versión de Windows.<sup>[[71]](#references)</sup>

La base de datos puede contener identificadores de aplicaciones, números de paquete y nombres para mostrar. Las brechas en los identificadores no demuestran, por sí solas, que se haya desinstalado una aplicación; corrobóralo con el estado de los paquetes y del registro.

Los registros de paquetes también pueden aparecer en `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Microsoft documenta una subclave `Deprovisioned` específica de ciertas versiones para las aplicaciones aprovisionadas que se han quitado; no des por hecho que existe una subclave `Deleted` en todas las compilaciones.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Eventos de Windows

Según el proveedor, los eventos de Windows pueden contener:

- Qué ocurrió
- Una marca de tiempo `TimeCreated` que debe interpretarse teniendo en cuenta el esquema del evento y el contexto horario del host
- Usuarios implicados
- Hosts implicados (nombre de host, IP)
- Recursos a los que se accedió (archivos, carpetas, impresoras o servicios).<sup>[[49]](#references)</sup>

Antes de Windows Vista, los registros de eventos solían usar el formato binario heredado en `C:\Windows\System32\config`; Vista y versiones posteriores usan el formato del Registro de eventos de Windows, normalmente en `C:\Windows\System32\winevt\Logs`, con archivos `.evtx` que contienen datos de eventos representados en XML.<sup>[[46]](#references)[[47]](#references)</sup>

El registro SYSTEM almacena la configuración de los canales en **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, incluida la ruta del archivo configurada y los parámetros de retención.<sup>[[47]](#references)</sup>

Se pueden ver con el Visor de eventos de Windows (**`eventvwr.msc`**) o con herramientas como [**Event Log Explorer**](https://eventlogxp.com) y [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Comprender el registro de eventos de seguridad de Windows

En Vista y versiones posteriores, el canal Security suele almacenarse en `C:\Windows\System32\winevt\Logs\Security.evtx`. El tamaño máximo y la política de retención son configurables; con el registro circular, los registros más antiguos pueden sobrescribirse cuando el archivo alcanza su límite. El canal puede registrar eventos de autenticación, cierre de sesión, privilegios, directivas de auditoría y acceso a objetos cuando está habilitada la auditoría correspondiente.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Identificadores de evento clave para la autenticación de usuarios:

- **Event ID 4624**: inicio de sesión correcto en una cuenta.<sup>[[50]](#references)</sup>
- **Event ID 4625**: intento fallido de inicio de sesión en una cuenta.<sup>[[51]](#references)</sup>
- **Event ID 4634**: se terminó una sesión de inicio de sesión.<sup>[[52]](#references)</sup>
- **Event ID 4647**: un usuario inició el cierre de sesión.<sup>[[53]](#references)</sup>
- **Event ID 4672**: se asignaron privilegios especiales a un nuevo inicio de sesión; esto es habitual en las cuentas del sistema y de administrador, por lo que no constituye por sí solo una prueba de actividad maliciosa.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Tipos de inicio de sesión que suelen registrarse en 4624, 4625, 4634 y 4647:

- **Interactivo (2)**: inicio de sesión interactivo local.
- **Red (3)**: acceso a un recurso compartido.
- **Por lotes (4)**: inicio de sesión de un proceso por lotes.
- **Servicio (5)**: inicio de sesión de un servicio.
- **Desbloqueo (7)**: desbloqueo de una estación de trabajo.
- **Texto sin cifrar en red (8)**: inicio de sesión en la red que proporciona credenciales en texto sin cifrar al paquete de autenticación.
- **Nuevas credenciales (9)**: inicio de sesión que utiliza credenciales alternativas proporcionadas para conexiones salientes.
- **Interactivo remoto (10)**: inicio de sesión mediante Escritorio remoto o Terminal Services.
- **Interactivo en caché (11)**: inicio de sesión interactivo que utiliza credenciales de dominio almacenadas en caché.
- **Interactivo remoto en caché (12)**: inicio de sesión interactivo remoto almacenado en caché.
- **Desbloqueo en caché (13)**: desbloqueo mediante credenciales almacenadas en caché.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Códigos de estado y subestado del evento 4625:

- **0xC0000064**: no existe tal usuario.
- **0xC000006A**: Nombre de usuario correcto, pero contraseña incorrecta.
- **0xC0000234**: Cuenta bloqueada.
- **0xC0000072**: Cuenta deshabilitada.
- **0xC000006F**: Inicio de sesión fuera del horario permitido.
- **0xC0000070**: Incumplimiento de las restricciones de la estación de trabajo.
- **0xC0000193**: Cuenta caducada.
- **0xC0000071**: Contraseña caducada.
- **0xC0000133**: La diferencia horaria entre el cliente y el servidor es demasiado grande.
- **0xC0000224**: La cuenta debe cambiar su contraseña.
- **0xC0000225**: `STATUS_NOT_FOUND`; el código por sí solo no identifica un error del sistema ni un ataque.
- **0xC000015B**: El tipo de inicio de sesión solicitado no está concedido a la cuenta.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID de evento 4616:

- **Cambio de hora**: Se cambió la hora del sistema. Muchos eventos reflejan ajustes rutinarios del servicio horario, así que correlacione el actor y el origen horario antes de considerarlo una manipulación.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Identificadores de evento 12, 13, 1074, 6005, 6006, 6008 y 6009:

- **Contexto de energía y servicios**: El evento 12 registra el inicio del sistema operativo, el 13 registra su apagado, el 1074 registra un apagado o reinicio planificado, el 6008 indica un apagado inesperado y el 6009 registra la versión de Windows durante el arranque. Los eventos 6005 y 6006 indican que el servicio de registro de eventos se inició y se detuvo, respectivamente; no son por sí mismos una prueba del inicio y apagado del sistema operativo.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID de evento 1102:

- **Eliminación del registro**: El evento 1102 registra que se borró el registro de auditoría de seguridad; investigue el actor y los eventos circundantes en lugar de dar por sentada una intención basándose únicamente en este evento.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>EventIDs para el seguimiento de dispositivos USB:

- **20001 / 20003**: Eventos de instalación de dispositivos de `UserPnp` que pueden ayudar a establecer la actividad de primer uso o instalación.
- **10000 / 10100**: Eventos de `DriverFrameworks-UserMode` que pueden acompañar a la actividad del dispositivo.
- **Event ID 112**: Actividad de `DeviceSetupManager/Admin` que puede proporcionar marcas de tiempo relacionadas con la conexión.
- El proveedor, el canal y la semántica del evento varían según la versión de Windows; inspeccione el nombre del proveedor y los datos del evento antes de atribuirle un significado.<sup>[[59]](#references)</sup>

Para ver ejemplos prácticos sobre los tipos de inicio de sesión y el material de credenciales asociado, consulte [la guía detallada de Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[60]](#references)</sup>

Los detalles del evento, incluidos el tipo de inicio de sesión, el estado, el subestado, la dirección de origen y los campos del proceso, aportan contexto para el ID de evento 4625; un código de estado o un patrón de fallos repetidos es una pista de investigación, no una conclusión.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Recuperación de eventos de Windows

Como los registros de eventos suelen ser circulares, es posible que los registros sobrescritos por el registrador no se puedan recuperar. Conserve una imagen forense o una copia de trabajo antes de interactuar con un sistema activo; utilice un analizador o recuperador validado, como **Bulk_extractor** , solo después de confirmar que la versión de la herramienta admite los datos `.evtx`, y no desconecte un sistema en funcionamiento únicamente para intentar recuperar eventos.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identificación de ataques comunes mediante eventos de Windows

Para consultar una referencia práctica de ID de eventos, vea el enlace existente a [Red Team Recipe](https://redteamrecipe.com/event-codes/) y valide sus ejemplos con la documentación del proveedor anterior.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Ataques de fuerza bruta

Correlacione los fallos repetidos del ID de evento 4625 con un inicio de sesión 4624 posterior, el tipo de inicio de sesión, el estado, el origen y el contexto de la cuenta; la secuencia es un indicador para investigar, no una prueba de ataque.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Cambio de hora

El ID de evento 4616 registra los cambios en la hora del sistema, lo que puede complicar el análisis de la cronología; compárelo con las pruebas del servicio de hora y del host.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Seguimiento de dispositivos USB

Los ID de eventos USB dependen del proveedor; correlacione `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 y `DeviceSetupManager/Admin` 112 con los artefactos de SetupAPI y del registro.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Eventos de alimentación del sistema

Use 12/13/1074/6008/6009 para obtener contexto sobre el inicio, el apagado y el reinicio del sistema operativo, así como sobre pérdidas de alimentación inesperadas; 6005/6006 indican el inicio y la detención del servicio Registro de eventos.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Eliminación de registros

El ID de evento de seguridad 1102 registra que se borró el registro de auditoría de seguridad y debe correlacionarse con la cuenta y el proceso responsables.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Limpieza de Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com: investigación de procesos comunes de Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Una perspectiva forense digital de las notificaciones de Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Herramientas forenses de Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier y flujos de datos alternativos](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Servicio de instantáneas de volumen](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Operaciones de copia de seguridad y restauración del Registro con VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Claves del Registro para copias de seguridad y restauración](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Problema de rendimiento de Word en la ubicación de Autorrecuperación](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Manual de respuesta a incidentes](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: formato binario de archivos de vínculo de Shell](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Análisis forense de USB MTP: identificación de rastros de exfiltración de datos](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Entradas del registro de instalación de dispositivos de SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID y tipos relacionados](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Buscar y transferir archivos de datos de Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Activar el modo caché de Exchange](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Solo se sincroniza un subconjunto de elementos](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Configurar límites de tamaño para los archivos de datos de Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Perfiles: dónde almacena Thunderbird los datos de usuario](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Configuración de cuentas de Thunderbird y directorios mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Interfaz IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Visor de miniaturas](https://thumbsviewer.github.io)
- [33] [Visor de caché de miniaturas](https://thumbcacheviewer.github.io)
- [34] [Hives del Registro](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Registro del sistema no respaldado en RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Recuperación del Registro de Windows](https://www.mitec.cz/wrr.html)
- [38] [Editar el Registro de forma remota](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Descripción técnica de las contraseñas](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Evidencias de Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Formato de archivo del registro de eventos](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Clave de Registro Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [Propiedad de evento TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [Evento 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [Evento 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [Evento 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [Evento 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [Evento 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: valores NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [Evento 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [Solucionar reinicios inesperados mediante los registros de eventos del sistema](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [Solucionar el apagado en curso](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Análisis forense de dispositivos de almacenamiento USB en Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Tipos de inicio de sesión de Windows fantásticos](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [Explorador de registros de eventos](https://eventlogxp.com)
- [62] [Evento 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [Moderador de actividad en segundo plano](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [Registro: RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [La impresión rápida deja de imprimir archivos adjuntos PDF en Outlook para escritorio](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Archivos del Registro de Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Visor de PST de Kernel](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Visor Kernel OST](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [Evitar que las aplicaciones eliminadas vuelvan durante una actualización](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT: resultados de las pruebas de FTK y Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [Base de datos de servicios instalados](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [Tareas](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [Las tareas programadas fallan con el error «El servicio Programador de tareas no está disponible»](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Explorar la base de datos de Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322: formato de mensajes de Internet](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Administrar Recall para clientes Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [79] [¿De verdad está vacía esa ventana del Bloc de notas de Windows?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [Biblioteca de estados de Notepad y WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Exploración de artefactos de Windows: archivos de Notepad](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Compatibilidad con Markdown en el Bloc de notas de Windows](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
