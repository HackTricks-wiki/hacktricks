# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Comunicaciones y uso compartido con protección de la privacidad

{{#include ../banners/hacktricks-training.md}}

El cifrado de extremo a extremo protege el contenido. No oculta automáticamente la cuenta, el número de teléfono, el grafo de contactos, la dirección IP, el token de notificaciones push, la vista previa de las notificaciones, los horarios, los metadatos de los archivos ni el comportamiento de los destinatarios. Elige una herramienta según los metadatos que elimina y los observadores que introduce.

En cuanto a las filtraciones de metadatos específicas de las aplicaciones de mensajería, la [temporización de los recibos de entrega](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) permite inferir la actividad del cliente y su ubicación en WhatsApp, Signal y Threema, mientras que el [agotamiento del paquete de claves previas de WhatsApp](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) es un oráculo de recarga independiente del lado del servidor que no requiere mensajes entregados.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Comparar modelos de comunicación

| Tool/model | Propiedad útil | Observadores restantes y limitaciones |
|---|---|---|
| Señal | Cifrado de extremo a extremo maduro; los nombres de usuario permiten iniciar el contacto sin compartir el número; el remitente sellado reduce los metadatos del servicio | Se requiere un número de teléfono para registrarse; el servicio, el proveedor de notificaciones push, los contactos y los dispositivos conservan algunas observaciones |
| SimpleX | Sin identificador global de usuario; colas por contacto; transporte Tor opcional | Tiempos y transporte de retransmisión, servicio de notificaciones push, invitaciones y dispositivos; ecosistema más reciente y pequeño |
| Briar | Sincronización directa; Tor cuando hay conexión; Bluetooth/Wi-Fi sin conexión; sin almacenamiento central de mensajes | Contactos y dispositivos; observadores de radio locales; orientado a Android; ambas partes deben estar disponibles o usar Mailbox |
| OnionShare | Compartir archivos, recibirlos, chatear o alojar un sitio directamente mediante un servicio onion temporal; sin proveedor de almacenamiento | El ordenador del remitente actúa como servicio; quien tenga el enlace puede acceder; se mantienen los horarios y los dispositivos |
| archivo cifrado `age` | Cifrado sencillo con la clave del destinatario, independiente del transporte | El transporte ve al remitente, al destinatario, los horarios y el tamaño; se mantienen los nombres de archivo, los metadatos del archivo comprimido y los dispositivos |
| Correo electrónico normal + TLS | Cifrado del canal entre servidores | Ambos proveedores de correo normalmente pueden leer el contenido y conservar metadatos de enrutamiento y de la cuenta |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: contacto privado sin revelar el número

Los nombres de usuario de Signal permiten iniciar un chat sin revelar el número de teléfono del usuario al nuevo contacto, pero sigue siendo necesario un número de teléfono para registrarse.<sup>[[1]](#references)</sup> El remitente sellado es una protección adicional de los metadatos, no una defensa contra toda correlación de IP y horarios.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Flujo de trabajo

1. Instala Signal desde la tienda de aplicaciones o el proyecto oficial y actualiza primero el sistema operativo.
2. Regístrate con un número que tengas derecho legal a usar. No uses activaciones por SMS alquiladas, el número de otra persona ni una cuenta de proveedor obtenida con una identidad falsa.
3. En **Configuración → Privacidad → Número de teléfono**, define quién puede ver el número y quién puede encontrar la cuenta por número según el modelo de amenazas.
4. Crea un nombre de usuario para que nuevos contactos puedan encontrarte. Comparte el enlace o código QR exacto a través de un canal ya autenticado; los nombres de usuario pueden cambiar y no son el nombre del perfil.
5. Desactiva la carga de contactos y los permisos si la comodidad no compensa la vinculación, y añade contactos manualmente cuando la plataforma lo permita.
6. Abre los detalles del contacto y compara el número de seguridad o el código QR en persona o por un segundo canal antes de compartir contenido sensible.
7. Revisa los dispositivos vinculados, el bloqueo de registro o PIN, las vistas previas de notificaciones, la seguridad de pantalla, el retransmisor de llamadas, los valores predeterminados de mensajes temporales y el comportamiento de las copias de seguridad.
8. Envía un mensaje de prueba y haz una llamada que no sean sensibles. Inspecciona los rastros en la pantalla de bloqueo, el ordenador, los dispositivos portátiles y las notificaciones en la nube de ambas partes.
9. Considera un cambio del número de seguridad o un dispositivo vinculado inesperado como un motivo para investigar, no como una alerta que debas descartar automáticamente.

No combines una foto de perfil, una biografía, la pertenencia a grupos o un horario seudónimos con un contexto de Signal que permita identificarte.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: conexiones independientes por contacto, sin identificador global

SimpleX enruta los mensajes a través de colas unidireccionales y no asigna un identificador de usuario para toda la red. Su propia política sigue documentando las sesiones de transporte, los datos temporales del servidor, las concesiones de las notificaciones push y la responsabilidad en los dispositivos.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Flujo de trabajo

1. Descarga un cliente con mantenimiento activo desde la tienda o el proyecto oficial y verifica quién lo publica. Usa un perfil dedicado del sistema operativo o de la aplicación cuando sea necesario mantener separadas las identidades.
2. Crea un perfil **local** con un nombre visible y una imagen específicos para cada contexto. Si eliminas la aplicación sin una copia de seguridad, puedes perder el perfil y las conexiones.
3. Al iniciar la aplicación por primera vez, elige deliberadamente el modo de notificación. Las notificaciones push instantáneas en el móvil pueden exponer metadatos adicionales a la infraestructura de Apple o Google.
4. Crea un enlace de invitación de un solo uso para un contacto. Transfiérelo a través de un canal autenticado; cualquiera que obtenga una invitación activa podría intentar usarla.
5. Después de conectarte, abre los detalles del contacto y compara el código de seguridad en persona o a través de un canal independiente verificado.<sup>[[4]](#references)</sup>
6. Usa un perfil de incógnito distinto para cada grupo, si está disponible, en lugar de reutilizar el mismo perfil en grupos que no estén relacionados.
7. Configura el transporte Tor compatible con el cliente si no quieres que la red local o el servidor vean la IP directa. Confirma la conexión después del cambio; no fuerces un proxy del sistema que no sea compatible.
8. Revisa los recibos de entrega, las vistas previas de enlaces, las llamadas, las descargas automáticas y la exportación/copia de seguridad de la base de datos. Cada uno modifica los metadatos o la exposición del dispositivo.
9. Prueba la recuperación en un dispositivo de repuesto aislado, sin ejecutar un estado de perfil activo duplicado; el proyecto advierte que las copias simultáneas pueden interrumpir las conversaciones.

La ausencia de un identificador global no impide que un contacto identifique al usuario mediante el contenido, la reutilización del perfil, la entrega de invitaciones, los horarios o el grafo social.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: mensajería directa y resistente a las interrupciones

Briar sincroniza directamente entre dispositivos, a través de Tor cuando hay conexión a Internet y mediante Bluetooth/Wi-Fi durante las interrupciones locales. El modelo de amenazas oficial supone que la vigilancia adversaria de la radio de corto alcance es limitada, por lo que la conexión inalámbrica local no es invisible.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Flujo de trabajo

1. Instala Briar desde su distribución oficial y verifica el origen del paquete. Usa un dispositivo Android compatible con las actualizaciones de seguridad más recientes.
2. Crea una cuenta local con un apodo único para ese contexto y una contraseña segura. No hay forma de restablecer la contraseña; comprueba que puedas recuperar el secreto de desbloqueo.
3. Añade contactos en persona escaneando los códigos QR de cada uno cuando sea posible. Así autenticas el contacto y evitas enviar un enlace por un canal que permita correlacionarlo.
4. En la configuración de conectividad, habilita solo los medios de transporte necesarios: Tor/Internet, Wi-Fi o Bluetooth. Desactiva las radios locales cuando no las necesites.
5. Para la entrega asíncrona, considera usar Briar Mailbox en un dispositivo dedicado y conectado a la corriente; inventaríalo y protégelo físicamente como si fuera un servidor de mensajes.
6. Envía un mensaje de prueba inocuo mientras haya conexión a Internet y luego prueba el procedimiento previsto para las interrupciones, con Internet desactivado y en un lugar autorizado por el propietario.
7. Revisa las copias de seguridad de Android, las vistas previas de notificaciones, las capturas de pantalla y el contenido exportado. El almacenamiento local cifrado queda expuesto cuando el dispositivo está desbloqueado o comprometido.
8. Elimina los contactos y dispositivos perdidos, y deja de usar todo el contexto si se compromete la custodia física o la contraseña de la cuenta.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: transferencia directa temporal

OnionShare ejecuta un servicio onion en el ordenador del remitente o del destinatario; los archivos no se cargan a un proveedor de almacenamiento y el tráfico está cifrado de extremo a extremo dentro de Tor.<sup>[[6]](#references)</sup> La URL onion completa es una credencial de acceso y debe protegerse.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Procedimiento para compartir archivos mediante la interfaz gráfica

1. Instala OnionShare desde su distribución oficial firmada y Tor Browser en el dispositivo del destinatario.
2. Coloca **copias saneadas** de los archivos en un directorio de preparación dedicado. No indiques a OnionShare que use un directorio personal.
3. Abre **Compartir archivos**, añade solo los archivos preparados, deja habilitada la protección de clave privada/acceso y mantén habilitada la opción **Dejar de compartir después de que se hayan enviado los archivos** para un único destinatario.
4. Inicia el uso compartido y envía la URL onion completa mediante un canal E2EE ya autenticado. No la pegues en correos electrónicos, gestores de incidencias ni chats públicos.
5. El destinatario abre la URL en Tor Browser, verifica con el remitente que los nombres y tamaños de archivo sean los esperados y descarga los archivos.
6. Ambas partes comparan un resumen SHA-256 acordado previamente o enviado por separado para verificar la integridad cuando el propio archivo constituye el límite de seguridad.
7. Confirma que OnionShare se haya detenido tras la descarga; de lo contrario, detenlo manualmente y cierra la aplicación.
8. Elimina la copia preparada de acuerdo con la política de retención y revisa el historial y la configuración de registros de OnionShare para detectar posibles filtraciones involuntarias del nombre de archivo.

### <span class="translation-source-anchor" id="cli-workflow"></span>Flujo de trabajo de la CLI

La CLI oficial acepta archivos como argumentos posicionales y se detiene tras completar el uso compartido único predeterminado. En un equipo con la CLI oficial y Tor instalados:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Entrega la URL completa resultante de forma segura. No añadas `--public`, `--no-autostop-sharing`, registros detallados de nombres de archivo ni persistencia, a menos que el modelo de amenazas requiera explícitamente la exposición resultante.<sup>[[7]](#references)</sup>

Considera peligrosos los documentos recibidos. Ábrelos en una VM desechable o en un renderizador al estilo de Dangerzone, no en el equipo que contiene tu identidad.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Cifra un archivo de forma independiente con `age`

El cifrado independiente del medio de transporte resulta útil cuando un proveedor de almacenamiento o correo electrónico puede ver el objeto. No oculta el remitente, el destinatario, el tamaño, la hora ni el nombre del archivo, a menos que estos aspectos se gestionen por separado.

### <span class="translation-source-anchor" id="recipient-setup"></span>Configuración del destinatario

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Autentica la cadena pública del destinatario a través de un segundo canal. A continuación, el remitente ejecuta:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

El destinatario descifra el archivo en una ruta nueva:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

La CLI oficial advierte que `-o` sobrescribe los archivos de salida existentes, así que usa un directorio nuevo y verifica el resumen criptográfico y el contenido antes de moverlo.<sup>[[8]](#references)</sup> Nunca envíes el archivo de identidad junto con el texto cifrado.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Proceso reproducible para sanitizar archivos

La eliminación de metadatos depende del formato. Conserva una copia original cifrada cuando sean importantes la autenticidad, el análisis forense o la cadena de custodia; trabaja sobre una copia.

### <span class="translation-source-anchor" id="jpeg-example"></span>Ejemplo con JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Esto sigue las recomendaciones más seguras de ExifTool para JPEG: eliminar a ciegas todas las etiquetas también puede eliminar información de color.<sup>[[9]](#references)</sup> Después, inspecciona visualmente los píxeles para detectar rostros, reflejos, pantallas, puntos de referencia y patrones de daños o ruido distintivos.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Flujo de trabajo para Office y PDF

1. Mantén el original editable cifrado y desconectado del contexto de publicación.
2. Elimina los comentarios, los cambios registrados, las diapositivas y hojas ocultas, los archivos incrustados, las plantillas personales y las propiedades del documento en la aplicación de autoría.
3. Exporta un PDF nuevo desde un perfil limpio dedicado; no lo «imprimas» en una impresora en la nube.
4. Inspecciónalo con herramientas compatibles con el formato y con un renderizador visual desechable:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Busca nombres, rutas, direcciones de correo electrónico y texto de revisiones en el resultado renderizado. La rasterización puede eliminar estructuras activas, pero perjudica la accesibilidad y las búsquedas, y no elimina el contenido visible ni el estilo de escritura.
6. Calcula el hash del artefacto final y transfiere **solo** esa copia a través del compartimento de publicación.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: autorización anónima para diseñadores de servicios

Privacy Pass separa la **emisión** del token de su **canje**. Un origen puede saber que un cliente posee un token aprobado por un emisor sin conocer la interacción de emisión específica del cliente. La reutilización de un token, los metadatos únicos, la hora o la colusión pueden volver a vincularlos.<sup>[[10]](#references)</sup>

Patrón de implementación segura:

1. Define la afirmación que demuestra el token (por ejemplo, que cumple los requisitos para limitar la tasa), no una identidad global oculta.
2. Usa la arquitectura y los protocolos de emisión estandarizados; no implementes criptografía de firma ciega desde cero.
3. Separa la administración del emisor/atestador y del origen cuando la propiedad deseada lo requiera.
4. Minimiza los metadatos públicos y privados del token y asegúrate de que los conjuntos de anonimato sean lo bastante grandes.
5. Emite lotes antes de usarlos cuando sea posible, para que la hora de emisión no coincida fácilmente con la hora de canje.
6. Canjea cada token una sola vez, valida el desafío vinculado al origen y elimina el estado de los tokens caducados.
7. Evita que las cookies, el registro de IP y las cuentas de la aplicación anulen silenciosamente la privacidad que ofrece el token.
8. Comprueba si los registros del emisor y del origen permiten vincular un evento controlado de emisión y canje mediante horarios, metadatos o errores únicos.

Privacy Pass es una función de la aplicación, no algo que el usuario pueda añadir a cualquier cuenta.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Lista de verificación para la seguridad de las comunicaciones

- [ ] El contacto, la invitación o la clave se autenticaron por un canal independiente.
- [ ] Se comprende la exposición del número de teléfono, el nombre de usuario, el perfil, los grupos y la carga de contactos.
- [ ] Se han identificado los observadores de la IP directa, los relés, Tor, los proveedores de notificaciones push y las radios locales.
- [ ] Se probaron las vistas previas de notificaciones, los dispositivos ponibles, los ordenadores vinculados y las copias de seguridad.
- [ ] Los archivos se limpiaron de metadatos, se cifraron si era necesario y se abrieron en un entorno desechable.
- [ ] La recuperación funciona sin vincular identidades que no guardan relación entre sí.
- [ ] Los registros, el historial y los servicios temporales para compartir cuentan con reglas de desactivación y conservación.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Signal: privacidad del número de teléfono y nombres de usuario](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal: remitente sellado](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX: política de privacidad y condiciones de uso](https://simplex.chat/privacy/) y [Diseño del protocolo](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX: guía de privacidad y seguridad](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar: cómo funciona](https://briarproject.org/how-it-works/) y [Guía de inicio rápido](https://briarproject.org/quick-start/)
- [6] [OnionShare: diseño de seguridad](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — Uso avanzado e interfaz de línea de comandos](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — CLI oficial y uso](https://github.com/FiloSottile/age)
- [9] [Preguntas frecuentes de ExifTool — Eliminación segura de metadatos](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Arquitectura de Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — Autenticación HTTP](https://www.rfc-editor.org/rfc/rfc9577.html), y [RFC 9578 — Protocolos de emisión](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
