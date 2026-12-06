# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>Gatekeeper / Cuarentena / XProtect de macOS

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** es una función de seguridad desarrollada para los sistemas operativos Mac, diseñada para garantizar que los usuarios **solo ejecuten software de confianza** en sus sistemas. Funciona **validando el software** que los usuarios descargan e intentan abrir desde **fuentes ajenas al App Store**, como una aplicación, un complemento o un paquete de instalación.

El mecanismo clave de Gatekeeper reside en su proceso de **verificación** . Comprueba si el software descargado está **firmado por un desarrollador reconocido**, lo que garantiza su autenticidad. Además, comprueba si Apple ha **certificado el software**, confirmando que no contiene contenido malicioso conocido y que no ha sido manipulado después de la certificación.

Además, Gatekeeper refuerza el control y la seguridad del usuario al **pedirle que apruebe la apertura** del software descargado la primera vez. Esta medida de protección ayuda a evitar que los usuarios ejecuten inadvertidamente código ejecutable potencialmente dañino que podrían haber confundido con un archivo de datos inofensivo.

### <span class="translation-source-anchor" id="application-signatures"></span>Firmas de aplicaciones

Las firmas de aplicaciones, también conocidas como firmas de código, son un componente fundamental de la infraestructura de seguridad de Apple. Se utilizan para **verificar la identidad del autor del software** (el desarrollador) y garantizar que el código no se haya manipulado desde la última vez que se firmó.

Así es como funciona:

1. **Firma de la aplicación:** Cuando un desarrollador está listo para distribuir su aplicación, la **firma con una clave privada**. Esta clave privada está asociada a un **certificado que Apple emite al desarrollador** cuando se inscribe en el Programa para desarrolladores de Apple. El proceso de firma consiste en crear un hash criptográfico de todas las partes de la aplicación y cifrarlo con la clave privada del desarrollador.
2. **Distribución de la aplicación:** A continuación, la aplicación firmada se distribuye a los usuarios junto con el certificado del desarrollador, que contiene la clave pública correspondiente.
3. **Verificación de la aplicación:** Cuando un usuario descarga la aplicación e intenta ejecutarla, el sistema operativo de su Mac utiliza la clave pública del certificado del desarrollador para descifrar el hash. A continuación, vuelve a calcular el hash según el estado actual de la aplicación y lo compara con el hash descifrado. Si coinciden, significa que **la aplicación no se ha modificado** desde que el desarrollador la firmó, y el sistema permite ejecutarla.

Las firmas de aplicaciones son una parte esencial de la tecnología Gatekeeper de Apple. Cuando un usuario intenta **abrir una aplicación descargada de Internet**, Gatekeeper verifica la firma de la aplicación. Si está firmada con un certificado emitido por Apple a un desarrollador conocido y el código no ha sido manipulado, Gatekeeper permite ejecutar la aplicación. De lo contrario, bloquea la aplicación y avisa al usuario.

A partir de macOS Catalina, **Gatekeeper también comprueba si Apple ha certificado la aplicación** , lo que añade una capa adicional de seguridad. El proceso de certificación busca problemas de seguridad conocidos y código malicioso en la aplicación. Si supera estas comprobaciones, Apple añade a la aplicación un comprobante que Gatekeeper puede verificar.

#### <span class="translation-source-anchor" id="check-signatures"></span>Comprobar firmas

Al analizar una **muestra de malware** , siempre debes **comprobar la firma** del binario, ya que el **desarrollador** que lo firmó podría estar **relacionado** con el **malware.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Notarización

El proceso de notarización de Apple sirve como una protección adicional para proteger a los usuarios de software potencialmente dañino. Consiste en que el **desarrollador envíe su aplicación para que sea examinada** por el **servicio de notarización de Apple**, que no debe confundirse con la revisión de aplicaciones. Este servicio es un **sistema automatizado** que analiza el software enviado para detectar la presencia de **contenido malicioso** y posibles problemas con la firma de código.

Si el software **supera** esta inspección sin suscitar ninguna preocupación, el servicio de notarización genera un ticket de notarización. A continuación, el desarrollador debe **adjuntar este ticket a su software**, un proceso conocido como «grapado». Además, el ticket de notarización también se publica en línea, donde Gatekeeper, la tecnología de seguridad de Apple, puede acceder a él.

Cuando el usuario instala o ejecuta el software por primera vez, la existencia del ticket de notarización —ya sea grapado al ejecutable o disponible en línea— **informa a Gatekeeper de que Apple ha notariado el software**. Como resultado, Gatekeeper muestra un mensaje descriptivo en el diálogo de inicio inicial, indicando que Apple ha comprobado si el software contiene contenido malicioso. Este proceso aumenta así la confianza de los usuarios en la seguridad del software que instalan o ejecutan en sus sistemas.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl y syspolicyd

> [!CAUTION]
> Ten en cuenta que, a partir de Sequoia, **`spctl`** ya no permite modificar la configuración de Gatekeeper.

**`spctl`** es la herramienta de línea de comandos para enumerar e interactuar con Gatekeeper (con el demonio `syspolicyd` mediante mensajes XPC). Por ejemplo, es posible ver el **estado** de GateKeeper con:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Ten en cuenta que las comprobaciones de firmas de GateKeeper se realizan únicamente en **archivos con el atributo Quarantine**, no en todos los archivos.

GateKeeper comprobará si, según las **preferencias y la firma** , se puede ejecutar un binario:

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** es el demonio principal responsable de aplicar Gatekeeper. Mantiene una base de datos ubicada en `/var/db/SystemPolicy` y es posible encontrar el código que la sustenta [aquí](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) y la [plantilla SQL aquí](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Ten en cuenta que SIP no restringe la base de datos y que root puede escribir en ella; la base de datos `/var/db/.SystemPolicy-default` se utiliza como copia de seguridad original en caso de que la otra se corrompa.

Además, los paquetes **`/var/db/gke.bundle`** y **`/var/db/gkopaque.bundle`** contienen archivos con reglas que se insertan en la base de datos. Puedes consultar esta base de datos como root con:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** también expone un servidor XPC con distintas operaciones, como `assess`, `update`, `record` y `cancel`, a las que también se puede acceder mediante las API de **`Security.framework` y `SecAssessment*`** , y **`spctl`** se comunica de hecho con **`syspolicyd`** a través de XPC.

Observa que la primera regla terminaba en «**App Store**» y la segunda en «**Developer ID**», y que en la imagen anterior estaba **activada para ejecutar apps de App Store y de desarrolladores identificados**.\
Si **modificas** esa configuración a App Store, las reglas de «**Developer ID notarizado» desaparecerán**.

También hay miles de reglas de **tipo GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Son hashes que provienen de:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

O puedes enumerar la información anterior con:

```bash
sudo spctl --list
```

Las opciones **`--master-disable`** y **`--global-disable`** de **`spctl`** desactivan por completo **estas comprobaciones de firma** :

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Cuando está completamente activada, aparece una nueva opción:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Es posible **comprobar si Gatekeeper permitirá una app** con:

```bash
spctl --assess -v /Applications/App.app
```

En macOS 14 y versiones posteriores, **`syspolicy_check`** es una comprobación previa a la distribución de nivel superior útil para un paquete de aplicación. Proporciona diagnósticos de ejecución confiable más prácticos que el resultado simple de `spctl`, aunque Apple sigue recomendando probar el proceso real de descarga, extracción y primer inicio, ya que también comprueba la propagación de la cuarentena.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Es posible añadir nuevas reglas a Gatekeeper para permitir la ejecución de ciertas apps con:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

En cuanto a las **extensiones del kernel**, la carpeta `/var/db/SystemPolicyConfiguration` contiene archivos con listas de kexts que pueden cargarse. Además, `spctl` tiene el derecho `com.apple.private.iokit.nvram-csr` porque puede añadir nuevas extensiones del kernel preaprobadas, que también deben guardarse en la NVRAM con una clave `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Administrar Gatekeeper en macOS 15 (Sequoia) y versiones posteriores

- Se eliminó la opción de omisión de Finder que llevaba mucho tiempo disponible: **Ctrl+Abrir / clic derecho → Abrir** . Los usuarios deben permitir explícitamente una app bloqueada desde **Configuración del Sistema → Privacidad y seguridad → Abrir de todos modos** después del primer diálogo de bloqueo.<sup>[[4]](#references)</sup>
- Ya no se aceptan `spctl --master-disable/--global-disable` como cambios de política desatendidos. Las operaciones que modifican la base de datos de reglas o el estado global de evaluación están obsoletas; por tanto, usa `spctl` para la evaluación y configura la aplicación de políticas mediante la interfaz de usuario o MDM.

A partir de macOS 15 Sequoia, los usuarios finales ya no pueden cambiar la política de Gatekeeper desde `spctl`. La administración se realiza desde Configuración del Sistema o implementando un perfil de configuración MDM con la carga `com.apple.systempolicy.control`. Fragmento de ejemplo de perfil para permitir App Store y desarrolladores identificados (pero no «Cualquier sitio»):

<details>
<summary>Perfil MDM para permitir App Store y desarrolladores identificados</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Archivos en cuarentena

Al **descargar** una aplicación o un archivo, ciertas **aplicaciones** de macOS, como los navegadores web o los clientes de correo electrónico, **añaden un atributo extendido al archivo**, conocido comúnmente como «**marca de cuarentena**», al archivo descargado. Este atributo sirve como medida de seguridad para **marcar el archivo** como procedente de una fuente no confiable (Internet) y potencialmente peligroso. Sin embargo, no todas las aplicaciones adjuntan este atributo; por ejemplo, el software cliente de BitTorrent suele omitir este proceso.

**La presencia de una marca de cuarentena alerta a la función de seguridad Gatekeeper de macOS cuando un usuario intenta ejecutar el archivo**.

En los casos en que **no está presente la marca de cuarentena** (como ocurre con los archivos descargados mediante algunos clientes de BitTorrent), es posible que no se realicen las **comprobaciones** de Gatekeeper. Por lo tanto, los usuarios deben tener cuidado al abrir archivos descargados de fuentes menos seguras o desconocidas.

> [!NOTE] > **Comprobar** la **validez** de las firmas de código es un proceso que consume **muchos recursos** e incluye generar **hashes** criptográficos del código y de todos los recursos incluidos en él. Además, comprobar la validez del certificado implica realizar una **comprobación en línea** en los servidores de Apple para ver si se ha revocado después de su emisión. Por estos motivos, **no resulta práctico comprobar por completo la firma del código y la notarización cada vez que se inicia una aplicación**.
>
> Por lo tanto, estas comprobaciones **solo se realizan al ejecutar aplicaciones con el atributo de cuarentena.**

> [!WARNING]
> Este atributo debe **establecerlo la aplicación que crea o descarga** el archivo.
>
> Sin embargo, los archivos creados en un entorno aislado tendrán este atributo. Y las aplicaciones que no se ejecutan en un entorno aislado pueden establecerlo ellas mismas o especificar la clave [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) en el **Info.plist** , lo que hará que el sistema establezca el atributo extendido `com.apple.quarantine` en los archivos creados,

Además, todos los archivos creados por un proceso que llama a **`qtn_proc_apply_to_self`** quedan en cuarentena. También, la API **`qtn_file_apply_to_path`** añade el atributo de cuarentena a una ruta de archivo especificada.

Es posible **comprobar su estado y activarlo o desactivarlo** (se requieren permisos de root) con:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

También puedes **averiguar si un archivo tiene el atributo extendido de cuarentena** con:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Comprueba el **valor** de los **atributos** **extendidos** y averigua qué aplicación escribió el atributo de cuarentena con:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

De hecho, un proceso «podría establecer marcas de cuarentena en los archivos que crea» (ya intenté aplicar la marca USER_APPROVED a un archivo creado, pero no se aplica):

<details>

<summary>Código fuente: aplicar marcas de cuarentena</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Y **elimina** ese atributo con:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Y encuentra todos los archivos en cuarentena con:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

La información de cuarentena también se almacena en una base de datos central administrada por LaunchServices en **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , lo que permite a la interfaz gráfica obtener datos sobre el origen de los archivos. Además, las aplicaciones que quieran ocultar su origen pueden sobrescribir esta información. Además, esto se puede hacer desde las API de LaunchServices.

#### **libquarantine.dylib**

Esta biblioteca exporta varias funciones que permiten manipular los campos de atributos extendidos.

Las API `qtn_file_*` se ocupan de las políticas de cuarentena de archivos; las API `qtn_proc_*` se aplican a los procesos (archivos creados por el proceso). Las funciones no exportadas `__qtn_syscall_quarantine*` son las que aplican las políticas y llaman a `mac_syscall` con "Quarantine" como primer argumento, que envía las solicitudes a `Quarantine.kext`.

#### **Quarantine.kext**

La extensión del kernel solo está disponible a través de la **caché del kernel del sistema**; sin embargo, _puedes_ descargar el **Kit de depuración del kernel desde** [**https://developer.apple.com/**](https://developer.apple.com/), que incluirá una versión de la extensión con símbolos.

Esta Kext se conectará mediante MACF a varias llamadas para interceptar todos los eventos del ciclo de vida de los archivos: creación, apertura, cambio de nombre, creación de enlaces duros... incluso `setxattr`, para impedir que establezca el atributo extendido `com.apple.quarantine`.

También utiliza un par de MIB:

- `security.mac.qtn.sandbox_enforce`: aplica la cuarentena junto con Sandbox
- `security.mac.qtn.user_approved_exec`: los procesos en cuarentena solo pueden ejecutar archivos aprobados

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Atributo extendido de procedencia (Ventura y versiones posteriores)

macOS 13 Ventura introdujo un mecanismo de procedencia independiente, que se completa la primera vez que se permite ejecutar una app en cuarentena.<sup>[[2]](#references)</sup> Se crean dos artefactos:

- El atributo extendido `com.apple.provenance` en el directorio del paquete `.app` (un valor binario de tamaño fijo que contiene una clave principal y marcas).
- Una fila en la tabla `provenance_tracking` de la base de datos ExecPolicy, en `/var/db/SystemPolicyConfiguration/ExecPolicy/`, donde se almacenan el cdhash y los metadatos de la app.

Uso práctico:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect es una función **antimalware** integrada en macOS. XProtect **comprueba cada aplicación cuando se inicia por primera vez o se modifica, comparándola con su base de datos** de malware conocido y tipos de archivo no seguros. Cuando descargas un archivo con determinadas apps, como Safari, Mail o Mensajes, XProtect lo analiza automáticamente. Si coincide con algún malware conocido de su base de datos, XProtect **impedirá que se ejecute el archivo** y te alertará de la amenaza.

Apple **actualiza periódicamente** la base de datos de XProtect con nuevas definiciones de malware, y estas actualizaciones se descargan e instalan automáticamente en tu Mac. Así, XProtect siempre está al día respecto de las amenazas conocidas más recientes.

Sin embargo, cabe señalar que **XProtect no es una solución antivirus completa**. Solo busca una lista específica de amenazas conocidas y no realiza análisis en tiempo real como la mayoría de los programas antivirus.

Puedes obtener información sobre la actualización más reciente de XProtect ejecutando:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect se encuentra en una ubicación protegida por SIP en **/Library/Apple/System/Library/CoreServices/XProtect.bundle** ; dentro del paquete puedes encontrar información que utiliza XProtect:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Permite que el código con esos cdhashes use derechos heredados.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: Lista de plugins y extensiones cuya carga está prohibida, identificados por BundleID y TeamID, o que indican una versión mínima.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Reglas Yara para detectar malware.
- **`XProtect.bundle/Contents/Resources/gk.db`**: base de datos SQLite3 con hashes de aplicaciones bloqueadas y TeamIDs.

Ten en cuenta que hay otra app en **`/Library/Apple/System/Library/CoreServices/XProtect.app`** relacionada con XProtect que no interviene en el proceso de Gatekeeper.

> XProtect Remediator: En las versiones modernas de macOS, Apple incluye escáneres bajo demanda (XProtect Remediator) que se ejecutan periódicamente mediante launchd para detectar y remediar familias de malware. Puedes observar estos análisis en los registros unificados:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>No es Gatekeeper

> [!CAUTION]
> Ten en cuenta que Gatekeeper **no se ejecuta cada vez** que ejecutas una aplicación; solo _**AppleMobileFileIntegrity**_ (AMFI) **verificará las firmas del código ejecutable** cuando ejecutes una app que Gatekeeper ya haya ejecutado y verificado.

Por lo tanto, antes era posible ejecutar una app para que Gatekeeper la almacenara en caché y luego **modificar archivos de la aplicación que no fueran ejecutables** (como archivos asar de Electron o NIB) y, si no había otras protecciones, la aplicación se **ejecutaba** con las adiciones **maliciosas** .

Sin embargo, ahora esto no es posible porque macOS **impide modificar archivos** dentro de los paquetes de aplicaciones. Así que, si pruebas el ataque [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), comprobarás que ya no es posible aprovecharlo porque, después de ejecutar la app para que Gatekeeper la almacene en caché, no podrás modificar el paquete. Y si, por ejemplo, cambias el nombre del directorio Contents a NotCon (como se indica en el exploit) y luego ejecutas el binario principal de la app para que Gatekeeper lo almacene en caché, se producirá un error y no se ejecutará.

Para una prueba de dylib-hijack en una app descargada que depende de conservar rutas relativas externas, consulta [ejecutable con enlace simbólico y App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Elusión de Gatekeeper

Cualquier forma de eludir Gatekeeper (conseguir que el usuario descargue algo y lo ejecute cuando Gatekeeper debería impedirlo) se considera una vulnerabilidad de macOS. Estas son algunas CVE asignadas a técnicas que permitían eludir Gatekeeper en el pasado:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Se observó que, si se utiliza **Archive Utility** para extraer archivos, los archivos con **rutas de más de 886 caracteres** no reciben el atributo extendido com.apple.quarantine. Esto permite inadvertidamente que dichos archivos **eludan** las comprobaciones de seguridad de Gatekeeper.<sup>[[5]](#references)</sup>

Consulta el [**informe original**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810) para obtener más información.<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Cuando se crea una aplicación con **Automator**, la información sobre lo que debe ejecutar se encuentra en `application.app/Contents/document.wflow`, no en el ejecutable. El ejecutable es solo un binario genérico de Automator llamado **Automator Application Stub**.

Por lo tanto, podrías hacer que `application.app/Contents/MacOS/Automator\ Application\ Stub` **apuntara mediante un enlace simbólico a otro Automator Application Stub del sistema** y ejecutaría lo que contiene `document.wflow` (tu script) **sin activar Gatekeeper** , porque el ejecutable real no tiene el atributo extendido de cuarentena.<sup>[[6]](#references)</sup>

Ejemplo de ubicación esperada: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Consulta el [**informe original**](https://ronmasas.com/posts/bypass-macos-gatekeeper) para obtener más información.<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

En esta elusión, se creó un archivo zip con una aplicación, empezando la compresión desde `application.app/Contents` en lugar de `application.app`. Por lo tanto, el **atributo de cuarentena** se aplicó a todos los **archivos de `application.app/Contents`** , pero **no a `application.app`**, que era lo que Gatekeeper comprobaba, así que se eludió Gatekeeper porque, cuando se activó `application.app`, **no tenía el atributo de cuarentena.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Consulta el [**informe original**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/) para obtener más información.<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Aunque los componentes son diferentes, la explotación de esta vulnerabilidad es muy similar a la anterior. En este caso, generaremos un Apple Archive a partir de **`application.app/Contents`** , de modo que **`application.app` no obtendrá el atributo de cuarentena** al descomprimirse con **Archive Utility**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Consulta el [**informe original**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/) para obtener más información.<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

La ACL **`writeextattr`** se puede usar para impedir que se escriba un atributo en un archivo:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Para ver el mecanismo `com.apple.acl.text`/AppleDouble y una reproducción completa del archivo sidecar, consulta [Reproducción de la elusión de cuarentena de ACL de AppleDouble](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). La variante de ZIP de aplicación de Gatekeeper usa la siguiente secuencia:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Consulta el [**informe original**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/) para obtener más información.<sup>[[9]](#references)</sup>

Ten en cuenta que esto también podría explotarse con AppleArchives:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Se descubrió que **Google Chrome no establecía el atributo de cuarentena** en los archivos descargados debido a algunos problemas internos de macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble almacena los atributos de un archivo en un archivo independiente cuyo nombre empieza por `._`; esto ayuda a copiar los atributos de los archivos **entre equipos macOS**. Sin embargo, después de descomprimir un archivo AppleDouble, el archivo que empieza por `._` **no recibía el atributo de cuarentena**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Poder crear un archivo al que no se le establezca el atributo de cuarentena, era **posible eludir Gatekeeper.** El truco consistía en **crear una aplicación de archivo DMG** usando la convención de nombres de AppleDouble (empezar con `._`) y crear un **archivo visible como enlace simbólico a este archivo oculto** sin el atributo de cuarentena.\
Cuando se **ejecuta el archivo DMG**, al no tener un atributo de cuarentena, **elude Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple corrigió un error lógico de LaunchServices en macOS Sonoma 14.0 mediante comprobaciones mejoradas. El aviso público solo indica que una app podía eludir Gatekeeper, así que no deduzcas un formato de transporte o una cadena de explotación específicos basándote únicamente en la entrada de la CVE.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Una elusión de Gatekeeper en macOS 14.4 (publicado en marzo de 2024), causada por el tratamiento que `libarchive` hacía de archivos ZIP maliciosos, permitió que las apps evadieran la evaluación. Actualiza a la versión 14.4 o posterior, donde Apple corrigió el problema.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Un **flujo de trabajo de Acción rápida de Automator** integrado en una app descargada podía activarse sin la evaluación de Gatekeeper, porque los flujos de trabajo se trataban como datos y el ayudante de Automator los ejecutaba fuera del proceso normal del aviso de notarización. Por lo tanto, un `.app` manipulado que incluyera una Acción rápida que ejecutara un script de shell (por ejemplo, dentro de `Contents/PlugIns/*.workflow/Contents/document.wflow`) podía ejecutarse inmediatamente al iniciarse. Apple añadió un diálogo de consentimiento adicional y corrigió la ruta de evaluación en Ventura **13.7**, Sonoma **14.7** y Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Fallos de propagación de cuarentena en los límites de extracción y copia

Un estudio de 2024 detectó brechas de propagación en las versiones analizadas de iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) y 7z Utility (DMG/ZIP/7Z); también observó que el atributo se perdía al copiar desde el host a la máquina virtual con VMware Tools. Varios proveedores anunciaron posteriormente que habían corregido los problemas, así que considera estos nombres como pistas para **volver a probar versiones específicas**, no como una lista permanente de software vulnerable. El mismo problema de límite de confianza se aplica a los flujos de trabajo nativos de Unix: `curl`/`scp` no añaden la cuarentena, y `tar`/`unzip` en la línea de comandos no la heredan automáticamente de un archivo contenedor.<sup>[[15]](#references)</sup>

Para las pruebas ofensivas, compara el archivo contenedor y la app final después de **cada** transición entre navegador, cliente de correo, archivo comprimido, imagen de disco, sincronización en la nube, carpeta compartida y copia a una máquina virtual. Un rechazo explícito de `spctl` no repara la ausencia de un xattr: sin cuarentena, es posible que la ruta normal de Gatekeeper al abrir por primera vez ni siquiera solicite esa evaluación.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (de esta [charla](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Crea un directorio que contenga una app.
- Añade uchg a la app.
- Comprime la app en un archivo tar.gz.
- Envía el archivo tar.gz a una víctima.
- La víctima abre el archivo tar.gz y ejecuta la app.
- Gatekeeper no comprueba la app.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Evitar el xattr de cuarentena

En un paquete ".app", si no se le añade el xattr de cuarentena, al ejecutarlo **Gatekeeper no se activará**.

Consulta [Trucos de macOS FS](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) para encontrar primitivas basadas en el sistema de archivos, indicadores, ACL y AppleDouble que pueden impedir o descartar atributos extendidos.





## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Seguridad de plataformas Apple: Acerca del contenido de seguridad de macOS Sonoma 14.4 (incluye CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Cómo macOS realiza ahora el seguimiento de la procedencia de las apps](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: Acerca del contenido de seguridad de macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia elimina el bypass de Gatekeeper mediante «Abrir» con Control-clic](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: El descubrimiento de CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990, cómo eludir Gatekeeper de macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs identifica una vulnerabilidad de Safari que permite eludir Gatekeeper](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs identifica una vulnerabilidad en la Utilidad de Archivos de macOS que permite eludir Gatekeeper (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [El talón de Aquiles de Gatekeeper: descubriendo una vulnerabilidad de macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: descubrimiento de una forma de eludir Gatekeeper (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Cómo encontrar y denunciar un exploit para eludir Gatekeeper con ayuda de Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: Cómo eludir los mecanismos de seguridad y privacidad de macOS: de Gatekeeper a la protección de la integridad del sistema (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: información sobre el contenido de seguridad de macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Foros para desarrolladores de Apple: cómo probar un producto notariado](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: cómo eludir Gatekeeper: descubrir las debilidades de un mecanismo de seguridad de macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
