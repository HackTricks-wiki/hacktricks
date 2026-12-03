# <span class="translation-source-anchor" id="macos-security-protections"></span>Protecciones de seguridad de macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper suele referirse a la combinación de **cuarentena + Gatekeeper + XProtect**, tres módulos de seguridad de macOS que intentan **impedir que los usuarios ejecuten software potencialmente malicioso descargado**.

Más información en:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Procesos limitantes

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Protección de la integridad del sistema


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Entorno aislado

El sandbox de macOS **limita las aplicaciones** que se ejecutan en él a las **acciones permitidas especificadas en el perfil de sandbox** con el que se ejecuta la aplicación. Esto ayuda a garantizar que **la aplicación solo acceda a los recursos previstos**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Transparencia, consentimiento y control**

**TCC (Transparencia, consentimiento y control)** es un marco de seguridad. Está diseñado para **gestionar los permisos** de las aplicaciones, regulando específicamente su acceso a funciones sensibles. Esto incluye elementos como **los servicios de ubicación, los contactos, las fotos, el micrófono, la cámara, la accesibilidad y el acceso completo al disco**. TCC garantiza que las aplicaciones solo puedan acceder a estas funciones tras obtener el consentimiento explícito del usuario, lo que refuerza la privacidad y el control sobre los datos personales.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Restricciones de inicio/entorno y caché de confianza

Las restricciones de inicio en macOS son una función de seguridad que permite **regular el inicio de procesos** al definir **quién puede iniciar** un proceso, **cómo** y **desde dónde**. Introducidas en macOS Ventura, clasifican los binarios del sistema en categorías de restricciones dentro de una **caché de confianza**. Cada binario ejecutable tiene **reglas** establecidas para su **inicio**, incluidas las restricciones de **sí mismo**, **proceso principal** y **proceso responsable** . Ampliadas a las aplicaciones de terceros como restricciones de **entorno** en macOS Sonoma, estas funciones ayudan a mitigar posibles vulnerabilidades del sistema al regir las condiciones de inicio de los procesos.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Herramienta de eliminación de malware

La Herramienta de eliminación de malware (MRT) es otra parte de la infraestructura de seguridad de macOS. Como su nombre indica, la función principal de MRT es **eliminar el malware conocido de los sistemas infectados**.

Una vez que se detecta malware en un Mac (ya sea mediante XProtect o por otros medios), MRT puede utilizarse para **eliminarlo** automáticamente. MRT funciona silenciosamente en segundo plano y suele ejecutarse cada vez que se actualiza el sistema o se descarga una nueva definición de malware (parece que las reglas que MRT utiliza para detectar malware están dentro del binario).

Aunque XProtect y MRT forman parte de las medidas de seguridad de macOS, cumplen funciones distintas:

- **XProtect** es una herramienta preventiva. **Comprueba los archivos mientras se descargan** (mediante determinadas aplicaciones) y, si detecta algún tipo de malware conocido, **impide que se abra el archivo**, evitando así que el malware infecte el sistema desde el principio.
- **MRT**, por otro lado, es una **herramienta reactiva**. Actúa después de que se haya detectado malware en un sistema, con el objetivo de eliminar el software malicioso y limpiar el sistema.

La aplicación MRT se encuentra en **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Administración de tareas en segundo plano

**macOS** ahora **avisa** cada vez que una herramienta utiliza una **técnica para mantener la ejecución del código** bien conocida (como los elementos de inicio de sesión, los daemons...), para que el usuario sepa mejor **qué software permanece activo**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Esto se ejecuta mediante un **daemon** ubicado en `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` y el **agente** en `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

**`backgroundtaskmanagementd`** detecta que algo se ha instalado en una carpeta persistente **obteniendo los FSEvents** y creando **controladores** para ellos.<sup>[[1]](#references)</sup>

Además, hay un archivo plist que contiene **aplicaciones conocidas** que suelen mantenerse activas y que Apple mantiene; se encuentra en: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Enumeración

Es posible **enumerar todos** los elementos en segundo plano configurados con la herramienta de línea de comandos de Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Además, también es posible mostrar esta información con [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Esta información se almacena en **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** y Terminal necesita FDA.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Manipular BTM

Cuando se detecta una nueva persistencia, se genera un evento de tipo **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Así que cualquier forma de **impedir** que se envíe este **evento** o que el **agente avise** al usuario ayudará a un atacante a _**eludir**_ BTM.<sup>[[1]](#references)</sup>

- **Restablecer la base de datos**: ejecutar el siguiente comando restablece la base de datos (que debería volver a crearse desde cero). Sin embargo, después de hacerlo, **no aparecerán nuevas alertas de persistencia hasta que se reinicie el sistema**.<sup>[[1]](#references)</sup>
  - Se requieren privilegios de **root** .

```bash
# Reset the database
sfltool resettbtm
```

- **Detener el agente**: es posible enviar una señal de detención al agente para que **no avise al usuario** cuando se detecten nuevos elementos.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Error**: si el **proceso que creó la persistencia termina inmediatamente después**, el daemon intenta **obtener información** sobre él, **falla**, y **no puede enviar el evento** que indica que un nuevo elemento permanece activo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [OBTS v6.0: «Desmitificar (y eludir) la administración de tareas en segundo plano de macOS» - Patrick Wardle y Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Nueva herramienta para desarrolladores: «DumpBTM» - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Administrar los elementos de inicio de sesión y las tareas en segundo plano en Mac - Implementación de plataformas de Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
