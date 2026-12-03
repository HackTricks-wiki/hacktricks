# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Seguridad de macOS y escalada de privilegios

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Conceptos básicos de macOS

Si no conoces macOS, empieza por los conceptos básicos y consulta las referencias sobre respuesta a incidentes, análisis de malware y comandos que se indican a continuación.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- **Archivos y permisos** especiales de macOS:


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- **Usuarios** comunes de macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- La **arquitectura** del **kernel**


{{#ref}}
mac-os-architecture/
{{#endref}}

- **Servicios de red y protocolos** comunes de macOS


{{#ref}}
macos-protocols.md
{{#endref}}

- macOS de **código abierto** : [https://opensource.apple.com/](https://opensource.apple.com/)
  - Para descargar un `tar.gz`, cambia una URL como [https://opensource.apple.com/**source**/dyld/](https://opensource.apple.com/source/dyld/) por [https://opensource.apple.com/**tarballs**/dyld/**dyld-852.2.tar.gz**](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM de macOS

En entornos corporativos, los sistemas macOS suelen administrarse mediante la gestión de dispositivos móviles (MDM). Por lo tanto, desde la perspectiva de un atacante, es útil entender cómo funciona MDM:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS: inspección, depuración y fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Protecciones de seguridad de macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Superficie de ataque

### <span class="translation-source-anchor" id="file-permissions"></span>Permisos de archivos

Si un **proceso que se ejecuta como root escribe** un archivo que un usuario puede controlar, este podría aprovecharlo para **escalar privilegios**.\
Esto podría ocurrir en las siguientes situaciones:

- El archivo utilizado ya lo había creado un usuario (pertenece al usuario)
- El usuario puede escribir en el archivo utilizado gracias a un grupo
- El archivo utilizado está dentro de un directorio propiedad del usuario (el usuario podría crear el archivo)
- El archivo utilizado está dentro de un directorio propiedad de root, pero el usuario tiene acceso de escritura gracias a un grupo (el usuario podría crear el archivo)

Poder **crear un archivo** que va a **utilizar root** permite al usuario **aprovechar su contenido** o incluso crear **enlaces simbólicos o duros** para que apunte a otro lugar.

Para este tipo de vulnerabilidades, no olvides **comprobar los instaladores `.pkg` vulnerables**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Controladores de archivos por extensión y de esquemas de URL

Las aplicaciones inesperadas registradas para extensiones de archivo o esquemas de URL pueden ofrecer superficies de ataque útiles u oportunidades para secuestrar controladores.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Escalada de privilegios de TCC / SIP en macOS

En macOS, las **aplicaciones y los binarios pueden tener permisos** para acceder a carpetas o ajustes que les otorgan más privilegios que a otros.

Por lo tanto, un atacante que quiera comprometer con éxito un equipo macOS deberá **escalar sus privilegios de TCC** (o incluso **eludir SIP**, según sus necesidades).

Estos privilegios suelen concederse mediante **derechos** de firma de código o mediante el acceso aprobado por el usuario que se registra en las **bases de datos de TCC**. Algunos privilegios también pueden heredarse de un proceso principal, según la cadena de protección y ejecución.<sup>[[5]](#references)</sup>

Sigue estos enlaces para conocer formas de [**escalar los privilegios de TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**eludir TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), y entender cómo se ha [**eludido SIP**](macos-security-protections/macos-sip.md#sip-bypasses) en el pasado.

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Escalada de privilegios tradicional en macOS

Desde la perspectiva de un equipo rojo, escalar a root es otro objetivo importante. La siguiente página cubre enfoques habituales:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Cumplimiento normativo de macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Respuesta a incidentes en OS X: scripting y análisis](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [El arte del malware para Mac, vol. 1: análisis](https://taomm.org/)
- [3] [NicolasGrimonpont/Hoja de trucos: comandos y herramientas de seguridad para macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne: recursos de seguridad para macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022: Seguridad local en macOS: escapar del entorno aislado y eludir TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)

{{#include ../../banners/hacktricks-training.md}}
