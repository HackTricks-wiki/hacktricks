# <span class="translation-source-anchor" id="macos-red-teaming"></span>Red Teaming en macOS

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="abusing-mdms"></span>Abuso de los MDM

- JAMF Pro: `jamf checkJSSConnection`
- Kandji

Si consigues **comprometer credenciales de administrador** para acceder a la plataforma de gestión, **potencialmente puedes comprometer todos los ordenadores** distribuyendo tu malware en ellos.

Para hacer Red Teaming en entornos macOS, se recomienda encarecidamente comprender cómo funcionan los MDM:


{{#ref}}
macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="using-mdm-as-a-c2"></span>Usar un MDM como C2

Un MDM tendrá permiso para instalar, consultar o eliminar perfiles, instalar aplicaciones, crear cuentas de administrador local, establecer la contraseña del firmware, cambiar la clave de FileVault...

Para ejecutar tu propio MDM, necesitas **que un proveedor firme tu CSR**, lo que podrías intentar conseguir con [**https://mdmcert.download/**](https://mdmcert.download/). Y para ejecutar tu propio MDM en dispositivos Apple, puedes usar [**MicroMDM**](https://github.com/micromdm/micromdm).

La inscripción en un MDM **no** convierte automáticamente el certificado TLS del servidor de gestión en una CA de confianza ni otorga una identidad de firma de aplicaciones. Si el servidor utiliza una CA privada, sus certificados raíz e intermedios deben incluirse en el perfil de inscripción o en un perfil de confianza independiente. La identidad de cliente utilizada para la autenticación MDM es un certificado distinto.<sup>[[7]](#references)</sup>

Un perfil de inscripción MDM descargado (`.mobileconfig`) debe abrirse y aprobarse en **Ajustes del Sistema → General → Gestión de dispositivos**. Colocarlo en un `.pkg` instalado como root o en un ZIP abierto con Safari no inscribe silenciosamente un Mac actual. Consulta [el comportamiento de los perfiles de configuración](../macos-auto-start-locations.md#configuration-profiles-mobileconfig).<sup>[[8]](#references)</sup>

La inscripción automatizada de dispositivos durante el Asistente de Configuración es un flujo independiente. Consulta [la inscripción fraudulenta de un dispositivo de otra organización](macos-mdm/enrolling-devices-in-other-organisations.md) para conocer sus distintos requisitos previos.<sup>[[9]](#references)</sup>

El **agente Orthrus de Mythic** utiliza esta técnica.

### <span class="translation-source-anchor" id="deploying-a-package-through-a-controlled-mdm"></span>Implementación de un paquete mediante un MDM controlado

En un **Mac supervisado con macOS 26 o posterior**, el control del servicio MDM permite una declaración `com.apple.configuration.package` en el ámbito del sistema.<sup>[[10]](#references)</sup> El paquete debe tener una firma que el dispositivo pueda verificar, pero su aplicación no necesita una firma Developer ID independiente: Gatekeeper no comprueba las aplicaciones instaladas mediante la gestión de dispositivos.<sup>[[11]](#references)</sup> Un certificado TLS de servidor de confianza por sí solo no proporciona la clave privada ni el uso de firma que necesita el operador para esa firma del paquete.<sup>[[11]](#references)[[12]](#references)</sup>

Crea un paquete de prueba firmado, calcula su resumen y publica tanto el paquete como un plist `ManifestURL` mediante HTTPS. El manifiesto necesita un recurso `software-package` con su URL y SHA-256, además de un `bundle-identifier` y un `bundle-version` únicos.<sup>[[11]](#references)</sup> Después, envía una declaración de paquete con esa URL de manifiesto y establece `InstallBehavior.Install` en `Required`; comprueba el elemento de estado `package.list` para verificar la instalación o detectar errores.<sup>[[10]](#references)[[11]](#references)</sup>

```bash
pkgbuild --component ./Test.app --install-location /Applications --sign "Package Signing Certificate" ./Test.pkg
shasum -a 256 ./Test.pkg
```

Una declaración mínima de instalación obligatoria, enviada a través del servicio MDM, tiene este aspecto (sustituye la URL y ambos UUID).<sup>[[10]](#references)</sup>

```json
{
  "Type": "com.apple.configuration.package",
  "Identifier": "11111111-1111-4111-8111-111111111111",
  "ServerToken": "22222222-2222-4222-8222-222222222222",
  "Payload": {
    "ManifestURL": "https://mdm.example.org/TestPackage.plist",
    "InstallBehavior": {"Install": "Required"}
  }
}
```

### <span class="translation-source-anchor" id="abusing-jamf-pro"></span>Abuso de JAMF PRO

JAMF puede ejecutar **scripts personalizados** (scripts desarrollados por el administrador del sistema), **cargas útiles nativas** (creación de cuentas locales, establecer la contraseña EFI, supervisión de archivos/procesos...) y **MDM** (configuraciones de dispositivos, certificados de dispositivos...).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="jamf-self-enrolment"></span>Inscripción automática en JAMF

Ve a una página como `https://<company-name>.jamfcloud.com/enroll/` para comprobar si tienen **la inscripción automática habilitada**. Si la tienen, es posible que **solicite credenciales para acceder**.

Puedes usar el script [**JamfSniper.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfSniper.py) para realizar un ataque de rociado de contraseñas.

Además, después de encontrar credenciales válidas, podrías hacer fuerza bruta contra otros nombres de usuario con el siguiente formulario:

![Abuso de JAMF PRO - Inscripción automática en JAMF: Además, después de encontrar credenciales válidas, podrías hacer fuerza bruta contra otros nombres de usuario con el siguiente formulario](<../../images/image (107).png>)

#### <span class="translation-source-anchor" id="jamf-device-authentication"></span>Autenticación de dispositivos JAMF

<figure><img src="../../images/image (167).png" alt=""><figcaption></figcaption></figure>

El binario **`jamf`** contenía el secreto para abrir el llavero, que en el momento del descubrimiento era **compartido** por todos, y era: **`jk23ucnq91jfu9aj`**.<sup>[[5]](#references)</sup>\
Además, jamf **persiste** como **LaunchDaemon** en **`/Library/LaunchAgents/com.jamf.management.agent.plist`**

#### <span class="translation-source-anchor" id="jamf-device-takeover"></span>Secuestro de dispositivos JAMF

La **URL** del **JSS** (Jamf Software Server) que **`jamf`** utilizará se encuentra en **`/Library/Preferences/com.jamfsoftware.jamf.plist`**.\
Este archivo contiene básicamente la URL:

```bash
plutil -convert xml1 -o - /Library/Preferences/com.jamfsoftware.jamf.plist

[...]
	<key>is_virtual_machine</key>
	<false/>
	<key>jss_url</key>
	<string>https://subdomain-company.jamfcloud.com/</string>
	<key>last_management_framework_change_id</key>
	<integer>4</integer>
[...]
```

Por lo tanto, un atacante podría instalar un paquete malicioso (`pkg`) que **sobrescriba este archivo** al instalarse, configurando la **URL de un agente de Typhon que escucha en Mythic C2** , para así poder abusar de JAMF como C2.

```bash
# After changing the URL you could wait for it to be reloaded or execute:
sudo jamf policy -id 0

# TODO: There is an ID, maybe it's possible to have the real jamf connection and another one to the C2
```

#### <span class="translation-source-anchor" id="jamf-impersonation"></span>Suplantación de identidad en JAMF

Para **suplantar la comunicación** entre un dispositivo y JMF, necesitas:

- El **UUID** del dispositivo: `ioreg -d2 -c IOPlatformExpertDevice | awk -F" '/IOPlatformUUID/{print $(NF-1)}'`
- El **llavero de JAMF** de: `/Library/Application\ Support/Jamf/JAMF.keychain`, que contiene el certificado del dispositivo

Con esta información, **crea una VM** con el **UUID** de hardware **robado** y con **SIP deshabilitado**, instala el **llavero de JAMF** , **intercepta** el **agente** de Jamf y roba su información.

#### <span class="translation-source-anchor" id="secrets-stealing"></span>Robo de secretos

<figure><img src="../../images/image (1025).png" alt=""><figcaption><p>a</p></figcaption></figure>

También puedes supervisar la ubicación `/Library/Application Support/Jamf/tmp/` en busca de **scripts personalizados** que los administradores quieran ejecutar mediante Jamf, ya que se **colocan aquí, se ejecutan y se eliminan**. Estos scripts **podrían contener credenciales**.

Sin embargo, las **credenciales** podrían pasarse a estos scripts como **parámetros**, por lo que habría que supervisar `ps aux | grep -i jamf` (incluso sin ser root).

El script [**JamfExplorer.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfExplorer.py) puede detectar cuándo se añaden archivos nuevos y cuándo aparecen nuevos argumentos de proceso.

### <span class="translation-source-anchor" id="macos-remote-access"></span>Acceso remoto a macOS

Y también sobre los **protocolos** de **red** «especiales» de **macOS** :


{{#ref}}
../macos-security-and-privilege-escalation/macos-protocols.md
{{#endref}}

## Active Directory

En algunas ocasiones encontrarás que el **equipo macOS está conectado a un AD**. En este escenario, deberías intentar **enumerar** Active Directory como sueles hacerlo. Encontrarás **ayuda** en las siguientes páginas:


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}


{{#ref}}
../../windows-hardening/active-directory-methodology/
{{#endref}}


{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/
{{#endref}}

Una **herramienta local de macOS** que también puede ayudarte es `dscl`:

```bash
dscl "/Active Directory/[Domain]/All Domains" ls /
```

También hay algunas herramientas preparadas para macOS que permiten enumerar automáticamente el AD e interactuar con Kerberos:

- [**Machound**](https://github.com/XMCyber/MacHound): MacHound es una extensión de la herramienta de auditoría Bloodhound que permite recopilar e incorporar relaciones de Active Directory en hosts macOS.<sup>[[2]](#references)</sup>
- [**Bifrost**](https://github.com/its-a-feature/bifrost): Bifrost es un proyecto de Objective-C diseñado para interactuar con las API krb5 de Heimdal en macOS. El objetivo del proyecto es permitir realizar mejores pruebas de seguridad de Kerberos en dispositivos macOS mediante API nativas, sin requerir ningún otro framework o paquete en el objetivo.
- [**Orchard**](https://github.com/its-a-feature/Orchard): herramienta de JavaScript for Automation (JXA) para enumerar Active Directory.

### <span class="translation-source-anchor" id="domain-information"></span>Información del dominio

```bash
echo show com.apple.opendirectoryd.ActiveDirectory | scutil
```

### <span class="translation-source-anchor" id="users"></span>Usuarios

Hay tres tipos de usuarios de macOS:

- **Usuarios locales** — Gestionados por el servicio OpenDirectory local, no están conectados de ninguna manera a Active Directory.
- **Usuarios de red** — Usuarios volátiles de Active Directory que necesitan conectarse al servidor DC para autenticarse.
- **Usuarios móviles** — Usuarios de Active Directory con una copia de seguridad local de sus credenciales y archivos.

La información local sobre usuarios y grupos se almacena en la carpeta _/var/db/dslocal/nodes/Default._\
Por ejemplo, la información sobre el usuario llamado _mark_ se almacena en _/var/db/dslocal/nodes/Default/users/mark.plist_ y la información sobre el grupo _admin_ está en _/var/db/dslocal/nodes/Default/groups/admin.plist_.

Además de las relaciones HasSession y AdminTo, **MacHound añade tres nuevas relaciones** a la base de datos de Bloodhound:<sup>[[2]](#references)</sup>

- **CanSSH** - entidad autorizada a conectarse al host mediante SSH
- **CanVNC** - entidad autorizada a conectarse al host mediante VNC
- **CanAE** - entidad autorizada a ejecutar scripts AppleEvent en el host

```bash
#User enumeration
dscl . ls /Users
dscl . read /Users/[username]
dscl "/Active Directory/TEST/All Domains" ls /Users
dscl "/Active Directory/TEST/All Domains" read /Users/[username]
dscacheutil -q user

#Computer enumeration
dscl "/Active Directory/TEST/All Domains" ls /Computers
dscl "/Active Directory/TEST/All Domains" read "/Computers/[compname]$"

#Group enumeration
dscl . ls /Groups
dscl . read "/Groups/[groupname]"
dscl "/Active Directory/TEST/All Domains" ls /Groups
dscl "/Active Directory/TEST/All Domains" read "/Groups/[groupname]"

#Domain Information
dsconfigad -show
```

Más información en [https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)<sup>[[3]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="computer-password"></span>Contraseña de Computer$

Obtener contraseñas mediante:

```bash
bifrost --action askhash --username [name] --password [password] --domain [domain]
```

Es posible acceder a la contraseña de **`Computer$`** dentro del llavero del sistema.

### <span class="translation-source-anchor" id="over-pass-the-hash"></span>Aprovechamiento del hash

Obtener un TGT para un usuario y servicio específicos:

```bash
bifrost --action asktgt --username [user] --domain [domain.com] \
       --hash [hash] --enctype [enctype] --keytab [/path/to/keytab]
```

Una vez obtenido el TGT, es posible inyectarlo en la sesión actual con:

```bash
bifrost --action asktgt --username test_lab_admin \
       --hash CF59D3256B62EE655F6430B0F80701EE05A0885B8B52E9C2480154AFA62E78 \
       --enctype aes256 --domain test.lab.local
```

### Kerberoasting

```bash
bifrost --action asktgs --spn [service] --domain [domain.com] \
       --username [user] --hash [hash] --enctype [enctype]
```

Con los tickets de servicio obtenidos, es posible intentar acceder a recursos compartidos en otros equipos:

```bash
smbutil view //computer.fqdn
mount -t smbfs //server/folder /local/mount/point
```

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Acceso al llavero

Es muy probable que el llavero contenga información confidencial que, si se obtiene sin generar un aviso, podría ayudar a avanzar en un ejercicio de equipo rojo:


{{#ref}}
macos-keychain.md
{{#endref}}

## <span class="translation-source-anchor" id="external-services"></span>Servicios externos

El trabajo de equipo rojo en macOS es diferente al trabajo de equipo rojo habitual en Windows, ya que normalmente **macOS está integrado directamente con varias plataformas externas**. Una configuración habitual de macOS consiste en acceder al equipo usando **credenciales sincronizadas de OneLogin y acceder a varios servicios externos** (como GitHub, AWS...) a través de OneLogin.

## <span class="translation-source-anchor" id="misc-red-team-techniques"></span>Técnicas varias de equipo rojo

### Safari

Cuando se descarga un archivo en Safari, si es un archivo «seguro», se **abre automáticamente**. Por ejemplo, si **descargas un archivo ZIP**, se descomprimirá automáticamente:<sup>[[1]](#references)</sup>

<figure><img src="../../images/image (226).png" alt=""><figcaption></figcaption></figure>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Recolectando manzanas: pruebas de Red Team en entornos macOS en 2021 - Cedric Owens (DEF CON 29)](https://www.youtube.com/watch?v=IiMladUbL6E)
- [2] [Presentamos MacHound: una solución contra los ataques basados en Active Directory en macOS](https://medium.com/xm-cyber/introducing-machound-a-solution-to-macos-active-directory-based-attacks-2a425f0a22b6)
- [3] [es-una-característica - Comandos de enumeración de dominios (equivalentes de dscl / net / ldapsearch)](https://gist.github.com/its-a-feature/1a34f597fb30985a2742bb16116e74e0)
- [4] [Pásate al lado oscuro, tenemos manzanas: cómo volver malvada la gestión de macOS](https://www.youtube.com/watch?v=pOQOh07eMxY)
- [5] [OBTS v3.0: «Una perspectiva de los atacantes sobre las configuraciones de Jamf» - Luke Roberts / Calum Hall](https://www.youtube.com/watch?v=ju1IYWUv4ZA)
- [6] [Detección de Active Directory con un Mac: es una función](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)
- [7] [Apple — Gestión de certificados para servicios y dispositivos de gestión de dispositivos](https://developer.apple.com/documentation/devicemanagement/managing-certificates-for-device-management-services-and-devices)
- [8] [Apple — Usar perfiles de configuración en Mac](https://support.apple.com/en-gb/guide/mac-help/mh35561/mac)
- [9] [Apple — Implementar perfiles de inscripción para la gestión de dispositivos](https://developer.apple.com/documentation/devicemanagement/deploying-device-management-enrollment-profiles)
- [10] [Apple — Declaración de paquetes](https://developer.apple.com/documentation/devicemanagement/package)
- [11] [Apple — Instalar paquetes](https://developer.apple.com/documentation/devicemanagement/installing-packages)
- [12] [Apple — Identidades](https://developer.apple.com/documentation/security/identities)
{{#include ../../banners/hacktricks-training.md}}
