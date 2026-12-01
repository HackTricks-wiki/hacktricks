# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Ataque Golden gMSA/dMSA (derivación offline de contraseñas de cuentas de servicio administradas)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Descripción general

Las cuentas de servicio administradas de Windows son principales de dominio diseñados para ejecutar servicios sin que un administrador tenga que gestionar una contraseña de larga duración:

1. **gMSA** (cuenta de servicio administrada de grupo) puede ser utilizada por los equipos autorizados mediante `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (cuenta de servicio administrada delegada) se introdujo en **Windows Server 2025**. Vincula la autenticación normal a identidades de equipos autorizadas y puede sustituir una cuenta de servicio heredada mediante un flujo de trabajo de migración.

No confundas **Golden dMSA** con **BadSuccessor**. Golden dMSA requiere comprometer el material de la clave raíz KDS y deriva claves de cuentas administradas; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md), en cambio, abusa del control de un objeto dMSA y de sus atributos de migración.

Un DC no almacena una contraseña en texto claro generada de forma independiente para cada gMSA. Deriva la contraseña de la cuenta a partir de una **clave raíz KDS**, una clave del protocolo de distribución de claves de grupo (GKDI) indexada en el tiempo y el SID de la cuenta. Los objetos de clave raíz son objetos `msKds-ProvRootKey` situados bajo `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; el valor confidencial es `msKds-RootKeyData`. `msDS-ManagedPasswordId` **no es un GUID**: es un identificador de clave binario que contiene el GUID de la clave raíz KDS, los índices `L0`/`L1`/`L2` de GKDI y metadatos del dominio/bosque. El DC aplica la KDF con la etiqueta `GMSA PASSWORD` y el SID binario como contexto y, luego, expone un `MSDS-MANAGEDPASSWORD_BLOB` únicamente a los principales autorizados a recuperar la contraseña de una gMSA.<sup>[[2]](#references)</sup>

Por lo general, una dMSA difiere en su funcionamiento: se espera que su secreto permanezca en el DC y que el KDC emita credenciales a un equipo autorizado. Sin embargo, las dMSA reutilizan la derivación de contraseñas subyacente de KDS/GKDI. Golden dMSA reconstruye directamente ese secreto y, por lo tanto, elude el flujo previsto, vinculado al equipo, y Credential Guard en el host del servicio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Ataque Golden gMSA / Golden dMSA

Tras extraer una clave raíz KDS, un atacante puede derivar las contraseñas de las cuentas vinculadas a esa clave sin leer `msDS-ManagedPassword`. Esto elude la ACL de recuperación de contraseñas por cuenta y resiste las rotaciones normales de contraseñas administradas mientras se siga utilizando la clave raíz comprometida. En las gMSA, el valor legible de `msDS-ManagedPasswordId` suele proporcionar el identificador de clave exacto. En las dMSA con ACL restringidas, Golden dMSA reduce el identificador desconocido a solo **1,024 candidatos**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Requisitos previos

* El objeto de clave raíz KDS pertinente, que suele obtenerse con derechos de Administrador de empresa / Administrador de dominio del dominio raíz del bosque, con `SYSTEM` en un DC con capacidad de escritura o desde una base de datos o copia de seguridad expuesta de un DC con capacidad de escritura.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* El SID de la cuenta de destino, el dominio DNS, el nombre del bosque y `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Para el cálculo directo de gMSA, su `msDS-ManagedPasswordId` codificado en base64; para Golden dMSA, se puede adivinar.<sup>[[1]](#references)[[2]](#references)</sup>
* Un host Windows x64 con .NET Framework 4.7.2 para [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Fase 1 - Extraer la clave raíz KDS

`GoldenDMSA` y [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) exportan los campos del objeto de clave raíz como un blob base64. Sin un argumento de dominio, las herramientas consultan la raíz del bosque y requieren acceso privilegiado adecuado al directorio.<sup>[[1]](#references)[[2]](#references)</sup> Con el argumento de dominio/bosque, `SYSTEM` en un DC con capacidad de escritura puede consultar la réplica local de ese DC del contexto de nombres de Configuration.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Registra tanto el GUID de la clave raíz como el blob de la clave raíz en base64. Una exportación de un hive de registro `SECURITY`/`SYSTEM` no es por sí sola la clave raíz de KDS: el material autoritativo se encuentra en la partición Configuration de AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Fase 2 - Enumerar objetos gMSA / dMSA

Para las gMSA, obtén `sAMAccountName`, `objectSid` y `msDS-ManagedPasswordId` en formato binario. Este último normalmente se puede leer incluso cuando el solicitante no tiene permiso para recuperar `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

La ACL predeterminada de un dMSA puede impedir la enumeración LDAP con pocos privilegios. `GoldenDMSA info` puede consultar LDAP o enumerar RIDs candidatos y resolver los SID mediante `LsaLookupSids` a través de `\PIPE\lsarpc`; luego distingue los dMSA de las cuentas de equipo y los gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Fase 3 - Reconstruir o adivinar `msDS-ManagedPasswordId`

El identificador de clave incluye `L0Index`, `L1Index` y `L2Index`, no una marca de tiempo de creación de la cuenta seguida de bits aleatorios. Semperis descubrió que la ruta de generación de contraseñas no consume el `L0Index` candidato, mientras que `L1Index` y `L2Index` están limitados cada uno a valores de `0..31`. Por consiguiente, un atacante que conozca el GUID de la clave raíz, el dominio, el bosque y el SID puede construir los `32 * 32 = 1,024` identificadores candidatos.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Las derivaciones se realizan sin conexión, pero identificar el candidato activo suele requerir intentos de autenticación. Esto puede generar una ráfaga de fallos de preautenticación Kerberos o de validación NTLM antes de encontrar la clave válida. Para las claves Kerberos AES, la sal de la cuenta administrada que utiliza la herramienta es `UPPERCASE.DNS.DOMAIN` + `host` + el UPN de la cuenta en minúsculas, sin el `$` final (por ejemplo, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Fase 4 - Calcular y usar la contraseña

Si se conoce el identificador exacto, calcula el búfer de contraseña de 256 bytes y conviértelo en material NTLM/AES. El valor base64 que muestran estas herramientas es el búfer de contraseña codificado, **no** el propio `MSDS-MANAGEDPASSWORD_BLOB` de LDAP.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

El resultado NTLM se puede usar donde se acepte NTLM; la clave AES se puede usar para overpass-the-hash / solicitudes de TGT cuando la cuenta administrada solo admite AES. Esto proporciona los privilegios, los SPN, la configuración de delegación y el acceso a recursos de la cuenta de servicio administrada comprometida, sin agregar la máquina del atacante a `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Derivación sin conexión a partir de una copia de seguridad de la base de datos de un controlador de dominio

Para obtener la base de datos, consulta [robo de credenciales de Windows](../stealing-credentials/).

Si ya tienes una copia de `ntds.dit` de un controlador de dominio **escribible**, `Get-ADDBServiceAccount` de DSInternals lee los objetos gMSA/dMSA y las claves raíz de KDS de esa copia, y deriva el hash NT y las claves Kerberos de las cuentas administradas sin consultas LDAP ni el bucle en línea de validación de candidatos dMSA.<sup>[[6]](#references)[[7]](#references)</sup> No necesita un hive `SYSTEM` ni BootKey porque estos datos no están cifrados en la base de datos.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` selecciona el ciclo de clave que se va a derivar, por lo que incluso una copia de seguridad antigua puede producir una clave actual o futura **si** contiene la cuenta y la clave raíz KDS que siguen en uso.<sup>[[6]](#references)[[7]](#references)</sup> Esta no es una vía a través de una copia de seguridad de RODC: `msKds-RootKeyData` forma parte del conjunto de atributos filtrados del RODC, y el cmdlet no admite bases de datos de RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Abuso de la partición Configuration entre dominios

Los objetos de clave raíz KDS residen en el contexto de nomenclatura Configuration del bosque.<sup>[[5]](#references)</sup> Su material de clave llega a los DC grabables de los dominios secundarios, pero `msKds-RootKeyData` se filtra en los RODC.<sup>[[5]](#references)[[6]](#references)</sup> En consecuencia, `SYSTEM` en un DC grabable de un dominio secundario puede leer el material KDS del bosque raíz desde la réplica local, aunque los administradores de dominio secundarios no puedan leer el objeto directamente desde un DC del bosque raíz.<sup>[[5]](#references)</sup> Si el atacante también puede leer `msDS-ManagedPasswordId` de una gMSA del dominio principal, GoldenGMSA puede calcular la contraseña de esa cuenta principal; el filtrado de SID no impide este ataque criptográfico.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Detección, contención y recuperación

* Configure una SACL en el contenedor **Master Root Keys**, heredada por los objetos `msKds-ProvRootKey`, para las lecturas exitosas de `msKds-RootKeyData`. Con la auditoría de acceso al servicio de directorio habilitada, una extracción en línea genera el evento de seguridad **4662**; investigue las identidades que no sean controladores de dominio esperados ni operadores de Tier-0. Audite también los cambios en estas SACL y en las ACL de los objetos de clave raíz.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Un ataque de hijo a padre lee el objeto KDS desde la réplica local del controlador de dominio hijo comprometido, por lo que es posible que el dominio raíz del bosque no observe esa lectura. En el dominio padre, audite las lecturas exitosas de `msDS-ManagedPasswordId` (GUID del esquema `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) en objetos `msDS-GroupManagedServiceAccount` e investigue las lecturas realizadas por principales de otro dominio.<sup>[[5]](#references)</sup>
* Correlacione el acceso al objeto KDS con inicios de sesión inusuales de cuentas administradas y ráfagas de errores de Kerberos/NTLM para cuentas de servicio cuyo nombre termina en `$`. Los cálculos sin conexión posteriores al robo previo de una base de datos o una copia de seguridad no son visibles para un controlador de dominio activo.<sup>[[1]](#references)[[3]](#references)</sup>
* La rotación ordinaria de contraseñas no es suficiente tras la exposición de una clave raíz. El procedimiento de recuperación actual de Microsoft crea una nueva clave raíz de KDS, reinicia KDS en todos los controladores de dominio pertinentes y migra las cuentas afectadas a esa clave. Si se desconoce el alcance o el momento de la exposición y no es aceptable esperar a que se complete una rotación segura, sustituya todas las gMSA que hayan usado la clave comprometida; si se conoce el alcance, Microsoft documenta un flujo de trabajo de restauración autoritativa para forzar una rotación segura. Valide el nuevo GUID de clave en `msDS-ManagedPasswordId` antes de eliminar la clave antigua.<sup>[[4]](#references)</sup>
* Trate el acceso a la base de datos y las copias de seguridad de los controladores de dominio, la replicación de la partición Configuration y la administración de claves raíz de KDS como Tier-0. Reducir `ManagedPasswordIntervalInDays` limita algunas ventanas de recuperación, pero no revoca una clave raíz ya comprometida.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Herramientas

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - derivación sin conexión de claves de cuentas administradas a partir de una copia de seguridad de la base de datos de un controlador de dominio con permisos de escritura.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - enumeración de dMSA/gMSA, generación de identificadores, validación de 1.024 candidatos, cálculo de contraseñas y conversión NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - enumeración de gMSA/KDS y cálculo de contraseñas en línea, sin conexión y entre dominios.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) e [`Impacket`](https://github.com/fortra/impacket) - use o valide las claves NTLM/AES derivadas en pruebas autorizadas.



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Golden dMSA: omisión de autenticación para cuentas de servicio administradas delegadas](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Ataques a gMSA en Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Repositorio de GitHub de Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft: cómo recuperarse de un ataque Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [¿El filtrado SID es un límite de seguridad entre dominios? Parte 5: ataque de confianza Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps: exprimir hasta la última gota los archivos ntds.dit](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals: documentación de Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
