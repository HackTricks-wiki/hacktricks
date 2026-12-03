# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Escalada de privilegios con Autoruns

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** se puede usar para ejecutar programas al **inicio**. Comprueba qué binarios están configurados para ejecutarse al inicio con:

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>Tareas programadas

Las **tareas** se pueden programar para ejecutarse con una **frecuencia específica**. Usa los siguientes comandos para ver qué binarios están programados para ejecutarse:

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

Una tarea creada con `/sc ONLOGON /rl HIGHEST` solicita el nivel de ejecución más alto **disponible para su principal registrado**; el modificador por sí solo no cambia ese principal ni elude UAC. Un proceso con pocos privilegios no puede registrar una tarea con el nivel de ejecución más alto ni seleccionar SYSTEM como identidad de la tarea. Considera el ejemplo anterior una acción para un usuario que ya tiene privilegios elevados, no una vía para pasar de un usuario estándar a SYSTEM.<sup>[[8]](#references)</sup>

Una tarea habilitada que se ejecuta como SYSTEM merece revisión, aunque su definición y el archivo de acción estén protegidos. [El Programador de tareas requiere permiso de ejecución sobre la tarea para ejecutarla a petición](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks). Si un usuario con pocos privilegios tiene ese permiso, inspecciona la acción exacta, en especial los scripts de PowerShell que modifican las ACL de Active Directory o restablecen la configuración de protección de cuentas. Comprueba la configuración `AllowDemandStart` de la tarea y verifica las entradas y los efectos del script; el permiso para iniciar una tarea fija no implica por sí solo la ejecución de código arbitrario.

## <span class="translation-source-anchor" id="folders"></span>Carpetas

Todos los binarios ubicados en las **carpetas de inicio se ejecutarán al iniciar el sistema**. Las carpetas de inicio habituales son las que se enumeran a continuación, pero la carpeta de inicio se indica en el registro. [Lee esto para saber dónde.](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

Una entrada de Inicio de un usuario con mayores privilegios puede iniciar un script protegido que abre repetidamente archivos desde un directorio en el que otro usuario puede escribir. Revisa la **identidad de inicio de sesión real** de la entrada, el directorio de entrada del script y sus ACL, y la acción exacta antes de considerar ese directorio una vía de escalada. En particular, [`hh.exe` abre archivos de Ayuda HTML compilada (`.chm`)](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program); un script que le pasa archivos proporcionados por quien lo invoca cruza un límite de confianza del contenido, aunque compruebe el nombre del archivo o sus primeros bytes. [Las políticas de Ayuda HTML pueden restringir los accesos directos ejecutables](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands), así que confirma la política instalada y el comportamiento del contenido al que se puede acceder. La extensión `.chm` o los bytes mágicos por sí solos no demuestran la ejecución de código con mayores privilegios. Inspecciona la ejecución automática, la línea de comandos del proceso y los permisos de la ruta sin abrir el archivo no confiable durante la enumeración.

El mismo límite de confianza del contenido existe cuando una persona con mayores privilegios **abre manualmente** un archivo `.chm` desde una carpeta de documentación que otro usuario puede reemplazar. Confirma los permisos de escritura del archivo exacto y de su directorio principal, la identidad real del visor y el evento de apertura, y la política efectiva de Ayuda HTML. Una carpeta con permisos de escritura o una solicitud para revisar documentación no demuestra que la identidad con mayores privilegios haya abierto contenido controlado por un atacante.

> **Para tu información**: las vulnerabilidades de *recorrido de rutas* en la extracción de archivos (como la explotada en WinRAR antes de la versión 7.13, CVE-2025-8088) pueden aprovecharse para **depositar cargas útiles directamente en estas carpetas de inicio durante la descompresión**, lo que provoca la ejecución de código la próxima vez que el usuario inicia sesión. Para un análisis detallado de esta técnica, consulta:


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>Registro

> [!TIP]
> [Nota a partir de aquí](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f): la entrada del registro **Wow6432Node** indica que estás usando una versión de Windows de 64 bits. El sistema operativo usa esta clave para mostrar una vista separada de HKEY_LOCAL_MACHINE\SOFTWARE para las aplicaciones de 32 bits que se ejecutan en versiones de Windows de 64 bits.

### <span class="translation-source-anchor" id="runs"></span>Ejecución

Registro de ejecución automática **conocido habitualmente** :

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

Las claves del registro conocidas como **Run** y **RunOnce** están diseñadas para ejecutar programas automáticamente cada vez que un usuario inicia sesión en el sistema. La línea de comandos asignada como valor de datos de una clave está limitada a 260 caracteres o menos.<sup>[[2]](#references)</sup>

**Ejecuciones de servicios** (pueden controlar el inicio automático de los servicios durante el arranque):

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**Ejecutar una vez Ex:**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

En Windows Vista y versiones posteriores, las claves del registro **Run** y **RunOnce** no se generan automáticamente. Las entradas de estas claves pueden iniciar programas directamente o especificarlos como dependencias. Por ejemplo, para cargar un archivo DLL al iniciar sesión, se podría usar la clave del registro **RunOnceEx** junto con una clave "Depend". Esto se demuestra agregando una entrada del registro para ejecutar "C:\temp\evil.dll" durante el inicio del sistema:<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **Explotación 1**: Si puedes escribir en cualquiera de las claves del registro mencionadas dentro de **HKLM** , puedes escalar privilegios cuando otro usuario inicie sesión.

> [!TIP]
> **Explotación 2**: Si puedes sobrescribir cualquiera de los binarios indicados en alguna de las claves del registro dentro de **HKLM** , puedes modificar ese binario para incluir una puerta trasera cuando otro usuario inicie sesión y escalar privilegios.

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>Ruta de inicio

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

Los accesos directos colocados en la carpeta **Startup** activan automáticamente servicios o aplicaciones para que se inicien cuando el usuario inicia sesión o se reinicia el sistema. La ubicación de la carpeta **Startup** se define en el registro para los ámbitos de **equipo local** y **usuario actual** . Esto significa que cualquier acceso directo agregado a estas ubicaciones de **Startup** garantiza que el servicio o programa vinculado se inicie después del inicio de sesión o del reinicio, lo que constituye un método sencillo para programar la ejecución automática de programas.<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> Si puedes sobrescribir cualquier \[carpeta de shell de usuario] en **HKLM**, podrás apuntarla a una carpeta bajo tu control y colocar una puerta trasera que se ejecutará cada vez que un usuario inicie sesión en el sistema, lo que permitirá escalar privilegios.

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

Este valor del registro por usuario puede apuntar a un script o comando que se ejecuta cuando ese usuario inicia sesión. Es principalmente un primitivo de **persistencia** , ya que solo se ejecuta en el contexto del usuario afectado, pero aun así conviene revisarlo durante las auditorías posteriores a la explotación y de ejecución automática.<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> Si puedes escribir este valor para el usuario actual, puedes volver a desencadenar la ejecución en el siguiente inicio de sesión interactivo, sin necesidad de privilegios de administrador. Si puedes escribirlo en el subárbol del registro de otro usuario, podrías lograr la ejecución de código cuando ese usuario inicie sesión.

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- Es preferible usar rutas completas a archivos `.bat`, `.cmd`, `.ps1` u otros archivos de inicio que el usuario de destino ya pueda leer.
- Esto persiste tras cerrar sesión o reiniciar hasta que se elimine el valor.
- A diferencia de `HKLM\...\Run`, esto **no** otorga elevación por sí solo; es persistencia en el ámbito del usuario.

### <span class="translation-source-anchor" id="winlogon-keys"></span>Claves de Winlogon

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

Por lo general, la clave **Userinit** está configurada como **userinit.exe**. Sin embargo, si se modifica esta clave, el ejecutable especificado también será iniciado por **Winlogon** cuando el usuario inicie sesión. De forma similar, se espera que la clave **Shell** apunte a **explorer.exe**, que es el shell predeterminado de Windows.<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> Si puedes sobrescribir el valor del registro o el binario, podrás escalar privilegios.

### <span class="translation-source-anchor" id="policy-settings"></span>Configuración de directivas

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

Comprueba la clave **Run** .

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### AlternateShell

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>Cambiar el símbolo del sistema del modo seguro

En el Registro de Windows, en `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`, hay un valor **`AlternateShell`** que, de forma predeterminada, está configurado como `cmd.exe`. Esto significa que, cuando eliges «Modo seguro con símbolo del sistema» durante el inicio (pulsando F8), se usa `cmd.exe`. Sin embargo, es posible configurar el equipo para que se inicie automáticamente en este modo sin tener que pulsar F8 y seleccionarlo manualmente.

Pasos para crear una opción de arranque que inicie automáticamente en «Modo seguro con símbolo del sistema»:<sup>[[5]](#references)</sup>

1. Cambia los atributos del archivo `boot.ini` para quitar las marcas de solo lectura, sistema y oculto: `attrib c:\boot.ini -r -s -h`
2. Abre `boot.ini` para editarlo.
3. Inserta una línea como esta: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. Guarda los cambios en `boot.ini`.
5. Vuelve a aplicar los atributos originales del archivo: `attrib c:\boot.ini +r +s +h`

- **Exploit 1:** Cambiar la clave del registro **AlternateShell** permite configurar un shell de comandos personalizado, lo que podría facilitar el acceso no autorizado.
- **Exploit 2 (permisos de escritura en PATH):** Tener permisos de escritura en cualquier parte de la variable **PATH** del sistema, especialmente antes de `C:\Windows\system32`, permite ejecutar un `cmd.exe` personalizado, que podría ser una puerta trasera si el sistema se inicia en modo seguro.
- **Exploit 3 (permisos de escritura en PATH y boot.ini):** El acceso de escritura a `boot.ini` permite iniciar automáticamente en modo seguro, lo que facilita el acceso no autorizado en el siguiente reinicio.

Para comprobar la configuración actual de **AlternateShell** , utiliza estos comandos:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>Componente instalado

La configuración activa es una función de Windows que **se inicia antes de que el entorno de escritorio se haya cargado por completo**. Da prioridad a la ejecución de ciertos comandos, que deben completarse antes de que continúe el inicio de sesión del usuario. Este proceso tiene lugar incluso antes de que se activen otras entradas de inicio, como las de las secciones Run o RunOnce del registro.

La configuración activa se administra mediante las siguientes claves del registro:

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

Dentro de estas claves hay varias subclaves, cada una correspondiente a un componente específico. Entre los valores de clave de particular interés se incluyen:

- **Está instalado:**
  - `0` indica que el comando del componente no se ejecutará.
  - `1` significa que el comando se ejecutará una vez para cada usuario, que es el comportamiento predeterminado si falta el valor `IsInstalled`.
- **StubPath:** Define el comando que ejecutará la configuración activa. Puede ser cualquier línea de comandos válida, como iniciar `notepad`.

**Información de seguridad:**

- Modificar o escribir en una clave donde **`IsInstalled`** está establecido en `"1"` con un **`StubPath`** específico puede provocar la ejecución no autorizada de comandos, lo que podría permitir una escalada de privilegios.
- Modificar el archivo binario al que hace referencia cualquier valor de **`StubPath`** también podría permitir una escalada de privilegios, siempre que se disponga de permisos suficientes.

Para inspeccionar las configuraciones de **`StubPath`** en los componentes de configuración activa, se pueden utilizar estos comandos:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>Objetos auxiliares del navegador

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>Descripción general de los objetos auxiliares del navegador (BHO)

Los objetos auxiliares del navegador (BHO) son módulos DLL que añaden funciones adicionales a Internet Explorer de Microsoft. Se cargan en Internet Explorer y el Explorador de Windows cada vez que se inician. Sin embargo, se puede bloquear su ejecución estableciendo la clave **NoExplorer** en 1, lo que impide que se carguen con las instancias del Explorador de Windows.<sup>[[1]](#references)</sup>

Los BHO son compatibles con Windows 10 a través de Internet Explorer 11, pero no son compatibles con Microsoft Edge, el navegador predeterminado en las versiones más recientes de Windows.

Para consultar los BHO registrados en un sistema, puedes inspeccionar las siguientes claves del registro:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

Cada BHO se representa en el registro mediante su **CLSID** , que actúa como identificador único. Encontrarás información detallada sobre cada CLSID en `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`.

Para consultar los BHO en el registro, puedes utilizar estos comandos:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Extensiones de Internet Explorer

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

Ten en cuenta que el registro contendrá una nueva entrada por cada DLL, representada por el **CLSID**. Puedes encontrar información sobre el CLSID en `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`

### <span class="translation-source-anchor" id="font-drivers"></span>Controladores de fuentes

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>Comando Abrir

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>Controladores COM del menú contextual

Los controladores del menú contextual del Explorador son extensiones del shell registradas en claves como `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` y `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`. El valor predeterminado de un controlador, o a veces el nombre de su clave, es un CLSID. Sigue ese CLSID hasta `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`; su valor predeterminado indica el nombre de la DLL que se carga al invocar el controlador.

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

Comprueba las vistas del registro de 32 y 64 bits. `HKCR` combina los registros de clases por usuario y de todo el equipo, así que verifica qué clave subyacente resolverá el proceso. Una identidad con pocos privilegios que pueda modificar un valor de `InprocServer32` de todo el equipo puede redirigir un proceso con más privilegios a otra DLL, pero la escalada requiere que ese proceso invoque el controlador. Una ruta de DLL con permisos de escritura puede suponer un riesgo similar, incluso si el valor del registro está protegido.

### <span class="translation-source-anchor" id="image-file-execution-options"></span>Opciones de ejecución de archivos de imagen

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

Ten en cuenta que **winpeas.exe ya busca**[ **todos los sitios**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe) donde puedes encontrar ejecuciones automáticas. Sin embargo, para obtener una **lista más completa de los archivos que se ejecutan automáticamente** , puedes usar [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)de Sysinternals:

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>Más

**Encuentra más elementos de ejecución automática, como los del registro, en** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Mecanismos comunes de persistencia del malware](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – Ejecución automática al iniciar el sistema o iniciar sesión: claves Run del registro / carpeta de inicio](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – Scripts de inicialización al iniciar el sistema o iniciar sesión: script de inicio de sesión (Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – Categorías de ejecución automática (Solución de problemas con las herramientas Windows Sysinternals, 2.ª edición)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [¿Cómo puedo agregar una opción de arranque que inicie un shell alternativo?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Resumen de Metasploit 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [PR n.º 21032 de Metasploit: windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn: contextos de seguridad para tareas](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
