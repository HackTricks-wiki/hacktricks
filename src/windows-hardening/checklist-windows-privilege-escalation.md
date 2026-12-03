# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Lista de verificación: escalada de privilegios local en Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**La mejor herramienta para buscar vectores de escalada de privilegios locales en Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Información del sistema](windows-local-privilege-escalation/index.html#system-info)

- [ ] Obtener [**información del sistema**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Buscar **exploits del** [**kernel usando scripts**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Usar **Google para buscar** **exploits** del kernel
- [ ] Usar **searchsploit para buscar** **exploits** del kernel
- [ ] ¿Información interesante en las [**variables de entorno**](windows-local-privilege-escalation/index.html#environment)?
- [ ] ¿Contraseñas en el [**historial de PowerShell**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] ¿Información interesante en la [**configuración de Internet**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] ¿[**Unidades**](windows-local-privilege-escalation/index.html#drives)?
- [ ] ¿[**Exploit de WSUS**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Actualizadores automáticos de agentes de terceros / abuso de IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] ¿[**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Enumeración del registro y del antivirus](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Comprobar la configuración de [**auditoría** ](windows-local-privilege-escalation/index.html#audit-settings)y [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Comprobar [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Comprobar si [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)está activo
- [ ] ¿[**Protección de LSA**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] ¿[**Credential Guard**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] ¿[**Credenciales almacenadas en caché**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Comprobar si hay algún [**antivirus**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] ¿[**Directiva de AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Protección de administrador / elevación silenciosa de UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Propagación del registro de accesibilidad del escritorio seguro (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Privilegios de usuario**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Comprueba los [**privilegios** del **usuario actual**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] ¿Eres [**miembro de algún grupo privilegiado**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Comprueba si estos [privilegios están presentes en el token actual](windows-local-privilege-escalation/access-tokens.md), aunque aparezcan como **Deshabilitados**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Un privilegio deshabilitado solo se puede habilitar si ya está en el token.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Comprueba si tienes [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) como derecho de mantenimiento de volúmenes. Por sí solo, no permite el acceso de lectura al volumen sin procesar; abrir un disco o volumen también requiere permisos de acceso específicos.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] ¿[**Sesiones de usuario**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Comprueba las [**carpetas personales de los usuarios**](windows-local-privilege-escalation/index.html#home-folders) (¿acceso?)
- [ ] Comprueba la [**directiva de contraseñas**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] ¿Qué hay[ **en el portapapeles**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Red](windows-local-privilege-escalation/index.html#network)

- [ ] Comprueba la [**información** **de red**](windows-local-privilege-escalation/index.html#network) **actual**
- [ ] Comprueba los **servicios locales ocultos** que están restringidos desde el exterior

### <span class="translation-source-anchor" id="running-processes"></span>[Procesos en ejecución](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Permisos de [**archivos y carpetas**](windows-local-privilege-escalation/index.html#file-and-folder-permissions) de los binarios de los procesos
- [ ] [**Búsqueda de contraseñas en memoria**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Aplicaciones de interfaz gráfica inseguras**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] ¿Robar credenciales de **procesos interesantes** con `ProcDump.exe`? (Firefox, Chrome, etc.)

### <span class="translation-source-anchor" id="services"></span>[Servicios](windows-local-privilege-escalation/index.html#services)

- [ ] [¿Puedes **modificar algún servicio**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [¿Puedes **modificar** el **binario** que **ejecuta** cualquier **servicio**?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [¿Puedes **modificar** el **registro** de cualquier **servicio**?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [¿Puedes aprovecharte de la **ruta** del binario de algún **servicio sin comillas** ?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Activadores de servicios: enumerar y activar servicios con privilegios elevados](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Aplicaciones**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Permisos de escritura** [**en aplicaciones instaladas**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Aplicaciones de inicio**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Controladores** [**vulnerables**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Secuestro de DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] ¿Puedes **escribir en alguna carpeta dentro de PATH**?
- [ ] ¿Hay algún binario de servicio conocido que **intente cargar una DLL inexistente**?
- [ ] ¿Puedes **escribir** en alguna **carpeta de binarios**?

### <span class="translation-source-anchor" id="network-1"></span>[Red](windows-local-privilege-escalation/index.html#network)

- [ ] Enumera la red (recursos compartidos, interfaces, rutas, vecinos, ...)
- [ ] Presta especial atención a los servicios de red que escuchan en localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Credenciales de Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)credenciales
- [ ] ¿Credenciales de [**Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) que podrías usar?
- [ ] ¿Información interesante en las [**credenciales de DPAPI**](windows-local-privilege-escalation/index.html#dpapi)?
- [ ] ¿Contraseñas de las [**redes wifi**](windows-local-privilege-escalation/index.html#wifi) guardadas?
- [ ] ¿Información interesante en las [**conexiones RDP guardadas**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] ¿Contraseñas en los [**comandos ejecutados recientemente**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] ¿Contraseñas del [**Administrador de credenciales de Escritorio remoto**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] ¿Existe [**AppCmd.exe** ? ¿Credenciales?](windows-local-privilege-escalation/index.html#appcmd-exe)
- [ ] ¿[**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? ¿Carga lateral de DLL?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Archivos y registro (credenciales)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Credenciales**](windows-local-privilege-escalation/index.html#putty-creds) **y** [**Claves de host SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] ¿[**Claves SSH en el registro**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] ¿Contraseñas en [**archivos de instalación desatendida**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] ¿Alguna copia de seguridad de [**SAM y SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Si se permite de forma independiente un identificador de volumen sin procesar legible, evalúa la posible exposición de `SAM`, `SYSTEM`, material DPAPI y `MachineKeys`; no deduzcas este acceso únicamente de **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] ¿[**Credenciales en la nube**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] ¿Archivo [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] ¿[**Contraseña GPP almacenada en caché**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] ¿Contraseña en el [**archivo de configuración web de IIS**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] ¿Información interesante en los [**registros** **web**](windows-local-privilege-escalation/index.html#logs)?
- [ ] ¿Quieres [**pedirle las credenciales**](windows-local-privilege-escalation/index.html#ask-for-credentials) al usuario?
- [ ] ¿Interesantes [**archivos en la Papelera de reciclaje**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] ¿Otros [**elementos del registro que contengan credenciales**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] ¿Dentro de los [**datos del navegador**](windows-local-privilege-escalation/index.html#browsers-history) (bases de datos, historial, marcadores, ...)?
- [ ] [**Búsqueda genérica de contraseñas**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) en archivos y el registro
- [ ] [**Herramientas**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) para buscar contraseñas automáticamente

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Controladores filtrados](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] ¿Tienes acceso a algún controlador de un proceso ejecutado por un administrador?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Suplantación de cliente de canalización](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Comprueba si puedes aprovecharlo



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Project Zero: Cómo eludir la protección de administrador aprovechando el acceso a la interfaz de usuario](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Privilegios](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Cambiar privilegios en un token](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile para discos físicos y volúmenes](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Administración de privilegios en un sistema de archivos](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
