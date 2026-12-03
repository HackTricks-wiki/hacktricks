# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Protecciones de credenciales de Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

El protocolo [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), introducido con Windows XP, está diseñado para la autenticación a través del protocolo HTTP y está **habilitado de forma predeterminada desde Windows XP hasta Windows 8.0 y desde Windows Server 2003 hasta Windows Server 2012**. Esta configuración predeterminada hace que las **contraseñas se almacenen en texto sin cifrar en LSASS** (Local Security Authority Subsystem Service). Un atacante puede usar Mimikatz para **extraer estas credenciales** ejecutando:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Para **activar o desactivar esta función**, las claves del Registro _**UseLogonCredential**_ y _**Negotiate**_ dentro de _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ deben establecerse en "1". Si estas claves **no existen o están establecidas en "0"**, WDigest está **deshabilitado**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Protección LSA (procesos protegidos PP y PPL)

**Protected Process (PP)** y **Protected Process Light (PPL)** son **protecciones del kernel de Windows** diseñadas para impedir el acceso no autorizado a procesos sensibles, como **LSASS**. Introducido en **Windows Vista**, el **modelo PP** se creó originalmente para aplicar **DRM** y solo permitía proteger binarios firmados con un **certificado de medios especial** . Solo otros procesos **que también sean PP** y tengan un **nivel de protección igual o superior** pueden acceder a un proceso marcado como **PP** ; incluso entonces, **solo disponen de derechos de acceso limitados** , salvo que se autorice específicamente.

**PPL**, introducido en **Windows 8.1**, es una versión más flexible de PP. Permite **una gama más amplia de casos de uso** (p. ej., LSASS, Defender) al introducir **«niveles de protección»** basados en el campo **EKU (Enhanced Key Usage) de la firma digital** . El nivel de protección se almacena en el campo `EPROCESS.Protection`, que es una estructura `PS_PROTECTION` con:
- **Tipo** (`Protected` o `ProtectedLight`)
- **Firmante** (p. ej., `WinTcb`, `Lsa`, `Antimalware`, etc.)

Esta estructura se empaqueta en un solo byte y determina **quién puede acceder a quién**:
- **Los valores de firmante superiores pueden acceder a los inferiores**
- **Los PPL no pueden acceder a los PP**
- **Los procesos no protegidos no pueden acceder a ningún PPL/PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Lo que debes saber desde una perspectiva ofensiva

- Cuando **LSASS se ejecuta como PPL**, los intentos de abrirlo mediante `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` desde un contexto de administrador normal **fallan con `0x5 (Access Denied)`**, incluso si `SeDebugPrivilege` está habilitado.
- Puedes **comprobar el nivel de protección de LSASS** con herramientas como Process Hacker o mediante programación, leyendo el valor `EPROCESS.Protection`.
- LSASS normalmente tendrá `PsProtectedSignerLsa-Light` (`0x41`), al que solo pueden acceder **los procesos firmados con un nivel de firma superior**, como `WinTcb` (`0x61` o `0x62`).
- PPL es una **restricción exclusiva del espacio de usuario**; **el código a nivel de kernel puede eludirla por completo**.
- Que LSASS esté protegido por PPL **no impide volcar credenciales si puedes ejecutar shellcode en el kernel** o **aprovechar un proceso con privilegios elevados y los permisos adecuados**.
- **Configurar o quitar PPL** requiere reiniciar o modificar la **configuración de Secure Boot/UEFI**, que puede mantener la configuración de PPL incluso después de revertir los cambios en el registro.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Crear un proceso PPL al iniciarlo (API documentada)

Windows ofrece una forma documentada de solicitar un nivel de Protected Process Light para un proceso secundario durante su creación, mediante la lista extendida de atributos de inicio. Esto no elude los requisitos de firma: la imagen de destino debe estar firmada para la clase de firmante solicitada.

Flujo mínimo en C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Notas y restricciones:
- Usa `STARTUPINFOEX` con `InitializeProcThreadAttributeList` y `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, y luego pasa `EXTENDED_STARTUPINFO_PRESENT` a `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- El `DWORD` de protección puede establecerse en constantes como `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` o `PROTECTION_LEVEL_LSA_LIGHT`.
- El proceso secundario solo se inicia como PPL si su imagen está firmada para esa clase de firmante; de lo contrario, la creación del proceso falla, normalmente con `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Esto no es una elusión: es una API compatible, destinada a imágenes con la firma adecuada. Es útil para reforzar la seguridad de las herramientas o validar configuraciones protegidas por PPL.

Ejemplo de CLI con un cargador mínimo:<sup>[[1]](#references)</sup>
- Firmante antimalware: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Firmante LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Opciones para eludir las protecciones de PPL:**

Si quieres volcar LSASS pese a PPL, tienes 3 opciones principales:
1. **Usar un controlador de kernel firmado (p. ej., Mimikatz + mimidrv.sys)** para **eliminar la marca de protección de LSASS**:

![Salida del controlador mimidrv de Mimikatz que muestra la interacción con la protección de credenciales](../../images/mimidrv.png)

2. **Llevar tu propio controlador vulnerable (BYOVD)** para ejecutar código personalizado en el kernel y desactivar la protección. Herramientas como **PPLKiller**, **gdrv-loader** o **kdmapper** lo hacen posible.
3. **Robar un identificador de LSASS existente** de otro proceso que lo tenga abierto (p. ej., un proceso antivirus) y luego **duplicarlo** en tu proceso. Esta técnica es la base de `pypykatz live lsa --method handledup`.
4. **Abusar de algún proceso privilegiado** que te permita cargar código arbitrario en su espacio de direcciones o dentro de otro proceso privilegiado, eludiendo así las restricciones de PPL. Puedes consultar un ejemplo de esto en [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) o [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Comprobar el estado actual de la protección LSA (PPL/PP) para LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Al ejecutar **`mimikatz privilege::debug sekurlsa::logonpasswords`**, probablemente se producirá un error con el código `0x00000005` debido a esta protección.

- Para obtener más información sobre esta comprobación, [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, una característica exclusiva de **Windows 10 (ediciones Enterprise y Education)**, mejora la seguridad de las credenciales de los equipos mediante el **Modo seguro virtual (VSM)** y la **Seguridad basada en virtualización (VBS)**. Aprovecha las extensiones de virtualización de la CPU para aislar procesos clave en un espacio de memoria protegido, fuera del alcance del sistema operativo principal. Este aislamiento garantiza que ni siquiera el kernel pueda acceder a la memoria del VSM, protegiendo eficazmente las credenciales frente a ataques como **pass-the-hash**. La **Autoridad de seguridad local (LSA)** funciona en este entorno seguro como un trustlet, mientras que el proceso **LSASS** del sistema operativo principal actúa únicamente como comunicador con la LSA del VSM.

De forma predeterminada, **Credential Guard** no está activo y es necesario activarlo manualmente en una organización. Es fundamental para mejorar la seguridad frente a herramientas como **Mimikatz**, que ven limitada su capacidad para extraer credenciales. Sin embargo, aún es posible aprovechar vulnerabilidades mediante la incorporación de **proveedores de soporte de seguridad (SSP)** personalizados para capturar credenciales en texto sin cifrar durante los intentos de inicio de sesión.

Para comprobar si **Credential Guard** está activado, se puede inspeccionar la clave del Registro _**LsaCfgFlags**_ en _**HKLM\System\CurrentControlSet\Control\LSA**_ . El valor «**1**» indica que está activado con **bloqueo UEFI**; «**2**», sin bloqueo; y «**0**» indica que no está habilitado. Esta comprobación del Registro, aunque es un indicador fiable, no es el único paso necesario para habilitar Credential Guard. En línea se pueden consultar instrucciones detalladas y un script de PowerShell para habilitar esta característica.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Para obtener información completa e instrucciones sobre cómo habilitar **Credential Guard** en Windows 10 y su activación automática en sistemas compatibles con **Windows 11 Enterprise y Education (versión 22H2)**, consulta [la documentación de Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

En [esta guía](../active-directory-methodology/custom-ssp.md) se ofrecen más detalles sobre la implementación de SSP personalizados para capturar credenciales.

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Modo de administración restringida de RDP

**Windows 8.1 y Windows Server 2012 R2** incorporaron varias funciones de seguridad nuevas, entre ellas el _**modo de administración restringida para RDP**_. Este modo se diseñó para mejorar la seguridad al mitigar los riesgos asociados a los ataques de [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/).

Tradicionalmente, al conectarse a un equipo remoto mediante RDP, las credenciales se almacenan en el equipo de destino. Esto supone un riesgo de seguridad importante, especialmente cuando se utilizan cuentas con privilegios elevados. Sin embargo, con la introducción del _**modo de administración restringida**_, este riesgo se reduce considerablemente.

Al iniciar una conexión RDP con el comando **mstsc.exe /RestrictedAdmin**, la autenticación en el equipo remoto se realiza sin almacenar allí las credenciales. Este enfoque garantiza que, en caso de infección por malware o si un usuario malintencionado obtiene acceso al servidor remoto, tus credenciales no se vean comprometidas, ya que no se almacenan en el servidor.

Es importante tener en cuenta que, en el **modo de administración restringida**, los intentos de acceder a recursos de red desde la sesión RDP no usarán tus credenciales personales; en su lugar, se usará la **identidad de la máquina** .

Esta función supone un avance significativo en la protección de las conexiones de escritorio remoto y de la información confidencial frente a posibles filtraciones en caso de una brecha de seguridad.

![Diagrama de la memoria RAM de Windows en el contexto de la extracción de credenciales](../../images/RAM.png)

Para obtener información más detallada, visita [este recurso](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Credenciales almacenadas en caché

Windows protege las **credenciales de dominio** mediante la **Autoridad de seguridad local (LSA)**, que admite los procesos de inicio de sesión con protocolos de seguridad como **Kerberos** y **NTLM**. Una característica clave de Windows es su capacidad para almacenar en caché los **últimos diez inicios de sesión de dominio** , de modo que los usuarios puedan seguir accediendo a sus equipos incluso si el **controlador de dominio está desconectado**; esto resulta muy útil para quienes usan portátiles y suelen estar fuera de la red de su empresa.

El número de inicios de sesión almacenados en caché se puede ajustar mediante una **clave específica del Registro o una directiva de grupo**. Para ver o cambiar esta configuración, se utiliza el siguiente comando:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

El acceso a estas credenciales almacenadas en caché está estrictamente controlado: solo la cuenta **SYSTEM** tiene los permisos necesarios para verlas. Los administradores que necesiten acceder a esta información deben hacerlo con privilegios de usuario SYSTEM. Las credenciales se almacenan en: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

Se puede usar **Mimikatz** para extraer estas credenciales almacenadas en caché con el comando `lsadump::cache`.

Para obtener más información, consulta la [fuente](http://juggernaut.wikidot.com/cached-credentials) original, que ofrece información detallada.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Usuarios protegidos

La pertenencia al **grupo Usuarios protegidos** incorpora varias mejoras de seguridad para los usuarios y ofrece un mayor nivel de protección contra el robo y el uso indebido de credenciales:

- **Delegación de credenciales (CredSSP)**: Aunque esté habilitada la configuración de directiva de grupo **Permitir la delegación de credenciales predeterminadas** , las credenciales en texto sin formato de los Usuarios protegidos no se almacenarán en caché.
- **Windows Digest**: A partir de **Windows 8.1 y Windows Server 2012 R2**, el sistema no almacenará en caché las credenciales en texto sin formato de los Usuarios protegidos, independientemente del estado de Windows Digest.
- **NTLM**: El sistema no almacenará en caché las credenciales en texto sin formato de los Usuarios protegidos ni las funciones unidireccionales NT (NTOWF).
- **Kerberos**: Para los Usuarios protegidos, la autenticación Kerberos no generará claves **DES** ni **RC4**, ni almacenará en caché credenciales en texto sin formato o claves de larga duración después de obtener el Ticket-Granting Ticket (TGT) inicial.
- **Inicio de sesión sin conexión**: No se creará un verificador almacenado en caché para los Usuarios protegidos al iniciar sesión o desbloquear el dispositivo, por lo que estas cuentas no admiten el inicio de sesión sin conexión.

Estas protecciones se activan en cuanto un usuario que pertenece al **grupo Usuarios protegidos** inicia sesión en el dispositivo. Así se garantiza la aplicación de medidas de seguridad fundamentales para protegerse frente a diversos métodos de vulneración de credenciales.

Para obtener información más detallada, consulta la [documentación](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) oficial.<sup>[[10]](#references)</sup>

**Tabla de** [**la documentación**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, versión de lanzamiento a fabricación | Windows Server 2003 SP1 o posterior | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Operadores de cuentas       | Operadores de cuentas        | Operadores de cuentas                                                             | Operadores de cuentas            |
| Administrador           | Administrador            | Administrador                                                                 | Administrador                |
| Administradores          | Administradores           | Administradores                                                                | Administradores               |
| Operadores de copia de seguridad        | Operadores de copia de seguridad         | Operadores de copia de seguridad                                                              | Operadores de copia de seguridad             |
| Editores de certificados         |                          |                                                                               |                              |
| Administradores del dominio           | Administradores del dominio            | Administradores del dominio                                                                 | Administradores del dominio                |
| Controladores de dominio      | Controladores de dominio       | Controladores de dominio                                                            | Controladores de dominio           |
| Administradores de empresas       | Administradores de empresas        | Administradores de empresas                                                             | Administradores de empresas            |
|                         |                          |                                                                               | Administradores de claves de empresa        |
|                         |                          |                                                                               | Administradores de claves                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Operadores de impresión         | Operadores de impresión          | Operadores de impresión                                                               | Operadores de impresión              |
|                         |                          | Controladores de dominio de solo lectura                                                  | Controladores de dominio de solo lectura |
| Replicador              | Replicador               | Replicador                                                                    | Replicador                   |
| Administradores de esquema           | Administradores de esquema            | Administradores de esquema                                                                 | Administradores de esquema                |
| Operadores de servidor        | Operadores de servidor         | Operadores de servidor                                                              | Operadores de servidor             |

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [CreateProcessAsPPL – iniciador de procesos PPL minimalista](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Estructura STARTUPINFOEX (API de Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (API de Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (API de Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL: antecedentes e funcionamiento interno](https://itm4n.github.io/lsass-runasppl/)
- [6] [Modo de administración restringida para RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Credenciales almacenadas en caché - Wiki de Juggernaut AppSec](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Autenticación WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Administrar Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Grupo de seguridad Usuarios protegidos (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Apéndice C: Cuentas y grupos protegidos en Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
