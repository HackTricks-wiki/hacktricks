# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Elusión de la protección de administrador mediante UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Descripción general
- AppInfo de Windows expone la ruta interna `RAiLaunchAdminProcess`, que se usa para iniciar aplicaciones UIAccess con fines de accesibilidad. UIAccess permite determinadas interacciones que atraviesan los límites de Aislamiento de privilegios de la interfaz de usuario (UIPI); no elude de forma general todos los límites de seguridad de los procesos.<sup>[[1]](#references)[[3]](#references)</sup>
- Para habilitar UIAccess directamente se requiere `NtSetInformationToken(TokenUIAccess)` con **SeTcbPrivilege**, por lo que los llamadores con pocos privilegios recurren al servicio. Antes de establecer UIAccess, el servicio realiza tres comprobaciones en el binario de destino:
  - El manifiesto incrustado contiene `uiAccess="true"`.
  - Está firmado por cualquier certificado de confianza del almacén raíz del equipo local (sin requisitos de EKU ni de Microsoft).
  - Está ubicado en una ruta del disco del sistema a la que solo pueden acceder los administradores (p. ej., `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, excepto ciertas subrutas con permisos de escritura).
- `RAiLaunchAdminProcess` no muestra ninguna solicitud de consentimiento al iniciar aplicaciones UIAccess (de lo contrario, las herramientas de accesibilidad no podrían interactuar con la solicitud).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Ajuste de tokens y niveles de integridad
- Si las comprobaciones se superan, AppInfo **copia el token del llamador**, habilita UIAccess y aumenta el nivel de integridad (IL):
  - Usuario administrador limitado (pertenece a Administradores, pero se ejecuta con un token filtrado) ➜ **IL alto**.
  - Usuario no administrador ➜ el IL aumenta **+16 niveles** , hasta un máximo de **Alto** (nunca se asigna el IL del sistema).
  - Si el token del llamador ya tiene UIAccess, el IL no cambia.
- Truco del «trinquete»: un proceso UIAccess puede deshabilitar UIAccess en sí mismo, volver a iniciarse mediante `RAiLaunchAdminProcess` y obtener otro incremento de +16 en el IL. Pasar de Medio➜Alto requiere 255 reinicios (hace ruido, pero funciona).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Por qué UIAccess permite eludir la protección de administrador
- UIAccess permite que un proceso con IL más bajo envíe mensajes de ventana a ventanas con IL más alto (eludiendo los filtros de UIPI). Con un **IL igual**, las primitivas clásicas de la interfaz de usuario, como `SetWindowsHookEx`, **sí permiten inyectar código y cargar DLL** en cualquier proceso que tenga una ventana (incluidas las **ventanas solo de mensajes** que usa COM). 
- La protección de administrador inicia el proceso UIAccess con la **identidad del usuario limitado** , pero con **IL alto**, sin avisar. Una vez que se ejecuta código arbitrario dentro de ese proceso UIAccess con IL alto, el atacante puede inyectarse en otros procesos con IL alto del escritorio (incluso si pertenecen a otros usuarios), rompiendo la separación prevista.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Primitiva para obtener un identificador de proceso a partir de un HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- En Windows 10 1803 y versiones posteriores, la API se trasladó a Win32k (`NtUserGetWindowProcessHandle`) y puede abrir un identificador de proceso usando un `DesiredAccess` proporcionado por el llamador. La ruta del kernel utiliza `ObOpenObjectByPointer(..., KernelMode, ...)`, que elude las comprobaciones de acceso normales del modo de usuario.<sup>[[2]](#references)</sup>
- En la práctica, los requisitos previos son que la ventana de destino esté en el mismo escritorio y que se superen las comprobaciones de UIPI. Históricamente, un llamador con UIAccess podía eludir el fallo de UIPI y aun así obtener un identificador en modo kernel (corregido como CVE-2023-41772).
- Impacto histórico: un identificador de ventana se convertía en una **capacidad** para acceder al proceso mediante permisos como `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` o `PROCESS_VM_OPERATION`, que el llamador normalmente no podía obtener. Antes de las correcciones documentadas, esto podía atravesar los límites de los entornos aislados y de los procesos protegidos cuando un destino exponía una ventana, incluidas las ventanas solo de mensajes.<sup>[[2]](#references)</sup>
- Flujo práctico de abuso: enumerar o localizar HWND (p. ej., `EnumWindows`/`FindWindowEx`), resolver el PID propietario (`GetWindowThreadProcessId`), llamar a `GetProcessHandleFromHwnd` y, luego, usar el identificador devuelto para primitivas de lectura/escritura de memoria o de secuestro de código.
- Comportamiento tras la corrección: UIAccess ya no concede aperturas en modo kernel cuando falla UIPI, y los derechos de acceso permitidos se restringen al conjunto de hooks heredado; Windows 11 24H2 añade comprobaciones de protección de procesos y rutas más seguras controladas por indicadores de características. Desactivar UIPI en todo el sistema (`EnforceUIPI=0`) debilita estas protecciones.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Debilidades en la validación de directorios seguros (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo resuelve la ruta proporcionada mediante `GetFinalPathNameByHandle` y, después, aplica **comprobaciones de cadenas para permitir o denegar** contra raíces y exclusiones codificadas. De esta validación simplista surgen varias clases de evasión:
- **Flujos con nombre en directorios**: es posible evadir los directorios excluidos con permiso de escritura (p. ej., `C:\Windows\tracing`) mediante un flujo con nombre en el propio directorio; por ejemplo, `C:\Windows\tracing:file.exe`. Las comprobaciones de cadenas detectan `C:\Windows\` y no encuentran la subruta excluida.
- **Archivo o directorio con permiso de escritura dentro de una raíz permitida**: `CreateProcessAsUser` **no requiere una extensión `.exe`**. Funciona sobrescribir cualquier archivo con permiso de escritura dentro de una raíz permitida con una carga ejecutable, o copiar un EXE firmado con `uiAccess="true"` en cualquier subdirectorio con permiso de escritura (p. ej., restos de actualizaciones como `Tasks_Migrated`, si existe) para que supere la comprobación de ruta segura.
- **MSIX en `C:\Program Files\WindowsApps` (corregido)**: los usuarios que no eran administradores podían instalar paquetes MSIX firmados que se guardaban en `WindowsApps`, una ruta que no estaba excluida. Incluir un binario UIAccess en el MSIX y, después, iniciarlo mediante `RAiLaunchAdminProcess` daba lugar a un **proceso UIAccess de IL alto sin aviso**. Microsoft mitigó el problema excluyendo esta ruta; la capacidad restringida `uiAccess` de MSIX ya requiere una instalación por parte de un administrador.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Flujo de ataque (IL alto sin aviso)
1. Obtener o compilar un **binario UIAccess firmado** (manifiesto `uiAccess="true"`). Para una evaluación realista, probar con material de confianza y rutas autorizadas explícitamente para el laboratorio; no añadir un certificado de atacante al almacén raíz del equipo local de una máquina de producción.
2. Colocarlo en una ubicación aceptada por la lista de permitidos de AppInfo (o aprovechar un caso límite de validación de rutas o un artefacto con permiso de escritura, como se indicó anteriormente).
3. Llamar a `RAiLaunchAdminProcess` para iniciarlo **silenciosamente** con UIAccess y un IL elevado.
4. Desde ese punto de apoyo con IL alto, apuntar a otro proceso de IL alto en el escritorio mediante **hooks de ventana/inyección de DLL** u otras primitivas del mismo IL para comprometer por completo el contexto de administrador.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Enumerar rutas candidatas con permiso de escritura
Ejecuta el script auxiliar de PowerShell para descubrir objetos con permiso de escritura o sobrescritura dentro de raíces nominalmente seguras desde la perspectiva de un token elegido:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Ejecútalo como administrador para obtener una visibilidad más amplia; establece `-ProcessId` en un proceso con pocos privilegios para reflejar el acceso de ese token.
- Filtra manualmente para excluir los subdirectorios que se sabe que no están permitidos antes de usar los candidatos con `RAiLaunchAdminProcess`.

## <span class="translation-source-anchor" id="related"></span>Relacionado

LPE por propagación del registro de accesibilidad del escritorio seguro (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Evadir la protección del administrador mediante el abuso de UI Access](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [Análisis detallado de GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn: aplicaciones UIAccess](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
