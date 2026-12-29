# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Propagación del Registro de Accesibilidad del Escritorio seguro con elevación de privilegios locales (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Descripción general

Esta página describe el **comportamiento anterior a la corrección**: MDSec informó que RegPwn se corrigió en las **actualizaciones del martes de parches de marzo de 2026**.<sup>[[1]](#references)</sup>

Las funciones de accesibilidad de Windows guardan la configuración del usuario en HKCU y la propagan a ubicaciones HKLM por sesión. Durante una transición al **Escritorio seguro** (pantalla de bloqueo o aviso de UAC), los componentes de **SYSTEM** vuelven a copiar estos valores. Si el **usuario puede escribir en la clave HKLM por sesión**, esta se convierte en un punto de escritura privilegiado que puede redirigirse mediante **enlaces simbólicos del Registro**, lo que permite una **escritura arbitraria en el Registro como SYSTEM**.<sup>[[1]](#references)</sup>

La técnica RegPwn abusa de esa cadena de propagación con una pequeña ventana de carrera que se estabiliza mediante un **bloqueo oportunista (oplock)** en un archivo que usa `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Cadena de propagación del Registro (Accesibilidad -> Escritorio seguro)

Función de ejemplo: **Teclado en pantalla** (`osk`). Las ubicaciones pertinentes son:

- **Lista de funciones de todo el sistema**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Configuración por usuario (escribible por el usuario)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Configuración HKLM por sesión (creada por `winlogon.exe`, escribible por el usuario)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Subárbol de perfil de LocalSystem (contexto SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` es el **subárbol de perfil de LocalSystem**, no la plantilla de perfil predeterminada que se usa para crear perfiles de usuario nuevos (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Propagación durante una transición al Escritorio seguro (simplificada):

1. **El usuario `atbroker.exe`** copia `HKCU\...\ATConfig\osk` a `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** copia `HKLM\...\Session<session id>\ATConfig\osk` a `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** vuelve a copiar `HKU\.DEFAULT\...\ATConfig\osk` a `HKLM\...\Session<session id>\ATConfig\osk`.

Si el usuario puede escribir en el subárbol HKLM de la sesión, los pasos 2 y 3 permiten escribir como SYSTEM a través de una ubicación que el usuario puede sustituir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Primitiva: escritura arbitraria en el Registro como SYSTEM mediante enlaces del Registro

Sustituye la clave por sesión, escribible por el usuario, por un **enlace simbólico del Registro** que apunte a un destino elegido por el atacante. Cuando se realiza la copia como SYSTEM, se sigue el enlace y se escriben valores controlados por el atacante en la clave de destino arbitraria.

Idea clave:

- Destino de escritura de la víctima (escribible por el usuario):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- El atacante sustituye esa clave por un **enlace del Registro** a cualquier otra clave.
- SYSTEM realiza la copia y escribe en la clave elegida por el atacante con permisos de SYSTEM.

Esto proporciona una primitiva de **escritura arbitraria en el registro como SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Ganar la ventana de tiempo con oplocks

Hay una breve ventana de tiempo entre el inicio de **`osk.exe` como SYSTEM** y la escritura de la clave por sesión. Para que sea fiable, el exploit coloca un **oplock** en:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Cuando se activa el oplock, el atacante sustituye la clave HKLM por sesión por un vínculo del registro, deja que se complete la escritura de SYSTEM y después elimina el vínculo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Flujo de explotación de ejemplo (visión general)

1. Obtener el **identificador de sesión** actual del token de acceso.
2. Iniciar una instancia oculta de `osk.exe` y esperar brevemente (para asegurarse de que se active el oplock).
3. Escribir valores controlados por el atacante en:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Establecer un **oplock** en `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Activar el **escritorio seguro** (`LockWorkstation()`), lo que hace que se inicien `atbroker.exe` / `osk.exe` como SYSTEM.
6. Cuando se active el oplock, reemplazar `HKLM\...\Session<session id>\ATConfig\osk` por un **vínculo del registro** a un destino arbitrario.
7. Esperar brevemente a que se complete la copia de SYSTEM y, luego, eliminar el vínculo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Convertir la primitiva en ejecución como SYSTEM

Una cadena sencilla consiste en sobrescribir un valor de **configuración del servicio** (por ejemplo, `ImagePath`) y luego iniciar el servicio. La PoC de RegPwn sobrescribe `ImagePath` de **`msiserver`** y lo activa creando una instancia del **objeto COM de MSI**, lo que permite ejecutar código como **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Relacionado

Para ver las directivas que controlan las solicitudes de elevación de UAC, consulta [UAC - Control de cuentas de usuario](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Para consultar otros comportamientos del escritorio seguro / UIAccess, visita:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC de RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [El usuario .Default no es el usuario predeterminado - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Personalizar el perfil de usuario predeterminado mediante CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
