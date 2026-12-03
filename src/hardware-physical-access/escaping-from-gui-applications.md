# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Escapar de quioscos

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Comprobar el dispositivo físico

| Componente       | Acción                                                                                  |
| ---------------- | --------------------------------------------------------------------------------------- |
| Botón de encendido | Apagar y volver a encender el dispositivo puede mostrar la pantalla de inicio          |
| Cable de alimentación | Compruebe si el dispositivo se reinicia al interrumpir brevemente la alimentación |
| Puertos USB      | Conecte un teclado físico para disponer de más atajos                                    |
| Ethernet         | Un escaneo de red o la captura de tráfico pueden permitir una explotación adicional     |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Comprobar las acciones posibles dentro de la aplicación con interfaz gráfica

Los **cuadros de diálogo comunes** son opciones como **guardar un archivo**, **abrir un archivo** o seleccionar una fuente, un color... La mayoría **ofrecen todas las funciones del Explorador**. Esto significa que podrá acceder a las funciones del Explorador si puede acceder a estas opciones:

- Cerrar/Cerrar como
- Abrir/Abrir con
- Imprimir
- Exportar/Importar
- Buscar
- Escanear

Debe comprobar si puede:

- Modificar o crear archivos
- Crear enlaces simbólicos
- Acceder a áreas restringidas
- Ejecutar otras aplicaciones

### <span class="translation-source-anchor" id="command-execution"></span>Ejecución de comandos

Es posible que **mediante una opción `Open with`** pueda abrir o ejecutar algún tipo de shell.

#### Windows

Por ejemplo, _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ Encontrará más binarios que pueden utilizarse para ejecutar comandos (y realizar acciones inesperadas) aquí: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Más información aquí: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Eludir las restricciones de rutas

- **Variables de entorno**: Hay muchas variables de entorno que apuntan a alguna ruta
- **Otros protocolos**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Enlaces simbólicos**
- **Atajos**: CTRL+N (abrir una nueva sesión), CTRL+R (ejecutar comandos), CTRL+SHIFT+ESC (Administrador de tareas), Windows+E (abrir el Explorador), CTRL-B, CTRL-I (Favoritos), CTRL-H (Historial), CTRL-L, CTRL-O (cuadro de diálogo Archivo/Abrir), CTRL-P (cuadro de diálogo Imprimir), CTRL-S (Guardar como)
  - Menú de administración oculto: CTRL-ALT-F8, CTRL-ESC-F9
- **URI de Shell**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Rutas UNC**: Rutas para conectarse a carpetas compartidas. Debe intentar conectarse a C$ del equipo local ("\\\127.0.0.1\c$\Windows\System32")
  - **Más rutas UNC:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Escapar de escritorios restringidos (Citrix/RDS/VDI)

- **Uso de cuadros de diálogo como punto de partida**: Utilice los cuadros de diálogo *Abrir/Guardar/Imprimir en archivo* como un Explorador limitado. Pruebe `*.*` / `*.exe` en el campo del nombre de archivo, haga clic con el botón derecho en las carpetas para seleccionar **Abrir en una ventana nueva** y utilice **Propiedades → Abrir ubicación del archivo** para ampliar las posibilidades de navegación.<sup>[[1]](#references)</sup>
- **Crear vías de ejecución desde los cuadros de diálogo**: Cree un archivo nuevo y cámbiele el nombre a `.CMD` o `.BAT`, o cree un acceso directo que apunte a `%WINDIR%\System32` (o a un binario específico como `%WINDIR%\System32\cmd.exe`).
- **Puntos de partida para iniciar una shell**: Si puede navegar hasta `cmd.exe`, pruebe a **arrastrar y soltar** cualquier archivo sobre él para abrir una consola de comandos. Si puede acceder al Administrador de tareas (`CTRL+SHIFT+ESC`), utilice **Ejecutar nueva tarea**.
- **Eludir restricciones mediante el Programador de tareas**: Si las shells interactivas están bloqueadas, pero se permite programar tareas, cree una tarea para ejecutar `cmd.exe` (mediante la interfaz gráfica `taskschd.msc` o `schtasks.exe`).
- **Listas de permitidos débiles**: Si la ejecución se permite según el **nombre o la extensión del archivo**, cambie el nombre de su payload por uno permitido. Si se permite según el **directorio**, copie el payload en una carpeta de programas permitida y ejecútelo allí.
- **Buscar rutas de preparación con permisos de escritura**: Empiece por `%TEMP%` y enumere las carpetas con permisos de escritura mediante Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Siguiente paso**: Si consigues acceso a una shell, pasa a la lista de comprobación de LPE en Windows:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Descarga tus binarios

Consola: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorador: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Editor del registro: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Acceso al sistema de archivos desde el navegador

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Atajos de teclado

- Teclas especiales – Pulsa SHIFT 5 veces
- Teclas de mouse – SHIFT+ALT+NUMLOCK
- Contraste alto – SHIFT+ALT+PRINTSCN
- Teclas de alternancia – Mantén pulsado NUMLOCK durante 5 segundos
- Teclas de filtro – Mantén pulsada la tecla SHIFT derecha durante 12 segundos
- WINDOWS+F1 – Búsqueda de Windows
- WINDOWS+D – Mostrar el escritorio
- WINDOWS+E – Abrir el Explorador de Windows
- WINDOWS+R – Ejecutar
- WINDOWS+U – Centro de accesibilidad
- WINDOWS+F – Buscar
- SHIFT+F10 – Menú contextual
- CTRL+SHIFT+ESC – Administrador de tareas
- CTRL+ALT+DEL – Pantalla de inicio en las versiones más recientes de Windows
- F1 – Ayuda F3 – Buscar
- F6 – Barra de direcciones
- F11 – Activar o desactivar la pantalla completa en Internet Explorer
- CTRL+H – Historial de Internet Explorer
- CTRL+T – Internet Explorer – Nueva pestaña
- CTRL+N – Internet Explorer – Nueva página
- CTRL+O – Abrir archivo
- CTRL+S – Guardar CTRL+N – Nueva sesión de RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Gestos de deslizamiento

- Desliza el dedo de izquierda a derecha para ver todas las ventanas abiertas, minimizar la aplicación KIOSK y acceder directamente a todo el sistema operativo;
- Desliza el dedo de derecha a izquierda para abrir el Centro de actividades, minimizar la aplicación KIOSK y acceder directamente a todo el sistema operativo;
- Desliza el dedo desde el borde superior para mostrar la barra de título de una aplicación abierta en modo de pantalla completa;
- Desliza el dedo hacia arriba desde el borde inferior para mostrar la barra de tareas en una aplicación a pantalla completa.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Trucos de Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>«Barra de herramientas de imagen»

Es una barra de herramientas que aparece en la parte superior izquierda de una imagen al hacer clic en ella. Podrás guardar, imprimir, enviar por correo y abrir «Mis imágenes» en el Explorador. El kiosco debe estar usando Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Protocolo Shell

Escribe estas URL para obtener una vista del Explorador:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Panel de control
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Mi PC
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Mis sitios de red
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Mostrar las extensiones de archivo

Consulta esta página para obtener más información: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Trucos de los navegadores

Versiones de respaldo de iKat:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Crea un cuadro de diálogo común con JavaScript y accede al explorador de archivos: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Fuente: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Gestos y botones

- Desliza cuatro (o cinco) dedos hacia arriba / Pulsa dos veces el botón Home: Para ver la vista de multitarea y cambiar de aplicación
- Desliza cuatro o cinco dedos en una dirección u otra: Para cambiar a la aplicación siguiente o anterior
- Pellizca la pantalla con cinco dedos / Toca el botón Home / Desliza un dedo rápidamente hacia arriba desde la parte inferior de la pantalla: Para acceder a la pantalla de inicio
- Desliza lentamente un dedo entre 1 y 2 pulgadas desde la parte inferior de la pantalla: Aparecerá el dock
- Desliza un dedo hacia abajo desde la parte superior de la pantalla: Para ver las notificaciones
- Desliza un dedo hacia abajo desde la esquina superior derecha de la pantalla: Para ver el centro de control del iPad Pro
- Desliza un dedo entre 1 y 2 pulgadas desde el lado izquierdo de la pantalla: Para ver la vista Hoy
- Desliza rápidamente un dedo desde el centro de la pantalla hacia la derecha o hacia la izquierda: Para cambiar a la aplicación siguiente o anterior
- Mantén pulsado el botón de encendido/**apagado**/reposo de la esquina superior derecha del **iPad +** Desliza el control «Deslizar para **apagar**» completamente hacia la derecha: Para apagarlo
- Pulsa el botón de encendido/**apagado**/reposo de la esquina superior derecha del **iPad y el botón Home durante unos segundos**: Para forzar el apagado
- Pulsa rápidamente el botón de encendido/**apagado**/reposo de la esquina superior derecha del **iPad y el botón Home**: Para hacer una captura de pantalla que aparecerá en la esquina inferior izquierda de la pantalla. Pulsa ambos botones a la vez muy brevemente, ya que, si los mantienes pulsados durante unos segundos, se forzará el apagado.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Atajos de teclado

Necesitarás un teclado para iPad o un adaptador para teclado USB. Aquí solo se muestran los atajos que podrían ayudar a salir de la aplicación.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Tecla | Nombre         |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Flecha izquierda   |
| →   | Flecha derecha  |
| ↑   | Flecha arriba     |
| ↓   | Flecha abajo   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Atajos del sistema

Estos atajos sirven para ajustar la imagen y el sonido, según el uso del iPad.

| Atajo | Acción                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Atenuar la pantalla                                                                    |
| F2       | Aumentar el brillo de la pantalla                                                                |
| F7       | Volver a la canción anterior                                                                  |
| F8       | Reproducir/pausar                                                                     |
| F9       | Saltar a la siguiente canción                                                                      |
| F10      | Silenciar                                                                           |
| F11      | Bajar el volumen                                                                |
| F12      | Subir el volumen                                                                |
| ⌘ Space  | Mostrar una lista de los idiomas disponibles; para elegir uno, vuelve a pulsar la barra espaciadora. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Navegación en el iPad

| Atajo                                           | Acción                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Ir a la pantalla de inicio                                              |
| ⌘⇧H (Command-Shift-H)                              | Ir a la pantalla de inicio                                              |
| ⌘ (Space)                                          | Abrir Spotlight                                          |
| ⌘⇥ (Command-Tab)                                   | Mostrar las diez últimas aplicaciones utilizadas                                 |
| ⌘\~                                                | Ir a la última aplicación                                       |
| ⌘⇧3 (Command-Shift-3)                              | Captura de pantalla (aparece en la esquina inferior izquierda para guardarla o realizar alguna acción con ella) |
| ⌘⇧4                                                | Hacer una captura de pantalla y abrirla en el editor                    |
| Mantener pulsada ⌘                                   | Mostrar la lista de atajos disponibles para la aplicación                 |
| ⌘⌥D (Command-Option/Alt-D)                         | Mostrar el dock                                      |
| ^⌥H (Control-Option-H)                             | Botón Home                                             |
| ^⌥H H (Control-Option-H-H)                         | Mostrar la barra de multitarea                                      |
| ^⌥I (Control-Option-i)                             | Selector de elementos                                            |
| Escape                                             | Botón Atrás                                             |
| → (Right arrow)                                    | Elemento siguiente                                               |
| ← (Left arrow)                                     | Elemento anterior                                           |
| ↑↓ (Up arrow, Down arrow)                          | Tocar simultáneamente el elemento seleccionado                        |
| ⌥ ↓ (Option-Down arrow)                            | Desplazarse hacia abajo                                             |
| ⌥↑ (Option-Up arrow)                               | Desplazarse hacia arriba                                               |
| ⌥← or ⌥→ (Option-Left arrow or Option-Right arrow) | Desplazarse hacia la izquierda o hacia la derecha                                    |
| ^⌥S (Control-Option-S)                             | Activar o desactivar la voz de VoiceOver                         |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Cambiar a la aplicación anterior                              |
| ⌘⇥ (Command-Tab)                                   | Volver a la aplicación original                         |
| ←+→, then Option + ← or Option+→                   | Navegar por el dock                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Atajos de Safari

| Atajo                | Acción                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Abrir la ubicación                                    |
| ⌘T                      | Abrir una pestaña nueva                                   |
| ⌘W                      | Cerrar la pestaña actual                            |
| ⌘R                      | Actualizar la pestaña actual                          |
| ⌘.                      | Detener la carga de la pestaña actual                     |
| ^⇥                      | Cambiar a la pestaña siguiente                           |
| ^⇧⇥ (Control-Shift-Tab) | Ir a la pestaña anterior                         |
| ⌘L                      | Seleccionar el campo de entrada de texto/URL para modificarlo     |
| ⌘⇧T (Command-Shift-T)   | Abrir la última pestaña cerrada (se puede usar varias veces) |
| ⌘\[                     | Retroceder una página en el historial de navegación      |
| ⌘]                      | Avanzar una página en el historial de navegación   |
| ⌘⇧R                     | Activar el modo de lectura                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Atajos de Mail

| Atajo                   | Acción                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Abrir la ubicación                |
| ⌘T                         | Abrir una pestaña nueva               |
| ⌘W                         | Cerrar la pestaña actual        |
| ⌘R                         | Actualizar la pestaña actual      |
| ⌘.                         | Detener la carga de la pestaña actual |
| ⌘⌥F (Command-Option/Alt-F) | Buscar en tu buzón       |

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Cómo escapar de Citrix y otros entornos de escritorio restringidos](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Dame un navegador y te daré una shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 gestos exclusivos del iPad que debes conocer](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Guía de atajos de teclado del iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Los mejores atajos de teclado del iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Atajos de teclado del iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Mostrar las extensiones de archivo en el Explorador de Windows](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
