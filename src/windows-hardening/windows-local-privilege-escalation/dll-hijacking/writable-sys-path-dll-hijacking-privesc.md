# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Escalada de privilegios mediante PATH del sistema escribible y secuestro de DLL

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Introducción

Si puedes **escribir en un directorio de `PATH` para todo el sistema** (no solo en tu `PATH` de usuario), quizá puedas **escalar privilegios** en el sistema.

Esto puede aprovecharse mediante el **secuestro de DLL** cuando un servicio o proceso con más privilegios intenta cargar una DLL que no existe en las ubicaciones de búsqueda anteriores y, finalmente, busca en el directorio escribible de `PATH` del sistema.

Una entrada escribible en `PATH` de la máquina es solo una **condición básica**, no una prueba de ejecución de código. En una aplicación sin empaquetar que utiliza el orden de búsqueda estándar, se llega a `PATH` después de la redirección, los conjuntos de API, SxS, la lista de módulos cargados, KnownDLLs, los directorios de la aplicación y de Windows, y el directorio actual. Una ruta completa o una directiva `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` puede excluir por completo `PATH`.<sup>[[4]](#references)</sup>

Para obtener más información sobre el **secuestro de DLL**, consulta:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Escalada de privilegios mediante secuestro de DLL

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Encontrar una DLL faltante

Primero, **identifica un proceso** que se ejecute con **más privilegios** y que intente **cargar una DLL desde un directorio escribible de `PATH` del sistema**.

Ten en cuenta que esta técnica depende de una entrada de **PATH de máquina/sistema** , no solo de tu **PATH de usuario**. Por eso, antes de dedicar tiempo a Procmon, conviene enumerar las entradas de **PATH de máquina** y comprobar cuáles son escribibles:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

El texto de las ACL puede inducir a error porque la pertenencia a grupos, las ACE de denegación y los permisos heredados afectan al resultado. En una prueba autorizada, una comprobación de creación y eliminación verifica el **acceso efectivo del token actual** (es intrusiva y puede generar alertas):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Confirma el `PATH` efectivo del objetivo

El `PATH` de máquina leído del registro son datos de configuración; el cargador utiliza el bloque de entorno del **proceso objetivo**. Cada proceso tiene su propio bloque de entorno y, normalmente, un proceso hijo hereda una copia del entorno de su proceso padre. Por lo tanto, un servicio de larga duración puede conservar un valor anterior, y un servicio iniciado con un entorno personalizado puede diferir del valor que aparece en tu shell. Considera una comprobación observada en Procmon del directorio exacto por parte del PID objetivo como la fuente de verdad; después de cambiar `PATH` en un laboratorio, reinicia el árbol de procesos pertinente o reinicia el equipo antes de concluir que no se produce la búsqueda.<sup>[[5]](#references)</sup>

El problema en estos casos es que probablemente esos procesos ya están en ejecución. Para identificar las DLL que los servicios intentan cargar sin éxito, inicia Procmon lo antes posible (antes de que se inicien los procesos) y, a continuación:

> [!WARNING]
> Añadir un directorio escribible por el usuario a `PATH` de máquina **crea la condición vulnerable**. Hazlo solo en una máquina virtual de investigación aislada para descubrir qué procesos con privilegios acceden a `PATH`; en un equipo evaluado, supervisa la entrada escribible existente sin cambiar la configuración del sistema.<sup>[[1]](#references)</sup>

- **Crea** la carpeta `C:\privesc_hijacking` y añade la ruta `C:\privesc_hijacking` a la **variable de entorno Path del sistema**. Puedes hacerlo **manualmente** o con **PS**:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Inicia **`procmon`** y ve a **`Options`** --> **`Enable boot logging`** y pulsa **`OK`** en el mensaje.
- Luego, **reinicia** el equipo. Cuando se reinicie, **`procmon`** empezará a **registrar** eventos lo antes posible.
- Una vez que **Windows** haya **iniciado, ejecuta `procmon`** de nuevo; te indicará que ya se estaba ejecutando y **te preguntará si quieres guardar** los eventos en un archivo. Di **sí** y **guarda los eventos en un archivo**.
- **Después** de que se **genere** el **archivo**, **cierra** la ventana abierta de **`procmon`** y **abre el archivo de eventos**.
- Añade estos **filtros** para encontrar todas las DLL que un **proceso intentó cargar** desde la carpeta de la ruta del sistema con permisos de escritura:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **El registro de inicio solo es necesario para los servicios que se inician demasiado pronto** como para observarlos de otro modo. Si puedes **activar el servicio o programa objetivo cuando quieras** (por ejemplo, interactuando con su interfaz COM, reiniciando el servicio o volviendo a iniciar una tarea programada), suele ser más rápido mantener una captura normal de Procmon con filtros como **`Path contains .dll`**, **`Result is NAME NOT FOUND`** y **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>DLL no detectadas

Al ejecutarlo en una **máquina virtual gratuita (VMware) con Windows 11** , obtuve estos resultados:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

En este caso, ignora los resultados `.exe`. Las búsquedas de DLL no encontradas procedían de:

| Servicio                         | DLL                | Línea de CMD                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Programador de tareas (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Servicio de directivas de diagnóstico (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

El siguiente ejemplo utiliza la técnica descrita en este artículo sobre [**el abuso de `WptsExtensions.dll` para escalar privilegios**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Otros candidatos que vale la pena analizar

`WptsExtensions.dll` es un buen ejemplo, pero no es la única **DLL fantasma** recurrente que aparece en servicios con privilegios elevados. Las reglas modernas de búsqueda y los catálogos públicos de secuestros de DLL todavía incluyen nombres como:<sup>[[2]](#references)</sup>

| Servicio / escenario | DLL ausente | Notas |
| --- | --- | --- |
| Programador de tareas (`Schedule`) | `WptsExtensions.dll` | Candidato clásico para **SYSTEM** en sistemas cliente. Es una buena opción cuando el directorio con permisos de escritura está en la **ruta PATH de la máquina** y el servicio busca la DLL durante el inicio. |
| NetMan en Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Interesante en las **ediciones de servidor** , porque el servicio se ejecuta como **SYSTEM** y, en algunas compilaciones, un **usuario normal puede activarlo a petición** , lo que lo hace mejor que los casos que solo funcionan al reiniciar. |
| Servicio de plataforma de dispositivos conectados (`CDPSvc`) | `cdpsgshims.dll` | Normalmente devuelve primero **`NT AUTHORITY\LOCAL SERVICE`** . A menudo, eso sigue siendo suficiente porque el token tiene **`SeImpersonatePrivilege`**, así que puedes encadenarlo con [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Toma estos nombres como **indicios para el triaje**, no como éxitos garantizados: **dependen de la edición y la compilación**, y Microsoft puede cambiar el comportamiento entre versiones. Lo importante es buscar **DLL que falten en servicios privilegiados que recorren la variable PATH de la máquina**, especialmente si el servicio puede **volver a activarse sin reiniciar**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Valida un candidato antes de aprovecharlo

Un evento `NAME NOT FOUND` por sí solo no basta. Antes de colocar una carga útil, verifica toda la cadena:<sup>[[1]](#references)[[4]](#references)</sup>

1. El evento corresponde al **PID, la línea de comandos, la cuenta del servicio y el nivel de integridad** esperados, y la ruta que falta es exactamente el directorio de `PATH` de la máquina con permisos de escritura.
2. Para el mismo nombre base de DLL, ningún directorio anterior devuelve `SUCCESS`, y el módulo no está disponible en la lista de módulos cargados, KnownDLLs, la redirección ni un manifiesto SxS.
3. La prueba se repite cuando un usuario con pocos privilegios invoca el mecanismo de activación previsto. Una búsqueda que solo ocurre durante el arranque puede aprovecharse, pero es mucho menos práctica que una a petición.
4. La arquitectura de la carga útil coincide con la del proceso. Si la aplicación resuelve exportaciones más adelante, crea un proxy de la DLL legítima o exporta los símbolos esperados; consulta [Crear y compilar DLL](README.md#creating-and-compiling-dlls).
5. Primero usa una DLL canaria inocua que registre el PID, la identidad y la marca de tiempo. En Procmon, exige que se produzca un **`Load Image`** correcto desde la ruta donde la colocaste, en lugar de suponer que una consulta de archivo anterior provocó la ejecución.

### <span class="translation-source-anchor" id="exploitation"></span>Explotación

Para **escalar privilegios**, secuestra **`WptsExtensions.dll`**. Una vez que conozcas la **ruta** y el **nombre** , genera la DLL maliciosa.

Puedes [**probar a usar cualquiera de estos ejemplos**](README.md#creating-and-compiling-dlls). Podrías ejecutar cargas útiles como obtener una shell inversa, añadir un usuario, ejecutar un beacon...

> [!WARNING]
> Ten en cuenta que **no todos los servicios se ejecutan** como **`NT AUTHORITY\SYSTEM`**. Algunos se ejecutan como **`NT AUTHORITY\LOCAL SERVICE`**, que tiene **menos privilegios**, por lo que abusar de uno de estos servicios puede no permitirte crear un usuario nuevo.\
> Sin embargo, esa cuenta tiene el derecho de usuario **`SeImpersonatePrivilege`** , así que puedes usar la [**suite Potato para escalar privilegios**](../roguepotato-and-printspoofer.md). En este caso, una shell inversa es una mejor opción que intentar crear un usuario.

El servicio **Programador de tareas** normalmente se ejecuta como **`NT AUTHORITY\SYSTEM`**, pero verifica la implementación real y no deduzcas la identidad de ejecución únicamente por el nombre del servicio:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Tras **generar la DLL maliciosa** (_en mi caso usé una shell inversa x64 y conseguí una shell, pero Defender la eliminó porque era de msfvenom_), guárdala en la ruta del sistema con permisos de escritura, con el nombre **WptsExtensions.dll** , y **reinicia** el equipo (o reinicia el servicio, o haz lo que sea necesario para volver a ejecutar el servicio o programa afectado).

Al reiniciar el servicio, la **DLL debería cargarse y ejecutarse** (puedes **reutilizar** el truco de **Procmon** para comprobar si la **biblioteca se cargó según lo previsto**).

> [!NOTE]
> Planifica la limpieza antes de activarlo. Un servicio puede mantener la DLL asignada y bloquear el archivo hasta que se detenga; en el caso de `WptsExtensions.dll`, detener el Programador de tareas requiere privilegios elevados. Una vez obtenido el contexto deseado, detén el objetivo de forma segura, elimina la carga útil y revierte cualquier cambio de `PATH` exclusivo del laboratorio.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Corrección y detección

Elimina los permisos de escritura débiles de todos los directorios de `PATH` de la máquina y quita las entradas obsoletas. Los desarrolladores deberían cargar las bibliotecas de confianza mediante su ruta completa o restringir la resolución con las opciones de búsqueda de `SetDefaultDllDirectories` / `LoadLibraryEx`. Los defensores pueden correlacionar los cambios en `PATH` de la máquina con procesos privilegiados que cargan DLL desde directorios que no son del sistema y en los que los usuarios pueden escribir.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [El secuestro de DLL en Windows (ojalá) aclarado](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [DLL sospechosa cargada para persistencia o escalada de privilegios](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [Secuestro de DLL: escalada de privilegios en Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Orden de búsqueda de bibliotecas de vínculos dinámicos](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Variables de entorno](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
