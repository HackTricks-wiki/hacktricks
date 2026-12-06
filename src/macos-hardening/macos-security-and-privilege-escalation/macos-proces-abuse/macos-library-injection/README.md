# <span class="translation-source-anchor" id="macos-library-injection"></span>Inyección de bibliotecas en macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> El código de **dyld es de código abierto** y se puede encontrar en [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) y descargar como archivo tar mediante una **URL como** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Proceso de Dyld**

Echa un vistazo a cómo Dyld carga bibliotecas dentro de los binarios en:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Véase también: [Carga reflexiva de Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Es similar a [**LD_PRELOAD en Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Permite indicar a un proceso que se va a ejecutar que cargue una biblioteca específica desde una ruta (si la variable de entorno está habilitada)<sup>[[4]](#references)</sup>

Esta técnica también se puede **usar como técnica ASEP** , ya que todas las aplicaciones instaladas tienen un plist llamado «Info.plist» que permite **asignar variables de entorno** mediante una clave llamada `LSEnvironmental`.

> [!TIP]
> Desde 2012, **Apple ha reducido drásticamente las capacidades** de **`DYLD_INSERT_LIBRARIES`**. Un proceso se considera **restringido** —y entonces `dyld` elimina todas las variables `DYLD_*` de su entorno— cuando se cumple cualquiera de estas condiciones:
>
> - El binario es `setuid/setgid`
> - El Mach-O tiene una sección **`__RESTRICT/__restrict`**
> - El binario está firmado con el tiempo de ejecución reforzado y AMFI no le concede los permisos de «path/print variables», es decir, carece de [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Comprueba los **derechos** de un binario con: `codesign -dv --entitlements :- </path/to/bin>`
>
> En la versión actual de `dyld`, esto ya no lo decide únicamente `dyld`: `ProcessConfig::Security::Security()` consulta a **AMFI** mediante `amfi_check_dyld_policy_self()` y luego llama a `pruneEnvVars()`. El código exacto se explica paso a paso más abajo, en [Depurar las variables de entorno `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Validación de bibliotecas

Aunque el binario permita la variable de entorno **`DYLD_INSERT_LIBRARIES`** , no cargará una biblioteca personalizada si valida su firma.

Para cargar una biblioteca personalizada, el binario debe tener **uno de los siguientes derechos**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

o el binario **no debería** tener la **marca de tiempo de ejecución reforzado** ni la **marca de validación de bibliotecas**.

Puedes comprobar si un binario tiene **tiempo de ejecución reforzado** con `codesign --display --verbose <bin>`, comprobando la marca runtime en **`CodeDirectory`** , así: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

También puedes cargar una biblioteca si está **firmada con el mismo certificado que el binario**.

Encuentra un ejemplo de cómo (ab)usar esto y consulta las restricciones en:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Secuestro de dylibs

> [!CAUTION]
> Recuerda que las **restricciones anteriores de Library Validation también se aplican** al realizar ataques de secuestro de dylibs.

Al igual que en Windows, en macOS puedes **secuestrar dylibs** para hacer que las **aplicaciones ejecuten código arbitrario**. Desde una cuenta de usuario normal, quizá no sea posible, porque escribir dentro de un paquete `.app` para secuestrar una biblioteca puede requerir un permiso de TCC.\
Sin embargo, la forma en que las aplicaciones de **macOS** **cargan** bibliotecas está **más restringida** que en Windows. Los desarrolladores de malware aún pueden usar esta técnica para **pasar desapercibidos**, pero es mucho menos probable que la aprovechen para escalar privilegios.

En primer lugar, es **más común** encontrar que los **binarios de macOS indican la ruta completa** a las bibliotecas que deben cargarse. En segundo lugar, **macOS nunca busca** bibliotecas en las carpetas de **$PATH** .

La parte **principal** del **código** relacionado con esta funcionalidad está en **`ImageLoader::recursiveLoadLibraries`** , en `ImageLoader.cpp`.

Hay **4 comandos de encabezado diferentes** que un binario Mach-O puede usar para cargar bibliotecas:

- El comando **`LC_LOAD_DYLIB`** es el comando habitual para cargar una dylib.
- El comando **`LC_LOAD_WEAK_DYLIB`** funciona como el anterior, pero si no se encuentra la dylib, la ejecución continúa sin errores.
- El comando **`LC_REEXPORT_DYLIB`** actúa como proxy de los símbolos de otra biblioteca (o los vuelve a exportar).
- El comando **`LC_LOAD_UPWARD_DYLIB`** se usa cuando dos bibliotecas dependen una de la otra (esto se denomina _dependencia ascendente_).

Sin embargo, hay **2 tipos de secuestro de dylibs**:

- **Bibliotecas enlazadas débilmente que faltan**: Esto significa que la aplicación intentará cargar una biblioteca inexistente, configurada con **LC_LOAD_WEAK_DYLIB**. Entonces, **si un atacante coloca una dylib donde se espera, se cargará**.
  - El hecho de que el enlace sea «débil» significa que la aplicación seguirá ejecutándose aunque no se encuentre la biblioteca.
  - El **código relacionado** está en la función `ImageLoaderMachO::doGetDependentLibraries` de `ImageLoaderMachO.cpp`, donde `lib->required` solo es `false` cuando `LC_LOAD_WEAK_DYLIB` es true.
  - **Busca bibliotecas enlazadas débilmente** en los binarios con (más adelante tienes un ejemplo de cómo crear bibliotecas para secuestrarlas):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configurados con @rpath**: los binarios Mach-O pueden incluir los comandos **`LC_RPATH`** y **`LC_LOAD_DYLIB`**. En función de los **valores** de esos comandos, las **bibliotecas** se **cargarán** desde **distintos directorios**.
  - **`LC_RPATH`** contiene las rutas de algunas carpetas que el binario usa para cargar bibliotecas.
  - **`LC_LOAD_DYLIB`** contiene la ruta a las bibliotecas específicas que se deben cargar. Estas rutas pueden contener **`@rpath`**, que se **reemplazará** por los valores de **`LC_RPATH`**. Si hay varias rutas en **`LC_RPATH`** , todas se usarán para buscar la biblioteca que se va a cargar. Ejemplo:
    - Si **`LC_LOAD_DYLIB`** contiene `@rpath/library.dylib` y **`LC_RPATH`** contiene `/application/app.app/Contents/Framework/v1/` y `/application/app.app/Contents/Framework/v2/`. Se usarán ambas carpetas para cargar `library.dylib`. Si la biblioteca no existe en `[...]/v1/` y un atacante pudiera colocarla allí para secuestrar la carga de la biblioteca en `[...]/v2/`, ya que se sigue el orden de las rutas en **`LC_LOAD_DYLIB`** .
  - **Busca rutas rpath y bibliotecas** en los binarios con: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Es la **ruta** al directorio que contiene el **archivo ejecutable principal**.
>
> **`@loader_path`**: Es la **ruta** al **directorio** que contiene el **binario Mach-O** con el comando de carga.
>
> - Cuando se usa en un ejecutable, **`@loader_path`** es, en la práctica, lo **mismo** que **`@executable_path`**.
> - Cuando se usa en una **dylib**, **`@loader_path`** proporciona la **ruta** a la **dylib**.

La forma de **escalar privilegios** abusando de esta funcionalidad se daría en el caso poco frecuente de que una **aplicación** ejecutada **por** **root** esté **buscando** alguna **biblioteca en alguna carpeta donde el atacante tenga permisos de escritura.**

> [!TIP]
> Un buen **escáner** para encontrar **bibliotecas faltantes** en aplicaciones es [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) o una [**versión CLI**](https://github.com/pandazheng/DylibHijack).\
> Se puede encontrar un **informe con detalles técnicos** sobre esta técnica [**aquí**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Ejemplo**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Ejecutable con enlace simbólico y App Translocation

En el primer inicio desde una imagen de disco o un ZIP descargado, [App Translocation](../../macos-security-protections/macos-gatekeeper.md) normalmente ejecuta la aplicación desde una ubicación aleatoria de solo lectura. Por tanto, los archivos externos a los que se hace referencia en relación con el paquete original dejan de estar disponibles.<sup>[[6]](#references)</sup> En una demostración con macOS 26, al abrir un **enlace simbólico al ejecutable de la aplicación** en lugar del `.app`, se inició desde la ruta original de la imagen de disco. Esto mantiene accesible una ubicación relativa externa de dylib, lo que permite un secuestro que de otro modo sería válido.<sup>[[5]](#references)</sup>

Para probar esta variante, primero identifica una aplicación de confianza que busque una dylib externa mediante una ruta relativa y comprueba las condiciones de [validación de bibliotecas](#library-validation). Mantén intacta la aplicación firmada. Coloca la dylib candidata en la ruta anterior que buscará el cargador y, antes de empaquetar el contenedor de prueba, crea un enlace simbólico relativo al ejecutable `Contents/MacOS` de la aplicación. Después de descargar y montar el contenedor, abre ese enlace simbólico en Finder e inspecciona la ruta del proceso y las imágenes cargadas; una ruta bajo `AppTranslocation` significa que no se produjo la elusión. Usa el [ejemplo de construcción del secuestrador](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) para obtener versiones de biblioteca y exportaciones compatibles.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

Esto solo aborda la translocación. La evaluación de Gatekeeper, la notarización y la validación de bibliotecas aún pueden rechazar la aplicación o la dylib; la ausencia de `AppTranslocation` en `ps` no demuestra que se haya cargado el secuestrador.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Secuestro de Dlopen

> [!CAUTION]
> Recuerda que también se aplican las **restricciones previas de validación de bibliotecas** al realizar ataques de secuestro de Dlopen.

De **`man dlopen`**:

- Cuando la ruta **no contiene una barra** (es decir, es solo un nombre de archivo), **dlopen() realizará una búsqueda**. Si **`$DYLD_LIBRARY_PATH`** se había definido al iniciar, dyld **buscará primero en ese directorio**. A continuación, si el archivo Mach-O que realiza la llamada o el ejecutable principal especifican un **`LC_RPATH`**, dyld **buscará en esos** directorios. A continuación, si el proceso no tiene **restricciones**, dyld buscará en el **directorio de trabajo actual**. Por último, para los binarios antiguos, dyld probará algunas rutas alternativas. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** se había definido al iniciar, dyld buscará en **esos directorios**; de lo contrario, dyld buscará en **`/usr/local/lib/`** (si el proceso no tiene restricciones), y luego en **`/usr/lib/`** (esta información se ha tomado de **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (si no tiene restricciones)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (si no tiene restricciones)
  6. `/usr/lib/`

> [!CAUTION]
> Si el nombre no contiene barras, habría dos formas de secuestrarlo:
>
> - Si algún **`LC_RPATH`** tiene permisos de **escritura** (pero se comprueba la firma, así que para esto también es necesario que el binario no tenga restricciones)
> - Si el binario **no tiene restricciones** , es posible cargar algo desde el directorio de trabajo actual (o aprovechar una de las variables de entorno mencionadas)

- Cuando la ruta **parece una ruta de framework** (p. ej., `/stuff/foo.framework/foo`), si **`$DYLD_FRAMEWORK_PATH`** se había definido al iniciar, dyld buscará primero en ese directorio la **ruta parcial del framework** (p. ej., `foo.framework/foo`). A continuación, dyld probará la **ruta proporcionada tal cual** (usando el directorio de trabajo actual para las rutas relativas). Por último, para los binarios antiguos, dyld probará algunas rutas alternativas. Si **`$DYLD_FALLBACK_FRAMEWORK_PATH`** se había definido al iniciar, dyld buscará en esos directorios. De lo contrario, buscará en **`/Library/Frameworks`** (en macOS si el proceso no tiene restricciones) y luego en **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. ruta proporcionada (usando el directorio de trabajo actual para las rutas relativas si no tiene restricciones)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (si no tiene restricciones)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Si se trata de una ruta de framework, se podría secuestrar de esta forma:
>
> - Si el proceso **no tiene restricciones**, aprovechando la **ruta relativa desde el directorio de trabajo actual** y las variables de entorno mencionadas (aunque la documentación no indica que, si el proceso tiene restricciones, DYLD\_\* se eliminan las variables de entorno)

- Cuando la ruta **contiene una barra, pero no es una ruta de framework** (es decir, una ruta completa o una ruta parcial a una biblioteca dinámica), dlopen() primero busca (si está definida) en **`$DYLD_LIBRARY_PATH`** (usando la parte final de la ruta). A continuación, dyld **prueba la ruta proporcionada** (usando el directorio de trabajo actual para las rutas relativas, pero solo en procesos sin restricciones). Por último, para los binarios antiguos, dyld probará algunas rutas alternativas. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** se había definido al iniciar, dyld buscará en esos directorios; de lo contrario, dyld buscará en **`/usr/local/lib/`** (si el proceso no tiene restricciones) y luego en **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. ruta proporcionada (usando el directorio de trabajo actual para las rutas relativas si no tiene restricciones)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (si no está restringido)
  5. `/usr/lib/`

> [!CAUTION]
> Si el nombre contiene barras y no es un framework, la forma de secuestrarlo sería:
>
> - Si el binario está **sin restricciones** , es posible cargar algo desde el directorio de trabajo actual o desde `/usr/local/lib` (o abusar de una de las variables de entorno mencionadas).

> [!TIP]
> Nota: No hay **ningún** archivo de configuración para **controlar la búsqueda de dlopen**.
>
> Nota: A un ejecutable setuid/setgid o a otro proceso que AMFI considere restringido se le **eliminan las variables `DYLD_*`**, pero no todas las variables de entorno. Los derechos de acceso por sí solos no implican esta restricción; comprueba por separado la [poda de AMFI](#prune-dyld_-env-variables) y la [validación de bibliotecas](#library-validation).<sup>[[1]](#references)</sup>
>
> Nota: Las plataformas Apple usan archivos «universales» para combinar bibliotecas de 32 y 64 bits. Esto significa que **no hay rutas de búsqueda separadas para 32 y 64 bits**.
>
> Nota: En las plataformas Apple, la mayoría de las bibliotecas dinámicas del sistema operativo están **combinadas en la caché de dyld** y no existen en el disco. Por lo tanto, llamar a **`stat()`** para comprobar de antemano si existe una biblioteca dinámica del sistema operativo **no funcionará**. Sin embargo, **`dlopen_preflight()`** usa los mismos pasos que **`dlopen()`** para encontrar un archivo mach-o compatible.

**Comprobar las rutas**

Comprobemos todas las opciones con el siguiente código:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

Si lo compilas y lo ejecutas, podrás ver **dónde se intentó buscar cada biblioteca sin éxito**. También puedes **filtrar los registros del sistema de archivos**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Secuestro de rutas relativas

Si un **binario o aplicación con privilegios** (como uno SUID o un binario con derechos de acceso potentes) está **cargando una biblioteca mediante una ruta relativa** (por ejemplo, usando `@executable_path` o `@loader_path`) y tiene la **validación de bibliotecas deshabilitada**, podría ser posible mover el binario a una ubicación donde el atacante pueda **modificar la biblioteca cargada mediante la ruta relativa** y aprovecharlo para inyectar código en el proceso.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Eliminar las variables de entorno `DYLD_*`

Las versiones antiguas de `dyld` (`dyld2.cpp`) determinaban esto dentro del proceso mediante `issetugid()`, `hasRestrictedSegment()` y `csops(CS_OPS_STATUS)`. En el **`dyld` actual, la decisión se delega en AMFI**, y el código está en `ProcessConfig::Security::Security()`, en `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

Conviene destacar dos aspectos:

- La poda solo se aplica en **macOS / Mac Catalyst / DriverKit** , y únicamente cuando AMFI no ha concedido **ninguno** de estos permisos: `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- La consulta a AMFI recibe las propiedades del propio ejecutable:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

donde `isRestricted()` comprueba literalmente el segmento `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

A continuación, `pruneEnvVars()` elimina **todas** las variables cuyo nombre empieza por `DYLD_` y desplaza hacia abajo los parámetros `apple[]`, de modo que los procesos secundarios de un proceso restringido tampoco las heredan:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> Consecuencia práctica: **`DYLD_*` se elimina cuando el proceso está restringido** — setuid/setgid, una sección `__RESTRICT/__restrict` o binarios con tiempo de ejecución reforzado o con derechos que AMFI se niega a concederles las opciones de ruta o de impresión. Si, en cambio, el proceso solo tiene **validación de bibliotecas** (`CS_REQUIRE_LV`), las variables se conservan, pero la dylib insertada debe estar firmada por el **mismo ID de equipo** (o por Apple), así que necesitas uno de los derechos que desactivan la validación de bibliotecas para poder cargar código.

Como ahora la decisión depende de AMFI, la forma más rápida de saber qué obtendrá un binario determinado es comprobar en qué se basa AMFI — los derechos y las opciones de firma — en lugar de mirar `dyld` directamente:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Comprobar las restricciones

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID y SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Sección `__RESTRICT` con segmento `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Tiempo de ejecución reforzado

Crea un certificado nuevo en el Llavero y úsalo para firmar el binario:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> Ten en cuenta que, aunque haya binarios firmados con las opciones **`0x0(none)`**, pueden recibir dinámicamente la opción **`CS_RESTRICT`** al ejecutarse, por lo que esta técnica no funcionará con ellos.
>
> Puedes comprobar si un proceso tiene esta opción con (consulta [**csops aquí**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> y luego comprobar si la opción 0x800 está activada.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (comprobación de `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (inicio del proceso e inserción de bibliotecas)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Secuestro de dylib en macOS: ¿muerto o vivo?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Preparación de software para Mac para su distribución](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
