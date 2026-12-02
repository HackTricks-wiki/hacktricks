# <span class="translation-source-anchor" id="macos-library-injection"></span>Inyección de bibliotecas en macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> El código de **dyld es de código abierto** y se puede encontrar en [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/). También se puede descargar un archivo tar desde una **URL como** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Proceso de Dyld**

Consulta cómo Dyld carga bibliotecas dentro de los binarios en:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Consulta también: [Carga reflexiva de Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Es similar a [**LD_PRELOAD en Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Permite indicar a un proceso que va a ejecutarse que cargue una biblioteca específica desde una ruta (si la variable de entorno está habilitada)<sup>[[4]](#references)</sup>

Esta técnica también puede **usarse como técnica ASEP**, ya que cada aplicación instalada tiene un plist llamado "Info.plist" que permite **asignar variables de entorno** mediante una clave llamada `LSEnvironmental`.

> [!TIP]
> Desde 2012, **Apple ha reducido drásticamente la capacidad** de **`DYLD_INSERT_LIBRARIES`**. Un proceso se considera **restringido** —y entonces `dyld` elimina todas las variables `DYLD_*` de su entorno— cuando se cumple cualquiera de estas condiciones:
>
> - El binario es `setuid/setgid`
> - El Mach-O tiene una sección **`__RESTRICT/__restrict`**
> - El binario está firmado con hardened runtime y AMFI no le concede los permisos de "variables de ruta/impresión"; es decir, carece de [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Comprueba los **entitlements** de un binario con: `codesign -dv --entitlements :- </path/to/bin>`
>
> En el `dyld` actual, esto ya no lo decide únicamente `dyld`: `ProcessConfig::Security::Security()` consulta a **AMFI** mediante `amfi_check_dyld_policy_self()` y después llama a `pruneEnvVars()`. El código exacto se analiza en [Eliminación de las variables de entorno `DYLD_*`](#prune-dyld_-env-variables) más abajo.

### <span class="translation-source-anchor" id="library-validation"></span>Validación de bibliotecas

Aunque el binario permita la variable de entorno **`DYLD_INSERT_LIBRARIES`**, no cargará una biblioteca personalizada si valida su firma.

Para cargar una biblioteca personalizada, el binario debe tener **uno de los siguientes entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

o el binario **no debe** tener el **flag de hardened runtime** ni el **flag de validación de bibliotecas**.

Puedes comprobar si un binario tiene **hardened runtime** con `codesign --display --verbose <bin>`; comprueba el flag runtime en **`CodeDirectory`**, por ejemplo: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

También puedes cargar una biblioteca si está **firmada con el mismo certificado que el binario**.

Consulta un ejemplo de cómo (ab)usar esto y comprobar las restricciones en:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Secuestro de dylibs

> [!CAUTION]
> Recuerda que **las restricciones de validación de bibliotecas mencionadas anteriormente también se aplican** a los ataques de secuestro de dylibs.

Al igual que en Windows, en macOS puedes **secuestrar dylibs** para hacer que **las aplicaciones ejecuten código arbitrario**. Es posible que esto no se pueda hacer desde una cuenta de usuario normal, porque escribir dentro de un paquete `.app` para secuestrar una biblioteca puede requerir un permiso TCC.\
Sin embargo, la forma en que las aplicaciones de **macOS** **cargan** bibliotecas es **más restrictiva** que en Windows. Los desarrolladores de malware aún pueden usar esta técnica para **pasar desapercibidos**, pero es mucho menos probable que puedan aprovecharla para escalar privilegios.

En primer lugar, es **más frecuente** encontrar que **los binarios de macOS indican la ruta completa** de las bibliotecas que deben cargar. En segundo lugar, **macOS nunca busca** bibliotecas en los directorios de **$PATH**.

La parte **principal** del **código** relacionada con esta funcionalidad se encuentra en **`ImageLoader::recursiveLoadLibraries`**, en `ImageLoader.cpp`.

Hay **4 comandos de cabecera diferentes** que un binario Mach-O puede usar para cargar bibliotecas:

- El comando **`LC_LOAD_DYLIB`** es el comando habitual para cargar una dylib.
- El comando **`LC_LOAD_WEAK_DYLIB`** funciona como el anterior, pero, si no se encuentra la dylib, la ejecución continúa sin errores.
- El comando **`LC_REEXPORT_DYLIB`** actúa como intermediario de los símbolos de otra biblioteca (o los reexporta).
- El comando **`LC_LOAD_UPWARD_DYLIB`** se usa cuando dos bibliotecas dependen una de la otra (esto se denomina _dependencia ascendente_).

Sin embargo, hay **2 tipos de secuestro de dylibs**:

- **Bibliotecas enlazadas débilmente que faltan**: Esto significa que la aplicación intentará cargar una biblioteca inexistente configurada con **LC_LOAD_WEAK_DYLIB**. Entonces, **si un atacante coloca una dylib donde se espera encontrarla, esta se cargará**.
  - El hecho de que el enlace sea «débil» significa que la aplicación seguirá ejecutándose aunque no se encuentre la biblioteca.
  - El **código relacionado** se encuentra en la función `ImageLoaderMachO::doGetDependentLibraries` de `ImageLoaderMachO.cpp`, donde `lib->required` solo es `false` cuando `LC_LOAD_WEAK_DYLIB` es verdadero.
  - **Busca bibliotecas enlazadas débilmente** en binarios con lo siguiente (más adelante tienes un ejemplo de cómo crear bibliotecas para secuestro):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configurado con @rpath**: Los binarios Mach-O pueden tener los comandos **`LC_RPATH`** y **`LC_LOAD_DYLIB`**. Según los **valores** de esos comandos, las **bibliotecas** se **cargarán** desde **distintos directorios**.
  - **`LC_RPATH`** contiene las rutas de algunas carpetas que el binario utiliza para cargar bibliotecas.
  - **`LC_LOAD_DYLIB`** contiene la ruta de bibliotecas concretas que se deben cargar. Estas rutas pueden contener **`@rpath`**, que se **sustituirá** por los valores de **`LC_RPATH`**. Si hay varias rutas en **`LC_RPATH`**, se utilizarán todas para buscar la biblioteca que se debe cargar. Por ejemplo:
    - Si **`LC_LOAD_DYLIB`** contiene `@rpath/library.dylib` y **`LC_RPATH`** contiene `/application/app.app/Contents/Framework/v1/` y `/application/app.app/Contents/Framework/v2/`, se utilizarán ambas carpetas para cargar `library.dylib`**.** Si la biblioteca no existe en `[...]/v1/` y un atacante pudiera colocarla allí, podría secuestrar la carga de la biblioteca de `[...]/v2/`, ya que se sigue el orden de las rutas de **`LC_LOAD_DYLIB`**.
  - **Encuentra rutas rpath y bibliotecas** en los binarios con: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Es la **ruta** al directorio que contiene el **archivo ejecutable principal**.
>
> **`@loader_path`**: Es la **ruta** al **directorio** que contiene el **binario Mach-O** en el que se encuentra el comando de carga.
>
> - Cuando se utiliza en un ejecutable, **`@loader_path`** es, en la práctica, **igual** que **`@executable_path`**.
> - Cuando se utiliza en una **dylib**, **`@loader_path`** indica la **ruta** a la **dylib**.

La forma de **escalar privilegios** abusando de esta funcionalidad se daría en el caso poco frecuente de que una **aplicación** ejecutada **por** **root** **busque** alguna **biblioteca en una carpeta donde el atacante tenga permisos de escritura.**

> [!TIP]
> Un buen **escáner** para encontrar **bibliotecas ausentes** en aplicaciones es [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) o una [**versión CLI**](https://github.com/pandazheng/DylibHijack).\
> Puedes encontrar un buen **informe con detalles técnicos** sobre esta técnica [**aquí**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Ejemplo**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Secuestro de Dlopen

> [!CAUTION]
> Recuerda que **las restricciones anteriores de Library Validation también se aplican** al realizar ataques de secuestro de Dlopen.

De **`man dlopen`**:

- Cuando la ruta **no contiene una barra** (es decir, solo es un nombre de archivo), **dlopen() realizará una búsqueda**. Si **`$DYLD_LIBRARY_PATH`** estaba definida al iniciar el proceso, dyld **buscará primero en ese directorio**. Después, si el archivo mach-o que realiza la llamada o el ejecutable principal especifican un **`LC_RPATH`**, dyld **buscará en esos** directorios. A continuación, si el proceso **no tiene restricciones**, dyld buscará en el **directorio de trabajo actual**. Por último, para los binarios antiguos, dyld probará algunas rutas alternativas. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** estaba definida al iniciar el proceso, dyld buscará en **esos directorios**; de lo contrario, dyld buscará en **`/usr/local/lib/`** (si el proceso no tiene restricciones) y después en **`/usr/lib/`** (esta información procede de **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(si no tiene restricciones)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (si no tiene restricciones)
  6. `/usr/lib/`

> [!CAUTION]
> Si el nombre no contiene barras, habría dos formas de secuestrar la carga:
>
> - Si se puede **escribir** en alguna ruta de **`LC_RPATH`** (pero se comprueba la firma, así que para esto también es necesario que el binario no tenga restricciones)
> - Si el binario **no tiene restricciones**, es posible cargar algo desde el CWD (o abusar de alguna de las variables de entorno mencionadas)

- Cuando la ruta **tiene el aspecto de una ruta de framework** (p. ej., `/stuff/foo.framework/foo`), si **`$DYLD_FRAMEWORK_PATH`** estaba definida al iniciar el proceso, dyld buscará primero en ese directorio la **ruta parcial del framework** (p. ej., `foo.framework/foo`). Después, dyld probará la **ruta proporcionada tal cual** (utilizando el directorio de trabajo actual para las rutas relativas). Por último, para los binarios antiguos, dyld probará algunas rutas alternativas. Si **`$DYLD_FALLBACK_FRAMEWORK_PATH`** estaba definida al iniciar el proceso, dyld buscará en esos directorios. De lo contrario, buscará en **`/Library/Frameworks`** (en macOS, si el proceso no tiene restricciones) y después en **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. ruta proporcionada (utilizando el directorio de trabajo actual para las rutas relativas si no tiene restricciones)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (si no tiene restricciones)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Si es una ruta de framework, la forma de secuestrar la carga sería:
>
> - Si el proceso **no tiene restricciones**, abusar de la **ruta relativa desde el CWD** o de las variables de entorno mencionadas (aunque la documentación no lo indique, si el proceso tiene restricciones se eliminan las variables de entorno DYLD\_\*)

- Cuando la ruta **contiene una barra, pero no es una ruta de framework** (es decir, una ruta completa o parcial a una dylib), dlopen() busca primero, si está definida, en **`$DYLD_LIBRARY_PATH`** (utilizando el último componente de la ruta). Después, dyld **prueba la ruta proporcionada** (utilizando el directorio de trabajo actual para las rutas relativas, pero solo en procesos sin restricciones). Por último, para los binarios antiguos, dyld probará rutas alternativas. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** estaba definida al iniciar el proceso, dyld buscará en esos directorios; de lo contrario, dyld buscará en **`/usr/local/lib/`** (si el proceso no tiene restricciones) y después en **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. ruta proporcionada (utilizando el directorio de trabajo actual para las rutas relativas si no tiene restricciones)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (si no tiene restricciones)
  5. `/usr/lib/`

> [!CAUTION]
> Si el nombre contiene barras y no es un framework, la forma de secuestrar la carga sería:
>
> - Si el binario **no tiene restricciones**, es posible cargar algo desde el CWD o desde `/usr/local/lib` (o abusar de alguna de las variables de entorno mencionadas)

> [!TIP]
> Nota: **No hay** archivos de configuración para **controlar la búsqueda de dlopen**.
>
> Nota: Si el ejecutable principal es un **binario set\[ug]id o está firmado con código y entitlements**, se **ignoran todas las variables de entorno** y solo se puede utilizar una ruta completa ([consulta las restricciones de DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) para obtener información más detallada).
>
> Nota: Las plataformas de Apple utilizan archivos «universales» para combinar bibliotecas de 32 y 64 bits. Esto significa que **no hay rutas de búsqueda separadas para 32 y 64 bits**.
>
> Nota: En las plataformas de Apple, la mayoría de las dylibs del sistema operativo están **combinadas en la caché de dyld** y no existen en el disco. Por lo tanto, llamar a **`stat()`** para comprobar previamente si existe una dylib del sistema operativo **no funcionará**. Sin embargo, **`dlopen_preflight()`** utiliza los mismos pasos que **`dlopen()`** para encontrar un archivo mach-o compatible.

**Comprueba las rutas**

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

Si lo compilas y lo ejecutas, puedes ver **dónde se buscó sin éxito cada biblioteca**. También puedes **filtrar los registros del sistema de archivos**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Secuestro de rutas relativas

Si un **binario o una aplicación con privilegios** (como un binario SUID o uno con entitlements potentes) **carga una biblioteca mediante una ruta relativa** (por ejemplo, usando `@executable_path` o `@loader_path`) y tiene **desactivada la validación de bibliotecas**, podría ser posible mover el binario a una ubicación donde el atacante pudiera **modificar la biblioteca cargada mediante la ruta relativa** y aprovecharlo para inyectar código en el proceso.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Eliminación de variables de entorno `DYLD_*`

Las versiones anteriores de `dyld` (`dyld2.cpp`) tomaban esta decisión dentro del proceso mediante `issetugid()`, `hasRestrictedSegment()` y `csops(CS_OPS_STATUS)`. En el **`dyld` actual, la decisión se delega a AMFI**, y el código se encuentra en `ProcessConfig::Security::Security()`, dentro de `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Hay dos cosas que conviene destacar de esto:

- La eliminación solo ocurre en **macOS / Mac Catalyst / DriverKit** — y solo cuando AMFI no concedió **ninguno** de los permisos `allowEnvVarsPrint`, `allowEnvVarsPath` y `allowEnvVarsSharedCache`.
- La consulta a AMFI recibe las propiedades del propio ejecutable:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

donde `isRestricted()` es, literalmente, la comprobación del segmento `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Después, `pruneEnvVars()` elimina **todas** las variables cuyo nombre comienza por `DYLD_` y desplaza hacia abajo los parámetros de `apple[]`, de modo que los procesos hijos de un proceso restringido tampoco las hereden:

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
> Consecuencia práctica: **`DYLD_*` se elimina cuando el proceso está restringido** — ya sea por setuid/setgid, una sección `__RESTRICT/__restrict` o binarios con hardened runtime o entitlements a los que AMFI se niega a conceder los flags de ruta e impresión. Si, en cambio, el proceso solo tiene **validación de bibliotecas** (`CS_REQUIRE_LV`), las variables se conservan, pero la dylib insertada debe estar firmada por el **mismo Team ID** (o por Apple), por lo que necesitas uno de los entitlements que deshabilitan la validación de bibliotecas para poder ejecutar código.

Como ahora la decisión corresponde a AMFI, la forma más rápida de saber qué se permitirá a un binario determinado es examinar aquello en lo que se basa AMFI — los entitlements y los flags de firma — en lugar de examinar `dyld` directamente:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Comprobar restricciones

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

### <span class="translation-source-anchor" id="hardened-runtime"></span>Entorno de ejecución reforzado

Crea un nuevo certificado en el Llavero y úsalo para firmar el binario:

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
> Ten en cuenta que, aunque haya binarios firmados con los flags **`0x0(none)`**, pueden recibir el flag **`CS_RESTRICT`** de forma dinámica al ejecutarse y, por tanto, esta técnica no funcionará en ellos.
>
> Puedes comprobar si un proceso tiene este flag con (obtén [**csops aquí**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> y luego comprueba si el flag 0x800 está habilitado.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (comprobación de `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (inicio del proceso e inserción de bibliotecas)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
