# <span class="translation-source-anchor" id="macos-library-injection"></span>Injeção de bibliotecas no macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> O código do **dyld é open source** e pode ser encontrado em [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/). Também é possível baixar um arquivo tar usando uma **URL como** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Processo do Dyld**

Veja como o Dyld carrega bibliotecas nos binários em:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Veja também: [Carregamento reflexivo de Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Isso funciona como o [**LD_PRELOAD no Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Permite indicar uma biblioteca, por meio de seu caminho, para ser carregada por um processo que será executado (se a variável de ambiente estiver habilitada)<sup>[[4]](#references)</sup>

Essa técnica também pode ser **usada como uma técnica ASEP**, pois todo aplicativo instalado tem um plist chamado "Info.plist" que permite a **definição de variáveis de ambiente** usando uma chave chamada `LSEnvironmental`.

> [!TIP]
> Desde 2012, **a Apple reduziu drasticamente o poder** de **`DYLD_INSERT_LIBRARIES`**. Um processo é considerado **restrito** — e, nesse caso, o `dyld` remove todas as variáveis `DYLD_*` de seu ambiente — quando qualquer uma destas condições se aplica:
>
> - O binário é `setuid/setgid`
> - O Mach-O tem uma seção **`__RESTRICT/__restrict`**
> - O binário é assinado com o hardened runtime e o AMFI não concede a ele as permissões de "variáveis de caminho/impressão", ou seja, ele não tem [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Verifique os **entitlements** de um binário com: `codesign -dv --entitlements :- </path/to/bin>`
>
> No `dyld` atual, isso não é mais decidido apenas pelo `dyld`: `ProcessConfig::Security::Security()` consulta o **AMFI** por meio de `amfi_check_dyld_policy_self()` e depois chama `pruneEnvVars()`. O código exato é examinado em [Remoção de variáveis de ambiente `DYLD_*`](#prune-dyld_-env-variables) abaixo.

### <span class="translation-source-anchor" id="library-validation"></span>Validação de bibliotecas

Mesmo que o binário permita a variável de ambiente **`DYLD_INSERT_LIBRARIES`**, ele não carregará uma biblioteca personalizada se validar a assinatura da biblioteca.

Para carregar uma biblioteca personalizada, o binário precisa ter **um dos seguintes entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ou o binário **não deve** ter a **flag de hardened runtime** nem a **flag de validação de bibliotecas**.

Você pode verificar se um binário tem **hardened runtime** com `codesign --display --verbose <bin>`, verificando a flag runtime em **`CodeDirectory`**, como em: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Você também pode carregar uma biblioteca se ela estiver **assinada com o mesmo certificado que o binário**.

Veja um exemplo de como (ab)usar isso e verificar as restrições em:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="sequestro-de-dylib"></span><span class="translation-source-anchor" id="dylib-hijacking"></span>Sequestro de dylibs

> [!CAUTION]
> Lembre-se de que **as restrições anteriores de validação de bibliotecas também se aplicam** à execução de ataques de sequestro de dylibs.

Assim como no Windows, no macOS você pode **sequestrar dylibs** para fazer **aplicativos executarem código arbitrário**. A partir de uma conta de usuário comum, isso pode não ser possível, porque escrever dentro de um pacote `.app` para sequestrar uma biblioteca pode exigir uma permissão TCC.\
No entanto, a forma como os aplicativos do **macOS** **carregam** bibliotecas é **mais restrita** do que no Windows. Desenvolvedores de malware ainda podem usar essa técnica para agir com **discrição**, mas é muito menos provável que consigam abusar dela para escalar privilégios.

Em primeiro lugar, é **mais comum** encontrar **binários do MacOS que indicam o caminho completo** das bibliotecas a carregar. Em segundo lugar, o **MacOS nunca procura** bibliotecas nas pastas do **$PATH**.

A parte **principal** do **código** relacionada a essa funcionalidade está em **`ImageLoader::recursiveLoadLibraries`**, em `ImageLoader.cpp`.

Há **4 comandos de cabeçalho diferentes** que um binário Mach-O pode usar para carregar bibliotecas:

- O comando **`LC_LOAD_DYLIB`** é o comando comum para carregar uma dylib.
- O comando **`LC_LOAD_WEAK_DYLIB`** funciona como o anterior, mas, se a dylib não for encontrada, a execução continua sem nenhum erro.
- O comando **`LC_REEXPORT_DYLIB`** atua como proxy dos símbolos de outra biblioteca (ou os reexporta).
- O comando **`LC_LOAD_UPWARD_DYLIB`** é usado quando duas bibliotecas dependem uma da outra (isso é chamado de _dependência ascendente_).

No entanto, há **2 tipos de sequestro de dylibs**:

- **Bibliotecas vinculadas fracamente que estão ausentes**: Isso significa que o aplicativo tentará carregar uma biblioteca inexistente configurada com **LC_LOAD_WEAK_DYLIB**. Então, **se um invasor colocar uma dylib no local esperado, ela será carregada**.
  - O fato de o vínculo ser "fraco" significa que o aplicativo continuará em execução mesmo que a biblioteca não seja encontrada.
  - O **código relacionado** a isso está na função `ImageLoaderMachO::doGetDependentLibraries` de `ImageLoaderMachO.cpp`, na qual `lib->required` só é `false` quando `LC_LOAD_WEAK_DYLIB` é verdadeiro.
  - **Encontre bibliotecas vinculadas fracamente** em binários com (mais adiante, há um exemplo de como criar bibliotecas para sequestro):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configurados com @rpath**: os binários Mach-O podem ter os comandos **`LC_RPATH`** e **`LC_LOAD_DYLIB`**. Com base nos **valores** desses comandos, as **bibliotecas** serão **carregadas** de **diretórios diferentes**.
  - **`LC_RPATH`** contém os caminhos de algumas pastas usadas pelo binário para carregar bibliotecas.
  - **`LC_LOAD_DYLIB`** contém o caminho de bibliotecas específicas a serem carregadas. Esses caminhos podem conter **`@rpath`**, que será **substituído** pelos valores de **`LC_RPATH`**. Se houver vários caminhos em **`LC_RPATH`**, todos serão usados para procurar a biblioteca a ser carregada. Exemplo:
    - Se **`LC_LOAD_DYLIB`** contiver `@rpath/library.dylib` e **`LC_RPATH`** contiver `/application/app.app/Contents/Framework/v1/` e `/application/app.app/Contents/Framework/v2/`, ambas as pastas serão usadas para carregar `library.dylib`**.** Se a biblioteca não existir em `[...]/v1/` e um atacante puder colocá-la lá, ele poderá sequestrar o carregamento da biblioteca em `[...]/v2/`, pois a ordem dos caminhos em **`LC_LOAD_DYLIB`** é seguida.
  - **Encontre caminhos rpath e bibliotecas** em binários com: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: é o **caminho** para o diretório que contém o **arquivo executável principal**.
>
> **`@loader_path`**: é o **caminho** para o **diretório** que contém o **binário Mach-O** no qual está o comando de carregamento.
>
> - Quando usado em um executável, **`@loader_path`** é, na prática, **igual** a **`@executable_path`**.
> - Quando usado em uma **dylib**, **`@loader_path`** fornece o **caminho** para a **dylib**.

A forma de **escalar privilégios** explorando essa funcionalidade seria no caso raro em que uma **aplicação** executada **por** **root** esteja **procurando** alguma **biblioteca em uma pasta na qual o atacante tenha permissões de escrita.**

> [!TIP]
> Um bom **scanner** para encontrar **bibliotecas ausentes** em aplicações é o [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ou uma [**versão CLI**](https://github.com/pandazheng/DylibHijack).\
> Um bom **relatório com detalhes técnicos** sobre essa técnica pode ser encontrado [**aqui**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Exemplo**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Sequestro de Dlopen

> [!CAUTION]
> Lembre-se de que as **restrições de Library Validation mencionadas anteriormente também se aplicam** à execução de ataques de sequestro de Dlopen.

De acordo com **`man dlopen`**:

- Quando o caminho **não contém uma barra** (ou seja, é apenas o nome do arquivo), **dlopen() fará uma busca**. Se **`$DYLD_LIBRARY_PATH`** tiver sido definida na inicialização, dyld primeiro **procurará nesse diretório**. Em seguida, se o arquivo mach-o chamador ou o executável principal especificar um **`LC_RPATH`**, dyld **procurará nesses** diretórios. Depois, se o processo for **irrestrito**, dyld procurará no **diretório de trabalho atual**. Por fim, para binários antigos, dyld tentará alguns caminhos alternativos. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** tiver sido definida na inicialização, dyld procurará **nesses diretórios**; caso contrário, dyld procurará em **`/usr/local/lib/`** (se o processo for irrestrito) e depois em **`/usr/lib/`** (essas informações foram retiradas de **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(se irrestrito)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (se irrestrito)
  6. `/usr/lib/`

> [!CAUTION]
> Se não houver barras no nome, haverá duas maneiras de realizar o sequestro:
>
> - Se algum **`LC_RPATH`** tiver **permissão de escrita** (mas a assinatura é verificada, então, para isso, o binário também precisa ser irrestrito)
> - Se o binário for **irrestrito**, será possível carregar algo a partir do CWD (ou explorando uma das variáveis de ambiente mencionadas)

- Quando o caminho **se parece com o caminho de um framework** (por exemplo, `/stuff/foo.framework/foo`), se **`$DYLD_FRAMEWORK_PATH`** tiver sido definida na inicialização, dyld primeiro procurará nesse diretório pelo **caminho parcial do framework** (por exemplo, `foo.framework/foo`). Em seguida, dyld tentará o **caminho fornecido tal como está** (usando o diretório de trabalho atual para caminhos relativos). Por fim, para binários antigos, dyld tentará alguns caminhos alternativos. Se **`$DYLD_FALLBACK_FRAMEWORK_PATH`** tiver sido definida na inicialização, dyld procurará nesses diretórios. Caso contrário, procurará em **`/Library/Frameworks`** (no macOS, se o processo for irrestrito) e depois em **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. caminho fornecido (usando o diretório de trabalho atual para caminhos relativos, se irrestrito)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (se irrestrito)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Se for o caminho de um framework, a maneira de sequestrá-lo será:
>
> - Se o processo for **irrestrito**, explorando o **caminho relativo a partir do CWD** ou as variáveis de ambiente mencionadas (embora a documentação não diga isso, se o processo for restrito, as variáveis de ambiente DYLD\_\* são removidas)

- Quando o caminho **contém uma barra, mas não é o caminho de um framework** (ou seja, é um caminho completo ou parcial para uma dylib), dlopen() primeiro procura, se estiver definida, em **`$DYLD_LIBRARY_PATH`** (usando o nome do arquivo extraído do caminho). Em seguida, dyld **tenta o caminho fornecido** (usando o diretório de trabalho atual para caminhos relativos, mas somente em processos irrestritos). Por fim, para binários antigos, dyld tentará caminhos alternativos. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** tiver sido definida na inicialização, dyld procurará nesses diretórios; caso contrário, dyld procurará em **`/usr/local/lib/`** (se o processo for irrestrito) e depois em **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. caminho fornecido (usando o diretório de trabalho atual para caminhos relativos, se irrestrito)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (se irrestrito)
  5. `/usr/lib/`

> [!CAUTION]
> Se houver barras no nome e ele não for um framework, a maneira de sequestrá-lo será:
>
> - Se o binário for **irrestrito**, será possível carregar algo a partir do CWD ou de `/usr/local/lib` (ou explorando uma das variáveis de ambiente mencionadas)

> [!TIP]
> Observação: **não há** arquivos de configuração para **controlar a busca do dlopen**.
>
> Observação: se o executável principal for um **binário set\[ug]id ou tiver uma assinatura de código com entitlements**, **todas as variáveis de ambiente serão ignoradas**, e somente um caminho completo poderá ser usado ([consulte as restrições de DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) para obter informações mais detalhadas).
>
> Observação: as plataformas Apple usam arquivos “universais” para combinar bibliotecas de 32 e 64 bits. Isso significa que **não há caminhos de busca separados para bibliotecas de 32 e 64 bits**.
>
> Observação: nas plataformas Apple, a maioria das dylibs do sistema operacional é **combinada no cache do dyld** e não existe no disco. Portanto, chamar **`stat()`** para verificar antecipadamente se uma dylib do sistema operacional existe **não funcionará**. No entanto, **`dlopen_preflight()`** usa as mesmas etapas que **`dlopen()`** para encontrar um arquivo mach-o compatível.

**Verificar caminhos**

Vamos verificar todas as opções com o seguinte código:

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

Se você compilar e executar o programa, poderá ver **onde a busca por cada biblioteca não teve sucesso**. Você também pode **filtrar os logs do sistema de arquivos**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Sequestro de caminho relativo

Se um **binário/app privilegiado** (como um binário SUID ou algum binário com entitlements poderosos) estiver **carregando uma biblioteca por caminho relativo** (por exemplo, usando `@executable_path` ou `@loader_path`) e tiver a **Library Validation desativada**, pode ser possível mover o binário para um local onde o invasor possa **modificar a biblioteca carregada por caminho relativo** e explorar isso para injetar código no processo.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Remoção das variáveis de ambiente `DYLD_*`

Versões mais antigas do `dyld` (`dyld2.cpp`) tomavam essa decisão no próprio processo, usando `issetugid()`, `hasRestrictedSegment()` e `csops(CS_OPS_STATUS)`. No **`dyld` atual, a decisão é delegada ao AMFI**, e o código fica em `ProcessConfig::Security::Security()`, em `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Vale destacar dois pontos:

- A remoção só ocorre no **macOS / Mac Catalyst / DriverKit** — e apenas quando o AMFI não concedeu **nenhuma** das permissões `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- A consulta ao AMFI recebe as propriedades do próprio executável:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

em que `isRestricted()` é literalmente a verificação do segmento `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` então remove **todas** as variáveis cujos nomes começam com `DYLD_` e desloca os parâmetros de `apple[]` para baixo, de modo que os processos filhos de um processo restrito também não as herdem:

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
> Consequência prática: **`DYLD_*` é removido quando o processo é restrito** — por setuid/setgid, por uma seção `__RESTRICT/__restrict` ou por binários com hardened runtime ou entitlements aos quais o AMFI se recusa a conceder os flags de path/print. Se, em vez disso, o processo tiver apenas **validação de bibliotecas** (`CS_REQUIRE_LV`), as variáveis permanecem, mas a dylib inserida precisa ser assinada pelo **mesmo Team ID** (ou pela Apple). Portanto, você precisa de um dos entitlements que desativam a validação de bibliotecas para conseguir executar código.

Como a decisão agora cabe ao AMFI, a maneira mais rápida de saber o que acontecerá com um determinado binário é examinar os critérios que o AMFI usa — entitlements e flags de assinatura — em vez de examinar o próprio `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Verificar restrições

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID e SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Seção `__RESTRICT` com segmento `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Runtime reforçado

Crie um novo certificado no Keychain e use-o para assinar o binário:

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
> Observe que, mesmo que existam binários assinados com os sinalizadores **`0x0(none)`**, eles podem receber o sinalizador **`CS_RESTRICT`** dinamicamente quando executados e, portanto, essa técnica não funcionará neles.
>
> Você pode verificar se um processo tem esse sinalizador com (obtenha o [**csops aqui**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> e então verifique se o sinalizador 0x800 está habilitado.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (verificação de `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (inicialização do processo e inserção de bibliotecas)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
