# <span class="translation-source-anchor" id="macos-library-injection"></span>Injeção de bibliotecas no macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> O código do **dyld é de código aberto** e pode ser encontrado em [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), e um arquivo tar pode ser baixado usando uma **URL como** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Processo do Dyld**

Veja como o Dyld carrega bibliotecas dentro de binários em:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Veja também: [Carregamento reflexivo de Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Isso é semelhante ao [**LD_PRELOAD no Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Permite indicar uma biblioteca específica, por meio de um caminho, para ser carregada por um processo que será executado (se a variável de ambiente estiver habilitada)<sup>[[4]](#references)</sup>

Essa técnica também pode ser **usada como uma técnica de ASEP**, pois cada aplicativo instalado tem um plist chamado "Info.plist" que permite a **atribuição de variáveis de ambiente** usando uma chave chamada `LSEnvironmental`.

> [!TIP]
> Desde 2012, a **Apple reduziu drasticamente a eficácia** de **`DYLD_INSERT_LIBRARIES`**. Um processo é considerado **restrito** — e, nesse caso, `dyld` remove todas as variáveis `DYLD_*` de seu ambiente — quando qualquer uma destas condições é atendida:
>
> - O binário é `setuid/setgid`
> - O Mach-O tem uma seção **`__RESTRICT/__restrict`**
> - O binário é assinado com o hardened runtime e a AMFI não lhe concede as permissões de "variáveis de caminho/impressão", ou seja, ele não tem [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Verifique os **entitlements** de um binário com: `codesign -dv --entitlements :- </path/to/bin>`
>
> No `dyld` atual, isso não é mais decidido apenas pelo `dyld`: `ProcessConfig::Security::Security()` consulta a **AMFI** por meio de `amfi_check_dyld_policy_self()` e, em seguida, chama `pruneEnvVars()`. O código exato é examinado em [Remoção das variáveis de ambiente `DYLD_*`](#prune-dyld_-env-variables) abaixo.

### <span class="translation-source-anchor" id="library-validation"></span>Validação de bibliotecas

Mesmo que o binário permita a variável de ambiente **`DYLD_INSERT_LIBRARIES`**, ele não carregará uma biblioteca personalizada se validar a assinatura da biblioteca.

Para carregar uma biblioteca personalizada, o binário precisa ter **um dos seguintes entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ou o binário **não deve** ter o **sinalizador de hardened runtime** nem o **sinalizador de validação de bibliotecas**.

Você pode verificar se um binário tem **hardened runtime** com `codesign --display --verbose <bin>`, verificando o sinalizador runtime em **`CodeDirectory`**, como em: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Você também pode carregar uma biblioteca se ela estiver **assinada com o mesmo certificado que o binário**.

Encontre um exemplo de como (ab)usar isso e verifique as restrições em:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Sequestro de dylib

> [!CAUTION]
> Lembre-se de que as **restrições de validação de bibliotecas mencionadas anteriormente também se aplicam** a ataques de sequestro de dylib.

Assim como no Windows, no macOS você pode **sequestrar dylibs** para fazer **aplicativos executarem código arbitrário**. A partir de uma conta de usuário comum, isso pode não ser possível, pois escrever dentro de um pacote `.app` para sequestrar uma biblioteca pode exigir uma permissão do TCC.\
No entanto, a forma como os aplicativos do **macOS** **carregam** bibliotecas é **mais restrita** do que no Windows. Desenvolvedores de malware ainda podem usar essa técnica para **furtividade**, mas é muito menos provável que consigam abusar dela para escalar privilégios.

Em primeiro lugar, é **mais comum** encontrar **binários do macOS que indicam o caminho completo** das bibliotecas a serem carregadas. Em segundo lugar, o **macOS nunca pesquisa** bibliotecas nas pastas do **$PATH**.

A **parte principal** do **código** relacionada a essa funcionalidade está em **`ImageLoader::recursiveLoadLibraries`**, em `ImageLoader.cpp`.

Há **4 comandos de cabeçalho diferentes** que um binário Mach-O pode usar para carregar bibliotecas:

- O comando **`LC_LOAD_DYLIB`** é o comando comum para carregar uma dylib.
- O comando **`LC_LOAD_WEAK_DYLIB`** funciona como o anterior, mas, se a dylib não for encontrada, a execução continua sem nenhum erro.
- O comando **`LC_REEXPORT_DYLIB`** atua como proxy dos símbolos de outra biblioteca (ou os reexporta).
- O comando **`LC_LOAD_UPWARD_DYLIB`** é usado quando duas bibliotecas dependem uma da outra (isso é chamado de _dependência ascendente_).

No entanto, há **2 tipos de sequestro de dylib**:

- **Bibliotecas vinculadas fracamente que estão ausentes**: Isso significa que o aplicativo tentará carregar uma biblioteca inexistente configurada com **LC_LOAD_WEAK_DYLIB**. Então, **se um invasor colocar uma dylib no local esperado, ela será carregada**.
  - O fato de o vínculo ser "fraco" significa que o aplicativo continuará em execução mesmo se a biblioteca não for encontrada.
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
- **Configurados com @rpath**: binários Mach-O podem ter os comandos **`LC_RPATH`** e **`LC_LOAD_DYLIB`**. Com base nos **valores** desses comandos, as **bibliotecas** serão **carregadas** de **diretórios diferentes**.
  - **`LC_RPATH`** contém os caminhos de algumas pastas usadas pelo binário para carregar bibliotecas.
  - **`LC_LOAD_DYLIB`** contém o caminho das bibliotecas específicas a carregar. Esses caminhos podem conter **`@rpath`**, que será **substituído** pelos valores de **`LC_RPATH`**. Se houver vários caminhos em **`LC_RPATH`**, todos serão usados para procurar a biblioteca a carregar. Exemplo:
    - Se **`LC_LOAD_DYLIB`** contiver `@rpath/library.dylib` e **`LC_RPATH`** contiver `/application/app.app/Contents/Framework/v1/` e `/application/app.app/Contents/Framework/v2/`, ambas as pastas serão usadas para carregar `library.dylib`. Se a biblioteca não existir em `[...]/v1/`, um atacante poderá colocá-la ali para sequestrar o carregamento da biblioteca em `[...]/v2/`, pois a ordem dos caminhos em **`LC_LOAD_DYLIB`** é seguida.
  - **Encontre caminhos de rpath e bibliotecas** em binários com: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: É o **caminho** para o diretório que contém o **arquivo executável principal**.
>
> **`@loader_path`**: É o **caminho** para o **diretório** que contém o **binário Mach-O** no qual está o comando de carregamento.
>
> - Quando usado em um executável, **`@loader_path`** é, na prática, **igual** a **`@executable_path`**.
> - Quando usado em uma **dylib**, **`@loader_path`** fornece o **caminho** para a **dylib**.

A forma de **escalar privilégios** abusando dessa funcionalidade seria o caso raro em que uma **aplicação** executada **por** **root** está **procurando** alguma **biblioteca em uma pasta na qual o atacante tenha permissões de escrita.**

> [!TIP]
> Um bom **scanner** para encontrar **bibliotecas ausentes** em aplicações é o [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ou uma [**versão para CLI**](https://github.com/pandazheng/DylibHijack).\
> Um bom **relatório com detalhes técnicos** sobre essa técnica pode ser encontrado [**aqui**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Exemplo**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Sequestro de Dlopen

> [!CAUTION]
> Lembre-se de que **as restrições anteriores de Library Validation também se aplicam** à execução de ataques de sequestro de Dlopen.

De **`man dlopen`**:

- Quando o caminho **não contém uma barra** (ou seja, é apenas o nome do arquivo), **dlopen() faz uma busca**. Se **`$DYLD_LIBRARY_PATH`** tiver sido definida na inicialização, dyld primeiro **procurará nesse diretório**. Em seguida, se o arquivo mach-o que faz a chamada ou o executável principal especificar um **`LC_RPATH`**, dyld **procurará nesses** diretórios. Depois, se o processo for **irrestrito**, dyld procurará no **diretório de trabalho atual**. Por fim, para binários antigos, dyld tentará algumas alternativas. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** tiver sido definida na inicialização, dyld procurará **nesses diretórios**; caso contrário, procurará em **`/usr/local/lib/`** (se o processo for irrestrito) e depois em **`/usr/lib/`** (essas informações foram obtidas de **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(se irrestrito)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (se irrestrito)
  6. `/usr/lib/`

> [!CAUTION]
> Se não houver barras no nome, haveria 2 maneiras de realizar um sequestro:
>
> - Se algum **`LC_RPATH`** for **gravável** (mas a assinatura é verificada; portanto, para isso, o binário também precisa ser irrestrito)
> - Se o binário for **irrestrito** e, portanto, for possível carregar algo do CWD (ou abusar de uma das variáveis de ambiente mencionadas)

- Quando o caminho **se parece com um caminho de framework** (por exemplo, `/stuff/foo.framework/foo`), se **`$DYLD_FRAMEWORK_PATH`** tiver sido definida na inicialização, dyld primeiro procurará nesse diretório pelo **caminho parcial do framework** (por exemplo, `foo.framework/foo`). Em seguida, dyld tentará o **caminho fornecido sem alterações** (usando o diretório de trabalho atual para caminhos relativos). Por fim, para binários antigos, dyld tentará algumas alternativas. Se **`$DYLD_FALLBACK_FRAMEWORK_PATH`** tiver sido definida na inicialização, dyld procurará nesses diretórios. Caso contrário, procurará em **`/Library/Frameworks`** (no macOS, se o processo for irrestrito) e depois em **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. caminho fornecido (usando o diretório de trabalho atual para caminhos relativos se o processo for irrestrito)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (se irrestrito)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Se for um caminho de framework, a maneira de sequestrá-lo seria:
>
> - Se o processo for **irrestrito**, abusar do **caminho relativo a partir do CWD** ou das variáveis de ambiente mencionadas (embora a documentação não diga isso, se o processo for restrito, as variáveis de ambiente DYLD\_\* serão removidas)

- Quando o caminho **contém uma barra, mas não é um caminho de framework** (ou seja, um caminho completo ou parcial para uma dylib), dlopen() primeiro procura, se definida, em **`$DYLD_LIBRARY_PATH`** (usando o nome do arquivo do caminho). Em seguida, dyld **tenta o caminho fornecido** (usando o diretório de trabalho atual para caminhos relativos, mas apenas para processos irrestritos). Por fim, para binários mais antigos, dyld tentará alternativas. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** tiver sido definida na inicialização, dyld procurará nesses diretórios; caso contrário, procurará em **`/usr/local/lib/`** (se o processo for irrestrito) e depois em **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. caminho fornecido (usando o diretório de trabalho atual para caminhos relativos se o processo for irrestrito)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (se irrestrito)
  5. `/usr/lib/`

> [!CAUTION]
> Se houver barras no nome e não for um framework, a maneira de sequestrá-lo seria:
>
> - Se o binário for **irrestrito**, será possível carregar algo do CWD ou de `/usr/local/lib` (ou abusar de uma das variáveis de ambiente mencionadas)

> [!TIP]
> Nota: **Não há** arquivos de configuração para **controlar a busca do dlopen**.
>
> Nota: Se o executável principal for um **binário set\[ug]id ou assinado com entitlements**, **todas as variáveis de ambiente serão ignoradas**, e apenas um caminho completo poderá ser usado ([consulte as restrições de DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) para obter informações mais detalhadas)
>
> Nota: As plataformas Apple usam arquivos «universais» para combinar bibliotecas de 32 e 64 bits. Isso significa que **não há caminhos de busca separados para 32 e 64 bits**.
>
> Nota: Nas plataformas Apple, a maioria das dylibs do sistema operacional é **combinada no cache do dyld** e não existe no disco. Portanto, chamar **`stat()`** para verificar previamente se uma dylib do sistema operacional existe **não funcionará**. No entanto, **`dlopen_preflight()`** usa as mesmas etapas que **`dlopen()`** para encontrar um arquivo mach-o compatível.

**Verifique os caminhos**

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

Se você compilar e executar o programa, poderá ver **onde a busca por cada biblioteca falhou**. Além disso, você pode **filtrar os logs do sistema de arquivos**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Sequestro de caminho relativo

Se um **binário/app privilegiado** (como um binário SUID ou algum binário com entitlements poderosos) estiver **carregando uma biblioteca por caminho relativo** (por exemplo, usando `@executable_path` ou `@loader_path`) e tiver a **Library Validation desativada**, pode ser possível mover o binário para um local onde o invasor possa **modificar a biblioteca carregada por caminho relativo** e se aproveitar disso para injetar código no processo.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Remoção das variáveis de ambiente `DYLD_*`

Versões anteriores do `dyld` (`dyld2.cpp`) tomavam essa decisão no próprio processo com `issetugid()`, `hasRestrictedSegment()` e `csops(CS_OPS_STATUS)`. No **`dyld` atual, a decisão é delegada à AMFI**, e o código está em `ProcessConfig::Security::Security()`, em `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

- A remoção só ocorre no **macOS / Mac Catalyst / DriverKit** — e apenas quando o AMFI não concedeu **nenhuma** das permissões `allowEnvVarsPrint`, `allowEnvVarsPath` e `allowEnvVarsSharedCache`.
- A consulta ao AMFI recebe as propriedades do próprio executável:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

em que `isRestricted()` é, literalmente, a verificação do segmento `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Em seguida, `pruneEnvVars()` remove **todas** as variáveis cujos nomes começam com `DYLD_` e desloca os parâmetros `apple[]` para baixo, de modo que os processos filhos de um processo restrito também não as herdem:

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
> Consequência prática: **`DYLD_*` é removido quando o processo está sujeito a restrições** — setuid/setgid, uma seção `__RESTRICT/__restrict` ou binários com hardened runtime ou entitlements aos quais o AMFI se recusa a conceder os sinalizadores de path/print. Se, em vez disso, o processo tiver apenas **validação de bibliotecas** (`CS_REQUIRE_LV`), as variáveis permanecem, mas a dylib inserida precisa ser assinada pelo **mesmo Team ID** (ou pela Apple). Portanto, você precisa de um dos entitlements que desabilitam a validação de bibliotecas para conseguir executar código.

Como agora a decisão cabe ao AMFI, a maneira mais rápida de saber o que será permitido a um determinado binário é examinar os fatores em que o AMFI se baseia — entitlements e sinalizadores de assinatura —, em vez de examinar o próprio `dyld`:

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

### <span class="translation-source-anchor" id="hardened-runtime"></span>Ambiente de execução reforçado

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
> Observe que, mesmo que alguns binários sejam assinados com os sinalizadores **`0x0(none)`**, eles podem receber dinamicamente o sinalizador **`CS_RESTRICT`** quando executados e, portanto, essa técnica não funcionará neles.
>
> Você pode verificar se um proc tem esse sinalizador com (obtenha o [**csops aqui**](https://github.com/axelexic/CSOps)):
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
