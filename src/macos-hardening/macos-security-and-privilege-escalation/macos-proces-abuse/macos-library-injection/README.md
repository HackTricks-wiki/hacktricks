# <span class="translation-source-anchor" id="macos-library-injection"></span>Injeção de bibliotecas no macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> O código do **dyld é de código aberto** e pode ser encontrado em [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) e pode ser baixado como um arquivo tar usando uma **URL como** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Processo do Dyld**

Veja como o Dyld carrega bibliotecas dentro de binários em:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Veja também: [Carregamento reflexivo de Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

É semelhante ao [**LD_PRELOAD no Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Permite indicar a um processo que será executado que carregue uma biblioteca específica a partir de um caminho (se a variável de ambiente estiver habilitada)<sup>[[4]](#references)</sup>

Essa técnica também pode ser **usada como uma técnica ASEP** , pois cada aplicativo instalado tem um plist chamado "Info.plist" que permite a **atribuição de variáveis de ambiente** usando uma chave chamada `LSEnvironmental`.

> [!TIP]
> Desde 2012, a **Apple reduziu drasticamente o poder** de **`DYLD_INSERT_LIBRARIES`**. Um processo é considerado **restrito** — e então o `dyld` exclui todas as variáveis `DYLD_*` do ambiente — quando qualquer uma destas condições é verdadeira:
>
> - O binário é `setuid/setgid`
> - O Mach-O tem uma seção **`__RESTRICT/__restrict`**
> - O binário é assinado com o runtime reforçado e o AMFI não concede as permissões de "path/print variables", ou seja, não tem [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Verifique os **entitlements** de um binário com: `codesign -dv --entitlements :- </path/to/bin>`
>
> No `dyld` atual, isso já não é decidido apenas pelo `dyld`: `ProcessConfig::Security::Security()` consulta o **AMFI** por meio de `amfi_check_dyld_policy_self()` e, em seguida, chama `pruneEnvVars()`. O código exato é analisado passo a passo em [Podar variáveis de ambiente `DYLD_*`](#prune-dyld_-env-variables) abaixo.

### <span class="translation-source-anchor" id="library-validation"></span>Validação de bibliotecas

Mesmo que o binário permita a variável de ambiente **`DYLD_INSERT_LIBRARIES`** , ele não carregará uma biblioteca personalizada se validar a assinatura da biblioteca.

Para carregar uma biblioteca personalizada, o binário precisa ter **um dos seguintes entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ou o binário **não deve** ter a **flag de runtime reforçado** nem a **flag de validação de bibliotecas**.

Você pode verificar se um binário tem **runtime reforçado** com `codesign --display --verbose <bin>` verificando a flag de runtime em **`CodeDirectory`** , assim: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Você também pode carregar uma biblioteca se ela for **assinada com o mesmo certificado que o binário**.

Veja um exemplo de como abusar disso e confira as restrições em:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Sequestro de Dylib

> [!CAUTION]
> Lembre-se de que as **restrições anteriores de validação de biblioteca também se aplicam** à realização de ataques de sequestro de Dylib.

Assim como no Windows, no macOS você pode **sequestrar dylibs** para fazer com que **aplicativos executem código arbitrário**. Usando uma conta de usuário comum, isso pode não ser possível, pois gravar dentro de um pacote `.app` para sequestrar uma biblioteca pode exigir uma permissão do TCC.\
No entanto, a forma como os aplicativos do **macOS** **carregam** bibliotecas é **mais restrita** do que no Windows. Os desenvolvedores de malware ainda podem usar essa técnica para obter **furtividade**, mas é muito menos provável que a usem de forma abusiva para escalar privilégios.

Antes de tudo, é **mais comum** encontrar **binários do macOS que indicam o caminho completo** das bibliotecas a carregar. Em segundo lugar, o **macOS nunca pesquisa** nas pastas de **$PATH** por bibliotecas.

A parte **principal** do **código** relacionado a essa funcionalidade está em **`ImageLoader::recursiveLoadLibraries`** , em `ImageLoader.cpp`.

Há **4 comandos de cabeçalho diferentes** que um binário Mach-O pode usar para carregar bibliotecas:

- O comando **`LC_LOAD_DYLIB`** é o comando comum para carregar uma dylib.
- O comando **`LC_LOAD_WEAK_DYLIB`** funciona como o anterior, mas, se a dylib não for encontrada, a execução continua sem nenhum erro.
- O comando **`LC_REEXPORT_DYLIB`** atua como proxy (ou reexporta) os símbolos de outra biblioteca.
- O comando **`LC_LOAD_UPWARD_DYLIB`** é usado quando duas bibliotecas dependem uma da outra (isso é chamado de _dependência ascendente_).

No entanto, há **2 tipos de sequestro de dylib**:

- **Bibliotecas vinculadas fracas ausentes**: isso significa que o aplicativo tentará carregar uma biblioteca inexistente, configurada com **LC_LOAD_WEAK_DYLIB**. Então, **se um invasor colocar uma dylib no local esperado, ela será carregada**.
  - O fato de o vínculo ser "fraco" significa que o aplicativo continuará em execução mesmo que a biblioteca não seja encontrada.
  - O **código relacionado** está na função `ImageLoaderMachO::doGetDependentLibraries` de `ImageLoaderMachO.cpp`, onde `lib->required` é apenas `false` quando `LC_LOAD_WEAK_DYLIB` é verdadeiro.
  - **Encontre bibliotecas vinculadas fracas** em binários com (mais adiante há um exemplo de como criar bibliotecas para sequestro):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configurado com @rpath**: binários Mach-O podem ter os comandos **`LC_RPATH`** e **`LC_LOAD_DYLIB`**. Com base nos **valores** desses comandos, as **bibliotecas** serão **carregadas** de **diretórios diferentes**.
  - **`LC_RPATH`** contém os caminhos de algumas pastas usadas pelo binário para carregar bibliotecas.
  - **`LC_LOAD_DYLIB`** contém o caminho para bibliotecas específicas a carregar. Esses caminhos podem conter **`@rpath`**, que será **substituído** pelos valores em **`LC_RPATH`**. Se houver vários caminhos em **`LC_RPATH`** , todos serão usados para procurar a biblioteca a carregar. Exemplo:
    - Se **`LC_LOAD_DYLIB`** contiver `@rpath/library.dylib` e **`LC_RPATH`** contiver `/application/app.app/Contents/Framework/v1/` e `/application/app.app/Contents/Framework/v2/`. Ambas as pastas serão usadas para carregar `library.dylib`. Se a biblioteca não existir em `[...]/v1/` e um invasor puder colocá-la lá, poderá sequestrar o carregamento da biblioteca em `[...]/v2/`, pois a ordem dos caminhos em **`LC_LOAD_DYLIB`** é respeitada.
  - **Encontre caminhos rpath e bibliotecas** em binários com: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: É o **caminho** para o diretório que contém o **arquivo executável principal**.
>
> **`@loader_path`**: É o **caminho** para o **diretório** que contém o **binário Mach-O** que contém o comando de carregamento.
>
> - Quando usado em um executável, **`@loader_path`** é, na prática, o **mesmo** que **`@executable_path`**.
> - Quando usado em uma **dylib**, **`@loader_path`** fornece o **caminho** para a **dylib**.

A maneira de **escalar privilégios** abusando dessa funcionalidade ocorreria no raro caso em que um **aplicativo** executado **por** **root** estivesse **procurando** por alguma **biblioteca em uma pasta na qual o invasor tem permissão de escrita.**

> [!TIP]
> Um bom **scanner** para encontrar **bibliotecas ausentes** em aplicativos é o [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ou uma [**versão de CLI**](https://github.com/pandazheng/DylibHijack).\
> Um bom **relatório com detalhes técnicos** sobre essa técnica pode ser encontrado [**aqui**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Exemplo**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Executável com link simbólico e App Translocation

Na primeira inicialização a partir de uma imagem de disco ou arquivo ZIP baixado, o [App Translocation](../../macos-security-protections/macos-gatekeeper.md) normalmente executa o aplicativo a partir de um local aleatório e somente leitura. Arquivos externos referenciados relativamente ao pacote original ficam então indisponíveis.<sup>[[6]](#references)</sup> Em uma demonstração no macOS 26, abrir um **link simbólico para o executável do aplicativo** , em vez do arquivo `.app`, iniciou-o a partir do caminho original da imagem de disco. Isso mantém acessível um local externo relativo de dylib, permitindo um sequestro que, de outra forma, seria válido.<sup>[[5]](#references)</sup>

Para testar essa variante, primeiro identifique um aplicativo confiável com uma busca relativa por uma dylib externa e verifique as condições de [validação de biblioteca](#library-validation). Mantenha o aplicativo assinado inalterado. Coloque a dylib candidata no caminho anterior que o carregador pesquisará e, em seguida, crie um link simbólico relativo para o executável do aplicativo em `Contents/MacOS` antes de empacotar o contêiner de teste. Depois de baixar e montar o contêiner, abra esse link simbólico no Finder e inspecione o caminho do processo e as imagens carregadas; um caminho sob `AppTranslocation` significa que o desvio não ocorreu. Use o [exemplo de construção do hijacker](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) para corresponder às versões da biblioteca e às exportações.<sup>[[5]](#references)</sup>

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

Isso trata apenas da translocação. A avaliação do Gatekeeper, a notarização e a validação de biblioteca ainda podem rejeitar o aplicativo ou a dylib; a ausência de `AppTranslocation` em `ps` não prova que o hijacker foi carregado.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Sequestro de Dlopen

> [!CAUTION]
> Lembre-se de que as **restrições anteriores de validação de biblioteca também se aplicam** à realização de ataques de sequestro de Dlopen.

De **`man dlopen`**:

- Quando o caminho **não contém uma barra** (ou seja, é apenas um nome de arquivo), **dlopen() fará uma busca**. Se **`$DYLD_LIBRARY_PATH`** estiver definido na inicialização, dyld primeiro **procurará nesse diretório**. Em seguida, se o arquivo mach-o chamador ou o executável principal especificar um **`LC_RPATH`**, dyld **procurará nesses** diretórios. Em seguida, se o processo for **sem restrições**, dyld pesquisará no **diretório de trabalho atual**. Por fim, para binários antigos, dyld tentará algumas alternativas. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** estiver definido na inicialização, dyld pesquisará **nesses diretórios**; caso contrário, dyld procurará em **`/usr/local/lib/`** (se o processo não tiver restrições), e depois em **`/usr/lib/`** (esta informação foi obtida em **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (se não houver restrições)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (se não houver restrições)
  6. `/usr/lib/`

> [!CAUTION]
> Se o nome não contiver barras, há duas maneiras de sequestrá-lo:
>
> - Se algum **`LC_RPATH`** for **gravável** (mas a assinatura é verificada, então, para isso, o binário também precisa não ter restrições)
> - Se o binário não tiver **restrições** , será possível carregar algo do diretório de trabalho atual (ou abusar de uma das variáveis de ambiente mencionadas)

- Quando o caminho **se parece com um caminho de framework** (por exemplo, `/stuff/foo.framework/foo`), se **`$DYLD_FRAMEWORK_PATH`** estiver definido na inicialização, dyld primeiro procurará nesse diretório o **caminho parcial do framework** (por exemplo, `foo.framework/foo`). Em seguida, dyld tentará o **caminho fornecido tal como está** (usando o diretório de trabalho atual para caminhos relativos). Por fim, para binários antigos, dyld tentará algumas alternativas. Se **`$DYLD_FALLBACK_FRAMEWORK_PATH`** estiver definido na inicialização, dyld pesquisará nesses diretórios. Caso contrário, pesquisará em **`/Library/Frameworks`** (no macOS, se o processo não tiver restrições) e, em seguida, em **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. caminho fornecido (usando o diretório de trabalho atual para caminhos relativos, se não houver restrições)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (se não houver restrições)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Se for um caminho de framework, a forma de sequestrá-lo seria:
>
> - Se o processo não tiver **restrições**, abusando do **caminho relativo ao diretório de trabalho atual** e das variáveis de ambiente mencionadas (embora a documentação não diga que, se o processo tiver restrições, DYLD\_\* as variáveis de ambiente são removidas)

- Quando o caminho **contém uma barra, mas não é um caminho de framework** (ou seja, um caminho completo ou parcial para uma dylib), dlopen() primeiro procura (se estiver definido) em **`$DYLD_LIBRARY_PATH`** (usando a parte do nome do arquivo do caminho). Em seguida, dyld **tenta o caminho fornecido** (usando o diretório de trabalho atual para caminhos relativos, mas somente para processos sem restrições). Por fim, para binários antigos, dyld tentará algumas alternativas. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** estiver definido na inicialização, dyld pesquisará nesses diretórios; caso contrário, dyld procurará em **`/usr/local/lib/`** (se o processo não tiver restrições) e, em seguida, em **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. caminho fornecido (usando o diretório de trabalho atual para caminhos relativos, se não houver restrições)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (se não houver restrições)
  5. `/usr/lib/`

> [!CAUTION]
> Se o nome contiver barras e não for um framework, uma forma de sequestrá-lo seria:
>
> - Se o binário for **irrestrito** , então será possível carregar algo do diretório de trabalho atual (CWD) ou de `/usr/local/lib` (ou abusar de uma das variáveis de ambiente mencionadas)

> [!TIP]
> Nota: não há **nenhum** arquivo de configuração para **controlar a busca do dlopen**.
>
> Nota: um executável setuid/setgid ou outro processo que o AMFI trate como restrito tem as variáveis **`DYLD_*` removidas**, mas não todas as variáveis de ambiente. Os entitlements, por si só, não implicam essa restrição; verifique [a remoção pelo AMFI](#prune-dyld_-env-variables) e [a validação de bibliotecas](#library-validation) separadamente.<sup>[[1]](#references)</sup>
>
> Nota: as plataformas Apple usam arquivos "universais" para combinar bibliotecas de 32 e 64 bits. Isso significa que **não há caminhos de busca separados para 32 e 64 bits**.
>
> Nota: nas plataformas Apple, a maioria das dylibs do sistema é **combinada no cache do dyld** e não existe no disco. Portanto, chamar **`stat()`** para verificar previamente se uma dylib do sistema existe **não vai funcionar**. No entanto, **`dlopen_preflight()`** usa as mesmas etapas que **`dlopen()`** para encontrar um arquivo mach-o compatível.

**Verificar caminhos**

Vamos conferir todas as opções com o código a seguir:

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

Se você compilá-lo e executá-lo, poderá ver **onde cada biblioteca foi pesquisada sem sucesso**. Você também pode **filtrar os registros do FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Sequestro por caminho relativo

Se um **binário/aplicativo privilegiado** (como um SUID ou algum binário com entitlements poderosos) estiver **carregando uma biblioteca por caminho relativo** (por exemplo, usando `@executable_path` ou `@loader_path`) e tiver a **validação de bibliotecas desativada**, pode ser possível mover o binário para um local onde o atacante possa **modificar a biblioteca carregada por caminho relativo** e abusar disso para injetar código no processo.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Remover variáveis de ambiente `DYLD_*`

Versões mais antigas do `dyld` (`dyld2.cpp`) decidiam isso dentro do processo, usando `issetugid()`, `hasRestrictedSegment()` e `csops(CS_OPS_STATUS)`. No **`dyld` atual, a decisão é delegada ao AMFI**, e o código está em `ProcessConfig::Security::Security()`, em `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Vale destacar duas coisas:

- A remoção só ocorre no **macOS / Mac Catalyst / DriverKit** — e somente quando o AMFI não concedeu **nenhuma** destas permissões: `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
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

`pruneEnvVars()` então remove **todas** as variáveis cujo nome começa com `DYLD_` e desloca para baixo os parâmetros `apple[]`; assim, os processos filhos de um processo restrito também não as herdam:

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
> Consequência prática: **`DYLD_*` é removido quando o processo é restringido** — por setuid/setgid, uma seção `__RESTRICT/__restrict` ou binários com runtime reforçado/entitlements aos quais a AMFI se recusa a conceder as flags de caminho/impressão. Se, em vez disso, o processo tiver apenas **validação de bibliotecas** (`CS_REQUIRE_LV`), as variáveis permanecem, mas a dylib inserida precisa ser assinada pelo **mesmo Team ID** (ou pela Apple); portanto, você precisa de um dos entitlements que desativam a validação de bibliotecas para realmente carregar código.

Como agora a decisão cabe à AMFI, a maneira mais rápida de saber o que determinado binário receberá é verificar os critérios usados pela AMFI — entitlements e flags de assinatura — em vez de olhar para o próprio `dyld`:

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

Crie um novo certificado nas Chaves e use-o para assinar o binário:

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
> Observe que, mesmo que haja binários assinados com flags **`0x0(none)`**, eles podem receber a flag **`CS_RESTRICT`** dinamicamente durante a execução; portanto, essa técnica não funcionará neles.
>
> Você pode verificar se um processo tem essa flag com ([**csops aqui**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> e, em seguida, verificar se a flag 0x800 está habilitada.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (verificação de `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (inicialização do processo e inserção de bibliotecas)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Sequestro de dylibs no macOS: morto ou vivo?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Empacotar software para Mac para distribuição](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
