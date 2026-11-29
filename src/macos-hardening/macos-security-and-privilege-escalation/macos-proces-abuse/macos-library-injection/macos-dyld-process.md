# macOS Dyld Process

{{#include ../../../../banners/hacktricks-training.md}}

## Informações básicas

O verdadeiro **entrypoint** de um binário Mach-o é o linker dinâmico, definido em `LC_LOAD_DYLINKER`, que geralmente é `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Esse linker precisa localizar todas as bibliotecas executáveis, mapeá-las na memória e vincular todas as bibliotecas não lazy. Somente após esse processo o entrypoint do binário será executado.

É claro que **`dyld`** não tem dependências (ele usa syscalls e trechos de libSystem).

> [!CAUTION]
> Se esse linker contiver alguma vulnerabilidade, como ele é executado antes de qualquer binário (inclusive os altamente privilegiados), seria possível **escalar privilégios**.

### Fluxo

Dyld é carregado por **`dyldboostrap::start`**, que também carrega itens como o **stack canary**. Isso acontece porque essa função recebe esse e outros **valores** **sensíveis** em seu vetor de argumentos **`apple`**.<sup>[[1]](#references)</sup>

**`dyls::_main()`** é o entry point do dyld, e sua primeira tarefa é executar `configureProcessRestrictions()`, que geralmente restringe as variáveis de ambiente **`DYLD_*`** explicadas em:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Em seguida, ele mapeia o dyld shared cache, que faz o prelink de todas as bibliotecas importantes do sistema, e então mapeia as bibliotecas das quais o binário depende, continuando recursivamente até que todas as bibliotecas necessárias sejam carregadas. Portanto:

1. começa carregando as bibliotecas inseridas com `DYLD_INSERT_LIBRARIES` (se permitido)
2. Em seguida, as que estão no shared cache
3. Depois, as importadas
   1. E continua importando bibliotecas recursivamente

Quando todas são carregadas, os **initialisers** dessas bibliotecas são executados. Eles são codificados usando **`__attribute__((constructor))`**, definido em `LC_ROUTINES[_64]` (agora obsoleto), ou por um ponteiro em uma seção marcada com `S_MOD_INIT_FUNC_POINTERS` (geralmente: **`__DATA.__MOD_INIT_FUNC`**).

Os terminators são codificados com **`__attribute__((destructor))`** e ficam em uma seção marcada com `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Veja também: [Reflective Mach-O Loading](../reflective-mach-o-loading.md).

### Stubs

Todos os binários no macOS são vinculados dinamicamente. Portanto, contêm algumas seções de stubs que ajudam o binário a saltar para o código correto em diferentes máquinas e contextos. Quando o binário é executado, o dyld é responsável por resolver esses endereços (pelo menos os não lazy).

Algumas seções de stubs no binário:

- **`__TEXT.__[auth_]stubs`**: Ponteiros das seções `__DATA`
- **`__TEXT.__stub_helper`**: Pequeno trecho de código que invoca o linking dinâmico com informações sobre a função a chamar
- **`__DATA.__[auth_]got`**: Global Offset Table (endereços de funções importadas, resolvidos durante o carregamento por estarem marcados com a flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`**: Ponteiros de símbolos não lazy (vinculados durante o carregamento por estarem marcados com a flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`**: Ponteiros de símbolos lazy (vinculados no primeiro acesso)

> [!WARNING]
> Observe que os ponteiros com o prefixo "auth\_" usam uma chave de criptografia em processo para protegê-los (PAC). Além disso, é possível usar a instrução arm64 `BLRA[A/B]` para verificar o ponteiro antes de segui-lo. Também é possível usar `RETA[A/B]` em vez de um endereço RET.\
> Na verdade, o código em **`__TEXT.__auth_stubs`** usa **`braa`** em vez de **`bl`** para chamar a função solicitada e autenticar o ponteiro.
>
> Observe também que as versões atuais do dyld carregam **tudo como não lazy**.

### Encontrando símbolos lazy

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Parte interessante da desassemblagem:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

É possível ver que o salto para chamar printf vai para **`__TEXT.__stubs`**:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

Na desmontagem da seção **`__stubs`**:

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

você pode ver que estamos **saltando para o endereço do GOT**, que, neste caso, é resolvido como non-lazy e conterá o endereço da função printf.

Em outras situações, em vez de saltar diretamente para o GOT, ele poderia saltar para **`__DATA.__la_symbol_ptr`**, que carregará um valor que representa a função que está tentando carregar; em seguida, saltaria para **`__TEXT.__stub_helper`**, que salta para **`__DATA.__nl_symbol_ptr`**, que contém o endereço de **`dyld_stub_binder`**, que recebe como parâmetros o número da função e um endereço.\
O binder resolve o símbolo e atualiza seu slot **`__DATA.__la_symbol_ptr`**. O stub usa esse ponteiro resolvido em chamadas posteriores; ele não é reescrito em **`__TEXT.__stub_helper`**.<sup>[[5]](#references)</sup>

> [!TIP]
> No entanto, observe que as versões atuais do dyld carregam tudo como non-lazy.

#### OpCodes do Dyld

Por fim, **`dyld_stub_binder`** precisa encontrar a função indicada e escrevê-la no endereço adequado para não precisar procurá-la novamente. Para isso, ele usa opcodes (uma máquina de estados finitos) dentro do dyld.

## vetor de argumentos apple\[]

No macOS, a função principal recebe, na verdade, 4 argumentos em vez de 3. O quarto é chamado apple, e cada entrada tem o formato `key=value`. Por exemplo:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Resultado:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> Quando esses valores chegam à função principal, as informações sensíveis já foram removidas deles; caso contrário, teria ocorrido um data leak.

É possível ver todos esses valores interessantes depurando antes de chegar à função principal com:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

Esta é uma estrutura exportada pelo dyld com informações sobre o estado do dyld, que pode ser encontrada no [**código-fonte**](https://opensource.apple.com/source/dyld/dyld-852.2/include/mach-o/dyld_images.h.auto.html). Ela contém informações como a versão, o ponteiro para o array dyld_image_info, para dyld_image_notifier, se o proc está desconectado do shared cache, se o inicializador da libSystem foi chamado, o ponteiro para o próprio cabeçalho Mach do dyld, o ponteiro para a string da versão do dyld...<sup>[[4]](#references)</sup>

## Variáveis de ambiente do dyld

### Depurar o dyld

Variáveis de ambiente interessantes que ajudam a entender o que o dyld está fazendo:

- **DYLD_PRINT_LIBRARIES**

Verifique cada biblioteca que é carregada:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

Verifique como cada biblioteca é carregada:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

Exibe quando o inicializador de cada biblioteca está em execução:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### Rastrear a resolução de bibliotecas em tempo de execução

Para uma inicialização que você possa controlar, rastreie um candidato `@rpath` ou de biblioteca fraca antes de colocar uma dylib substituta. `DYLD_PRINT_SEARCHING` informa os caminhos considerados pelo dyld, enquanto `DYLD_PRINT_LIBRARIES` mostra as imagens realmente carregadas. `DYLD_PRINT_LOADERS` distingue um `JustInTimeLoader` de um `PrebuiltLoader` e informa o uso de um conjunto de loaders prebuilt.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Procure a linha `LC_RPATH` que identifica a imagem que forneceu um caminho de execução e compare os candidatos `possible path(...)` com `found: dylib-from-disk`, `found: dylib-from-cache` ou uma rejeição. Um caminho candidato **não** prova que a dylib foi carregada. O primeiro caminho de disco utilizável antes da biblioteca esperada é o que deve ser testado quanto à permissão de gravação e às [restrições de library-validation](./#library-validation).<sup>[[7]](#references)</sup>

Um loader pré-compilado pode reutilizar informações de dependências registradas em vez de repetir uma busca completa por caminhos. Portanto, uma saída de busca esparsa não é evidência de que uma imagem não tenha dependências; inspecione seus comandos de carregamento com `otool -l` e compare a lista de bibliotecas.<sup>[[8]](#references)</sup> Esses diagnósticos também exigem a permissão de impressão de variáveis do dyld, então um alvo protegido pode simplesmente ignorá-los.<sup>[[2]](#references)</sup> Consulte [Dylib Hijacking](./#dylib-hijacking) para ver os pré-requisitos para substituir uma biblioteca.

### Outros

Algumas opções abaixo são específicas de versões mais antigas do dyld. Verifique o suporte na versão do alvo em vez de presumir que todas as variáveis ainda funcionam.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: As vinculações lazy são resolvidas junto com as não lazy
- `DYLD_DISABLE_PREFETCH`: Desativa a pré-busca do conteúdo de \_\_DATA e \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE`: Vinculações de nível único
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Caminhos de resolução
- `DYLD_INSERT_LIBRARIES`: Carrega uma biblioteca específica
- `DYLD_PRINT_TO_FILE`: Grava a depuração do dyld em um arquivo
- `DYLD_PRINT_APIS`: Imprime chamadas à API do libdyld
- `DYLD_PRINT_APIS_APP`: Imprime chamadas à API do libdyld feitas pelo processo principal
- `DYLD_PRINT_BINDINGS`: Imprime símbolos quando são vinculados
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Imprime vinculações de símbolos weak
- `DYLD_PRINT_CODE_SIGNATURES`: Imprime operações de registro de assinaturas de código
- `DYLD_PRINT_DOFS`: Imprime seções do formato de objeto D-Trace à medida que são carregadas
- `DYLD_PRINT_ENV`: Imprime o ambiente visto pelo dyld
- `DYLD_PRINT_INTERPOSING`: Imprime operações de interposição
- `DYLD_PRINT_LIBRARIES`: Imprime as bibliotecas carregadas
- `DYLD_PRINT_OPTS`: Imprime opções de carregamento
- `DYLD_PRINT_REBASINGS` (dyld2): Imprime operações de rebasing de símbolos
- `DYLD_PRINT_RPATHS` (dyld2): Imprime expansões de `@rpath`
- `DYLD_PRINT_SEGMENTS`: Imprime mapeamentos de segmentos Mach-O
- `DYLD_PRINT_STATISTICS`: Imprime estatísticas de tempo
- `DYLD_PRINT_STATISTICS_DETAILS`: Imprime estatísticas detalhadas de tempo
- `DYLD_PRINT_WARNINGS`: Imprime mensagens de aviso
- `DYLD_SHARED_CACHE_DIR`: Caminho a ser usado para o cache de bibliotecas compartilhadas
- `DYLD_SHARED_REGION`: "use", "private", "avoid"
- `DYLD_USE_CLOSURES`: Ativa closures

É possível encontrar mais opções com algo como:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Ou baixando o projeto dyld de [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) e executando dentro da pasta:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [dyld — `dyld/dyldMain.cpp` (caminho de inicialização do processo)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (configuração do processo/segurança)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (lado do kernel de `execve`, carregamento do dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (estrutura `dyld_all_image_infos`)](https://opensource.apple.com/source/dyld/dyld-852.2/include/mach-o/dyld_images.h.auto.html)
- [5] [fishhook — vinculação de ponteiros de símbolos lazy e non-lazy](https://github.com/meta/fishhook)
- [6] [dyld(1) — diagnósticos do dynamic linker](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — busca de caminhos de bibliotecas em tempo de execução](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — loaders pré-compilados e just-in-time](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — nomes legados de variáveis de diagnóstico](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
