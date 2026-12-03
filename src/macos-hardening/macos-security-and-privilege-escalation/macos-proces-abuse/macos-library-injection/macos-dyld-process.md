# <span class="translation-source-anchor" id="macos-dyld-process"></span>Processo Dyld do macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

O verdadeiro **ponto de entrada** de um binário Mach-O é o vinculador dinâmico definido em `LC_LOAD_DYLINKER`, geralmente `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Esse vinculador precisa localizar todas as bibliotecas executáveis, mapeá-las na memória e vincular todas as bibliotecas não lazy. Somente após esse processo o ponto de entrada do binário será executado.

É claro que **`dyld`** não tem dependências (ele usa chamadas de sistema e trechos de libSystem).

> [!CAUTION]
> Se esse vinculador tiver alguma vulnerabilidade, como é executado antes de qualquer binário (mesmo os altamente privilegiados), será possível **escalar privilégios**.

### <span class="translation-source-anchor" id="flow"></span>Fluxo

O Dyld será carregado por **`dyldboostrap::start`**, que também carregará elementos como o **canário da pilha**. Isso ocorre porque essa função receberá, em seu vetor de argumentos **`apple`** , este e outros **valores** **sensíveis**.<sup>[[1]](#references)</sup>

**`dyls::_main()`** é o ponto de entrada do dyld, e sua primeira tarefa é executar `configureProcessRestrictions()`, que geralmente restringe as variáveis de ambiente **`DYLD_*`** explicadas em:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Em seguida, ele mapeia o cache compartilhado do dyld, que pré-vincula todas as bibliotecas importantes do sistema; depois, mapeia as bibliotecas das quais o binário depende e continua recursivamente até que todas as bibliotecas necessárias sejam carregadas. Portanto:

1. começa carregando as bibliotecas inseridas com `DYLD_INSERT_LIBRARIES` (se permitido)
2. Em seguida, as que estão no cache compartilhado
3. Depois, as importadas
   1. Em seguida, continua importando bibliotecas recursivamente

Quando todas estiverem carregadas, os **inicializadores** dessas bibliotecas serão executados. Eles são definidos usando **`__attribute__((constructor))`** , definido em `LC_ROUTINES[_64]` (atualmente obsoleto), ou por ponteiro em uma seção sinalizada com `S_MOD_INIT_FUNC_POINTERS` (geralmente: **`__DATA.__MOD_INIT_FUNC`**).

Os terminadores são definidos com **`__attribute__((destructor))`** e ficam em uma seção sinalizada com `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Veja também: [Carregamento reflexivo de Mach-O](../reflective-mach-o-loading.md).

### Stubs

Todos os binários no macOS são vinculados dinamicamente. Portanto, contêm algumas seções de stubs que ajudam o binário a saltar para o código correto em diferentes máquinas e contextos. Quando o binário é executado, o dyld é quem precisa resolver esses endereços (pelo menos os não lazy).

Algumas seções de stubs no binário:

- **`__TEXT.__[auth_]stubs`**: Ponteiros de seções `__DATA`
- **`__TEXT.__stub_helper`**: Pequeno código que invoca a vinculação dinâmica com informações sobre a função a chamar
- **`__DATA.__[auth_]got`**: Tabela de Deslocamentos Globais (endereços de funções importadas, quando resolvidos (vinculados durante o carregamento, pois estão marcados com a flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`**: Ponteiros para símbolos não preguiçosos (vinculados durante o carregamento, pois estão marcados com a flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`**: Ponteiros para símbolos preguiçosos (vinculados no primeiro acesso)

> [!WARNING]
> Observe que os ponteiros com o prefixo "auth\_" usam uma chave de criptografia única para o processo para protegê-los (PAC). Além disso, é possível usar a instrução arm64 `BLRA[A/B]` para verificar o ponteiro antes de segui-lo. E RETA\[A/B] pode ser usado em vez de um endereço RET.\
> Na verdade, o código em **`__TEXT.__auth_stubs`** usará **`braa`** em vez de **`bl`** para chamar a função solicitada e autenticar o ponteiro.
>
> Observe também que as versões atuais do dyld carregam **tudo como não preguiçoso**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Encontrando símbolos preguiçosos

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Trecho interessante da desmontagem:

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

Na desmontagem da seção **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

é possível ver que estamos **saltando para o endereço da GOT**, que, neste caso, é resolvido de forma não preguiçosa e conterá o endereço da função printf.

Em outras situações, em vez de saltar diretamente para a GOT, poderia saltar para **`__DATA.__la_symbol_ptr`** , que carregará um valor que representa a função que está tentando carregar, e então saltará para **`__TEXT.__stub_helper`** , que salta para **`__DATA.__nl_symbol_ptr`** , que contém o endereço de **`dyld_stub_binder`** , que recebe como parâmetros o número da função e um endereço.\
O binder resolve o símbolo e atualiza seu slot **`__DATA.__la_symbol_ptr`** . Em chamadas posteriores, o stub usa esse ponteiro resolvido; ele não é reescrito em `__TEXT.__stub_helper`.<sup>[[5]](#references)</sup>

> [!TIP]
> No entanto, observe que as versões atuais do dyld carregam tudo como não preguiçoso.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>OpCodes do dyld

Por fim, **`dyld_stub_binder`** precisa encontrar a função indicada e escrevê-la no endereço adequado para não ter que procurá-la novamente. Para isso, ele usa opcodes (uma máquina de estados finitos) dentro do dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[]vetor de argumentos

No macOS, a função principal recebe, na verdade, 4 argumentos em vez de 3. O quarto é chamado de apple e cada entrada tem o formato `key=value`. Por exemplo:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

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
> Quando esses valores chegam à função principal, as informações confidenciais já foram removidas deles; caso contrário, haveria um vazamento de dados.

é possível ver todos esses valores interessantes depurando antes de entrar em main com:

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

Esta é uma estrutura exportada pelo dyld com informações sobre o estado do dyld, que podem ser encontradas no [**código-fonte**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h), com informações como a versão, ponteiro para o array dyld_image_info, para dyld_image_notifier, se o proc está separado do cache compartilhado, se o inicializador de libSystem foi chamado, ponteiro para o próprio cabeçalho Mach do dyld, ponteiro para a string de versão do dyld...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>variáveis de ambiente do dyld

### <span class="translation-source-anchor" id="debug-dyld"></span>depuração do dyld

Variáveis de ambiente interessantes que ajudam a entender o que o dyld está fazendo:

- **DYLD_PRINT_LIBRARIES**

Verifica cada biblioteca carregada:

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

Verifica como cada biblioteca é carregada:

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

Mostra quando o inicializador de cada biblioteca está em execução:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Rastrear a resolução de bibliotecas em tempo de execução

Em uma inicialização que você pode controlar, rastreie um candidato `@rpath` ou de biblioteca fraca antes de colocar uma dylib substituta. `DYLD_PRINT_SEARCHING` informa os caminhos considerados pelo dyld, enquanto `DYLD_PRINT_LIBRARIES` mostra as imagens realmente carregadas. `DYLD_PRINT_LOADERS` distingue um `JustInTimeLoader` de um `PrebuiltLoader` e informa o uso de um conjunto de carregadores pré-compilado.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Procure a linha `LC_RPATH` que identifica a imagem que forneceu um caminho de execução e, em seguida, compare os candidatos `possible path(...)` com `found: dylib-from-disk`, `found: dylib-from-cache` ou uma rejeição. Um caminho candidato **não** comprova que a dylib foi carregada. O primeiro caminho utilizável no disco antes da biblioteca esperada é aquele em que se deve testar o acesso de gravação e as [restrições de validação de bibliotecas](./#library-validation).<sup>[[7]](#references)</sup>

Um carregador pré-compilado pode reutilizar informações de dependências registradas em vez de repetir uma busca completa por caminhos. Portanto, uma saída de busca esparsa não é evidência de que uma imagem não tenha dependências; inspecione seus comandos de carregamento com `otool -l` e compare a lista de bibliotecas.<sup>[[8]](#references)</sup> Esses diagnósticos também exigem a permissão de variáveis de impressão do dyld, portanto, um alvo protegido pode ignorá-los completamente.<sup>[[2]](#references)</sup> Consulte [Sequestro de dylib](./#dylib-hijacking) para ver os pré-requisitos reais para substituir uma biblioteca.

### <span class="translation-source-anchor" id="others"></span>Outros

Algumas opções abaixo são específicas de versões mais antigas do dyld. Verifique o suporte na versão de destino em vez de presumir que todas as variáveis ainda funcionam.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: As vinculações lazy são resolvidas junto com as não lazy
- `DYLD_DISABLE_PREFETCH`: Desativa a pré-busca do conteúdo \_\_DATA e \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE`: Vinculações de nível único
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Caminhos de resolução
- `DYLD_INSERT_LIBRARIES`: Carregar uma biblioteca específica
- `DYLD_PRINT_TO_FILE`: Gravar a depuração do dyld em um arquivo
- `DYLD_PRINT_APIS`: Exibir chamadas à API de libdyld
- `DYLD_PRINT_APIS_APP`: Exibir chamadas à API de libdyld feitas pelo processo principal
- `DYLD_PRINT_BINDINGS`: Exibir símbolos durante a vinculação
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Exibir vinculações de símbolos fracos
- `DYLD_PRINT_CODE_SIGNATURES`: Exibir operações de registro de assinaturas de código
- `DYLD_PRINT_DOFS`: Exibir seções do formato de objeto D-Trace à medida que são carregadas
- `DYLD_PRINT_ENV`: Exibir o ambiente visto pelo dyld
- `DYLD_PRINT_INTERPOSING`: Exibir operações de interposição
- `DYLD_PRINT_LIBRARIES`: Exibir bibliotecas carregadas
- `DYLD_PRINT_OPTS`: Exibir opções de carregamento
- `DYLD_PRINT_REBASINGS` (dyld2): Exibir operações de rebaseamento de símbolos
- `DYLD_PRINT_RPATHS` (dyld2): Exibir expansões de `@rpath`
- `DYLD_PRINT_SEGMENTS`: Exibir mapeamentos de segmentos Mach-O
- `DYLD_PRINT_STATISTICS`: Exibir estatísticas de tempo
- `DYLD_PRINT_STATISTICS_DETAILS`: Exibir estatísticas detalhadas de tempo
- `DYLD_PRINT_WARNINGS`: Exibir mensagens de aviso
- `DYLD_SHARED_CACHE_DIR`: Caminho a usar para o cache de bibliotecas compartilhadas
- `DYLD_SHARED_REGION`: "usar", "privado", "evitar"
- `DYLD_USE_CLOSURES`: Ativar closures

É possível encontrar mais opções com algo como:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Ou baixar o projeto dyld de [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) e executar dentro da pasta:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [dyld — `dyld/dyldMain.cpp` (caminho de inicialização do processo)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (configuração do processo e de segurança)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (lado do kernel de `execve`, carregamento do dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (estrutura `dyld_all_image_infos`)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — vinculação de ponteiros para símbolos preguiçosa e não preguiçosa](https://github.com/meta/fishhook)
- [6] [dyld(1) — diagnósticos do vinculador dinâmico](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — busca do caminho das bibliotecas em tempo de execução](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — carregadores pré-compilados e just-in-time](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — nomes de variáveis de diagnóstico legados](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
