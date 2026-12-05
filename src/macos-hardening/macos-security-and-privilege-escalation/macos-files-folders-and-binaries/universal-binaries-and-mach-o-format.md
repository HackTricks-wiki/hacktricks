# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Binários universais do macOS e formato Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

O macOS usa o formato executável **Mach-O** . Um binário **universal**, ou fat, contém várias fatias Mach-O específicas para cada arquitetura em um único arquivo. Os cabeçalhos de código aberto da Apple `fat.h` e `loader.h` definem as estruturas e constantes descritas nesta página. <sup>[[5]](#references)</sup>

Uma imagem Mach-O é composta por:

- Cabeçalho
- Comandos de carregamento
- Dados

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Cabeçalho fat

Procure o arquivo com: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

<pre class="language-c"><code class="lang-c"><strong>#define FAT_MAGIC	0xcafebabe
</strong><strong>#define FAT_CIGAM	0xbebafeca	/* NXSwapLong(FAT_MAGIC) */
</strong>
struct fat_header {
<strong>	uint32_t	magic;		/* FAT_MAGIC or FAT_MAGIC_64 */
</strong><strong>	uint32_t	nfat_arch;	/* number of structs that follow */
</strong>};

struct fat_arch {
	cpu_type_t	cputype;	/* cpu specifier (int) */
	cpu_subtype_t	cpusubtype;	/* machine specifier (int) */
	uint32_t	offset;		/* file offset to this object file */
	uint32_t	size;		/* size of this object file */
	uint32_t	align;		/* alignment as a power of 2 */
};
</code></pre>

O cabeçalho contém os bytes **mágicos** , seguidos pelo **número** de **arquiteturas** que o arquivo **contém** (`nfat_arch`); cada arquitetura terá uma estrutura `fat_arch`.

Verifique com:

<pre class="language-shell-session"><code class="lang-shell-session">% file /bin/ls
/bin/ls: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64e:Mach-O 64-bit executable arm64e]
/bin/ls (for architecture x86_64):	Mach-O 64-bit executable x86_64
/bin/ls (for architecture arm64e):	Mach-O 64-bit executable arm64e

% otool -f -v /bin/ls
Fat headers
fat_magic FAT_MAGIC
<strong>nfat_arch 2
</strong><strong>architecture x86_64
</strong>    cputype CPU_TYPE_X86_64
    cpusubtype CPU_SUBTYPE_X86_64_ALL
    capabilities 0x0
<strong>    offset 16384
</strong><strong>    size 72896
</strong>    align 2^14 (16384)
<strong>architecture arm64e
</strong>    cputype CPU_TYPE_ARM64
    cpusubtype CPU_SUBTYPE_ARM64E
    capabilities PTR_AUTH_VERSION USERSPACE 0
<strong>    offset 98304
</strong><strong>    size 88816
</strong>    align 2^14 (16384)
</code></pre>

ou usando a ferramenta [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Como você deve estar pensando, normalmente um binário universal compilado para 2 arquiteturas **tem o dobro do tamanho** de um compilado para apenas 1 arquitetura.

> [!TIP]
> Ao analisar malware ou apps suspeitos, não se limite ao relatório da arquitetura «melhor» de `file`. Um binário universal pode ocultar importações, comandos de carregamento ou metadados do compilador diferentes em cada fatia; portanto, enumere primeiro **todas** as fatias e depois inspecione-as separadamente:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Os SDKs recentes do macOS também disponibilizam `macho_for_each_slice()` e `macho_best_slice()` em `<mach-o/utils.h>`. No Apple Silicon, antes do macOS 15, `macho_best_slice()` podia retornar incorretamente `EBADARCH` para um binário `arm64` de terceiros executável; a API foi corrigida no macOS 15. Use `macho_for_each_slice()` ou `lipo -archs` para inventariar todas as fatias, em vez de tratar uma falha na busca pela melhor fatia como prova de que nenhuma fatia pode ser executada.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Compare as assinaturas de código entre as fatias

Cada arquitetura em um binário universal tem seu próprio CodeDirectory e CDHash. Ao auditar um executável assinado ou um auxiliar privilegiado, inspecione a **assinatura de cada fatia**. Um CDHash diferente é normal; compare a identidade de assinatura, os sinalizadores do CodeDirectory e os direitos concedidos.<sup>[[8]](#references)</sup>

Em políticas que correspondem a um CDHash, cada hash identifica apenas um caminho de execução específico de uma arquitetura. A Apple recomenda enumerar as fatias e usar `codesign --arch` para inspecionar cada uma delas.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Para ver a estrutura da assinatura e os detalhes de validação, consulte [Assinatura de código no macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Cabeçalho Mach-O**

O cabeçalho contém informações básicas sobre o arquivo, como bytes mágicos para identificá-lo como um arquivo Mach-O e informações sobre a arquitetura de destino. Você pode encontrá-lo em: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

```c
#define	MH_MAGIC	0xfeedface	/* the mach magic number */
#define MH_CIGAM	0xcefaedfe	/* NXSwapInt(MH_MAGIC) */
struct mach_header {
	uint32_t	magic;		/* mach magic number identifier */
	cpu_type_t	cputype;	/* cpu specifier (e.g. I386) */
	cpu_subtype_t	cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file (usage and alignment for the file) */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
};

#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_CIGAM_64 0xcffaedfe /* NXSwapInt(MH_MAGIC_64) */
struct mach_header_64 {
	uint32_t	magic;		/* mach magic number identifier */
	int32_t		cputype;	/* cpu specifier */
	int32_t		cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
	uint32_t	reserved;	/* reserved */
};
```

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Tipos de arquivo Mach-O

Há diferentes tipos de arquivo, que você pode encontrar definidos no [**código-fonte, por exemplo, aqui**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Os mais importantes são:

- `MH_OBJECT`: Arquivo de objeto relocável (produtos intermediários da compilação, ainda não são executáveis).
- `MH_EXECUTE`: Arquivos executáveis.
- `MH_FVMLIB`: Arquivo de biblioteca de VM fixa.
- `MH_CORE`: Despejos de memória.
- `MH_PRELOAD`: Arquivo executável pré-carregado (não é mais compatível com o XNU).
- `MH_DYLIB`: Bibliotecas dinâmicas.
- `MH_DYLINKER`: Linker dinâmico.
- `MH_BUNDLE`: “Arquivos de plugin”. Gerados usando -bundle no gcc e carregados explicitamente por `NSBundle` ou `dlopen`.
- `MH_DSYM`: Arquivo `.dSYM` complementar (arquivo com símbolos para depuração).
- `MH_KEXT_BUNDLE`: Extensões do kernel.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Ou usando o [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Flags do Mach-O**

O código-fonte também define vários flags úteis para carregar bibliotecas:

- `MH_NOUNDEFS`: Sem referências indefinidas (totalmente linkado).
- `MH_DYLDLINK`: Linkagem do Dyld.
- `MH_PREBOUND`: Referências dinâmicas pré-vinculadas.
- `MH_SPLIT_SEGS`: O arquivo divide segmentos somente de leitura e de leitura e gravação.
- `MH_WEAK_DEFINES`: O binário tem símbolos definidos fracamente.
- `MH_BINDS_TO_WEAK`: O binário usa símbolos fracos.
- `MH_ALLOW_STACK_EXECUTION`: Torna a pilha executável.
- `MH_NO_REEXPORTED_DYLIBS`: A biblioteca não tem comandos LC_REEXPORT.
- `MH_PIE`: Executável independente de posição.
- `MH_HAS_TLV_DESCRIPTORS`: Há uma seção com variáveis locais a threads.
- `MH_NO_HEAP_EXECUTION`: Sem execução em páginas de heap/dados
- `MH_HAS_OBJC`: O binário contém seções do Objective-C
- `MH_SIM_SUPPORT`: Suporte ao simulador
- `MH_DYLIB_IN_CACHE`: Usado em dylibs/frameworks no cache de biblioteca compartilhada.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Comandos de carregamento Mach-O**

O **layout do arquivo na memória** é especificado aqui, detalhando a **localização da tabela de símbolos**, o contexto da thread principal no início da execução e as **bibliotecas compartilhadas** necessárias. São fornecidas instruções ao carregador dinâmico **(dyld)** sobre o processo de carregamento do binário na memória.

O sistema usa a estrutura **load_command** , definida no **`loader.h`** mencionado:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Há cerca de **50 tipos diferentes de comandos de carregamento** , que o sistema trata de maneiras diferentes. Os mais comuns são: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` e `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Basicamente, esse tipo de comando de carregamento define **como carregar o \_\_TEXT** (código executável) **e os segmentos \_\_DATA** (dados do processo) **de acordo com os** **deslocamentos indicados na seção Data** quando o binário é executado.

Esses comandos **definem segmentos** que são **mapeados** no **espaço de memória virtual** de um processo quando ele é executado.

Existem **diferentes tipos** de segmentos, como o segmento **\_\_TEXT** , que contém o código executável de um programa, e o segmento **\_\_DATA** , que contém dados usados pelo processo. Esses **segmentos estão localizados na seção de dados** do arquivo Mach-O.

**Cada segmento** pode ser ainda **dividido** em várias **seções**. A **estrutura do comando de carregamento** contém **informações** sobre **essas seções** dentro do respectivo segmento.

No cabeçalho, primeiro encontra-se o **cabeçalho do segmento**:

<pre class="language-c"><code class="lang-c">struct segment_command_64 { /* for 64-bit architectures */
	uint32_t	cmd;		/* LC_SEGMENT_64 */
	uint32_t	cmdsize;	/* includes sizeof section_64 structs */
	char		segname[16];	/* segment name */
	uint64_t	vmaddr;		/* memory address of this segment */
	uint64_t	vmsize;		/* memory size of this segment */
	uint64_t	fileoff;	/* file offset of this segment */
	uint64_t	filesize;	/* amount to map from the file */
	int32_t		maxprot;	/* maximum VM protection */
	int32_t		initprot;	/* initial VM protection */
<strong>	uint32_t	nsects;		/* number of sections in segment */
</strong>	uint32_t	flags;		/* flags */
};
</code></pre>

Exemplo de cabeçalho do segmento:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Este cabeçalho define o **número de seções cujos cabeçalhos aparecem depois** dele:

```c
struct section_64 { /* for 64-bit architectures */
	char		sectname[16];	/* name of this section */
	char		segname[16];	/* segment this section goes in */
	uint64_t	addr;		/* memory address of this section */
	uint64_t	size;		/* size in bytes of this section */
	uint32_t	offset;		/* file offset of this section */
	uint32_t	align;		/* section alignment (power of 2) */
	uint32_t	reloff;		/* file offset of relocation entries */
	uint32_t	nreloc;		/* number of relocation entries */
	uint32_t	flags;		/* flags (section type and attributes)*/
	uint32_t	reserved1;	/* reserved (for offset or index) */
	uint32_t	reserved2;	/* reserved (for count or sizeof) */
	uint32_t	reserved3;	/* reserved */
};
```

Exemplo de **cabeçalho da seção**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Se você **somar** o **deslocamento da seção** (0x37DC) + o **deslocamento** onde a **arquitetura começa**, neste caso `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Também é possível obter **informações dos cabeçalhos** pela **linha de comando** com:

```bash
otool -lv /bin/ls
```

Segmentos comuns carregados por este comando:

- **`__PAGEZERO`:** Instrui o kernel a **mapear** o **endereço zero** , de modo que ele **não possa ser lido, escrito nem executado**. As variáveis maxprot e minprot na estrutura são definidas como zero para indicar que **não há permissões de leitura, escrita ou execução nesta página**.
  - Essa alocação é importante para **mitigar vulnerabilidades de desreferência de ponteiro NULL**. Isso ocorre porque o XNU impõe uma página zero rígida que garante que a primeira página (somente a primeira) da memória seja inacessível (exceto em i386). Um binário poderia atender a esse requisito criando uma pequena \_\_PAGEZERO (usando `-pagezero_size`) para cobrir os primeiros 4k e deixando o restante da memória de 32 bits acessível tanto no modo de usuário quanto no modo de kernel.
- **`__TEXT`**: Contém **código** **executável** com permissões de **leitura** e **execução** (sem permissão de escrita). Seções comuns deste segmento:
  - `__text`: Código binário compilado
  - `__const`: Dados constantes (somente leitura)
  - `__[c/u/os_log]string`: Constantes de strings C, Unicode ou de logs os
  - `__stubs` e `__stubs_helper`: Envolvidos no processo de carregamento de bibliotecas dinâmicas
  - `__unwind_info`: Dados de desenrolamento da pilha.
  - Observe que todo esse conteúdo é assinado, mas também marcado como executável (criando mais opções de exploração de seções que não necessariamente precisam desse privilégio, como seções dedicadas a strings).
- **`__DATA`**: Contém dados que podem ser **lidos** e **alterados** (não executáveis).
  - `__got:` Tabela de deslocamentos globais
  - `__nl_symbol_ptr`: Ponteiro de símbolo não preguiçoso (vinculado no carregamento)
  - `__la_symbol_ptr`: Ponteiro de símbolo preguiçoso (vinculado ao ser usado)
  - `__const`: Deveria conter dados somente para leitura (na prática, não)
  - `__cfstring`: Strings do CoreFoundation
  - `__data`: Variáveis globais (que foram inicializadas)
  - `__bss`: Variáveis estáticas (que não foram inicializadas)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist etc.): Informações usadas pelo runtime do Objective-C
- **`__DATA_CONST`**: \_\_DATA.\_\_const não é garantidamente constante (permissões de escrita), nem são outros ponteiros e a GOT. Esta seção torna `__const`, alguns inicializadores e a tabela GOT (após a resolução) **somente leitura** usando `mprotect`.
- **`__AUTH` / `__AUTH_CONST`**: Comum em binários recentes do Apple Silicon. Esses segmentos contêm ponteiros que precisam ser autenticados no momento do carregamento ou do uso (por exemplo, `__auth_got`). Se uma técnica de rebind, hook ou patch de importação verificar apenas as seções legadas `__got` / `__la_symbol_ptr`, ela poderá deixar passar os pontos de chamada reais em binários modernos `arm64e`. Para mais detalhes sobre essas seções, consulte [esta página](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: contém informações para o vinculador (dyld), como entradas das tabelas de símbolos, strings e relocações. É um contêiner genérico para conteúdos que não estão em `__TEXT` nem em `__DATA`, e seu conteúdo é descrito em outros comandos de carregamento.
  - Informações do dyld: rebase, opcodes de vinculação não preguiçosa/preguiçosa/fraca e informações de exportação
  - Inícios de funções: tabela de endereços iniciais das funções
  - Dados no código: ilhas de dados em \_\_text
  - Tabela de símbolos: símbolos no binário
  - Tabela de símbolos indiretos: símbolos de ponteiros/stubs
  - Tabela de strings
  - Assinatura do código
- **`__OBJC`**: contém informações usadas pelo runtime do Objective-C. Embora essas informações também possam ser encontradas no segmento \_\_DATA, em várias seções \_\_objc\_\*.
- **`__RESTRICT`**: um segmento sem conteúdo, com uma única seção chamada **`__restrict`** (também vazia), que garante que, ao executar o binário, as variáveis de ambiente do DYLD sejam ignoradas.

Como foi possível ver no código, **os segmentos também aceitam sinalizadores** (embora não sejam muito usados):

- `SG_HIGHVM`: apenas para core (não usado)
- `SG_FVMLIB`: não usado
- `SG_NORELOC`: o segmento não tem relocação
- `SG_PROTECTED_VERSION_1`: criptografia. Usado, por exemplo, pelo Finder para criptografar o segmento de texto `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** contém o ponto de entrada no **atributo entryoff.** No momento do carregamento, o **dyld** simplesmente **adiciona** esse valor à **base do binário** (na memória), e então **salta** para essa instrução para iniciar a execução do código do binário.

**`LC_UNIXTHREAD`** contém os valores que os registradores devem ter ao iniciar a thread principal. Isso já foi descontinuado, mas o **`dyld`** ainda o utiliza. É possível ver os valores dos registradores definidos por ele com:

```bash
otool -l /usr/lib/dyld
[...]
Load command 13
        cmd LC_UNIXTHREAD
    cmdsize 288
     flavor ARM_THREAD_STATE64
      count ARM_THREAD_STATE64_COUNT
	    x0  0x0000000000000000 x1  0x0000000000000000 x2  0x0000000000000000
	    x3  0x0000000000000000 x4  0x0000000000000000 x5  0x0000000000000000
	    x6  0x0000000000000000 x7  0x0000000000000000 x8  0x0000000000000000
	    x9  0x0000000000000000 x10 0x0000000000000000 x11 0x0000000000000000
	    x12 0x0000000000000000 x13 0x0000000000000000 x14 0x0000000000000000
	    x15 0x0000000000000000 x16 0x0000000000000000 x17 0x0000000000000000
	    x18 0x0000000000000000 x19 0x0000000000000000 x20 0x0000000000000000
	    x21 0x0000000000000000 x22 0x0000000000000000 x23 0x0000000000000000
	    x24 0x0000000000000000 x25 0x0000000000000000 x26 0x0000000000000000
	    x27 0x0000000000000000 x28 0x0000000000000000  fp 0x0000000000000000
	     lr 0x0000000000000000 sp  0x0000000000000000  pc 0x0000000000004b70
	   cpsr 0x00000000

[...]
```

### **`LC_CODE_SIGNATURE`**

{{#ref}}
../../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/mach-o-entitlements-and-ipsw-indexing.md
{{#endref}}


Contém informações sobre a **assinatura de código do arquivo Macho-O**. Contém apenas um **deslocamento** que **aponta** para o **bloco de assinatura**. Isso geralmente fica no final do arquivo.\
Você pode encontrar mais informações sobre esta seção em [**esta publicação do blog**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) e [**este gist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Suporte à criptografia binária. No entanto, é claro que, se um invasor conseguir comprometer o processo, poderá despejar a memória sem criptografia.

### **`LC_LOAD_DYLINKER`**

Contém o **caminho para o executável do vinculador dinâmico** que mapeia bibliotecas compartilhadas no espaço de endereçamento do processo. O **valor é sempre definido como `/usr/lib/dyld`**. É importante observar que, no macOS, o mapeamento de dylibs ocorre em **modo de usuário**, não em modo de kernel.

### **`LC_IDENT`**

Obsoleto, mas, quando configurado para gerar despejos em caso de pânico, um despejo de núcleo Mach-O é criado e a versão do kernel é definida no comando `LC_IDENT`.

### **`LC_UUID`**

UUID aleatório. Não é útil para nada diretamente, mas o XNU o armazena em cache junto com o restante das informações do processo. Ele pode ser usado em relatórios de falhas.

### **`LC_BUILD_VERSION`**

Os binários modernos geralmente incluem este comando para declarar a **plataforma de destino**, a **versão mínima do SO**, a **versão do SDK** e, opcionalmente, as **versões das ferramentas** usadas para compilar essa fatia. Do ponto de vista de análise ofensiva/reversa, isso é muito útil para identificar como uma amostra foi compilada e detectar rapidamente binários universais incomuns em que uma fatia foi compilada com um SDK ou destino de implantação diferente. Binários mais antigos ainda podem usar `LC_VERSION_MIN_*`.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Permite indicar variáveis de ambiente para o dyld antes da execução do processo. Isso pode ser muito perigoso, pois pode permitir a execução de código arbitrário dentro do processo; por isso, esse comando de carregamento só é usado em compilações do dyld com `#define SUPPORT_LC_DYLD_ENVIRONMENT` e restringe ainda mais o processamento apenas a variáveis no formato `DYLD_..._PATH` que especificam caminhos de carregamento.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` e `LC_DYLD_CHAINED_FIXUPS`**

As toolchains recentes frequentemente armazenam metadados de exportação/vinculação/relocalização nesses comandos, em vez de depender apenas dos opcodes mais antigos `LC_DYLD_INFO[_ONLY]`. Ambos são entradas `linkedit_data_command` que apontam para dentro de **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: Trie compacta com os símbolos exportados pela imagem.
- **`LC_DYLD_CHAINED_FIXUPS`**: Cadeias de fixups por segmento usadas pelo dyld para aplicar relocalizações e vinculações. No Apple Silicon, também é aqui que você encontrará muitos fixups modernos de ponteiros autenticados.

Esses metadados são muito úteis para reconstruir importações/exportações, entender por que uma dependência carregada por `@rpath` foi resolvida daquela maneira ou descobrir por que uma tentativa de hook/rebinding falhou em um destino moderno `arm64e`. `dyld_info` também pode ser usado com **caminhos de dylib disponíveis apenas no cache** , que não existem como arquivos independentes no disco. Isso é muito útil no macOS moderno, onde muitas bibliotecas do sistema existem apenas no cache compartilhado.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Este comando de carregamento moderno é relevante principalmente ao inspecionar **coleções de kernel/arquivos no estilo kernelcache**. Em vez de representar uma única imagem independente, o Mach-O externo funciona como um contêiner, e cada `LC_FILESET_ENTRY` aponta para um Mach-O incorporado, com seu próprio **ID de entrada** semelhante a um caminho, endereço VM e deslocamento no arquivo. Se você estiver fazendo engenharia reversa de componentes modernos do kernel do macOS/iOS, esse comando costuma servir de ponte entre o contêiner de nível superior e a imagem real que você quer extrair ou desmontar.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Para fluxos de trabalho práticos de extração, consulte [esta outra página sobre extensões do kernel do macOS e kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Este comando de carregamento descreve uma dependência de **biblioteca** **dinâmica** que **instrui** o **carregador** (dyld) a **carregar e vincular essa biblioteca**. Há um comando de carregamento `LC_LOAD_DYLIB` **para cada biblioteca** exigida pelo binário Mach-O.

- Este comando de carregamento é uma estrutura do tipo **`dylib_command`** (que contém uma struct dylib, que descreve a biblioteca dinâmica dependente propriamente dita):

```objectivec
struct dylib_command {
        uint32_t        cmd;            /* LC_LOAD_{,WEAK_}DYLIB */
        uint32_t        cmdsize;        /* includes pathname string */
        struct dylib    dylib;          /* the library identification */
};

struct dylib {
    union lc_str  name;                 /* library's path name */
    uint32_t timestamp;                 /* library's build time stamp */
    uint32_t current_version;           /* library's current version number */
    uint32_t compatibility_version;     /* library's compatibility vers number*/
};
```

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t versão de compatibilidade; / número da versão de compatibilidade da biblioteca /](<../../../images/image (486).png>)

Você também pode obter essas informações pela CLI com:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Algumas bibliotecas potencialmente relacionadas a malware são:

- **DiskArbitration**: monitoramento de unidades USB
- **AVFoundation:** captura de áudio e vídeo
- **CoreWLAN**: buscas de redes Wi-Fi.

> [!TIP]
> Um binário Mach-O pode conter um ou **mais** **construtores**, que serão **executados** **antes** do endereço especificado em **LC_MAIN**.\
> Os deslocamentos de quaisquer construtores são armazenados na seção **\_\_mod_init_func** do segmento **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Dados Mach-O**

No núcleo do arquivo está a região de dados, composta por vários segmentos definidos na região dos comandos de carregamento. **Uma variedade de seções de dados pode ser armazenada em cada segmento**, com cada seção **contendo código ou dados** específicos de um tipo.

> [!TIP]
> Os dados são basicamente a parte que contém todas as **informações** carregadas pelos comandos de carregamento **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Isso inclui:

- **Tabela de funções:** contém informações sobre as funções do programa.
- **Tabela de símbolos**: contém informações sobre as funções externas usadas pelo binário.
- Ela também pode conter funções internas, nomes de variáveis e muito mais.

Para verificá-la, você pode usar a ferramenta [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Ou pela CLI:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Dados anexados e sobreposições analisadas em sentido inverso

Um carregador pode manter configurações em dados anexados, em vez de em uma seção Mach-O nomeada. Um analisador reverso então se ancora em um marcador de trailer, lê um tamanho armazenado imediatamente antes dele e usa esse valor para localizar e descriptografar o bloco anterior. Um carregador universal observado usou esse layout para um URL de downloader criptografado com XOR:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Ao fazer engenharia reversa de um binário desconhecido, inspecione os bytes em torno de marcadores finais reconhecíveis e rastreie todos os cálculos de tamanho retroativos antes de presumir que as strings ou configurações precisam pertencer a uma seção de comando de carregamento. O marcador e a chave XOR são específicos da amostra; a técnica reutilizável é o trailer autodescritivo.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Seções comuns de Objective-C

No segmento `__TEXT` (r-x):

- `__objc_classname`: Nomes de classes (cadeias de caracteres)
- `__objc_methname`: Nomes de métodos (cadeias de caracteres)
- `__objc_methtype`: Tipos de métodos (cadeias de caracteres)

No segmento `__DATA` (rw-):

- `__objc_classlist`: Ponteiros para todas as classes Objective-C
- `__objc_nlclslist`: Ponteiros para classes Objective-C não preguiçosas
- `__objc_catlist`: Ponteiro para categorias
- `__objc_nlcatlist`: Ponteiro para categorias não preguiçosas
- `__objc_protolist`: Lista de protocolos
- `__objc_const`: Dados constantes
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Veja também: [Carregamento reflexivo de Mach-O](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## Swift

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [As fatias Mach-O não são tão simples quanto você imagina](https://objective-see.org/blog/blog_0x80.html)
- [2] [Página de manual do dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Lendo seus próprios direitos](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (trecho)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Código-fonte aberto da Apple — Mach-O `fat.h` e `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist — Uma nova versão do ladrão de dados MacSync para macOS tem como alvo entusiastas de criptomoedas e desenvolvedores](https://securelist.com/macsync-new-version/121383/)
- [7] [A arte do malware para Mac, Volume 2 — Analisando binários](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Por dentro da assinatura de código: hashes](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Permitir e negar aplicativos e binários](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
