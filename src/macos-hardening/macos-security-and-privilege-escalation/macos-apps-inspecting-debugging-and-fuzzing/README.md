# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Aplicativos macOS - Inspeção, depuração e fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Análise estática

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump e nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (antigo jtool2)

Você pode [**baixar o disarm aqui**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Observe que **`disarm`** também funciona com arquivos IM4P compactados (como `kernelcache`) e extrai apenas as partes necessárias ou até analisa a parte necessária sem extraí-la.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Assinatura de código / ldid

> [!TIP]
> **`Codesign`** pode ser encontrado no **macOS** , enquanto **`ldid`** pode ser encontrado no **iOS**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) é uma ferramenta útil para inspecionar arquivos **.pkg** (instaladores) e ver o que há dentro antes de instalá-los.\
Esses instaladores têm scripts bash `preinstall` e `postinstall` que autores de malware costumam abusar para **manter** **o** **malware** persistente.

### hdiutil

Esta ferramenta **monta** arquivos de imagem de disco da Apple (`.dmg`) para que possam ser inspecionados antes de executar qualquer coisa:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Ele será montado em `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Binários compactados

- Verifique se há alta entropia
- Verifique as strings (se quase não houver strings compreensíveis, está compactado)
- O compactador UPX para macOS gera uma seção chamada `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Análise estática de Objective-C

### <span class="translation-source-anchor" id="metadata"></span>Metadados

> [!CAUTION]
> Observe que programas escritos em Objective-C **mantêm** suas declarações de classe **quando** são **compilados** em [binários Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Essas declarações de classe **incluem** o nome e o tipo de:

- As interfaces definidas
- Os métodos da interface
- As variáveis de instância da interface
- Os protocolos definidos

Observe que esses nomes podem ser ofuscados para dificultar a engenharia reversa do binário.

### <span class="translation-source-anchor" id="function-calling"></span>Chamada de funções

Quando uma função é chamada em um binário que usa Objective-C, em vez de chamar essa função, o código compilado chama **`objc_msgSend`**, que chamará a função final:

![Metadados - Chamada de funções: quando uma função é chamada em um binário que usa Objective-C, em vez de chamar essa função, o código compilado chama objc msgSend. Que chamará...](<../../../images/image (305).png>)

Os parâmetros esperados por essa função são:

- O primeiro parâmetro (**self**) é "um ponteiro que aponta para a **instância da classe que deve receber a mensagem**". Ou, de forma mais simples, é o objeto sobre o qual o método é invocado. Se o método for um método de classe, será uma instância do objeto de classe (como um todo), enquanto, para um método de instância, self apontará para uma instância criada da classe como um objeto.
- O segundo parâmetro (**op**) é "o seletor do método que trata a mensagem". Novamente, de forma mais simples, é apenas o **nome do método.**
- Os parâmetros restantes são quaisquer **valores exigidos pelo método** (op).

Veja como **obter essas informações facilmente com `lldb` em ARM64** nesta página:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argumento**      | **Registrador**                                                    | **(para) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1º argumento**  | **rdi**                                                         | **self: objeto sobre o qual o método é invocado** |
| **2º argumento**  | **rsi**                                                         | **op: nome do método**                             |
| **3º argumento**  | **rdx**                                                         | **1.º argumento do método**                         |
| **4.º argumento**  | **rcx**                                                         | **2.º argumento do método**                         |
| **5.º argumento**  | **r8**                                                          | **3.º argumento do método**                         |
| **6.º argumento**  | **r9**                                                          | **4.º argumento do método**                         |
| **7.º argumento ou posterior** | <p><strong>rsp+</strong><br><strong>(na pilha)</strong></p> | **5.º argumento ou posterior do método**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Despejar metadados do Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) é uma ferramenta para despejar as classes de binários Objective-C. O GitHub menciona bibliotecas dinâmicas, mas também funciona com executáveis.

```bash
./dynadump dump /path/to/bin
```

Na altura da redação, esta é **atualmente a que funciona melhor**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Ferramentas habituais

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) é a ferramenta original que gera declarações para as classes, categorias e protocolos em código formatado de Objective-C.

É antiga e não é mantida, por isso provavelmente não funcionará corretamente.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) é uma ferramenta moderna e multiplataforma para despejar classes Objective-C. Em comparação com as ferramentas existentes, o iCDump pode ser executado independentemente do ecossistema Apple e disponibiliza bindings de Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Análise estática de Swift

Com binários Swift, devido à compatibilidade com Objective-C, às vezes é possível extrair declarações usando [class-dump](https://github.com/nygard/class-dump/), mas nem sempre.

Com as linhas de comando **`jtool -l`** ou **`otool -l`** , é possível encontrar várias seções que começam com o prefixo **`__swift5`** :

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Você pode encontrar mais informações sobre as [**informações armazenadas nessas seções nesta publicação do blog**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Além disso, **os binários Swift podem ter símbolos** (por exemplo, as bibliotecas precisam armazenar símbolos para que suas funções possam ser chamadas). Os **símbolos geralmente contêm informações sobre o nome da função** e os atributos de forma pouco legível, por isso são muito úteis, e existem “**desmangladores”** que podem recuperar o nome original:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Análise dinâmica

> [!WARNING]
> **Não desative o SIP como etapa padrão de depuração.** É possível depurar compilações de desenvolvimento com `com.apple.security.get-task-allow` com o SIP ativado. Verifique o destino com `codesign -d --entitlements :- /path/to/binary` antes de tentar usar o LLDB. Uma autorização de depuração, por si só, não concede acesso a destinos protegidos pelo SIP.<sup>[[15]](#references)</sup>
>
> Um app distribuído com o runtime reforçado geralmente não inclui `get-task-allow` e bloqueia a anexação. Se possível, use uma compilação de depuração fornecida pelo desenvolvedor; assinar novamente uma cópia descartável pode alterar o comportamento em teste. Se um destino protegido exigir que o SIP seja desativado, use uma máquina de teste dedicada ou uma VM, em vez de uma máquina da qual você dependa.<sup>[[16]](#references)</sup>
>
> Orientações anteriores para um destino protegido em um ambiente de teste isolado listavam estas alternativas:
>
> Observe que, para depurar binários, é necessário desativar o SIP (`csrutil disable` ou `csrutil enable --without debug`) ou copiar os binários para uma pasta temporária e remover a assinatura com `codesign --remove-signature <binary-path>` ou permitir a depuração do binário (você pode usar [este script](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Isso não é um requisito geral do SIP: prefira uma compilação de depuração e observe que copiar ou alterar uma assinatura pode modificar o comportamento em teste.

> [!WARNING]
> Observe que, para **instrumentar binários do sistema** (como `cloudconfigurationd`) no macOS, **é necessário desativar o SIP** (apenas remover a assinatura não funciona).

### APIs

O macOS expõe algumas APIs interessantes que fornecem informações sobre os processos:

- `proc_info`: é a principal API para obter muitas informações sobre cada processo. É necessário ter privilégios de root para obter informações sobre outros processos, mas não são necessárias autorizações especiais nem portas Mach.
- `libsysmon.dylib`: expõe informações sobre processos por meio de funções XPC, mas os chamadores precisam da autorização `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshots e microstackshots

**A captura de stackshots** é uma técnica usada para registrar o estado dos processos, incluindo as pilhas de chamadas de todas as threads em execução. Isso é particularmente útil para depuração, análise de desempenho e compreensão do comportamento do sistema em um momento específico. No iOS e no macOS, é possível capturar stackshots usando várias ferramentas e métodos, como as ferramentas **`sample`** e **`spindump`**.

### Sysdiagnose

Esta ferramenta (`/usr/bini/ysdiagnose`) basicamente coleta muitas informações do seu computador executando dezenas de comandos diferentes, como `ps`, `zprint`...

Ela deve ser executada como **root** , e o daemon `/usr/libexec/sysdiagnosed` tem direitos muito interessantes, como `com.apple.system-task-ports` e `get-task-allow`.

Seu plist está localizado em `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, que declara 3 MachServices:

- `com.apple.sysdiagnose.CacheDelete`: exclui arquivos antigos em /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: porta especial 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: interface em modo de usuário por meio da classe Obj-C `Libsysdiagnose`. Três argumentos podem ser passados em um dicionário (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Logs unificados

O macOS gera logs extensos que são úteis ao analisar o comportamento de um aplicativo.

Alguns campos de log contêm a tag `<private>` para ocultar informações que identificam o usuário ou o dispositivo. Instruções antigas às vezes descrevem a instalação de um certificado para revelar esses campos; as orientações atuais de depuração usam, em vez disso, um perfil de configuração com escopo explícito e `Enable-Private-Data`, ou `OSLogPreferences` por aplicativo, e o comportamento pode variar de acordo com o subsistema e a versão do macOS. A discussão antiga sobre certificados/perfis foi mantida nas referências. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Painel esquerdo

No painel esquerdo do Hopper, é possível ver os símbolos (**Rótulos**) do binário, a lista de procedimentos e funções (**Proc**) e as strings (**Str**). Essas não são todas as strings, mas as definidas em várias partes do arquivo Mac-O (como _cstring ou_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Painel central

No painel central, você pode ver o **código desmontado**. Também pode vê-lo desmontado de forma **bruta** , como **gráfico**, como **descompilado** e como **binário** , clicando no ícone correspondente:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Ao clicar com o botão direito em um objeto de código, você pode ver as **referências de/para esse objeto** ou até mesmo alterar seu nome (isso não funciona no pseudocódigo descompilado):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Além disso, na **parte inferior central, você pode escrever comandos Python**.

#### <span class="translation-source-anchor" id="right-panel"></span>Painel direito

No painel direito, você pode ver informações interessantes, como o **histórico de navegação** (para saber como chegou à situação atual), o **grafo de chamadas**, onde é possível ver todas as **funções que chamam esta função** e todas as funções que **esta função chama**, além de informações sobre **variáveis locais** .

### dtrace

Ele permite que os usuários acessem aplicativos em um **nível muito baixo** e oferece uma maneira de **rastrear** **programas** e até mesmo alterar seu fluxo de execução. O DTrace usa **sondas** que são **distribuídas por todo o kernel** e ficam em locais como o início e o fim das chamadas de sistema.

O DTrace usa a função **`dtrace_probe_create`** para criar uma sonda para cada chamada de sistema. Essas sondas podem ser acionadas nos **pontos de entrada e saída de cada chamada de sistema**. A interação com o DTrace ocorre por meio de /dev/dtrace, que está disponível apenas para o usuário root.<sup>[[1]](#references)</sup>

> [!TIP]
> Para ativar o DTrace sem desativar totalmente a proteção SIP, você pode executar no modo de recuperação: `csrutil enable --without dtrace`
>
> Você também pode usar **`dtrace`** ou **`dtruss`** em binários que **você compilou**.

As sondas disponíveis do DTrace podem ser obtidas com:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

O nome da sonda consiste em quatro partes: provedor, módulo, função e nome (`fbt:mach_kernel:ptrace:entry`). Se você não especificar alguma parte do nome, o DTrace tratará essa parte como um curinga.

Para configurar o DTrace a fim de ativar sondas e especificar quais ações executar quando elas forem acionadas, precisamos usar a linguagem D.

Uma explicação mais detalhada e outros exemplos podem ser encontrados em [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Exemplos

Execute `man -k dtrace` para listar os **scripts do DTrace disponíveis**. Exemplo: `sudo dtruss -n binary`

- Em linha

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- script

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

É um recurso de rastreamento do kernel. Os códigos documentados podem ser encontrados em **`/usr/share/misc/trace.codes`**.

Ferramentas como `latency`, `sc_usage`, `fs_usage` e `trace` o utilizam internamente.

Para interagir com o `kdebug`, usa-se `sysctl` no namespace `kern.kdebug`; os MIBs a serem usados podem ser encontrados em `sys/sysctl.h`, com as funções implementadas em `bsd/kern/kdebug.c`.

Para interagir com o kdebug usando um cliente personalizado, geralmente estes são os passos:

- Remova as configurações existentes com KERN_KDSETREMOVE
- Configure o rastreamento com KERN_KDSETBUF e KERN_KDSETUP
- Use KERN_KDGETBUF para obter o número de entradas do buffer
- Remova o próprio cliente do rastreamento com KERN_KDPINDEX
- Ative o rastreamento com KERN_KDENABLE
- Leia o buffer chamando KERN_KDREADTR
- Para associar cada thread ao seu processo, chame KERN_KDTHRMAP.

Para obter essas informações, é possível usar a ferramenta da Apple **`trace`** ou a ferramenta personalizada [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Observe que o Kdebug só está disponível para um cliente por vez.** Portanto, apenas uma ferramenta baseada em k-debug pode ser executada por vez.

### ktrace

As APIs `ktrace_*` vêm de `libktrace.dylib`, que encapsula as APIs do `Kdebug`. Assim, um cliente pode simplesmente chamar `ktrace_session_create` e `ktrace_events_[single/class]` para definir callbacks para códigos específicos e, em seguida, iniciá-los com `ktrace_start`.

Você pode usar esta ferramenta mesmo com o **SIP ativado**.

Você pode usar o utilitário `ktrace` como cliente:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Ou `tailspin`.

### kperf

É usado para fazer criação de perfil no nível do kernel e é desenvolvido com base em chamadas de retorno do `Kdebug`.

Basicamente, a variável global `kernel_debug_active` é verificada e, se estiver definida, chama `kperf_kdebug_handler` com o código `Kdebug` e o endereço do quadro do kernel que fez a chamada. Se o código `Kdebug` corresponder a um dos selecionados, ele obtém as "ações" configuradas como um bitmap (consulte `osfmk/kperf/action.h` para ver as opções).

O Kperf também tem uma tabela MIB de sysctl: (como root) `sysctl kperf`. Esses códigos podem ser encontrados em `osfmk/kperf/kperfbsd.c`.

Além disso, um subconjunto das funcionalidades do Kperf está em `kpc`, que fornece informações sobre os contadores de desempenho da máquina.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) é uma ferramenta muito útil para verificar as ações relacionadas a processos que um processo está executando (por exemplo, monitorar quais processos novos um processo está criando).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) é uma ferramenta que imprime as relações entre processos.\
Você precisa monitorar seu Mac com um comando como **`sudo eslogger fork exec rename create > cap.json`** (o terminal que o executa precisa ter FDA). Em seguida, você pode carregar o JSON nesta ferramenta para visualizar todas as relações:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) monitora eventos de arquivos, como criação, modificação e exclusão.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) é uma ferramenta com interface gráfica cujo visual e funcionamento podem ser familiares aos usuários do Windows por causa do _Procmon_, da Microsoft Sysinternals. Essa ferramenta permite iniciar e interromper a gravação de vários tipos de eventos, filtrá-los por categorias como arquivos, processos, rede etc. e salvar os eventos gravados em formato JSON.

### Apple Instruments

O [**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) faz parte das ferramentas para desenvolvedores do Xcode e é usado para monitorar o desempenho de aplicativos, identificar vazamentos de memória e rastrear atividades do sistema de arquivos.

![Crescendo - Apple Instruments: o Apple Instruments faz parte das ferramentas para desenvolvedores do Xcode e é usado para monitorar o desempenho de aplicativos, identificar vazamentos de memória e rastrear atividades do sistema de arquivos](<../../../images/image (1138).png>)

### fs_usage

Permite acompanhar ações executadas por processos:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

O [**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) é útil para ver as **bibliotecas** usadas por um binário, os **arquivos** que ele usa e as conexões de **rede** .\
Ele também verifica os processos do binário no **virustotal** e exibe informações sobre o binário.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

Neste [**artigo do blog**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html), você encontra um exemplo de como **depurar um daemon em execução** que usava **`PT_DENY_ATTACH`** para impedir a depuração mesmo com o SIP desativado.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` é uma solicitação `ptrace(2)` específica do Darwin, com valor **31** (`0x1f`); os demais argumentos são ignorados. Um processo pode invocá-la diretamente, sem criar um processo filho, para impedir que seu processo pai o rastreie posteriormente.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Estado do XNU e ordem das chamadas

O resultado depende de qual solicitação `ptrace` chega primeiro ao XNU:<sup>[[11]](#references)[[12]](#references)</sup>

- **O LLDB se conecta primeiro:** `debugserver` usa `PT_ATTACHEXC`; o XNU o converte em `PT_ATTACH`, realiza a autorização `KAUTH_PROCESS_CANTRACE` e define `P_LTRACED` no processo de destino. Uma chamada subsequente a `PT_DENY_ATTACH` encontra essa flag e encerra o processo de destino com `W_EXITCODE(ENOTSUP, 0)`, normalmente exibido pelo LLDB como status **45** (`0x2d`).
- **O processo de destino nega primeiro:** o XNU define `P_LNOATTACH`. Uma tentativa posterior de conexão é rejeitada pela autorização de rastreamento de processos; o caminho de erro da conexão detecta `P_LNOATTACH` e envia `SIGSEGV` ao processo que está tentando se conectar. No LLDB, isso pode aparecer como uma perda de conexão com o `debugserver`.

Para distinguir esses caminhos, ative o registro de logs do `debugserver` antes de iniciar o processo ou se conectar a ele e examine as solicitações `ptrace`:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Identificação estática e desvio em ARM64

Em um Mach-O ARM64 não ofuscado, localize o stub importado de `_ptrace` e examine os pontos de chamada. O primeiro argumento inteiro é passado em `w0`; portanto, esta sequência revela diretamente a solicitação antidepuração. A ausência da importação não é conclusiva, pois o código pode resolver `ptrace` dinamicamente. Uma importação de `_sysctl` também pode indicar verificações antidepuração, embora ela também possa ser resolvida dinamicamente.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

No exemplo demonstrado, alterar o valor imediato de `0x1f` para `0x0` muda a solicitação para `PT_TRACE_ME` e permite que o programa continue em execução no LLDB. Esta é uma **forma de contorno específica do exemplo**, não um no-op genérico: inspecione as verificações do valor de retorno e o fluxo de controle do chamador antes de decidir se deve alterar a solicitação, ignorar a chamada ou forçar um retorno bem-sucedido.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** é a **ferramenta de fato** para **depuração** de binários no **macOS** .

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Você pode definir o estilo intel ao usar o lldb criando um arquivo chamado **`.lldbinit`** na sua pasta pessoal com a seguinte linha:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> No lldb, descarregue um processo com `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Comando</strong> (lldb)</td><td><strong>Descrição</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Inicia a execução, que continuará até que um ponto de interrupção seja atingido ou o processo termine.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Inicia a execução e para no ponto de entrada.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Continua a execução do processo depurado.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Executa a próxima instrução. Este comando ignora chamadas de função.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Executa a próxima instrução. Ao contrário do comando <code>nexti</code>, este comando entra nas chamadas de função.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Executa as instruções restantes na função atual (quadro), retorna e para.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Pausa a execução. Se o processo tiver sido iniciado (<code>r</code>) ou continuado (<code>c</code>), ele será interrompido onde estiver sendo executado.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Qualquer função chamada main</p>
<p><code>b &lt;binname&gt;`main</code> # Função principal do binário</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Função principal do binário indicado binário</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Qualquer método de NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Interrompe em todas as funções dessa biblioteca</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Lista de pontos de interrupção</p>
<p><code>br e/dis &lt;num&gt;</code> # Ativa/desativa ponto de interrupção</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Obter ajuda para o comando de ponto de interrupção</p>
<p><code>help memory write</code> # Obter ajuda para escrever na memória</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Exibe a memória como uma cadeia terminada em nulo.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Exibe a memória como uma instrução de assembly.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Exibe a memória como um byte.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Isso imprime o objeto referenciado pelo parâmetro.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>A maioria das APIs ou métodos Objective-C da Apple retorna objetos e, portanto, deve ser exibida com o comando “print object” (<code>po</code>) Se <code>po</code> não produzir uma saída significativa, use <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Grava AAAA nesse endereço<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Grava AAAA no endereço
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Desmonta a função atual</p>
<p><code>dis -n &lt;funcname&gt;</code> # Desmonta uma função</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Desmonta uma função<br>
<code>dis -c 6</code> # Desmonta seis linhas<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Desmonta de um endereço até o outro<br>
<code>dis -p -c 4</code> # Começa a desmontar no endereço atual</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Inspeciona uma matriz de três componentes no registrador <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Imprime um mapa da memória do processo atual.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Obtém o endereço de cada símbolo de CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Ao chamar a função **`objc_sendMsg`** , o registrador **rsi** contém o **nome do método** como uma cadeia de caracteres terminada em nulo (“C”). Para imprimir o nome usando o lldb:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Análise antidinâmica

#### <span class="translation-source-anchor" id="vm-detection"></span>Detecção de VM

- O comando **`sysctl hw.model`** normalmente retorna um identificador de modelo de Mac em hardware físico e pode retornar um valor diferente em uma VM.<sup>[[3]](#references)</sup>
- Alterando os valores de **`hw.logicalcpu`** e **`hw.physicalcpu`** , alguns malwares tentam detectar se estão em uma VM.<sup>[[4]](#references)</sup>
- Um carregador também pode consultar `kern.hv_vmm_present` e `machdep.cpu.brand_string` por meio de `sysctl` para verificar se está em uma VM antes de descompactar o próximo estágio. Essas verificações complementam, mas não substituem, a verificação de conexão de depurador descrita abaixo.<sup>[[20]](#references)</sup>
- Alguns malwares também podem **detectar** se a máquina é baseada em **VMware** usando o endereço MAC (00:50:56).
- Também é possível descobrir **se um processo está sendo depurado** com um código simples como:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Também é possível invocar a chamada de sistema `ptrace` com a flag `PT_DENY_ATTACH`. Isso impede que um depurador se conecte e rastreie o processo. Consulte a [seção PT_DENY_ATTACH](#page-title) para saber sobre o comportamento do XNU, que depende da ordem, os registros do `debugserver` e o fluxo de trabalho de aplicação de patches ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Também é possível invocar a chamada de sistema **`ptrace`** com a flag **`PT_DENY_ATTACH`** . Consulte a [seção PT_DENY_ATTACH](#page-title) para saber sobre o comportamento do XNU, que depende da ordem, os registros do `debugserver` e o fluxo de trabalho de aplicação de patches ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Você pode verificar se a função **`sysctl`** ou **`ptrace`** está sendo **importada** (mas o malware pode importá-la dinamicamente).
  - Como observado nesta análise, “[Derrotando técnicas antidepuração: variantes de ptrace no macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_A mensagem Process # exited with **status = 45 (0x0000002d)** geralmente é um sinal revelador de que o alvo da depuração está usando **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Transferência de processo por `fork()`

Um processo pode escapar de um depurador que permanece conectado ao PID original chamando `fork()` perto da inicialização, encerrando o processo pai (`fork()` retorna um PID positivo do filho) e continuando a lógica protegida apenas no processo filho (`fork()` retorna `0`). Resolver `fork` com `dlsym(RTLD_DEFAULT, "fork")` também remove o ponto de chamada direta de `_fork`, mas isso é apenas um obstáculo à análise: a cadeia de caracteres do nome do símbolo e o fluxo de dados da resolução dinâmica continuam visíveis no binário Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

No arm64, detete esse padrão seguindo o fluxo de dados em vez de endereços fixos: os dois primeiros argumentos de `dlsym` são passados em `x0` e `x1`, `RTLD_DEFAULT` pode aparecer como `-2` (por exemplo, `movn x0, #1`), e um par `adrp`/`add` geralmente constrói o endereço da string `"fork"`. Após o `bl` para o stub de `dlsym`, rastreie o ponteiro retornado em `x0` através da verificação de nulo e do armazenamento até um `blr` indireto posterior. Em seguida, acompanhe o resultado de `fork()` em `w0`: zero seleciona a continuação do processo filho, enquanto valores positivos e `-1` selecionam o caminho do processo pai/erro.<sup>[[13]](#references)[[14]](#references)</sup>

Uma forma de contornar isso estaticamente é suprimir a chamada indireta e forçar a verificação de resultado existente a seguir o caminho do processo filho. Por exemplo, se o compilador gerou a sequência mostrada abaixo, aplique patch em `blr` e no armazenamento do resultado para usar `nop`, forneça um resultado zero sintético e mantenha a lógica de comparação/desvio. O aplicativo então continua sob o PID original, sem criar um processo filho; os registradores de instrução e os destinos dos desvios devem ser adaptados à compilação analisada.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Despejos de memória

Os despejos de memória são criados se:

- o sysctl `kern.coredump` estiver definido como 1 (padrão)
- o processo não for suid/sgid ou `kern.sugid_coredump` estiver definido como 1 (o padrão é 0)
- o limite `AS_CORE` permitir a operação. É possível impedir a criação de despejos de memória com `ulimit -c 0` e reativá-la com `ulimit -c unlimited`.

Nesses casos, os despejos de memória são gerados de acordo com o sysctl `kern.corefile` e geralmente armazenados em `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Testes fuzz

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

O ReportCrash **analisa processos que falham e salva um relatório de falha em disco**. Um relatório de falha contém informações que podem **ajudar um desenvolvedor a diagnosticar** a causa de uma falha.\
Para aplicativos e outros processos **em execução no contexto launchd por usuário**, o ReportCrash é executado como LaunchAgent e salva os relatórios de falha em `~/Library/Logs/DiagnosticReports/` do usuário.\
Para daemons, outros processos **em execução no contexto launchd do sistema** e outros processos privilegiados, o ReportCrash é executado como LaunchDaemon e salva os relatórios de falha em `/Library/Logs/DiagnosticReports` do sistema.

Se você estiver preocupado com o envio dos relatórios de falha **à Apple** , poderá desativá-los. Caso contrário, os relatórios de falha podem ser úteis para **descobrir como um servidor falhou**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Suspensão

Durante o fuzzing no macOS, impeça o Mac de entrar em suspensão:

- systemsetup -setsleep Nunca
- pmset, Preferências do Sistema
- [ManterVocêAcordado](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Desconexão SSH

Se estiver fazendo fuzzing por meio de uma conexão SSH, é importante garantir que a sessão não seja encerrada. Portanto, altere o arquivo sshd_config com:

- TCPKeepAlive Sim
- IntervaloDeVidaDoCliente 0
- ContagemMáximaDeVidaDoCliente 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Manipuladores internos

**Consulte a página a seguir** para descobrir como identificar qual aplicativo é responsável por **manipular o esquema ou protocolo especificado:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Enumeração de processos de rede

Isso é útil para encontrar processos que gerenciam dados de rede:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Ou use `netstat` ou `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzzing stateful de IPC do Mach

Os serviços Mach expostos por daemons privilegiados são alvos úteis para fuzzing quando um cliente sem privilégios ou em sandbox consegue obter um direito de envio. Comece pela entrada `MachServices` do daemon no launchd e use o [fluxo de trabalho de análise do MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) para mapear IDs de mensagens para manipuladores. Antes de modificar bytes, coloque um breakpoint na rotina do servidor MIG enquanto um cliente normal usa o serviço e salve mensagens de solicitação válidas como entradas de seed. Preserve os campos obrigatórios do cabeçalho, os tamanhos das mensagens e o layout dos descritores para que as mutações cheguem ao manipulador, em vez de falharem imediatamente no despacho.<sup>[[17]](#references)</sup>

Muitos manipuladores dependem de chamadas anteriores. Faça com que o harness inicialize o estado do serviço e, em seguida, consuma cada entrada de fuzzing como uma sequência de **operações e argumentos**: envie solicitações de configuração (como abrir ou criar), mantenha os identificadores retornados e use-os em solicitações posteriores. Isso permite que o feedback de cobertura explore transições de estado, em vez de atingir repetidamente uma verificação de objeto não inicializado.<sup>[[17]](#references)</sup>

Para um alvo de código fechado, um harness em processo que chama a rotina de despacho do MIG pode ser instrumentado com Jackalope/TinyInst. O [harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) é uma implementação concreta, não um harness pronto para uso com outros serviços.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Valide cada falha pelo caminho real de IPC.** Um harness de despacho direto ignora a validação de mensagens Mach pelo kernel e pode gerar falsos positivos, especialmente quando fornece descritores de memória fora de linha (OOL) ou de portas inválidos. Alocar memória de apoio OOL válida no harness e, em seguida, reproduzir o caso de teste reduzido por meio de `mach_msg`, a partir de um cliente com o acesso original ao serviço, e verificar se o daemon ainda falha.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Ferramentas de fuzzing

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Funciona com ferramentas de linha de comando

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Funciona «**simplesmente**» com muitas ferramentas GUI do macOS. Algumas aplicações têm requisitos adicionais, como nomes de ficheiro exclusivos, uma extensão específica ou a leitura de ficheiros a partir do contentor sandbox (`~/Library/Containers/com.apple.Safari/Data`).

Alguns exemplos:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Mais informações sobre fuzzing no macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Resposta a incidentes no OS X: scripting e análise](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Verão do Fuzz: macOS - Vila AppSec da DEF CON 29](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [A arte do malware para Mac, Volume I: análise](https://taomm.org/)
- [4] [No Starch Press - A arte do malware para Mac: guia para analisar software malicioso](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - informações armazenadas nesta secção desta publicação do blogue](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - depurar binários da Apple que usam Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Como contornar técnicas antidepuração: variantes de ptrace no macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Fóruns de programadores da Apple - registos estruturados do Xcode e `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Mostrar dados privados no registo unificado do macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Definições de pedidos de `ptrace.h` do Apple XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Implementação de `ptrace` do Apple XNU em `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - internos de ptrace: como impede a ligação de depuradores](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - exemplos de fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - técnica antidepuração que usa dlsym e fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - direito de utilização de ferramentas de depuração](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Fóruns de programadores da Apple - depurar uma aplicação de terceiros reforçada](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Quebrar a barreira do som, Parte I: fuzzing do CoreAudio com mensagens Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Fuzzer Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Uma nova versão do ladrão de macOS MacSync tem como alvo entusiastas de criptomoedas e desenvolvedores](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
