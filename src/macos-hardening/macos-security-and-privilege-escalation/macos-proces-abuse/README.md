# <span class="translation-source-anchor" id="macos-process-abuse"></span>Abuso de processos no macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Informações básicas sobre processos

Um processo é uma instância de um executável em execução; no entanto, os processos não executam código, quem faz isso são as threads. Portanto, **os processos são apenas contêineres para threads em execução** , que fornecem memória, descritores, portas, permissões...

Tradicionalmente, os processos eram iniciados dentro de outros processos (exceto o PID 1) por meio de uma chamada a **`fork`** , que criava uma cópia exata do processo atual; em seguida, o **processo filho** geralmente chamava **`execve`** para carregar o novo executável e executá-lo. Depois, foi introduzido **`vfork`** para tornar esse processo mais rápido, sem cópia de memória.\
Em seguida, foi introduzido **`posix_spawn`** , combinando **`vfork`** e **`execve`** em uma única chamada e aceitando sinalizadores:

- `POSIX_SPAWN_RESETIDS`: redefinir os IDs efetivos para os IDs reais
- `POSIX_SPAWN_SETPGROUP`: definir a associação ao grupo de processos
- `POSUX_SPAWN_SETSIGDEF`: definir o comportamento padrão dos sinais
- `POSIX_SPAWN_SETSIGMASK`: definir a máscara de sinais
- `POSIX_SPAWN_SETEXEC`: executar no mesmo processo (como `execve`, com mais opções)
- `POSIX_SPAWN_START_SUSPENDED`: iniciar suspenso
- `_POSIX_SPAWN_DISABLE_ASLR`: iniciar sem ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` usar o alocador Nano da libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` permitir `rwx` em segmentos de dados
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: fechar, por padrão, todas as descrições de arquivos em exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` aleatorizar os bits altos do deslocamento do ASLR

Além disso, `posix_spawn` aceita configurações de **`posix_spawnattr`** que controlam aspectos do processo criado e entradas de **`posix_spawn_file_actions`** que modificam descritores de arquivo.

Quando um processo termina, envia o **código de retorno ao processo pai** (se o pai tiver terminado, o novo pai será o PID 1) com o sinal `SIGCHLD`. O pai precisa obter esse valor chamando `wait4()` ou `waitid()`; até que isso aconteça, o filho permanece em estado zumbi, no qual ainda aparece na lista, mas não consome recursos.

### <span class="translation-source-anchor" id="pids"></span>IDs de processo

PIDs, ou identificadores de processo, identificam um processo único. No XNU, os **PIDs** têm **64 bits** , aumentam monotonamente e **nunca dão a volta** (para evitar abusos).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Grupos de processos, sessões e coalizões

**Os processos** podem ser inseridos em **grupos** para facilitar o gerenciamento. Por exemplo, os comandos em um script de shell estarão no mesmo grupo de processos, então é possível **enviar sinais a todos eles juntos** usando, por exemplo, kill.\
Também é possível **agrupar processos em sessões**. Quando um processo inicia uma sessão (`setsid(2)`), os processos filhos são colocados nessa sessão, a menos que iniciem sua própria sessão.

Coalition é outra forma de agrupar processos no Darwin. Um processo que ingressa em uma coalition pode acessar recursos do pool, compartilhar um ledger ou ficar sujeito ao Jetsam. As coalitions têm diferentes funções: líder, serviço XPC e extensão.

### <span class="translation-source-anchor" id="credentials--personae"></span>Credenciais e personas

Cada processo contém **credenciais** que **identificam seus privilégios** no sistema. Cada processo terá um `uid` primário e um `gid` primário (embora possa pertencer a vários grupos).\
Também é possível alterar o ID de usuário e de grupo se o binário tiver o bit `setuid/setgid`.\
Há várias funções para **definir novos uids/gids**.

A chamada de sistema **`persona`** fornece um conjunto **alternativo** de **credenciais**. A adoção de uma persona assume de uma só vez seu uid, gid e as associações a grupos **ao mesmo tempo**. No [**código-fonte**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h), é possível encontrar a estrutura:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Informações básicas sobre threads

1. **Threads POSIX (pthreads):** o macOS oferece suporte a threads POSIX (`pthreads`), que fazem parte de uma API padrão de criação de threads para C/C++. A implementação de pthreads no macOS está em `/usr/lib/system/libsystem_pthread.dylib` e provém do projeto `libpthread`, disponível publicamente. Essa biblioteca fornece as funções necessárias para criar e gerenciar threads.
2. **Criação de threads:** a função `pthread_create()` é usada para criar novas threads. Internamente, essa função chama `bsdthread_create()`, uma chamada de sistema de nível mais baixo, específica do kernel XNU (no qual o kernel do macOS se baseia). Essa chamada de sistema recebe várias flags derivadas de `pthread_attr` (atributos), que especificam o comportamento da thread, incluindo políticas de escalonamento e tamanho da pilha.
   - **Tamanho padrão da pilha:** o tamanho padrão da pilha para novas threads é 512 KB, suficiente para operações típicas, mas pode ser ajustado por meio dos atributos da thread quando for necessário mais ou menos espaço.
3. **Inicialização de threads:** a função `__pthread_init()` é crucial durante a configuração da thread e usa o argumento `env[]` para analisar variáveis de ambiente que podem incluir informações sobre a localização e o tamanho da pilha.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Término de threads no macOS

1. **Saída de threads:** normalmente, as threads são encerradas chamando `pthread_exit()`. Essa função permite que uma thread termine corretamente, realize a limpeza necessária e envie um valor de retorno a qualquer thread que aguarde por ela.
2. **Limpeza de threads:** ao chamar `pthread_exit()`, a função `pthread_terminate()` é invocada para remover todas as estruturas associadas à thread. Ela desaloca as portas de thread do Mach (Mach é o subsistema de comunicação do kernel XNU) e chama `bsdthread_terminate`, uma chamada de sistema que remove as estruturas de nível de kernel associadas à thread.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Mecanismos de sincronização

Para gerenciar o acesso a recursos compartilhados e evitar condições de corrida, o macOS oferece várias primitivas de sincronização. Elas são essenciais em ambientes multithread para garantir a integridade dos dados e a estabilidade do sistema:

1. **Mutexes:**
   - **Mutex regular (assinatura: 0x4D555458):** Mutex padrão com uma ocupação de memória de 60 bytes (56 bytes para o mutex e 4 bytes para a assinatura).
   - **Mutex rápido (assinatura: 0x4d55545A):** Semelhante a um mutex regular, mas otimizado para operações mais rápidas, também com 60 bytes.
2. **Variáveis de condição:**
   - Usadas para aguardar a ocorrência de determinadas condições, com tamanho de 44 bytes (40 bytes mais uma assinatura de 4 bytes).
   - **Atributos de variáveis de condição (assinatura: 0x434e4441):** Atributos de configuração para variáveis de condição, com 12 bytes.
3. **Variável once (assinatura: 0x4f4e4345):**
   - Garante que um trecho de código de inicialização seja executado apenas uma vez. Seu tamanho é de 12 bytes.
4. **Travas de leitura e gravação:**
   - Permitem vários leitores ou um único gravador por vez, facilitando o acesso eficiente aos dados compartilhados.
   - **Trava de leitura e gravação (assinatura: 0x52574c4b):** Com tamanho de 196 bytes.
   - **Atributos de trava de leitura e gravação (assinatura: 0x52574c41):** Atributos para travas de leitura e gravação, com 20 bytes.

> [!TIP]
> Os últimos 4 bytes desses objetos são usados para detectar estouros.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Variáveis locais de thread (TLV)

**Variáveis locais de thread (TLV)** , no contexto de arquivos Mach-O (o formato dos executáveis no macOS), são usadas para declarar variáveis específicas de **cada thread** em um aplicativo multithread. Isso garante que cada thread tenha sua própria instância separada de uma variável, oferecendo uma forma de evitar conflitos e manter a integridade dos dados sem precisar de mecanismos explícitos de sincronização, como mutexes.

Em C e linguagens relacionadas, você pode declarar uma variável local de thread usando a palavra-chave **`__thread`** . Veja como funciona no exemplo:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Este trecho define `tlv_var` como uma variável local de thread. Cada thread que executar este código terá sua própria `tlv_var`, e as alterações feitas por uma thread em `tlv_var` não afetarão `tlv_var` em outra thread.

No binário Mach-O, os dados relacionados às variáveis locais de thread são organizados em seções específicas:

- **`__DATA.__thread_vars`**: Esta seção contém metadados sobre as variáveis locais de thread, como seus tipos e o status de inicialização.
- **`__DATA.__thread_bss`**: Esta seção é usada para variáveis locais de thread que não são inicializadas explicitamente. É uma parte da memória reservada para dados inicializados com zero.

O Mach-O também oferece uma API específica chamada **`tlv_atexit`** para gerenciar variáveis locais de thread quando uma thread é encerrada. Essa API permite **registrar destrutores** — funções especiais que limpam os dados locais da thread quando ela termina.

### <span class="translation-source-anchor" id="threading-priorities"></span>Prioridades de threads

Para entender as prioridades de threads, é preciso observar como o sistema operacional decide quais threads executar e quando. Essa decisão é influenciada pelo nível de prioridade atribuído a cada thread. Nos sistemas macOS e semelhantes ao Unix, isso é feito usando conceitos como `nice`, `renice` e classes de Qualidade de Serviço (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice e Renice

1. **Ótimo:**
   - O valor `nice` de um processo é um número que afeta sua prioridade. Todo processo tem um valor nice entre -20 (prioridade máxima) e 19 (prioridade mínima). Normalmente, o valor nice padrão de um processo recém-criado é 0.
   - Um valor nice menor (mais próximo de -20) torna o processo mais «egoísta», concedendo-lhe mais tempo de CPU em comparação com outros processos que têm valores nice mais altos.
2. **Alterar a prioridade:**
   - `renice` é um comando usado para alterar o valor nice de um processo já em execução. Ele pode ser usado para ajustar dinamicamente a prioridade dos processos, aumentando ou diminuindo a alocação de tempo de CPU com base nos novos valores nice.
   - Por exemplo, se um processo precisar temporariamente de mais recursos de CPU, você pode reduzir seu valor nice usando `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Classes de Qualidade de Serviço (QoS)

As classes QoS são uma abordagem mais moderna para gerenciar prioridades de threads, especialmente em sistemas como o macOS, que oferecem suporte ao **Grand Central Dispatch (GCD)**. As classes QoS permitem que os desenvolvedores **categorize** m o trabalho em diferentes níveis, de acordo com sua importância ou urgência. O macOS gerencia automaticamente a priorização das threads com base nessas classes QoS:

1. **Interação com o usuário:**
   - Esta classe é destinada a tarefas que estão interagindo com o usuário ou que precisam de resultados imediatos para proporcionar uma boa experiência. Essas tarefas recebem a prioridade mais alta para manter a interface responsiva (por exemplo, animações ou tratamento de eventos).
2. **Iniciada pelo usuário:**
   - Tarefas iniciadas pelo usuário para as quais ele espera resultados imediatos, como abrir um documento ou clicar em um botão que exige cálculos. Elas têm alta prioridade, mas ficam abaixo das tarefas de interação com o usuário.
3. **Utilitária:**
   - Essas tarefas são de longa duração e normalmente exibem um indicador de progresso (por exemplo, baixar arquivos ou importar dados). Têm prioridade inferior à das tarefas iniciadas pelo usuário e não precisam ser concluídas imediatamente.
4. **Em segundo plano:**
   - Esta classe é destinada a tarefas executadas em segundo plano e que não são visíveis para o usuário. Podem ser tarefas como indexação, sincronização ou backups. Elas têm a prioridade mais baixa e impacto mínimo no desempenho do sistema.

Com as classes QoS, os desenvolvedores não precisam gerenciar números de prioridade exatos; podem se concentrar na natureza da tarefa, e o sistema otimiza os recursos de CPU de acordo.

Além disso, existem diferentes **políticas de agendamento de threads** que permitem especificar um conjunto de parâmetros de agendamento que o escalonador levará em consideração. Isso pode ser feito usando `thread_policy_[set/get]`. Isso pode ser útil em ataques de condição de corrida.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Abuso de processos no macOS

O macOS oferece vários mecanismos para que os **processos interajam, se comuniquem e compartilhem dados**. Embora esses mecanismos sejam essenciais para o funcionamento normal do sistema, atacantes podem abusar deles para injeção, execução de código ou acesso a dados.

### <span class="translation-source-anchor" id="library-injection"></span>Injeção de bibliotecas

A injeção de bibliotecas é uma técnica na qual um atacante **força um processo a carregar uma biblioteca maliciosa**. Depois de injetada, a biblioteca é executada no contexto do processo-alvo, concedendo ao atacante as mesmas permissões e o mesmo acesso que o processo.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Carregamento reflexivo de Mach-O

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Interceptação de funções

A interceptação de funções envolve **interceptar chamadas de funções** ou mensagens no código de um software. Ao interceptar funções, um atacante pode **modificar o comportamento** de um processo, observar dados confidenciais ou até mesmo assumir o controle do fluxo de execução.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Falsificação da pilha de chamadas ARM64/ARM64e

Esta página aborda metadados de unwind do ARM64, restrições de PAC do arm64e e cadeias de chamadas sintéticas.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Comunicação entre processos

Comunicação entre processos (IPC) refere-se aos diferentes métodos pelos quais processos separados **compartilham e trocam dados**. Embora a IPC seja fundamental para muitos aplicativos legítimos, ela também pode ser usada indevidamente para subverter o isolamento de processos, vazar informações confidenciais ou realizar ações não autorizadas.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Injeção em aplicativos Electron

Aplicativos Electron executados com variáveis de ambiente específicas podem estar vulneráveis à injeção de processos:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Injeção no Chromium

É possível usar os sinalizadores `--load-extension` e `--use-fake-ui-for-media-stream` para realizar um **ataque de intermediário no navegador** , permitindo roubar teclas digitadas, tráfego e cookies, além de injetar scripts em páginas...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>NIB malicioso

Os arquivos NIB **definem elementos da interface do usuário (UI)** e suas interações em um aplicativo. No entanto, eles podem **executar comandos arbitrários** , e o **Gatekeeper não impede** que um aplicativo já executado volte a ser executado se um **arquivo NIB for modificado**. Portanto, eles podem ser usados para fazer programas arbitrários executarem comandos arbitrários:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Injeção em aplicativos Java

É possível injetar opções da JVM por meio de **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** ou **`JDK_JAVA_OPTIONS`** e carregar um agente Java ou nativo antes de o aplicativo iniciar.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Injeção em Node.js

**`NODE_OPTIONS`** pré-carrega JavaScript do atacante por meio de `--require` (arquivo) ou `--import data:text/javascript,…` (sem arquivo, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** carrega um módulo em um REPL interativo, e **`ELECTRON_RUN_AS_NODE`** reativa tudo isso em binários do Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Injeção em aplicativos .NET

É possível injetar código em aplicativos .NET por meio de **`DOTNET_STARTUP_HOOKS`** antes de `Main` ou abusando da funcionalidade de depuração do .NET quando os pré-requisitos estão presentes.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Injeção de shell

O Bash não interativo lê **`BASH_ENV`**; shells POSIX interativos leem **`ENV`**; o zsh lê **`$ZDOTDIR/.zshenv`**; e o fish lê configurações em **`XDG_CONFIG_HOME`** ou **`XDG_DATA_DIRS`**. Cada um pode executar um arquivo de inicialização controlado antes do comando pretendido. O Bash também executa uma substituição de comando colocada em **`PS4`** sempre que o xtrace está ativado (por exemplo, **`SHELLOPTS=xtrace`** herdado):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Se um serviço privilegiado inserir um caminho de evento do sistema de arquivos em um comando do shell, consulte [caminhos do sistema de arquivos passados para um shell raiz](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Isso é diferente da injeção em arquivos de inicialização do shell.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Injeção de comandos pela entrada padrão do shell

Iniciar `/bin/zsh -s` faz com que o shell leia um programa da entrada padrão. Portanto, um downloader que copie um documento estruturado não confiável para a entrada padrão do processo filho sem analisá-lo primeiro transforma o documento inteiro em código-fonte do shell. Um carregador observado transmitiu um arquivo iCalendar público por um pipe anônimo, linha por linha. Os metadados do calendário falharam como comandos, mas o zsh continuou até encontrar linhas executáveis colocadas depois de `DESCRIPTION:`. Essas linhas baixaram e iniciaram o próximo pacote de aplicativos. O tipo de conteúdo esperado e a hospedagem confiável do arquivo transportador não o tornaram seguro; o limite perigoso era passar seus bytes para um interpretador.<sup>[[5]](#references)</sup>

Etapas relacionadas são abordadas em [sobreposições Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper e quarentena](../macos-security-protections/macos-gatekeeper.md) e [locais de inicialização automática do macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Injeção de PHP

**`PHPRC`** ou **`PHP_INI_SCAN_DIR`** podem carregar uma configuração PHP controlada cujo **`auto_prepend_file`** é executado antes do script de destino.

[Configuração do PHP e injeção de inicialização por `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Injeção de Lua

O interpretador Lua independente executa código ou um `@file` de **`LUA_INIT`** (ou sua variante específica da versão) antes de processar o script de destino.

[Injeção de inicialização do Lua por `LUA_INIT` (arquivo e código embutido)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Injeção de R

**`R_PROFILE_USER`** e **`R_PROFILE`** redirecionam para perfis de inicialização que contêm código R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** e um caminho de biblioteca do R podem, em vez disso, carregar automaticamente um pacote instalado.

[Perfis de inicialização do R e carregamento de pacotes](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Injeção de Julia

**`JULIA_DEPOT_PATH`** redireciona o depot cujo `config/startup.jl` é executado automaticamente.

[Injeção via `JULIA_DEPOT_PATH` e `startup.jl` do Julia](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Injeção em Erlang e Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** ou **`ERL_ZFLAGS`** podem injetar uma expressão **`-eval`** na VM do Erlang sem exigir um arquivo de payload ; workloads do Elixir comumente iniciam a mesma VM.

[Injeção de flags na VM Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Injeção em GNU Octave

**`OCTAVE_SITE_INITFILE`** e **`OCTAVE_VERSION_INITFILE`** redirecionam os scripts de inicialização do Octave.

[Injeção de arquivo de inicialização do GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Injeção em PowerShell

`pwsh` é um aplicativo .NET multiplataforma; portanto, várias variáveis de ambiente permitem a execução antes do comando: **`XDG_CONFIG_HOME`** redireciona os scripts de perfil executados na inicialização, **`PSModulePath`** sequestra o carregamento automático de módulos (um arquivo `.psm1` plantado é executado no momento da importação e pode se passar por cmdlets integrados), e as variáveis .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** e **`DOTNET_STARTUP_HOOKS`** carregam código do invasor no processo antes de `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Injeção em Perl

Confira diferentes opções para fazer um script Perl executar código arbitrário em:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Injeção em Ruby

Também é possível abusar das variáveis de ambiente do Ruby (**`RUBYOPT`**, **`RUBYLIB`**) para fazer scripts arbitrários executarem código arbitrário:


[Opções do carregador do Ruby `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Injeção em Python

A cadeia da biblioteca padrão **`PYTHONWARNINGS`** e **`BROWSER`** pode executar um comando durante a análise dos filtros de aviso. Uma alternativa baseada em arquivo coloca `sitecustomize.py` em **`PYTHONPATH`** para que a inicialização normal de `site` o importe antes do script de destino. **`PYTHONBREAKPOINT`** executa uma função/módulo escolhido quando o código chega a `breakpoint()`.

No CPython 3.13+, **`PYTHONINSPECT`** também pode executar um arquivo **`PYTHONSTARTUP`** após um script, quando o PyREPL é iniciado em um terminal.<sup>[[6]](#references)</sup>

Observe que executáveis compilados com **`pyinstaller`** não usarão essas variáveis de ambiente, mesmo que estejam sendo executados com um Python incorporado.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Injeção em Vim/Neovim

**`VIMINIT`** (e seu fallback `EXINIT`) são executados como comandos Ex durante uma inicialização normal, portanto `:!cmd` / `:call system(...)` permitem a execução de código quando uma vítima abre o Vim/Neovim com um ambiente controlado:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Separadamente, o Homebrew costuma instalar o Python em `/opt/homebrew`, onde membros do grupo local `admin` podem conseguir substituir o iniciador. Isso é um sequestro de binário gravável, não uma injeção por variável de ambiente; verifique a propriedade e as ACLs antes de considerá-lo explorável.


## <span class="translation-source-anchor" id="detection"></span>Detecção

### <span class="translation-source-anchor" id="shield"></span>Escudo

[**Shield**](https://github.com/theevilbit/Shield) é um aplicativo de código aberto baseado em **EndpointSecurity** que detecta e bloqueia a injeção de processos. É uma boa referência para saber quais sinais são observáveis por meio do Endpoint Security, pois alerta sobre:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Variáveis de ambiente de injeção** na execução de processos: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` e `ELECTRON_RUN_AS_NODE`.
- Chamadas a **`task_for_pid`** — um processo solicitando a porta de tarefa de outro, o que é um pré-requisito para injetar código nele.
- **Argumentos de depuração do Electron** — `--inspect`, `--inspect-brk` e `--remote-debugging-port`, que iniciam um aplicativo Electron em modo de depuração e permitem que qualquer pessoa se conecte a ele e execute código.<sup>[[3]](#references)</sup>
- **Criação de links simbólicos/links físicos entre níveis de privilégio** — a técnica clássica de “criar um link como usuário comum e apontá-lo para um local privilegiado”. Observe que **é possível gerar alertas sobre links simbólicos, mas não bloqueá-los**: o EndpointSecurity não expõe o destino do link antes da criação.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Chamadas feitas por outros processos

Em [**esta publicação no blog**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html), você pode descobrir como usar a função **`task_name_for_pid`** para obter informações sobre outros **processos que injetam código em um processo** e, em seguida, obter informações sobre esse outro processo.<sup>[[4]](#references)</sup>

Observe que, para chamar essa função, é necessário ter **o mesmo UID** do processo em execução ou ser **root** (e ela retorna informações sobre o processo, não uma forma de injetar código).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Shield — detecção de injeção de processos no macOS de código aberto (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — framework EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew — Por que aplicativos Electron não podem armazenar seus segredos confidencialmente: opção --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight — Detectando modificações de tarefas](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist — Uma nova versão do ladrão de informações MacSync para macOS tem como alvo entusiastas de criptomoedas e desenvolvedores](https://securelist.com/macsync-new-version/121383/)
- [6] [Linha de comando e ambiente do Python — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
