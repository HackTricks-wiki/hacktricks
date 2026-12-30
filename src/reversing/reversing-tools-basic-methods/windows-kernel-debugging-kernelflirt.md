# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Depuração do kernel do Windows com KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt é um depurador para Windows x64 destinado a laboratórios controlados de engenharia reversa. Uma interface WPF no host ou o `KfConsole.exe` envia comandos ao `KfRelay.exe` em uma VM Windows com assinatura de teste. O relay os traduz em solicitações `DeviceIoControl` para `KernelFlirt.sys`, que oferece operações de memória, registradores, pontos de interrupção, controle de execução e módulos do kernel. O driver também modifica o caminho de depuração do kernel com um hook inline `KdpStub`/`KdTrap`; portanto, use-o somente em uma VM descartável.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

O relay é um limite privilegiado de depuração, não um serviço remoto comum. Mantenha a porta TCP `31337` em uma rede isolada somente entre o host e a VM e nunca exponha o driver com assinatura de teste nem o relay a uma rede não confiável.<sup>[[1]](#references)</sup>

Escolha uma tarefa de pesquisa de drivers no [índice de pesquisa do kernel do Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Técnicas relacionadas de exploração do Windows:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Configuração do laboratório e primeira parada

As compilações exigem Windows 10/11 x64, Visual Studio 2022 com C++, WDK 10.0.26100.0 ou posterior e .NET 9. Carregue o driver e o relay dentro da VM e, em seguida, conecte-se a partir do host. A interface pode abrir um EXE ou SYS remoto, e a visualização **Módulos do kernel** pode definir pontos de interrupção em drivers já carregados.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Use `KfLoader.exe unload` quando terminar no laboratório. O console oferece um REPL sem conexão, acesso direto ao dispositivo local e acesso via relay; somente o modo relay implementa o fluxo determinístico `open` descrito abaixo.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Um fluxo mínimo de trabalho no console é:<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Os endereços são expressões. Números sem prefixo são hexadecimais, e as expressões podem usar registradores, operações aritméticas, desreferências como `[rsp]` e símbolos como `ntdll!NtCreateFile`. Pontos de interrupção em símbolos só devem ser adicionados depois que `open` ou `attach` enumerar os módulos e carregar seus PDBs.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Captura determinística do ponto de entrada com `EB FE`

O `open` no relay cria o destino suspenso, salva os bytes iniciais do ponto de entrada, grava `EB FE`, retoma a thread de entrada e consulta repetidamente até que o ponteiro de instrução chegue a esse endereço. `EB FE` é um salto curto de dois bytes para si mesmo, portanto, captura a execução sem depender da entrega de uma exceção de depuração em modo de usuário. Em seguida, o relay restaura os bytes originais e mantém o destino parado no ponto de entrada.<sup>[[2]](#references)</sup>

Esse padrão também é útil quando é necessário observar um caminho inicial do carregador antes que a configuração normal do depurador seja concluída.<sup>[[2]](#references)</sup>

1. Crie o processo suspenso e resolva seu ponto de entrada real após o mapeamento da imagem.
2. Salve os bytes originais do ponto de entrada e substitua-os pelo loop de dois bytes.
3. Retome a thread de entrada e consulte repetidamente o ponteiro de instrução até que ele chegue ao endereço alterado.
4. Suspenda o destino e restaure exatamente os bytes originais antes de continuar a análise.

A técnica é deliberadamente intrusiva. Se o depurador ou o relay encerrar antes da restauração, o destino pode continuar em loop. O modo local do KernelFlirt não oferece a alteração do ponto de entrada pelo relay; inicie o processo manualmente e use `attach <pid>` no lugar.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Escolha o mecanismo de ponto de interrupção

O KernelFlirt oferece vários mecanismos de ponto de interrupção, cada um com efeitos colaterais diferentes. Os comandos a seguir permitem que um analista alterne entre mecanismos quando código compactado se reescreve, páginas executáveis são somente leitura ou bytes de pontos de interrupção de software são verificados quanto à integridade.<sup>[[1]](#references)[[2]](#references)</sup>

| Primitiva | Comando | Mecanismo e uso |
| --- | --- | --- |
| Software | `bp <expr>` | Com suporte a MDL, `INT3`; pode instrumentar páginas RX `.text` |
| Software condicional | `bp <expr> if <condition>` | É avaliado a cada ocorrência e retoma silenciosamente quando é falso |
| Execução por hardware | `ba e1 <expr>` | Usa um dos DR0-DR3 sem alterar os bytes do código |
| Dados por hardware | `ba w4 <expr>` / `ba r8 <expr>` | Monitora gravações ou leituras/gravações de 1, 2, 4 ou 8 bytes |
| Página de proteção | `bm <expr> [size]` | Usa `PAGE_GUARD` para um ponto de interrupção em um intervalo de memória |
| Temporário | `g <expr>`, `p` ou `o` | Ponto de interrupção auxiliar para executar até um endereço, avançar sobre uma chamada e sair de uma função |

Use `bl` para distinguir entradas de software, hardware, memória e temporárias, e `bc <address|handle|all>` para removê-las. Os slots de hardware são escassos e se aplicam por meio do estado dos registradores de depuração, enquanto as páginas de proteção abrangem um intervalo maior, mas são acionadas por acessos não relacionados à mesma página.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Avanço de instrução nativo x64 versus WoW64

O avanço de instrução nativo x64 define a flag de trap do processador por meio de `IOCTL_KF_SINGLE_STEP`. Avançar sobre decodifica a instrução atual e coloca pontos de interrupção temporários nos possíveis endereços seguintes. Sair da função lê o endereço de retorno do topo da pilha atual. Em um prólogo de função, essa suposição sobre a pilha pode estar errada; portanto, prefira um ponto de interrupção interno conhecido.<sup>[[2]](#references)</sup>

O hook `KdTrap` não captura exceções de 32 bits da mesma forma. Para destinos WoW64, o depurador decodifica a instrução com Iced, grava `EB FE` no próximo `EIP` calculado e consulta os ponteiros de instrução dos threads. Consequentemente, `g <address>` não está disponível para WoW64, e um `g` simples bloqueia o console até que um ponto de interrupção seja atingido. Defina primeiro um ponto de interrupção que possa ser atingido e evite uma execução indefinida, pois `Ctrl+C` encerra o console em vez de cancelar a sondagem.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Análise de memória, registradores e símbolos

O console pode combinar uma parada simbólica com a inspeção de memória e uma alteração controlada. As chamadas de busca aceitam curingas de bytes, ASCII ou UTF-16 e são limitadas a 4 MB, com no máximo 256 correspondências relatadas. Os comandos de alocação e proteção correspondem aos IOCTLs de alocação, liberação e proteção do driver.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

O carregamento de PDB lê o diretório de depuração PE de cada módulo remoto, extrai seu identificador RSDS, localiza o PDB correspondente por meio do DbgHelp/SymSrv e verifica se ele foi carregado como PDB. Coloque os PDBs privados ao lado do destino na máquina de retransmissão ou adicione o diretório deles a `_NT_SYMBOL_PATH` no host.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Alterações no estado antidepuração apoiadas pelo kernel

O acesso ao kernel permite que o depurador remova indicadores que um depurador em modo de usuário não consegue ocultar de forma confiável. Aplique uma alteração por vez, confirme a verificação do destino e reverta o hook correspondente antes de encerrar a sessão.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port` limpa `EPROCESS.DebugPort`.
- `clr_thread_hide` remove `HideFromDebugger` das threads do destino.
- `ntqsi on` falsifica a classe `0x23` (`SystemKernelDebuggerInformation`) de `NtQuerySystemInformation`.
- `spoof on` faz com que leituras em modo de usuário de `KUSER_SHARED_DATA.KdDebuggerEnabled` retornem false, mantendo o estado do kernel exigido pelo mecanismo de trap.
- `stats` verifica os contadores de hook e os estados registrados de `KiDebugRoutine`, `KdpStub` e `KdTrap`.

Essas operações alteram o estado do processo e do kernel. Uma falha, um hook inline obsoleto, um deslocamento incorreto de estrutura ou uma restauração incompleta de alterações podem desestabilizar a VM; por isso, snapshots e um ambiente isolado de assinatura de teste são obrigatórios.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Repositório e documentação principal do KernelFlirt](https://github.com/AkaTorich/KernelFlirt)
- [2] [Referência do console do KernelFlirt](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
