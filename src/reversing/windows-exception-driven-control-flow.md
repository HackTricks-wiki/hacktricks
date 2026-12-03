# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Fluxo de controle orientado a exceções e antidepuração no Windows

{{#include ../banners/hacktricks-training.md}}

Um programa protegido do Windows pode usar uma exceção intencional como desvio: a instrução que causa a falha é apenas a entrada para um manipulador que seleciona o próximo endereço de código do usuário. Isso oculta arestas da desmontagem linear e transfere a próxima etapa para o despacho de exceções.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>O despacho importa

Um depurador anexado ao processo recebe uma exceção de **primeira chance** antes dos manipuladores da aplicação. Se ele passar o evento como não tratado, o Windows procura os manipuladores do processo; uma exceção sem manipulador retorna ao depurador como exceção de **última chance**. Assim, um depurador que consome um evento de ponto de interrupção ou de execução passo a passo pode alterar se o manipulador do programa será executado.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` registra um VEH para todo o processo no início da lista vetorial. Ele é executado antes do SEH baseado em quadros, mas um registro posterior com prioridade máxima pode colocar outro manipulador à sua frente. Retornar `EXCEPTION_CONTINUE_SEARCH` deixa a exceção para outros manipuladores; `EXCEPTION_CONTINUE_EXECUTION` retoma a execução a partir do `CONTEXT` salvo, incluindo quaisquer alterações nos registradores feitas pelo manipulador.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

O SEH clássico de x86 usa registros encadeados na pilha, que podem ser inspecionados com `!exchain`. O x64 nativo usa entradas `RUNTIME_FUNCTION` em `.pdata`, com dados de desenrolamento em `.xdata`, e não essa cadeia de x86. Não aplique o [fluxo de trabalho de sobrescrita do SEH de x86](../binary-exploitation/stack-overflow/windows-seh-overflow.md) a um processo x64 nativo.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Transforme uma falha em uma aresta do fluxo de controle

Por exemplo, um divisor zero pode gerar deliberadamente `EXCEPTION_INT_DIVIDE_BY_ZERO`, em vez de representar um erro. O manipulador deve reconhecer a exceção e o endereço da falha e, em seguida, definir `ContextRecord->Rip` (ou `Eip` em x86) como uma continuação válida antes de retornar `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

O núcleo do manipulador abaixo pressupõe que `fault_site` e `continuation` são endereços conhecidos no mesmo contexto de fluxo de controle. Uma implementação real deve preservar a pilha e os registradores esperados, e não deve retomar a execução na mesma instrução que causou a falha, ou ela falhará novamente.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

O mesmo mecanismo pode consumir um `INT3`/`__debugbreak()` intencional (`EXCEPTION_BREAKPOINT`) e redirecionar a execução. **Não** incremente `Rip` às cegas para "pular o ponto de interrupção": o endereço salvo e o ajuste necessário dependem da armadilha, da codificação da instrução e do comportamento do depurador. Compare `ExceptionRecord->ExceptionAddress` com o ponteiro de instrução salvo e desmonte os bytes antes de escolher a continuação.<sup>[[8]](#references)</sup> O [carregador Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) é um exemplo separado de ponto de interrupção de hardware que altera o estado de retorno de uma chamada de sistema do carregador.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Materialização de páginas orientada por falhas

Um VEH pode transformar uma falha de página em um **carregador sob demanda**, não apenas em um salto. Reserve um intervalo privado de imagem com páginas ainda não confirmadas, ou páginas mapeadas de proteção, quando houver suporte. Antes de executar a imagem, indexe os locais de relocação e os thunks da IAT pela página de destino. Em caso de falha dentro desse intervalo, o manipulador confirma ou torna gravável a página acessada, copia os bytes da seção, aplica as relocações e importações dessa página, define a proteção final e retorna `EXCEPTION_CONTINUE_EXECUTION`. A instrução original é repetida; **não** avance `Rip` como em um manipulador que ignora a falha. As páginas nunca acessadas não precisam conter a carga útil na memória.<sup>[[11]](#references)</sup>

Em uma violação de acesso, `ExceptionRecord->ExceptionAddress` identifica a **instrução** que causou a falha, enquanto `ExceptionInformation[1]` identifica o endereço acessado.<sup>[[10]](#references)</sup> Verifique o código da exceção, a contagem de parâmetros e o intervalo do endereço acessado antes de materializar uma página; caso contrário, uma falha não relacionada pode ser confundida com uma solicitação do carregador.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` gera `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) no primeiro acesso, e o Windows limpa automaticamente o bit de guarda, portanto, rearmá-lo é uma etapa separada, não um gancho contínuo.<sup>[[12]](#references)</sup> Mantenha o VEH e todos os metadados necessários acessíveis durante o tratamento.<sup>[[11]](#references)</sup> No x64, os dados de desenrolamento talvez precisem estar disponíveis antes da primeira falha; o carregador citado materializa as páginas antecipadamente, antes de chamar `DllMain`, para evitar condições de corrida na inicialização.<sup>[[11]](#references)</sup> Limpe o cache de instruções depois de gravar o código e antes de executá-lo.<sup>[[13]](#references)</sup>

Para recuperar esse fluxo durante a engenharia reversa, interrompa a execução em violações de página de guarda e violações de acesso de primeira chance, inspecione o registro da exceção, e então encaminhe o evento ao manipulador do aplicativo com `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Use `!vprot` no endereço acessado para inspecionar a proteção atual da página.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Depois que o manipulador materializar a página, despeje seus bytes e compare-os com a imagem do arquivo.<sup>[[11]](#references)</sup> Um `!vprot` após a falha não pode comprovar que a página estava protegida como guardada antes, pois o status de guarda é de uso único.<sup>[[11]](#references)[[12]](#references)</sup> Restrinja os filtros de exceção ou os pontos de interrupção do manipulador quando o intervalo relevante da imagem for conhecido, para evitar falhas não relacionadas.<sup>[[16]](#references)</sup> Consulte [Automação de exceções no WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) para configurar os filtros.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Flag de Trap como mecanismo de controle dependente do depurador

O bit `0x100` em `EFLAGS`/`RFLAGS` é a Trap Flag (TF). Ativá-lo faz com que o limite da próxima instrução gere `STATUS_SINGLE_STEP` (`0x80000004`). Um ramo de VEH ou SEH pode distinguir um evento de execução passo a passo encaminhado ao aplicativo de um consumido por um depurador, mas isso é uma **heurística controlada pela política de exceções do depurador**, não uma prova confiável da existência de um depurador.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Se o manipulador quiser apenas um passo, limpe `0x100` em `EFlags` do contexto retomado antes de continuar. Diferencie também os passos acionados pela TF dos eventos de pontos de interrupção de hardware, verificando o endereço que os acionou e o estado de depuração; ambos podem aparecer como `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Para as configurações de `sxe` do WinDbg, `sxd` e `sxi` para primeira e segunda chance, consulte [Automação de exceções no WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Check Point Research - Antidepuração: exceções](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - Tratamento de exceções do depurador](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Aprenda com a Microsoft - AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Tratamento de exceções vetorizado](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - tratamento de exceções x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn - !cadeia de exceções](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Usando um manipulador de exceções vetorizado](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Antidepuração: instruções de Assembly](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - Arquitetura x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Documentação da Microsoft - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - carregamento de imagem orientado por falhas](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Criando páginas de guarda](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn — VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Exibir registro de exceção)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Aprenda com a Microsoft - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - filtros de exceção sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (Continuar com exceção não tratada)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
