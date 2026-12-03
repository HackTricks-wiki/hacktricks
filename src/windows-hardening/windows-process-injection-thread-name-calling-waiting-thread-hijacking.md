# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Injeção em processos do Windows por meio de nomes de threads e threads em espera

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) transfere bytes para um processo em execução sem `WriteProcessMemory`; Waiting Thread Hijacking (WTH) os executa em uma thread existente sem `SetThreadContext` nem criar uma thread remota.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Esses são **primitivos de injeção em processos, não vulnerabilidades de elevação de privilégios**: o injetor ainda precisa ter acesso ao processo e à thread de destino. As APIs de descrição de threads exigem o Windows 10 versão 1607 ou posterior.<sup>[[1]](#references)[[3]](#references)</sup> Consulte [Contorno de antivírus (AV)](av-bypass.md) para conhecer outras abordagens de injeção e evasão.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: cópia do payload no lado do destino

`NtSetInformationThread(ThreadNameInformation)` copia uma `UNICODE_STRING` fornecida para o armazenamento do nome da thread. Chamar `GetThreadDescription` **dentro do destino** cria então uma cópia desse nome no heap em modo de usuário. Isso separa a transferência do payload da cópia final na memória: o injetor pode ler o **ponteiro** do heap retornado, enquanto um APC que executa `RtlMoveMemory` dentro do destino copia os bytes para o destino.<sup>[[1]](#references)</sup> A técnica original também é compatível com APCs especiais de usuário; a implementação WhisperHijack, por sua vez, usa `NtQueueApcThread` comum em uma thread em espera.<sup>[[1]](#references)[[3]](#references)</sup>

Para cada bloco de, no máximo, `0xFFFE` bytes, a PoC usa esta ordem. Um evento duplicado de reinicialização automática sinaliza a conclusão somente depois que o destino preencheu o espaço temporário; o injetor aguarda esse sinal antes de ler o ponteiro. O evento confirma o APC do ponteiro do heap, não o APC de cópia subsequente. A PoC alerta a mesma thread após enfileirar a cópia e depende da ordem dos APCs, em vez de um segundo sinal de conclusão.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

O endereço temporário precisa ser gravável no destino e conhecido pelo injetor sem que este o escreva primeiro. A PoC original usa `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> O WhisperHijack também oferece `PEB.PostProcessInitRoutine` e, por padrão, usa `TEB.TlsSlots[63]` (localizado com `NtQueryInformationThread(ThreadBasicInformation)`). Não há garantia de que o slot TLS esteja **livre** em todos os destinos; sobrescrever um slot em uso pode interromper essa thread. Habilite exatamente uma opção em `Main.c`. As verificações em tempo de compilação rejeitam seleções de PEB/TEB ausentes ou conflitantes.<sup>[[4]](#references)</sup>

Uma chamada normal a `RtlInitUnicodeString` pararia ao encontrar um nulo largo embutido. Para transportar dados binários, inicialize o comprimento de `UNICODE_STRING` usando um buffer de preenchimento não nulo do mesmo tamanho, substitua os bytes de `Buffer` pelos do bloco real e, em seguida, passe-o para `NtSetInformationThread`. Essa transferência baseada no comprimento é diferente de passar o shellcode diretamente para `SetThreadDescription` como uma string terminada.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: retorno de uma espera em fila

Enumere as threads com `NtQuerySystemInformation(SystemProcessInformation)` e procure `ThreadState == Waiting` com `WaitReason == WrQueue`. Uma thread bloqueada em um wrapper de syscall, como `NtWaitForWorkViaWorkerFactory`, tem o endereço de retorno salvo do chamador em `[Rsp]`. Substituir esse slot da pilha redireciona o `ret` do wrapper para um stub sem alterar `Rip` por meio de `SetThreadContext`. O stub deve salvar flags e registradores, **call** um payload que retorna, restaurar o estado e, em seguida, saltar para o endereço de retorno original salvo.<sup>[[2]](#references)[[3]](#references)</sup>

Na PoC x64, o stub tem um slot de retorno salvo de 8 bytes em `+0x00`, instruções em `+0x08` e o payload em `+0x45`. O slot da pilha recebe `allocation_base + 0x08`, não o endereço do slot de dados. `WrQueue`, por si só, **não comprova** uma espera de worker factory: a pesquisa original também identifica `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` como um caminho de espera em fila. Verifique a pilha real de espera/chamada e se `[Rsp]` é o slot de retorno pretendido antes de confiar nesse layout.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Combinando TNC e WTH sem gravações entre processos

WhisperHijack demonstra o fluxo de trabalho combinado contra um processo nativo x64 existente. Seu Writer seleciona um processo/thread candidato, enquanto um processo filho Flipper herda os identificadores necessários para a transferência final. O identificador do processo solicita `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **não** `PROCESS_VM_WRITE`; ainda assim, a PoC atual abre a thread com `THREAD_ALL_ACCESS`. As verificações de acesso e as mitigações do processo continuam se aplicando.<sup>[[3]](#references)[[4]](#references)</sup>

A PoC combinada usa esta sequência; as APCs de cópia de memória são executadas no processo-alvo, e não por meio de um identificador com permissões de gravação remota.<sup>[[4]](#references)</sup>

1. Reserve blocos livres alinhados a 64 KB no processo-alvo e, em seguida, confirme as páginas de 4 KB como `PAGE_READWRITE`. A PoC consulta endereços candidatos fixos com `NtQueryVirtualMemory`; esses endereços são escolhas de implementação, não um requisito de TNC ou WTH.
2. Monte `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, em que o ponteiro final é `allocation_base + 0x08`. Envie esse buffer usando o loop de blocos do TNC.
3. No Flipper, obtenha o `Rsp` da thread em espera com `NtGetContextThread(CONTEXT_CONTROL)`. Enfileire uma APC de `RtlMoveMemory` no processo-alvo para copiar o valor original de 8 bytes em `[Rsp]` para o slot de dados do stub.
4. Altere a região preparada para executável com `NtProtectVirtualMemory`. Esta PoC escolhe `PAGE_EXECUTE_READWRITE` porque seu payload polimórfico se decodifica sozinho; o WTH em si não exige um payload automodificável.
5. Enfileire outra APC de `RtlMoveMemory` no processo-alvo para copiar o **ponteiro final previamente preparado** para `[Rsp]` e, em seguida, chame `NtAlertThread`. A ordem FIFO das APCs salva o retorno original antes de substituí-lo; o retorno do wrapper entra no stub e, após o retorno do payload, retoma a execução do chamador original.

A ausência de `NtWriteVirtualMemory` **não** significa que não há gravações no processo-alvo: `GetThreadDescription` e `RtlMoveMemory` as realizam dentro do processo-alvo.<sup>[[1]](#references)[[3]](#references)</sup> A entrega de APCs comuns em modo de usuário também depende de a thread selecionada processar sua fila de APCs; uma captura de `WrQueue` e um alerta não garantem, em geral, a execução imediata.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> O exemplo evita a criação de threads remotas, a suspensão e a substituição direta do contexto, mas continua sendo observável por meio de suas APCs e da transição de proteção.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Check Point Research – Chamada pelo nome da thread](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – Sequestro de thread em espera](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – PoC e README do WhisperHijack](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – implementação de WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
