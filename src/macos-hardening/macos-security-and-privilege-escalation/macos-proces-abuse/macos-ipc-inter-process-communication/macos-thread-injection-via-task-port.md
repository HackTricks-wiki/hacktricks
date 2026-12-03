# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Injeção de thread no macOS via porta de tarefa

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Código

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Sequestro de thread

Inicialmente, a função `task_threads()` é invocada na porta de tarefa para obter uma lista de threads da tarefa remota. Uma thread é selecionada para ser sequestrada. Essa abordagem difere dos métodos convencionais de injeção de código, pois a criação de uma nova thread remota é proibida pela mitigação que bloqueia `thread_create_running()`.<sup>[[1]](#references)</sup>

Para controlar a thread, chama-se `thread_suspend()`, interrompendo sua execução.<sup>[[1]](#references)</sup>

As únicas operações permitidas na thread remota envolvem **interrompê-la** e **iniciá-la** , além de **recuperar**/**modificar** os valores de seus registradores. As chamadas remotas de função são iniciadas definindo os registradores `x0` a `x7` com os **argumentos**, configurando `pc` para apontar à função desejada e retomando a execução da thread. Para garantir que a thread não trave após o retorno, é necessário detectar esse retorno.<sup>[[1]](#references)</sup>

Uma estratégia consiste em registrar um **manipulador de exceções** para a thread remota usando `thread_set_exception_ports()` e definir o registrador `lr` com um endereço inválido antes da chamada da função. Isso aciona uma exceção após a execução da função, enviando uma mensagem à porta de exceções e permitindo inspecionar o estado da thread para recuperar o valor de retorno. Como alternativa, seguindo o exploit *triple_fetch* de Ian Beer, define-se `lr` para entrar em um loop infinito; em seguida, os registradores da thread são monitorados continuamente até que `pc` aponte para essa instrução.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Portas Mach para comunicação

A etapa seguinte consiste em estabelecer portas Mach para facilitar a comunicação com a thread remota. Essas portas são essenciais para transferir direitos arbitrários de envio/recebimento entre tarefas.<sup>[[1]](#references)</sup>

Para a comunicação bidirecional, são criados dois direitos de recebimento Mach: um na tarefa local e outro na remota. Em seguida, um direito de envio de cada porta é transferido para a tarefa correspondente, permitindo a troca de mensagens.<sup>[[1]](#references)</sup>

Quanto à porta local, o direito de recebimento pertence à tarefa local. A porta é criada com `mach_port_allocate()`. O desafio está em transferir um direito de envio para essa porta à tarefa remota.<sup>[[1]](#references)</sup>

Uma estratégia consiste em usar `thread_set_special_port()` para colocar um direito de envio para a porta local em `THREAD_KERNEL_PORT` da thread remota. Em seguida, instrui-se a thread remota a chamar `mach_thread_self()` para recuperar o direito de envio.<sup>[[1]](#references)</sup>

Para a porta remota, o processo é essencialmente inverso. A thread remota é instruída a gerar uma porta Mach por meio de `mach_reply_port()` (pois `mach_port_allocate()` não é adequado devido ao seu mecanismo de retorno). Após a criação da porta, invoca-se `mach_port_insert_right()` na thread remota para estabelecer um direito de envio. Esse direito é então armazenado no kernel usando `thread_set_special_port()`. De volta à tarefa local, usa-se `thread_get_special_port()` na thread remota para obter um direito de envio para a porta Mach recém-alocada na tarefa remota.<sup>[[1]](#references)</sup>

A conclusão dessas etapas estabelece as portas Mach, criando as bases para a comunicação bidirecional.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Primitivas básicas de leitura/gravação de memória

Nesta seção, o foco está na utilização da primitiva de execução para estabelecer primitivas básicas de leitura/gravação de memória. Esses passos iniciais são cruciais para obter mais controle sobre o processo remoto, embora os primitivos nesta etapa não sirvam para muitos propósitos. Em breve, eles serão atualizados para versões mais avançadas.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Leitura e gravação de memória usando o primitivo execute

O objetivo é realizar a leitura e a gravação de memória usando funções específicas. Para **ler a memória**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Para **gravar na memória**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Essas funções correspondem ao seguinte código assembly:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Identificação de funções adequadas

Uma análise das bibliotecas comuns revelou candidatos adequados para essas operações:<sup>[[1]](#references)</sup>

1. **Leitura de memória — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Gravação de memória — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Para realizar uma gravação de 64 bits em um endereço arbitrário:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Com esses primitivos definidos, estão dadas as condições para criar memória compartilhada, um avanço significativo no controle do processo remoto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Configuração da memória compartilhada

O objetivo é estabelecer memória compartilhada entre tarefas locais e remotas, simplificando a transferência de dados e facilitando a chamada de funções com vários argumentos. A abordagem usa `libxpc` e seu tipo de objeto `OS_xpc_shmem`, baseado em entradas de memória do Mach.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Visão geral do processo

1. **Alocação de memória**
   * Alocar memória para compartilhamento usando `mach_vm_allocate()`.  
   * Usar `xpc_shmem_create()` para criar um objeto `OS_xpc_shmem` para a região alocada.
2. **Criação de memória compartilhada no processo remoto**
   * Alocar memória para o objeto `OS_xpc_shmem` no processo remoto (`remote_malloc`).  
   * Copiar o objeto modelo local; ainda é necessário ajustar o direito de envio do Mach incorporado no deslocamento `0x18`.
3. **Correção da entrada de memória do Mach**
   * Inserir um direito de envio com `thread_set_special_port()` e sobrescrever o campo `0x18` com o nome da entrada remota.
4. **Finalização**
   * Valide o objeto remoto e mapeie-o com uma chamada remota a `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Obtendo controle total

Quando a execução arbitrária e um canal de comunicação de memória compartilhada estão disponíveis, você efetivamente controla o processo-alvo:<sup>[[1]](#references)</sup>

* **Leitura/gravação arbitrária de memória** — use `memcpy()` entre regiões locais e compartilhadas.  
* **Chamadas de função com > 8 argumentos** — coloque os argumentos adicionais na pilha, seguindo a convenção de chamada arm64.  
* **Transferência de portas Mach** — passe direitos em mensagens Mach por meio das portas estabelecidas.  
* **Transferência de descritores de arquivo** — aproveite os fileports (consulte *triple_fetch*).

Tudo isso é encapsulado na biblioteca [`threadexec`](https://github.com/bazad/threadexec) para facilitar a reutilização.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Particularidades do Apple Silicon (arm64e)

Em dispositivos Apple Silicon (arm64e), os **códigos de autenticação de ponteiro (PAC)** protegem todos os endereços de retorno e muitos ponteiros de função. As técnicas de sequestro de threads que *reutilizam código existente* continuam funcionando porque os valores originais em `lr`/`pc` já têm assinaturas PAC válidas. Os problemas surgem quando você tenta saltar para uma área de memória controlada pelo invasor:

1. Alocar memória executável dentro do alvo (`mach_vm_allocate` remoto + `mprotect(PROT_EXEC)`).
2. Copie sua carga útil.
3. Dentro do processo *remoto* , assine o ponteiro:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Defina `pc = ptr` no estado da thread sequestrada.

Como alternativa, mantenha a conformidade com PAC encadeando gadgets/funções existentes (ROP tradicional).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Detecção e fortalecimento da segurança com EndpointSecurity

A estrutura **EndpointSecurity (ES)** expõe eventos do kernel que permitem aos defensores observar ou bloquear tentativas de injeção de threads:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – disparado quando um processo solicita a porta da tarefa de outro processo (por exemplo, `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – emitido sempre que uma thread é criada em uma tarefa *diferente* .<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (adicionado no macOS 14 Sonoma) – indica a manipulação de registradores de uma thread existente.

Cliente Swift mínimo que imprime eventos de threads remotas:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Consulta com **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Considerações sobre o ambiente de execução reforçado

Distribuir seu aplicativo **sem** o direito `com.apple.security.get-task-allow` impede que invasores sem privilégios de root obtenham sua porta de tarefa. A Proteção da Integridade do Sistema (SIP) ainda bloqueia o acesso a muitos binários da Apple, mas softwares de terceiros precisam optar explicitamente por não usá-la.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Ferramentas públicas recentes (2023–2025)

| Ferramenta | Ano | Observações |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | PoC compacto que demonstra o sequestro de threads com reconhecimento de PAC no Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Auxiliar do EndpointSecurity usado por vários fornecedores de EDR para detectar eventos `REMOTE_THREAD_CREATE` |

> Ler o código-fonte desses projetos é útil para entender as mudanças de API introduzidas no macOS 13/14 e manter a compatibilidade entre Intel e Apple Silicon.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Como contornar as restrições de binários da plataforma com task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine no GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Documentação para desenvolvedores da Apple](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
