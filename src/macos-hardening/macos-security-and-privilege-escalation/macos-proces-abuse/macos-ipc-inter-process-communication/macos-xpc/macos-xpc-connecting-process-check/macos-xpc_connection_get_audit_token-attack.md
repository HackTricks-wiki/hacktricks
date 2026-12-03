# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Ataque a xpc_connection_get_audit_token no macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

**Para mais informações, consulte a publicação original:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Este é um resumo:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Informações básicas sobre mensagens Mach

Se você não sabe o que são mensagens Mach, comece por esta página:


{{#ref}}
../../
{{#endref}}

Por enquanto, lembre-se de que ([definição daqui](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
As mensagens Mach são enviadas por uma _porta mach_, que é um canal de comunicação **com um único destinatário e vários remetentes** incorporado ao kernel Mach. **Vários processos podem enviar mensagens** para uma porta mach, mas, em qualquer momento, **apenas um processo pode lê-las**. Assim como os descritores de arquivo e os sockets, as portas mach são alocadas e gerenciadas pelo kernel, e os processos veem apenas um número inteiro, que podem usar para indicar ao kernel qual de suas portas mach desejam usar.

## <span class="translation-source-anchor" id="xpc-connection"></span>Conexão XPC

Se você não sabe como uma conexão XPC é estabelecida, consulte:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Resumo da vulnerabilidade

O interessante é saber que **a abstração do XPC é uma conexão um a um**, mas ela se baseia em uma tecnologia que **pode ter vários remetentes, portanto:**

- As portas Mach têm um único destinatário e **vários remetentes**.
- O token de auditoria de uma conexão XPC é o token de auditoria **copiado da mensagem recebida mais recentemente**.
- Obter o **token de auditoria** de uma conexão XPC é fundamental para muitas **verificações de segurança**.<sup>[[1]](#references)</sup>

Embora a situação anterior pareça promissora, há alguns cenários em que isso não causará problemas ([daqui](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Os tokens de auditoria costumam ser usados em uma verificação de autorização para decidir se uma conexão deve ser aceita. Como isso ocorre por meio de uma mensagem enviada à porta do serviço, **a conexão ainda não foi estabelecida**. As mensagens seguintes nessa porta serão simplesmente tratadas como solicitações adicionais de conexão. Portanto, **as verificações feitas antes de aceitar uma conexão não são vulneráveis** (isso também significa que, dentro de `-listener:shouldAcceptNewConnection:`, o token de auditoria é seguro). Estamos, portanto, **procurando conexões XPC que verifiquem ações específicas**.
- Os manipuladores de eventos XPC são executados de forma síncrona. Isso significa que o manipulador de eventos de uma mensagem precisa ser concluído antes de ser chamado para a mensagem seguinte, mesmo em filas de despacho concorrentes. Assim, dentro de um **manipulador de eventos XPC, o token de auditoria não pode ser sobrescrito** por outras mensagens normais (que não sejam de resposta!).<sup>[[1]](#references)</sup>

Dois métodos diferentes pelos quais isso pode ser explorado:

1. Variant1:
   - **O exploit** **se conecta** ao serviço **A** e ao serviço **B**
     - O serviço **B** pode chamar uma **funcionalidade privilegiada** no serviço A que o usuário não pode
   - O serviço **A** chama **`xpc_connection_get_audit_token`** enquanto _**não**_ está dentro do **manipulador de eventos** de uma conexão em um **`dispatch_async`**.
     - Assim, uma mensagem **diferente** poderia **sobrescrever o token de auditoria** , pois está sendo despachada de forma assíncrona fora do manipulador de eventos.
   - O exploit passa ao **serviço B o direito SEND para o serviço A**.
     - Assim, o serviço **B** estará realmente **enviando** as **mensagens** para o serviço **A**.
   - O **exploit** tenta **chamar** a **ação privilegiada.** Em um serviço RC, **A** **verifica** a autorização para essa **ação** enquanto o **serviço B sobrescreveu o token de auditoria** (dando ao exploit acesso para chamar a ação privilegiada).
2. Variante 2:
   - O serviço **B** pode chamar uma **funcionalidade privilegiada** no serviço A que o usuário não pode
   - O exploit se conecta ao **serviço A** , que **envia** ao exploit uma **mensagem esperando uma resposta** em uma **porta** de **replay** específica.
   - O exploit envia uma mensagem ao **serviço** B passando **essa porta de resposta**.
   - Quando o serviço **B responde**, ele **envia a mensagem ao serviço A**, **enquanto** o **exploit** envia uma **mensagem diferente ao serviço A** , tentando **acessar uma funcionalidade privilegiada** e esperando que a resposta do serviço B sobrescreva o token de auditoria no momento perfeito (condição de corrida).

## Variante 1: chamar xpc_connection_get_audit_token fora de um manipulador de eventos <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Dois serviços Mach, **`A`** e **`B`** , aos quais ambos podemos nos conectar (com base no perfil de sandbox e nas verificações de autorização antes de aceitar a conexão).
- _**A**_ precisa ter uma **verificação de autorização** para uma ação específica que **`B`** possa passar (mas nosso app não).
  - Por exemplo, se B tiver alguns **direitos** ou estiver sendo executado como **root**, talvez possa pedir a A que execute uma ação privilegiada.
- Para essa verificação de autorização, **`A`** obtém o token de auditoria de forma assíncrona, por exemplo, chamando `xpc_connection_get_audit_token` de **`dispatch_async`**.

> [!CAUTION]
> Neste caso, um invasor poderia provocar uma **condição de corrida** , criando um **exploit** que **pede a A para executar uma ação** várias vezes enquanto faz com que **B envie mensagens para `A`**. Quando a condição de corrida é **bem-sucedida**, o **token de auditoria** de **B** será copiado na memória **enquanto** a solicitação do nosso **exploit** está sendo **processada** por A, dando-lhe **acesso à ação privilegiada que somente B poderia solicitar**.

Isso aconteceu com **`A`** como `smd` e **`B`** como `diagnosticd`. A função [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) do smb pode ser usada para instalar uma nova ferramenta auxiliar privilegiada (como **root**). Se um **processo em execução como root contactar** **smd**, nenhuma outra verificação será realizada.

Portanto, o serviço **B** é **`diagnosticd`** , pois é executado como **root** e pode ser usado para **monitorar** um processo, portanto, assim que o monitoramento começar, ele **enviará várias mensagens por segundo.**

Para realizar o ataque:

1. Inicie uma **conexão** com o serviço chamado `smd` usando o protocolo XPC padrão.
2. Estabeleça uma **conexão** secundária com `diagnosticd`. Ao contrário do procedimento normal, em vez de criar e enviar duas novas portas Mach, o direito de envio da porta do cliente é substituído por uma duplicata do **direito de envio** associado à conexão `smd`.
3. Como resultado, as mensagens XPC podem ser encaminhadas para `diagnosticd`, mas as respostas de `diagnosticd` são redirecionadas para `smd`. Para `smd`, parece que as mensagens tanto do usuário quanto de `diagnosticd` se originam da mesma conexão.

![Imagem que ilustra o processo de exploração](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. A próxima etapa consiste em instruir `diagnosticd` a iniciar o monitoramento de um processo escolhido (potencialmente o próprio processo do usuário). Ao mesmo tempo, uma enxurrada de mensagens 1004 rotineiras é enviada para `smd`. O objetivo é instalar uma ferramenta com privilégios elevados.
5. Essa ação aciona uma condição de corrida na função `handle_bless`. O momento é crucial: a chamada da função `xpc_connection_get_pid` deve retornar o PID do processo do usuário (pois a ferramenta privilegiada está no pacote do app do usuário). No entanto, a função `xpc_connection_get_audit_token`, especificamente dentro da sub-rotina `connection_is_authorized`, deve fazer referência ao token de auditoria pertencente a `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variante 2: encaminhamento de respostas

Em um ambiente XPC (Comunicação entre processos), embora os manipuladores de eventos não sejam executados simultaneamente, o tratamento de mensagens de resposta apresenta um comportamento peculiar. Em particular, existem dois métodos distintos para enviar mensagens que esperam uma resposta:

1. **`xpc_connection_send_message_with_reply`**: aqui, a mensagem XPC é recebida e processada em uma fila designada.
2. **`xpc_connection_send_message_with_reply_sync`**: por outro lado, nesse método, a mensagem XPC é recebida e processada na fila de despacho atual.

Essa distinção é crucial porque permite que **pacotes de resposta sejam analisados simultaneamente à execução de um manipulador de eventos XPC**. Vale observar que, embora `_xpc_connection_set_creds` implemente bloqueio para proteger contra a sobrescrita parcial do token de auditoria, essa proteção não se estende ao objeto de conexão inteiro. Consequentemente, isso cria uma vulnerabilidade na qual o token de auditoria pode ser substituído no intervalo entre a análise de um pacote e a execução do seu manipulador de eventos.

Para explorar essa vulnerabilidade, é necessária a seguinte configuração:

- Dois serviços Mach, denominados **`A`** e **`B`**, ambos capazes de estabelecer uma conexão.
- O serviço **`A`** deve incluir uma verificação de autorização para uma ação específica que somente **`B`** pode realizar (o aplicativo do usuário não pode).
- O serviço **`A`** deve enviar uma mensagem que aguarde uma resposta.
- O usuário pode enviar uma mensagem para **`B`** , que responderá a ela.

O processo de exploração envolve as seguintes etapas:

1. Aguarde o serviço **`A`** enviar uma mensagem que espere uma resposta.
2. Em vez de responder diretamente a **`A`**, a porta de resposta é sequestrada e usada para enviar uma mensagem ao serviço **`B`**.
3. Em seguida, uma mensagem que envolve a ação proibida é enviada, esperando-se que seja processada simultaneamente à resposta de **`B`**.<sup>[[1]](#references)</sup>

Abaixo está uma representação visual do cenário de ataque descrito:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Problemas de descoberta

- **Dificuldades para localizar instâncias**: Foi difícil procurar instâncias de uso de `xpc_connection_get_audit_token`, tanto estática quanto dinamicamente.
- **Metodologia**: O Frida foi usado para interceptar a função `xpc_connection_get_audit_token`, filtrando chamadas que não se originavam de manipuladores de eventos. No entanto, esse método se limitava ao processo interceptado e exigia uso ativo.
- **Ferramentas de análise**: Ferramentas como IDA/Ghidra foram usadas para examinar serviços mach acessíveis, mas o processo consumia muito tempo e era complicado por chamadas que envolviam o cache compartilhado do dyld.
- **Limitações de script**: As tentativas de criar scripts para analisar chamadas a `xpc_connection_get_audit_token` em blocos `dispatch_async` foram dificultadas pela complexidade de analisar blocos e pelas interações com o cache compartilhado do dyld.<sup>[[1]](#references)</sup>

## A correção <a href="#the-fix" id="the-fix"></a>

- **Problemas relatados**: Foi enviado à Apple um relatório detalhando os problemas gerais e específicos encontrados em `smd`.
- **Resposta da Apple**: A Apple corrigiu o problema em `smd`, substituindo `xpc_connection_get_audit_token` por `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Natureza da correção**: A função `xpc_dictionary_get_audit_token` é considerada segura, pois recupera o token de auditoria diretamente da mensagem mach associada à mensagem XPC recebida. No entanto, ela não faz parte da API pública, assim como `xpc_connection_get_audit_token`.
- **Ausência de uma correção mais abrangente**: Não está claro por que a Apple não implementou uma correção mais abrangente, como descartar mensagens que não correspondam ao token de auditoria salvo da conexão. A possibilidade de alterações legítimas no token de auditoria em certos cenários (por exemplo, uso de `setuid`) pode ser um fator.
- **Status atual**: O problema persiste no iOS 17 e no macOS 14, o que representa um desafio para quem busca identificá-lo e compreendê-lo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Como encontrar caminhos de código vulneráveis na prática (2024–2025)

Ao auditar serviços XPC em busca dessa classe de falha, concentre-se na autorização realizada fora do manipulador de eventos da mensagem ou simultaneamente ao processamento da resposta.

Indícios para triagem estática:
- Procure chamadas a `xpc_connection_get_audit_token` alcançáveis por blocos enfileirados via `dispatch_async`/`dispatch_after` ou por outras filas de trabalho executadas fora do manipulador de mensagens.
- Procure funções auxiliares de autorização que combinem estado por conexão e por mensagem (por exemplo, obter o PID de `xpc_connection_get_pid`, mas o token de auditoria de `xpc_connection_get_audit_token`).
- No código NSXPC, verifique se as validações são feitas em `-listener:shouldAcceptNewConnection:` ou, para validações por mensagem, se a implementação usa um token de auditoria por mensagem (por exemplo, o dicionário da mensagem via `xpc_dictionary_get_audit_token` em código de nível inferior).

Dicas para triagem dinâmica:
- Interceptar `xpc_connection_get_audit_token` e sinalizar invocações cuja pilha do usuário não inclua o caminho de entrega de eventos (por exemplo, `_xpc_connection_mach_event`). Exemplo de hook do Frida:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- No macOS, instrumentar binários protegidos/da Apple pode exigir que o SIP esteja desativado ou o uso de um ambiente de desenvolvimento; prefira testar suas próprias compilações ou serviços em espaço de usuário.
- Para condições de corrida no encaminhamento de respostas (Variante 2), monitore a análise concorrente de pacotes de resposta, variando os tempos de `xpc_connection_send_message_with_reply` em relação aos de solicitações normais e verificando se o token de auditoria efetivo usado durante a autorização pode ser influenciado.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Primitivas de exploração de que você provavelmente precisará

- Configuração com vários emissores (Variante 1): crie conexões com A e B; duplique o direito de envio da porta de cliente de A e use-o como porta de cliente de B, para que as respostas de B sejam entregues a A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Sequestro de resposta (Variante 2): capture o direito de envio único da solicitação pendente de A (porta de resposta) e, em seguida, envie uma mensagem manipulada para B usando essa porta de resposta, de modo que a resposta de B chegue a A enquanto sua solicitação privilegiada está sendo analisada.

Isso exige a criação de mensagens Mach de baixo nível para os formatos de bootstrap e de mensagem do XPC; consulte as páginas introdutórias sobre Mach/XPC desta seção para ver os layouts e sinalizadores exatos dos pacotes.

## <span class="translation-source-anchor" id="useful-tooling"></span>Ferramentas úteis

- Inspeção dinâmica e análise de tráfego XPC: o gxpc (sniffer XPC de código aberto) pode ajudar a enumerar conexões e observar o tráfego para validar configurações com vários emissores e a temporização. Exemplo: `gxpc -p <PID> --whitelist <service-name>`.
- Interposição clássica de dyld para libxpc: interponha `xpc_connection_send_message*` e `xpc_connection_get_audit_token` para registrar os pontos de chamada e as pilhas durante testes de caixa-preta.



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Setor 7 – Não falem todos ao mesmo tempo! Elevação de privilégios no macOS por falsificação de token de auditoria](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Sobre o conteúdo de segurança do macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

