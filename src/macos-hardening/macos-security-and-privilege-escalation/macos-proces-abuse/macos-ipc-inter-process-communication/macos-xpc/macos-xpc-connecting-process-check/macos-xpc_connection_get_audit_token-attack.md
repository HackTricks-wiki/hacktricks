# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Ataque ao macOS xpc_connection_get_audit_token

{{#include ../../../../../../banners/hacktricks-training.md}}

**Para mais informações, consulte a publicação original:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Este é um resumo:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="informações-básicas-sobre-mach-messages"></span><span class="translation-source-anchor" id="mach-messages-basic-info"></span>Informações básicas sobre mensagens Mach

Se você não sabe o que são mensagens Mach, comece por esta página:


{{#ref}}
../../
{{#endref}}

Por enquanto, lembre-se de que ([definição daqui](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
As mensagens Mach são enviadas por uma _porta Mach_, que é um canal de comunicação de **um único receptor e vários remetentes** integrado ao kernel Mach. **Vários processos podem enviar mensagens** para uma porta Mach, mas, a qualquer momento, **apenas um processo pode ler dela**. Assim como descritores de arquivo e sockets, as portas Mach são alocadas e gerenciadas pelo kernel, e os processos veem apenas um número inteiro, que podem usar para indicar ao kernel qual de suas portas Mach desejam utilizar.

## <span class="translation-source-anchor" id="xpc-connection"></span>Conexão XPC

Se você não sabe como uma conexão XPC é estabelecida, consulte:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Resumo da vulnerabilidade

O que é importante saber é que **a abstração do XPC é uma conexão de um para um**, mas ela se baseia em uma tecnologia que **pode ter vários remetentes, portanto:**

- As portas Mach têm um único receptor e **vários remetentes**.
- O audit token de uma conexão XPC é o audit token **copiado da mensagem recebida mais recentemente**.
- Obter o **audit token** de uma conexão XPC é fundamental para muitas **verificações de segurança**.<sup>[[1]](#references)</sup>

Embora a situação anterior pareça promissora, há alguns cenários em que isso não causará problemas ([daqui](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Audit tokens são frequentemente usados em uma verificação de autorização para decidir se uma conexão deve ser aceita. Como isso acontece por meio de uma mensagem enviada à porta do serviço, **ainda não há uma conexão estabelecida**. Outras mensagens nessa porta serão simplesmente tratadas como solicitações adicionais de conexão. Portanto, quaisquer **verificações anteriores à aceitação de uma conexão não são vulneráveis** (isso também significa que, dentro de `-listener:shouldAcceptNewConnection:`, o audit token é seguro). Assim, estamos **procurando conexões XPC que verifiquem ações específicas**.
- Os event handlers do XPC são executados de forma síncrona. Isso significa que o event handler de uma mensagem precisa terminar antes de ser chamado para a próxima, mesmo em filas de dispatch concorrentes. Portanto, dentro de um **event handler do XPC, o audit token não pode ser sobrescrito** por outras mensagens normais (que não sejam respostas!).<sup>[[1]](#references)</sup>

Dois métodos diferentes pelos quais isso pode ser explorado:

1. Variante 1:
   - O **exploit** **conecta-se** ao serviço **A** e ao serviço **B**
     - O serviço **B** pode chamar uma **funcionalidade privilegiada** no serviço A que o usuário não pode
   - O serviço **A** chama **`xpc_connection_get_audit_token`** quando _**não**_ está dentro do **event handler** de uma conexão em um **`dispatch_async`**.
     - Assim, uma mensagem **diferente** poderia **sobrescrever o audit token**, porque a execução ocorre de forma assíncrona fora do event handler.
   - O exploit passa ao **serviço B o direito SEND para o serviço A**.
     - Assim, o serviço **B** é quem efetivamente **enviará** as **mensagens** ao serviço **A**.
   - O **exploit** tenta **chamar** a **ação privilegiada.** Em uma condição de corrida, o serviço **A** **verifica** a autorização dessa **ação** enquanto **o serviço B sobrescreveu o audit token** (dando ao exploit acesso para chamar a ação privilegiada).
2. Variante 2:
   - O serviço **B** pode chamar uma **funcionalidade privilegiada** no serviço A que o usuário não pode
   - O exploit conecta-se ao **serviço A**, que **envia** ao exploit uma **mensagem esperando uma resposta** em uma **porta** específica de **resposta**.
   - O exploit envia ao **serviço** B uma mensagem que passa **essa porta de resposta**.
   - Quando o serviço **B responde**, ele **envia a mensagem ao serviço A**, **enquanto** o **exploit** envia uma **mensagem diferente ao serviço A** tentando **alcançar uma funcionalidade privilegiada** e esperando que a resposta do serviço B sobrescreva o audit token no momento exato (condição de corrida).

## Variante 1: chamar xpc_connection_get_audit_token fora de um event handler <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Cenário:

- Dois serviços Mach, **`A`** e **`B`**, aos quais podemos nos conectar (com base no perfil de sandbox e nas verificações de autorização anteriores à aceitação da conexão).
- _**A**_ precisa ter uma **verificação de autorização** para uma ação específica pela qual **`B`** possa passar (mas nosso aplicativo não).
  - Por exemplo, se B tiver determinados **entitlements** ou estiver sendo executado como **root**, ele poderá ter permissão para pedir a A que execute uma ação privilegiada.
- Para essa verificação de autorização, **`A`** obtém o audit token de forma assíncrona, por exemplo, chamando `xpc_connection_get_audit_token` a partir de **`dispatch_async`**.

> [!CAUTION]
> Nesse caso, um invasor poderia desencadear uma **condição de corrida** criando um **exploit** que **pede a A para executar uma ação** várias vezes enquanto faz **B enviar mensagens a `A`**. Quando a condição de corrida é **bem-sucedida**, o **audit token** de **B** é copiado para a memória **enquanto** a solicitação do nosso **exploit** está sendo **processada** por A, dando-lhe **acesso à ação privilegiada que apenas B poderia solicitar**.

Isso aconteceu com **`A`** sendo `smd` e **`B`** sendo `diagnosticd`. A função [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) de smb pode ser usada para instalar uma nova ferramenta auxiliar privilegiada (como **root**). Se um **processo em execução como root entrar em contato** com **smd**, nenhuma outra verificação será realizada.

Portanto, o serviço **B** é **`diagnosticd`**, porque é executado como **root** e pode ser usado para **monitorar** um processo; assim, depois que o monitoramento começa, ele **envia várias mensagens por segundo.**

Para realizar o ataque:

1. Inicie uma **conexão** com o serviço chamado `smd` usando o protocolo XPC padrão.
2. Estabeleça uma **conexão** secundária com `diagnosticd`. Ao contrário do procedimento normal, em vez de criar e enviar duas novas portas Mach, o direito de envio da porta do cliente é substituído por uma cópia do **direito de envio** associado à conexão com `smd`.
3. Como resultado, mensagens XPC podem ser enviadas a `diagnosticd`, mas as respostas de `diagnosticd` são redirecionadas a `smd`. Para `smd`, é como se as mensagens tanto do usuário quanto de `diagnosticd` viessem da mesma conexão.

![Imagem que ilustra o processo do exploit](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. A próxima etapa consiste em instruir `diagnosticd` a iniciar o monitoramento de um processo escolhido (possivelmente o do próprio usuário). Simultaneamente, uma enxurrada de mensagens rotineiras 1004 é enviada a `smd`. A intenção é instalar uma ferramenta com privilégios elevados.
5. Essa ação desencadeia uma condição de corrida na função `handle_bless`. O momento é crucial: a chamada à função `xpc_connection_get_pid` deve retornar o PID do processo do usuário (pois a ferramenta privilegiada está no pacote do aplicativo do usuário). No entanto, a função `xpc_connection_get_audit_token`, especificamente dentro da sub-rotina `connection_is_authorized`, deve fazer referência ao audit token pertencente a `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variante 2: encaminhamento de resposta

Em um ambiente XPC (comunicação entre processos), embora os event handlers não sejam executados simultaneamente, o processamento de mensagens de resposta tem um comportamento próprio. Especificamente, existem dois métodos distintos para enviar mensagens que esperam uma resposta:

1. **`xpc_connection_send_message_with_reply`**: Nesse caso, a mensagem XPC é recebida e processada em uma fila designada.
2. **`xpc_connection_send_message_with_reply_sync`**: Por outro lado, nesse método, a mensagem XPC é recebida e processada na fila de dispatch atual.

Essa distinção é crucial porque permite que **pacotes de resposta sejam analisados simultaneamente à execução de um event handler do XPC**. Vale observar que, embora `_xpc_connection_set_creds` implemente um bloqueio para evitar a sobrescrita parcial do audit token, essa proteção não se estende ao objeto de conexão inteiro. Consequentemente, isso cria uma vulnerabilidade na qual o audit token pode ser substituído no intervalo entre a análise de um pacote e a execução de seu event handler.

Para explorar essa vulnerabilidade, é necessária a seguinte configuração:

- Dois serviços Mach, chamados **`A`** e **`B`**, com os quais é possível estabelecer uma conexão.
- O serviço **`A`** deve incluir uma verificação de autorização para uma ação específica que apenas **`B`** pode executar (o aplicativo do usuário não pode).
- O serviço **`A`** deve enviar uma mensagem que espera uma resposta.
- O usuário deve poder enviar uma mensagem a **`B`** à qual ele responderá.

O processo de exploração envolve as seguintes etapas:

1. Aguarde o serviço **`A`** enviar uma mensagem que espera uma resposta.
2. Em vez de responder diretamente a **`A`**, a porta de resposta é sequestrada e usada para enviar uma mensagem ao serviço **`B`**.
3. Em seguida, uma mensagem envolvendo a ação proibida é enviada, na expectativa de que seja processada simultaneamente à resposta de **`B`**.<sup>[[1]](#references)</sup>

Abaixo está uma representação visual do cenário de ataque descrito:

!\[https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png]\(../../../../../../images/image (1) (1) (1) (1) (1) (1) (1).png)

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="problemas-de-descoberta"></span><span class="translation-source-anchor" id="discovery-problems"></span>Dificuldades na descoberta

- **Dificuldades para localizar ocorrências**: Buscar ocorrências de uso de `xpc_connection_get_audit_token` foi desafiador, tanto estática quanto dinamicamente.
- **Metodologia**: Frida foi usado para criar um hook na função `xpc_connection_get_audit_token`, filtrando chamadas que não se originavam de event handlers. No entanto, esse método se limitava ao processo com o hook e exigia uso ativo.
- **Ferramentas de análise**: Ferramentas como IDA/Ghidra foram usadas para examinar serviços Mach acessíveis, mas o processo era demorado e complicado por chamadas que envolviam o cache compartilhado do dyld.
- **Limitações de scripts**: As tentativas de criar scripts para analisar chamadas a `xpc_connection_get_audit_token` a partir de blocos `dispatch_async` foram dificultadas pela complexidade da análise dos blocos e das interações com o cache compartilhado do dyld.<sup>[[1]](#references)</sup>

## A correção <a href="#the-fix" id="the-fix"></a>

- **Problemas relatados**: Um relatório foi enviado à Apple detalhando os problemas gerais e específicos encontrados em `smd`.
- **Resposta da Apple**: A Apple corrigiu o problema em `smd` substituindo `xpc_connection_get_audit_token` por `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Natureza da correção**: A função `xpc_dictionary_get_audit_token` é considerada segura porque obtém o audit token diretamente da mensagem Mach associada à mensagem XPC recebida. No entanto, ela não faz parte da API pública, assim como `xpc_connection_get_audit_token`.
- **Ausência de uma correção mais ampla**: Ainda não está claro por que a Apple não implementou uma correção mais abrangente, como descartar mensagens que não correspondam ao audit token armazenado da conexão. A possibilidade de mudanças legítimas no audit token em determinados cenários (por exemplo, uso de `setuid`) pode ser um fator.
- **Estado atual**: O problema persiste no iOS 17 e no macOS 14, representando um desafio para quem busca identificá-lo e compreendê-lo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Encontrando caminhos de código vulneráveis na prática (2024–2025)

Ao auditar serviços XPC em busca dessa classe de bug, concentre-se na autorização realizada fora do event handler da mensagem ou simultaneamente ao processamento de respostas.

Indícios para triagem estática:
- Procure chamadas a `xpc_connection_get_audit_token` acessíveis a partir de blocos colocados em fila por meio de `dispatch_async`/`dispatch_after` ou de outras filas de trabalho executadas fora do handler da mensagem.
- Procure funções auxiliares de autorização que misturem estados por conexão e por mensagem (por exemplo, que obtenham o PID de `xpc_connection_get_pid`, mas o audit token de `xpc_connection_get_audit_token`).
- Em código NSXPC, verifique se as checagens são feitas em `-listener:shouldAcceptNewConnection:` ou, no caso de verificações por mensagem, se a implementação usa um audit token por mensagem (por exemplo, o dicionário da mensagem por meio de `xpc_dictionary_get_audit_token` em código de nível mais baixo).

Dicas para triagem dinâmica:
- Crie um hook para `xpc_connection_get_audit_token` e sinalize chamadas cuja pilha do usuário não inclua o caminho de entrega de eventos (por exemplo, `_xpc_connection_mach_event`). Exemplo de hook com Frida:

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

Observações:
- No macOS, instrumentar binários protegidos/da Apple pode exigir que o SIP esteja desativado ou um ambiente de desenvolvimento; prefira testar seus próprios builds ou serviços em espaço de usuário.
- Para condições de corrida no encaminhamento de respostas (Variante 2), monitore a análise simultânea de pacotes de resposta variando os tempos de `xpc_connection_send_message_with_reply` em relação aos de requisições normais e verificando se é possível influenciar o audit token efetivo usado durante a autorização.

## <span class="translation-source-anchor" id="primitives-de-exploração-que-provavelmente-serão-necessárias"></span><span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Primitivas de exploração das quais você provavelmente precisará

- Configuração com múltiplos remetentes (Variante 1): crie conexões com A e B; duplique o direito de envio da porta do cliente de A e use-o como porta do cliente de B, para que as respostas de B sejam entregues a A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Sequestro da resposta (variante 2): capture o direito de envio único da solicitação pendente de A (porta de resposta) e, em seguida, envie uma mensagem especialmente criada a B usando essa porta de resposta, para que a resposta de B chegue a A enquanto sua solicitação privilegiada está sendo analisada.

Isso exige a criação de mensagens mach de baixo nível para o bootstrap do XPC e os formatos de mensagem; consulte as páginas introdutórias sobre mach/XPC nesta seção para obter os layouts exatos dos pacotes e as flags.

## <span class="translation-source-anchor" id="useful-tooling"></span>Ferramentas úteis

- Inspeção de tráfego do XPC e inspeção dinâmica: gxpc (sniffer de XPC de código aberto) pode ajudar a enumerar conexões e observar o tráfego para validar configurações com múltiplos remetentes e a sincronização. Exemplo: `gxpc -p <PID> --whitelist <service-name>`.
- Interposição clássica do dyld para libxpc: faça a interposição em `xpc_connection_send_message*` e `xpc_connection_get_audit_token` para registrar os locais de chamada e as pilhas de execução durante testes de caixa-preta.



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Sector 7 – Não falem todos ao mesmo tempo! Elevação de privilégios no macOS por falsificação de audit token](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Sobre o conteúdo de segurança do macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

