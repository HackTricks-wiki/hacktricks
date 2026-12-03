# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Infraestrutura ofensiva e evasão de atribuição

{{#include ../banners/hacktricks-training.md}}

Um operador raramente obtém anonimato significativo com um único proxy. Campanhas reais constroem um **grafo de separação**: o operador acessa um nó de acesso, nós de trânsito ocultam esse nó da saída, redirecionadores protegem o C2 real e nomes descartáveis apontam para a borda pública.

Use o [Catálogo de técnicas de acesso anônimo à Internet](anonymous-internet-access-techniques.md) para consultar uma visão padronizada dos prós, contras, implantação e detecção de cada caminho. Esta página aprofunda a composição da infraestrutura adversária.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

O último endereço visto por um alvo é, portanto, evidência de um caminho, não prova de quem estava no teclado. O MITRE mapeia os principais componentes para Adquirir infraestrutura (T1583), Comprometer infraestrutura (T1584), Proxy (T1090), Resolução dinâmica (T1568) e Serviço Web (T1102).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Classes de infraestrutura

| Classe | Por que um agente a utiliza | Exposição duradoura | Melhor ponto de pivô para o defensor |
|---|---|---|---|
| VPS/nuvem alugado | Rápido, previsível, roteável e fácil de reconstruir | histórico de locatário, faturamento, console, login de origem e imagens | eventos da conta/plano de controle e impressão digital recorrente do servidor |
| VPN comercial/Tor | Grande conjunto de saídas compartilhadas; sem administração de servidores | visibilidade do provedor/nó de guarda e temporização de ponta a ponta | comportamento do destino, evidências nos endpoints e correlação de fluxos |
| Proxy residencial/móvel | ASN de consumidor e plausibilidade geográfica | registros do corretor/cliente; comportamento de proxyware ou de host infectado | deslocamento impossível, protocolos de proxy e rotatividade de endereços por sessão |
| Servidor/roteador/IoT comprometido | Aproveita a reputação e a jurisdição da vítima | implante, fluxo de gerenciamento e controlador upstream recorrente | telemetria do dispositivo e topologia ORB, não um único IP de saída |
| CDN/redirector | Separa a borda pública do C2 de back-end | gramática TLS/HTTP, certificado, roteamento e artefatos de contas na nuvem | correlação entre borda e origem e agrupamento por formato das solicitações |
| Serviço web legítimo | Mistura-se ao tráfego permitido do GitHub, da nuvem e das redes sociais | token de API, identificadores de locatário/objeto e linhagem incomum de processos | processo no endpoint mais semântica de serviço/API |
| Caminho físico/celular/satélite | Altera a origem física aparente | registros de radiofrequência, operadora, assinante, dispositivo e localização | evidências de rádio/físicas e de rede combinadas |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Redes operacionais de caixas de retransmissão

Uma **rede ORB** é uma frota gerenciada de proxies usada como serviço intermediário. A Mandiant as divide em redes provisionadas de servidores alugados, redes não provisionadas de roteadores/IoT comprometidos e redes híbridas. Uma topologia madura tem quatro funções lógicas:<sup>[[2]](#references)</sup>

1. **Servidor de administração (ACOS):** mantém inventário, credenciais, integridade e políticas de roteamento.
2. **Nó de acesso/retransmissão:** autentica clientes ou operadores; é a entrada estável para uma malha em constante mudança.
3. **Nós de travessia:** um ou mais sistemas alugados ou comprometidos retransmitem conexões opacas.
4. **Nó de saída/preparação:** apresenta o endereço de origem final a alvos de reconhecimento, exploração ou C2.

A malha pode selecionar saídas por país, ASN, latência ou disponibilidade e alternar nós com problemas de integridade. Vários grupos de ameaças podem alugar a mesma rede. A Mandiant observou que um endereço IPv4 permaneceu associado a alguns ORBs por apenas 31 dias; por isso, recomenda tratar a **rede como uma entidade em evolução semelhante a um agente**, em vez de bloquear uma lista desatualizada de IPs.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>O que isso proporciona — e o que revela

- O alvo vê uma saída que pode estar geograficamente próxima e aparentar ser residencial.
- A saída vê o alvo e o salto anterior, mas não necessariamente o operador.
- O serviço de acesso vê o cliente e a solicitação de rota. Uma malha gerenciada de forma independente pode manter o cliente separado das saídas, mas cria um registro poderoso da contraparte.
- Portas repetidas, ordem de handshake, banners de servidor, certificados, períodos de disponibilidade e relações com controladores podem expor a frota mesmo quando os IPs mudam.
- Um roteador comprometido muitas vezes não dispõe de telemetria de endpoint, mas seu provedor de internet ainda tem dados de assinantes e de fluxo; uma apreensão revela artefatos de implante/configuração.

{% hint style="info" %}
Para um exercício autorizado, reproduza a topologia usando VMs ou roteadores pertencentes à organização e mantenha o mapa de atribuição do controlador. Não recrute proxies abertos nem dispositivos de terceiros. O [guia do laboratório](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) cria a mesma estrutura de saltos visível para o defensor sem vitimar um intermediário.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Redes de proxy residencial e móvel

Os serviços de proxy residencial atribuem sessões a endereços de banda larga de consumidores; os proxies móveis saem por meio de pools de NAT de operadoras. A oferta pode vir de dispositivos expressamente inscritos, SDKs/programas de proxy incorporados em aplicativos de consumo, revendedores ou malware. Essas origens não são equivalentes: a falta de consentimento informado transforma um serviço de privacidade em infraestrutura comprometida.

Os modos de rotação afetam a detecção:

- **rotação por solicitação** causa mudanças rápidas de IP e ASN/geografia enquanto a identidade das camadas superiores permanece estável;
- **sessões persistentes** mantêm uma saída por minutos ou horas, assemelhando-se às de um assinante comum;
- **gateways de conexão reversa** expõem ao cliente um único endpoint de corretor e escolhem as saídas internamente;
- **pools móveis** colocam muitos assinantes legítimos atrás de um pequeno conjunto de endereços NAT de operadoras, tornando oneroso bloquear um IP.

Os defensores devem correlacionar o IP com a sessão autenticada, a impressão digital de TLS/cliente, a ordem HTTP, o cookie do dispositivo e o comportamento. Um login supostamente local em uma rede residencial, seguido por outro país enquanto todos os recursos das camadas superiores permanecem idênticos, é um indício mais forte do que a reputação, por si só. Por outro lado, o compartilhamento de endereços e a alternância entre antenas móveis geram mudanças legítimas; portanto, nunca trate a classificação residencial/de proxy como um veredito.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Planos de controle de proxyware e sobreposição de revendedores

Não modele um pool residencial como uma lista simples de saídas. A análise do ecossistema IPIDEA revelou um **plano de controle de dois níveis** reutilizável: um SDK incorporado primeiro envia metadados do dispositivo/inscrição a um domínio de Nível Um e recebe informações de agendamento, além de pares IP:porta de `connect`/`proxy` do Nível Dois. O nó consulta periodicamente a porta connect do Nível Dois em busca de uma tarefa codificada, abre uma segunda conexão com a porta proxy correspondente e retransmite os bytes fornecidos ao destino solicitado. SDKs e marcas de proxy aparentemente diferentes tinham domínios de descoberta separados, mas convergiam para uma infraestrutura compartilhada de Nível Dois e pools de saída sobrepostos por meio de propriedade comum e relações com revendedores.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Isso proporciona pontos de investigação mais duradouros do que um bloco de IPs residenciais:<sup>[[13]](#references)</sup>

- um processo inesperado de utilitário, VPN, jogo ou dispositivo incorporado envia um ID estável do dispositivo/chave do cliente e recebe uma lista de servidores que muda;
- o endpoint consulta um IP direto numa porta incomum e, em seguida, conecta-se a outra porta no mesmo endereço imediatamente antes de abrir um novo socket de destino;
- várias marcas aparentes compartilham endereços da Camada Dois, gramática de protocolo, código de SDK ou sobreposição de nós de saída;
- aplicações distintas que contatam domínios diferentes da Camada Um recebem endereços do mesmo conjunto da Camada Dois.

A sobreposição também limita a atribuição: encontrar um IP no conjunto anunciado por um fornecedor não permite determinar qual revendedor, cliente ou agente de ameaça o utilizou no momento relevante. Preserve os carimbos de data e hora dos fluxos, a linhagem dos processos, os corpos das respostas da Camada Um e os identificadores de tarefas da Camada Dois.<sup>[[13]](#references)</sup> Em um exercício autorizado, emule essa hierarquia apenas com endpoints pertencentes à organização; nunca inscreva dispositivos de consumidores nem serviços de proxyware de terceiros.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Cadeias de proxy com vários saltos

O MITRE distingue proxies externos de **proxies com vários saltos (T1090.003)**. A propriedade importante não é a quantidade de saltos, mas a separação de conhecimento e administração.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

Se uma parte operar A e B, os registros compartilhados ou o tempo dos fluxos podem reconstruir o circuito. Adicionar VPNs comerciais sequenciais ao mesmo endpoint/conta pode aumentar a latência, mas mantém em comum as evidências de identidade, pagamento e tempo. O Tor reduz esse problema com relays selecionados independentemente e um design de cliente compartilhado, mas uma rede interativa de baixa latência não pode garantir resistência a um observador que monitore as duas extremidades.

As falhas comuns incluem desvios de DNS ou IPv6, aplicações que abrem seus próprios sockets, tráfego de gerenciamento que chega diretamente aos relays, atividade sincronizada, reutilização de chaves SSH e acesso a contas que permitem identificar o usuário. A verificação correta é um teste de falha: pare cada relay, um de cada vez, e demonstre que a carga de trabalho não consegue recorrer a um caminho sem criptografia.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Colapso do túnel e vazamento a montante

Uma arquitetura de relay costuma ser mais fácil de atribuir quando falha. A Unit 42 documentou um caminho de espionagem em várias camadas que usava VPSs voltados às vítimas, VPSs de relay, proxies residenciais, Tor e outros serviços de proxy; quando um túnel era omitido ou colapsava, a infraestrutura oculta a montante conectava-se diretamente aos sistemas de relay e aos voltados às vítimas. A mesma investigação também usou um certificado X.509 brevemente exposto na infraestrutura a montante como pivô entre camadas.<sup>[[14]](#references)</sup>

Mantenha o **plano de dados** (`victim <-> exit`) separado do **plano de controle** (`operator/upstream -> relay administration`). Mantenha registros de ingresso e autenticação em cada camada sob seu controle, históricos de certificados e conexões malsucedidas de curta duração — não apenas sessões C2 bem-sucedidas. Uma origem que só aparece durante interrupções dos relays ou administra diretamente vários nós voltados às vítimas é uma candidata mais forte a origem a montante do que um nó de saída comum, mas seu ASN/geolocalização ainda é uma hipótese, não uma prova da identidade do operador.

Um laboratório autorizado deve fazer com que a carga de trabalho falhe de forma segura. Para uma carga de trabalho isolada em um namespace de rede Linux, a primeira rota deve usar o túnel; depois de removê-lo, tanto a solicitação quanto a consulta de rota devem falhar, em vez de selecionar a conexão física de saída:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Repita o teste para DNS e IPv6 e em cada limite de relay. Se alguma sondagem for bem-sucedida, registre a interface/endereço de origem efetivo antes de corrigir o roteamento por política ou o firewall; essa observação é o vazamento de atribuição que um investigador veria.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Camadas de redirecionadores e modelagem de tráfego

Um **redirecionador** público aceita tráfego que corresponde a uma gramática específica da operação e o encaminha para um servidor de equipe protegido. Todo o restante pode ser rejeitado ou receber conteúdo inofensivo.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Várias camadas limitam a exposição: a perda de um domínio público não precisa expor o servidor da equipe. As CDNs acrescentam capacidade anycast e um domínio externo confiável, mas a conta da CDN e os logs de borda tornam-se pontos de atribuição. Impressões digitais TLS, históricos de certificados, caminhos/ordem de cabeçalhos distintos, tamanhos de resposta, comportamento de redirecionamento e listas de permissões da origem podem agrupar frentes supostamente não relacionadas.

Para detecção, registre os campos do proxy reverso antes da normalização, compare SNI/Host/authority, inspecione combinações raras de cabeçalhos, agrupe corpos de resposta e impressões digitais TLS e pesquise sobreposições de configuração nos logs de auditoria de nuvem/CDN. Para equipes vermelhas autorizadas, evite copiar uma marca real ou colocar a coleta de credenciais por trás de um terceiro não relacionado.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Fronting de domínio e fronting sem domínio

No **fronting de domínio clássico (T1090.004)**, a conexão TLS anuncia um domínio de frente permitido no SNI, enquanto o `Host` HTTP criptografado ou o `:authority` HTTP/2 solicita um domínio de back-end diferente. Uma CDN cooperante encaminha com base no valor interno. Um observador da rede sem descriptografia TLS vê a frente; a CDN vê ambos os valores e a origem. Nas variantes sem domínio, o SNI pode estar vazio enquanto outro campo de encaminhamento seleciona o destino.<sup>[[4]](#references)</sup>

Isso não é uma imitação mágica: só funciona quando o intermediário permite intencionalmente ou por acidente a incompatibilidade e sabe encaminhar o nome interno. Os principais provedores restringiram o fronting entre contas. O Encrypted ClientHello (ECH) altera o que um observador no caminho pode ver, mas não apaga os registros da CDN, do endpoint nem da aplicação.

Os pontos de detecção incluem:

- ancestralidade dos processos no endpoint e destino inesperado para aquele aplicativo;
- incompatibilidade entre SNI e autoridade HTTP, quando a inspeção TLS é legal e está disponível;
- logs da CDN mostrando um tenant/domínio de frente encaminhando para outra autoridade/origem;
- sessões incomumente longas ou periódicas com um serviço normalmente interativo;
- tamanhos e cadência estáveis de fluxos criptografados em diferentes domínios de frente.

O laboratório seguro simula a incompatibilidade de encaminhamento em um proxy reverso próprio; não abusa de uma CDN pública.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Resolução dinâmica: DDNS, DGA e fast flux

A resolução dinâmica desvincula um serviço lógico de uma infraestrutura fixa:

- **DDNS:** um cliente autenticado atualiza um nome estável após a mudança de seu endereço.
- **DGA:** o endpoint deriva nomes de domínio de uma semente, geralmente baseada no tempo ou em uma chave, mas às vezes em conteúdo público mutável; o operador configura o DNS para o nome ativo.<sup>[[17]](#references)</sup>
- **Fast flux:** um nome retorna um conjunto de endereços comprometidos/de proxy que muda rapidamente, muitas vezes com TTLs baixos.
- **Double flux:** tanto os endereços do serviço quanto os dos servidores de nomes autoritativos são rotacionados, ocultando também a camada de controle.

Fast flux é um padrão de distribuição de carga usado de forma adversarial, não apenas “muitas respostas DNS”. Evidências mais robustas combinam TTL baixo, grande número de endereços únicos, ampla dispersão de ASN/geográfica, curta duração dos nós, comportamento repetido da aplicação e histórico de registro suspeito. As CDNs compartilham legitimamente várias dessas propriedades. A MITRE recomenda correlacionar o comportamento do DNS com o processo e as conexões subsequentes.<sup>[[5]](#references)</sup>

Um DGA pode ser detectado por meio da entropia lexical, de padrões de consoantes e dígitos, de surtos de NXDOMAIN, de domínios vistos pela primeira vez de forma sincronizada e do contexto do processo. DGAs baseados em listas de palavras e modelos generativos contornam regras simples de entropia, tornando mais importantes o agrupamento temporal em toda a frota e a linhagem dos endpoints.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Semente de imagem mutável para um DGA baseado em lista de palavras

Um DGA não precisa depender do tempo. Um loader busca uma página pública de canal do Telegram, lê o `src` do elemento `tgme_page_photo_image`, baixa a imagem do perfil e calcula o hash dos **últimos 50 bytes do arquivo** , em vez dos pixels decodificados. Quatro sementes de hash selecionam um adjetivo, um substantivo, um verbo e um número. Alterar a imagem modifica o nome DNS derivado sem distribuir um novo cliente. Mantenha exatamente os mesmos bytes da imagem baixada e a mesma ordem da lista de palavras em ambos os lados; recodificar a imagem ou reordenar uma lista produz nomes diferentes.<sup>[[17]](#references)</sup>

Com as listas de palavras recuperadas do cliente, isso reproduz a etapa de seleção do nome. O hash byte a byte da fonte usa um acumulador de 64 bits, o multiplicador `0x1000193` e sementes separadas para cada componente:<sup>[[17]](#references)</sup>

<details>
<summary>Reproduzir a seleção do nome baseado em lista de palavras e semente de imagem</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

Ao contrário de um [resolvedor dead-drop](#web-services-and-dead-drop-resolvers) que publica o próprio endpoint, aqui o objeto público fornece apenas uma semente mutável; o cliente deriva o endpoint localmente.

Em seguida, o nome gerado é consultado para obter um registro TXT de DNS por meio de `https://dns.google/resolve?name=<domain>&type=TXT`. O cliente decodifica em Base64 o campo `data` da resposta JSON, verifica uma assinatura Ed25519 com sua chave pública incorporada e só então descriptografa o comando com AES-ECB. O texto simples observado começa com um seletor de método e uma URL para um payload criptografado. A verificação da assinatura significa que a mera existência de um registro TXT resolvível não basta para fornecer tarefas aceitas.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Domínios comprometidos e shadowing de domínio

Um agente pode sequestrar uma conta de registrador/DNS, assumir o controle de um subdomínio abandonado ou adicionar registros sob um domínio que, de resto, é respeitável. O **shadowing de domínio** preserva o domínio raiz legítimo, enquanto grandes quantidades de subdomínios controlados pelo atacante apontam para hosts de entrega ou C2 que mudam. Isso se aproveita da idade e da reputação do domínio e pode escapar do bloqueio de todo o domínio.<sup>[[6]](#references)</sup>

Os defensores precisam de logs de auditoria do registrador e do DNS autoritativo, MFA, bloqueios de registro/registrador, alertas para novas delegações, tokens de API e servidores de nomes, monitoramento de transparência de certificados e um inventário dos recursos de nuvem referenciados pelo DNS. Investigue a resolução e o histórico de certificados de um subdomínio independentemente da reputação do domínio raiz.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Serviços Web e resolvedores dead-drop

Um **resolvedor dead-drop (T1102.001)** armazena um ponteiro codificado para o C2 atual em uma publicação, perfil, documento, repositório ou objeto de nuvem legítimos, ou em um campo de blockchain. O malware busca o objeto público, decodifica um domínio/IP e contata o próximo estágio. Variantes bidirecionais trocam comandos ou arquivos por meio das APIs dos serviços.<sup>[[7]](#references)</sup>

Uma variação específica de resolvedor do GitHub usa a API de pesquisa de Issues somente quando um canal autenticado do repositório falha. O cliente procura problemas que correspondam à data atual, ao repositório e ao tipo de problema, acessa a URL de comentários de cada problema e extrai o texto cifrado entre os marcadores `<!--` e `-->`. Após a descriptografia por host, derivada da data, campos como `Owner`, `LicRepo` e `LicToken` substituem o proprietário, o caminho e o token do repositório primário. Isso permite ao operador alternar credenciais e endpoints sem substituir o cliente; o comentário do problema funciona como resolvedor, enquanto os arquivos do repositório permanecem como canal de instruções.<sup>[[15]](#references)</sup>

Uma variante para Android seleciona uma de duas páginas públicas do Telegram na inicialização e extrai o texto cifrado entre duas ocorrências de um marcador incorporado ao APK. Ela decodifica o valor em Base64URL e o descriptografa com AES-128-CBC: os primeiros 16 bytes de `SHA-256(marker)` são a chave e os 16 bytes restantes são o IV. O texto simples é a URL base real do C2, não a URL da página do Telegram. Preserve o conteúdo da página e o marcador exato ao reproduzir a resolução; alterar a página pública muda o endpoint sem precisar recompilar o APK.<sup>[[16]](#references)</sup>

Isso proporciona resiliência e oculta o C2 de back-end da análise estática do binário. Também cria identificadores estáveis de objeto, locatário, repositório, API e padrões de acesso. Os defensores devem correlacionar:

1. o processo que se conectou ao serviço;
2. o caminho/objeto exato da API e o hash da resposta;
3. a atividade de decodificação ou processamento de strings;
4. a nova conexão de saída pouco depois; e
5. comportamento idêntico em outros pontos da frota.

Bloquear todo o GitHub, armazenamento em nuvem ou redes sociais raramente é viável. Políticas de saída cientes dos serviços e correlação no nível do processo são mais eficazes do que o bloqueio baseado apenas em domínio.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Personas, contas e compartimentos de aquisição

O anonimato da infraestrutura falha quando uma persona, um e-mail de recuperação, telefone, meio de pagamento, navegador ou IP administrativo conecta compartimentos. Operações ligadas a Estados cultivam perfis sociais, identidades de e-mail e contas na nuvem muito antes de usá-los; o ATT&CK registra isso como Establish Accounts (T1585), incluindo as sub-técnicas de redes sociais, e-mail e nuvem.<sup>[[8]](#references)</sup>

Um defensor ou investigador constrói um grafo a partir de:

- horário de criação e do primeiro login, localidade, fuso horário e jornada de trabalho;
- campos de recuperação, dispositivos de MFA, documentos de identidade e meios de pagamento;
- impressões digitais de navegador/TLS e histórico da rede de origem;
- reutilização de avatar, proveniência de imagens, estilo de escrita e crescimento da rede social;
- registrante de domínio, servidor de nomes, certificado, ID de analytics ou commit de repositório compartilhados;
- ações no plano de gerenciamento que contornam a arquitetura de retransmissão pública.

Para uma equipe vermelha autorizada, as personas sintéticas devem ser documentadas junto ao controlador do exercício, usar canais de recuperação/pagamento pertencentes à organização, evitar se passar por pessoas reais não envolvidas e ter uma desativação planejada. O SOC pode permanecer às cegas; a operação não pode ficar sem prestação de contas.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Padrões compostos emergentes para modelagem de ameaças

Os exemplos a seguir são **composições orientadas por defensores**, não afirmações de que um agente conhecido tenha implantado cada projeto exato. Eles combinam elementos básicos já observados e são hipóteses úteis para equipes roxas.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Comando assimétrico unidirecional

Os comandos chegam por uma fonte pública, de difusão ou somente de acréscimo, enquanto os resultados saem por um canal não relacionado, após um atraso. Entre os exemplos desse elemento básico estão a comunicação unidirecional por serviços web e os dead drops. A separação impede que um único fluxo pareça bidirecional e dificulta a correlação simples entre solicitação e resposta.<sup>[[9]](#references)</sup>

**Detecção:** preserve os registros de leitura no nível do objeto e, em seguida, correlacione alterações no estado dos processos com transferências de saída posteriores, em uma janela mais ampla. Procure um processo raro que leia o mesmo objeto público, mesmo quando não houver resposta imediata.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Promoção de canal em várias etapas

Uma primeira etapa discreta faz o inventário e promove apenas os sistemas selecionados para um canal não relacionado de segunda etapa. O segundo endpoint, protocolo e processo podem não compartilhar nenhuma infraestrutura com o primeiro. Isso limita a exposição da infraestrutura de alta capacidade e é modelado explicitamente como ATT&CK T1104.<sup>[[10]](#references)</sup>

**Detecção:** correlacione `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; não encerre o incidente após bloquear o primeiro domínio.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Tradução de retransmissão entre protocolos

Saltos diferentes traduzem HTTPS, QUIC, WebSocket, DNS, SSH ou uma API de fila de mensagens, em vez de encaminhar pacotes de forma transparente. A tradução elimina uma única impressão digital de protocolo de ponta a ponta, mas cria gateways com padrões característicos de tempo, armazenamento em buffer e conversão semântica. O encapsulamento de protocolo (T1572) pode ser combinado com proxies e falsificação de serviços.<sup>[[11]](#references)</sup>

**Detecção:** procure hosts de gateway que recebam um protocolo e iniciem outro, com comportamento de bytes/tempo estreitamente correlacionado; compare a finalidade do endpoint com o protocolo efetivamente transportado.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Ativação passiva em dispositivos de borda

Em vez de emitir sinais periódicos, um implante monitora o tráfego que já chega a um roteador/VPN e é ativado apenas por um valor mágico, um padrão de porta de origem ou um token autenticado. O tráfego normal continua chegando ao serviço legítimo. O ATT&CK chama isso de Traffic Signaling (T1205), com exemplos documentados de dispositivos de rede e de APTs.<sup>[[12]](#references)</sup>

**Detecção:** integridade do firmware/arquivo, captura de pacotes brutos durante uma busca autorizada, filtros de soquete inesperados e comportamento diferencial do serviço. A ausência de um sinal periódico não prova que um dispositivo de borda esteja limpo.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Rotação de origens sem servidor e efêmeras

Uma interface frontal mantém uma identidade lógica estável, enquanto funções/contêineres de curta duração processam etapas individuais em várias regiões/contas. Isso reduz o tempo de permanência em disco e o uso de IPs de origem fixos, mas os registros de criação no plano de controle, imagem/camada, função, segredo, ID de solicitação e faturamento passam a formar o grafo duradouro.

**Detecção:** retenha os registros de auditoria e de invocação da nuvem fora da carga de trabalho; agrupe modelos de implantação, funções, chaves de ambiente e relações entre a interface frontal e as origens.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Diversidade de camadas de privacidade

Uma operação pode evitar deliberadamente uma cadeia homogênea: por exemplo, um canal usa um retransmissor alugado, o direcionamento usa um objeto público, a saída vem de um link celular de um laboratório próprio e a administração usa uma rede de outra organização. Isso reduz o valor de comprometer um único provedor, mas aumenta os riscos de correlação temporal entre camadas e de erros operacionais.

**Detecção:** construa cronologias da campanha combinando dados de sensores de identidade, DNS, SaaS, rede e nuvem. Procure transições de estado sincronizadas, em vez de indicadores idênticos.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Dead drops descentralizados ou em registros de transparência

Um agente pode inserir um pequeno ponteiro criptografado em qualquer sistema público durável de acréscimo apenas, armazenamento endereçado por conteúdo ou feed semelhante a um registro de transparência. O objeto público é resiliente, mas seu hash exato de índice/conteúdo e o comportamento de consulta periódica do cliente tornam-se identificadores estáveis.

**Detecção:** registre os identificadores completos de API/objeto e os hashes das respostas; alerte sobre processos fora do padrão que consultem objetos imutáveis e, em seguida, decodifiquem dados ou estabeleçam novas conexões.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Operações com armazenamento e encaminhamento atrasados

O C2 interativo cria uma forte correlação temporal. Um projeto com armazenamento e encaminhamento agrupa tarefas criptografadas e retorna os resultados minutos ou horas depois, por meio de outra fila ou transferência física. Ele sacrifica a capacidade de resposta em troca de uma correlação temporal ponta a ponta mais fraca.

**Detecção:** amplie as janelas de correlação, modele o acesso periódico às filas e examine a preparação nos endpoints. O agrupamento desloca o sinal da temporização dos pacotes para o comportamento programado de processos/arquivos; não o apaga.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Revisão do projeto: pense em observadores

Para cada caminho, preencha esta tabela antes da implantação e depois da coleta:

| Camada | Vê a origem? | Vê o destino? | Vê o conteúdo? | Identificadores estáveis | Responsável pela retenção/questões jurídicas |
|---|---:|---:|---:|---|---|
| rede local/operadora | | | | | |
| serviço de entrada/acesso | | | | | |
| operador(es) de trânsito | | | | | |
| exit/redirector/CDN | | | | | |
| DNS autoritativo/registrador | | | | | |
| alvo | | | | | |
| provedor da conta/pagamento | | | | | |

Se um único provedor comum puder preencher todas as colunas, a arquitetura oferece ocultação em relação ao alvo, mas não uma separação robusta. Se nenhum controlador interno puder vincular a atividade a um trabalho específico, a arquitetura não é adequada para operações profissionais de red team.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [MITRE ATT&CK — Adquirir infraestrutura (T1583), comprometer infraestrutura (T1584) e proxy (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — Atores de espionagem com vínculos à China usam redes ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Proxy de múltiplos saltos (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Encaminhamento de domínio (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — DNS Fast Flux (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Comprometer infraestrutura: domínios (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Serviço web: resolvedor de dead drop (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Criar contas (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Serviço web: comunicação unidirecional (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Canais em várias etapas (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Tunelamento de protocolo (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Sinalização de tráfego (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Desarticulando a maior rede de proxy residencial do mundo](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — As campanhas das sombras: revelando a espionagem global](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - Campanha Blinder Tunnel tem como alvo a infraestrutura iraquiana](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: a IA criou as sobreposições. As vítimas perdem seus PINs](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Truques do passado implantados por meio de binários assinados do ChatGPT e Claude](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
