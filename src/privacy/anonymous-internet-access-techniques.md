# <span class="translation-source-anchor" id="anonymous-internet-access-technique-catalog"></span>Catálogo de técnicas de acesso anônimo à Internet

{{#include ../banners/hacktricks-training.md}}

Este é o inventário canônico de caminhos de acesso. Ele abrange **famílias** de protocolos e operações, não todos os nomes de fornecedores. Nenhum caminho pela Internet garante anonimato: evidências de contas, navegador, endpoint, horário, pagamento, plano de controle da nuvem e presença física podem comprometer uma rota aparentemente perfeita.

Cada entrada usa os mesmos campos. “Procedimento” significa uma implantação legal ou uma emulação em laboratório próprio. Quando a técnica real depende de comprometer um roteador, roubar acesso ou abusar de um intermediário que não consentiu, a reprodução substitui esses elementos por sistemas pertencentes ao exercício.

## <span class="translation-source-anchor" id="coverage-matrix"></span>Matriz de cobertura

| Família | O destino vê | Propriedade mais forte | Velocidade | Tratamento |
|---|---|---|---|---|
| NAT compartilhado/CGNAT | endereço público compartilhado | ambiguidade entre assinantes | alta | implantável |
| VPN, VPS, proxy SOCKS/HTTP/SSH | endereço do relay | separação rápida do endereço de origem | alta | implantável |
| Relay de múltiplos saltos/dividido, MASQUE | proxy final | divisão de conhecimento ou túnel de IP completo | alta/moderada | implantável com relays confiáveis |
| Tor, bridge, serviço onion | identidade do exit ou onion | caminho entre várias partes e navegador comum | moderada | implantável |
| I2P, GNUnet, mixnet | peer/gateway da overlay | resistência de overlay ou a análise temporal | baixa/variável | específico da aplicação |
| OHTTP/ODoH, Private Relay | gateway/saída | particionamento da origem/requisição | alta | somente aplicações compatíveis |
| Wi-Fi público, roteador de viagem | endereço do local/túnel | mudança de localização/caminho de acesso | alta | requer permissão |
| Celular/eSIM, satélite | endereço da operadora/provedor | uplink físico independente | alta/variável | observado pela assinatura/operadora |
| Navegador remoto/host de salto | espaço de trabalho remoto | separação de endpoint e saída | alta | implantável |
| Proxy residencial/móvel | endereço de rede de consumidor/operadora | aparência de rede de consumidor | alta | consentimento/proveniência são críticos |
| ORB/relay comprometido | endereço de outra vítima | ocultação da origem e reputação emprestada | alta | reprodução somente em laboratório próprio |
| CDN/fronting/redirecionador | endereço de front da CDN | protege a infraestrutura de back-end | alta | requer aprovação do provedor/proprietário |
| Fast flux/DGA/dead drop | nó/serviço rotativo | resistência à descoberta da infraestrutura | variável | reprodução somente em laboratório próprio |
| Drop/vizinho mais próximo | endereço local adjacente ao alvo | atravessa fronteira geográfica/de rede | alta | somente em laboratório no local próprio |
| Store-and-forward/offline | gateway ou receptor físico | reduz a vinculação temporal interativa | baixa | específico da aplicação |
| Transporte plugável/de refração | entrada do Tor ou proxy de desvio cooperante | alcance resistente à censura | variável | cliente compatível ou laboratório de pesquisa |
| Gateway IPFS/PIR/buscador remoto | gateway ou serviço da aplicação | particionamento de publicador/consulta/requisição | variável | somente aplicação delimitada |
| Anycast/QUIC/MPTCP | intermediário estável ou múltiplos subfluxos | rendezvous e continuidade da sessão | alta | disponibilidade, não anonimato |
| Executor de automação CI/CD | endereço do executor hospedado | saída descartável e atribuível | alta | somente fluxo de trabalho próprio |
| Primeiro salto local não IP | gateway da organização | remove a pilha de Internet do sensor | baixa | implantação aprovada pelo proprietário |

## <span class="translation-source-anchor" id="direct-shared-nat-and-carrier-grade-nat"></span>NAT compartilhado direto e NAT de nível de operadora

**Mecânica:** vários usuários compartilham um endereço público; o provedor de acesso mapeia os endereços e as portas do lado do assinante para a tupla pública.

**Prós:** rápido; sem cliente especial; o IP do lado do destino, por si só, pode identificar apenas uma residência, local ou conjunto de endereços de uma operadora.

**Contras:** o provedor pode reter mapeamentos de assinante/porta/horário; contas e impressões digitais continuam existindo; outros usuários podem prejudicar a reputação do endereço.

**Procedimento:** (1) confirme se o acesso autorizado usa NAT/CGNAT; (2) registre o IP público exato e a porta de origem em um endpoint próprio; (3) mantenha as identidades da aplicação separadas; (4) não trate o endereçamento compartilhado como um controle de privacidade; (5) use um caminho mais forte se o ISP não puder conhecer os destinos.

**Detecção:** os destinos devem reter a porta de origem e o horário preciso, não apenas o IP. Os provedores correlacionam logs de alocação NAT; investigadores juntam evidências de conta/dispositivo/navegador.

## <span class="translation-source-anchor" id="commercial-vpn"></span>VPN comercial

**Mecânica:** uma conexão criptografada de túnel completo termina na VPN; os destinos veem sua saída. Normalmente, a VPN consegue associar a origem, os horários e os destinos.

**Prós:** rápida; simples; protege contra observação passiva local; saídas estáveis ou compartilhadas; boa para saída controlada de red team.

**Contras:** confiança concentrada; telemetria de cobrança/login; falhas de kill switch/DNS/IPv6; saídas compartilhadas são frequentemente bloqueadas por reputação.

**Procedimento:** (1) identifique o provedor, proprietário, jurisdição, retenção e política de avaliação; (2) instale o cliente oficial assinado; (3) habilite túnel completo, modo sempre ativo e comportamento de bloqueio em caso de falha; (4) direcione DNS e IPv6 de forma deliberada; (5) verifique o IPv4/IPv6/DNS observado em um endpoint próprio; (6) pare/reconecte o túnel e confirme que não há fallback em texto não criptografado.<sup>[[1]](#references)</sup>

**Detecção:** as redes locais veem um fluxo longo e criptografado para a infraestrutura da VPN; os provedores têm registros de autenticação/conexão; os destinos usam ASN/reputação junto com correlação de conta, TLS/navegador e comportamento.

## <span class="translation-source-anchor" id="self-hosted-vpn-or-rented-vps-egress"></span>VPN auto-hospedada ou saída por VPS alugado

**Mecânica:** o operador controla um gateway WireGuard/OpenVPN ou encaminha o tráfego por um servidor alugado.

**Prós:** alta velocidade previsível; endereço fixo que pode ser incluído em listas de permissões; logs/firewall personalizados; bom controle de incidentes.

**Contras:** conjunto de anonimato pequeno; inquilino da nuvem, pagamento, login de origem, API e histórico da imagem vinculam o operador; um servidor novo e distinto é fácil de agrupar.

**Procedimento:** (1) crie um projeto de organização específico para o engagement; (2) provisione uma imagem compatível e um endereço fixo; (3) restrinja a administração a gerenciamento baseado em MFA/chaves; (4) configure a saída de túnel completo e o DNS; (5) permita somente destinos dentro do escopo, quando viável; (6) teste o comportamento diante de vazamentos/falhas; (7) retenha os registros de auditoria do controlador; (8) destrua as credenciais e os recursos durante a desmontagem.

**Detecção:** correlacione ASN de hospedagem, endereço visto pela primeira vez, impressão digital de certificado/serviço e comportamento de varredura; os proprietários da nuvem usam logs do plano de controle, console, cobrança e fluxo.

## <span class="translation-source-anchor" id="http-connect-socks-and-ssh-forwarding"></span>Encaminhamento HTTP CONNECT, SOCKS e SSH

**Mecânica:** uma aplicação pede a um proxy que abra um fluxo TCP; SOCKS também pode transmitir resolução de nomes e UDP, dependendo da versão; SSH encaminha fluxos dentro de uma única sessão criptografada.

**Prós:** leve; por aplicação; rápido; útil para encadeamento e acesso a redes segmentadas.

**Contras:** as aplicações podem ignorá-lo; o DNS pode vazar; o proxy vê os endpoints adjacentes; o estado do navegador permanece; proxies abertos podem ser armadilhas ou sistemas comprometidos.

**Procedimento:** (1) implante o proxy em um host próprio; (2) exija autenticação e restrinja a origem/o destino; (3) configure um perfil de aplicação descartável; (4) assegure a resolução remota de DNS quando necessário; (5) verifique com um endpoint próprio de DNS/HTTP; (6) bloqueie a saída direta para a carga de trabalho; (7) inspecione e alterne as credenciais do proxy.

**Detecção:** identifique processos com capacidade de túnel, negociação CONNECT/SOCKS, sessões SSH longas e destinos incompatíveis com a aplicação; os logs do proxy reconstroem os fluxos.

## <span class="translation-source-anchor" id="url-rewriting-web-proxy-and-browser-proxy-extension"></span>Proxy web com reescrita de URL e extensão de proxy para navegador

**Mecânica:** um site busca um destino e reescreve links/formulários usando sua própria origem, ou uma extensão direciona as requisições do navegador a um proxy. O destino vê o serviço, enquanto o serviço pode ver o texto não criptografado após o término do TLS e injetar ou reter conteúdo.

**Prós:** sem cliente para todo o sistema; rápido para navegação simples; funciona onde não é possível instalar uma VPN.

**Contras:** o proxy pode ler credenciais/conteúdo, reescrever downloads e criar impressões digitais dos usuários; scripts/WebSockets/downloads podem ignorá-lo; a extensão do navegador tem privilégios amplos; conjunto de anonimato pequeno e bloqueios frequentes.

**Procedimento:** (1) use somente um proxy operado pela organização para testes autorizados; (2) isole-o em um navegador descartável sem contas pessoais; (3) proíba a inserção de senhas e downloads sensíveis; (4) verifique em uma página própria se cada subrecurso é resolvido pelo proxy; (5) teste o comportamento de WebSocket, downloads e formulários; (6) remova a extensão/o perfil após o uso.

**Detecção:** o destino registra o proxy; o proxy/DNS corporativo e o inventário de extensões identificam o serviço; relatórios de segurança de conteúdo/subrecursos próprios-canário revelam desvios diretos; os logs do proxy mapeiam a sessão do usuário aos alvos.

## <span class="translation-source-anchor" id="multi-hop-proxy-or-provider-multi-hop-vpn"></span>Proxy de múltiplos saltos ou VPN de múltiplos saltos do provedor

**Mecânica:** uma entrada vê a origem, enquanto um ou mais relays de trânsito a separam de uma saída que vê o destino.

**Prós:** nenhum relay comum precisa conhecer os dois extremos; a falha/apreensão de um nó revela menos; geografia flexível.

**Contras:** administração e logs compartilhados desfazem a separação; latência; correlação temporal; mais rotas sujeitas a falhas e de DNS; a mesma conta/pagamento pode vincular todos os saltos.

**Procedimento:** (1) defina qual observador cada salto remove; (2) use relays próprios/aprovados e administrados de forma independente quando a separação for importante; (3) imponha acesso somente pela entrada para a carga de trabalho; (4) assegure que cada relay só possa alcançar o próximo salto; (5) verifique os logs em cada camada; (6) pare cada salto e confirme o comportamento de bloqueio em caso de falha. Reproduza com [Lab 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain).

**Detecção:** correlacione o horário/volume de NetFlow adjacente, handshakes repetidos de proxy e infraestrutura comum de controlador; não infira a geografia do operador a partir da saída.

## <span class="translation-source-anchor" id="split-knowledge-application-relay-and-ohttp"></span>Relay de aplicação com conhecimento dividido e OHTTP

**Mecânica:** o cliente criptografa uma mensagem HTTP sem estado para um gateway e a envia por um relay. O relay vê o IP do cliente, mas não a requisição; o gateway vê a requisição, mas normalmente apenas o IP do relay.

**Prós:** particionamento de privacidade forte e auditável para requisições compatíveis; menor sobrecarga do que redes gerais de anonimato.

**Contras:** não permite navegação arbitrária; cookies/autenticação podem voltar a vincular; conluio entre relay/gateway e análise de tráfego continuam possíveis; a aplicação precisa implementá-lo.

**Procedimento:** (1) selecione uma aplicação que ofereça suporte explícito à RFC 9458; (2) verifique as chaves do gateway pelo caminho de configuração oficial; (3) evite campos estáveis por usuário; (4) envie somente a requisição sem estado compatível; (5) compare os logs do relay, gateway e alvo; (6) teste a rotação de chaves/falha sem fallback direto.<sup>[[2]](#references)</sup>

**Detecção:** os endpoints corporativos revelam o processo iniciador e o relay OHTTP; os gateways detectam tráfego malformado/repetido; horários e campos estáveis de carga útil/conta podem correlacionar requisições.

## <span class="translation-source-anchor" id="masque-connect-udpconnect-ip-and-http-privacy-proxies"></span>MASQUE CONNECT-UDP/CONNECT-IP e proxies de privacidade HTTP

**Mecânica:** HTTP Extended CONNECT sobre TLS/QUIC transporta pacotes UDP ou IP por meio de um proxy. Pode implementar um túnel moderno semelhante a uma VPN e se misturar ao transporte HTTP/3, mas o proxy continua sendo um observador.<sup>[[3]](#references)</sup>

**Prós:** multiplexação/roaming eficientes; oferece suporte a UDP ou IP completo; implantação por meio de infraestrutura HTTP moderna.

**Contras:** não é uma rede de anonimato; o proxy/a conta vê a origem e os destinos; impressões digitais de QUIC/HTTP e caminhos conhecidos são visíveis para endpoints/provedores.

**Procedimento:** (1) use um cliente/serviço que documente suporte à RFC 9298/9484; (2) autentique o certificado/a configuração do proxy; (3) defina as rotas de destino permitidas; (4) habilite DNS criptografado dentro do caminho; (5) verifique UDP, TCP, IPv6 e failover contra endpoints próprios; (6) inspecione os logs de requisição e fluxo do proxy.

**Detecção:** os endpoints veem o processo do cliente e a interface virtual; as redes podem classificar tráfego QUIC/TLS sustentado para um proxy; os logs do proxy expõem o alvo/caminho CONNECT e as rotas atribuídas.

## Tor Browser

**Mecânica:** o Tor seleciona relays guard, middle e exit; a criptografia em camadas limita o que cada relay pode ver. O Tor Browser adiciona um navegador padronizado, destinado a resistir à criação de impressões digitais.

**Prós:** grande conjunto público de anonimato; nenhum relay comum conhece os dois extremos; desvinculação do destino sem operar servidores.

**Contras:** mais lento; focado em TCP; reputação/bloqueios de exit; logins e divulgações identificam o usuário; permanece a correlação temporal de baixa latência.

**Procedimento:** (1) baixe e verifique o Tor Browser pelo projeto; (2) mantenha as configurações padrão e evite extensões; (3) escolha um nível de segurança apropriado; (4) crie uma identidade/sessão separada; (5) evite contas que o identifiquem e documentos externos ativos; (6) use HTTPS ou serviços onion autenticados; (7) verifique o exit somente com um endpoint próprio.<sup>[[4]](#references)</sup>

**Detecção:** redes locais podem identificar tráfego conhecido de guard, a menos que se use uma bridge/transporte; os destinos veem exits e o comportamento do Tor Browser; observadores de ponta a ponta correlacionam horários/volumes.

## <span class="translation-source-anchor" id="tor-bridges-and-pluggable-transports"></span>Bridges do Tor e transportes plugáveis

**Mecânica:** uma bridge não pública substitui o guard público; obfs4, Snowflake ou WebTunnel alteram o transporte do primeiro salto para resistir a bloqueios/sondagens simples.

**Prós:** contorna a censura e oculta destinos de relays públicos óbvios; mantém o circuito Tor após a entrada.

**Contras:** padrões de transporte/a descoberta de bridges continuam possíveis; desempenho variável; não acrescenta proteção contra contas ou correlação temporal global.

**Procedimento:** (1) tente primeiro o Tor direto; (2) nas configurações de conexão do Tor Browser, selecione um transporte compatível integrado ou solicite uma bridge oficial; (3) não use binários/listas aleatórios; (4) conecte-se e execute um teste benigno; (5) teste a reconexão e o relógio; (6) mantenha todas as outras configurações do navegador padrão.<sup>[[5]](#references)</sup>

**Detecção:** censores usam descoberta de destinos, classificação de protocolos/fluxos e sondagem ativa; defensores devem distinguir o uso de ferramentas de evasão de comprometimento e confiar no processo/contexto do endpoint.

## <span class="translation-source-anchor" id="vpn-before-tor-and-tor-before-vpn"></span>VPN antes do Tor e Tor antes da VPN

**Mecânica:** VPN antes do Tor oculta o uso direto do Tor do ISP de acesso, mas expõe a origem à VPN. Tor antes da VPN fornece à VPN tráfego pós-Tor e, muitas vezes, uma identidade estável de cliente/túnel.

**Prós:** remove um observador específico quando projetado corretamente; pode alcançar redes que bloqueiam uma das camadas.

**Contras:** complexidade, impressão digital incomum, vazamentos, conjunto de anonimato reduzido e falsa confiança; o Tor Project considera as combinações avançadas.<sup>[[6]](#references)</sup>

**Procedimento:** (1) escreva qual observador é removido e qual novo observador é introduzido; (2) use um ambiente descartável; (3) estabeleça somente o caminho externo pretendido; (4) imponha as rotas do firewall; (5) verifique DNS/IPv4/IPv6 e cada ordem de falha; (6) compare a visibilidade de ambos os provedores; (7) abandone a pilha se ela não oferecer uma vantagem mensurável.

**Detecção:** observadores locais/VPN/Tor veem diferentes camadas adjacentes; a temporização continua sendo de ponta a ponta; impressões digitais incomuns de túneis aninhados e contas de provedores podem vincular sessões.

## <span class="translation-source-anchor" id="onion-service"></span>Serviço onion

**Mecânica:** tanto o cliente quanto o serviço constroem circuitos Tor até um rendezvous, ocultando o IP do serviço e evitando um exit.

**Prós:** proteção da origem e da localização do serviço; autenticação onion de ponta a ponta; nenhuma porta pública de entrada; autorização opcional do cliente.

**Contras:** atualizações/análises/erros podem vazar a origem; a chave onion é crítica; identidade/horários da aplicação e comprometimento do host continuam sendo riscos.

**Procedimento:** (1) isole a aplicação e faça com que ela escute somente em loopback/socket; (2) instale o Tor compatível; (3) configure um serviço onion v3 seguindo as instruções oficiais; (4) proteja/faça backup da chave somente se for necessária uma identidade estável; (5) adicione autorização de cliente para uso fechado; (6) remova buscas de terceiros; (7) verifique externamente se a origem não está acessível.<sup>[[7]](#references)</sup>

**Detecção:** defensores do host/rede encontram o processo/configuração do Tor e os circuitos de saída; erros da aplicação, DNS, certificados ou recursos de terceiros podem expor a origem.

## <span class="translation-source-anchor" id="i2p-internal-services"></span>Serviços internos do I2P

**Mecânica:** o I2P usa túneis de entrada/saída unidirecionais separados para destinos dentro da overlay; outproxies para a Internet pública adicionam um ponto de confiança.

**Prós:** publicação interna descentralizada; sem dependência de exit oficial; caminhos de entrada/saída separados.

**Contras:** não é uma substituição geral da web; ecossistema menor; comportamento prolongado dos peers; o outproxy pode observar a navegação pública.

**Procedimento:** (1) instale a partir da fonte oficial; (2) use um contexto dedicado; (3) permita a estabilização da integração/largura de banda; (4) acesse um serviço próprio nativo do I2P; (5) evite outproxies, a menos que sejam explicitamente necessários; (6) verifique se o desligamento não resulta em fallback direto; (7) inspecione os logs locais de peers e serviços.<sup>[[8]](#references)</sup>

**Detecção:** redes locais veem tráfego de peers de longa duração e comportamento de bootstrap; endpoints expõem processos do roteador/aplicação; outproxies registram as saídas.

## Mixnets

**Mecânica:** pacotes de tamanho fixo, processamento em lotes, atrasos, reordenação e tráfego de cobertura reduzem a correlação temporal; gateways fazem a ponte para as aplicações.

**Prós:** melhor resistência à análise temporal do que proxies de baixa latência; útil para mensagens/transações assíncronas.

**Contras:** latência, sobrecarga de largura de banda, implantação menor e limites das aplicações; metadados de gateway/conta podem persistir.

**Procedimento:** (1) selecione um cliente mantido e um aplicativo compatível; (2) leia o modelo de ameaças real; (3) instale em um compartimento separado; (4) envie dados benignos para um endpoint próprio; (5) meça latência/confiabilidade e o caminho de resposta; (6) teste a falha do gateway; (7) nunca desative atrasos/tráfego de cobertura apenas para ganhar velocidade.<sup>[[9]](#references)</sup>

**Detecção:** endpoints identificam o cliente; redes de acesso podem classificar gateways/cadência de pacotes; gateways e nós de saída observam funções adjacentes, enquanto uma correlação mais ampla exige janelas estatísticas mais longas.

## <span class="translation-source-anchor" id="gnunet-anonymous-file-sharing"></span>Compartilhamento anônimo de arquivos GNUnet

**Mecânica:** o GNUnet pode encaminhar solicitações de publicação/busca/download por pares e adicionar tráfego de cobertura de acordo com um nível de anonimato. A própria documentação alerta que o nível padrão 1 não exige tráfego de cobertura e que uma análise de tráfego poderosa pode identificar a origem.<sup>[[10]](#references)</sup>

**Vantagens:** compartilhamento anônimo descentralizado e nativo do aplicativo; requisito de tráfego de cobertura ajustável.

**Desvantagens:** não é acesso anônimo comum à web; custo de desempenho/armazenamento; limitações de pares e de análise de tráfego; a documentação da VPN do GNUnet diz que sua sobreposição IP não oferece bom anonimato.

**Procedimento:** (1) instale uma versão oficial mantida; (2) isole um peer de teste; (3) limite largura de banda/armazenamento; (4) publique um arquivo de teste inofensivo e exclusivo com um nível de anonimato escolhido; (5) recupere-o de outro peer próprio; (6) registre o tráfego de cobertura e a latência; (7) evite afirmar que o componente VPN IP oferece anonimato equivalente.

**Detecção:** inicialização de pares, tráfego de sobreposição, armazenamento de dados/processos locais e identificadores de arquivos; um observador amplo pode analisar o volume de tráfego em relação ao tráfego de cobertura.

## <span class="translation-source-anchor" id="encrypted-dns-odoh-and-ech"></span>DNS criptografado, ODoH e ECH

**Mecânica:** DoH/DoT/DoQ criptografam a comunicação com um resolvedor; ODoH separa o endereço do cliente da consulta entre proxy e resolvedor; ECH criptografa o ClientHello/nome do servidor TLS interno.

**Vantagens:** remove DNS/SNI em texto simples da visão de alguns observadores locais; ODoH divide o conhecimento sobre origem e consulta.

**Desvantagens:** não é um caminho de anonimato de IP; resolvedor/proxy/servidor mantêm suas funções; IP de destino/temporização/volume e endpoint continuam visíveis; o fallback pode vazar informações.

**Procedimento:** (1) escolha se o sistema operacional, o aplicativo ou o túnel será responsável pelo DNS; (2) habilite o modo criptografado estrito ou ODoH compatível; (3) teste um domínio próprio exclusivo; (4) capture localmente para confirmar que não há consultas em texto claro; (5) provoque uma falha no resolvedor e verifique o comportamento esperado; (6) para ECH, confirme que os diagnósticos do servidor mostram a aceitação do ClientHello interno.<sup>[[11]](#references)</sup>

**Detecção:** os registros de endpoints/resolvedores expõem consultas; as redes identificam endpoints de resolvedores criptografados e fluxos de destino; o estado do ECH fica visível nos endpoints/CDN mesmo quando está oculto no caminho.

## <span class="translation-source-anchor" id="split-provider-privacy-relay"></span>Relay de privacidade com provedores separados

**Mecânica:** produtos como o iCloud Private Relay usam uma entrada que conhece o cliente e uma saída operada de forma independente que conhece o destino, com tratamento de região aproximada.

**Vantagens:** divisão do conhecimento com pouco atrito; rapidez; proteção integrada de DNS/web para o tráfego compatível.

**Desvantagens:** o escopo do produto/aplicativo é limitado; o provedor da conta/plataforma ainda identifica o cliente; não oferece anonimato arbitrário para todo o sistema; há riscos de conluio/legais e de temporização.

**Procedimento:** (1) confirme os aplicativos e tipos de tráfego exatos que são compatíveis; (2) habilite o recurso em um contexto de plataforma dedicado, quando apropriado; (3) selecione o comportamento de região; (4) teste o Safari/DNS e os aplicativos incompatíveis separadamente; (5) inspecione o endereço de destino; (6) teste a troca de rede/falha.<sup>[[12]](#references)</sup>

**Detecção:** a rede de acesso vê a entrada; o destino vê a saída; os registros da plataforma/relay e os registros da conta abrangem suas respectivas camadas; aplicativos incompatíveis expõem caminhos normais.

## <span class="translation-source-anchor" id="remote-browser-vdi-rdp-or-organization-jump-host"></span>Navegador remoto, VDI, RDP ou host de salto da organização

**Mecânica:** a navegação/execução de ferramentas ocorre em um sistema remoto; o destino vê sua saída, enquanto o provedor do espaço de trabalho vê a conexão do operador e o plano de controle.

**Vantagens:** rapidez; isola conteúdo arriscado; saída controlada e estável; estado descartável e auditoria organizacional robusta.

**Desvantagens:** o provedor/administrador pode observar a sessão/conta; canais de tela/área de transferência/arquivos podem vazar informações; a impressão digital do navegador remoto pode ser exclusiva; não oferece anonimato perante o proprietário do espaço de trabalho.

**Procedimento:** (1) crie um espaço de trabalho pertencente à organização para cada trabalho; (2) exija MFA e restrinja a administração; (3) desative ou restrinja área de transferência/envio/download; (4) encaminhe pelo ponto de saída fixo aprovado; (5) não use IdP/sincronização pessoais; (6) exporte apenas evidências revisadas; (7) destrua o espaço de trabalho e as credenciais conforme o cronograma.

**Detecção:** os registros do provedor e do IdP associam o usuário à sessão; os destinos agrupam o tráfego por saída/navegador do espaço de trabalho; os defensores corporativos identificam protocolos de controle remoto e sessões de nuvem anômalas.

## <span class="translation-source-anchor" id="public-or-guest-wi-fi"></span>Wi-Fi público ou de convidados

**Mecânica:** o tráfego sai pelo NAT do local ou por um túnel iniciado ali.

**Vantagens:** alta velocidade e um endereço compartilhado que não é o de casa; nenhuma infraestrutura dedicada.

**Desvantagens:** associação ao local/DHCP/portal, câmeras, evidências de compra e localização; pares/APs hostis; termos de uso; risco físico.

**Procedimento:** (1) obtenha o acesso oferecido aos convidados e confirme o SSID com a equipe; (2) use um dispositivo atualizado e de baixa confiança; (3) desative o compartilhamento/conexão automática e habilite MAC privado; (4) conclua o portal sem reutilizar identidade; (5) inicie um caminho VPN/Tor com bloqueio em caso de falha; (6) verifique o tráfego roteado por tethering; (7) esqueça a rede.

**Detecção:** o local correlaciona AP, MAC, DHCP, portal e horário; o destino vê o local/túnel; investigadores combinam evidências físicas e do dispositivo. Nunca contorne controles de acesso.

## <span class="translation-source-anchor" id="travel-router"></span>Roteador de viagem

**Mecânica:** um roteador pertencente ao operador se conecta ao Wi-Fi/Ethernet do local e fornece uma rede interna isolada com política de túnel aplicada.

**Vantagens:** isola as estações de trabalho; kill switch/DNS centralizados; rede consistente para os clientes; protege endpoints privilegiados de broadcasts locais.

**Desvantagens:** o roteador se torna uma impressão digital estável de rádio/DHCP; aumenta a superfície de ataque; portais cativos e tethering podem contornar o túnel.

**Procedimento:** (1) atualize o firmware compatível; (2) defina credenciais de gerenciamento exclusivas e desative administração pela WAN/WPS/UPnP; (3) configure um MAC upstream privado, quando permitido; (4) crie um SSID interno separado; (5) aplique uma política de firewall de túnel completo para DNS/IPv6; (6) teste o portal, a reconexão e a falha do túnel.

**Detecção:** o local vê a associação do roteador e o padrão do tráfego; a impressão digital local de RF/DHCP o identifica; o provedor de VPN vê a origem no local.

## <span class="translation-source-anchor" id="cellular-prepaid-sim-and-esim"></span>Celular, SIM pré-pago e eSIM

**Mecânica:** um modem usa acesso por rádio da operadora e geralmente NAT da operadora; uma camada de VPN/Tor pode alterar a saída visível ao destino.

**Vantagens:** independente da rede local com fio/Wi-Fi; móvel; alta velocidade; backhaul útil para operações de acesso autorizadas.

**Desvantagens:** a operadora conhece o assinante/eSIM, IMSI, IMEI, células, horário e portas atribuídas; as leis de registro variam; a co-localização com o telefone pessoal vincula os dispositivos.

**Procedimento:** (1) obtenha o serviço legalmente, fornecendo os dados exigidos com exatidão; (2) use um modem/dispositivo separado pertencente à organização; (3) registre-o com o controlador do exercício; (4) desative rádios/contas não relacionadas; (5) estabeleça o túnel aprovado; (6) teste se os clientes conectados por tethering realmente passam por ele; (7) verifique as suposições sobre o provedor e a retenção antes de viajar.<sup>[[13]](#references)</sup>

**Detecção:** registros da operadora e localização por RF; inventário corporativo de USB/PCI/MDM e varreduras de hotspots não autorizados; temporização de destino/túnel.

## <span class="translation-source-anchor" id="satellite-internet-and-satellite-downlink-abuse"></span>Internet via satélite e abuso de downlink via satélite

**Mecânica:** o serviço normal usa um terminal/provedor registrado. O abuso histórico de DVB-S unidirecional permitia que um receptor dentro de um feixe observasse tráfego de downlink não criptografado endereçado a um assinante legítimo, usando outro caminho para solicitações de saída.

**Vantagens:** ampla cobertura; último trecho independente; o abuso histórico unidirecional podia atribuir incorretamente C2 à geografia de um assinante.

**Desvantagens:** registros de equipamento/RF/provedor; latência e cobertura; sistemas bidirecionais modernos são diferentes; o caminho de saída e o roteamento assimétrico continuam sendo evidências.

**Procedimento:** para acesso legal, registre um terminal próprio e encaminhe o tráfego por túnel conforme necessário. Para emular o comportamento histórico do Turla, reproduza capturas de pacotes sintéticas unidirecionais em um laboratório sem RF e teste se os analistas detectam uma resposta a um host que não fez nenhuma solicitação; não intercepte tráfego de satélite ao vivo.<sup>[[14]](#references)</sup>

**Detecção:** telemetria do provedor/terminal, localização por direção de RF, fluxo impossível/assimétrico, inconsistência de RTT/roteamento e configuração do malware.

## <span class="translation-source-anchor" id="residentialmobile-proxy-or-consented-proxyware"></span>Proxy residencial/móvel ou software de proxy com consentimento

**Mecânica:** um gateway de backconnect atribui saídas de banda larga/móvel de consumidores, fixas ou rotativas. O fornecimento pode ser consentido, incluído de forma enganosa ou malicioso.

**Vantagens:** alta velocidade; escolha geográfica; ASN de consumidor evita alguns bloqueios de hospedagem; pools grandes.

**Desvantagens:** risco de procedência/consentimento e jurídico; o broker vê o cliente; saídas infectadas prejudicam vítimas; a rotação cria anomalias; caro e pouco confiável.

**Procedimento:** use apenas agentes pertencentes à organização e com consentimento informado documentado para emulação: (1) inscreva os endpoints de teste; (2) inventarie proprietários/IPs; (3) configure um gateway; (4) alterne os modos fixo/por solicitação; (5) envie tráfego apenas para um alvo próprio; (6) compare os registros do gateway/saída/alvo; (7) remova todos os agentes.

**Detecção:** deslocamentos impossíveis, navegador/conta estáveis apesar de mudanças rápidas de IP/ASN, protocolos de backconnect, artefatos de processo/rede de software de proxy e relações com broker/controlador.

## <span class="translation-source-anchor" id="orb-botnet-and-compromised-edge-device-relays"></span>ORB, botnet e relays de dispositivos de borda comprometidos

**Mecânica:** roteadores/IoT/servidores alugados ou comprometidos formam funções de acesso, trânsito e saída, administradas como uma frota. Vários clientes APT podem compartilhá-la.

**Vantagens:** reputação/geografia emprestadas; saídas de curta duração; malha resiliente de múltiplos saltos; vínculo direto fraco entre agente e IP.

**Desvantagens:** vitimização criminosa; padrões de implantes/controladores e da frota; apreensão de intermediários; desempenho inconsistente; registros de serviço do operador/cliente.

**Procedimento:** nunca comprometa dispositivos reais. Use o [Laboratório 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain): (1) crie redes isoladas de entrada/trânsito/alvo; (2) conecte contêineres de relay próprios com duas interfaces de rede; (3) encaminhe apenas uma porta de teste; (4) envie uma solicitação benigna; (5) verifique se o alvo vê apenas a saída; (6) alterne a saída; (7) desmonte todos os ativos identificados.<sup>[[15]](#references)</sup>

**Detecção:** rastreie topologia, portas/serviços, relações com controladores, impressões digitais de implantes e ciclo de vida dos nós; centralize telemetria de configuração/fluxo/integridade da borda; não equipare o IP de saída ao agente.

## <span class="translation-source-anchor" id="cdn-redirector-domain-fronting-and-domainless-fronting"></span>Redirecionador CDN, domain fronting e fronting sem domínio

**Mecânica:** uma borda pública encaminha apenas o tráfego que corresponde a uma gramática; o fronting usa um SNI externo benigno e uma autoridade HTTP interna diferente, ou SNI vazio, quando o intermediário permite.

**Vantagens:** oculta/protege o back-end; borda global rápida; mistura o destino com um serviço compartilhado; mudança rápida de rota.

**Desvantagens:** a CDN vê todo o roteamento e o tenant; muitos provedores proíbem fronting entre tenants; artefatos de SNI/Host/processo/fluxo e conta; reutilização de configuração agrupa campanhas.

**Procedimento:** reproduza apenas em um proxy reverso próprio com o [Laboratório 2](authorized-adversary-emulation-labs.md#lab-2-snihost-mismatch-and-redirector-logging): crie um certificado/borda local, encaminhe um Host incompatível para um alvo próprio, registre SNI e Host, envie solicitações normais/incompatíveis e remova os contêineres.<sup>[[16]](#references)</sup>

**Detecção:** compare SNI/ECH/Host/`:authority` no endpoint ou na borda que termina a conexão; associe o processo iniciador, tenant/origem, gramática de solicitação e cadência do fluxo.

## <span class="translation-source-anchor" id="dynamic-dns-dga-fast-flux-and-double-flux"></span>DNS dinâmico, DGA, fast flux e double flux

**Mecânica:** DDNS atualiza um nome estável; DGA deriva nomes candidatos que mudam; fast flux alterna endereços de serviço com TTL baixo; double flux também alterna servidores de nomes.

**Vantagens:** descoberta resiliente; substituição rápida de infraestrutura; protege o controlador por trás de muitos nós.

**Desvantagens:** o DNS cria telemetria centralizada; entropia/NXDOMAIN/rotatividade; TTL baixo e padrões amplos de ASN; registro e infraestrutura autoritativa permanecem.

**Procedimento:** use o [Laboratório 3](authorized-adversary-emulation-labs.md#lab-3-fast-flux-dns-telemetry): sirva uma zona própria que retorne endereços RFC 5737 com TTL de cinco segundos, consulte-a repetidamente, altere a época sintética e valide a análise. Nunca direcione registros de teste a terceiros.<sup>[[17]](#references)</sup>

**Detecção:** respostas/ASNs únicos em janelas deslizantes, TTL mediano, geografia, rotatividade autoritativa, agrupamentos de NXDOMAIN/lexicais/temporais de DGA e atividades subsequentes do processo; exclua CDNs legítimas com base no contexto.

## <span class="translation-source-anchor" id="legitimate-web-service-dead-drop-resolver-and-one-way-tasking"></span>Serviço web legítimo, resolvedor dead-drop e tasking unidirecional

**Mecânica:** uma publicação, repositório, documento, objeto ou feed público contém um endpoint ou uma tarefa atual codificados. O cliente pode devolver os resultados por outro canal.

**Vantagens:** serviço permitido e de alta reputação; TLS; rotação de endpoint sem alterar o binário; tasking assimétrico dificulta a correlação simples de fluxos.

**Desvantagens:** identificadores estáveis de objeto/conta/API; registros do provedor; sequência de decodificação/atividade subsequente do endpoint; o conteúdo pode ser apreendido ou alterado.

**Procedimento:** use o [Laboratório 5](authorized-adversary-emulation-labs.md#lab-5-dead-drop-resolver-sequence): hospede um ponteiro codificado em um contêiner próprio, busque/decodifique-o de um cliente de curta duração, contate um segundo serviço próprio, preserve ambos os registros e desmonte tudo.

**Detecção:** correlacione a sequência incomum processo → leitura de objeto estável → decodificação → novo destino; calcule o hash/preserve o conteúdo e retenha os caminhos completos dos objetos, não apenas o domínio.

## <span class="translation-source-anchor" id="serverless-ephemeral-container-and-cloud-nat-egress"></span>Egresso por serverless, contêiner efêmero e NAT de nuvem

**Mecânica:** funções/trabalhos de curta duração são executados por trás do NAT de um provedor ou de uma camada frontal; o serviço lógico permanece estável enquanto instâncias e endereços mudam.

**Vantagens:** implantação/destruição rápidas; egresso compartilhado em escala de provedor; pouco disco local; roteamento regional elástico.

**Desvantagens:** registros de tenant, função, API, imagem, segredo, invocação, faturamento e camada frontal até a origem são duráveis; impressões digitais de inicialização a frio e da plataforma; políticas do provedor.

**Procedimento:** (1) use um tenant de exercício pertencente à organização; (2) implante uma função benigna que solicite conteúdo apenas a um endpoint próprio; (3) registre projeto/função/imagem/configuração; (4) invoque em várias instâncias; (5) compare os IPs-alvo com os IDs de auditoria/solicitação; (6) teste a retenção de registros; (7) remova a função, as funções de acesso e os segredos.

**Detecção:** registros de auditoria/invocação da nuvem, criação incomum de funções de acesso, egresso compartilhado combinado com gramática de solicitação estável, reutilização de imagem/camada e segredos, e correlação entre camada frontal e origem.

## <span class="translation-source-anchor" id="authorized-on-site-drop"></span>Acesso físico autorizado

**Mecânica:** um computador pequeno inventariado usa rede local com fio/Wi-Fi e um ponto de encontro de saída por VPN/celular, apresentando uma origem local.

**Vantagens:** testes realistas de origem interna; alta velocidade; permite testar NAC, inventário físico e controles de egresso.

**Desvantagens:** descoberta/roubo físico; evidências de número de série/MAC/USB/DHCP/PoE/RF e câmeras; a perda pode expor credenciais.

**Procedimento:** siga [Nós de campo autorizados resistentes à captura](capture-resilient-authorized-field-nodes.md): (1) obtenha autorização por escrito exata para a instalação; (2) registre número de série, MAC, foto, local e horário de recuperação; (3) use uma imagem mínima assinada e credenciais mútuas de curta duração; (4) restrinja destinos/capacidades exclusivamente de saída; (5) adicione quarentena no servidor e limites de largura de banda; (6) teste a visibilidade do SOC e a resposta à perda; (7) recupere o dispositivo, preserve as evidências necessárias e, em seguida, higienize-o de acordo com a política de ciclo de vida acordada. Nunca esconda um dispositivo em um local sem o consentimento de quem o administra.

**Detecção:** NAC/802.1X, porta de switch/PoE/DHCP, inventário USB, varredura de RF, túnel recorrente, registros de recebimento/câmeras e inspeção física.

## <span class="translation-source-anchor" id="nearest-neighbor-wireless-pivot"></span>Pivot sem fio para um vizinho

**Mecânica:** um agente controla um host dentro do alcance de rádio do alvo e, em seguida, usa credenciais de Wi-Fi do alvo para cruzar o limite remotamente. APT28 usou organizações comprometidas próximas dessa maneira.<sup>[[18]](#references)</sup>

**Vantagens:** dispensa o deslocamento do operador; o alvo vê uma origem de rádio local; contorna controles aplicados apenas à entrada pela Internet.

**Desvantagens:** exige um host comprometido/próprio próximo com duas interfaces de rádio e acesso válido; evidências de RADIUS/NAC/AP e endpoints vizinhos; anomalias de sinal/dispositivo.

**Procedimento:** reproduza apenas com o [Laboratório 4 de dois APs próprios](authorized-adversary-emulation-labs.md#lab-4-nearest-neighbor-wireless-pivot): conecte um pivot próprio aos SSIDs de laboratório do vizinho e do alvo, encaminhe apenas um serviço, colete os registros de ambos os APs e do pivot, depois habilite EAP-TLS/postura do dispositivo e confirme que a segunda tentativa falha.

**Detecção:** correlacione identidade RADIUS, certificado/postura gerenciados, dispositivo visto pela primeira vez, borda/sinal do AP, login simultâneo e presença física; investigue endpoints próximos em busca de rádios simultâneos, encaminhamento e túneis.

## <span class="translation-source-anchor" id="community-mesh-delay-tolerant-and-offline-store-and-forward"></span>Malha comunitária, tolerância a atrasos e armazenamento e encaminhamento offline

**Mecânica:** o tráfego atravessa pares locais, gateways assíncronos, mídia removível ou filas programadas, em vez de uma única sessão interativa na Internet.

**Prós:** funciona durante interrupções/censura; a entrega atrasada/em lotes enfraquece a correlação temporal simples; não há última milha centralizada para a comunicação local.

**Contras:** alta latência; conjunto de anonimato pequeno; metadados de custódia/físicos; peers maliciosos; os dados acabam chegando a um gateway que os observa.

**Procedimento:** (1) construa uma malha isolada de três nós próprios ou uma fila de arquivos; (2) criptografe/autentique o conteúdo de ponta a ponta; (3) remova as rotas diretas para a Internet da origem; (4) retransmita um arquivo benigno após um atraso controlado; (5) verifique se somente o gateway contata o destino próprio; (6) compare a custódia/os timestamps; (7) preserve as evidências exigidas e, em seguida, higienize as mídias/filas temporárias durante o encerramento aprovado.

**Detecção:** atividade de arquivos/processos nos endpoints, links de rádio entre peers, auditoria de mídias removíveis, periodicidade da fila/do gateway e identificadores de conteúdo. Janelas de correlação mais longas substituem a análise de fluxos interativos.

## <span class="translation-source-anchor" id="turn-relay-and-forced-relay-webrtc"></span>Relay TURN e WebRTC com relay forçado

**Mecânica:** Traversal Using Relays around NAT (TURN) aloca um endereço público de relay e transporta tráfego UDP, TCP ou TLS entre um cliente e peers. Uma política ICE pode forçar o uso do relay em vez de expor um candidato direto. O TURN resolve a alcançabilidade, não o anonimato geral: o servidor autentica o cliente e observa alocações, peers, horário e volume.<sup>[[19]](#references)</sup>

**Prós:** amplamente implementado; lida com NAT restritivo; oferece suporte a WebRTC móvel; o peer não recebe o endereço de transporte direto do cliente quando a política exclusiva de relay é aplicada corretamente.

**Contras:** o operador do TURN vê os dois lados adjacentes; a identidade da aplicação, a impressão digital de mídia e a sinalização permanecem; o modo exclusivo de relay custa largura de banda e latência; uma configuração incorreta ainda pode coletar candidatos de host ou reflexivos de servidor.

**Procedimento:** (1) implante um serviço TURN próprio da organização com TLS e credenciais de curta duração; (2) restrinja realms, peers, portas, cotas e expiração; (3) configure a aplicação de teste para usar ICE exclusivo de relay; (4) faça uma chamada para um peer próprio; (5) inspecione `getStats()` e a captura de pacotes para confirmar que somente candidatos de relay transportaram mídia; (6) interrompa o relay e confirme que não há fallback direto; (7) retenha os logs de alocação durante o exercício.

**Detecção:** a sinalização, o processo do navegador e as alocações TURN associam a sessão ao relay; as redes observam fluxos sustentados para portas TURN ou endpoints TLS; o peer vê o relay alocado. **Nó capturado:** o estado da aplicação e as credenciais TURN efêmeras podem revelar o realm e o serviço de rendezvous. Minimize a exposição com credenciais de curta duração por dispositivo e mantenha a autenticação do operador apenas no controlador.

## <span class="translation-source-anchor" id="outbound-only-rendezvous-or-reverse-overlay"></span>Rendezvous somente de saída ou overlay reversa

**Mecânica:** um nó atrás de NAT inicia uma conexão autenticada com um broker controlado pela organização. O operador autentica-se separadamente no broker, que autoriza um canal de gerenciamento restrito; não é necessário encaminhamento de portas de entrada nem uma rota direta do operador para o nó.

**Prós:** estável atrás de NAT e em conexões de última milha com portal cativo; revogação e auditoria centralizadas; mudanças de endereço do nó de campo não exigem que o operador o localize; separa claramente a identidade do operador da credencial do nó.

**Contras:** o broker se torna um ponto de correlação de alto valor; keepalives periódicos são reconhecíveis; um túnel amplo pode se tornar um ponto de pivô inseguro; a perda do broker encerra o gerenciamento.

**Procedimento:** siga [Nós de campo autorizados e resilientes à captura](capture-resilient-authorized-field-nodes.md#step-4-stable-outbound-rendezvous): emita uma identidade de dispositivo com escopo restrito, permita apenas um broker próprio e um serviço de gerenciamento aprovado, use keepalive autenticado, aplique roteamento com falha fechada, teste mudanças de endereço e recuperação após reinicialização e revogue a identidade durante o exercício de perda. A documentação do WireGuard indica um keepalive persistente de 25 segundos como um intervalo NAT amplamente útil quando ele é realmente necessário.<sup>[[20]](#references)</sup>

**Detecção:** os logs do broker e do provedor de identidade mapeiam os dois lados; a rede de acesso vê um destino/cadência criptografado e repetido; o inventário de endpoints mostra o agente de overlay. **Nó capturado:** considere expostos a chave do dispositivo, o nome do broker, os endereços do túnel e os dados de tarefas em cache. Ele não deve conter chave privada do operador, conta pessoal nem token reutilizável do controlador.

## <span class="translation-source-anchor" id="pull-mailbox-message-queue-or-object-store-rendezvous"></span>Caixa de correio de consulta, fila de mensagens ou rendezvous por armazenamento de objetos

**Mecânica:** uma carga de trabalho de campo consulta uma caixa de correio autenticada em busca de tarefas assinadas e pré-aprovadas e envia resultados limitados. O operador grava na fila por meio de um plano de controle separado; não há socket interativo entre eles.

**Prós:** tolera links intermitentes; desacopla tempo e endereçamento; cotas e esquemas podem limitar a capacidade; auditoria e revogação centralizadas são fáceis.

**Contras:** a cadência de consulta e os nomes estáveis de objetos/filas identificam o sistema; os logs do provedor associam produtor e consumidor; controle atrasado; dados enfileirados capturados podem expor o exercício.

**Procedimento:** (1) crie uma fila para o exercício e uma identidade de dispositivo; (2) defina um esquema assinado de tarefas benignas e explicitamente delimitadas; (3) configure o TTL das mensagens, o tamanho máximo dos resultados e a taxa; (4) permita que o nó consulte somente sua fila e grave somente no prefixo de resultados correspondente; (5) teste o acúmulo offline, a entrega duplicada e a revogação; (6) centralize logs de acesso imutáveis; (7) exclua a fila após o cumprimento dos requisitos de retenção.

**Detecção:** procure chamadas periódicas à API feitas por um processo incomum, caminhos estáveis de bucket/objeto/fila, comportamento idêntico de user-agent ou TLS e uma sequência de busca seguida de nova conexão. **Nó capturado:** o cache local pode revelar tarefas pendentes e nomes de objetos; mantenha o cache criptografado, limitado e descartável, preservando os logs oficiais do controlador.

## <span class="translation-source-anchor" id="dual-uplink-failover-and-connection-migration"></span>Failover entre uplinks duplos e migração de conexão

**Mecânica:** um nó de campo aprovado tem dois uplinks independentes — como Ethernet/Wi-Fi do local e rede celular da organização — e mantém sua sessão de controle por meio de um overlay ou broker de mensagens enquanto as rotas mudam. Isso é engenharia de disponibilidade, não anonimato.

**Prós:** resiste à falha de um provedor, AP ou portal cativo; oferece suporte à manutenção planejada; permite o isolamento rápido de um caminho suspeito.

**Contras:** dois provedores criam dois registros de localização/conta; o uso simultâneo facilita a correlação; vazamentos de rota e DNS durante o failover; permanecem as evidências de co-localização celular.

**Procedimento:** (1) registre ambas as interfaces e provedores pertencentes à organização; (2) atribua prioridades determinísticas de rota e verificações de integridade a endpoints próprios; (3) vincule o DNS e o gerenciamento ao overlay; (4) impeça que o caminho secundário aceite tráfego de entrada; (5) desconecte cada caminho e verifique a recuperação da sessão, a política de origem e a ausência de acesso direto ao destino; (6) gere um alerta em caso de mudança não planejada de caminho; (7) documente o uso de dados e os limites de roaming.

**Detecção:** correlacione o mesmo certificado de dispositivo, formato de solicitação e horário entre ASNs; o inventário local detecta ambos os rádios; operadoras e locais mantêm seus próprios registros. **Nó capturado:** ambos os identificadores de SIM/dispositivo e os SSIDs conhecidos podem estar visíveis; use ativos da organização e nunca co-localize nem emparelhe o nó com dispositivos pessoais.

## <span class="translation-source-anchor" id="organization-private-apn-or-managed-cellular-tunnel"></span>APN privado da organização ou túnel celular gerenciado

**Mecânica:** um APN privado da operadora coloca SIMs inscritos em um domínio roteado privado ou encapsula o tráfego até um gateway empresarial. Ele separa o dispositivo da Internet móvel pública, mas não o oculta da operadora nem da organização contratante.

**Prós:** endereçamento privado estável; inscrição e política de tráfego no nível da operadora; evita exposição pública de entrada; útil para dispositivos remotos autorizados.

**Contras:** a atribuição de assinante, IMSI/IMEI, célula e cobrança é forte; prazo de aquisição e custo; indisponibilidade da operadora/do gateway; não oferece anonimato em relação à operadora.

**Procedimento:** (1) contrate o APN em nome da organização de avaliação; (2) permita apenas SIMs registrados e prefixos de gateway; (3) adicione autenticação mútua na camada da aplicação; (4) restrinja a rota do APN aos serviços de rendezvous e atualização; (5) teste a remoção do SIM, o roaming, a saída para a Internet pública e a revogação; (6) monitore os registros da operadora e do gateway; (7) cancele ou coloque em quarentena todos os SIMs ao encerrar.

**Detecção:** inventário da operadora e telemetria de células, fluxos do gateway APN, incompatibilidade de SIM/IMEI e registros de ativos empresariais. **Nó capturado:** o SIM e o modem identificam o contrato mesmo quando o armazenamento está criptografado; portanto, resiliência à captura significa suspensão rápida e autorização restrita, não negabilidade.

## <span class="translation-source-anchor" id="long-range-point-to-point-wireless-bridge"></span>Bridge sem fio ponto a ponto de longo alcance

**Mecânica:** Wi-Fi direcional ou outro rádio ponto a ponto licenciado/não licenciado conecta dois locais aprovados pelos proprietários, com saída para a Internet no local remoto. Ele pode alterar a localização de IP aparente sem usar um proxy comercial.

**Prós:** alta taxa de transferência; independente de operadoras cabeadas intermediárias; RF e roteamento controláveis; útil para testar segmentação e monitoramento de locais remotos.

**Contras:** restrições de linha de visada, espectro, proprietários e regulamentação; emissões de RF e hardware distintos; ambos os endpoints constituem evidência física; clima/energia/alinhamento afetam a estabilidade.

**Procedimento:** (1) obtenha autorização por escrito para ambos os locais e verifique as regras de espectro/potência; (2) faça o levantamento do trajeto sem transmitir fora dos parâmetros aprovados; (3) use criptografia autenticada e uma VLAN de gerenciamento; (4) restrinja a bridge a um rendezvous próprio ou à sub-rede de teste; (5) teste o failover, o alinhamento, a recuperação de energia e a contenção de RF; (6) etiquete e inventarie os dois rádios; (7) remova-os e verifique a restauração da configuração após o exercício.

**Detecção:** levantamentos de RF, análise de espectro, inspeção de telhados/locais, MAC/OUI da bridge, tráfego de gerenciamento e logs de saída do local remoto. **Nó capturado:** a configuração revela seu peer e domínio de gerenciamento; use credenciais exclusivas do exercício, nenhuma conta pessoal de gerenciamento e revogação rápida da chave do peer.

## <span class="translation-source-anchor" id="consented-cooperative-or-community-exit"></span>Saída cooperativa ou comunitária com consentimento

**Mecânica:** voluntários ou organizações parceiras executam relays de forma consciente, sob uma política publicada. O tráfego sai de um conjunto comunitário compartilhado, enquanto a camada de coordenação trata de abusos e revogação.

**Prós:** redes diversas e não baseadas em nuvem; o consentimento explícito é mais seguro que proxyware; a governança compartilhada pode distribuir a confiança; útil para pesquisas e estudos de resiliência à censura.

**Contras:** conjuntos pequenos e registros de membros reduzem o anonimato; operadores de saída recebem reclamações e observam metadados de tráfego; participantes maliciosos, disponibilidade variável e diferenças jurisdicionais.

**Procedimento:** (1) publique uma política de uso aceitável e registro de logs; (2) obtenha adesão voluntária e informada de cada operador; (3) emita uma identidade exclusiva de relay e restrinja destinos/taxas; (4) ofereça tratamento de abusos e revogação com uma única ação; (5) envie somente tráfego autorizado para endpoints próprios durante os testes; (6) meça a rotatividade e a exposição à correlação; (7) remova o relay de forma limpa quando o consentimento terminar.

**Detecção:** registros de membros/plano de controle, certificados de relay, impressão digital comum de software e comportamento de saída identificam o conjunto. **Nó capturado:** a configuração do relay pode identificar a cooperativa, mas não deve conter identidades de clientes; armazene a responsabilização entre cliente e sessão no controlador autorizado, com controle de acesso.

## <span class="translation-source-anchor" id="ipv6-temporary-addresses-and-prefix-rotation"></span>Endereços temporários IPv6 e rotação de prefixo

**Mecânica:** as extensões de privacidade do IPv6 criam identificadores temporários de interface para que um endereço estável não seja reutilizado em todas as conexões de saída. Mudanças no prefixo do provedor podem acrescentar rotação, mas o prefixo delegado, o registro de assinante e a impressão digital da camada superior permanecem.<sup>[[21]](#references)</sup>

**Prós:** reduz o rastreamento passivo de longo prazo por um identificador de interface estável; integrado a sistemas operacionais comuns; sem sobrecarga de relay.

**Contras:** não oferece anonimato de origem; o ISP e a rede local ainda conhecem o prefixo/dispositivo; DNS, contas e estado do navegador vinculam sessões; a rotatividade de endereços complica listas de permissões e logs.

**Procedimento:** (1) inspecione os endereços estáveis e temporários atuais em um cliente próprio; (2) habilite o padrão de endereço de privacidade compatível com o sistema operacional, em vez de falsificação por terceiros; (3) solicite repetidamente um endpoint IPv6 próprio ao longo de diferentes períodos de validade do endereço; (4) confirme que os serviços de entrada estão vinculados somente aos endereços estáveis pretendidos; (5) retenha logs precisos de DHCPv6/RA/vizinhança e do endpoint; (6) teste o comportamento de VPN/firewall para cada endereço IPv6.

**Detecção:** correlacione o prefixo delegado, a identidade da camada 2, a descoberta de vizinhos, a conta e a telemetria do endpoint, em vez de tratar um endereço como se correspondesse a um dispositivo. **Nó capturado:** perfis de rede e identificadores de interface permanecem; o endereçamento temporário impede o uso de um identificador passivo, não a atribuição forense.

## <span class="translation-source-anchor" id="tor-pluggable-transports-snowflake-webtunnel-obfs4-and-meek"></span>Transportes plugáveis do Tor: Snowflake, WebTunnel, obfs4 e meek

**Mecânica:** um transporte plugável altera a aparência da primeira conexão Tor ou a forma como ela chega a uma bridge. O Snowflake usa proxies WebRTC voluntários de curta duração, o WebTunnel se parece com HTTPS comum, o obfs4 resiste à identificação simples do protocolo e à sondagem ativa, e o meek retransmite por meio de infraestrutura web compatível. São transportes de contorno de censura para chegar ao Tor, não camadas adicionais de anonimato de ponta a ponta.<sup>[[22]](#references)</sup>

**Prós:** útil quando o Tor direto ou relays conhecidos são bloqueados; o Snowflake evita um endereço público estável de bridge; integrado a clientes Tor mantidos; o destino ainda recebe as propriedades usuais do Tor.

**Contras:** desempenho inferior ou variável; o broker/front/bridge e a rede local observam metadados diferentes; impressões digitais do transporte e bloqueios continuam possíveis; o proxy voluntário não substitui o Tor e não deve ser considerado confiável para texto simples da aplicação.

**Procedimento:** (1) instale e verifique o Tor Browser oficial ou um cliente Tor compatível; (2) selecione o transporte integrado em Conexão/Bridges; (3) conecte-se somente a uma página de diagnóstico própria; (4) confirme que a página vê uma saída Tor, não o peer Snowflake/WebTunnel; (5) compare a inicialização e o desempenho; (6) interrompa o transporte e confirme que o cliente não se conecta diretamente sem avisar; (7) retorne à configuração padrão compatível após o teste.

**Detecção:** um censor pode combinar listas de permissões de destinos, comportamento TLS/WebRTC, descoberta de broker e análise de fluxos; os endpoints expõem o Tor e a configuração do transporte. **OPSEC resiliente à captura:** use o cliente padrão, nunca copie o estado de navegadores pessoais para ele e considere recuperável o histórico de bridges/brokers. **Monitoramento:** observe os logs de inicialização do Tor, tentativas inesperadas de DNS/conexão direta e observações de páginas próprias no controlador; uma falha do transporte não é prova de descoberta.

## <span class="translation-source-anchor" id="refraction-networking-or-decoy-routing"></span>Rede de refração ou roteamento por chamariz

**Mecânica:** um operador de rede cooperante detecta um sinal encoberto em tráfego aparentemente destinado a um chamariz permitido e redireciona o fluxo para um proxy de contorno de censura. A implantação exige infraestrutura no caminho da rede; não é algo que um cliente possa criar simplesmente selecionando um site inocente.<sup>[[23]](#references)</sup>

**Prós:** o destino aparente pode ser difícil de bloquear para um censor sem causar danos colaterais; não é necessário distribuir um endereço público de bridge; modelo de pesquisa útil para contorno de censura auxiliado no caminho.

**Contras:** participação especializada de ISP/trânsito; a viabilidade da implantação e o desempenho dependem do roteamento; o fluxo cliente-para-chamariz e a atividade do lado do proxy permanecem; um observador global ou cooperante pode correlacionar horários.

**Procedimento:** não sinalize por meio de redes que não participam. Reproduza a arquitetura em um laboratório isolado: (1) crie namespaces próprios de cliente, roteador, chamariz e proxy; (2) use uma solicitação de teste benignamente marcada; (3) configure o roteador próprio para redirecionar somente essa marca ao proxy; (4) registre as tuplas e os IDs de solicitação antes/depois do roteamento; (5) compare fluxos comuns e sinalizados; (6) teste falsos positivos e remoção; (7) destrua as rotas do laboratório.

**Detecção:** operadores de rede autorizados podem inspecionar divergências de roteamento, comportamento incomum de client hello/marcação e discrepâncias entre os fluxos do chamariz e do back-end. **OPSEC resiliente à captura:** um cliente de pesquisa deve conter somente chaves de teste e endereços de documentação. **Monitoramento:** compare as decisões assinadas do roteador do laboratório com as chegadas ao proxy; não investigue provedores de trânsito em produção para determinar se detectaram a sinalização.

## <span class="translation-source-anchor" id="content-addressed-gateway-or-cached-peer-retrieval"></span>Gateway endereçado por conteúdo ou recuperação de peer em cache

**Mecânica:** um gateway HTTP recupera um identificador de conteúdo IPFS (CID), possivelmente de seu cache ou de peers, e devolve o conteúdo verificável ao cliente. O editor original pode ver o gateway ou outros peers, em vez do leitor final; o gateway vê o IP do leitor e o CID solicitado. A recuperação nativa ponto a ponto expõe o cliente a peers e participantes de DHT/roteamento.<sup>[[24]](#references)</sup>

**Prós:** caches podem separar editor e leitor; conteúdo imutável pode ser verificado por hash; dados replicados sobrevivem à perda de um host; clientes HTTP não exigem uma pilha nativa de peers.

**Contras:** CIDs públicos e logs do gateway revelam interesses; o horário da primeira recuperação pode correlacionar editor e leitor; conteúdo web malicioso e riscos de mesma origem no estilo de caminho; gateways públicos são oferecidos em regime de melhor esforço e proíbem abusos.

**Procedimento:** (1) publique um arquivo de teste inofensivo em uma swarm IPFS privada própria ou em um gateway próprio; (2) registre seu CID; (3) recupere-o por meio de um gateway HTTP próprio separado, usando isolamento por subdomínio; (4) verifique os bytes em relação ao CID; (5) repita após o armazenamento em cache; (6) compare os logs do editor, dos peers e do gateway; (7) remova o pin e o conteúdo de teste quando terminar o período de retenção.

**Detecção:** gateways registram origem/CID; conexões DHT e com peers revelam a recuperação; o histórico do endpoint e os hashes de arquivos identificam o conteúdo. **OPSEC resiliente à captura:** não armazene chave privada de publicação em um cliente de campo somente leitura e criptografe conteúdo sensível antes de endereçá-lo por conteúdo. **Monitoramento:** gere alertas para pinning inesperado, mudança no conjunto de peers, solicitações de CID fora da lista de permissões ou notificações da conta do gateway.

## <span class="translation-source-anchor" id="private-information-retrieval-service"></span>Serviço de recuperação privada de informações

**Mecânica:** a Recuperação Privada de Informações (PIR) permite que um cliente recupere um registro de um banco de dados ocultando criptograficamente do servidor o índice selecionado, sob um modelo de ameaça declarado de servidor único ou múltiplos servidores. Ela protege a seleção da consulta em um conjunto de dados delimitado; não é acesso geral à web nem anonimato de IP.<sup>[[25]](#references)</sup>

**Prós:** forte privacidade de consultas específica da aplicação; modelo de vazamento mensurável; útil para diretórios de chaves, blocklists ou pequenos bancos de dados públicos; pode reduzir a necessidade de revelar termos exatos de busca.

**Contras:** sobrecarga de computação/largura de banda; o servidor aprende o horário da conexão/IP, a menos que seja combinado com um relay; versão do conjunto de dados, tamanho da resposta e estado da aplicação podem particionar os usuários; a maturidade da implementação varia.

**Procedimento:** (1) implante uma implementação de PIR auditada em um banco de dados sintético próprio; (2) publique a versão e os parâmetros do conjunto de dados; (3) recupere vários índices usando tamanhos de solicitação idênticos; (4) verifique a correção localmente; (5) compare os logs do servidor e confirme que o índice está ausente; (6) teste respostas maliciosas/truncadas e incompatibilidade de versões; (7) documente a suposição exata de privacidade, em vez de chamar isso de navegação anônima.

**Detecção:** as redes veem o uso e o volume do serviço; a telemetria do endpoint revela o cliente e o uso do registro final; um servidor comprometido pode manipular conjuntos de dados ou o tempo. **OPSEC resistente à captura:** mantenha apenas parâmetros do banco de dados público e um cache limitado no cliente. **Monitoramento:** valide raízes assinadas do conjunto de dados, formatos fixos de solicitação, alterações na taxa de erros e rotações de chaves do servidor.

## <span class="translation-source-anchor" id="constrained-server-side-fetcher-preview-or-rendering-service"></span>Serviço restrito de busca, pré-visualização ou renderização no servidor

**Mecânica:** um serviço remoto busca ou renderiza uma URL e retorna uma captura de tela, metadados ou conteúdo sanitizado. O destino vê o endereço do serviço de busca; o serviço vê o solicitante, a URL e o resultado. Abusar de bots de pré-visualização de links, scanners de segurança ou serviços de terceiros que buscam URLs não é uso autorizado de proxy.

**Prós:** isola conteúdo ativo da estação de trabalho; o destino recebe uma assinatura controlada do serviço de busca; pode impor limites de tipo de arquivo, tamanho, destino e renderização; ambiente de execução descartável.

**Contras:** o serviço tem conhecimento completo da solicitação; registros de conta/API/faturamento; risco de SSRF e exfiltração de dados; scripts, autenticação e sites interativos podem não funcionar; URLs exclusivas correlacionam o solicitante e a busca.

**Procedimento:** (1) implante um serviço de busca de propriedade da organização com uma lista de permissões estrita de domínios de teste próprios; (2) bloqueie endereços privados, link-local, de metadados e redirecionamentos para endereços não aprovados; (3) limite métodos, redirecionamentos, bytes e tempo de renderização; (4) remova credenciais/cookies; (5) envie uma URL própria; (6) compare os logs do solicitante, do serviço de busca e do destino; (7) destrua a instância de renderização e retenha a auditoria central conforme a política.

**Detecção:** o destino vê o ASN/a assinatura do serviço; os logs do provedor e do controlador mapeiam o solicitante à URL; processos/chamadas de API do endpoint mostram o envio. **OPSEC resistente à captura:** use um único token de projeto de curta duração, sem autorização para destinos arbitrários. **Monitoramento:** gere alertas para recusas da lista de permissões, violações de redirecionamento, buscas sem um ID de tarefa do controlador e notificações de abuso do provedor.

## <span class="translation-source-anchor" id="anycast-rendezvous-pool"></span>Pool de rendezvous anycast

**Mecânica:** vários nós controlados pela organização anunciam ou ficam à frente de um endereço de serviço estável, e o roteamento seleciona uma instância próxima. Anycast melhora a disponibilidade e oculta do cliente um back-end individual, mas o operador ainda controla todas as instâncias e o endereço do serviço é estável.<sup>[[26]](#references)</sup>

**Prós:** ingresso regional resiliente; não é necessária reconfiguração em campo quando uma instância falha; distribuição de DDoS/carga; a política central pode mover sessões entre nós conhecidos.

**Contras:** registros de BGP/CDN e do provedor identificam a organização; mudanças de rota podem interromper sessões com estado; o monitoramento varia conforme a localização do cliente; um único endereço estável é fácil de bloquear ou agrupar por reputação.

**Procedimento:** use um projeto da organização compatível com o provedor ou um laboratório de roteamento isolado: (1) implante dois endpoints de integridade autenticados e idênticos; (2) exponha um único endereço de serviço documentado; (3) mantenha o estado da sessão no broker, e não na borda; (4) retire um nó e verifique a reconexão; (5) teste a consistência de certificados, políticas e logs; (6) gere alertas para origens/regiões não autorizadas; (7) remova os anúncios e as credenciais no encerramento.

**Detecção:** BGP/RPKI/histórico, locação no provedor, certificados e comportamento idêntico do serviço identificam o pool. **OPSEC resistente à captura:** uma borda mantém apenas a identidade do serviço regional e nenhuma chave de operador ou de inscrição da frota. **Monitoramento:** faça sondagens em todas as regiões a partir de monitores autorizados, compare a origem da rota e o digest da configuração e trate uma origem inesperada como incidente.

## <span class="translation-source-anchor" id="quic-migration-and-multipath-tcp-continuity"></span>Continuidade com migração do QUIC e Multipath TCP

**Mecânica:** os IDs de conexão do QUIC podem manter uma sessão do cliente ativa durante a remarcação de NAT ou mudanças de endereço; o Multipath TCP pode transportar um único fluxo de bytes confiável por vários subfluxos. Eles melhoram a continuidade durante transições entre Wi-Fi e celular, mas expõem os caminhos antigo e novo ao mesmo peer e podem facilitar a correlação entre caminhos.<sup>[[27]](#references)</sup>

**Prós:** recuperação mais rápida durante mudanças de uplink; a sessão da aplicação não precisa ser reiniciada; o MPTCP pode combinar resiliência e throughput; valioso para nós de campo aprovados.

**Contras:** não oferece anonimato; o peer vê a migração/subfluxos; identificadores de conexão e tráfego simultâneo vinculam os caminhos; o suporte de middleboxes/operadoras varia; registros duplicados de provedores aumentam a exposição.

**Procedimento:** (1) habilite o transporte compatível somente entre um cliente de campo próprio e o rendezvous; (2) autentique a aplicação independentemente do IP; (3) inicie uma transferência limitada usando Wi-Fi aprovado; (4) mude para a rede celular da organização; (5) confirme a validação do caminho, a integridade dos dados e a ausência de fallback direto/em texto claro; (6) teste o tempo limite de inatividade e o retorno; (7) retenha os registros do broker de todas as transições de caminho.

**Detecção:** o peer observa diretamente a migração de endereço ou os subfluxos do MPTCP; os provedores de acesso veem suas respectivas partes; IDs de conexão, identidade TLS e temporização permitem correlacioná-los. **OPSEC resistente à captura:** armazene apenas material de sessão vinculado ao dispositivo e expire rapidamente o estado retomável. **Monitoramento:** gere alertas para mudanças de caminho impossíveis, redes não aprovadas simultâneas, ondas de migração e retomada após quarentena.

## <span class="translation-source-anchor" id="managed-cicd-or-ephemeral-automation-runner-egress"></span>Egress de runner gerenciado de CI/CD ou de automação efêmera

**Mecânica:** um workflow de propriedade da organização executa uma verificação de rede limitada em um runner hospedado. O destino vê um endereço de runner na nuvem, enquanto a plataforma retém atribuição de repositório, ator, workflow, token, log e faturamento. Isso é execução remota com egress atribuível, não anonimato perante o provedor.<sup>[[28]](#references)</sup>

**Prós:** ambiente limpo descartável; definição reproduzível da tarefa; nenhuma conexão de entrada; útil para verificações de disponibilidade distribuídas geograficamente; auditoria robusta do controlador.

**Contras:** a plataforma e a organização identificam o iniciador; tokens de workflow amplos e pull requests não confiáveis são perigosos; reputação compartilhada de IP; logs/artefatos podem reter segredos ou dados do destino.

**Procedimento:** (1) crie um repositório privado da organização e um ambiente para a avaliação; (2) permita apenas tarefas benignas fixas e aprovadas manualmente, direcionadas a endpoints próprios; (3) use permissões mínimas de workflow, somente leitura, e nenhum segredo de produção; (4) execute a verificação; (5) compare os registros do workflow, do provedor e do destino; (6) verifique se os artefatos não contêm credenciais; (7) exclua o token do ambiente e retenha a auditoria obrigatória.

**Detecção:** a auditoria do provedor e os logs do workflow fornecem atribuição direta; os destinos identificam ASNs/faixas de runners e padrões estáveis de solicitação. **OPSEC resistente à captura:** nunca coloque segredos de dispositivos de campo, assinatura, carteira ou administração da nuvem nas variáveis do runner. **Monitoramento:** exija aprovação de branch/ambiente e gere alertas para edições de workflow, execução de forks, leituras de segredos e destinos inesperados.

## <span class="translation-source-anchor" id="non-ip-local-first-hop-to-an-owned-gateway"></span>Primeiro salto local não IP para um gateway próprio

**Mecânica:** Bluetooth mesh, Wi-Fi Aware/Direct, rádio de baixa potência ou um link serial/óptico transporta mensagens limitadas de um sensor próximo a um gateway de Internet aprovado pelo proprietário. O próprio dispositivo de campo não tem rota para a Internet; o gateway é o único egress. O alcance de rádio e os limites do protocolo fazem disso um projeto de telemetria/armazenamento e encaminhamento, não de Internet anônima interativa.

**Prós:** remove uma pilha de Internet e credenciais do menor dispositivo de campo; baixo consumo de energia; o gateway centraliza a política; pode conectar zonas temporariamente sem cobertura.

**Contras:** descoberta por RF/física, pareamento e identificadores de dispositivo; baixa largura de banda e alcance; o gateway ainda vincula todas as mensagens; as restrições de espectro e criptografia variam; a captura pode expor dados em fila.

**Procedimento:** (1) obtenha aprovação do local e do espectro; (2) emparelhe um sensor próprio com um gateway próprio usando chaves exclusivas; (3) defina tipos de mensagem assinados e de tamanho fixo, TTL e taxa; (4) não forneça ao sensor uma rota IP padrão; (5) permita que o gateway encaminhe somente para um coletor próprio; (6) teste repetição, perda de alcance e indisponibilidade do gateway; (7) inventarie e recupere ambos os dispositivos.

**Detecção:** varredura de RF, banco de dados de pareamento, inspeção física e logs de processo/fluxo do gateway revelam o caminho. **OPSEC resistente à captura:** o sensor mantém apenas sua chave par a par e uma fila criptografada limitada, nunca credenciais de operador, Wi-Fi, celular ou controlador. **Monitoramento:** gere alertas para novos peers, retrocesso de sequência, falha de chave, taxa de RF incomum e mensagens recebidas por um gateway não registrado.

## <span class="translation-source-anchor" id="capturecompromise-exposure-matrix"></span>Matriz de exposição a captura/comprometimento

Esta tabela aplica uma verificação de resiliência à captura a cada família acima. “Minimizar” significa reduzir segredos e o raio de impacto em ativos autorizados; nunca significa apagar evidências ou se esconder de uma investigação.

| Família de técnicas | O que um endpoint/relay capturado pode revelar | Controle autorizado mínimo |
|---|---|---|
| NAT/CGNAT, Wi-Fi público, roteador de viagem | redes conhecidas, histórico de DHCP/portal, MACs, peer do túnel | dispositivo separado da organização; MAC privado quando compatível; nenhuma conta pessoal; inventário no controlador |
| VPN, VPS, HTTP/SOCKS/SSH, múltiplos saltos | provedor/nomes de host, chaves, rotas, logs e salto adjacente | uma identidade por avaliação; TTL curto; rotas restritas; revogação pelo broker; nenhuma chave mestra |
| Relay OHTTP/ODoH, MASQUE, relay de provedores divididos | configuração do relay/gateway, identificadores de aplicação e solicitações em cache | minimizar identificadores do payload; fixar a configuração aprovada; cache limitado; fallback direto estritamente desativado |
| Tor, bridge, serviço onion, I2P, mixnet, GNUnet | software instalado, material de bridge/onion, estado local e histórico de peers | cliente padrão; chaves de serviço separadas; estado mínimo criptografado; rotacionar a identidade de serviço comprometida |
| Navegador remoto/VDI/host de salto | token do workspace, área de transferência/arquivos e tenant remoto | MFA resistente a phishing no gateway; canais de transferência desabilitados; revogação rápida de sessão |
| Celular, satélite, APN privado | SIM/eSIM, IMEI/identidade do terminal, provedor e localização aproximada | contrato da organização; nenhuma co-localização pessoal; política restrita de APN/overlay; procedimento para suspender o serviço no provedor |
| Proxy residencial/cooperativo, laboratório ORB | identidade do agente, controlador/próximo salto, tráfego em cache | somente nós com consentimento/próprios; agente assinado; credencial por nó; mapeamento de participantes mantido pelo controlador |
| CDN/fronting, fast flux, serverless | tenant/origem/configuração, tokens de API, referências de implantação e faturamento | projeto dedicado; função com privilégio mínimo; token de implantação de curta duração; auditoria do provedor retida centralmente |
| Dead drop, caixa de entrada pull, armazenamento e encaminhamento | nomes de objetos, fila, tarefas/resultados em cache e dados de custódia | tarefas assinadas e limitadas; TTL; cache criptografado; identidade do produtor separada; logs imutáveis do servidor |
| Drop, vizinho mais próximo, bridge de longo alcance | serial/rádio/SSID/peer, chave do dispositivo, artefatos de posicionamento físico | posicionamento documentado; identidade exclusiva do dispositivo; nenhum segredo do operador; telemetria contra violação/estado; revogar e recuperar |
| TURN, overlay reverso, dual uplink | realm/broker, credencial do dispositivo, peer/rota e perfis de uplink | serviço restrito somente de saída; credencial do dispositivo de curta duração; login independente do operador; caminhos com falha fechada |
| Endereçamento temporário IPv6 | perfis, histórico do prefixo e estado do endpoint/aplicação | tratar apenas como medida antirrastreamento; preservar logs de rede; combinar com compartimentação do endpoint |
| Transporte plugável/laboratório de refração | configurações de bridge/broker/decoy, estado do Tor e chaves de pesquisa | cliente padrão ou laboratório isolado; nenhum estado de navegador pessoal; nenhuma sinalização de produção |
| IPFS/PIR/buscador | CID/consulta solicitada pelo cliente, conteúdo em cache, gateway ou token do serviço | cache limitado e criptografado; parâmetros somente públicos; token de serviço de lista de permissões e curta duração |
| Anycast/QUIC/MPTCP | nós de serviço, IDs de conexão, estado retomável e todos os caminhos conhecidos | somente identidade regional; curto período de retomada; revogação central de rotas/sessões |
| Runner gerenciado de CI/CD | repositório, workflow, token do provedor, logs e artefatos | workflow com privilégio mínimo; nenhum segredo de produção/campo/carteira; aprovação de ambiente |
| Salto local não IP | peer de rádio, chave par a par, mensagens em fila e identidade do gateway | chave par a par exclusiva; esquema fixo de mensagens; nenhuma credencial de Wi-Fi/celular/operador |

## <span class="translation-source-anchor" id="monitoring-possible-discovery-for-every-access-family"></span>Monitoramento de possível descoberta para cada família de acesso

Nenhum teste do lado do cliente comprova que um investigador ou defensor está observando. Monitore alterações nos sistemas pertencentes à avaliação, corrobore-as com o controlador/cliente e pare em vez de sondar observadores. As linhas abaixo abrangem todas as técnicas acima; combine-as com os [estados de alerta e o procedimento de resposta para nós de campo](capture-resilient-authorized-field-nodes.md#monitoring-for-discovery-loss-or-compromise).

| Técnicas abrangidas | Sinais seguros do lado do controlador | Condição de quarentena/parada |
|---|---|---|
| NAT/CGNAT, Wi-Fi público/de convidado, roteador de viagem, celular/eSIM, satélite, APN privado | concessão/sessão de portal/operadora, tupla pública, alteração de BSSID/célula/caminho, notificação do provedor | rede/SIM/dispositivo não aprovado, deslocamento inexplicado ou escalonamento do provedor/SOC |
| VPN/VPS, HTTP/SOCKS/SSH, múltiplos saltos, proxy residencial/cooperativo | autenticação do peer, estado do túnel, vazamentos de rota/DNS, novo evento de administrador/API, reclamação | credencial duplicada/roubada, administrador desconhecido, fallback direto ou egress fora do escopo |
| OHTTP/ODoH/ECH, MASQUE, relay de provedores divididos, TURN | alocação do relay/gateway, versão da chave/configuração, conexão direta não suportada, taxa de erros/repetições | incompatibilidade de chave, fallback direto, realm/peer desconhecido ou notificação de abuso do provedor |
| Tor Browser, bridges, Snowflake/WebTunnel/obfs4/meek, VPN±Tor, serviço onion | estado de inicialização, falha de circuito, saúde do descritor/serviço onion e página canário própria | cruzamento com conta pessoal, conexão inesperada fora do Tor ou chave de serviço comprometida |
| I2P, mixnet, GNUnet, mesh/armazenamento e encaminhamento, salto local não IP | conjunto de peers, idade/seqüência da fila, chegada ao gateway, associação de rádio e hash de conteúdo | peer/gateway desconhecido, retrocesso de sequência, conteúdo não autorizado ou registro de custódia ausente |
| Navegador remoto/VDI/host de salto, runner de CI/CD, serverless | sessão do IdP, alteração de workflow/imagem/configuração, novo uso de token, auditoria de artefato/exportação e da nuvem | login/edição de workflow desconhecido, leitura de segredo, destino inesperado ou escalonamento de função no projeto |
| Laboratório ORB, fast flux/DGA, CDN/fronting, dead drop/caixa de entrada pull | inventário de nós próprios, acesso a DNS/borda/objeto, grafo do controlador, assinatura e TTL da tarefa | nó/origem/gravador de objeto desconhecido, tarefa sem assinatura/repetida, topologia que escapa do laboratório |
| Drop/bridge de vizinho mais próximo/alcance longo/overlay de saída/dual uplink | heartbeat assinado, hash de inicialização/configuração, estado do invólucro, contexto de AP/switch, identidade duplicada | nó movido/aberto, inicialização/hash/caminho inesperado, uso de sentinela ou relato do local |
| Endereços temporários IPv6, migração QUIC, MPTCP | prefixo delegado, ID de conexão/subfluxos, validação do caminho e sessão do broker | migração impossível, caminhos não aprovados simultâneos ou retomada de sessão após revogação |
| IPFS/cache, PIR, buscador restrito | CID/formato de consulta/versão da raiz, alteração de peer/gateway, negação de redirecionamento/lista de permissões | pin/consulta/destino inesperado, raiz de conjunto de dados sem assinatura ou notificação de abuso do provedor |
| Laboratório de refração/roteamento decoy, rendezvous anycast | decisão de desvio própria, chegada ao proxy, origem BGP/RPKI, digest de configuração regional | sinal de caminho de produção, origem de rota desconhecida, inconsistência de região/configuração |

## <span class="translation-source-anchor" id="choosing-and-testing-a-path"></span>Escolhendo e testando um caminho

1. Identifique o observador que deseja remover e os dados que deseja ocultar.
2. Selecione a família menos complexa que o remova.
3. Desenhe os observadores da origem, entrada, percurso, saída, DNS, conta e pagamento.
4. Use uma identidade separada de endpoint/aplicação.
5. Verifique IPv4, IPv6, DNS, WebRTC/desvio da aplicação e a visão do destino.
6. Interrompa cada salto e confirme que a falha é fechada.
7. Compare os logs de cada componente que você controla.
8. Registre os vínculos residuais de temporização, provedor, endpoint e presença física.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [EFF — Escolhendo a VPN certa para você](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [RFC 9458 — HTTP Oblivious](https://www.rfc-editor.org/rfc/rfc9458.html)
- [3] [RFC 9298 — Proxy de UDP em HTTP](https://www.rfc-editor.org/rfc/rfc9298.html) and [RFC 9484 — Proxying IP in HTTP](https://www.rfc-editor.org/rfc/rfc9484.html)
- [4] [Tor Project — Proteções do Tor](https://support.torproject.org/about-tor/introduction/protections/) and [Tor specification introduction](https://spec.torproject.org/intro/)
- [5] [Tor Project — Desbloqueando o Tor](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [6] [Tor Project — Usando o Tor Browser com uma VPN](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [7] [Tor Project — Visão geral dos serviços onion](https://community.torproject.org/onion-services/overview/)
- [8] [I2P — Modelo de ameaça](https://www.i2p.net/en/docs/overview/threat-model/)
- [9] [Katzenpost — Modelo de ameaça](https://katzenpost.network/docs/threat_model/)
- [10] [GNUnet — Compartilhamento anônimo de arquivos](https://docs.gnunet.org/master/users/fs.html) and [GNUnet VPN limitations](https://docs.gnunet.org/latest/users/vpn.html)
- [11] [RFC 9230 — DoH Oblivious](https://www.rfc-editor.org/rfc/rfc9230.html) and [RFC 9849 — Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html)
- [12] [Segurança das plataformas Apple — Segurança do Retransmissor Privado do iCloud](https://support.apple.com/guide/security/secad8ce3233/web)
- [13] [GSMA — Registro obrigatório de SIM](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [Kaspersky Securelist — Turla via satélite](https://securelist.com/satellite-turla-apt-command-and-control-in-the-sky/72081/)
- [15] [Google Cloud/Mandiant — Atores de espionagem ligados à China usam redes ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [16] [MITRE ATT&CK — Encaminhamento de domínio (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [17] [MITRE ATT&CK — DNS Fast Flux (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [18] [Volexity — O ataque do vizinho mais próximo](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [19] [RFC 8656 — Traversal usando retransmissores em torno de NAT (TURN)](https://www.rfc-editor.org/rfc/rfc8656.html)
- [20] [WireGuard — Início rápido: Persistência de traversal de NAT e firewall](https://www.wireguard.com/quickstart/)
- [21] [RFC 8981 — Extensões de endereço temporário para configuração automática de endereços sem estado em IPv6](https://www.rfc-editor.org/rfc/rfc8981.html)
- [22] [Tor Project — Transportes conectáveis e pontes](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/) and [Using Snowflake](https://support.torproject.org/anti-censorship/how-can-i-use-snowflake/)
- [23] [Refraction Networking — pesquisa sobre o projeto e sua implantação](https://refraction.network/) and [Running Refraction Networking for Real](https://refraction.network/papers/deployment-pets20.pdf)
- [24] [IPFS — Conceitos de gateway HTTP e ciclo de vida da solicitação](https://docs.ipfs.tech/concepts/ipfs-gateway/)
- [25] [IETF PEARG — Visão geral da recuperação privada de informações](https://datatracker.ietf.org/meeting/121/materials/slides-121-pearg-call-me-by-my-name-simple-practical-private-information-retrieval-for-keyword-queries-00)
- [26] [RFC 4786 — Operação de serviços Anycast](https://www.rfc-editor.org/rfc/rfc4786.html)
- [27] [RFC 9000 — Migração de conexão QUIC](https://www.rfc-editor.org/rfc/rfc9000.html) and [RFC 8684 — Multipath TCP](https://www.rfc-editor.org/rfc/rfc8684.html)
- [28] [GitHub — Referência dos executores hospedados pelo GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
{{#include ../banners/hacktricks-training.md}}
