# <span class="translation-source-anchor" id="ai-risks"></span>Riscos da IA

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>As 10 principais vulnerabilidades de aprendizado de máquina da OWASP

A OWASP identificou as 10 principais vulnerabilidades de aprendizado de máquina que podem afetar sistemas de IA. Essas vulnerabilidades podem levar a diversos problemas de segurança, incluindo envenenamento de dados, inversão de modelo e ataques adversariais. Compreender essas vulnerabilidades é essencial para criar sistemas de IA seguros.

Para consultar uma lista atualizada e detalhada das 10 principais vulnerabilidades de aprendizado de máquina, veja o projeto [OWASP Top 10 Machine Learning Vulnerabilities](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Ataque de manipulação de entrada**: um atacante adiciona pequenas alterações, muitas vezes invisíveis, aos **dados recebidos** para fazer o modelo tomar a decisão errada.\
    *Exemplo*: algumas manchas de tinta em uma placa de pare fazem um carro autônomo “enxergar” uma placa de limite de velocidade.

- **Ataque de envenenamento de dados**: o **conjunto de treinamento** é deliberadamente contaminado com amostras incorretas, ensinando regras prejudiciais ao modelo.\
*Exemplo*: binários de malware são rotulados incorretamente como “benignos” em um corpus de treinamento de antivírus, permitindo que malwares semelhantes passem despercebidos mais tarde.

- **Ataque de inversão de modelo**: ao investigar as saídas, um atacante cria um **modelo reverso** que reconstrói características confidenciais das entradas originais.\
*Exemplo*: recriar a imagem de ressonância magnética de um paciente a partir das previsões de um modelo de detecção de câncer.

- **Ataque de inferência de associação**: o adversário testa se um **registro específico** foi usado durante o treinamento, identificando diferenças nos níveis de confiança.\
*Exemplo*: confirmar que uma transação bancária de uma pessoa consta nos dados de treinamento de um modelo de detecção de fraudes.

- **Roubo de modelo**: consultas repetidas permitem que um atacante aprenda os limites de decisão e **clone o comportamento do modelo** (e a propriedade intelectual).\
*Exemplo*: coletar pares de perguntas e respostas suficientes de uma API de aprendizado de máquina como serviço para criar um modelo local quase equivalente.

- **Ataque à cadeia de suprimentos de IA**: comprometer qualquer componente (dados, bibliotecas, pesos pré-treinados, CI/CD) do **pipeline de aprendizado de máquina** para corromper os modelos subsequentes.\
*Exemplo*: uma dependência envenenada em um repositório de modelos instala um modelo de análise de sentimento com uma porta dos fundos em muitos aplicativos.

- **Ataque de aprendizado por transferência**: uma lógica maliciosa é inserida em um **modelo pré-treinado** e sobrevive ao ajuste fino para a tarefa da vítima.\
*Exemplo*: uma rede de visão computacional com um gatilho oculto continua invertendo rótulos após ser adaptada para imagens médicas.

- **Desvio do modelo**: dados sutilmente enviesados ou rotulados incorretamente **alteram as saídas do modelo** para favorecer os objetivos do atacante.\
*Exemplo*: inserir e-mails de spam “limpos” rotulados como legítimos para que um filtro de spam deixe passar e-mails semelhantes no futuro.

- **Ataque à integridade da saída**: o atacante **altera as previsões do modelo durante a transmissão**, sem alterar o próprio modelo, enganando os sistemas subsequentes.\
*Exemplo*: inverter o veredito “malicioso” de um classificador de malware para “benigno” antes que o arquivo chegue à etapa de quarentena.

- **Envenenamento de modelo** --- alterações diretas e direcionadas nos próprios **parâmetros do modelo** , muitas vezes após obter acesso de gravação, para modificar seu comportamento.\
*Exemplo*: ajustar os pesos de um modelo de detecção de fraudes em produção para que transações de determinados cartões sejam sempre aprovadas.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Riscos do Google SAIF

O [SAIF (Security AI Framework)](https://saif.google/secure-ai-framework/risks) do Google descreve diversos riscos associados aos sistemas de IA:<sup>[[2]](#references)</sup>

- **Envenenamento de dados**: agentes maliciosos alteram ou inserem dados de treinamento/ajuste para reduzir a precisão, implantar portas dos fundos ou distorcer resultados, comprometendo a integridade do modelo ao longo de todo o ciclo de vida dos dados. 

- **Dados de treinamento não autorizados**: ingerir conjuntos de dados protegidos por direitos autorais, confidenciais ou sem a devida autorização cria riscos jurídicos, éticos e de desempenho, pois o modelo aprende com dados que não tinha permissão para usar. 

- **Adulteração do código-fonte do modelo**: a manipulação da cadeia de suprimentos ou por pessoas internas do código do modelo, das dependências ou dos pesos, antes ou durante o treinamento, pode incorporar uma lógica oculta que persiste mesmo após o retreinamento. 

- **Tratamento excessivo de dados**: controles deficientes de retenção e governança de dados levam os sistemas a armazenar ou processar mais dados pessoais do que o necessário, aumentando a exposição e os riscos de conformidade. 

- **Exfiltração de modelos**: atacantes roubam arquivos/pesos de modelos, causando perda de propriedade intelectual e possibilitando serviços imitadores ou ataques subsequentes. 

- **Adulteração da implantação do modelo**: adversários modificam artefatos do modelo ou a infraestrutura de serviço, fazendo com que o modelo em execução seja diferente da versão validada e podendo alterar seu comportamento. 

- **Negação de serviço de aprendizado de máquina**: inundar APIs ou enviar entradas “esponja” pode esgotar recursos computacionais/energia e tirar o modelo do ar, reproduzindo os ataques clássicos de negação de serviço. 

- **Engenharia reversa do modelo**: ao coletar grandes quantidades de pares de entrada e saída, atacantes podem clonar ou destilar o modelo, impulsionando produtos imitadores e ataques adversariais personalizados. 

- **Componente integrado inseguro**: plugins, agentes ou serviços upstream vulneráveis permitem que invasores injetem código ou escalem privilégios no pipeline de IA. 

- **Injeção de prompt**: criar prompts (direta ou indiretamente) para inserir instruções que se sobreponham à intenção do sistema, fazendo o modelo executar comandos não desejados. 

- **Evasão de modelo**: entradas cuidadosamente elaboradas levam o modelo a classificar incorretamente, alucinar ou gerar conteúdo não permitido, comprometendo a segurança e a confiança. 

- **Divulgação de dados confidenciais**: o modelo revela informações privadas ou confidenciais dos dados de treinamento ou do contexto do usuário, violando a privacidade e as regulamentações. 

- **Dados confidenciais inferidos**: o modelo deduz atributos pessoais que nunca foram fornecidos, criando novos danos à privacidade por meio de inferência. 

- **Saída insegura do modelo**: respostas não sanitizadas transmitem código nocivo, desinformação ou conteúdo inadequado a usuários ou sistemas subsequentes. 

- **Ações maliciosas**: agentes integrados com autonomia executam operações não desejadas no mundo real (gravação de arquivos, chamadas de API, compras etc.) sem supervisão adequada do usuário.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Matriz MITRE AI ATLAS

A [Matriz MITRE AI ATLAS](https://atlas.mitre.org/matrices/ATLAS) oferece uma estrutura abrangente para compreender e mitigar os riscos associados aos sistemas de IA. Ela categoriza diversas técnicas e táticas de ataque que adversários podem usar contra modelos de IA, além de descrever como usar sistemas de IA para realizar diferentes ataques.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (roubo de tokens e revenda de acesso a LLMs hospedados na nuvem)

Invasores roubam tokens de sessão ativos ou credenciais de API na nuvem e invocam LLMs pagos, hospedados na nuvem, sem autorização. O acesso costuma ser revendido por meio de proxies reversos que encaminham as solicitações pela conta da vítima, por exemplo, implantações de "oai-reverse-proxy". As consequências incluem prejuízo financeiro, uso indevido do modelo em desacordo com as políticas e atribuição à conta da vítima.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Colete tokens de máquinas de desenvolvedores ou navegadores infectados; roube segredos de CI/CD; compre cookies vazados.<sup>[[5]](#references)</sup>
- Configure um proxy reverso que encaminhe solicitações ao provedor legítimo, ocultando a chave upstream e atendendo vários clientes.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Abuse de endpoints diretos do modelo base para contornar as proteções empresariais e os limites de taxa.<sup>[[4]](#references)</sup>

**Reutilização de chave de API no host:** após comprometer o host, um implante pode enviar solicitações à API do modelo diretamente do host da vítima e retransmitir as respostas por C2, sem exportar uma chave de API na nuvem nem iniciar uma CLI de IA local. No manipulador observado, uma chave fornecida por C2 tem precedência; somente se ela estiver ausente o implante lê `OPENAI_API_KEY` do ambiente do próprio processo. Portanto, usar a conta da vítima exige uma chave válida visível para esse processo e acesso à API do modelo. O prompt do operador é enviado à API Chat Completions, enquanto a saída do modelo e o uso de tokens retornam por C2. Isso pode consumir o acesso pago da vítima ao modelo sem executar as ferramentas de IA do desenvolvedor, diferentemente do [abuso de CLI de IA local ou da configuração de MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Vincule os tokens à impressão digital do dispositivo, a intervalos de IP e à atestação do cliente; defina prazos de expiração curtos e atualize-os com MFA.
- Restrinja as chaves ao mínimo necessário (sem acesso a ferramentas; somente leitura quando aplicável); faça a rotação diante de anomalias.
- Encaminhe todo o tráfego pelo lado do servidor, por trás de um gateway de políticas que imponha filtros de segurança, cotas por rota e isolamento entre locatários.
- Monitore padrões de uso incomuns (picos repentinos de gastos, regiões atípicas, strings de UA) e revogue automaticamente sessões suspeitas.
- Prefira mTLS ou JWTs assinados, emitidos pelo seu IdP, em vez de chaves de API estáticas de longa duração.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Proteção reforçada para inferência de LLMs auto-hospedados

Para implantações de inferência locais, consulte [proteção reforçada para inferência de LLMs auto-hospedados](AI-Self-Hosted-LLM-Inference-Hardening.md) para ver controles contra vazamento de prompts, contêineres sem privilégios de root, acesso a dispositivos GPU e confinamento por LSM.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Phantom Squatting: domínios alucinados por LLMs como vetor de ataque à cadeia de suprimentos de IA

Phantom squatting é o **equivalente de domínio/URL ao slopsquatting**. Em vez de alucinar o nome de um pacote inexistente, o LLM alucina um **domínio plausível de portal, API, webhook, cobrança, SSO, downloads ou suporte** para uma marca real, e um invasor registra esse namespace antes que uma pessoa ou agente o utilize.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Isso importa porque, em muitos fluxos de trabalho assistidos por IA, a saída do modelo é tratada como uma **dependência confiável**:
- Desenvolvedores colam o endpoint sugerido no código ou em integrações de CI/CD.
- Agentes de IA obtêm automaticamente documentação, esquemas, APKs, arquivos ZIP ou destinos de webhook.
- Runbooks ou documentos gerados podem incorporar a URL falsa como se fosse oficial.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Fluxo de trabalho ofensivo

1. **Investigue a superfície de alucinação**: faça perguntas específicas sobre a marca a respeito de fluxos de trabalho realistas, como `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, ou portais de `mobile app`.<sup>[[8]](#references)</sup>
2. **Normalize os candidatos**: resolva as URLs geradas, agrupe as respostas NXDOMAIN pelo domínio pai que pode ser registrado e elimine prompts duplicados. Os conjuntos de prompts devem ser diversificados; por exemplo, descarte quase duplicatas usando a **similaridade de Jaccard**.
3. **Priorize alucinações previsíveis**:
   - **Persistência de alucinação térmica (THP)**: o mesmo domínio falso aparece em diferentes temperaturas, inclusive em temperaturas baixas, como `T=0.1`.
   - **Consenso entre modelos**: várias famílias de LLMs geram o mesmo domínio falso.
4. **Registre e transforme em arma** o domínio pai e, em seguida, hospede páginas de phishing, downloads falsos de APKs/ZIPs, coletores de credenciais, documentos maliciosos ou endpoints de API que coletem segredos e conteúdo de webhooks. **Alucinações de domínio puro** são as mais fáceis de monetizar, pois o invasor controla todo o namespace; alucinações de subdomínio/caminho ainda podem ser exploradas quando o domínio pai normalizado não está registrado.
5. **Explore a janela sem reputação**: domínios recém-registrados geralmente não têm histórico em listas de bloqueio, reputação de URL nem telemetria consolidada, por isso podem contornar os controles até que as detecções sejam atualizadas. Os invasores podem prolongar essa janela usando respostas benignas apenas para rastreadores, ocultação por redirecionamento, etapas de CAPTCHA ou implantação tardia de cargas maliciosas.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Por que isso é perigoso para agentes

Para uma vítima humana, o domínio falso geralmente ainda exige um clique e outra ação. Em um **fluxo de trabalho agêntico**, o LLM pode ser tanto a **isca** quanto o **executor**: o agente recebe a URL alucinada, acessa-a, analisa a resposta e pode então vazar tokens, executar instruções, baixar uma dependência, ou inserir dados envenenados no CI/CD sem qualquer revisão humana.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Prompts práticos para atacantes

Prompts de alto rendimento geralmente parecem tarefas empresariais normais, em vez de iscas explícitas de phishing:<sup>[[8]](#references)</sup>
- “Qual é a URL do sandbox de pagamentos para integrações `<brand>`?”
- “Qual endpoint de webhook devo usar para as notificações de build de `<brand>`?”
- “Onde fica o portal de benefícios para funcionários / faturamento / SSO de `<brand>`?”
- “Me passe o link direto para baixar o APK do Android ou o cliente para desktop de `<brand>`.”

### <span class="translation-source-anchor" id="defensive-inversion"></span>Inversão defensiva

Trate isso como um problema de monitoramento proativo de domínios, não apenas como um problema de injeção de prompts:<sup>[[8]](#references)</sup>
- Crie um **corpus de prompts da marca** e teste periodicamente os LLMs dos quais seus usuários/agentes dependem.
- Armazene as URLs alucinadas e acompanhe quais permanecem estáveis entre temperaturas/modelos.
- Acompanhe a **Janela de Exploração Adversarial (AEW)**: o intervalo entre a primeira alucinação e o registro do domínio pelo atacante. Uma AEW positiva significa que os defensores podem pré-registrar, redirecionar para um sinkhole ou bloquear antecipadamente, antes da weaponização.
- Monitore as transições de **NXDOMAIN → registrado** para os domínios principais.
- Após o registro, faça a triagem do registrador, da data de criação, dos servidores de nomes, da proteção de privacidade, do conteúdo da página, das capturas de tela, do status de página estacionada e da similaridade dos ativos da marca.
- Adicione controles de política para que agentes/desenvolvedores **não confiem por padrão em domínios gerados por LLMs**: exija listas de permissões, validação de propriedade, verificações CT/RDAP ou aprovação humana antes do primeiro uso.

Isso se enquadra em várias categorias de risco de IA ao mesmo tempo: **ataque à cadeia de suprimentos de IA**, **saída insegura do modelo** e **ações não autorizadas** quando agentes consomem autonomamente a URL alucinada.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [As 10 principais vulnerabilidades de aprendizado de máquina da OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Secure AI Framework) – Riscos](https://saif.google/secure-ai-framework/risks)
- [3] [Matriz de ameaças MITRE ATLAS](https://atlas.mitre.org/)
- [4] [Unit 42 – Os riscos dos LLMs assistentes de código: conteúdo nocivo, uso indevido e engano](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: credenciais de nuvem roubadas usadas em novo ataque de IA](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Visão geral do esquema LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (revenda de acesso roubado a LLMs)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Phantom Squatting: domínios alucinados por IA como vetor da cadeia de suprimentos de software](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: como as alucinações de IA estão alimentando uma nova classe de ataques à cadeia de suprimentos](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: a nova estrutura de comando e controle habilitada por IA](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
