# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>IA em cibersegurança

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Principais algoritmos de aprendizado de máquina

O melhor ponto de partida para aprender sobre IA é entender como funcionam os principais algoritmos de aprendizado de máquina. Isso ajudará você a entender como a IA funciona, como usá-la e como atacá-la:


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Preparação e avaliação de dados do modelo

Para divisões de conjuntos de dados, métricas clássicas e ataques no lado das respostas à avaliação baseada em LLMs, consulte [preparação e avaliação de dados do modelo](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Arquitetura de LLMs

Na página a seguir, você encontrará os conceitos básicos de cada componente para criar um LLM básico usando transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Ferramentas e plataformas de modelos de IA

Para executar, ajustar, disponibilizar ou experimentar modelos, consulte o [guia de ferramentas e plataformas de modelos de IA](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Segurança de IA

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Limites de confiança de gateways de LLMs

Para saber mais sobre segurança de gateways, consulte:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologia de segurança de agentes de IA

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Frameworks de risco de IA

Dois frameworks úteis para começar a avaliar os riscos de sistemas de IA são o OWASP Machine Learning Security Top 10 e o Secure AI Framework (SAIF) do Google. Eles são complementares, não uma lista exaustiva de frameworks de risco de IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Ataques adversariais guiados por interpretabilidade mecanística

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Limites de confiança de navegadores incorporados

Para saber mais sobre pontes entre assistentes de desktop e navegadores, falsificação de endereços de abas e leitura de arquivos locais no contexto de workers, consulte [limites de confiança de navegadores incorporados em assistentes de IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Segurança de prompts de IA

Os LLMs fizeram o uso da IA explodir nos últimos anos, mas não são perfeitos e podem ser enganados por prompts adversariais. Este é um tema muito importante para entender como usar a IA com segurança e como atacá-la:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE em modelos de IA

É muito comum que desenvolvedores e empresas executem modelos baixados da Internet. No entanto, apenas carregar um modelo pode ser suficiente para executar código arbitrário no sistema. Este é um tema muito importante para entender como usar a IA com segurança e como atacá-la:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Para saber mais sobre os riscos de carregamento de modelos `.keras`/HDF5 no Keras, camadas Lambda e análise de gadgets após a correção, consulte [desserialização de modelos Keras e busca de gadgets](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Contorno de KYC assistido por IA

Vídeo generativo pode ser combinado com injeção de câmera virtual e manipulação da API da câmera para contornar processos frágeis de KYC, verificação de idade e prova de vida biométrica:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protocolo de Contexto de Modelo de IA

O MCP (Model Context Protocol) é um protocolo aberto para conectar aplicações de IA a ferramentas e fontes de dados. Como os servidores MCP podem expor dados e ações, as avaliações devem incluir autorização, consentimento, validação das entradas das ferramentas e análise dos limites de confiança.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Para usar um cliente MCP na análise de tráfego web interceptado, consulte [Burp MCP: análise de tráfego assistida por LLM](../pentesting-web/burp-mcp.md); os testes do próprio servidor MCP continuam no capítulo sobre segurança do MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocolo de Agente para Agente (A2A) de IA

O A2A permite que agentes descubram uns aos outros por meio de um cartão de agente e enviem tarefas entre si por HTTP. Teste cartões de agente, autorização de tarefas, webhooks de notificações push e cartões estendidos:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Serviços de IA auto-hospedados expostos

Identificação e teste de executores de modelos, criadores de agentes, interfaces de demonstração de ML, clusters de computação e bancos de dados vetoriais expostos que funcionam sem autenticação:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Reforço da segurança da inferência de LLM auto-hospedada

Para controles de implantação local, consulte [reforço da segurança da inferência de LLM auto-hospedada](AI-Self-Hosted-LLM-Inference-Hardening.md): vazamento de prompts, contêineres sem privilégios de root, acesso a dispositivos GPU e confinamento por LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing assistido por IA e descoberta automatizada de vulnerabilidades


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Revisão de código-fonte e validação de vulnerabilidades com assistência de IA

Para análise de origem/destino, fluxos de tarefas de pontos de entrada móveis, auditorias de padrões do kernel e validação condicionada a evidências:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Engenharia reversa assistida por IA

[Elevação parcial, detecção de MBA invariável, decodificação vinculada ao ambiente e validação de extratores automatizados](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bots de pentest web de IA caixa-preta

Agentes baseados em LLM podem automatizar fluxos de trabalho prolongados de pentest web de caixa-preta quando contam com observabilidade, orquestração, gerenciamento de sessões autenticadas e validação adversarial:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [OWASP — Top 10 de Segurança de Aprendizado de Máquina](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Estrutura de IA Segura (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introdução](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
