# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>IA em Cibersegurança

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Principais algoritmos de machine learning

O melhor ponto de partida para aprender sobre IA é entender como funcionam os principais algoritmos de machine learning. Isso ajudará você a entender como a IA funciona, como usá-la e como atacá-la:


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

Para divisões de datasets, métricas clássicas e ataques pelo lado da resposta à avaliação baseada em LLMs, consulte [preparação e avaliação de dados do modelo](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Arquitetura de LLMs

Na página a seguir, você encontrará os conceitos básicos de cada componente para criar um LLM básico usando transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Ferramentas e plataformas de modelos

Para executar, fazer fine-tuning, disponibilizar ou experimentar modelos, use o [guia de ferramentas e plataformas de modelos de IA](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Segurança de IA

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Limites de confiança de gateways de LLM

Para segurança de gateways, consulte:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologia de segurança de agentes de IA

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Frameworks de risco de IA

Dois frameworks úteis para começar a avaliar riscos de sistemas de IA são o OWASP Machine Learning Security Top 10 e o Secure AI Framework (SAIF) do Google. Eles são complementares, não uma lista exaustiva de frameworks de risco de IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Ataques adversariais guiados por interpretabilidade mecanística

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Limites de confiança de navegadores incorporados

Para pontes de navegadores de assistentes de desktop, falsificação de endereço de abas e leitura de arquivos locais no contexto de workers, consulte [limites de confiança de navegadores incorporados em assistentes de IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Segurança de prompts de IA

Os LLMs fizeram o uso de IA explodir nos últimos anos, mas não são perfeitos e podem ser enganados por prompts adversariais. Este é um tema muito importante para entender como usar a IA com segurança e como atacá-la:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE em modelos de IA

É muito comum desenvolvedores e empresas executarem modelos baixados da Internet; no entanto, apenas carregar um modelo pode ser suficiente para executar código arbitrário no sistema. Este é um tema muito importante para entender como usar a IA com segurança e como atacá-la:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Para conhecer os riscos de carregamento de modelos Keras `.keras`/HDF5, as camadas Lambda e a análise de gadgets após a correção, consulte [desserialização de modelos Keras e busca por gadgets](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Bypass de KYC assistido por IA

Vídeos generativos podem ser combinados com injeção de câmera virtual e manipulação de API de câmera para burlar fluxos fracos de KYC, verificação de idade e prova de vida biométrica:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protocolo Model Context Protocol para IA

MCP (Model Context Protocol) é um protocolo aberto para conectar aplicações de IA a ferramentas e fontes de dados. Como servidores MCP podem expor dados e ações, as avaliações devem incluir autorização, consentimento, validação de entradas de ferramentas e revisão dos limites de confiança.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Para usar um cliente MCP para revisar tráfego web interceptado, consulte [Burp MCP: revisão de tráfego assistida por LLM](../pentesting-web/burp-mcp.md); testar o próprio servidor MCP continua sendo parte do capítulo sobre segurança de MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocolo AI Agent-to-Agent (A2A)

O A2A permite que agentes descubram uns aos outros por meio de um cartão de agente e enviem tarefas uns aos outros via HTTP. Teste cartões de agente, autorização de tarefas, webhooks de notificações push e cartões estendidos:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Serviços de IA self-hosted expostos

Identificação e teste de executores de modelos, construtores de agentes, UIs de demonstração de ML, clusters de computação e bancos de dados vetoriais expostos que funcionam sem autenticação:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing assistido por IA e descoberta automatizada de vulnerabilidades


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Revisão de código-fonte assistida por IA e validação de vulnerabilidades

Para revisão de fontes e destinos, fluxos de tarefas de pontos de entrada mobile, auditorias de padrões de kernel e validação condicionada a evidências:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Engenharia reversa assistida por IA

[Elevação parcial, detecção de MBA de invariantes, decodificação vinculada ao ambiente e validação de extratores automatizados](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bots de pentest web black-box com IA

Agentes com tecnologia de LLM podem automatizar fluxos de pentest web black-box de longa duração quando contam com observabilidade, orquestração, gerenciamento de sessões autenticadas e validação adversarial:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [OWASP Top 10 de Segurança de Machine Learning](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Secure AI Framework (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introdução](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
