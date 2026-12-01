# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>IA en ciberseguridad

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Principales algoritmos de aprendizaje automático

El mejor punto de partida para aprender sobre IA es comprender cómo funcionan los principales algoritmos de aprendizaje automático. Esto te ayudará a entender cómo funciona la IA, cómo usarla y cómo atacarla:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Preparación y evaluación de datos de modelos

Para consultar sobre particiones de conjuntos de datos, métricas clásicas y ataques al lado de la respuesta contra la evaluación basada en LLM, consulta [preparación y evaluación de datos de modelos](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Arquitectura de los LLM

En la siguiente página encontrarás los conceptos básicos de cada componente para crear un LLM básico usando transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Herramientas y plataformas de modelos

Para ejecutar, ajustar, servir o probar modelos, usa la [guía de herramientas y plataformas de modelos de IA](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Seguridad de la IA

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Límites de confianza de los gateways de LLM

Para consultar sobre la seguridad de los gateways, visita:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodología de seguridad de agentes de IA

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Marcos de riesgo de la IA

Dos marcos útiles para empezar a evaluar los riesgos de los sistemas de IA son OWASP Machine Learning Security Top 10 y Google's Secure AI Framework (SAIF). Son complementarios, no una lista exhaustiva de marcos de riesgo de la IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Ataques adversarios guiados por interpretabilidad mecanicista

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Límites de confianza de navegadores integrados

Para consultar sobre puentes de navegador de asistentes de escritorio, suplantación de direcciones de pestañas y lecturas de archivos locales desde el contexto de trabajadores, visita [límites de confianza de los navegadores integrados en asistentes de IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Seguridad de los prompts de IA

Los LLM han hecho que el uso de la IA se dispare en los últimos años, pero no son perfectos y pueden ser engañados mediante prompts adversarios. Este es un tema muy importante para entender cómo usar la IA de forma segura y cómo atacarla:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE en modelos de IA

Es muy común que desarrolladores y empresas ejecuten modelos descargados de Internet; sin embargo, con solo cargar un modelo podría bastar para ejecutar código arbitrario en el sistema. Este es un tema muy importante para entender cómo usar la IA de forma segura y cómo atacarla:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Para consultar sobre los riesgos al cargar modelos de Keras `.keras`/HDF5, las capas Lambda y el análisis de gadgets después de una corrección, visita [deserialización de modelos de Keras y búsqueda de gadgets](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Evasión de KYC asistida por IA

El video generativo puede combinarse con la inyección de cámaras virtuales y la manipulación de la API de la cámara para evadir flujos de trabajo deficientes de KYC, verificación de edad y detección de vida biométrica:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protocolo de contexto de modelos de IA

MCP (Model Context Protocol) es un protocolo abierto para conectar aplicaciones de IA con herramientas y fuentes de datos. Como los servidores MCP pueden exponer datos y acciones, las evaluaciones deben incluir la autorización, el consentimiento, la validación de entradas de herramientas y la revisión de los límites de confianza.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Para usar un cliente MCP para revisar el tráfico web interceptado, consulta [Burp MCP: revisión de tráfico asistida por LLM](../pentesting-web/burp-mcp.md); las pruebas del servidor MCP en sí siguen en el capítulo sobre seguridad de MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocolo de agente a agente (A2A) de IA

A2A permite que los agentes se descubran entre sí mediante una tarjeta de agente y se envíen tareas entre ellos a través de HTTP. Prueba las tarjetas de agente, la autorización de tareas, los webhooks de notificaciones push y las tarjetas extendidas:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Servicios de IA autoalojados expuestos

Identificación de huellas y pruebas de ejecutores de modelos, creadores de agentes, interfaces de demostración de ML, clústeres de computación y bases de datos vectoriales expuestos que se ejecutan sin autenticación:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing y descubrimiento automatizado de vulnerabilidades asistidos por IA


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Revisión de código fuente y validación de vulnerabilidades asistidas por IA

Para consultar sobre revisión de fuentes y sinks, flujos de tareas de puntos de entrada móviles, auditorías de patrones del kernel y validación sujeta a evidencias:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Ingeniería inversa asistida por IA

[Elevación parcial, detección de MBA invariantes, decodificación vinculada al entorno y validación de extractores automatizados](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bots de pentesting web de caja negra con IA

Los agentes basados en LLM pueden automatizar flujos de trabajo de pentesting web de caja negra de larga duración cuando cuentan con observabilidad, orquestación, gestión de sesiones autenticadas y validación adversaria:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [OWASP Machine Learning Security Top 10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Secure AI Framework (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introducción](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
