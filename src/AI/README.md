# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>IA en ciberseguridad

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Principales algoritmos de aprendizaje automático

El mejor punto de partida para aprender sobre la IA es entender cómo funcionan los principales algoritmos de aprendizaje automático. Esto te ayudará a comprender cómo funciona la IA, cómo utilizarla y cómo atacarla:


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

Para consultar las particiones de conjuntos de datos, las métricas clásicas y los ataques dirigidos a las respuestas en la evaluación basada en LLM, consulta [la preparación y evaluación de datos de modelos](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Arquitectura de los LLM

En la página siguiente encontrarás los conceptos básicos de cada componente para crear un LLM básico con transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Herramientas y plataformas para modelos

Para ejecutar, ajustar, servir o probar modelos, consulta la [guía de herramientas y plataformas de modelos de IA](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Seguridad de la IA

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Límites de confianza de las pasarelas de LLM

Para consultar la seguridad de las pasarelas, ve a:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodología de seguridad de agentes de IA

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Marcos de riesgo de la IA

Dos marcos útiles para empezar a evaluar el riesgo de los sistemas de IA son OWASP Machine Learning Security Top 10 y Secure AI Framework (SAIF) de Google. Son complementarios, no una lista exhaustiva de marcos de riesgo de la IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Ataques adversarios guiados por la interpretabilidad mecanicista

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Límites de confianza del navegador integrado

Para consultar los puentes del navegador de los asistentes de escritorio, la suplantación de direcciones de pestañas y la lectura de archivos locales desde el contexto de workers, consulta [los límites de confianza del navegador integrado en asistentes de IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Seguridad de los prompts de IA

En los últimos años, los LLM han disparado el uso de la IA, pero no son perfectos y se les puede engañar con prompts adversarios. Este es un tema muy importante para entender cómo utilizar la IA de forma segura y cómo atacarla:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>Ejecución remota de código en modelos de IA

Es muy habitual que los desarrolladores y las empresas ejecuten modelos descargados de Internet; sin embargo, cargar un modelo podría bastar para ejecutar código arbitrario en el sistema. Este es un tema muy importante para entender cómo utilizar la IA de forma segura y cómo atacarla:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Para consultar los riesgos de carga de modelos Keras `.keras`/HDF5, las capas Lambda y el análisis de gadgets tras aplicar correcciones, consulta [la deserialización de modelos Keras y la búsqueda de gadgets](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Elusión de KYC asistida por IA

El vídeo generativo se puede combinar con la inyección de cámaras virtuales y la manipulación de API de cámara para eludir flujos de trabajo deficientes de KYC, verificación de edad y comprobación de actividad biométrica:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protocolo de contexto de modelos de IA

MCP (Model Context Protocol) es un protocolo abierto para conectar aplicaciones de IA con herramientas y fuentes de datos. Dado que los servidores MCP pueden exponer datos y acciones, las evaluaciones deben incluir la autorización, el consentimiento, la validación de entradas de herramientas y la revisión de los límites de confianza.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Para usar un cliente MCP para revisar el tráfico web interceptado, consulta [Burp MCP: revisión del tráfico asistida por LLM](../pentesting-web/burp-mcp.md); las pruebas del propio servidor MCP siguen correspondiendo al capítulo sobre seguridad de MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocolo de agente a agente (A2A) de IA

A2A permite que los agentes se descubran entre sí mediante una tarjeta de agente y se envíen tareas a través de HTTP. Prueba las tarjetas de agente, la autorización de tareas, los webhooks de notificaciones push y las tarjetas ampliadas:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Servicios de IA autoalojados expuestos

Identificación y pruebas de ejecutores de modelos, creadores de agentes, interfaces de demostración de aprendizaje automático, clústeres de computación y bases de datos vectoriales expuestos que funcionan sin autenticación:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Refuerzo de la inferencia de LLM autoalojados

Para ver los controles de implementación local, consulta [refuerzo de la inferencia de LLM autoalojados](AI-Self-Hosted-LLM-Inference-Hardening.md): filtración de prompts, contenedores sin privilegios de root, acceso a dispositivos GPU y confinamiento mediante LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing asistido por IA y detección automatizada de vulnerabilidades


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Revisión de código fuente y validación de vulnerabilidades asistidas por IA

Para revisar orígenes y destinos, flujos de tareas de puntos de entrada móviles, auditorías de patrones del kernel y validación condicionada a evidencias:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Ingeniería inversa asistida por IA

[Elevación parcial, detección de MBA invariantes, decodificación ligada al entorno y validación de extractores automatizados](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bots pentesters de IA de caja negra web

Los agentes basados en LLM pueden automatizar flujos de trabajo prolongados de pruebas de penetración web de caja negra cuando cuentan con observabilidad, orquestación, gestión de sesiones autenticadas y validación adversarial:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Los 10 principales riesgos de seguridad del aprendizaje automático de OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Marco de IA segura (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introducción](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
