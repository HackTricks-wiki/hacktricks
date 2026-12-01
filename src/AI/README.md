# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>KI in der Cybersicherheit

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Zentrale Algorithmen des maschinellen Lernens

Der beste Einstieg in das Thema KI ist, zu verstehen, wie die wichtigsten Algorithmen des maschinellen Lernens funktionieren. Das hilft dir zu verstehen, wie KI funktioniert, wie man sie einsetzt und wie man sie angreift:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Datenaufbereitung und Evaluierung von Modellen

Informationen zu Datensatzaufteilungen, klassischen Metriken und Angriffen auf die Antwortseite bei der Bewertung auf Basis von LLMs findest du unter [Datenaufbereitung und Evaluierung von Modellen](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM-Architektur

Auf der folgenden Seite findest du die Grundlagen zu jeder Komponente, die zum Aufbau eines einfachen LLM mit Transformers benötigt wird:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Modelltools und Plattformen

Zum Ausführen, Feintunen, Bereitstellen oder Ausprobieren von Modellen kannst du den [Leitfaden zu KI-Modelltools und -plattformen](AI-Model-Tools-and-Platforms.md) verwenden.

## <span class="translation-source-anchor" id="ai-security"></span>KI-Sicherheit

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Vertrauensgrenzen von LLM-Gateways

Informationen zur Gateway-Sicherheit findest du hier:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Methodik zur Sicherheit von KI-Agenten

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>KI-Risikoframeworks

Zwei nützliche Frameworks für den Einstieg in die Bewertung von KI-Systemrisiken sind die OWASP Machine Learning Security Top 10 und Googles Secure AI Framework (SAIF). Sie ergänzen einander, bilden aber keine vollständige Liste von KI-Risikoframeworks.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Adversariale Angriffe unter Anleitung mechanistischer Interpretierbarkeit

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Vertrauensgrenzen eingebetteter Browser

Informationen zu Browser-Bridges von Desktop-Assistenten, zur Manipulation von Tab-Adressen und zum Auslesen lokaler Dateien aus dem Worker-Kontext findest du unter [Vertrauensgrenzen eingebetteter Browser von KI-Assistenten](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Sicherheit von KI-Prompts

LLMs haben in den letzten Jahren zu einer explosionsartigen Zunahme der KI-Nutzung geführt, sind aber nicht perfekt und können durch adversariale Prompts ausgetrickst werden. Dieses Thema ist sehr wichtig, um zu verstehen, wie man KI sicher einsetzt und wie man sie angreift:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE über KI-Modelle

Es kommt häufig vor, dass Entwickler und Unternehmen Modelle aus dem Internet ausführen. Das bloße Laden eines Modells kann jedoch bereits ausreichen, um beliebigen Code auf dem System auszuführen. Dieses Thema ist sehr wichtig, um zu verstehen, wie man KI sicher einsetzt und wie man sie angreift:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Informationen zu Risiken beim Laden von Keras-Modellen im `.keras`-/HDF5-Format, Lambda-Layern und zur Gadget-Analyse nach dem Fix findest du unter [Deserialisierung von Keras-Modellen und Gadget-Suche](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Umgehung von KYC mit KI-Unterstützung

Generative Videos können mit der Einspeisung virtueller Kameras und der Manipulation von Kamera-APIs kombiniert werden, um schwache KYC-, Altersverifizierungs- und biometrische Lebenderkennungs-Workflows zu umgehen:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>KI Model Context Protocol

MCP (Model Context Protocol) ist ein offenes Protokoll, um KI-Anwendungen mit Tools und Datenquellen zu verbinden. Da MCP-Server Daten und Aktionen verfügbar machen können, müssen Sicherheitsprüfungen Autorisierung, Einwilligung, Validierung von Tool-Eingaben und die Überprüfung von Vertrauensgrenzen umfassen.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Informationen zur Verwendung eines MCP-Clients für die Überprüfung abgefangenen Web-Traffics findest du unter [Burp MCP: LLM-gestützte Überprüfung von Traffic](../pentesting-web/burp-mcp.md); das Testen des MCP-Servers selbst bleibt dem MCP-Sicherheitskapitel vorbehalten.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>KI-Agent-zu-Agent-Protokoll (A2A)

A2A ermöglicht es Agenten, sich über eine Agentenkarte gegenseitig zu entdecken und über HTTP Aufgaben auszutauschen. Teste Agentenkarten, die Autorisierung von Aufgaben, Webhooks für Push-Benachrichtigungen und erweiterte Karten:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Offen zugängliche, selbst gehostete KI-Dienste

Fingerprinting und Tests von offen zugänglichen Model-Runnern, Agenten-Buildern, ML-Demo-UIs, Rechenclustern und Vektordatenbanken, die ohne Authentifizierung betrieben werden:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>KI-gestütztes Fuzzing und automatisierte Schwachstellenerkennung


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>KI-gestützte Quellcodeprüfung und Schwachstellenvalidierung

Informationen zur Prüfung von Quellen und Senken, zu Taskflows für mobile Einstiegspunkte, zu Audits von Kernel-Mustern und zur evidenzbasierten Validierung:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>KI-gestütztes Reverse Engineering

[Partielles Lifting, Erkennung invarianten MBA-Verhaltens, umgebungsgebundene Dekodierung und Validierung automatisierter Extraktoren](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Black-Box-Pentester-Bots für Webanwendungen

LLM-gestützte Agenten können lang laufende Black-Box-Pentesting-Workflows für Webanwendungen automatisieren, sofern sie durch Beobachtbarkeit, Orchestrierung, authentifizierte Sitzungsverwaltung und adversariale Validierung unterstützt werden:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [OWASP Top 10 für die Sicherheit des maschinellen Lernens](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Sicheres KI-Framework (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Einleitung](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
