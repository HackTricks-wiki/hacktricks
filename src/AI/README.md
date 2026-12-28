# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>KI in der Cybersicherheit

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Wichtige Machine-Learning-Algorithmen

Am besten lernst du KI kennen, indem du verstehst, wie die wichtigsten Machine-Learning-Algorithmen funktionieren. So verstehst du, wie KI funktioniert, wie du sie einsetzt und wie du sie angreifen kannst:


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

Informationen zu Datensatzaufteilungen, klassischen Metriken und antwortseitigen Angriffen auf LLM-basiertes Grading findest du unter [Datenaufbereitung und Evaluierung von Modellen](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM-Architektur

Auf der folgenden Seite findest du die Grundlagen zu den einzelnen Komponenten, mit denen sich ein einfaches LLM auf Basis von Transformers erstellen lässt:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Modelltools und Plattformen

Zum Ausführen, Feinabstimmen, Bereitstellen oder Ausprobieren von Modellen findest du im [Leitfaden zu KI-Modelltools und -Plattformen](AI-Model-Tools-and-Platforms.md) die passenden Informationen.

## <span class="translation-source-anchor" id="ai-security"></span>KI-Sicherheit

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Vertrauensgrenzen von LLM-Gateways

Informationen zur Gateway-Sicherheit findest du unter:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Methodik zur Sicherheit von KI-Agenten

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>KI-Risikomodelle

Zwei nützliche Einstiegsmodelle zur Bewertung von Risiken von KI-Systemen sind die OWASP Machine Learning Security Top 10 und Googles Secure AI Framework (SAIF). Sie ergänzen sich, bilden aber keine vollständige Liste von KI-Risikomodellen.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Mechanistisch-Interpretierbarkeitsgestützte adversariale Angriffe

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Vertrauensgrenzen eingebetteter Browser

Informationen zu Browser-Bridges für Desktop-Assistenten, der Adressfälschung in Tabs und dem Auslesen lokaler Dateien im Worker-Kontext findest du unter [Vertrauensgrenzen eingebetteter Browser von KI-Assistenten](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Sicherheit von KI-Prompts

Durch LLMs hat die Nutzung von KI in den letzten Jahren stark zugenommen. Sie sind jedoch nicht perfekt und lassen sich durch adversariale Prompts manipulieren. Das ist ein sehr wichtiges Thema, um zu verstehen, wie man KI sicher einsetzt und wie man sie angreifen kann:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE in KI-Modellen

Entwickler und Unternehmen führen sehr häufig Modelle aus, die sie aus dem Internet heruntergeladen haben. Doch schon das Laden eines Modells kann ausreichen, um beliebigen Code auf dem System auszuführen. Das ist ein sehr wichtiges Thema, um zu verstehen, wie man KI sicher einsetzt und wie man sie angreifen kann:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Informationen zu Risiken beim Laden von Keras-`.keras`-/HDF5-Modellen, Lambda-Layern und der Gadget-Analyse nach dem Fix findest du unter [Deserialisierung von Keras-Modellen und Gadget-Jagd](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Umgehung von KYC-Prüfungen mithilfe von KI

Generative Videos können mit virtueller Kameraeinspeisung und der Manipulation von Kamera-APIs kombiniert werden, um schwache KYC-, Altersverifizierungs- und biometrische Lebenderkennungsverfahren zu umgehen:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Model Context Protocol für KI

MCP (Model Context Protocol) ist ein offenes Protokoll, das KI-Anwendungen mit Tools und Datenquellen verbindet. Da MCP-Server Daten und Aktionen bereitstellen können, müssen Prüfungen Autorisierung, Einwilligung, Validierung von Tool-Eingaben und die Überprüfung von Vertrauensgrenzen umfassen.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Wie Sie einen MCP-Client zur Überprüfung abgefangenen Web-Datenverkehrs verwenden, erfahren Sie unter [Burp MCP: LLM-gestützte Überprüfung des Datenverkehrs](../pentesting-web/burp-mcp.md); das Testen des MCP-Servers selbst wird weiterhin im Kapitel zur MCP-Sicherheit behandelt.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>A2A-Protokoll für KI-Agenten

Mit A2A können Agenten einander über eine Agentenkarte finden und sich über HTTP Aufgaben senden. Testen Sie Agentenkarten, Aufgabenautorisierung, Webhooks für Push-Benachrichtigungen und erweiterte Karten:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Offengelegte selbst gehostete KI-Dienste

Fingerprinting und Testen nicht authentifizierter, exponierter Model-Runner, Agentenbaukästen, ML-Demo-UIs, Rechencluster und Vektordatenbanken:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Absicherung selbst gehosteter LLM-Inferenz

Informationen zu Kontrollen für On-Premises-Bereitstellungen finden Sie unter [Absicherung selbst gehosteter LLM-Inferenz](AI-Self-Hosted-LLM-Inference-Hardening.md): Prompt-Lecks, rootless Container, Zugriff auf GPU-Geräte und LSM-Isolierung.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>KI-gestütztes Fuzzing und automatisierte Schwachstellenerkennung


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>KI-gestützte Quellcodeprüfung und Validierung von Schwachstellen

Für die Überprüfung von Quellen und Senken, mobiler Einstiegspunkt-Taskflows, Kernel-Pattern-Audits und evidenzbasierter Validierung:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>KI-gestütztes Reverse Engineering

[Partielle Hebung, Erkennung invarianten MBA, umgebungsgebundene Dekodierung und Validierung automatisierter Extraktoren](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Web-Black-Box-KI-Pentest-Bots

LLM-gestützte Agenten können langwierige Black-Box-Web-Penetrationstests automatisieren, sofern sie durch Beobachtbarkeit, Orchestrierung, authentifizierte Sitzungsverwaltung und adversariale Validierung unterstützt werden:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [OWASP Top 10 für Machine-Learning-Sicherheit](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Framework für sichere KI (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Einführung](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
