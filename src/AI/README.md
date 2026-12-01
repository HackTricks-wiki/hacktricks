# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>KI in Kuberveiligheid

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Belangrikste masjienleer-algoritmes

Die beste beginpunt om oor KI te leer, is om te verstaan hoe die belangrikste masjienleer-algoritmes werk. Dit sal jou help om te verstaan hoe KI werk, hoe om dit te gebruik en hoe om dit aan te val:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Modeldata-voorbereiding en -evaluering

Vir datastelverdelings, klassieke maatstawwe en aanvalle aan die antwoordkant op LLM-gebaseerde gradering, sien [modeldata-voorbereiding en -evaluering](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM-argitektuur

Op die volgende bladsy vind jy die basiese beginsels van elke komponent om ’n basiese LLM met behulp van transformers te bou:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Modelnutsgoed en -platforms

Vir die uitvoer, fyninstelling, beskikbaarstelling of uitprobering van modelle, gebruik die [gids vir KI-modelnutsgoed en -platforms](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>KI-sekuriteit

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM-gateway-vertrouensgrense

Vir gateway-sekuriteit, sien:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Sekuriteitsmetodologie vir KI-agente

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>KI-risikoraamwerke

Twee nuttige raamwerke om mee te begin wanneer KI-stelselrisiko beoordeel word, is die OWASP Machine Learning Security Top 10 en Google se Secure AI Framework (SAIF). Hulle vul mekaar aan en is nie ’n volledige lys van KI-risikoraamwerke nie.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Adversariële aanvalle gelei deur meganistiese interpreteerbaarheid

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Vertrouensgrense van ingebedde blaaiers

Vir blaaierbrûe van rekenaaraohulpmiddels, adresvervalsing van oortjies en lees van plaaslike lêers vanuit werkerkontekste, sien [vertrouensgrense van ingebedde blaaiers in KI-assistente](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>KI-promptsekuriteit

LLM’s het die gebruik van KI die afgelope paar jaar laat ontplof, maar hulle is nie perfek nie en kan deur adversariële prompts mislei word. Dit is ’n baie belangrike onderwerp om te verstaan hoe om KI veilig te gebruik en hoe om dit aan te val:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE in KI-modelle

Dit is baie algemeen dat ontwikkelaars en maatskappye modelle uitvoer wat van die internet afgelaai is; dit kan egter genoeg wees om bloot ’n model te laai om arbitrêre kode op die stelsel uit te voer. Dit is ’n baie belangrike onderwerp om te verstaan hoe om KI veilig te gebruik en hoe om dit aan te val:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Vir Keras-risiko’s met die laai van `.keras`-/HDF5-modelle, Lambda-lae en gadget-ontleding ná ’n regstelling, sien [Keras-modeldeserialisering en gadget-soektog](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>KI-ondersteunde KYC-omseiling

Generatiewe video kan met virtuele-kamera-inspuiting en manipulasie van kamera-API’s gekombineer word om swak KYC-, ouderdomsverifikasie- en biometriese lewendigheidskontrole-werkvloeie te omseil:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>KI-modelkonteksprotokol

MCP (Model Context Protocol) is ’n oop protokol om KI-toepassings aan nutsgoed en databronne te koppel. Omdat MCP-bedieners data en aksies kan blootstel, moet assesserings magtiging, toestemming, validering van nutstoevoer en ’n hersiening van vertrouensgrense insluit.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Vir die gebruik van ’n MCP-kliënt om onderskepte webverkeer te hersien, sien [Burp MCP: LLM-ondersteunde verkeershersiening](../pentesting-web/burp-mcp.md); die toetsing van die MCP-bediener self bly in die MCP-sekuriteitshoofstuk.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>KI-agent-tot-agent- (A2A-)protokol

A2A laat agente toe om mekaar deur middel van ’n agentkaart te ontdek en take oor HTTP aan mekaar te stuur. Toets agentkaarte, taakmagtiging, webhooks vir stootkennisgewings en uitgebreide kaarte:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Blootgestelde selfgehoste KI-dienste

Vingerafdrukke neem en toets blootgestelde modeluitvoerders, agentbouers, ML-demonstrasie-UI’s, rekenaarklusters en vektordatabasisse wat sonder verifikasie loop:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>KI-ondersteunde fuzzing en outomatiese kwesbaarheidsontdekking


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>KI-ondersteunde bronkodehersiening en kwesbaarheidsvalidering

Vir bron-/sinkhersiening, mobiele toegangspunt-taakvloeie, kernpatroonoudits en validering wat deur bewyse beheer word:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>KI-ondersteunde omgekeerde ingenieurswese

[Gedeeltelike lifting, opsporing van invariant-MBA, omgewingsgebonde dekodering en validering van outomatiese ekstrakteerders](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Swartboks-KI-botte vir webpenetrasietoetsing

LLM-aangedrewe agente kan langdurige swartboks-werkvloeie vir webpenetrasietoetsing outomatiseer wanneer hulle deur waarneembaarheid, orkestrasie, hantering van geverifieerde sessies en adversariële validering ondersteun word:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [OWASP Top 10 vir masjienleersekuriteit](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Veilige KI-raamwerk (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Inleiding](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
