# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>KI in kuberveiligheid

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

Sien [modeldata-voorbereiding en -evaluering](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection) vir datastelverdelings, klassieke maatstawwe en aanvalle op die antwoordkant van LLM-gebaseerde gradering.

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM-argitektuur

Op die volgende bladsy vind jy die grondbeginsels van elke komponent om ’n basiese LLM met behulp van transformers te bou:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Modelhulpmiddels en -platforms

Gebruik die [gids tot KI-modelhulpmiddels en -platforms](AI-Model-Tools-and-Platforms.md) om modelle te laat loop, te verfyn, te bedien of uit te probeer.

## <span class="translation-source-anchor" id="ai-security"></span>KI-sekuriteit

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Vertrouensgrense van LLM-poorte

Sien die volgende vir poortsekuriteit:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologie vir KI-agentsekuriteit

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>KI-risikoraamwerke

Twee nuttige raamwerke om mee te begin wanneer jy die risiko van KI-stelsels beoordeel, is OWASP se Top 10 vir masjienleersekuriteit en Google se Secure AI Framework (SAIF). Hulle vul mekaar aan, maar vorm nie ’n volledige lys van KI-risikoraamwerke nie.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Adversariële aanvalle gelei deur meganistiese interpreteerbaarheid

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Vertrouensgrense van ingebedde blaaiers

Sien [vertrouensgrense van die ingebedde blaaier van KI-assistente](AI-Embedded-Browser-Trust-Boundaries.md) vir blaaierbrûe vir rekenaargasette, vervalsing van tabadresse en leesbewerkings van plaaslike lêers vanuit werkerkontekste.

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Sekuriteit van KI-aanwysings

LLM’s het die gebruik van KI die afgelope jare geweldig laat toeneem, maar hulle is nie perfek nie en kan deur adversariële aanwysings mislei word. Dit is ’n baie belangrike onderwerp om te verstaan hoe om KI veilig te gebruik en hoe om dit aan te val:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE in KI-modelle

Dit is baie algemeen dat ontwikkelaars en maatskappye modelle laat loop wat van die internet afgelaai is. Om ’n model bloot te laai, kan egter genoeg wees om willekeurige kode op die stelsel uit te voer. Dit is ’n baie belangrike onderwerp om te verstaan hoe om KI veilig te gebruik en hoe om dit aan te val:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Sien [Keras-modeldeserialisering en die opsporing van gadgets](keras-model-deserialization-rce-and-gadget-hunting.md) vir risiko’s met die laai van Keras `.keras`/HDF5-modelle, Lambda-lae en gadget-ontleding ná ’n regstelling.

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>KI-ondersteunde KYC-omseiling

Generatiewe video kan met virtuele-kamera-inspuiting en manipulasie van die kamera-API gekombineer word om swak KYC-, ouderdomsverifikasie- en biometriese lewendigstoetswerkvloeie te omseil:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>AI-modelkonteksprotokol

MCP (Model Context Protocol) is ’n oop protokol om AI-toepassings aan nutsmiddels en databronne te koppel. Omdat MCP-bedieners data en aksies kan blootstel, moet assesserings magtiging, toestemming, validering van nutsmiddelinvoer en ’n hersiening van vertrouensgrense insluit.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Vir die gebruik van ’n MCP-kliënt om onderskepte webverkeer te hersien, sien [Burp MCP: LLM-ondersteunde verkeershersiening](../pentesting-web/burp-mcp.md); die toetsing van die MCP-bediener self bly in die MCP-sekuriteitshoofstuk.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AI-agent-tot-agent-protokol (A2A)

A2A stel agente in staat om mekaar deur middel van ’n agentkaart te ontdek en take oor HTTP aan mekaar te stuur. Toets agentkaarte, taakmagtiging, webhake vir stootkennisgewings en uitgebreide kaarte:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Self-gehoste KI-dienste wat blootgestel is

Vingerafdruk-identifisering en toetsing van blootgestelde modeluitvoerders, agentbouers, ML-demonstrasie-koppelvlakke, rekenaarklusters en vektordatabasisse wat sonder verifikasie loop:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Verharding van self-gehoste LLM-afleiding

Vir kontroles vir ontplooiing op die perseel, sien [verharding van LLM-afleiding wat self gehuisves word](AI-Self-Hosted-LLM-Inference-Hardening.md): promptlekkasie, wortellose houers, toegang tot GPU-toestelle en LSM-beperking.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>KI-ondersteunde fuzzing en outomatiese kwesbaarheidsontdekking


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>KI-ondersteunde bronkodehersiening en kwesbaarheidsvalidering

Vir hersiening van bronne en bestemmings, taakvloeie vir mobiele toegangspunte, kernpatroonkontroles en validering wat deur bewyse vereis word:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>KI-ondersteunde omgekeerde ingenieurswese

[Gedeeltelike opheffing, opsporing van invariansie-MBA, omgewingsgebonde dekodering en validering van outomatiese ekstraksie](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Swartboks-KI-penetreerderbots vir die web

LLM-aangedrewe agente kan langdurige swartbokstoetse van webtoepassings outomatiseer wanneer hulle deur waarneembaarheid, orkestrasie, geverifieerde sessiehantering en teenstrydige validering ondersteun word:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [OWASP se top 10 vir masjienleersekuriteit](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Veilige KI-raamwerk (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Inleiding](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
