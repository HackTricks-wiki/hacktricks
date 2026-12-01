# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>AI katika Usalama wa Mtandao

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Algoriti Kuu za Kujifunza kwa Mashine

Mahali pazuri pa kuanzia kujifunza kuhusu AI ni kuelewa jinsi algoriti kuu za kujifunza kwa mashine zinavyofanya kazi. Hii itakusaidia kuelewa jinsi AI inavyofanya kazi, jinsi ya kuitumia na jinsi ya kuishambulia:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Maandalizi na tathmini ya data ya modeli

Kwa mgawanyo wa seti za data, vipimo vya kawaida, na mashambulizi ya upande wa majibu dhidi ya upimaji unaotegemea LLM, angalia [maandalizi na tathmini ya data ya modeli](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Usanifu wa LLM

Katika ukurasa ufuatao utapata misingi ya kila kipengele cha kujenga LLM ya msingi kwa kutumia transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Zana na mifumo ya AI

Kwa kuendesha, kurekebisha vyema, kuhudumia, au kujaribu modeli, tumia [mwongozo wa zana na mifumo ya modeli za AI](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Usalama wa AI

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Mipaka ya Uaminifu ya Lango la LLM

Kwa usalama wa lango, angalia:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Mbinu ya Usalama wa Wakala wa AI

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Mifumo ya Hatari za AI

Mifumo miwili mizuri ya kuanzia kutathmini hatari za mifumo ya AI ni OWASP Machine Learning Security Top 10 na Google's Secure AI Framework (SAIF). Ni mifumo inayokamilishana, wala si orodha kamili ya mifumo ya hatari za AI.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Mashambulizi ya Uadui Yanayoongozwa na Ufafanuzi wa Kimekanika

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Mipaka ya uaminifu ya kivinjari kilichopachikwa

Kwa madaraja ya kivinjari ya wasaidizi wa kompyuta za mezani, udanganyifu wa anwani za vichupo, na usomaji wa faili za ndani katika muktadha wa worker, angalia [mipaka ya uaminifu ya kivinjari kilichopachikwa cha msaidizi wa AI](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Usalama wa Maelekezo ya AI

Matumizi ya AI yameongezeka sana katika miaka ya hivi karibuni kutokana na LLM, lakini si kamilifu na yanaweza kudanganywa kwa maelekezo ya uadui. Hili ni jambo muhimu sana kuelewa ili kujua jinsi ya kutumia AI kwa usalama na jinsi ya kuishambulia:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE ya Miundo ya AI

Ni jambo la kawaida sana kwa watengenezaji na kampuni kuendesha modeli zilizopakuliwa kutoka kwenye Intaneti, hata hivyo kupakia modeli tu kunaweza kutosha kutekeleza msimbo holela kwenye mfumo. Hili ni jambo muhimu sana kuelewa ili kujua jinsi ya kutumia AI kwa usalama na jinsi ya kuishambulia:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Kwa hatari za kupakia modeli za Keras `.keras`/HDF5, tabaka za Lambda, na uchanganuzi wa gadget baada ya marekebisho, angalia [uondoshaji mfululizo wa modeli za Keras na utafutaji wa gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Kukwepa KYC kwa Usaidizi wa AI

Video zalishi zinaweza kuunganishwa na uingizaji wa kamera pepe na udanganyifu wa API ya kamera ili kukwepa taratibu dhaifu za KYC, uthibitishaji wa umri na uthibitishaji wa uhai wa kibayometriki:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Itifaki ya Muktadha wa Modeli ya AI

MCP (Model Context Protocol) ni itifaki huria ya kuunganisha programu za AI na zana na vyanzo vya data. Kwa kuwa seva za MCP zinaweza kufichua data na vitendo, tathmini lazima zijumuishe uidhinishaji, idhini, uthibitishaji wa ingizo la zana na mapitio ya mipaka ya uaminifu.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Kwa kutumia mteja wa MCP kukagua trafiki ya wavuti iliyonaswa, angalia [Burp MCP: mapitio ya trafiki kwa usaidizi wa LLM](../pentesting-web/burp-mcp.md); kujaribu seva ya MCP yenyewe bado kunafanywa katika sura ya usalama wa MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Itifaki ya Wakala-kwa-Wakala wa AI (A2A)

A2A huwezesha mawakala kugundua wenzao kupitia kadi ya wakala na kutumiana kazi kupitia HTTP. Jaribu kadi za mawakala, uidhinishaji wa kazi, webhook za arifa zinazotumwa na kadi zilizopanuliwa:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Huduma za AI Zilizofichuliwa Zinazopangishwa Binafsi

Utambuzi na majaribio ya viendeshaji modeli, wajenzi wa mawakala, violesura vya maonyesho ya ML, makundi ya kompyuta na hifadhidata za vekta zilizofichuliwa ambazo zinaendeshwa bila uthibitishaji:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Ufuzzishaji kwa Usaidizi wa AI na Ugunduzi wa Kiotomatiki wa Udhaifu


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Mapitio ya Msimbo Chanzo na Uthibitishaji wa Udhaifu kwa Usaidizi wa AI

Kwa mapitio ya chanzo/sink, mtiririko wa kazi za sehemu za kuingilia kwenye simu, ukaguzi wa mifumo ya kernel, na uthibitishaji unaohitaji ushahidi:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Uhandisi wa Nyuma kwa Usaidizi wa AI

[Kuinua sehemu za msimbo, ugunduzi wa MBA zisizobadilika, usimbuaji unaotegemea mazingira, na uthibitishaji wa vichimbaji otomatiki](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Boti za AI za Pentest ya Wavuti ya Black-Box

Mawakala wanaotumia LLM wanaweza kugeuza kiotomatiki mtiririko mrefu wa kazi za pentest ya wavuti ya black-box wanaposaidiwa na uangalizi, uratibu, ushughulikiaji wa vipindi vilivyothibitishwa na uthibitishaji wa uadui:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [OWASP 10 Bora za Usalama wa Kujifunza kwa Mashine](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Mfumo Salama wa AI (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Utangulizi](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
