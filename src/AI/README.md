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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Utayarishaji na Tathmini ya Data ya Modeli

Kwa migawanyo ya seti za data, vipimo vya kawaida, na mashambulizi yanayolenga majibu dhidi ya upangaji madaraja unaotegemea LLM, tazama [utayarishaji na tathmini ya data ya modeli](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Usanifu wa LLM

Katika ukurasa unaofuata utapata misingi ya kila kijenzi cha kujenga LLM ya msingi kwa kutumia transfoma:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Zana na Majukwaa ya Modeli

Ili kuendesha, kurekebisha vizuri, kutoa huduma kwa, au kujaribu modeli, tumia [mwongozo wa zana na majukwaa ya modeli za AI](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Usalama wa AI

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Mipaka ya Uaminifu ya Lango la LLM

Kwa usalama wa lango, tazama:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Mbinu ya Usalama wa Wakala wa AI

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Mifumo ya Usimamizi wa Hatari za AI

Mifumo miwili mizuri ya kuanzia kutathmini hatari za mifumo ya AI ni OWASP Machine Learning Security Top 10 na Secure AI Framework (SAIF) ya Google. Inakamilishana badala ya kuwa orodha kamili ya mifumo ya hatari za AI.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Mashambulizi ya Kiadui Yanayoongozwa na Ufafanuzi wa Kimekanika

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Mipaka ya Uaminifu ya Kivinjari Kilichopachikwa

Kwa madaraja ya kivinjari ya wasaidizi wa kompyuta ya mezani, ughushi wa anwani ya kichupo, na usomaji wa faili za ndani katika muktadha wa worker, tazama [mipaka ya uaminifu ya kivinjari kilichopachikwa katika msaidizi wa AI](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Usalama wa Vidokezo vya AI

LLM zimefanya matumizi ya AI kuongezeka sana katika miaka ya hivi karibuni, lakini si kamilifu na zinaweza kudanganywa kwa vidokezo hasidi. Hii ni mada muhimu sana ili kuelewa jinsi ya kutumia AI kwa usalama na jinsi ya kuishambulia:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE kupitia Modeli za AI

Ni jambo la kawaida kwa wasanidi programu na kampuni kuendesha modeli zilizopakuliwa kutoka kwenye Intaneti; hata hivyo, kupakia modeli tu kunaweza kutosha kutekeleza msimbo wowote kwenye mfumo. Hii ni mada muhimu sana ili kuelewa jinsi ya kutumia AI kwa usalama na jinsi ya kuishambulia:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Kwa hatari za kupakia modeli za Keras `.keras`/HDF5, tabaka za Lambda, na uchanganuzi wa gadget baada ya marekebisho, tazama [uondoshaji wa mfululizo wa modeli za Keras na utafutaji wa gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Kukwepa KYC kwa Usaidizi wa AI

Video ya uzalishaji inaweza kuunganishwa na uingizaji wa kamera pepe na udanganyifu wa API ya kamera ili kukwepa taratibu dhaifu za KYC, uthibitishaji wa umri na uthibitishaji wa uhai wa kibayometriki:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Itifaki ya Muktadha wa Modeli za AI

MCP (Itifaki ya Muktadha wa Modeli) ni itifaki huria ya kuunganisha programu za AI na zana pamoja na vyanzo vya data. Kwa kuwa seva za MCP zinaweza kufichua data na vitendo, tathmini lazima zijumuishe uidhinishaji, idhini, uthibitishaji wa ingizo la zana na ukaguzi wa mipaka ya uaminifu.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Ili kutumia mteja wa MCP kukagua trafiki ya wavuti iliyonaswa, angalia [Burp MCP: Ukaguzi wa trafiki kwa usaidizi wa LLM](../pentesting-web/burp-mcp.md); kujaribu seva ya MCP yenyewe kunabaki katika sura ya usalama wa MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Itifaki ya Mawakala kwa Mawakala (A2A) ya AI

A2A huruhusu mawakala kugundua wenzao kupitia kadi ya wakala na kutumiana kazi kupitia HTTP. Jaribu kadi za mawakala, uidhinishaji wa kazi, webhook za arifa za push na kadi zilizopanuliwa:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Huduma za AI zinazojipangia kwenye seva na zilizo wazi kwa umma

Kubaini alama za kipekee na kujaribu viendeshi vya modeli vilivyo wazi, zana za kuunda mawakala, UI za maonyesho ya ML, nguzo za kompyuta na hifadhidata za vekta zinazoendeshwa bila uthibitishaji:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Kuimarisha Uendeshaji wa Uhitimishaji wa LLM unaojidhibitiwa

Kwa vidhibiti vya uwekaji ndani ya mazingira yako, angalia [kuimarisha uendeshaji wa uhitimishaji wa LLM unaojidhibitiwa](AI-Self-Hosted-LLM-Inference-Hardening.md): kuvuja kwa vidokezo, kontena zisizoendeshwa kama root, ufikiaji wa vifaa vya GPU na udhibiti wa LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Ufuzzaji Unaosaidiwa na AI na Ugunduzi wa Kiotomatiki wa Udhaifu wa Usalama


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Ukaguzi wa Chanzo na Uthibitishaji wa Athari za Usalama kwa Usaidizi wa AI

Kwa ukaguzi wa chanzo/lengo, mtiririko wa kazi wa sehemu za kuingilia kwenye simu, ukaguzi wa mifumo ya kernel na uthibitishaji unaohitaji ushahidi:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Uhandisi wa Kinyume Unaosaidiwa na AI

[Kuinua sehemu, kugundua MBA isiyobadilika, usimbuaji unaotegemea mazingira na uthibitishaji wa kichimbaji otomatiki](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Roboti za AI ya kupima usalama wa wavuti kwa njia ya black-box

Mawakala wanaotumia LLM wanaweza kuendesha kiotomatiki mitiririko ya muda mrefu ya majaribio ya kupenya ya wavuti ya black-box wanapoungwa mkono na uangalizi, uratibu, ushughulikiaji wa vipindi vilivyothibitishwa na uthibitishaji pinzani:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Orodha 10 Bora za OWASP za Usalama wa Kujifunza kwa Mashine](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Mfumo Salama wa AI (SAIF)](https://saif.google/)
- [3] [Itifaki ya Muktadha wa Modeli — Utangulizi](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
