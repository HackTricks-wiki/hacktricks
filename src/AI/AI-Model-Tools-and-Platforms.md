# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>KI-modelgereedskap en -platforms

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Laat modelle plaaslik loop en lei hulle op

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Transformers van Hugging Face**](https://github.com/huggingface/transformers)

Hugging Face Transformers is ’n oopbronbiblioteek om vooraf opgeleide modelle vir teks-, visie-, oudio-, video- en multimodale take te laai, op te lei en te bedien. Model- en datastelhuisvesting word afsonderlik deur die Hugging Face Hub verskaf.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain is ’n raamwerk vir die bou van modelgedrewe toepassings en agente met promptkonstruksie, bestuur van gesprekgeskiedenis/toestand, gereedskap, herwinning, model-, API- en databasisintegrasies.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Toets die herlewing van LangChain-geserialiseerde voorwerpe

Wanneer ’n toepassing **gestruktureerde** gebruikersinvoer of modeluitvoer aanvaar, spoor na of geneste woordeboeke behoue bly in `metadata`, `additional_kwargs`, `response_metadata`, gestoorde kletsgeskiedenis of ’n uitvoerstroom. LangChain gebruik `lc`-gemerkte woordeboeke as geserialiseerde voorwerpe. In geraakte `dumps()`/`dumpd()` → `load()`/`loads()`-rondritte kon ’n woordeboek onder aanvallerbeheer as ’n raamwerkvoorwerp herleef word, eerder as om data te bly. Dit is ook gevaarlik om ’n onvertroude manifes direk te laai; ’n gewone stringinvoer wat nooit as ’n woordeboek ontleed word nie, voldoen nie aan hierdie voorvereiste nie.<sup>[[10]](#references)[[11]](#references)</sup>

Vir ’n gemagtigde toets, dien ’n onskadelike konstruktorgevormde toetswaarde **as ’n geneste JSON-voorwerp** in, nie as ’n string nie, en kyk of die stroomafwaartse geskiedenis of stroom ’n `AIMessage`-voorwerp bevat in plaas van die oorspronklike woordeboek:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Gaan `RunnableWithMessageHistory`, `astream_log()` en `astream_events(version="v1")` na wanneer hulle werklik gebruik word. Suksesvolle herlewing van ’n voorwerp kan latere kletsgeskiedenis vergiftig; breër toelysings kan ander vertroude klasse instansieer waarvan die konstruktors newe-effekte het. Moenie dit gelykstel aan onbeperkte pickle-uitvoering nie. Die oorspronklike ontsnappingsfout is in `langchain-core` 0.3.81/1.2.5 reggestel, en ’n latere regstelling vir ’n breë toelysing en geheime merkers is in 0.3.85/1.3.3 ingesluit. Gebruik vir onvertroude manifeste ’n huidige weergawe en beperk `allowed_objects` tot boodskapklasse of ’n uitdruklike veilige lys, met `secrets_from_env=False`.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> Hou dit apart van [kartering van vertrouensgrense vir agente](AI-Agent-Security-Methodology.md) en [RCE deur modellêers te laai](AI-Models-RCE.md).

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT bied leesbare implementerings en opdragreëlwerkvloeie vir voortoepassing, fyninstelling, evaluering en ontplooiing van ondersteunde taalmodelle.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Beskrywing:**\
LitServe is ’n modelbedieningsraamwerk van Lightning AI om afleidings-API’s beskikbaar te stel met bondelverwerking, stroming, versnelling en skaalbaarheidshake.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl is ’n oopbronraamwerk vir naverwerking en fyninstelling wat deur YAML-konfigurasie aangedryf word. Dit ondersteun tegnieke soos volledige fyninstelling, LoRA/QLoRA, voorkeuroptimering en opleiding met verskeie GPU’s; dit is nie self ’n wolkontplooiingsplatform nie.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>Probeer modelle aanlyn

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** is ’n toonaangewende platform en gemeenskap vir masjienleer, veral bekend vir sy werk in natuurlike taalverwerking (NLP). Dit bied nutsgoed, biblioteke en hulpbronne wat dit makliker maak om masjienleermodelle te ontwikkel, te deel en te ontplooi.\
Die Hub bied verskeie relevante afdelings:<sup>[[6]](#references)</sup>

* **Modelle**: ’n Groot bewaarplek van **vooraf opgeleide masjienleermodelle** waar gebruikers modelle kan deursoek, aflaai en integreer vir verskeie take soos teksgenerering, vertaling, beeldherkenning en meer.
* **Datastelle:** ’n Omvattende **versameling datastelle** wat gebruik word om modelle op te lei en te evalueer. Dit vergemaklik toegang tot uiteenlopende databronne, sodat gebruikers data vir hul spesifieke masjienleerprojekte kan vind en gebruik.
* **Spaces:** ’n Platform om **interaktiewe masjienleertoepassings** en demonstrasies aan te bied en te deel. Dit stel ontwikkelaars in staat om hul modelle in aksie te **demonstreer** , gebruikersvriendelike koppelvlakke te skep en met ander saam te werk deur regstreekse demonstrasies te deel.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Inspekteer openbare Space-looptydlogboeke

Die bewaarplekkode van ’n openbare Space kan wys watter invoere en omgewingsveranderlikes die toepassing aanteken. Inspekteer tydens ’n gemagtigde assessering sy **run** -logstroom as ’n afsonderlike oppervlak van die toepassing se gebruikerskoppelvlak. Hugging Face dokumenteer die SSE-eindpunt vir Space-logboeke; navorsing het bevind dat ander Hub-gebruikers openbare Space-logboeke kon lees en dat dit soms API-sleutels, gebruikeropdragte of ’n Dev Mode-toegangstoken bevat het wat in ’n versoek-URL aangeteken is. ’n Token in ’n logboek is slegs belangrik as die ooreenstemmende bevoorregte modus steeds geaktiveer is en die token steeds geldig is.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Gebruik ’n token vir jou gemagtigde Hub-rekening; dit is **nie** ’n versoek om die Space-eienaar se geheim nie. Die antwoord is ’n SSE-stroom (`data:`-reëls). Vergelyk blootgestelde waardes met die Space-kode en huidige looptyd, eerder as om aan te neem dat ’n veranderlikenaam bewys dat die waarde uitgelek het. Volg eerder daardie bladsy vir ’n [self-gehoste Gradio- of model-uitvoerder-eindpunt](AI-Exposed-Self-Hosted-AI-Services.md).<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **en** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** is ’n bewaarplek en biblioteek vir herbruikbare opgeleide modelkomponente, veral modules wat deur TensorFlow/Keras gebruik word. **Kaggle** bied afsonderlik notaboeke, datastelle, kompetisies en modelle.<sup>[[7]](#references)[[9]](#references)</sup>

* **Modules:** ’n Groot versameling vooraf opgeleide modelle en modelkomponente waar gebruikers modules kan deursoek, aflaai en integreer vir take soos beeldklassifikasie, teksinbedding en meer.
* **Tutoriale:** Stap-vir-stap-gidse en voorbeelde wat gebruikers help om modelle met TensorFlow Hub te implementeer en fyn in te stel.
* **Dokumentasie:** Omvattende gidse en API-verwysings wat ontwikkelaars help om die bewaarplek se hulpbronne doeltreffend te gebruik.

## [**Replicate**](https://replicate.com/home)

**Replicate** is ’n gehoste platform om verpakte masjienleermodelle deur ’n webkoppelvlak of API uit te voer.<sup>[[8]](#references)</sup>

* **Modelle:** ’n Bewaarplek van masjienleermodelle wat deur die gemeenskap bygedra is, waar gebruikers modelle kan deursoek, uitprobeer en met minimale moeite in hul toepassings kan integreer.
* **API-toegang:** API’s om modelle vanuit toepassings aan te roep sonder om die onderliggende afleidingsinfrastruktuur te bedryf.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Verharding van self-hosted inferensie

Vir die ontplooiing van ’n modelbediener op die perseel, sien [verharding van self-hosted LLM-inferensie](AI-Self-Hosted-LLM-Inference-Hardening.md) vir eindpunt-toelaatlyste, wortellose UNIX-sokhouerhouers, GPU-toesteltoestemmings en LSM-inperking.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Aanval op blootgestelde self-hosted KI-dienste

Vir swartboksvingerafdrukke en toetsing van self-hosted modeluitvoerders, agentbouers, ML-demokoppelvlakke, rekenaarklusters en vektordatabasisse, kyk na [Blootgestelde self-hosted KI-dienste](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Hugging Face Transformers](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Hugging Face Hub-dokumentasie](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Replicate-dokumentasie](https://replicate.com/docs)
- [9] [Kaggle-dokumentasie](https://www.kaggle.com/docs)
- [10] [LangChain-advies oor serialisasie-inspuiting](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [LangChain-advies oor onveilige objekherlewing](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [LangChain-laai-API en bedreigingsmodel](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [Hugging Face Spaces-logboeke-API](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Jou Space is my sone: Sekuriteitsrisiko’s van KI-toepassings op modelspilpunte](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
