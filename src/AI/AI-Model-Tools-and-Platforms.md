# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>Zana za Miundo ya AI na Majukwaa

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Endesha na fundisha modeli ndani ya kifaa

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Transformers za Hugging Face**](https://github.com/huggingface/transformers)

Hugging Face Transformers ni maktaba huria ya kupakia, kufundisha na kutoa huduma kwa modeli zilizofundishwa awali katika kazi za maandishi, picha, sauti, video na multimodal. Uwekaji wa modeli na seti za data kwenye seva hutolewa kando na Hugging Face Hub.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain ni mfumo wa kuunda programu na mawakala wanaoendeshwa na modeli, wenye vipengele vya kuunda vidokezo, kudhibiti historia ya mazungumzo/hali, zana, urejeshaji, na miunganisho ya modeli, API na hifadhidata.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Jaribu ufufuaji wa objekti zilizosawazishwa za LangChain

Programu inapokubali ingizo la mtumiaji au matokeo ya modeli **yaliyopangwa** , fuatilia ikiwa kamusi zilizopachikwa zinahifadhiwa katika `metadata`, `additional_kwargs`, `response_metadata`, historia ya gumzo iliyohifadhiwa, au mtiririko wa utekelezaji. LangChain hutumia kamusi zenye lebo ya `lc` kama objekti zilizosawazishwa. Katika safari za kwenda na kurudi za `dumps()`/`dumpd()` → `load()`/`loads()` zilizoathiriwa, kamusi inayodhibitiwa na mshambulizi ingeweza kufufuliwa kama objekti ya mfumo badala ya kubaki data. Kupakia moja kwa moja manifesti isiyoaminika pia ni hatari; ingizo la mfuatano wa kawaida ambalo halichanganuliwi kamwe kama kamusi halitimizi sharti hili.<sup>[[10]](#references)[[11]](#references)</sup>

Kwa jaribio lililoidhinishwa, wasilisha canary isiyo na madhara yenye umbo la kijenzi **kama objekti ya JSON iliyopachikwa**, si kama mfuatano wa herufi, kisha angalia ikiwa historia au mtiririko wa baadaye una objekti ya `AIMessage` badala ya kamusi asilia:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Angalia `RunnableWithMessageHistory`, `astream_log()`, na `astream_events(version="v1")` zinapotumika kweli. Ufufuaji wa objekti uliofanikiwa unaweza kuchafua historia ya gumzo ya baadaye; orodha pana zaidi za vitu vinavyoruhusiwa zinaweza kuunda instansi za madarasa mengine yanayoaminika ambazo vijenzi vyake vina madhara ya kando. Usilinganishe hili na utekelezaji holela wa pickle. Kasoro ya awali ya escaping ilirekebishwa katika `langchain-core` 0.3.81/1.2.5, na marekebisho ya baadaye ya orodha pana ya vitu vinavyoruhusiwa na alama za siri yalijumuishwa katika 0.3.85/1.3.3. Kwa manifesti zisizoaminika, tumia toleo la sasa na uweke `allowed_objects` kwenye madarasa ya ujumbe au orodha salama iliyoainishwa wazi, na `secrets_from_env=False`.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> Kwa [ramani ya mipaka ya uaminifu wa mawakala](AI-Agent-Security-Methodology.md), litofautishe hili na [utekelezaji wa msimbo wa mbali kupitia upakiaji wa faili za modeli](AI-Models-RCE.md).

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT hutoa utekelezaji unaosomeka na mtiririko wa kazi wa mstari wa amri kwa kufundisha awali, kurekebisha, kutathmini na kusambaza modeli za lugha zinazotumika.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Maelezo:**\
LitServe ni mfumo wa kutoa huduma kwa modeli kutoka Lightning AI wa kufichua API za uelekezaji, wenye vihifadhi vya kundi, utiririshaji, uharakishaji na uongezaji wa uwezo.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl ni mfumo huria wa mafunzo ya baada ya awali na urekebishaji unaotegemea usanidi wa YAML. Unasaidia mbinu kama vile urekebishaji kamili, LoRA/QLoRA, uboreshaji wa mapendeleo na mafunzo ya GPU nyingi; wenyewe si jukwaa la usambazaji wa wingu.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>Jaribu modeli mtandaoni

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** ni jukwaa na jumuiya inayoongoza katika ujifunzaji wa mashine, inayojulikana hasa kwa kazi yake katika uchakataji wa lugha asilia (NLP). Hutoa zana, maktaba na nyenzo zinazorahisisha uundaji, ushirikishwaji na utekelezaji wa modeli za ujifunzaji wa mashine.\
Hub ina sehemu kadhaa zinazofaa:<sup>[[6]](#references)</sup>

* **Modeli**: Hazina kubwa ya **modeli za ujifunzaji wa mashine zilizofunzwa awali** ambapo watumiaji wanaweza kuvinjari, kupakua na kuunganisha modeli kwa kazi mbalimbali kama vile uzalishaji wa maandishi, tafsiri, utambuzi wa picha na zaidi.
* **Seti za data:** **Mkusanyiko wa seti za data** wa kina unaotumiwa kufunza na kutathmini modeli. Huwezesha ufikiaji rahisi wa vyanzo mbalimbali vya data, na kuwawezesha watumiaji kupata na kutumia data kwa miradi yao mahususi ya ujifunzaji wa mashine.
* **Spaces:** Jukwaa la kupangisha na kushiriki **programu wasilianifu za ujifunzaji wa mashine** na maonyesho. Huwawezesha wasanidi programu **kuonyesha** modeli zao zikifanya kazi, kuunda violesura vinavyorahisisha matumizi, na kushirikiana na wengine kwa kushiriki maonyesho ya moja kwa moja.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Kagua kumbukumbu za uendeshaji za Space ya umma

Msimbo wa hazina ya Space ya umma unaweza kufichua ni michango gani na vigezo vipi vya mazingira ambavyo programu yake huweka kwenye kumbukumbu. Katika tathmini iliyoidhinishwa, kagua mtiririko wake wa kumbukumbu ya **uendeshaji** kama sehemu tofauti na kiolesura cha programu. Hugging Face huandika kuhusu sehemu ya mwisho ya SSE ya kumbukumbu za Space; utafiti uligundua kuwa watumiaji wengine wa Hub wangeweza kusoma kumbukumbu za Space za umma, ambazo wakati mwingine zilikuwa na funguo za API, vidokezo vya watumiaji au tokeni ya ufikiaji ya Dev Mode iliyorekodiwa kwenye URL ya ombi. Tokeni iliyo kwenye kumbukumbu ni muhimu tu ikiwa hali ya upendeleo inayohusiana nayo bado imewashwa na tokeni hiyo bado ni halali.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Tumia tokeni ya akaunti yako ya Hub uliyoidhinishwa; **si** ombi la kupata siri ya mmiliki wa Space. Jibu ni mtiririko wa SSE (mistari ya `data:`). Linganisha thamani zilizofichuliwa na msimbo wa Space na mazingira ya sasa ya uendeshaji, badala ya kudhani kuwa jina la kigezo linathibitisha thamani yake imevuja. Kwa [sehemu ya mwisho ya Gradio au ya kuendesha modeli inayojipangia mwenyewe](AI-Exposed-Self-Hosted-AI-Services.md), fuata ukurasa huo badala yake.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **na** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** ni hazina na maktaba ya vipengele vya modeli zilizofunzwa ambavyo vinaweza kutumika tena, hasa moduli zinazotumiwa kupitia TensorFlow/Keras. **Kaggle** hutoa kando madaftari, seti za data, mashindano na modeli.<sup>[[7]](#references)[[9]](#references)</sup>

* **Moduli:** Mkusanyiko mkubwa wa modeli na vipengele vya modeli vilivyofunzwa awali ambapo watumiaji wanaweza kuvinjari, kupakua na kuunganisha moduli kwa kazi kama vile uainishaji wa picha, uwekaji wa maandishi kwenye vekta na zaidi.
* **Mafunzo:** Miongozo na mifano ya hatua kwa hatua inayowasaidia watumiaji kutekeleza na kurekebisha modeli kwa kutumia TensorFlow Hub.
* **Nyaraka:** Miongozo ya kina na marejeleo ya API yanayowasaidia wasanidi programu kutumia rasilimali za hazina kwa ufanisi.

## [**Replicate**](https://replicate.com/home)

**Replicate** ni jukwaa linalopangisha modeli za ujifunzaji wa mashine zilizofungashwa ili ziendeshwe kupitia kiolesura cha wavuti au API.<sup>[[8]](#references)</sup>

* **Modeli:** Hazina ya modeli za ujifunzaji wa mashine zilizochangiwa na jumuiya ambapo watumiaji wanaweza kuvinjari na kujaribu modeli, na kuziunganisha kwenye programu zao kwa juhudi ndogo.
* **Ufikiaji wa API:** API za kuita modeli kutoka kwenye programu bila kuendesha miundombinu ya msingi ya uelekezaji.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Uimarishaji wa usalama wa uendeshaji wa inference kwenye seva binafsi

Kwa kupeleka seva ya modeli ndani ya eneo lako, angalia [uimarishaji wa usalama wa inference ya LLM kwenye seva binafsi](AI-Self-Hosted-LLM-Inference-Hardening.md) kwa orodha za ruhusa za endpoint, kontena za soketi za UNIX zisizo za root, ruhusa za vifaa vya GPU na udhibiti wa LSM.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Kushambulia huduma za AI zilizo wazi zinazoendeshwa kwenye seva binafsi

Kwa utambuzi wa alama za vidole na majaribio ya kisanduku cheusi ya viendeshaji modeli vinavyoendeshwa kwenye seva binafsi, wajenzi wa mawakala, UI za maonyesho ya ML, makundi ya kompyuta na hifadhidata za vekta, angalia [Huduma za AI zilizo wazi zinazoendeshwa kwenye seva binafsi](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Transformers za Hugging Face](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Hati za nyaraka za Hugging Face Hub](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Hati za nyaraka za Replicate](https://replicate.com/docs)
- [9] [Hati za nyaraka za Kaggle](https://www.kaggle.com/docs)
- [10] [Ushauri wa usalama kuhusu udungaji kupitia usasirishaji wa LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [Ushauri wa usalama kuhusu urejeshaji usio salama wa objekti za LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [API ya kupakia ya LangChain na muundo wa vitisho](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [API ya kumbukumbu za Hugging Face Spaces](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Space Yako Ni Eneo Langu: Hatari za usalama za programu za AI kwenye vituo vya modeli](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
