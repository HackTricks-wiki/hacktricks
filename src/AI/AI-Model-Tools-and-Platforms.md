# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>AI मॉडल टूल और प्लेटफ़ॉर्म

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>मॉडल स्थानीय रूप से चलाएँ और प्रशिक्षित करें

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**हगिंग फ़ेस ट्रांसफ़ॉर्मर्स**](https://github.com/huggingface/transformers)

Hugging Face Transformers, टेक्स्ट, विज़न, ऑडियो, वीडियो और मल्टीमॉडल कार्यों में प्रीट्रेन्ड मॉडल लोड करने, प्रशिक्षित करने और सर्व करने के लिए एक ओपन-सोर्स लाइब्रेरी है। मॉडल और डेटासेट होस्टिंग, Hugging Face Hub द्वारा अलग से प्रदान की जाती है।<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain, प्रॉम्प्ट निर्माण, बातचीत के इतिहास/स्थिति प्रबंधन, टूल, रिट्रीवल, मॉडल, API और डेटाबेस इंटीग्रेशन के साथ मॉडल-आधारित एप्लिकेशन और एजेंट बनाने का एक फ़्रेमवर्क है।<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>LangChain के सीरियलाइज़्ड ऑब्जेक्ट रिवाइवल का परीक्षण करें

जब कोई एप्लिकेशन उपयोगकर्ता के **स्ट्रक्चर्ड** इनपुट या मॉडल के आउटपुट को स्वीकार करता है, तो पता लगाएँ कि नेस्टेड डिक्शनरी `metadata`, `additional_kwargs`, `response_metadata`, सहेजे गए चैट इतिहास या रन स्ट्रीम में बनी रहती हैं या नहीं। LangChain, सीरियलाइज़्ड ऑब्जेक्ट के रूप में `lc`-टैग किए गए डिक्शनरी का उपयोग करता है। प्रभावित `dumps()`/`dumpd()` → `load()`/`loads()` राउंड ट्रिप में, हमलावर के नियंत्रण वाली डिक्शनरी डेटा बने रहने के बजाय फ़्रेमवर्क ऑब्जेक्ट के रूप में रिवाइव हो सकती थी। किसी अविश्वसनीय मैनिफ़ेस्ट को सीधे लोड करना भी ख़तरनाक है; एक साधारण स्ट्रिंग इनपुट, जिसे कभी डिक्शनरी के रूप में पार्स नहीं किया जाता, इस पूर्वशर्त को पूरा नहीं करता।<sup>[[10]](#references)[[11]](#references)</sup>

अधिकृत परीक्षण के लिए, कंस्ट्रक्टर-जैसी एक हानिरहित कैनरी **स्ट्रिंग के रूप में नहीं, बल्कि नेस्टेड JSON ऑब्जेक्ट के रूप में** सबमिट करें, और जाँचें कि डाउनस्ट्रीम इतिहास या स्ट्रीम में मूल डिक्शनरी के बजाय `AIMessage` ऑब्जेक्ट आता है या नहीं:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

जब इनका वास्तव में उपयोग हो, तो `RunnableWithMessageHistory`, `astream_log()` और `astream_events(version="v1")` जाँचें। ऑब्जेक्ट का सफल रिवाइवल बाद के चैट इतिहास को दूषित कर सकता है; अधिक व्यापक allowlist से अन्य विश्वसनीय क्लास इंस्टैंशिएट हो सकती हैं, जिनके कंस्ट्रक्टर के दुष्प्रभाव होते हैं। इसे अप्रतिबंधित pickle execution के बराबर न मानें। मूल एस्केपिंग दोष को `langchain-core` 0.3.81/1.2.5 में ठीक किया गया था, और बाद में व्यापक allowlist तथा सीक्रेट-मार्कर का सुधार 0.3.85/1.3.3 में शामिल किया गया। अविश्वसनीय मैनिफ़ेस्ट के लिए, मौजूदा रिलीज़ का उपयोग करें और `allowed_objects` को मैसेज क्लास या स्पष्ट सुरक्षित सूची तक सीमित रखें, `secrets_from_env=False` के साथ।<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> [एजेंट ट्रस्ट-बाउंड्री मैपिंग](AI-Agent-Security-Methodology.md) के लिए, इसे [मॉडल-फ़ाइल लोडिंग RCE](AI-Models-RCE.md) से अलग रखें।

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT, समर्थित भाषा मॉडल के प्रीट्रेनिंग, फ़ाइन-ट्यूनिंग, मूल्यांकन और डिप्लॉयमेंट के लिए आसानी से समझे जा सकने वाले इम्प्लीमेंटेशन और कमांड-लाइन वर्कफ़्लो प्रदान करता है।<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**विवरण:**\
LitServe, Lightning AI का एक मॉडल-सर्विंग फ़्रेमवर्क है, जो बैचिंग, स्ट्रीमिंग, एक्सेलरेशन और स्केलिंग हुक के साथ इन्फ़रेंस API उपलब्ध कराता है।<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl, YAML कॉन्फ़िगरेशन पर आधारित एक ओपन-सोर्स पोस्ट-ट्रेनिंग और फ़ाइन-ट्यूनिंग फ़्रेमवर्क है। यह फ़ुल फ़ाइन-ट्यूनिंग, LoRA/QLoRA, प्रेफ़रेंस ऑप्टिमाइज़ेशन और मल्टी-GPU ट्रेनिंग जैसी तकनीकों का समर्थन करता है; यह स्वयं कोई क्लाउड डिप्लॉयमेंट प्लेटफ़ॉर्म नहीं है।<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>मॉडल ऑनलाइन आज़माएँ

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** मशीन लर्निंग के लिए एक अग्रणी प्लेटफ़ॉर्म और समुदाय है, जो विशेष रूप से प्राकृतिक भाषा प्रसंस्करण (NLP) में अपने काम के लिए जाना जाता है। यह ऐसे टूल, लाइब्रेरी और संसाधन उपलब्ध कराता है जिनसे मशीन लर्निंग मॉडल विकसित करना, साझा करना और परिनियोजित करना आसान हो जाता है।\
हब में कई उपयोगी अनुभाग हैं:<sup>[[6]](#references)</sup>

* **मॉडल**: **पूर्व-प्रशिक्षित मशीन लर्निंग मॉडल** का एक विशाल संग्रह, जहाँ उपयोगकर्ता टेक्स्ट जनरेशन, अनुवाद, छवि पहचान आदि जैसे विभिन्न कार्यों के लिए मॉडल ब्राउज़, डाउनलोड और एकीकृत कर सकते हैं।
* **डेटासेट:** मॉडल को प्रशिक्षित करने और उनका मूल्यांकन करने के लिए इस्तेमाल किए जाने वाले **डेटासेट का एक व्यापक संग्रह**। यह विभिन्न डेटा स्रोतों तक आसान पहुँच प्रदान करता है, जिससे उपयोगकर्ता अपनी विशिष्ट मशीन लर्निंग परियोजनाओं के लिए डेटा खोज और उपयोग कर सकते हैं।
* **स्पेसेज़:** **इंटरैक्टिव मशीन लर्निंग ऐप्लिकेशन** और डेमो होस्ट व साझा करने का एक प्लेटफ़ॉर्म। यह डेवलपरों को अपने मॉडल काम करते हुए **दिखाने** , उपयोगकर्ता-अनुकूल इंटरफ़ेस बनाने और लाइव डेमो साझा करके दूसरों के साथ सहयोग करने की सुविधा देता है।

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>सार्वजनिक Space के रनटाइम लॉग की जाँच करें

किसी सार्वजनिक Space के रिपॉज़िटरी कोड से पता चल सकता है कि उसका ऐप कौन-से इनपुट और एनवायरनमेंट वेरिएबल लॉग करता है। अधिकृत आकलन के दौरान, ऐप UI से अलग सतह के रूप में उसकी **run** लॉग स्ट्रीम की जाँच करें। Hugging Face, Space लॉग SSE एंडपॉइंट का दस्तावेज़ीकरण करता है; शोध में पाया गया कि सार्वजनिक Space लॉग Hub के अन्य उपयोगकर्ता पढ़ सकते थे और उनमें कभी-कभी API कुंजियाँ, उपयोगकर्ता प्रॉम्प्ट या अनुरोध URL में लॉग किया गया Dev Mode एक्सेस टोकन होता था। लॉग में मौजूद टोकन तभी मायने रखता है, जब उससे संबंधित विशेषाधिकारयुक्त मोड अब भी सक्षम हो और टोकन अभी भी मान्य हो।<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

अपने अधिकृत Hub खाते का टोकन इस्तेमाल करें; यह Space के मालिक का गुप्त टोकन माँगने का **अनुरोध नहीं** है। जवाब एक SSE स्ट्रीम है (`data:` पंक्तियाँ)। उजागर हुए मानों का Space कोड और मौजूदा रनटाइम से मिलान करें; यह न मानें कि किसी वेरिएबल का नाम ही उसके मान के लीक होने का प्रमाण है। [स्वयं होस्ट किए गए Gradio या मॉडल-रनर एंडपॉइंट](AI-Exposed-Self-Hosted-AI-Services.md) के लिए, इसके बजाय उस पृष्ठ के निर्देशों का पालन करें।<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **और** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** पुनः उपयोग किए जा सकने वाले प्रशिक्षित मॉडल घटकों के लिए एक रिपॉज़िटरी और लाइब्रेरी है, खासकर उन मॉड्यूल के लिए जिनका उपयोग TensorFlow/Keras के माध्यम से होता है। **Kaggle** अलग से नोटबुक, डेटासेट, प्रतियोगिताएँ और मॉडल उपलब्ध कराता है।<sup>[[7]](#references)[[9]](#references)</sup>

* **मॉड्यूल:** पूर्व-प्रशिक्षित मॉडल और मॉडल घटकों का एक विशाल संग्रह, जहाँ उपयोगकर्ता छवि वर्गीकरण, टेक्स्ट एम्बेडिंग आदि जैसे कार्यों के लिए मॉड्यूल ब्राउज़, डाउनलोड और एकीकृत कर सकते हैं।
* **ट्यूटोरियल:** चरण-दर-चरण मार्गदर्शिकाएँ और उदाहरण, जो उपयोगकर्ताओं को TensorFlow Hub की मदद से मॉडल लागू करने और उन्हें बेहतर ढंग से ट्यून करने में सहायता करते हैं।
* **दस्तावेज़ीकरण:** व्यापक मार्गदर्शिकाएँ और API संदर्भ, जो डेवलपरों को रिपॉज़िटरी के संसाधनों का प्रभावी ढंग से उपयोग करने में सहायता करते हैं।

## [**Replicate**](https://replicate.com/home)

**Replicate** वेब इंटरफ़ेस या API के ज़रिए पैकेज किए गए मशीन-लर्निंग मॉडल चलाने का एक होस्टेड प्लेटफ़ॉर्म है।<sup>[[8]](#references)</sup>

* **मॉडल:** समुदाय द्वारा योगदान किए गए मशीन लर्निंग मॉडल की एक रिपॉज़िटरी, जहाँ उपयोगकर्ता मॉडल ब्राउज़ और आज़मा सकते हैं तथा न्यूनतम प्रयास से उन्हें अपने ऐप्लिकेशन में एकीकृत कर सकते हैं।
* **API एक्सेस:** अंतर्निहित इन्फ़रेंस इन्फ़्रास्ट्रक्चर संचालित किए बिना, ऐप्लिकेशन से मॉडल चलाने के लिए API।

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>स्व-होस्टेड इन्फरेंस को मज़बूत करना

ऑन-प्रिमाइज़ मॉडल सर्वर तैनात करने के लिए, एंडपॉइंट अनुमति-सूचियों, रूटलेस UNIX-सॉकेट कंटेनरों, GPU डिवाइस अनुमतियों और LSM प्रतिबंध के लिए [स्व-होस्टेड LLM इन्फरेंस को मज़बूत करना](AI-Self-Hosted-LLM-Inference-Hardening.md) देखें।

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>उजागर स्व-होस्टेड AI सेवाओं पर हमले

स्व-होस्टेड मॉडल रनर, एजेंट बिल्डर, ML डेमो UI, कंप्यूट क्लस्टर और वेक्टर डेटाबेस की ब्लैक-बॉक्स फ़िंगरप्रिंटिंग और जाँच के लिए, [उजागर स्व-होस्टेड AI सेवाएँ](AI-Exposed-Self-Hosted-AI-Services.md) देखें।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Hugging Face ट्रांसफ़ॉर्मर्स](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Hugging Face Hub दस्तावेज़](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Replicate दस्तावेज़](https://replicate.com/docs)
- [9] [Kaggle दस्तावेज़](https://www.kaggle.com/docs)
- [10] [LangChain सीरियलाइज़ेशन इंजेक्शन संबंधी सुरक्षा सूचना](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [LangChain असुरक्षित ऑब्जेक्ट पुनर्स्थापन संबंधी सुरक्षा सूचना](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [LangChain लोड API और खतरा मॉडल](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [Hugging Face Spaces लॉग API](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [आपका Space मेरा क्षेत्र: मॉडल हब पर AI ऐप्स के सुरक्षा जोखिम](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
