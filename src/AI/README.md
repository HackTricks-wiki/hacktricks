# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>साइबर सुरक्षा में AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>मुख्य मशीन लर्निंग एल्गोरिदम

AI के बारे में जानने की शुरुआत के लिए यह समझना सबसे अच्छा है कि मुख्य मशीन लर्निंग एल्गोरिदम कैसे काम करते हैं। इससे आपको यह समझने में मदद मिलेगी कि AI कैसे काम करता है, इसका उपयोग कैसे करें और इस पर हमला कैसे करें:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>मॉडल डेटा की तैयारी और मूल्यांकन

डेटासेट विभाजन, पारंपरिक मेट्रिक्स और LLM-आधारित ग्रेडिंग पर उत्तर-पक्षीय हमलों के लिए, [मॉडल डेटा की तैयारी और मूल्यांकन](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection) देखें।

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM की आर्किटेक्चर

अगले पृष्ठ पर आपको Transformers का उपयोग करके एक बुनियादी LLM बनाने के लिए हर घटक की मूल बातें मिलेंगी:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>मॉडल टूल और प्लेटफ़ॉर्म

मॉडल चलाने, फ़ाइन-ट्यून करने, सर्व करने या आज़माने के लिए, [AI मॉडल टूल और प्लेटफ़ॉर्म गाइड](AI-Model-Tools-and-Platforms.md) का उपयोग करें।

## <span class="translation-source-anchor" id="ai-security"></span>AI सुरक्षा

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM गेटवे की विश्वास सीमाएँ

गेटवे सुरक्षा के लिए, देखें:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AI एजेंट सुरक्षा कार्यप्रणाली

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>AI जोखिम रूपरेखाएँ

AI सिस्टम के जोखिम का आकलन करने के लिए दो उपयोगी शुरुआती रूपरेखाएँ हैं OWASP Machine Learning Security Top 10 और Google का Secure AI Framework (SAIF)। ये एक-दूसरे की पूरक हैं, AI जोखिम रूपरेखाओं की संपूर्ण सूची नहीं।<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>मैकेनिस्टिक-इंटरप्रिटेबिलिटी-गाइडेड एडवर्सरियल हमले

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>एम्बेडेड ब्राउज़र की विश्वास सीमाएँ

डेस्कटॉप असिस्टेंट के ब्राउज़र ब्रिज, टैब-एड्रेस स्पूफिंग और वर्कर-कॉन्टेक्स्ट से स्थानीय फ़ाइलें पढ़ने के बारे में जानने के लिए, [AI असिस्टेंट की एम्बेडेड ब्राउज़र विश्वास सीमाएँ](AI-Embedded-Browser-Trust-Boundaries.md) देखें।

### <span class="translation-source-anchor" id="ai-prompts-security"></span>AI प्रॉम्प्ट सुरक्षा

पिछले कुछ वर्षों में LLM ने AI के उपयोग को बहुत बढ़ा दिया है, लेकिन वे परिपूर्ण नहीं हैं और एडवर्सरियल प्रॉम्प्ट से उन्हें धोखा दिया जा सकता है। AI का सुरक्षित उपयोग कैसे करें और उस पर हमला कैसे करें, यह समझने के लिए यह एक बहुत महत्वपूर्ण विषय है:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>AI मॉडल RCE

डेवलपरों और कंपनियों के लिए इंटरनेट से डाउनलोड किए गए मॉडल चलाना बहुत आम है। हालाँकि, केवल मॉडल लोड करना ही सिस्टम पर मनमाना कोड चलाने के लिए पर्याप्त हो सकता है। AI का सुरक्षित उपयोग कैसे करें और उस पर हमला कैसे करें, यह समझने के लिए यह एक बहुत महत्वपूर्ण विषय है:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Keras `.keras`/HDF5 मॉडल-लोडिंग जोखिमों, Lambda लेयर्स और फ़िक्स के बाद गैजेट विश्लेषण के लिए, [Keras मॉडल डीसिरियलाइज़ेशन और गैजेट हंटिंग](keras-model-deserialization-rce-and-gadget-hunting.md) देखें।

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>AI-सहायता प्राप्त KYC बायपास

जनरेटिव वीडियो को वर्चुअल-कैमरा इंजेक्शन और कैमरा API में हेरफेर के साथ मिलाकर कमजोर KYC, आयु-सत्यापन और बायोमेट्रिक लाइवनेस प्रक्रियाओं को बायपास किया जा सकता है:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>AI मॉडल कॉन्टेक्स्ट प्रोटोकॉल

MCP (मॉडल कॉन्टेक्स्ट प्रोटोकॉल), AI ऐप्लिकेशन को टूल और डेटा स्रोतों से जोड़ने वाला एक ओपन प्रोटोकॉल है। चूँकि MCP सर्वर डेटा और कार्रवाइयाँ उपलब्ध करा सकते हैं, इसलिए आकलन में प्राधिकरण, सहमति, टूल-इनपुट सत्यापन और ट्रस्ट-बाउंड्री की समीक्षा शामिल होनी चाहिए।<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

इंटरसेप्ट किए गए वेब ट्रैफ़िक की समीक्षा के लिए MCP क्लाइंट का उपयोग करने हेतु, [Burp MCP: LLM-सहायता प्राप्त ट्रैफ़िक समीक्षा](../pentesting-web/burp-mcp.md) देखें; MCP सर्वर की स्वयं जाँच MCP सुरक्षा अध्याय में ही शामिल है।

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AI एजेंट-से-एजेंट (A2A) प्रोटोकॉल

A2A, एजेंट कार्ड के ज़रिए एजेंटों को एक-दूसरे को खोजने और HTTP पर एक-दूसरे को टास्क भेजने की सुविधा देता है। एजेंट कार्ड, टास्क प्राधिकरण, पुश-नोटिफ़िकेशन वेबहुक और विस्तारित कार्ड की जाँच करें:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>उजागर स्व-होस्टेड AI सेवाएँ

ऐसे खुले मॉडल रनर, एजेंट बिल्डर, ML डेमो UI, कंप्यूट क्लस्टर और वेक्टर डेटाबेस की फ़िंगरप्रिंटिंग और जाँच करें, जो बिना प्रमाणीकरण के चलते हैं:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>स्वयं-होस्टेड LLM इन्फ़रेंस को सुरक्षित बनाना

ऑन-प्रिमाइसेस डिप्लॉयमेंट नियंत्रणों के लिए, [स्वयं-होस्टेड LLM इन्फ़रेंस को सुरक्षित बनाना](AI-Self-Hosted-LLM-Inference-Hardening.md) देखें: प्रॉम्प्ट लीक, रूटलेस कंटेनर, GPU डिवाइस एक्सेस और LSM प्रतिबंध।

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>AI-सहायता प्राप्त फ़ज़िंग और स्वचालित कमज़ोरियों की खोज


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>AI-सहायता प्राप्त स्रोत समीक्षा और भेद्यता सत्यापन

सोर्स/सिंक समीक्षा, मोबाइल एंट्री-पॉइंट टास्कफ़्लो, कर्नेल पैटर्न ऑडिट और साक्ष्य-आधारित सत्यापन के लिए:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>AI-सहायता प्राप्त रिवर्स इंजीनियरिंग

[आंशिक लिफ़्टिंग, इनवेरिएंट MBA डिटेक्शन, एनवायरनमेंट-बाउंड डिकोडिंग और ऑटोमेटेड एक्सट्रैक्टर सत्यापन](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>वेब ब्लैक-बॉक्स एआई पेंटेस्टर बॉट्स

LLM-संचालित एजेंट लंबे समय तक चलने वाले ब्लैक-बॉक्स वेब पेंटेस्टिंग वर्कफ़्लो को स्वचालित कर सकते हैं, बशर्ते उन्हें ऑब्ज़र्वेबिलिटी, ऑर्केस्ट्रेशन, प्रमाणीकृत सेशन हैंडलिंग और प्रतिकूल परिस्थितियों में सत्यापन का समर्थन मिले:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [OWASP मशीन लर्निंग सुरक्षा के शीर्ष 10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — सुरक्षित AI फ़्रेमवर्क (SAIF)](https://saif.google/)
- [3] [मॉडल कॉन्टेक्स्ट प्रोटोकॉल — परिचय](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
