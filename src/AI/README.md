# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>साइबर सुरक्षा में AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>मुख्य मशीन लर्निंग एल्गोरिदम

AI के बारे में जानने की शुरुआत करने का सबसे अच्छा तरीका यह समझना है कि मुख्य मशीन लर्निंग एल्गोरिदम कैसे काम करते हैं। इससे आपको यह समझने में मदद मिलेगी कि AI कैसे काम करता है, इसका उपयोग कैसे करना है और इस पर हमला कैसे करना है:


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

डेटासेट के विभाजन, पारंपरिक मेट्रिक्स और LLM-आधारित ग्रेडिंग पर उत्तर-पक्षीय हमलों के लिए, [मॉडल डेटा की तैयारी और मूल्यांकन](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection) देखें।

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM आर्किटेक्चर

अगले पृष्ठ पर आपको transformers का उपयोग करके एक बुनियादी LLM बनाने के लिए प्रत्येक घटक की मूल बातें मिलेंगी:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>मॉडल टूल और प्लेटफ़ॉर्म

मॉडल चलाने, fine-tune करने, serve करने या आज़माने के लिए [AI मॉडल टूल और प्लेटफ़ॉर्म गाइड](AI-Model-Tools-and-Platforms.md) का उपयोग करें।

## <span class="translation-source-anchor" id="ai-security"></span>AI सुरक्षा

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM Gateway की Trust Boundaries

Gateway सुरक्षा के लिए, देखें:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AI Agent सुरक्षा पद्धति

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>AI जोखिम फ़्रेमवर्क

AI-सिस्टम के जोखिम का आकलन करने के लिए दो उपयोगी शुरुआती फ़्रेमवर्क हैं OWASP Machine Learning Security Top 10 और Google का Secure AI Framework (SAIF)। ये एक-दूसरे के पूरक हैं, न कि AI जोखिम फ़्रेमवर्क की संपूर्ण सूची।<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Mechanistic Interpretability द्वारा निर्देशित Adversarial हमले

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>एम्बेडेड ब्राउज़र की Trust Boundaries

डेस्कटॉप असिस्टेंट के ब्राउज़र ब्रिज, टैब-एड्रेस स्पूफिंग और वर्कर-कॉन्टेक्स्ट में स्थानीय फ़ाइलों को पढ़ने के लिए, [AI असिस्टेंट की एम्बेडेड ब्राउज़र Trust Boundaries](AI-Embedded-Browser-Trust-Boundaries.md) देखें।

### <span class="translation-source-anchor" id="ai-prompts-security"></span>AI प्रॉम्प्ट सुरक्षा

पिछले कुछ वर्षों में LLM के कारण AI का उपयोग बहुत तेज़ी से बढ़ा है, लेकिन वे परिपूर्ण नहीं हैं और adversarial prompts से उन्हें धोखा दिया जा सकता है। AI का सुरक्षित रूप से उपयोग करने और इस पर हमला करने का तरीका समझने के लिए यह एक बहुत महत्वपूर्ण विषय है:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>AI मॉडल RCE

डेवलपरों और कंपनियों के लिए इंटरनेट से डाउनलोड किए गए मॉडल चलाना बहुत आम है। हालाँकि, केवल मॉडल लोड करना ही सिस्टम पर मनमाना कोड चलाने के लिए पर्याप्त हो सकता है। AI का सुरक्षित रूप से उपयोग करने और इस पर हमला करने का तरीका समझने के लिए यह एक बहुत महत्वपूर्ण विषय है:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Keras `.keras`/HDF5 मॉडल-लोडिंग जोखिमों, Lambda layers और पैच के बाद gadget विश्लेषण के लिए, [Keras मॉडल deserialization और gadget hunting](keras-model-deserialization-rce-and-gadget-hunting.md) देखें।

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>AI-सहायता से KYC बाईपास

कमज़ोर KYC, आयु-सत्यापन और बायोमेट्रिक liveness वर्कफ़्लो को बाईपास करने के लिए जनरेटिव वीडियो को वर्चुअल-कैमरा इंजेक्शन और कैमरा API में हेरफेर के साथ जोड़ा जा सकता है:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### AI Model Context Protocol

MCP (Model Context Protocol) AI एप्लिकेशन को टूल और डेटा स्रोतों से जोड़ने के लिए एक खुला प्रोटोकॉल है। चूँकि MCP सर्वर डेटा और कार्रवाइयों को उजागर कर सकते हैं, इसलिए आकलन में authorization, consent, tool-input validation और trust-boundary review शामिल होने चाहिए।<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

रोके गए वेब ट्रैफ़िक की समीक्षा के लिए MCP क्लाइंट का उपयोग करने हेतु, [Burp MCP: LLM-सहायता से ट्रैफ़िक समीक्षा](../pentesting-web/burp-mcp.md) देखें; MCP सर्वर का स्वयं परीक्षण MCP सुरक्षा अध्याय में ही शामिल है।

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AI Agent-to-Agent (A2A) प्रोटोकॉल

A2A, एजेंटों को agent card के ज़रिए एक-दूसरे को खोजने और HTTP पर एक-दूसरे को कार्य भेजने की सुविधा देता है। Agent cards, task authorization, push-notification webhooks और extended cards का परीक्षण करें:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>उजागर Self-Hosted AI सेवाएँ

बिना authentication के चलने वाले उजागर model runners, agent builders, ML demo UIs, compute clusters और vector databases की पहचान और परीक्षण:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>AI-सहायता से Fuzzing और स्वचालित भेद्यता खोज


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>AI-सहायता से सोर्स समीक्षा और भेद्यता सत्यापन

सोर्स/सिंक समीक्षा, मोबाइल entry-point taskflows, kernel pattern audits और साक्ष्य-आधारित सत्यापन के लिए:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>AI-सहायता से Reverse Engineering

[आंशिक lifting, invariant MBA पहचान, environment-bound decoding और automated-extractor सत्यापन](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### Web Black-Box AI Pentester Bots

LLM-संचालित एजेंट लंबे समय तक चलने वाले black-box web pentesting वर्कफ़्लो को स्वचालित कर सकते हैं, बशर्ते उन्हें observability, orchestration, authenticated session handling और adversarial validation का समर्थन मिले:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [OWASP मशीन लर्निंग सुरक्षा के शीर्ष 10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — सुरक्षित AI फ़्रेमवर्क (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — परिचय](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
