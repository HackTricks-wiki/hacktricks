# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>Siber Güvenlikte Yapay Zekâ

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Başlıca Makine Öğrenimi Algoritmaları

Yapay zekâyı öğrenmeye başlamak için en iyi yol, başlıca makine öğrenimi algoritmalarının nasıl çalıştığını anlamaktır. Bu, yapay zekânın nasıl çalıştığını, nasıl kullanılacağını ve ona nasıl saldırılacağını anlamanıza yardımcı olur:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Model verilerinin hazırlanması ve değerlendirilmesi

Veri kümesi bölme yöntemleri, klasik metrikler ve LLM tabanlı değerlendirmeye yönelik yanıt tarafı saldırıları için [model verilerinin hazırlanması ve değerlendirilmesi](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection) sayfasına bakın.

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM Mimarisi

Aşağıdaki sayfada, dönüştürücüler kullanarak temel bir LLM oluşturmak için her bileşenin temellerini bulabilirsiniz:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Model araçları ve platformları

Modelleri çalıştırmak, ince ayar yapmak, sunmak veya denemek için [yapay zekâ model araçları ve platformları kılavuzunu](AI-Model-Tools-and-Platforms.md) kullanın.

## <span class="translation-source-anchor" id="ai-security"></span>Yapay Zekâ Güvenliği

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM Ağ Geçidi Güven Sınırları

Ağ geçidi güvenliği için şuraya bakın:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Yapay Zekâ Ajanı Güvenlik Metodolojisi

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Yapay Zekâ Risk Çerçeveleri

Yapay zekâ sistemi risklerini değerlendirmek için yararlı iki başlangıç çerçevesi, OWASP Makine Öğrenimi Güvenliği İlk 10 ve Google'ın Güvenli Yapay Zekâ Çerçevesi'dir (SAIF). Bunlar, yapay zekâ risk çerçevelerinin kapsamlı bir listesi olmaktan ziyade birbirini tamamlar.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Mekanik Yorumlanabilirlik Rehberliğinde Düşmanca Saldırılar

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Gömülü tarayıcı güven sınırları

Masaüstü asistanı tarayıcı köprüleri, sekme adresi taklidi ve çalışan bağlamında yerel dosyaların okunması için [yapay zekâ asistanı gömülü tarayıcı güven sınırları](AI-Embedded-Browser-Trust-Boundaries.md) sayfasına bakın.

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Yapay Zekâ İstem Güvenliği

LLM'ler son yıllarda yapay zekâ kullanımında büyük bir artışa yol açtı; ancak kusursuz değiller ve düşmanca istemlerle kandırılabilirler. Bu, yapay zekâyı güvenli bir şekilde nasıl kullanacağınızı ve ona nasıl saldıracağınızı anlamak için çok önemli bir konudur:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>Yapay Zekâ Modellerinde RCE

Geliştiricilerin ve şirketlerin internetten indirilen modelleri çalıştırması oldukça yaygındır; ancak yalnızca bir modeli yüklemek bile sistemde rastgele kod çalıştırmaya yetebilir. Bu, yapay zekâyı güvenli bir şekilde nasıl kullanacağınızı ve ona nasıl saldıracağınızı anlamak için çok önemli bir konudur:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Keras `.keras`/HDF5 model yükleme riskleri, Lambda katmanları ve düzeltme sonrası gadget analizleri için [Keras model serileştirmesini kaldırma ve gadget avcılığı](keras-model-deserialization-rce-and-gadget-hunting.md) sayfasına bakın.

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Yapay Zekâ Destekli KYC Atlatma

Üretken video; zayıf KYC, yaş doğrulama ve biyometrik canlılık kontrollerini aşmak için sanal kamera enjeksiyonu ve kamera API’sinin manipülasyonuyla birleştirilebilir:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Yapay Zekâ Model Bağlam Protokolü

MCP (Model Context Protocol), yapay zekâ uygulamalarını araçlara ve veri kaynaklarına bağlamak için kullanılan açık bir protokoldür. MCP sunucuları verileri ve eylemleri açığa çıkarabildiğinden, değerlendirmeler yetkilendirmeyi, izni, araç girdilerinin doğrulanmasını ve güven sınırlarının incelenmesini içermelidir.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Ele geçirilen web trafiğini incelemek için MCP istemcisi kullanma hakkında bilgi için [Burp MCP: LLM destekli trafik incelemesi](../pentesting-web/burp-mcp.md) sayfasına bakın; MCP sunucusunun kendisini test etme konusu MCP güvenliği bölümünde ele alınmaktadır.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Yapay Zekâ Ajanlar Arası (A2A) Protokolü

A2A, ajanların bir ajan kartı aracılığıyla birbirlerini keşfetmelerine ve HTTP üzerinden birbirlerine görev göndermelerine olanak tanır. Ajan kartlarını, görev yetkilendirmesini, anlık bildirim web kancalarını ve genişletilmiş kartları test edin:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Açıkta Kalan Kendi Barındırdığı Yapay Zekâ Hizmetleri

Kimlik doğrulama olmadan çalışan ve dışarıya açık model çalıştırıcıların, ajan oluşturucuların, makine öğrenimi demo arayüzlerinin, işlem kümelerinin ve vektör veritabanlarının parmak izini çıkarma ve test etme:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Kendi Sunucunuzda Barındırılan LLM Çıkarımını Güçlendirme

Şirket içi dağıtım denetimleri için [kendi sunucunuzda barındırılan LLM çıkarımını güçlendirme](AI-Self-Hosted-LLM-Inference-Hardening.md) bölümüne bakın: istem sızıntısı, köksüz kapsayıcılar, GPU aygıt erişimi ve LSM kısıtlaması.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Yapay Zekâ Destekli Fuzzing ve Otomatik Güvenlik Açığı Keşfi


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Yapay Zekâ Destekli Kaynak Kodu İncelemesi ve Güvenlik Açığı Doğrulaması

Kaynak/hedef incelemesi, mobil giriş noktası görev akışları, çekirdek örüntüsü denetimleri ve kanıta dayalı doğrulama için:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Yapay Zekâ Destekli Tersine Mühendislik

[Kısmi üst düzey dile dönüştürme, değişmez MBA tespiti, ortama bağlı kod çözme ve otomatik çıkarıcı doğrulaması](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Web İçin Kara Kutu Yapay Zekâ Sızma Testi Botları

LLM destekli ajanlar; gözlemlenebilirlik, orkestrasyon, kimliği doğrulanmış oturum yönetimi ve saldırgan doğrulama ile desteklendiklerinde, uzun süreli kara kutu web sızma testi iş akışlarını otomatikleştirebilir:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [OWASP Makine Öğrenimi Güvenliği İlk 10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Güvenli Yapay Zekâ Çerçevesi (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Giriş](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
