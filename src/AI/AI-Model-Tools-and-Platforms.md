# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>Yapay Zekâ Model Araçları ve Platformları

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Modelleri yerel olarak çalıştırın ve eğitin

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Hugging Face Dönüştürücüler**](https://github.com/huggingface/transformers)

Hugging Face Transformers; metin, görüntü, ses, video ve çok modlu görevlerde önceden eğitilmiş modelleri yüklemek, eğitmek ve sunmak için kullanılan açık kaynaklı bir kütüphanedir. Model ve veri kümelerinin barındırılması, Hugging Face Hub tarafından ayrı olarak sağlanır.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain; istem oluşturma, konuşma geçmişi/durum yönetimi, araçlar, erişim, model, API ve veritabanı entegrasyonlarıyla model odaklı uygulamalar ve aracılar geliştirmeye yönelik bir çerçevedir.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>LangChain serileştirilmiş nesne yeniden oluşturmasını test edin

Bir uygulama **yapılandırılmış** kullanıcı girdisini veya model çıktısını kabul ettiğinde, iç içe geçmiş sözlüklerin `metadata`, `additional_kwargs`, `response_metadata`, kaydedilmiş sohbet geçmişi ya da bir çalıştırma akışı içinde korunup korunmadığını izleyin. LangChain, serileştirilmiş nesneler olarak `lc` etiketli sözlükler kullanır. Etkilenen `dumps()`/`dumpd()` → `load()`/`loads()` gidiş-dönüşlerinde, saldırganın kontrolündeki bir sözlük veri olarak kalmak yerine bir çerçeve nesnesi olarak yeniden oluşturulabilir. Güvenilmeyen bir manifesti doğrudan yüklemek de tehlikelidir; hiçbir zaman sözlük olarak ayrıştırılmayan düz bir dize girdisi bu ön koşulu karşılamaz.<sup>[[10]](#references)[[11]](#references)</sup>

Yetkili bir test için, zararsız bir kurucu biçimli canary'yi dize olarak değil, **iç içe geçmiş bir JSON nesnesi olarak** gönderin ve sonraki geçmişin veya akışın özgün sözlük yerine bir `AIMessage` nesnesi içerip içermediğini kontrol edin:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Gerçekten kullanıldıkları durumlarda `RunnableWithMessageHistory`, `astream_log()` ve `astream_events(version="v1")` öğelerini kontrol edin. Bir nesnenin başarıyla yeniden oluşturulması sonraki sohbet geçmişini zehirleyebilir; daha geniş izin listeleri, kurucuları yan etkilere neden olan başka güvenilir sınıfları oluşturabilir. Bunu kısıtlamasız pickle yürütmeyle bir tutmayın. İlk kaçış açığı `langchain-core` 0.3.81/1.2.5 sürümünde düzeltildi; daha sonra geniş izin listesi ve gizli bilgi işaretleyicisiyle ilgili bir düzeltme 0.3.85/1.3.3 sürümlerinde yayımlandı. Güvenilmeyen manifestler için güncel bir sürüm kullanın ve `allowed_objects` öğesini mesaj sınıflarıyla veya açıkça belirtilmiş güvenli bir listeyle sınırlandırın, `secrets_from_env=False` ile.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> [Aracıların güven sınırlarını eşlerken](AI-Agent-Security-Methodology.md), bunu [model dosyası yüklemesi RCE'sinden](AI-Models-RCE.md) ayrı tutun.

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT, desteklenen dil modellerini ön eğitimden geçirmek, ince ayar yapmak, değerlendirmek ve dağıtmak için okunabilir uygulamalar ve komut satırı iş akışları sunar.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Açıklama:**\
LitServe, toplu işleme, akış, hızlandırma ve ölçeklendirme kancalarıyla çıkarım API'leri sunmaya yönelik Lightning AI model sunma çerçevesidir.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl, YAML yapılandırmasıyla yönetilen açık kaynaklı bir eğitim sonrası ve ince ayar çerçevesidir. Tam ince ayar, LoRA/QLoRA, tercih optimizasyonu ve çoklu GPU eğitimi gibi teknikleri destekler; ancak kendi başına bir bulut dağıtım platformu değildir.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>Modelleri çevrimiçi deneyin

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** , özellikle doğal dil işleme (NLP) alanındaki çalışmalarıyla tanınan, makine öğrenimi için önde gelen bir platform ve topluluktur. Makine öğrenimi modellerinin geliştirilmesini, paylaşılmasını ve kullanıma sunulmasını kolaylaştıran araçlar, kütüphaneler ve kaynaklar sağlar.\
Hub'da konuyla ilgili çeşitli bölümler bulunur:<sup>[[6]](#references)</sup>

* **Modeller**: Kullanıcıların metin oluşturma, çeviri, görüntü tanıma ve daha birçok görev için modelleri inceleyebileceği, indirebileceği ve entegre edebileceği geniş bir **önceden eğitilmiş makine öğrenimi modeli** arşivi.
* **Veri kümeleri:** Modelleri eğitmek ve değerlendirmek için kullanılan kapsamlı bir **veri kümesi koleksiyonu** . Çeşitli veri kaynaklarına kolay erişim sağlayarak kullanıcıların kendi makine öğrenimi projelerine uygun verileri bulup kullanmasına olanak tanır.
* **Spaces:** **Etkileşimli makine öğrenimi uygulamalarını** ve demoları barındırıp paylaşmaya yönelik bir platform. Geliştiricilerin modellerini çalışır hâlde **sergilemesine** , kullanıcı dostu arayüzler oluşturmasına ve canlı demoları paylaşarak başkalarıyla iş birliği yapmasına olanak tanır.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Herkese açık Space'in çalışma zamanı günlüklerini inceleme

Herkese açık bir Space'in depo kodu, uygulamasının hangi girdileri ve ortam değişkenlerini günlüğe kaydettiğini ortaya çıkarabilir. Yetkili bir değerlendirme sırasında, uygulama arayüzünden ayrı bir yüzey olarak **run** günlük akışını inceleyin. Hugging Face, Space günlükleri için SSE uç noktasını belgeliyor; araştırmalar, herkese açık Space günlüklerinin Hub'daki diğer kullanıcılar tarafından okunabildiğini ve bazen API anahtarları, kullanıcı istemleri veya bir isteğin URL'sine kaydedilmiş Dev Mode erişim belirteci içerdiğini ortaya koydu. Bir günlükteki belirteç, yalnızca ilgili ayrıcalıklı mod etkin kalıyorsa ve belirteç hâlâ geçerliyse önem taşır.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Yetkili Hub hesabınıza ait bir belirteç kullanın; bu, Space sahibinin gizli bilgisini istemek **değildir** . Yanıt bir SSE akışıdır (`data:` satırları). Açığa çıkan değerleri, bir değişken adının değerinin sızdığını kanıtladığını varsaymak yerine, Space kodu ve mevcut çalışma zamanı ile karşılaştırın. [Kendi barındırdığınız Gradio veya model çalıştırıcı uç noktası](AI-Exposed-Self-Hosted-AI-Services.md) için bunun yerine o sayfayı izleyin.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **ve** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** , özellikle TensorFlow/Keras aracılığıyla kullanılan modüller olmak üzere, yeniden kullanılabilir eğitilmiş model bileşenleri için bir depo ve kütüphanedir. **Kaggle** ise not defterleri, veri kümeleri, yarışmalar ve modeller sunar.<sup>[[7]](#references)[[9]](#references)</sup>

* **Modüller:** Kullanıcıların görüntü sınıflandırma, metin gömme ve daha birçok görev için modülleri inceleyebileceği, indirebileceği ve entegre edebileceği geniş bir önceden eğitilmiş model ve model bileşeni koleksiyonu.
* **Eğitimler:** Kullanıcıların TensorFlow Hub'ı kullanarak modelleri uygulamasına ve ince ayar yapmasına yardımcı olan adım adım kılavuzlar ve örnekler.
* **Belgeler:** Geliştiricilerin depodaki kaynakları etkili biçimde kullanmasına yardımcı olan kapsamlı kılavuzlar ve API başvuru kaynakları.

## [**Replicate**](https://replicate.com/home)

**Replicate** , paketlenmiş makine öğrenimi modellerini web arayüzü veya API üzerinden çalıştırmaya yönelik barındırılan bir platformdur.<sup>[[8]](#references)</sup>

* **Modeller:** Topluluğun katkıda bulunduğu makine öğrenimi modellerinden oluşan bir depo; kullanıcılar bu modelleri inceleyebilir, deneyebilir ve çok az çabayla uygulamalarına entegre edebilir.
* **API erişimi:** Altta yatan çıkarım altyapısını işletmeden uygulamalardan model çağırmaya yönelik API'ler.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Kendi barındırdığınız çıkarım hizmetini güçlendirme

Şirket içinde bir model sunucusu dağıtmak için uç nokta izin listeleri, köksüz UNIX soketli kapsayıcılar, GPU aygıt izinleri ve LSM kısıtlaması hakkında [kendi barındırdığınız LLM çıkarım hizmetini güçlendirme](AI-Self-Hosted-LLM-Inference-Hardening.md) bölümüne bakın.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>İnternete açık, kendi barındırdığınız yapay zekâ hizmetlerine saldırmak

Kendi barındırdığınız model çalıştırıcılarının, ajan oluşturucularının, makine öğrenimi demo arayüzlerinin, işlem kümelerinin ve vektör veritabanlarının kara kutu parmak izi çıkarma ve test işlemleri için [İnternete Açık, Kendi Barındırılan Yapay Zekâ Hizmetleri](AI-Exposed-Self-Hosted-AI-Services.md) sayfasına göz atın.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Hugging Face Dönüştürücüleri](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Hugging Face Hub belgeleri](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Replicate belgeleri](https://replicate.com/docs)
- [9] [Kaggle belgeleri](https://www.kaggle.com/docs)
- [10] [LangChain serileştirme enjeksiyonu güvenlik uyarısı](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [LangChain güvenli olmayan nesne yeniden oluşturma güvenlik uyarısı](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [LangChain yükleme API'si ve tehdit modeli](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [Hugging Face Spaces günlükleri API'si](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Alanınız Benim Bölgem: Model merkezlerindeki yapay zekâ uygulamalarının güvenlik riskleri](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
