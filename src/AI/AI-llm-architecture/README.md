# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>LLM Eğitimi - Veri Hazırlama

{{#include ../../banners/hacktricks-training.md}}

**Bunlar, şiddetle tavsiye ettiğim** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **kitabından aldığım, bazı ek bilgiler içeren notlarım.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

Önce, bilmeniz gereken bazı temel kavramları öğrenmek için bu yazıyı okumalısınız:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenleştirme

> [!TIP]
> Bu aşamanın amacı, **girdiyi tokenlara bölmek ve bunları token ID’leriyle eşleştirmektir**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Veri Örnekleme

> [!TIP]
> Bu aşamanın amacı, seçilen bağlam uzunluğunda eğitim dizileriyle birlikte bunların kaydırılmış tahmin hedeflerini hazırlamaktır.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Token Gömüleri

> [!TIP]
> Bu üçüncü aşamanın amacı çok basit: **Sözlükteki önceki tokenların her birine, modeli eğitmek için istenen boyutlarda bir vektör atamak.** Sözlükteki her kelime, X boyutlu bir uzayda bir nokta olacaktır.\
> Başlangıçta her kelimenin uzaydaki konumunun yalnızca “rastgele” başlatıldığını ve bu konumların eğitilebilir parametreler olduğunu (eğitim sırasında iyileştirileceğini) unutmayın.
>
> Ayrıca token gömüsü oluşturulurken, **başka bir gömü katmanı oluşturulur**. Bu katman, (bu örnekte) **kelimenin eğitim cümlesindeki mutlak konumunu** temsil eder. Böylece bir kelime, cümledeki farklı konumlarda farklı temsillere sahip olur.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Dikkat Mekanizmaları

> [!TIP]
> Bu dördüncü aşamanın amacı çok basit: **Bazı dikkat mekanizmaları uygulamak**. Bunlar, **bir kelimenin LLM’yi eğitmek için kullanılan mevcut cümledeki komşularıyla ilişkisini yakalayacak**, çok sayıda **tekrarlanan katmandan** oluşur.\
> Bunun için çok sayıda katman kullanılır; dolayısıyla çok sayıda eğitilebilir parametre bu bilgiyi yakalar.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. LLM Mimarisi

> [!TIP]
> Bu beşinci aşamanın amacı çok basit: **Tam LLM’nin mimarisini geliştirmek**. Her şeyi bir araya getirmek, tüm katmanları uygulamak ve metin üretmek ya da metni ID’lere ve ID’leri tekrar metne dönüştürmek için gereken tüm işlevleri oluşturmak.
>
> Bu mimari hem eğitimde hem de eğitimden sonra metin tahmininde kullanılacaktır.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Ön Eğitim ve Modelleri Yükleme

> [!TIP]
> Bu altıncı aşamanın amacı çok basit: **Modeli sıfırdan eğitmek**. Bunun için önceki LLM mimarisi kullanılacak; modelin tüm parametrelerini eğitmek üzere tanımlanan kayıp fonksiyonları ve optimize ediciyle veri kümeleri üzerinde döngüler yürütülecektir.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. İnce Ayarda LoRA İyileştirmeleri

> [!TIP]
> LoRA, önceden eğitilmiş bir modeli ince ayardan geçirmek için gereken eğitilebilir parametre sayısını ve optimize edici durumunu önemli ölçüde azaltır.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Sınıflandırma için İnce Ayar

> [!TIP]
> Bu bölümün amacı, önceden eğitilmiş bir modele nasıl ince ayar yapılacağını göstermektir. Böylece LLM, yeni metin üretmek yerine **verilen metnin belirtilen kategorilerin her birinde sınıflandırılma olasılıklarını** verir (örneğin, bir metnin spam olup olmadığını).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Talimatları İzlemek için İnce Ayar

> [!TIP]
> Bu bölümün amacı, önceden eğitilmiş bir modele yalnızca metin üretmek yerine **talimatları izlemesi için nasıl ince ayar yapılacağını** göstermektir; örneğin, bir sohbet botu olarak görevlere yanıt vermesi için.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Büyük Bir Dil Modeli Oluşturun (Sıfırdan) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
