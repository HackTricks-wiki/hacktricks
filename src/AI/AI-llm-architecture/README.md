# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>LLM प्रशिक्षण - डेटा तैयारी

{{#include ../../banners/hacktricks-training.md}}

**ये मेरी टिप्पणियाँ एक अत्यधिक अनुशंसित पुस्तक से हैं** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **और इनमें कुछ अतिरिक्त जानकारी भी है।**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

कुछ बुनियादी अवधारणाओं के लिए आपको यह पोस्ट पढ़कर शुरुआत करनी चाहिए:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. टोकनाइज़ेशन

> [!TIP]
> इस चरण का लक्ष्य **इनपुट को टोकन में विभाजित करना और उन्हें टोकन ID से मैप करना** है।


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. डेटा सैंपलिंग

> [!TIP]
> इस चरण का लक्ष्य चुनी गई कॉन्टेक्स्ट लंबाई के प्रशिक्षण अनुक्रमों के साथ-साथ उनके शिफ़्ट किए गए पूर्वानुमान लक्ष्यों को तैयार करना है।


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. टोकन एम्बेडिंग

> [!TIP]
> इस तीसरे चरण का लक्ष्य बहुत सरल है: **मॉडल को प्रशिक्षित करने के लिए, शब्दावली में मौजूद पिछले प्रत्येक टोकन को वांछित आयामों का एक वेक्टर देना।** शब्दावली में प्रत्येक शब्द X आयामों वाले स्पेस में एक बिंदु होगा।\
> ध्यान दें कि शुरुआत में स्पेस में प्रत्येक शब्द की स्थिति बस "यादृच्छिक" रूप से आरंभ की जाती है और ये स्थितियाँ प्रशिक्षित किए जा सकने वाले पैरामीटर होती हैं (प्रशिक्षण के दौरान इनमें सुधार होगा)।
>
> इसके अतिरिक्त, टोकन एम्बेडिंग के दौरान **एक और एम्बेडिंग लेयर बनाई जाती है**, जो (इस मामले में) **प्रशिक्षण वाक्य में शब्द की निरपेक्ष स्थिति** दर्शाती है। इस तरह, वाक्य में अलग-अलग स्थानों पर मौजूद किसी शब्द का निरूपण अलग-अलग होता है।


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. अटेंशन मैकेनिज़्म

> [!TIP]
> इस चौथे चरण का लक्ष्य बहुत सरल है: **कुछ अटेंशन मैकेनिज़्म लागू करना**। ये कई **दोहराई जाने वाली लेयर्स** होंगी, जो **शब्दावली में किसी शब्द का, LLM को प्रशिक्षित करने के लिए इस्तेमाल किए जा रहे वर्तमान वाक्य में उसके पड़ोसी शब्दों के साथ संबंध पकड़ेंगी**।\
> इसके लिए कई लेयर्स इस्तेमाल की जाती हैं, इसलिए इस जानकारी को पकड़ने के लिए बहुत सारे प्रशिक्षित किए जा सकने वाले पैरामीटर होंगे।


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. LLM आर्किटेक्चर

> [!TIP]
> इस पाँचवें चरण का लक्ष्य बहुत सरल है: **पूरे LLM का आर्किटेक्चर विकसित करना**। सब कुछ एक साथ जोड़ें, सभी लेयर्स लागू करें और टेक्स्ट जनरेट करने या टेक्स्ट को ID में बदलने तथा वापस बदलने के लिए सभी फ़ंक्शन बनाएँ।
>
> इस आर्किटेक्चर का उपयोग प्रशिक्षण और प्रशिक्षण के बाद टेक्स्ट का पूर्वानुमान लगाने, दोनों के लिए किया जाएगा।


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. प्री-ट्रेनिंग और मॉडल लोड करना

> [!TIP]
> इस छठे चरण का लक्ष्य बहुत सरल है: **मॉडल को बिल्कुल शुरुआत से प्रशिक्षित करना**। इसके लिए, पहले के LLM आर्किटेक्चर का उपयोग किया जाएगा। इसमें परिभाषित लॉस फ़ंक्शन और ऑप्टिमाइज़र का इस्तेमाल करके मॉडल के सभी पैरामीटर प्रशिक्षित करने के लिए डेटासेट पर कई लूप चलाए जाएँगे।


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. फ़ाइन-ट्यूनिंग में LoRA सुधार

> [!TIP]
> LoRA, प्रीट्रेन्ड मॉडल को फ़ाइन-ट्यून करने के लिए आवश्यक प्रशिक्षित किए जा सकने वाले पैरामीटरों और ऑप्टिमाइज़र स्थिति की संख्या को काफ़ी कम करता है।


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. वर्गीकरण के लिए फ़ाइन-ट्यूनिंग

> [!TIP]
> इस अनुभाग का लक्ष्य यह दिखाना है कि पहले से प्रीट्रेन्ड मॉडल को कैसे फ़ाइन-ट्यून किया जाए, ताकि नया टेक्स्ट जनरेट करने के बजाय LLM यह **संभावनाएँ बताए कि दिया गया टेक्स्ट दी गई प्रत्येक श्रेणी में वर्गीकृत होगा या नहीं** (जैसे कि कोई टेक्स्ट स्पैम है या नहीं)।


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. निर्देशों का पालन करने के लिए फ़ाइन-ट्यूनिंग

> [!TIP]
> इस अनुभाग का लक्ष्य यह दिखाना है कि केवल टेक्स्ट जनरेट करने के बजाय, **निर्देशों का पालन करने के लिए पहले से प्रीट्रेन्ड मॉडल को कैसे फ़ाइन-ट्यून किया जाए**; उदाहरण के लिए, चैटबॉट की तरह कार्यों के जवाब देना।


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [एक बड़ा भाषा मॉडल बनाना (शुरुआत से) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
