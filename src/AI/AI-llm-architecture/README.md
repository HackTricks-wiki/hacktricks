# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Mafunzo ya LLM - Maandalizi ya Data

{{#include ../../banners/hacktricks-training.md}}

**Haya ni madokezo yangu kutoka katika kitabu kinachopendekezwa sana** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **pamoja na maelezo ya ziada.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Unapaswa kuanza kwa kusoma chapisho hili ili ujifunze baadhi ya dhana za msingi unazopaswa kujua:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Uwekaji wa Tokeni

> [!TIP]
> Lengo la awamu hii ni **kugawa ingizo katika tokeni na kuzihusisha na vitambulisho vya tokeni**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Usampulishaji wa Data

> [!TIP]
> Lengo la awamu hii ni kuandaa mfuatano wa mafunzo wenye urefu wa muktadha uliochaguliwa, pamoja na malengo yao ya utabiri yaliyosogezwa.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Embeddings za Tokeni

> [!TIP]
> Lengo la awamu hii ya tatu ni rahisi sana: **Kukabidhi kila tokeni iliyotangulia katika msamiati vekta yenye vipimo vinavyotakiwa ili kufunza modeli.** Kila neno katika msamiati litakuwa nukta katika nafasi yenye vipimo X.\
> Kumbuka kwamba mwanzoni nafasi ya kila neno katika nafasi hiyo huanzishwa tu kwa njia ya "nasibu", na nafasi hizi ni vigezo vinavyoweza kufunzwa (vitaboreshwa wakati wa mafunzo).
>
> Zaidi ya hayo, wakati wa uundaji wa embedding za tokeni, **safu nyingine ya embedding huundwa** ili kuwakilisha (katika hali hii) **nafasi kamili ya neno katika sentensi ya mafunzo**. Kwa njia hii, neno lililo katika nafasi tofauti kwenye sentensi huwa na uwakilishi tofauti.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Mbinu za Umakini

> [!TIP]
> Lengo la awamu hii ya nne ni rahisi sana: **Kutumia baadhi ya mbinu za umakini**. Mbinu hizi zitakuwa **safu nyingi zinazojirudia** ambazo **zitakamata uhusiano kati ya neno katika msamiati na majirani zake katika sentensi ya sasa inayotumiwa kuifunza LLM**.\
> Safu nyingi hutumiwa kwa hili, kwa hiyo vigezo vingi vinavyoweza kufunzwa vitakamata taarifa hii.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Usanifu wa LLM

> [!TIP]
> Lengo la awamu hii ya tano ni rahisi sana: **Kuunda usanifu wa LLM nzima**. Unganisha kila kitu, tumia safu zote na uunde vitendaji vyote vya kuzalisha maandishi au kubadilisha maandishi kuwa vitambulisho na kinyume chake.
>
> Usanifu huu utatumika kwa mafunzo na kwa kutabiri maandishi baada ya kufunzwa.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Mafunzo ya awali na Kupakia modeli

> [!TIP]
> Lengo la awamu hii ya sita ni rahisi sana: **Kufunza modeli kuanzia mwanzo**. Kwa hili, usanifu wa LLM uliotangulia utatumika pamoja na mizunguko inayopitia seti za data, kwa kutumia vitendaji vya hasara na kiboreshaji vilivyobainishwa ili kufunza vigezo vyote vya modeli.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Maboresho ya LoRA katika urekebishaji mzuri

> [!TIP]
> LoRA hupunguza kwa kiasi kikubwa idadi ya vigezo vinavyoweza kufunzwa na hali ya kiboreshaji inayohitajika kurekebisha vizuri modeli iliyofunzwa awali.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Urekebishaji Mzuri kwa Uainishaji

> [!TIP]
> Lengo la sehemu hii ni kuonyesha jinsi ya kurekebisha vizuri modeli ambayo tayari imefunzwa awali, ili badala ya kuzalisha maandishi mapya, LLM ichague na kutoa **uwezekano wa maandishi yaliyotolewa kuainishwa katika kila mojawapo ya kategoria zilizotolewa** (kwa mfano, kama maandishi ni barua taka au la).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Urekebishaji Mzuri ili Kufuata Maelekezo

> [!TIP]
> Lengo la sehemu hii ni kuonyesha jinsi ya **kurekebisha vizuri modeli ambayo tayari imefunzwa awali ili ifuate maelekezo**, badala ya kuzalisha maandishi tu; kwa mfano, kujibu kazi kama roboti ya mazungumzo.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Jenga Modeli Kubwa ya Lugha (Kuanzia Mwanzo) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
