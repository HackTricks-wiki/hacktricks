# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>LLM-opleiding - Datavoorbereiding

{{#include ../../banners/hacktricks-training.md}}

**Dit is my notas uit die sterk aanbevole boek** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **met bykomende inligting.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

Jy moet begin deur hierdie plasing te lees vir ’n paar basiese konsepte waarvan jy moet weet:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenisering

> [!TIP]
> Die doel van hierdie fase is om **die invoer in tokens te verdeel en hulle aan token-ID's te koppel**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Datamonsterneming

> [!TIP]
> Die doel van hierdie fase is om opleidingsreekse met ’n gekose kontekslengte, saam met hul verskuifde voorspellingsdoelwitte, voor te berei.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Token-inbeddings

> [!TIP]
> Die doel van hierdie derde fase is baie eenvoudig: **Ken aan elkeen van die vorige tokens in die woordeskat ’n vektor met die gewenste dimensies toe om die model op te lei.** Elke woord in die woordeskat sal ’n punt in ’n ruimte met X dimensies wees.\
> Let daarop dat die posisie van elke woord in die ruimte aanvanklik net "lukraak" geïnisialiseer word en dat hierdie posisies opleibare parameters is (hulle sal tydens die opleiding verbeter word).
>
> Boonop word **nog ’n inbedlae geskep** tydens token-inbedding, wat (in hierdie geval) die **absolute posisie van die woord in die opleidingsin** voorstel. Op hierdie manier het ’n woord op verskillende posisies in die sin verskillende voorstellings.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Aandagmeganismes

> [!TIP]
> Die doel van hierdie vierde fase is baie eenvoudig: **Pas ’n paar aandagmeganismes toe**. Dit gaan uit baie **herhaalde lae** bestaan wat die **verband tussen ’n woord in die woordeskat en sy bure in die huidige sin wat gebruik word om die LLM op te lei, gaan vaslê**.\
> Daar word baie lae hiervoor gebruik, dus gaan baie opleibare parameters hierdie inligting vaslê.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. LLM-argitektuur

> [!TIP]
> Die doel van hierdie vyfde fase is baie eenvoudig: **Ontwikkel die volledige LLM-argitektuur**. Sit alles bymekaar, pas al die lae toe en skep al die funksies om teks te genereer of teks na ID's om te skakel en terug.
>
> Hierdie argitektuur sal gebruik word vir sowel opleiding as die voorspelling van teks nadat dit opgelei is.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Vooropleiding en die laai van modelle

> [!TIP]
> Die doel van hierdie sesde fase is baie eenvoudig: **Lei die model van nuuts af op**. Hiervoor sal die vorige LLM-argitektuur gebruik word met ’n paar lusse wat deur die datastelle gaan en die gedefinieerde verliesfunksies en optimaliseerder gebruik om al die parameters van die model op te lei.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. LoRA-verbeterings in fyninstelling

> [!TIP]
> LoRA verminder die aantal opleibare parameters en die optimaliseerdertoestand wat nodig is om ’n voorafopgeleide model fyn in te stel, aansienlik.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Fyninstelling vir klassifikasie

> [!TIP]
> Die doel van hierdie afdeling is om te wys hoe om ’n reeds voorafopgeleide model fyn in te stel sodat die LLM, in plaas daarvan om nuwe teks te genereer, die **waarskynlikhede gee dat die gegewe teks in elk van die gegewe kategorieë geklassifiseer word** (soos of ’n teks gemorspos is of nie).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Fyninstelling om instruksies te volg

> [!TIP]
> Die doel van hierdie afdeling is om te wys hoe om **’n reeds voorafopgeleide model fyn in te stel om instruksies te volg** eerder as om bloot teks te genereer, byvoorbeeld deur op take te reageer soos ’n kletsbot.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Bou ’n groottaalmodel (van nuuts af) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
