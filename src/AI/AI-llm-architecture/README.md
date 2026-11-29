# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Obuka LLM-a - Priprema podataka

{{#include ../../banners/hacktricks-training.md}}

**Ovo su moje beleške iz knjige koju toplo preporučujem** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **uz neke dodatne informacije.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Najpre pročitajte ovu objavu da biste se upoznali sa nekim osnovnim pojmovima:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenizacija

> [!TIP]
> Cilj ove faze je **podeliti ulaz na tokene i mapirati ih u ID-jeve tokena**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Uzorkovanje podataka

> [!TIP]
> Cilj ove faze je pripremiti sekvence za obuku zadate dužine konteksta, zajedno sa njihovim pomerenim ciljnim vrednostima predviđanja.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Ugradnje tokena

> [!TIP]
> Cilj ove treće faze je veoma jednostavan: **Svakom od prethodnih tokena u rečniku dodeliti vektor željenih dimenzija za obuku modela.** Svaka reč u rečniku biće tačka u prostoru od X dimenzija.\
> Imajte u vidu da je u početku položaj svake reči u prostoru samo „nasumično“ inicijalizovan i da su ti položaji parametri koji se mogu obučavati (poboljšavaće se tokom obuke).
>
> Štaviše, tokom ugradnje tokena, **kreira se još jedan sloj za ugradnju** koji predstavlja (u ovom slučaju) **apsolutni položaj reči u rečenici za obuku**. Na taj način, reč na različitim položajima u rečenici ima različitu reprezentaciju.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Mehanizmi pažnje

> [!TIP]
> Cilj ove četvrte faze je veoma jednostavan: **Primeniti neke mehanizme pažnje**. To će biti veliki broj **ponovljenih slojeva** koji će **uhvatiti odnos između reči u rečniku i njenih suseda u aktuelnoj rečenici koja se koristi za obuku LLM-a**.\
> Za ovo se koristi veliki broj slojeva, pa će veliki broj parametara koji se mogu obučavati hvatati ove informacije.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Arhitektura LLM-a

> [!TIP]
> Cilj ove pete faze je veoma jednostavan: **Razviti arhitekturu celog LLM-a**. Objediniti sve, primeniti sve slojeve i kreirati sve funkcije za generisanje teksta ili pretvaranje teksta u ID-jeve i obrnuto.
>
> Ova arhitektura će se koristiti i za obuku i za predviđanje teksta nakon obuke.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Predobuka i učitavanje modela

> [!TIP]
> Cilj ove šeste faze je veoma jednostavan: **Obučiti model od nule**. Za to će se koristiti prethodna arhitektura LLM-a, uz petlje koje prolaze kroz skupove podataka i koriste definisane funkcije gubitka i optimizator za obuku svih parametara modela.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Poboljšanja pomoću LoRA-e pri finom podešavanju

> [!TIP]
> LoRA značajno smanjuje broj parametara koji se mogu obučavati i stanje optimizatora potrebno za fino podešavanje unapred obučenog modela.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Fino podešavanje za klasifikaciju

> [!TIP]
> Cilj ovog odeljka je da pokaže kako fino podesiti već prethodno obučeni model tako da LLM, umesto generisanja novog teksta, odabere i prikaže **verovatnoće da dati tekst pripada svakoj od navedenih kategorija** (na primer, da li je tekst neželjena pošta ili nije).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Fino podešavanje za praćenje uputstava

> [!TIP]
> Cilj ovog odeljka je da pokaže kako **fino podesiti već prethodno obučeni model da prati uputstva**, umesto da samo generiše tekst; na primer, da odgovara na zadatke kao četbot.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Литература

- [1] [Izgradnja velikog jezičkog modela (od nule) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
