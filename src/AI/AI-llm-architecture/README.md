# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Trenowanie LLM — przygotowanie danych

{{#include ../../banners/hacktricks-training.md}}

**To są moje notatki z bardzo polecanej książki** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **wraz z dodatkowymi informacjami.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Na początek przeczytaj ten wpis, aby poznać podstawowe koncepcje, które warto znać:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenizacja

> [!TIP]
> Celem tej fazy jest **podzielenie danych wejściowych na tokeny i przypisanie im identyfikatorów tokenów**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Próbkowanie danych

> [!TIP]
> Celem tej fazy jest przygotowanie sekwencji treningowych o wybranej długości kontekstu wraz z odpowiadającymi im, przesuniętymi celami predykcji.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Osadzenia tokenów

> [!TIP]
> Cel tej trzeciej fazy jest bardzo prosty: **Przypisać każdemu z poprzednich tokenów w słowniku wektor o żądanych wymiarach, aby wytrenować model.** Każde słowo w słowniku będzie punktem w przestrzeni o X wymiarach.\
> Pamiętaj, że początkowo pozycja każdego słowa w przestrzeni jest inicjalizowana „losowo”, a pozycje te są trenowalnymi parametrami (będą ulepszane podczas trenowania).
>
> Co więcej, podczas osadzania tokenów **tworzona jest kolejna warstwa osadzająca**, która reprezentuje (w tym przypadku) **bezwzględną pozycję słowa w zdaniu treningowym**. Dzięki temu słowo występujące w różnych pozycjach zdania ma inną reprezentację.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Mechanizmy uwagi

> [!TIP]
> Cel tej czwartej fazy jest bardzo prosty: **Zastosować pewne mechanizmy uwagi**. Będzie to wiele **powtarzających się warstw**, które będą **wychwytywać zależność między słowem w słowniku a jego sąsiadami w bieżącym zdaniu wykorzystywanym do trenowania LLM**.\
> W tym celu używa się wielu warstw, dlatego wiele trenowalnych parametrów będzie wychwytywać te informacje.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Architektura LLM

> [!TIP]
> Cel tej piątej fazy jest bardzo prosty: **Opracować architekturę całego LLM**. Połączyć wszystkie elementy, zastosować wszystkie warstwy i utworzyć wszystkie funkcje potrzebne do generowania tekstu oraz przekształcania tekstu na identyfikatory i z powrotem.
>
> Ta architektura będzie używana zarówno do trenowania, jak i do przewidywania tekstu po wytrenowaniu modelu.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Wstępne trenowanie i wczytywanie modeli

> [!TIP]
> Cel tej szóstej fazy jest bardzo prosty: **Wytrenować model od podstaw**. W tym celu poprzednia architektura LLM zostanie wykorzystana w pętlach przetwarzających zbiory danych, z użyciem zdefiniowanych funkcji straty i optymalizatora, aby wytrenować wszystkie parametry modelu.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Ulepszenia LoRA w dostrajaniu

> [!TIP]
> LoRA znacznie zmniejsza liczbę trenowalnych parametrów i ilość stanu optymalizatora potrzebnych do dostrojenia wstępnie wytrenowanego modelu.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Dostrajanie do klasyfikacji

> [!TIP]
> Celem tej sekcji jest pokazanie, jak dostroić już wstępnie wytrenowany model, tak aby zamiast generować nowy tekst, LLM wybierał i podawał **prawdopodobieństwa przypisania danego tekstu do każdej z podanych kategorii** (na przykład tego, czy tekst jest spamem).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Dostrajanie do wykonywania instrukcji

> [!TIP]
> Celem tej sekcji jest pokazanie, jak **dostroić już wstępnie wytrenowany model, aby wykonywał instrukcje**, zamiast jedynie generować tekst, na przykład odpowiadając na zadania jako chatbot.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Zbuduj duży model językowy (od podstaw) — Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
