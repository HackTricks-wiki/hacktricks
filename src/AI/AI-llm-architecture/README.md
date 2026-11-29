# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>LLM-Training – Datenaufbereitung

{{#include ../../banners/hacktricks-training.md}}

**Dies sind meine Notizen zu dem sehr empfehlenswerten Buch** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **mit einigen zusätzlichen Informationen.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Du solltest zunächst diesen Beitrag lesen, um einige grundlegende Konzepte kennenzulernen, die du kennen solltest:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenisierung

> [!TIP]
> Das Ziel dieser Phase ist es, **die Eingabe in Tokens aufzuteilen und ihnen Token-IDs zuzuordnen**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## 2. Data Sampling

> [!TIP]
> Das Ziel dieser Phase ist es, Trainingssequenzen mit einer gewählten Kontextlänge sowie den um eine Position verschobenen Vorhersagezielen vorzubereiten.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## 3. Token-Embeddings

> [!TIP]
> Das Ziel dieser dritten Phase ist ganz einfach: **Jedem der vorherigen Tokens im Vokabular wird ein Vektor mit den gewünschten Dimensionen zugewiesen, damit das Modell trainiert werden kann.** Jedes Wort im Vokabular ist ein Punkt in einem Raum mit X Dimensionen.\
> Beachte, dass die Position jedes Wortes im Raum zunächst einfach „zufällig“ initialisiert wird. Diese Positionen sind trainierbare Parameter (sie werden während des Trainings verbessert).
>
> Außerdem wird während des Token-Embeddings **eine weitere Embedding-Schicht erstellt**, die (in diesem Fall) die **absolute Position des Wortes im Trainingssatz** repräsentiert. Dadurch erhält ein Wort an verschiedenen Positionen im Satz jeweils eine andere Repräsentation.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Attention-Mechanismen

> [!TIP]
> Das Ziel dieser vierten Phase ist ganz einfach: **Einige Attention-Mechanismen anwenden**. Dabei handelt es sich um viele **wiederholte Schichten**, die **die Beziehung eines Wortes im Vokabular zu seinen Nachbarn im aktuellen Satz erfassen, der zum Trainieren des LLM verwendet wird**.\
> Hierfür werden viele Schichten eingesetzt, sodass viele trainierbare Parameter diese Informationen erfassen.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. LLM-Architektur

> [!TIP]
> Das Ziel dieser fünften Phase ist ganz einfach: **Die Architektur des vollständigen LLM entwickeln**. Alles zusammenfügen, alle Schichten anwenden und alle Funktionen erstellen, um Text zu generieren oder Text in IDs und zurück umzuwandeln.
>
> Diese Architektur wird sowohl zum Trainieren als auch zum Vorhersagen von Text nach dem Training verwendet.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Vortraining und Laden von Modellen

> [!TIP]
> Das Ziel dieser sechsten Phase ist ganz einfach: **Das Modell von Grund auf trainieren**. Dazu wird die vorherige LLM-Architektur verwendet, zusammen mit Schleifen, die die Datensätze durchlaufen und die definierten Verlustfunktionen und den Optimierer nutzen, um alle Parameter des Modells zu trainieren.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. LoRA-Verbesserungen beim Fine-Tuning

> [!TIP]
> LoRA reduziert die Anzahl der trainierbaren Parameter und den für das Fine-Tuning eines vortrainierten Modells benötigten Optimiererzustand erheblich.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Fine-Tuning für Klassifizierung

> [!TIP]
> Ziel dieses Abschnitts ist es zu zeigen, wie ein bereits vortrainiertes Modell so feinabgestimmt werden kann, dass das LLM nicht mehr neuen Text generiert, sondern **die Wahrscheinlichkeiten dafür ausgibt, dass der angegebene Text jeder der vorgegebenen Kategorien zugeordnet wird** (zum Beispiel, ob ein Text Spam ist oder nicht).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Fine-Tuning zum Befolgen von Anweisungen

> [!TIP]
> Ziel dieses Abschnitts ist es zu zeigen, wie ein bereits vortrainiertes Modell **zum Befolgen von Anweisungen feinabgestimmt werden kann**, anstatt lediglich Text zu generieren, zum Beispiel, indem es als Chatbot auf Aufgaben antwortet.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Build a Large Language Model (From Scratch) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
