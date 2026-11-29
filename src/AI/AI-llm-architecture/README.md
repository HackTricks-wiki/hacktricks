# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Addestramento degli LLM - Preparazione dei dati

{{#include ../../banners/hacktricks-training.md}}

**Questi sono i miei appunti tratti dal libro vivamente consigliato** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **con alcune informazioni aggiuntive.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Per iniziare, leggi questo post sui concetti di base che dovresti conoscere:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenizzazione

> [!TIP]
> L'obiettivo di questa fase è **suddividere l'input in token e associarli agli ID dei token**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Campionamento dei dati

> [!TIP]
> L'obiettivo di questa fase è preparare sequenze di addestramento con una lunghezza di contesto scelta, insieme ai relativi target di previsione traslati.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Embedding dei token

> [!TIP]
> L'obiettivo di questa terza fase è molto semplice: **assegnare a ciascuno dei token precedenti nel vocabolario un vettore delle dimensioni desiderate per addestrare il modello.** Ogni parola del vocabolario sarà un punto in uno spazio di X dimensioni.\
> Nota che, inizialmente, la posizione di ogni parola nello spazio viene semplicemente inizializzata «casualmente» e che queste posizioni sono parametri addestrabili (saranno migliorate durante l'addestramento).
>
> Inoltre, durante l'embedding dei token, **viene creato un altro livello di embedding** che rappresenta (in questo caso) la **posizione assoluta della parola nella frase di addestramento**. In questo modo, una parola in posizioni diverse nella frase ha una rappresentazione diversa.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Meccanismi di attenzione

> [!TIP]
> L'obiettivo di questa quarta fase è molto semplice: **applicare alcuni meccanismi di attenzione**. Questi saranno numerosi **livelli ripetuti** che **cattureranno la relazione tra una parola del vocabolario e le parole vicine nella frase corrente usata per addestrare l'LLM**.\
> A questo scopo vengono usati molti livelli, quindi numerosi parametri addestrabili cattureranno queste informazioni.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Architettura dell'LLM

> [!TIP]
> L'obiettivo di questa quinta fase è molto semplice: **sviluppare l'architettura dell'LLM completo**. Mettere insieme ogni componente, applicare tutti i livelli e creare tutte le funzioni per generare testo o trasformare il testo in ID e viceversa.
>
> Questa architettura verrà usata sia per l'addestramento sia per prevedere il testo dopo l'addestramento.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Pre-addestramento e caricamento dei modelli

> [!TIP]
> L'obiettivo di questa sesta fase è molto semplice: **addestrare il modello da zero**. A questo scopo, verrà usata l'architettura dell'LLM precedente insieme ad alcuni cicli sui set di dati, utilizzando le funzioni di perdita e l'ottimizzatore definiti per addestrare tutti i parametri del modello.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Miglioramenti con LoRA nel fine-tuning

> [!TIP]
> LoRA riduce notevolmente il numero di parametri addestrabili e lo stato dell'ottimizzatore necessari per eseguire il fine-tuning di un modello pre-addestrato.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Fine-tuning per la classificazione

> [!TIP]
> L'obiettivo di questa sezione è mostrare come eseguire il fine-tuning di un modello già pre-addestrato affinché, invece di generare nuovo testo, l'LLM selezioni e fornisca le **probabilità che il testo dato appartenga a ciascuna delle categorie indicate** (ad esempio, se un testo è spam oppure no).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Fine-tuning per seguire le istruzioni

> [!TIP]
> L'obiettivo di questa sezione è mostrare come **eseguire il fine-tuning di un modello già pre-addestrato affinché segua le istruzioni**, anziché limitarsi a generare testo, per esempio rispondendo a compiti come un chatbot.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Costruire un modello linguistico di grandi dimensioni (da zero) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
