# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Treinamento de LLM - Preparação de Dados

{{#include ../../banners/hacktricks-training.md}}

**Estas são minhas anotações do livro muito recomendado** [**Construa um modelo de linguagem grande (do zero)**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **com algumas informações extras.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Informações Básicas

Você deve começar lendo esta publicação para conhecer alguns conceitos básicos:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenização

> [!TIP]
> O objetivo desta fase é **dividir a entrada em tokens e mapeá-los para IDs de token**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Amostragem de Dados

> [!TIP]
> O objetivo desta fase é preparar sequências de treinamento com um comprimento de contexto escolhido, juntamente com seus alvos de previsão deslocados.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Embeddings de Tokens

> [!TIP]
> O objetivo desta terceira fase é muito simples: **Atribuir a cada um dos tokens anteriores no vocabulário um vetor com as dimensões desejadas para treinar o modelo.** Cada palavra do vocabulário será um ponto em um espaço de X dimensões.\
> Observe que, inicialmente, a posição de cada palavra no espaço é apenas inicializada "aleatoriamente", e essas posições são parâmetros treináveis (serão aprimoradas durante o treinamento).
>
> Além disso, durante a criação dos embeddings de tokens, **outra camada de embedding é criada** para representar (neste caso) a **posição absoluta da palavra na frase de treinamento**. Assim, uma palavra em posições diferentes na frase tem uma representação diferente.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Mecanismos de Atenção

> [!TIP]
> O objetivo desta quarta fase é muito simples: **Aplicar alguns mecanismos de atenção**. Eles serão muitas **camadas repetidas** que vão **capturar a relação de uma palavra do vocabulário com suas vizinhas na frase atual usada para treinar o LLM**.\
> Muitas camadas são usadas para isso, então muitos parâmetros treináveis vão capturar essas informações.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Arquitetura de LLM

> [!TIP]
> O objetivo desta quinta fase é muito simples: **Desenvolver a arquitetura completa do LLM**. Reunir tudo, aplicar todas as camadas e criar todas as funções para gerar texto ou transformar texto em IDs e vice-versa.
>
> Essa arquitetura será usada tanto para o treinamento quanto para prever texto depois que o modelo tiver sido treinado.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Pré-treinamento e carregamento de modelos

> [!TIP]
> O objetivo desta sexta fase é muito simples: **Treinar o modelo do zero**. Para isso, a arquitetura de LLM anterior será usada com alguns loops que percorrem os conjuntos de dados, usando as funções de perda e o otimizador definidos para treinar todos os parâmetros do modelo.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Melhorias do LoRA no ajuste fino

> [!TIP]
> O LoRA reduz substancialmente o número de parâmetros treináveis e o estado do otimizador necessários para ajustar finamente um modelo pré-treinado.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Ajuste fino para classificação

> [!TIP]
> O objetivo desta seção é mostrar como ajustar finamente um modelo já pré-treinado para que, em vez de gerar novo texto, o LLM selecione e forneça as **probabilidades de o texto fornecido ser categorizado em cada uma das categorias apresentadas** (por exemplo, se um texto é spam ou não).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Ajuste fino para seguir instruções

> [!TIP]
> O objetivo desta seção é mostrar como **ajustar finamente um modelo já pré-treinado para seguir instruções**, em vez de apenas gerar texto — por exemplo, respondendo a tarefas como um chatbot.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Construa um modelo de linguagem grande (do zero) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
