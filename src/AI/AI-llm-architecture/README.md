# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Entrenamiento de LLM - Preparación de datos

{{#include ../../banners/hacktricks-training.md}}

**Estas son mis notas del libro muy recomendado** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **con algo de información adicional.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Información básica

Deberías empezar leyendo esta publicación para conocer algunos conceptos básicos que deberías saber:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Tokenización

> [!TIP]
> El objetivo de esta fase es **dividir la entrada en tokens y asignarles IDs de token**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Muestreo de datos

> [!TIP]
> El objetivo de esta fase es preparar secuencias de entrenamiento con una longitud de contexto elegida, junto con sus objetivos de predicción desplazados.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Embeddings de tokens

> [!TIP]
> El objetivo de esta tercera fase es muy sencillo: **Asignar a cada uno de los tokens anteriores del vocabulario un vector de las dimensiones deseadas para entrenar el modelo.** Cada palabra del vocabulario será un punto en un espacio de X dimensiones.\
> Ten en cuenta que, inicialmente, la posición de cada palabra en el espacio simplemente se inicializa de forma «aleatoria», y estas posiciones son parámetros entrenables (se mejorarán durante el entrenamiento).
>
> Además, durante la generación de embeddings de tokens, **se crea otra capa de embeddings** que representa (en este caso) la **posición absoluta de la palabra en la oración de entrenamiento**. De este modo, una palabra en distintas posiciones de la oración tiene una representación diferente.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Mecanismos de atención

> [!TIP]
> El objetivo de esta cuarta fase es muy sencillo: **Aplicar algunos mecanismos de atención**. Estos consistirán en muchas **capas repetidas** que van a **capturar la relación de una palabra del vocabulario con sus vecinas en la oración actual que se utiliza para entrenar el LLM**.\
> Para ello se utilizan muchas capas, así que muchos parámetros entrenables van a capturar esta información.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Arquitectura del LLM

> [!TIP]
> El objetivo de esta quinta fase es muy sencillo: **Desarrollar la arquitectura del LLM completo**. Combinar todo, aplicar todas las capas y crear todas las funciones para generar texto o transformar texto en IDs y viceversa.
>
> Esta arquitectura se utilizará tanto para entrenar como para predecir texto después de su entrenamiento.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Preentrenamiento y carga de modelos

> [!TIP]
> El objetivo de esta sexta fase es muy sencillo: **Entrenar el modelo desde cero**. Para ello, se utilizará la arquitectura del LLM anterior con algunos bucles que recorrerán los conjuntos de datos y usarán las funciones de pérdida y el optimizador definidos para entrenar todos los parámetros del modelo.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Mejoras de LoRA en el ajuste fino

> [!TIP]
> LoRA reduce sustancialmente la cantidad de parámetros entrenables y el estado del optimizador necesarios para ajustar finamente un modelo preentrenado.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Ajuste fino para clasificación

> [!TIP]
> El objetivo de esta sección es mostrar cómo ajustar finamente un modelo ya preentrenado para que, en lugar de generar texto nuevo, el LLM seleccione y proporcione las **probabilidades de que el texto dado se clasifique en cada una de las categorías indicadas** (por ejemplo, si un texto es spam o no).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Ajuste fino para seguir instrucciones

> [!TIP]
> El objetivo de esta sección es mostrar cómo **ajustar finamente un modelo ya preentrenado para que siga instrucciones**, en lugar de limitarse a generar texto; por ejemplo, responder a tareas como un bot de chat.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Crear un modelo de lenguaje grande (desde cero) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
