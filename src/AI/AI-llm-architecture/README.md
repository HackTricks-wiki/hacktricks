# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>LLM 학습 - 데이터 준비

{{#include ../../banners/hacktricks-training.md}}

**다음은 강력히 추천하는 책** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch)**을 읽고 정리한 제 노트에 몇 가지 추가 정보를 더한 것입니다.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

먼저 알아야 할 기본 개념을 다룬 다음 글부터 읽으세요.


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. 토큰화

> [!TIP]
> 이 단계의 목표는 **입력을 토큰으로 나누고 각 토큰을 토큰 ID에 매핑하는 것**입니다.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. 데이터 샘플링

> [!TIP]
> 이 단계의 목표는 선택한 컨텍스트 길이에 맞는 학습 시퀀스와, 그에 대응해 위치를 한 칸 이동한 예측 대상 시퀀스를 준비하는 것입니다.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. 토큰 임베딩

> [!TIP]
> 이 세 번째 단계의 목표는 매우 간단합니다. **어휘에 있는 각 토큰에 모델 학습을 위해 원하는 차원의 벡터를 할당하는 것**입니다. 어휘에 있는 각 단어는 X차원 공간의 한 점이 됩니다.\
> 처음에는 공간에서 각 단어의 위치가 단지 ‘무작위로’ 초기화되며, 이 위치들은 학습 가능한 매개변수라는 점에 유의하세요. 이 위치들은 학습 과정에서 개선됩니다.
>
> 또한 토큰 임베딩 과정에서는 학습 문장 내 **단어의 절대 위치**를 나타내는 **또 다른 임베딩 계층이 생성됩니다**. 따라서 같은 단어라도 문장 내 위치가 다르면 서로 다른 표현을 갖게 됩니다.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. 어텐션 메커니즘

> [!TIP]
> 이 네 번째 단계의 목표는 매우 간단합니다. **어텐션 메커니즘을 적용하는 것**입니다. **반복되는 계층**을 많이 사용하여 **LLM 학습에 사용 중인 현재 문장에서 한 단어와 주변 단어 사이의 관계를 포착**합니다.\
> 이를 위해 많은 계층이 사용되므로, 많은 학습 가능한 매개변수가 이 정보를 포착하게 됩니다.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. LLM 아키텍처

> [!TIP]
> 이 다섯 번째 단계의 목표는 매우 간단합니다. **전체 LLM의 아키텍처를 개발하는 것**입니다. 지금까지의 모든 요소를 결합하고 모든 계층을 적용하며, 텍스트를 생성하거나 텍스트를 ID로 변환하고 다시 되돌리는 모든 함수를 만듭니다.
>
> 이 아키텍처는 학습할 때와 학습 후 텍스트를 예측할 때 모두 사용됩니다.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. 사전 학습 및 모델 로드

> [!TIP]
> 이 여섯 번째 단계의 목표는 매우 간단합니다. **모델을 처음부터 학습시키는 것**입니다. 이를 위해 앞서 만든 LLM 아키텍처를 사용하고, 정의된 손실 함수와 최적화기를 활용해 데이터셋을 반복적으로 순회하면서 모델의 모든 매개변수를 학습시킵니다.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. 미세 조정에서의 LoRA 개선 효과

> [!TIP]
> LoRA는 사전 학습된 모델을 미세 조정하는 데 필요한 학습 가능한 매개변수의 수와 최적화기 상태를 크게 줄여 줍니다.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. 분류를 위한 미세 조정

> [!TIP]
> 이 절의 목표는 이미 사전 학습된 모델을 미세 조정하여, LLM이 새 텍스트를 생성하는 대신 **주어진 텍스트가 각각의 지정된 범주로 분류될 확률을 제시하도록** 하는 방법을 보여 주는 것입니다. 예를 들어 텍스트가 스팸인지 아닌지를 분류할 수 있습니다.


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. 지시를 따르도록 미세 조정

> [!TIP]
> 이 절의 목표는 이미 사전 학습된 모델이 단순히 텍스트를 생성하는 대신 **지시를 따르도록 미세 조정하는 방법**을 보여 주는 것입니다. 예를 들어 챗봇처럼 주어진 작업에 응답하도록 할 수 있습니다.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [대규모 언어 모델 만들기 (처음부터) - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
