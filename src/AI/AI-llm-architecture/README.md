# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>LLMのトレーニング - データ準備

{{#include ../../banners/hacktricks-training.md}}

**これらは、非常におすすめの書籍** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **からの私のメモに、追加情報を加えたものです。**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

知っておくべき基本概念を学ぶため、まずはこの投稿を読むことをおすすめします:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. トークン化

> [!TIP]
> このフェーズの目標は、**入力をトークンに分割し、それらをトークンIDに対応付けること**です。


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. データのサンプリング

> [!TIP]
> このフェーズの目標は、選択したコンテキスト長のトレーニングシーケンスと、それに対応するシフトされた予測ターゲットを用意することです。


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. トークン埋め込み

> [!TIP]
> この第3フェーズの目標は非常にシンプルです。**語彙内の各トークンに、モデルをトレーニングするための、指定された次元数のベクトルを割り当てます。** 語彙内の各単語は、X次元空間内の一点になります。\
> 最初は、空間内の各単語の位置は単に「ランダムに」初期化されており、これらの位置は学習可能なパラメーターです（トレーニング中に改善されます）。
>
> さらに、トークン埋め込みでは、（この場合）**トレーニング文における単語の絶対位置**を表す**別の埋め込みレイヤーが作成されます**。これにより、文中の異なる位置にある単語は、それぞれ異なる表現になります。


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. アテンション機構

> [!TIP]
> この第4フェーズの目標は非常にシンプルです。**いくつかのアテンション機構を適用します**。これらは、**LLMのトレーニングに使われている現在の文において、語彙内の単語とその近傍の単語との関係を捉える**、多数の**反復レイヤー**になります。\
> このために多くのレイヤーが使われ、その情報を捉えるために多数の学習可能なパラメーターが使われます。


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. LLMアーキテクチャ

> [!TIP]
> この第5フェーズの目標は非常にシンプルです。**LLM全体のアーキテクチャを構築します**。すべてを組み合わせ、すべてのレイヤーを適用し、テキストを生成したり、テキストをIDに変換したり、その逆を行ったりするためのすべての関数を作成します。
>
> このアーキテクチャは、トレーニングと、トレーニング後のテキスト予測の両方に使われます。


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. 事前トレーニングとモデルの読み込み

> [!TIP]
> この第6フェーズの目標は非常にシンプルです。**モデルをゼロからトレーニングします**。そのために、前述のLLMアーキテクチャを使い、定義した損失関数とオプティマイザーを用いてデータセットを繰り返し処理し、モデルのすべてのパラメーターをトレーニングします。


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. ファインチューニングにおけるLoRAの改善

> [!TIP]
> LoRAは、事前トレーニング済みモデルをファインチューニングするために必要な学習可能なパラメーターとオプティマイザーの状態の数を大幅に削減します。


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. 分類のためのファインチューニング

> [!TIP]
> このセクションの目標は、すでに事前トレーニング済みのモデルをファインチューニングして、新しいテキストを生成するのではなく、LLMが**与えられたテキストが各カテゴリに分類される確率**（テキストがスパムかどうかなど）を示す方法を説明することです。


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. 指示に従うためのファインチューニング

> [!TIP]
> このセクションの目標は、単にテキストを生成するのではなく、たとえばチャットボットとしてタスクに応答するなど、**指示に従うように、すでに事前トレーニング済みのモデルをファインチューニングする**方法を説明することです。


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [大規模言語モデルを構築する（ゼロから） - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
