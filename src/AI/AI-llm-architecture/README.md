# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>LLM 训练 - 数据准备

{{#include ../../banners/hacktricks-training.md}}

**以下是我阅读这本极力推荐的书籍后所做的笔记** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **，并补充了一些额外信息。**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

你应该先阅读这篇文章，了解一些你需要掌握的基本概念：


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. 分词

> [!TIP]
> 这一阶段的目标是**将输入拆分为 token，并将它们映射到 token ID**。


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. 数据采样

> [!TIP]
> 这一阶段的目标是准备指定上下文长度的训练序列，以及与之对应的、经过移位的预测目标。


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Token 嵌入

> [!TIP]
> 第三阶段的目标非常简单：**为词汇表中的每个 token 分配一个具有所需维度的向量，以便训练模型。** 词汇表中的每个词都会成为 X 维空间中的一个点。\
> 请注意，最初每个词在空间中的位置只是以“随机”方式初始化的，而这些位置是可训练参数（会在训练过程中得到改进）。
>
> 此外，在 token 嵌入过程中，**还会创建另一个嵌入层**，用于表示（在本例中）**词语在训练句子中的绝对位置**。这样，同一个词在句子中的不同位置就会有不同的表示。


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. 注意力机制

> [!TIP]
> 第四阶段的目标非常简单：**应用一些注意力机制**。这些机制会由大量**重复层**组成，用于**捕捉词汇表中的一个词与当前用于训练 LLM 的句子中其邻近词之间的关系**。\
> 这里会使用许多层，因此大量可训练参数都会用于捕捉这些信息。


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. LLM 架构

> [!TIP]
> 第五阶段的目标非常简单：**构建完整的 LLM 架构**。将所有内容组合起来，应用所有层，并创建生成文本、将文本转换为 ID 以及反向转换所需的所有函数。
>
> 这一架构既用于训练，也用于模型训练完成后的文本预测。


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. 预训练与加载模型

> [!TIP]
> 第六阶段的目标非常简单：**从头开始训练模型**。为此，将使用前面构建的 LLM 架构，通过一些循环遍历数据集，并使用已定义的损失函数和优化器来训练模型的所有参数。


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. 微调中的 LoRA 改进

> [!TIP]
> LoRA 大幅减少了微调预训练模型所需的可训练参数数量和优化器状态。


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. 用于分类的微调

> [!TIP]
> 本节旨在介绍如何微调一个已经预训练的模型，使 LLM 不再生成新文本，而是给出**给定文本被归类到各个指定类别的概率**（例如，判断一段文本是否为垃圾邮件）。


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. 遵循指令的微调

> [!TIP]
> 本节旨在介绍如何**微调一个已经预训练的模型，使其能够遵循指令**，而不仅仅是生成文本，例如像聊天机器人一样响应任务。


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [从头开始构建大型语言模型 - Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
