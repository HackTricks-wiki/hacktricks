# <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>机制可解释性引导的对抗攻击

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="superposition-as-an-attack-surface"></span>将叠加作为攻击面

参数化不足的激活空间可以通过将特征分配给非正交向量，在维度数有限的情况下编码更多语义特征。因此，一个被激活的特征也会投影到其他特征方向上。训练可以补偿分布内出现的特征组合，但若将一些本身有效的特征以异常方式组合，它们可能会沿着目标特征的方向产生叠加效应，而该目标特征并未出现在输入中。<sup>[[1]](#references)[[2]](#references)</sup>

对于特征向量 `v_i ∈ R^D`、激活值 `a_i` 和目标 `t`，以下幅值可用于寻找候选组合：<sup>[[1]](#references)</sup>

```text
I_t = Σ_i≠t |a_i (v_i · v_t) / ||v_t|| |
candidate condition: I_t > max(a)
```

这只是一种筛选启发式方法。利用漏洞必须保留符号和幅值，并评估真实解码器，例如，在权重绑定的线性解码器中使用 `h_hat[t] = ReLU(b_t + Σ_i a_i(v_i · v_t))`。负项可能抵消攻击，而解码器偏置、特征向量范数、激活阈值和 ReLU 门控，都可能导致较大的绝对余弦分数无法产生目标激活。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="white-box-attack-workflow"></span>白盒攻击工作流

实际评估可以使用模型瓶颈、稀疏自编码器（SAE）或其他可解释的特征字典。目标不仅是改变最终类别，还要让重构引入一个经过压缩之前未激活的特定内部特征。建议的工作流如下：<sup>[[1]](#references)</sup>

1. **恢复特征方向：** 提取相关的编码器/解码器向量，剔除失效特征，并利用最大激活样本或特征电路分析，将激活方向映射到相应概念。
2. **干扰排序：** 复制一份向量并进行归一化，计算余弦相似度矩阵，清除对角线，并检查目标的最强非对角邻居。使用实际激活幅值和带符号的原始点积重新计算候选项。
3. **确保共同激活：** 保留一小组正向贡献特征，确保它们能在同一层或残差流中被激活。优先选择训练数据中罕见或不存在的组合；普通的相关组合更有可能已在训练过程中得到补偿。
4. **合成输入：** 组合所选贡献特征对应的数据集样本或激活最大化模式。对于有界线性像素检测器，将正权重对应的像素设为高值，将负权重对应的像素设为低值，然后叠加生成的模式。手动保留分布内结构和抑制性的**负空间**，可以抑制无关特征。
5. **验证机制：** 在一次前向传播中，记录压缩前的激活、压缩后的坐标、重构后的激活以及下游输出。成功的测试应显示，目标在重构前未激活、重构后被激活；消融贡献特征后，预测的变化会消失。

以下最简分诊方法用于为权重绑定解码器中的贡献特征排序，其中**行**是特征向量（若特征按列排列，请先转置）。带符号分数使用原始权重，余弦排序则只使用归一化权重。<sup>[[1]](#references)</sup>

```python
import numpy as np

norm = np.linalg.norm(W_dec, axis=1, keepdims=True)
unit = W_dec / np.clip(norm, 1e-12, None)
cosine = unit @ unit.T
np.fill_diagonal(cosine, 0.0)

target = 42
signed = activations * (W_dec @ W_dec[target])
signed[target] = -np.inf
order = np.argsort(signed)[::-1]
print([(int(i), float(signed[i]), float(cosine[i, target]))
       for i in order[:20] if signed[i] > 0])
```

不要仅凭余弦相似度推断系统是否可被利用。应使用包含偏置项和非线性函数的完整解码器进行测试，确认这些贡献特征确实能够同时出现，并与匹配的分布内组合进行比较。方向相似可能代表合理的语义关系，而非可利用的特征打包干扰。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="demonstrated-toy-model-attack"></span>已演示的玩具模型攻击

概念验证使用了一个刻意设计得易于解释的 MNIST 分类器，包含两个分支。一个分支直接对稀疏的 128 维 ReLU 特征向量进行分类，另一个分支则将其压缩到二维叠加空间；同一个分类器会处理原始特征和重建后的特征。<sup>[[1]](#references)</sup>

```text
h       = ReLU(MLP(x))
z       = W_enc h
h_hat   = ReLU(W_enc^T z + b)
y_plain = C(h)
y_super = C(h_hat)
```

两个与类似 3/0 形状相关的特征方向，在几何上包围了类别 5 的方向。将它们最大激活的图像相加，会使这些贡献特征在压缩前变得最强；但重建过程激活了多个类别 5 特征，因此叠加分支预测为 5。使用仅含最小值/最大值像素值的手绘输入也重现了这一效果，表明在这个玩具场景中，无需精确的、经梯度优化的像素扰动。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="larger-model-geometric-triage"></span>较大模型的几何筛选

论文还考察了 Gemma Scope `layer 20 / width 65k / average L0 20` SAE。它将单位归一化后的解码器矩阵与其转置相乘，清除对角线元素，对每个特征的邻居排序，然后按排名取平均值。最强邻居的平均余弦相似度为 `0.49`，而第 27 个邻居的平均相似度为 `0.25`；从几何上看，这四个方向可以匹配一个单位目标投影。这些数据只能用于筛选候选对象——它们并不能证明四个合适的特征可以同时被激活，也不能证明目标会超过其解码器阈值。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="scope-and-limitations"></span>适用范围与局限

这是一种处于研究阶段的 **白盒** 技术，并非针对已部署 CNN 或前沿 LLM 的已验证攻击。它需要存在特征叠加和有用的非正交方向，能够以可解释的方式访问内部特征、控制贡献特征的激活，并在一次前向传播中于同一层收集这些特征。<sup>[[1]](#references)</sup>

图像 MLP 的特征组合尤为直接。Transformer 则更难处理，因为注意力机制必须将选定特征的激活汇集到同一残差流中；论文并未说明如何针对分布外组合强制实现这一点。因此，关于操纵行为方向或拒绝方向、物理视觉系统或前沿模型的说法仍属假设。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Wilkinson 和 Anley——《通过叠加中的特征干扰实现可解释对抗攻击的初步研究》（PDF）](https://www.nccgroup.com/media/kahclmxj/interpretable-adversarial-attacks-in-superpos_.pdf)
- [2] [NCC Group——《叠加中的可解释对抗攻击》](https://www.nccgroup.com/research/interpretable-adversarial-attacks-in-superposition/)

{{#include ../banners/hacktricks-training.md}}
