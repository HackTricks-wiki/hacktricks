# <span class="translation-source-anchor" id="rsa-attacks"></span>RSA 攻击

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="fast-triage"></span>快速分诊

Collect:

- `n`、`e`、`c`（以及任何其他密文）
- 消息之间是否存在关联（明文相同？模数相同？明文具有特定结构？）
- 是否存在泄露信息（部分 `p/q`、`d` 的若干位、`dp/dq`、已知填充）

然后尝试：

- 检查能否分解（Factordb / 对较小的数使用 `sage: factor(n)`）
- 低指数模式（`e=3`、广播攻击）
- 共模数 / 重复素数
- 当某些信息几乎已知时，尝试格方法（Coppersmith/LLL）

## <span class="translation-source-anchor" id="common-rsa-attacks"></span>常见 RSA 攻击

### <span class="translation-source-anchor" id="common-modulus"></span>共模数攻击

如果两个密文 `c1, c2` 在**相同模数** `n` 下使用不同指数 `e1, e2` 加密了**同一条消息**（且 `gcd(e1,e2)=1`），就可以使用扩展欧几里得算法恢复 `m`：

`m = c1^a * c2^b mod n`，其中 `a*e1 + b*e2 = 1`。

示例步骤：

1. 计算 `(a, b) = xgcd(e1, e2)`，使得 `a*e1 + b*e2 = 1`
2. 如果 `a < 0`，则将 `c1^a` 解释为 `inv(c1)^{-a} mod n`（`b` 也同理）
3. 相乘并对 `n` 取模

### <span class="translation-source-anchor" id="shared-primes-across-moduli"></span>不同模数之间的素数共享

如果你有来自同一挑战的多个 RSA 模数，请检查它们是否共享某个素数：

- `gcd(n1, n2) != 1` 意味着密钥生成发生了灾难性故障。

CTF 中经常会遇到这种情况，例如“我们快速生成了很多密钥”或“随机性很差”。

### <span class="translation-source-anchor" id="sparse--short-sleeve-moduli"></span>稀疏 / 短袖模数

某些有缺陷的大整数生成器会直接将结构泄露到公钥模数中：每个 limb 只包含一小段随机位，其余位都是 `0`。实际中，这会表现为 `n` 中**间隔规律的零块**，通常按 32 位或 128 位 limb 对齐。<sup>[[1]](#references)</sup>

快速检查：

- 以十六进制转储 `n`，查找以固定步长重复出现的零窗口。
- 将 `n` 重新切分为 limb（`2^32`、`2^64`、`2^128`），检查每个 limb 是否异常小。
- 如果怀疑主机密钥生成较弱，可使用 **badkeys** 等工具审计公开的 SSH/TLS 密钥。<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

这比统计偏差严重得多：如果两个私有因子 `p` 和 `q` 都过短，模数可能会变得**容易分解**。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="polynomial-factorization-of-structured-rsa-keys"></span>结构化 RSA 密钥的多项式因式分解

对于疑似的 limb 宽度 `w`，以 `B = 2^w` 为底表示模数：

- `n = Σ_i n_i B^i`
- `f_n(x) = Σ_i n_i x^i`

由于求值运算满足乘法性质，`f_a(B) * f_c(B) = (f_a * f_c)(B)`。如果因子的 limb 系数也很稀疏，那么：

- `n = p*q`
- `f_n(x) = f_p(x) * f_q(x)`

攻击概要：

1. 猜测 limb 宽度 `w`。
2. 使用底数 `2^w`，将公钥模数 `n` 转换为 `f_n(x)`。
3. 在整数范围内分解 `f_n(x)`。
4. 将候选因子代回 `B = 2^w` 求值。
5. 验证哪些候选因子的乘积等于 `n`。

这**不会攻破正常的 RSA**。只有当素数因子本身的 limb 系数非常小且高度结构化时，这种方法才有效。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="shifted-limb-leakage"></span>移位 limb 泄漏

稀疏字节不一定总是与每个 limb 的低位对齐。如果直接按底数 `2^w` 转换得到的系数很大，可以寻找移位量 `i,j`，使 `2^i p` 和 `2^j q` 在该 limb 基底下变得稀疏。仍然可以根据公钥模数推导出乘积多项式，将其分解，再重新组合成原始整数因子。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-smell-byte-to-limb-rng-bug"></span>实现隐患：字节到 limb 的 RNG 错误

一种危险的模式是：计算**32 位 limb**的数量，只分配相同数量的**字节**，然后将它们复制到 limb 数组中：

```csharp
int numLimbs = bits / 32;
byte[] array = new byte[numLimbs];
rngProvider.GetNonZeroBytes(array);
Array.Copy(array, 0, bignumLimbs, 0, numLimbs);
bignumLimbs[numLimbs - 1] |= 0x80000000;
```

这样，每个 32 位 limb 只有 **8 位熵**，而最后一个 limb 还会被强制置位最高位。通常仅凭公钥就能识别并分解由此生成的 RSA 素数。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="related-dsa-failure-mode"></span>相关的 DSA 故障模式

如果同一个有缺陷的大整数例程也被用于生成 DSA 私有指数，那么公钥 `y = g^x` 可能会暴露一个针对 `x` 的**大幅缩小且具有结构的**搜索空间。一旦已知 limb 模式，离散对数攻击（例如 **大步小步算法**）就可能对公开参数奏效。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="håstad-broadcast--low-exponent"></span>Håstad 广播攻击 / 小指数攻击

如果将同一明文发送给多个接收者，使用较小的 `e`（通常是 `e=3`），且没有适当的填充，就可以通过 CRT 和整数开方恢复 `m`。

技术条件：

如果你有相同消息在两两互素模数 `n_i` 下的 `e` 个密文：

- 使用 CRT，在乘积 `N = Π n_i` 下恢复 `M = m^e`
- 如果 `m^e < N`，那么 `M` 就是真正的整数幂，并且 `m = integer_root(M, e)`

### <span class="translation-source-anchor" id="wiener-attack-small-private-exponent"></span>Wiener 攻击：私钥指数过小

如果 `d` 太小，可以通过连分数从 `e/n` 中将其恢复。

### <span class="translation-source-anchor" id="textbook-rsa-pitfalls"></span>教科书式 RSA 的陷阱

如果你看到：

- 没有 OAEP/PSS，使用原始模幂运算
- 确定性加密

那么代数攻击和滥用预言机的可能性就会大得多。

### <span class="translation-source-anchor" id="tools"></span>工具

- RsaCtfTool：https://github.com/Ganapati/RsaCtfTool
- SageMath（CRT、求根、连分数）：https://www.sagemath.org/

## <span class="translation-source-anchor" id="related-message-patterns"></span>相关消息模式

如果看到两个使用相同模数的密文，且对应的消息存在代数关系（例如 `m2 = a*m1 + b`），可以考虑 Franklin–Reiter 等“相关消息”攻击。这类攻击通常要求：

- 相同模数 `n`
- 相同指数 `e`
- 明文之间的关系已知

实践中，通常可以使用 Sage 设置模 `n` 的多项式并计算最大公因式来求解。

## <span class="translation-source-anchor" id="lattices--coppersmith"></span>格 / Coppersmith 攻击

当你掌握部分信息、结构化明文，或存在使未知部分很小的密切关系时，就可以考虑使用这种方法。

只要有部分信息，格方法（LLL/Coppersmith）就可能派上用场：

- 部分已知的明文（结构化消息，末尾未知）
- 部分已知的 `p`/`q`（高位已泄露）
- 相关数值之间的未知差值很小

### <span class="translation-source-anchor" id="what-to-recognize"></span>识别要点

题目中常见的提示：

- “我们泄露了 p 的高位/低位”
- “flag 的嵌入方式如下：`m = bytes_to_long(b\"HTB{\" + unknown + b\"}\")`”
- “我们使用了 RSA，但填充是较短的随机数据”

### <span class="translation-source-anchor" id="tooling"></span>工具

实践中，你会使用 Sage 执行 LLL，并针对具体实例套用已知模板。

推荐从以下资源入手：

- Sage CTF 密码学模板：https://github.com/defund/coppersmith
- 综述类参考资料：https://martinralbrecht.wordpress.com/2013/05/06/coppersmiths-method/

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Trail of Bits - 使用多项式分解“短袖”RSA 密钥](https://blog.trailofbits.com/2026/06/12/factoring-short-sleeve-rsa-keys-with-polynomials/)
- [2] [badkeys](https://badkeys.info/)
- [3] [badkeys 独立工具](https://github.com/badkeys/badkeys)

{{#include ../../../banners/hacktricks-training.md}}

