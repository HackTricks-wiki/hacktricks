# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>区块链与加密货币

{{#include ../../banners/hacktricks-training.md}}

本章介绍区块链概念和链上安全。对于暴露在外的 Bitcoin 节点，请从[Bitcoin P2P 服务枚举](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md)开始；对于浏览器前端、钱包连接或链下后端， 请使用[DApp 渗透测试](../../pentesting-web/dapps-DecentralizedApplications.md)。有关加密货币隐私操作及其局限，请参阅[加密货币隐私章节](../../privacy/cryptocurrency-privacy.md)。

## <span class="translation-source-anchor" id="basic-concepts"></span>基本概念

- **智能合约**是指在满足特定条件时于区块链上执行的程序，可在没有中介的情况下自动履行协议。
- **去中心化应用（dApp）** 基于智能合约构建，具有用户友好的前端以及透明、可审计的后端。
- **代币与币**的区别在于：币用作数字货币，而代币则在特定情境中代表价值或所有权。
  - **实用型代币**可用于获得服务，而**证券型代币**代表资产所有权。
- **DeFi**是去中心化金融的简称，提供不受中心化机构控制的金融服务。
- **DEX**和**DAO**分别指去中心化交易平台和去中心化自治组织。

有关加密货币市场中的现货订单、期货、杠杆和期权术语，请参阅[投资术语](investment-terms.md)。有关永续协议中的资金费率滥用，请参阅[永续资金费率利用](perpetual-funding-rate-exploitation.md)。

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>共识机制

共识机制确保区块链上的交易验证安全且一致：

- **工作量证明（PoW）** 依靠计算能力来验证交易。
- **权益证明（PoS）** 要求验证者持有一定数量的代币，与 PoW 相比可降低能耗。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>比特币基础知识

### <span class="translation-source-anchor" id="transactions"></span>交易

比特币交易涉及在地址之间转移资金。交易通过数字签名进行验证，以确保只有私钥所有者才能发起转账。<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>关键组成部分：

- **多重签名交易**需要多个签名才能授权交易。<sup>[[3]](#references)</sup>
- 交易由**输入**（资金来源）、**输出**（目的地）、**费用**（支付给矿工）和**脚本**（交易规则）组成。

### <span class="translation-source-anchor" id="lightning-network"></span>闪电网络

旨在通过在一个通道中处理多笔交易，并仅将最终状态广播到区块链，提升比特币的可扩展性。

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>比特币的隐私问题

隐私攻击（例如**共同输入所有权**和**UTXO 找零地址检测**）会利用交易模式。**混币服务**和**CoinJoin**等策略通过隐藏用户之间的交易关联来提升匿名性。

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>匿名获取比特币

方法包括现金交易、挖矿和使用混币服务。**CoinJoin**会混合多笔交易，增加追踪难度；而**PayJoin**则将 CoinJoin 伪装成普通交易，以进一步增强隐私保护。

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>比特币隐私攻击概要

在比特币世界中，交易隐私和用户匿名性常常令人担忧。下面简要介绍攻击者可能用来侵害比特币隐私的几种常见方法。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**共同输入所有权假设**

由于操作复杂，将不同用户的输入合并到一笔交易中的情况通常很少。因此，**通常会假设同一笔交易中的两个输入地址属于同一所有者**。

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**UTXO 找零地址检测**

UTXO，即**未花费交易输出**，必须在一笔交易中全部花费。如果只将其中一部分发送到另一个地址，剩余部分就会转入一个新的找零地址。观察者可能会推断这个新地址属于发送方，从而损害其隐私。

### <span class="translation-source-anchor" id="example"></span>示例

为缓解这一问题，可以使用混币服务或多个地址来隐藏所有权关系。

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**社交网络和论坛上的信息暴露**

用户有时会在网上分享自己的比特币地址，这会让人**轻易将地址与其所有者关联起来**。

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**交易图分析**

可以将交易可视化为图，根据资金流向揭示用户之间可能存在的关联。

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**非必要输入启发式（最优找零启发式）**

这种启发式方法会分析包含多个输入和输出的交易，以推测哪个输出是返还给发送方的找零。

### <span class="translation-source-anchor" id="example-1"></span>示例

```bash
2 btc --> 4 btc
3 btc     1 btc
```

如果增加更多输入，导致找零输出大于任何单个输入，就可能迷惑这种启发式方法。

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**强制地址重用**

攻击者可能向之前使用过的地址发送少量比特币，希望收款方在未来的交易中将这些比特币与其他输入合并，从而把多个地址关联起来。

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>正确的钱包行为

钱包应避免使用来自已使用过的空地址的币，以防止这种隐私泄露。

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**其他区块链分析技术**

- **精确支付金额：** 不含找零的交易很可能发生在同一用户拥有的两个地址之间。
- **整数金额：** 交易中的整数金额通常表示这是一笔支付，而非整数金额的输出很可能是找零。
- **钱包指纹识别：** 不同钱包创建交易时各有独特模式，分析人员可以据此识别所用软件，并可能推断出找零地址。
- **金额与时间关联：** 披露交易时间或金额可能会使交易变得可追踪。

## <span class="translation-source-anchor" id="traffic-analysis"></span>**流量分析**

通过监控网络流量，攻击者可能将交易或区块与 IP 地址关联起来，从而损害用户隐私。如果某个实体运营大量比特币节点，这种风险尤其突出，因为这会增强其监控交易的能力。

## <span class="translation-source-anchor" id="more"></span>更多

如需了解隐私攻击与防御措施的完整列表，请访问 [比特币维基上的比特币隐私](https://en.bitcoin.it/wiki/Privacy)。

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>匿名比特币交易

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>匿名获取比特币的方式

- **现金交易**：通过现金获取比特币。
- **现金替代方式**：购买礼品卡，然后在网上将其兑换为比特币。
- **挖矿**：通过挖矿赚取比特币是最注重隐私的方式，尤其是独自挖矿，因为矿池可能会知道矿工的 IP 地址。[矿池信息](https://en.bitcoin.it/wiki/Pooled_mining)
- **盗窃**：理论上，盗取比特币也可能是一种匿名获取比特币的方式，但这是违法行为，不建议这样做。

## <span class="translation-source-anchor" id="mixing-services"></span>混币服务

使用混币服务，用户可以**发送比特币**，并收到**不同的比特币作为回报**，这会增加追踪原始所有者的难度。不过，这需要信任该服务不会保留日志，并且确实会返还比特币。其他混币方式还包括比特币赌场。

## CoinJoin

**CoinJoin**会将多个用户的多笔交易合并为一笔，使尝试匹配输入与输出的过程更加困难。尽管这种方式很有效，但输入和输出规模独特的交易仍有可能被追踪。

可能使用了 CoinJoin 的交易示例包括 `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` 和 `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`。

如需了解更多信息，请访问 [CoinJoin](https://coinjoin.io/en)。如需了解一种通过智能合约将存款与之后的取款分离的以太坊混币器，请参阅 [Tornado Cash](https://tornado.cash)。

## PayJoin

**PayJoin**（或 P2EP）是 CoinJoin 的一种变体，它将双方（例如，客户与商家）之间的交易伪装成普通交易，不具有 CoinJoin 特有的等额输出。这使其极难被检测到，并可能使交易监控实体使用的共同输入所有权启发式失效。

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

上述交易可能是 PayJoin，在提升隐私的同时，仍与标准比特币交易无法区分。

**PayJoin 的应用可能会严重扰乱传统的监控方法**，因此它是追求交易隐私的一项很有前景的发展。

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>加密货币隐私最佳实践

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**钱包同步技术**

为维护隐私和安全，将钱包与区块链同步至关重要。以下两种方法尤为突出：

- **全节点**：通过下载整个区块链，全节点能够提供最高级别的隐私保护。所有已发生的交易都会存储在本地，因此攻击者无法识别用户感兴趣的交易或地址。
- **客户端区块过滤**：此方法会为区块链中的每个区块创建过滤器，让钱包能够识别相关交易，同时不向网络观察者暴露具体的查询兴趣。轻量级钱包会下载这些过滤器，只有在发现与用户地址匹配的内容时才获取完整区块。

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**使用 Tor 实现匿名**

鉴于比特币运行在点对点网络上，建议使用 Tor 隐藏 IP 地址，从而在与网络交互时增强隐私保护。

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**避免重复使用地址**

为保护隐私，每笔交易都使用新地址至关重要。重复使用地址可能会将多笔交易关联到同一实体，从而损害隐私。现代钱包的设计会避免地址重复使用。

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**交易隐私策略**

- **多笔交易**：将一笔付款拆分成多笔交易，可以模糊交易金额，阻止隐私攻击。
- **避免找零**：选择无需找零输出的交易，通过干扰找零检测方法来增强隐私。
- **多个找零输出**：如果无法避免找零，生成多个找零输出仍能提升隐私。

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**门罗币：匿名性的灯塔**

门罗币的设计将交易隐私置于优先地位。

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**以太坊：Gas 与交易**

## <span class="translation-source-anchor" id="understanding-gas"></span>**了解 Gas**

Gas 用于衡量在以太坊上执行操作所需的计算工作量，并以 **gwei** 计价。例如，一笔费用为 2,310,000 gwei（或 0.00231 ETH）的交易包含 Gas 限额和基础费用，另有优先费用用于激励验证者将其纳入区块。用户可以设置最高费用，以确保不会多付，超出的部分会退还。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**执行交易**

以太坊交易涉及发送方和接收方，两者可以是用户地址，也可以是智能合约地址。交易需要支付费用，并且必须包含在一个区块中。交易的必要信息包括接收方、发送方签名、数值、可选数据、Gas 上限和费用。值得注意的是，发送方地址可根据签名推导得出，因此无需将其包含在交易数据中。<sup>[[4]](#references)</sup>

这些实践和机制是基础，任何希望参与加密货币活动并优先考虑隐私与安全的人都应了解它们。

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>以价值为核心的 Web3 红队测试

- 盘点承载价值的组件（签名者、预言机、跨链桥、自动化机制），以了解谁能够转移资金，以及如何转移。
- 将每个组件映射到相关的 MITRE AADAPT 战术，以揭示权限提升路径。
- 演练闪电贷／预言机／凭证／跨链攻击链，以验证影响并记录可被利用的前置条件。

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Web3 签名工作流遭到攻陷

- 对钱包界面的供应链篡改可能会在签名前一刻修改 EIP-712 载荷，窃取有效签名，用于基于 delegatecall 的代理接管（例如，覆盖 Safe 的 masterCopy 槽位 0）。

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>账户抽象（ERC-4337）

- 智能账户常见的失效模式包括绕过 `EntryPoint` 访问控制、Gas 字段未签名、验证过程带有状态、ERC-1271 重放，以及验证后回滚导致的费用耗尽。

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>智能合约安全

- 通过变异测试发现测试套件中的盲点：

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>ZK 证明／zkVM 客体完整性

当证明者使用 **zkVM** 或特定于应用的证明电路来证明某项声明时，验证者只能得知 **客体程序按其编写方式执行了**。如果客体程序存在**不安全的反序列化**、**未定义行为**或**缺失的语义约束**，恶意证明者可能生成一个能够通过验证的证明，但**公开指标或声称的不变量却是错误的**。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>证明客体中的不安全反序列化

- 即使私有见证数据／电路字节由证明隐藏，也应将其视为**不可信的攻击者输入**。
- 除非这些字节已通过其他方式验证，否则应避免使用 `rkyv::access_unchecked` 等未经检查的辅助函数对其进行反序列化。
- 从不可信序列化数据加载的枚举判别值、相对指针、长度和索引，在影响控制流或内存访问之前都必须经过验证。

实用审计模式：

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

如果 `op.kind` 之类的字段是枚举，且攻击者可以注入**超出范围的判别值**，那么所有下游针对该值的 `match` 都应引起警惕。

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>跳转表 / 未定义行为计数器绕过

如果 Rust 将大型 `match` 降低为**跳转表**，无效的枚举判别值可能导致**未定义的控制流**。一种危险模式是：<sup>[[7]](#references)[[9]](#references)</sup>

1. 一个 `match` 用于更新**安全关键计数器/约束**。
2. 另一个 `match` 执行**真正的指令语义**。
3. 越界的判别值会越过第一个跳转表进行索引，并落入与第二个跳转表关联的代码中。

结果：操作仍会执行，但计费路径被跳过。在 zkVM 中，这可能伪造证明，使其报告不可能的指标，例如更少的门、更少的高开销操作，或其他被篡改的有界资源。

审查清单：

- 查找从 witness/私有输入反序列化、且由攻击者控制的枚举。
- 检查针对同一 opcode/kind 字段重复使用的 `match` 语句。
- 将 `unsafe` + 未经检查的反序列化 + 大型 opcode 分派视为高风险组合。
- 必要时对生成的二进制文件进行逆向工程；跳转表的布局可能比源代码更重要。

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>可逆/专用解释器中缺失的语义约束

不要只验证内存安全；还要验证证明要强制执行的**语义规则**。

对于可逆/类量子指令集，要确保必须互不相同的操作数确实受到互异性约束。以如下方式实现的 Toffoli/CCX 类操作：<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

如果 guest 不拒绝以下情况，就会变得不安全：

```text
op.q_control1 == op.q_control2 == op.q_target
```

在这种情况下，状态转换会退化为：

```text
q = q ^ (q & q) = 0
```

这会产生一种**确定性重置原语**，破坏可逆性假设，并使成本更低的非预期计算成为可能。在证明资源使用情况的证明系统中，攻击者可能借此通过功能检查，同时绕过验证者认为已强制执行的成本模型。

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>约束不足的 prover 建议值与模运算

从**建议值/见证栈加载的值由 prover 控制**，即便它们被描述为预计算的商、余数、逆元或提示值。证明只能确认见证满足已实现的约束；如果这些约束遗漏了类型、范围或规范形式检查，就无法证明所执行的是预期计算。<sup>[[13]](#references)</sup>

对于约简或欧几里得除法辅助函数，应审计完整的整数关系，而不只是最后的减法或乘法。`q` 和 `r` 的每个 limb 都必须受其声明宽度的约束，重构关系 `x = q * m + r` 必须在预期的整数表示中成立，并且必须强制执行规范上界 `0 <= r < m`。将值传递给较窄的 `u32`/`u64` 指令**之前**，先验证该值；窄位宽操作无法追溯证明原始域元素或多 limb 值具有预期类型。<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Miden 中的 `mod_12289` 故障展示了这种漏洞模式：商被检查为双 limb 的 64 位值，但由建议值提供的余数在没有经过等效验证的情况下传入了 `u32overflowing_sub`。恶意证明者可以协同构造无效的商/余数值，使实现中的减法约束仍然成立，但过程却返回一个不符合数学定义的余数。由于该结果会用于 Falcon 验证，这一可靠性失效可能被升级为伪造授权签名，而不仅仅是产生错误的算术结果。<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>审计隐式栈密码学虚拟机

栈语言会隐藏操作数，因此应先将指令提升到一种 IR 中，其中每个被消耗和产生的栈值都是带有来源信息的表达式。随后，可以采用保守的分析流程来：<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. 构建调用图，并推断过程的栈输入/输出效果。
2. 对受支持的指令进行符号执行，并将控制流提升为 SSA/结构化表达式。
3. 传播诸如 `Unknown`、`ProvenU32`、`Bool`、值来源信息和局部变量初始化状态等抽象事实，直至达到不动点。
4. 标记那些源自 advice、在**所有**入向路径上均未经过清理器，却到达类型化算术操作或非零性接收点的值。
5. 比较声明的签名与推断出的签名，并验证每个出口都保留了调用方拥有的栈值。

将未知签名或不受支持的结构视为**分析缺口**，而非干净的分析结果。动态调用、栈效果不守恒的循环以及栈效果不同的分支，可能使可靠的栈槽跟踪无法实现；更安全的反编译器会拒绝这些情况或将其标记出来，而不是生成看似合理、实则错误的伪代码。<sup>[[10]](#references)[[13]](#references)</sup>

在控制流汇合处，仅当某项属性在每个前驱上都成立时才保留它（例如，`ProvenU32 join Unknown = Unknown`）。还要区分达到不动点收敛与触及迭代上限：只有收敛且可靠的过度近似，才能据此将缺少诊断视为所有被表示的执行都满足该属性的证据。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>利用证明义务揭示隐藏的前置条件

对于小型指令集，将过程转换为可执行的形式化虚拟机模型，并证明结果以及完整的栈变换。定理应涵盖终止性、类型化输入、预期输出前缀，以及对未触及的调用方栈的保留。应像审查证明一样仔细审查定理陈述：内核可以验证一个针对意外弱化命题的证明。<sup>[[12]](#references)[[13]](#references)</sup>

意外出现的假设是很有价值的发现。在 Miden 审查中，64 位右旋转的证明要求 `shift mod 32 != 0`，这揭示了一个边界故障：对于大输入，当移位量是 32 的倍数时会失败；另一项证明发现，256 位 `wrapping_mul` 会丢弃调用方拥有的栈值。将发现的边界情况加入测试，然后修复实现，或有意强化公开的前置条件，而不是默默接受额外假设。<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>零知识系统中的测试要点

- 使用格式错误的见证/私有输入编码，对所有 guest 解析器进行模糊测试。
- 在分派操作码之前断言枚举值范围有效。
- 添加对操作数别名及其他无效指令形式的语义检查。
- 追踪每个建议/见证值来源到各个类型化算术汇点的流向，并要求每条路径都经过验证。<sup>[[11]](#references)[[13]](#references)</sup>
- 使用非规范 limb、超出范围的余数以及边界移位计数测试算术辅助函数。<sup>[[12]](#references)[[13]](#references)</sup>
- 在每个返回点断言栈高度，并确认过程声明参数以下的值均得到保留。<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- 将报告的/公开的计数器与独立参考实现进行比较。
- 请记住，即使证明有效，如果来宾程序存在错误，它仍可能证明**错误的命题**。

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>状态依赖型授权

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>DeFi/AMM 攻击利用

如果你正在研究 DEX 和 AMM 的实际攻击利用（Uniswap v4 hooks、舍入/精度滥用、由闪电贷放大的跨阈值兑换），请查看：

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

对于会缓存虚拟余额、且可能在 `supply == 0` 时遭到投毒的多资产加权池，请研究：

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [权益证明 - 维基百科](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [公钥与私钥详解 - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [什么是多重签名交易？ - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [交易 | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas 和费用 | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [隐私 - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - 我们破解了 Google 的零知识量子密码分析证明](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [保护椭圆曲线加密货币免受量子漏洞影响：资源估算与缓解措施（修订版）](https://arxiv.org/abs/2603.28846v2)
- [9] [Trail of Bits 概念验证代码库](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [MASM 反编译器架构](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [MASM 静态分析引擎](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [MASM 到 Lean 的模型与正确性证明](https://github.com/trailofbits/masm-lean)
- [13] [AI（足够好）时代的审计](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
