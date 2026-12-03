# <span class="translation-source-anchor" id="investment-terms"></span>投资术语

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>现货

现货交易是即时交割资产。限价单会指定数量和限价；只有当市场价格达到该价格或更优时才会成交。市价单则力求以当时可获得的最佳价格迅速成交，但可能产生滑点。<sup>[[4]](#references)</sup>

止损限价单设有一个触发限价单的止损价。它可以限制成交价格，但如果市场价格越过限价，则不能保证成交。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>期货

期货合约是标准化协议，约定在未来某个日期买入或卖出特定商品或金融工具。例如，双方可以约定六个月后以 70,000 美元的价格结算一比特币。<sup>[[1]](#references)</sup>

如果结算价为 80,000 美元，相对于 70,000 美元的合约价格，多头获利，空头亏损。如果结算价为 60,000 美元，盈亏方向则相反。实际的交易所交易期货会按市值计价，通常会在到期前平仓或展期，因此这只是一个简化示例。<sup>[[2]](#references)</sup>

生产者和消费者利用期货对冲价格风险；其他参与者则利用期货寻求获利或提供流动性。<sup>[[1]](#references)</sup>

- **多头头寸**通常会在合约价格上涨时获利。
- **空头头寸**通常会在合约价格下跌时获利。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>利用期货进行对冲

如果基金经理预计投资组合会下跌，可能会做空与之相关性足够高的股票指数期货合约。对冲空头的收益可以抵消部分投资组合损失；但由于基差风险，这种抵消很少完全准确。比特币期货可以对冲比特币敞口，但不会自动对冲股票投资组合。

如果对冲的市场下跌，期货空头头寸可能获利，而持仓价值会缩水。如果市场上涨，持仓可能获利，而对冲头寸则会亏损。对冲是为了降低特定风险，而非保证获利。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>永续期货

永续合约是没有固定到期日的衍生品。加密货币交易平台通常通过定期支付资金费，帮助其价格贴近标的现货价格；各平台的条款有所不同。<sup>[[3]](#references)</sup>

有关链上永续协议的资金费率滥用测试，请参阅[永续合约资金费率利用](perpetual-funding-rate-exploitation.md)。

盈亏会随标记价格变动。价格变动 1%，仓位名义价值通常也会相应变动约 1%（未计手续费和资金费）；但杠杆可能使其占已存入抵押品的比例大得多。

### <span class="translation-source-anchor" id="futures-with-leverage"></span>杠杆期货

**杠杆**允许交易者以较少的保证金控制名义价值更大的头寸。亏损并不总是限于初始保证金：强平、跳空、手续费和平台规则都可能导致额外亏损。<sup>[[3]](#references)</sup>

例如，100 美元的保证金在 50 倍杠杆下可控制价值 5,000 美元的头寸。忽略手续费、资金费和强平机制，价格朝有利方向变动 1% 可获利 50 美元（相当于初始保证金的 50%），而朝不利方向变动 1% 则会亏损 50 美元。朝不利方向变动 2% 相当于亏损 100 美元，不过平台通常会在保证金耗尽前强平头寸。

杠杆会放大收益和亏损，使得价格只需相对小幅不利变动就可能触发强平。

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>期货与期权的区别

期权买方享有按合约条款行权的权利，但没有行权义务。如果买方行权，期权卖方则负有相应义务。买方为获得这项权利向卖方支付权利金。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **义务与权利：**

* **期货：** 买入或卖出期货合约，即表示你签订了一份**具有约束力的协议**，约定在未来某个日期以特定价格买入或卖出某项资产。买卖双方都有**义务**在合约到期时履行合约（除非此前已平仓）。
* **期权：** 期权赋予你在到期日或到期日之前，以特定价格买入（对于**看涨期权**）或卖出（对于**看跌期权**）某项资产的**权利，但没有义务**。**买方**可以选择是否行权；如果买方决定行权，**卖方**则有义务履行交易。

### <span class="translation-source-anchor" id="2-risk"></span>2. **风险：**

* **期货：** 双方都可能遭受重大损失。损失在数学意义上是否无限，取决于头寸和标的资产：空头头寸的理论损失可能没有上限；若标的资产价格不可能跌至零以下，多头头寸的损失则不会超过名义价值。
* **期权：** 未卖出其他期权的买方，通常面临的风险仅限于已支付的权利金。裸卖看涨期权可能面临理论上无限的损失；其他卖出期权策略的风险上限则各不相同，有的有上限，有的没有上限。

### <span class="translation-source-anchor" id="3-cost"></span>3. **成本：**

* **期货：** 除持仓所需的保证金外，无需预先支付其他费用，因为买卖双方都有义务完成交易。
* **期权：** 买方必须预先支付**期权权利金**，以获得行权的权利。权利金本质上就是期权的成本。

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **盈利潜力：**

* **期货：** 盈亏取决于到期时的市场价格与合约约定价格之间的差额。
* **期权：** 当市场朝有利方向变动，且变动幅度超过行权价与已支付权利金之差时，买方获利。如果期权未被行使，卖方则可保留权利金并获利。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [CFTC——期货市场的经济作用](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC——期货市场基础知识](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC——了解虚拟货币交易的风险](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [CFTC 术语表——期权、权利金与行权](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
