# <span class="translation-source-anchor" id="defiamm-exploitation-uniswap-v4-hook-precisionrounding-abuse"></span>DeFi/AMM 利用：Uniswap v4 Hook 精度/舍入滥用

{{#include ../../banners/hacktricks-training.md}}

本页面介绍一类针对 Uniswap v4 风格 DEX 的 DeFi/AMM 利用技术：这类 DEX 通过自定义 Hook 扩展核心数学逻辑。Bunni V2 事件展示了相关故障：提现记账中的舍入方向错误低估了活跃流动性，随后的一笔兑换通过一场有利可图的夹击交易暴露了这一低估。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

核心思路：如果 Hook 实现的额外记账逻辑依赖定点数学、tick 舍入和阈值判断，攻击者就可以精确构造输入量兑换，使其跨越特定阈值，从而让舍入差异不断累积并使自己获利。重复这一模式后，再提取膨胀的余额即可实现获利，资金通常由闪电贷提供。

## <span class="translation-source-anchor" id="background-uniswap-v4-hooks-and-swap-flow"></span>背景：Uniswap v4 Hook 与兑换流程

- Hook 是一种合约，PoolManager 会在特定生命周期节点调用它（例如 beforeSwap/afterSwap、beforeAddLiquidity/afterAddLiquidity、beforeRemoveLiquidity/afterRemoveLiquidity、beforeInitialize/afterInitialize、beforeDonate/afterDonate）。<sup>[[4]](#references)</sup>
- 初始化池时，PoolKey 会包含 Hook 合约。非零 Hook 地址会启用该池所选的回调。<sup>[[4]](#references)[[14]](#references)</sup>
- Hook 可以返回**自定义增量**，以修改兑换或流动性操作最终的余额变化（即自定义记账）。这些增量会在调用结束时按净余额结算，因此 Hook 数学逻辑中的任何舍入误差都会在结算前累积。<sup>[[4]](#references)</sup>
- 核心数学逻辑使用 Q64.96 等定点格式表示 sqrtPriceX96，并使用 1.0001^tick 进行 tick 运算。任何叠加其上的自定义数学逻辑都必须仔细遵循舍入语义，以避免不变量发生漂移。<sup>[[12]](#references)[[13]](#references)</sup>
- 兑换可以是 exactInput 或 exactOutput。在 v3/v4 中，价格沿着 tick 变化；跨越 tick 边界可能会激活/停用区间流动性。Hook 可以在跨越阈值/tick 时实现额外逻辑。<sup>[[9]](#references)[[11]](#references)</sup>

## <span class="translation-source-anchor" id="vulnerability-archetype-thresholdcrossing-precisionrounding-drift"></span>漏洞类型：跨越阈值时的精度/舍入漂移

自定义 Hook 中常见的易受攻击模式：

1. Hook 使用整数除法、mulDiv 或定点转换计算每笔兑换的流动性或余额增量（例如，使用 sqrtPrice 和 tick 区间在代币与流动性之间进行换算）。
2. 当兑换规模或价格变动跨越内部边界时，便会触发阈值逻辑（例如重新平衡、分步重新分配或按区间激活）。
3. 前向计算和结算路径采用了不一致的舍入方式（例如向零截断、向下舍入与向上舍入）。微小差异不会相互抵消，反而会给调用者记入额外余额。
4. 攻击者精确调整输入量兑换，使其跨越这些边界，反复收割正向舍入余数。随后，攻击者提取累积的余额。

攻击前提
- 使用自定义 v4 Hook、在每笔兑换中执行额外数学计算的池（例如 LDF/再平衡器）。 
- 至少有一条执行路径会在跨越阈值时让舍入结果有利于兑换发起者。
- 能够原子性地重复大量兑换（闪电贷非常适合提供临时资金并摊薄 gas 成本）。 

## <span class="translation-source-anchor" id="practical-attack-methodology"></span>实用攻击方法

1) 识别带 Hook 的候选池
- 枚举 v4 池，并检查 PoolKey.hooks != address(0)。
- 检查钩子的字节码/ABI，查找回调函数：beforeSwap/afterSwap 以及任何自定义再平衡方法。
- 查找以下数学运算：除以流动性、在代币数量与流动性之间进行转换，或对 BalanceDelta 求和并进行舍入。

2) 对钩子的数学运算和阈值建模
- 重现钩子的流动性/重新分配公式：输入通常包括 sqrtPriceX96、tickLower/Upper、currentTick、费率档位和净流动性。
- 映射阈值/阶梯函数：ticks、区间边界或 LDF 断点。确定 delta 在每个边界的哪一侧进行舍入。
- 找出在何处于 uint256/int256 之间进行类型转换、使用 SafeCast，或依赖 mulDiv 的隐式向下取整。

3) 校准精确输入交换，使其跨越边界
- 使用 Foundry/Hardhat 模拟，计算使价格刚好越过边界并触发钩子分支所需的最小 Δin。
- 验证 afterSwap 结算给调用者记入的金额是否超过成本，从而在钩子的账目中留下正的 BalanceDelta 或余额。
- 重复交换以累积余额；然后调用钩子的提款/结算路径。

在 v4 中，交换循环必须从 PoolManager 解锁回调中运行；负数 `amountSpecified` 表示精确输入，而 `sqrtPriceLimitX96` 必须严格位于有效范围内。价格限制为零会导致回滚，因此下面的伪代码对 zero-for-one 交换使用下限。<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Foundry 风格测试框架示例（伪代码）
```solidity
function test_precision_rounding_abuse() public {
    // 1) Arrange: set up pool with hook
    PoolKey memory key = PoolKey({
        currency0: USDC,
        currency1: USDT,
        fee: 500, // 0.05%
        tickSpacing: 10,
        hooks: IHooks(address(bunniHook))
    });
    pm.initialize(key, initialSqrtPriceX96);

    // 2) Determine a boundary‑crossing exactInput
    uint256 exactIn = calibrateToCrossThreshold(key, targetTickBoundary);

    // 3) Loop swaps to accrue rounding credit
    // This loop runs inside the PoolManager unlockCallback.
    for (uint i; i < N; ++i) {
        pm.swap(
            key,
            SwapParams({
                zeroForOne: true,
                amountSpecified: -int256(exactIn), // exactInput
                sqrtPriceLimitX96: TickMath.MIN_SQRT_PRICE + 1 // allow movement to the lower bound
            }),
            ""
        );
    }

    // 4) Realize inflated credit via hook‑exposed withdrawal
    bunniHook.withdrawCredits(msg.sender);
}
```

校准 exactInput
- 使用核心 TickMath 计算目标值：sqrtP_next = sqrtP_current × 1.0001^(Δtick)（按实际值计算）；Q64.96 结果由 TickMath 舍入。<sup>[[13]](#references)</sup>
- 使用考虑 Q64.96 的公式近似计算 token0（zero-for-one）输入：Δx ≈ L × |ΔsqrtP| × 2^96 / (sqrtP_next × sqrtP_current)。舍入方向须与核心例程一致。<sup>[[12]](#references)</sup>
- 在边界附近将 Δin 调整 ±1 wei，找出钩子会按有利于你的方向舍入的分支。

4) 利用闪电贷放大
- 借入大额资金（例如 300 万 USDT 或 2000 WETH），以原子方式执行多轮操作。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>
- 执行经过校准的交换循环，然后在闪电贷回调中提款并还款。

Aave V3 闪电贷框架
```solidity
function executeOperation(
    address[] calldata assets,
    uint256[] calldata amounts,
    uint256[] calldata premiums,
    address initiator,
    bytes calldata params
) external returns (bool) {
    // run threshold‑crossing swap loop here
    for (uint i; i < N; ++i) {
        _exactInBoundaryCrossingSwap();
    }
    // realize credits / withdraw inflated balances
    bunniHook.withdrawCredits(address(this));
    // repay
    for (uint j; j < assets.length; ++j) {
        IERC20(assets[j]).approve(address(POOL), amounts[j] + premiums[j]);
    }
    return true;
}
```

5) 退出与跨链复制
- 如果多个链上都部署了钩子，则需在每条链上重复相同的校准。
- 在 Bunni 事件中，各链的闪电贷流动性和桥接路径各不相同，因此重现分析时应考虑这些链特定的限制。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="common-root-causes-in-hook-math"></span>Hook 数学中的常见根本原因

- 舍入语义不一致：mulDiv 向下取整，而后续路径实际上向上取整；或者代币与流动性的换算采用了不同的舍入方式。
- Tick 对齐错误：一条路径使用未舍入的 tick，另一条路径则按 tick 间距舍入。
- 结算期间在 int256 和 uint256 之间转换时，BalanceDelta 的符号或溢出问题。
- Q64.96 转换（sqrtPriceX96）中的精度损失未在反向映射中得到对应处理。
- 累积路径：将每次 swap 的余数记作可由调用者提取的贷记，而不是销毁或确保收支平衡。

## <span class="translation-source-anchor" id="custom-accounting--delta-amplification"></span>自定义记账与增量放大

- Uniswap v4 的自定义记账允许 Hook 返回增量，直接调整调用者应付或应收的金额。如果 Hook 在内部跟踪贷记，那么在最终结算发生**之前**，舍入余数可能会在许多次小额操作中不断累积。<sup>[[4]](#references)</sup>
- 如果 Hook 提供兼容的提款路径，攻击者就能在同一次 PoolManager 解锁回调中交替执行 `swap → withdraw → swap`，迫使 Hook 在略有不同的状态下重新计算增量，同时余额仍处于待结算状态，直到解锁流程完成结算。<sup>[[4]](#references)[[10]](#references)</sup>
- 审查 Hook 时，务必追踪 BalanceDelta/HookDelta 的生成和结算过程。某个分支中的一次舍入偏差，在增量被反复重新计算后，就可能变成不断累积的贷记。

## <span class="translation-source-anchor" id="defensive-guidance"></span>防御指南

- 差分测试：使用高精度有理数运算，将 Hook 的数学计算与参考实现进行比对，并断言两者相等，或误差始终有界且对攻击者不利（绝不对调用者有利）。
- 不变量/属性测试：
  - 跨越 swap 路径和 Hook 调整的增量总和（代币、流动性）必须守恒，手续费除外。
  - 在反复执行 exactInput 时，任何路径都不应为 swap 发起者创造正的净贷记。
  - 针对 exactInput/exactOutput，在阈值和 tick 边界附近测试 ±1 wei 的输入。
- 舍入策略：集中管理舍入辅助函数，使其始终对用户不利；消除不一致的类型转换和隐式向下取整。
- 结算去向：将无法避免的舍入余数累积到协议金库或销毁；绝不能记到 msg.sender 名下。
- 限速/防护措施：为再平衡触发设置最小 swap 规模；若增量小于 1 wei，则禁用再平衡；并根据预期范围对增量进行合理性检查。
- 整体审查 Hook 回调：beforeSwap/afterSwap 以及流动性变更前后的回调，应在 tick 对齐和增量舍入方面保持一致。

## <span class="translation-source-anchor" id="case-study-bunni-v2-20250902"></span>案例研究：Bunni V2（2025-09-02）

- 协议：Bunni V2，这是一个 Uniswap v4 Hook，使用流动性密度函数（LDF）计算代币密度和总流动性估值。<sup>[[1]](#references)[[2]](#references)</sup>
- 受影响的池：以太坊上的 USDC/USDT 池和 Unichain 上的 weETH/ETH 池，损失总额约为 840 万美元。<sup>[[1]](#references)</sup>
- 步骤 1（推高价格）：攻击者通过闪电贷借入约 300 万 USDT 并进行 swap，将 tick 推至约 5000，使**活跃**的 USDC 余额缩减至约 28 wei。<sup>[[1]](#references)</sup>
- 步骤 2（舍入耗尽）：44 次微量提取利用了 `BunniHubLogic::withdraw()` 中向下取整的漏洞，将活跃 USDC 余额从 28 wei 降至 4 wei（-85.7%），而销毁的 LP 份额仅占极小比例。总流动性减少了约 84.4%。<sup>[[1]](#references)[[2]](#references)</sup>
- 步骤 3（流动性反弹夹击）：一次大额兑换将 tick 推至约 839,189（1 USDC ≈ 2.77e36 USDT）。流动性估值发生反转并增加了约 16.8%，从而使攻击者得以实施夹击：以虚高价格换回后获利离场。<sup>[[1]](#references)</sup>
- 事后分析中确认的修复方案：将闲置余额更新改为**向上**取整，避免反复微量提取持续压低池的活跃余额。<sup>[[1]](#references)</sup>

简化后的易受攻击代码行（及事后分析提出的修复方案）。<sup>[[1]](#references)</sup>
```solidity
// BunniHubLogic::withdraw() idle balance update (simplified)
uint256 newBalance = balance - balance.mulDiv(shares, currentTotalSupply);
// Fix: round up to avoid cumulative underestimation
uint256 newBalance = balance - balance.mulDivUp(shares, currentTotalSupply);
```

## <span class="translation-source-anchor" id="hunting-checklist"></span>排查清单

- 池是否使用非零的 hooks 地址？启用了哪些回调？
- 是否存在使用自定义数学逻辑、按每次兑换进行的重新分配/再平衡？是否有 tick/阈值逻辑？
- 哪些位置使用了除法/mulDiv、Q64.96 转换或 SafeCast？舍入语义是否全局一致？
- 能否构造一个 Δin，使其刚好越过边界并触发有利的舍入分支？请测试两个方向，以及 exactInput 和 exactOutput 两种情况。
- Hook 是否跟踪了之后可提取的逐调用方额度或增量？请确保残余量得到抵消。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Bunni 漏洞事后分析（2025 年 9 月）](https://blog.bunni.xyz/posts/exploit-post-mortem/)
- [2] [Bunni V2 漏洞：完整攻击分析](https://www.quillaudits.com/blog/hack-analysis/bunni-v2-exploit)
- [3] [Bunni V2 漏洞：流动性缺陷导致 830 万美元被盗（摘要）](https://quillaudits.medium.com/bunni-v2-exploit-8-3m-drained-50acbdcd9e7b)
- [4] [Uniswap v4 核心白皮书](https://app.uniswap.org/whitepaper-v4.pdf)
- [5] [Uniswap v4 背景介绍（QuillAudits 研究）](https://www.quillaudits.com/research/uniswap-development)
- [6] [Uniswap v4 核心中的流动性机制](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/liquidity-mechanics-in-uniswap-v4-core)
- [7] [Uniswap v4 核心中的兑换机制](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/swap-mechanics-in-uniswap-v4-core)
- [8] [Uniswap v4 Hooks 与安全注意事项](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/uniswap-v4-hooks-and-security)
- [9] [Uniswap v4 核心 Pool.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/Pool.sol)
- [10] [Uniswap v4 核心 PoolManager.sol](https://github.com/Uniswap/v4-core/blob/main/src/PoolManager.sol)
- [11] [Uniswap v4 SwapParams](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolOperation.sol)
- [12] [Uniswap v4 核心 SqrtPriceMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/SqrtPriceMath.sol)
- [13] [Uniswap v4 核心 TickMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/TickMath.sol)
- [14] [Uniswap v4 PoolKey](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolKey.sol)

{{#include ../../banners/hacktricks-training.md}}
