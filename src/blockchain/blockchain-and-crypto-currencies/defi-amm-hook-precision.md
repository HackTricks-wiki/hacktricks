# <span class="translation-source-anchor" id="defiamm-exploitation-uniswap-v4-hook-precisionrounding-abuse"></span>DeFi/AMMの悪用：Uniswap v4フックにおける精度・丸め誤差の悪用

{{#include ../../banners/hacktricks-training.md}}

このページでは、カスタムフックでコア計算を拡張したUniswap v4系DEXを標的とする、DeFi/AMMの悪用手法について解説します。Bunni V2のインシデントは、これに関連する不具合の一例です。出金時の会計処理で丸める方向を誤り、アクティブな流動性を過少に見積もった結果、その後のスワップでその過小評価が露呈し、利益を得るサンドイッチ攻撃が可能になりました。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

要点：フックが固定小数点演算、ティックの丸め、しきい値ロジックに依存する追加の会計処理を実装している場合、攻撃者は特定のしきい値を越えるよう正確に入力額を調整したスワップを仕掛け、丸め誤差を自分に有利な形で累積させられます。このパターンを繰り返した後、増加した残高を引き出すことで利益を実現します。多くの場合、資金にはフラッシュローンが使われます。

## <span class="translation-source-anchor" id="background-uniswap-v4-hooks-and-swap-flow"></span>背景：Uniswap v4のフックとスワップの流れ

- フックは、PoolManagerがライフサイクル上の特定の時点（例：beforeSwap/afterSwap、beforeAddLiquidity/afterAddLiquidity、beforeRemoveLiquidity/afterRemoveLiquidity、beforeInitialize/afterInitialize、beforeDonate/afterDonate）で呼び出すコントラクトです。<sup>[[4]](#references)</sup>
- プールは、フックコントラクトを含むPoolKeyを使って初期化されます。フックアドレスがゼロ以外の場合、そのプールで選択されたコールバックが有効になります。<sup>[[4]](#references)[[14]](#references)</sup>
- フックは、スワップや流動性操作の最終的な残高変動を変更する**カスタムデルタ**を返すことができます（カスタム会計処理）。これらのデルタは呼び出しの最後にネット残高として精算されるため、フックの計算内で発生した丸め誤差は精算前に累積します。<sup>[[4]](#references)</sup>
- コア計算では、sqrtPriceX96のQ64.96などの固定小数点形式と、1.0001^tickを用いたティック計算が使われます。その上に独自の計算を重ねる場合、インバリアントのずれを防ぐため、丸めの仕様を慎重に一致させる必要があります。<sup>[[12]](#references)[[13]](#references)</sup>
- スワップにはexactInputとexactOutputがあります。v3/v4では価格がティックに沿って変動し、ティック境界を越えると範囲流動性が有効化または無効化されることがあります。フックは、しきい値やティックの通過時に追加のロジックを実行する場合があります。<sup>[[9]](#references)[[11]](#references)</sup>

## <span class="translation-source-anchor" id="vulnerability-archetype-thresholdcrossing-precisionrounding-drift"></span>脆弱性の典型例：しきい値通過時の精度・丸め誤差の累積

カスタムフックでよく見られる脆弱なパターン：

1. フックが、整数除算、mulDiv、固定小数点変換（例：sqrtPriceとティック範囲を用いたトークンと流動性の相互変換）によって、スワップごとの流動性または残高のデルタを計算する。
2. しきい値ロジック（例：リバランス、段階的な再分配、範囲ごとの有効化）は、スワップ額または価格変動が内部境界を越えたときに実行される。
3. 順方向の計算と精算処理で、丸めの適用方法に一貫性がない（例：ゼロ方向への切り捨てと、切り下げ・切り上げの違い）。小さな誤差が相殺されず、呼び出し元への余分な付与につながる。
4. こうした境界をまたぐよう正確に額を調整したexactInputスワップを繰り返し、丸めによる正の余剰を回収します。攻撃者は後から累積したクレジットを引き出します。

攻撃の前提条件
- スワップごとに追加計算（例：LDF/リバランサー）を行うカスタムv4フックを使うプール。 
- しきい値を越えるたびに、少なくとも1つの実行経路で丸めがスワップ開始者に有利に働くこと。
- 多数のスワップをアトミックに繰り返せること（フラッシュローンは、一時的な運転資金の確保とガス代の分散に最適です）。 

## <span class="translation-source-anchor" id="practical-attack-methodology"></span>実践的な攻撃手法

1) フックを備えた候補プールを特定する
- v4プールを列挙し、PoolKey.hooks != address(0)かどうかを確認します。
- コールバック（beforeSwap/afterSwap）やカスタムのリバランス関数について、フックのバイトコード／ABIを調べます。
- 流動性で除算する処理、トークン量と流動性を相互変換する処理、または丸めを伴ってBalanceDeltaを集計する処理を探します。

2) フックの計算処理としきい値をモデル化する
- フックの流動性／再分配の計算式を再現します。入力には通常、sqrtPriceX96、tickLower/Upper、currentTick、手数料ティア、純流動性が含まれます。
- しきい値／ステップ関数を特定します。ティック、バケット境界、LDFのブレークポイントなどを調べます。各境界のどちら側でデルタが丸められるかを判断します。
- uint256/int256間のキャスト、SafeCastの使用、または暗黙の切り捨てを伴うmulDivへの依存箇所を特定します。

3) 境界を越えるexact-inputスワップを調整する
- Foundry／Hardhatでシミュレーションし、価格を境界のすぐ向こう側まで動かしてフックの分岐を実行させるために必要な最小のΔinを計算します。
- afterSwapの決済で、呼び出し元にコストを上回る額がクレジットされ、正のBalanceDeltaまたはフックの会計上のクレジットが残ることを確認します。
- スワップを繰り返してクレジットを蓄積し、その後フックの出金／決済経路を呼び出します。

v4では、スワップループはPoolManagerのアンロックコールバックから実行する必要があります。負の`amountSpecified`はexact inputを示し、`sqrtPriceLimitX96`は有効範囲の内側に厳密に収まる必要があります。価格制限がゼロだとリバートするため、以下の擬似コードではzero-for-oneスワップに下限値を使います。<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Foundry形式のテストハーネスの例（擬似コード）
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

exactInputを調整する
- core TickMathで目標値を計算します。sqrtP_next = sqrtP_current × 1.0001^(Δtick)（実数値での計算）です。Q64.96の結果はTickMathによって丸められます。<sup>[[13]](#references)</sup>
- Q64.96を考慮した式で、token0（zero-for-one）入力を近似します。Δx ≈ L × |ΔsqrtP| × 2^96 / (sqrtP_next × sqrtP_current)。coreのルーチンにおける方向ごとの丸め方に合わせます。<sup>[[12]](#references)</sup>
- 境界の前後でΔinを±1 weiずつ調整し、フックの丸めが有利に働く分岐を見つけます。

4) フラッシュローンで規模を拡大する
- 多くの反復を一括実行するために、大口の想定元本（例：300万USDTまたは2000 WETH）を借り入れます。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>
- 調整したスワップループを実行した後、フラッシュローンのコールバック内で出金と返済を行います。

Aave V3フラッシュローンの基本構成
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

5) 撤退とクロスチェーンでの再現
- フックが複数のチェーンにデプロイされている場合は、チェーンごとに同じ調整を繰り返します。
- Bunniのインシデントでは、フラッシュローンの流動性やブリッジ経路がチェーンごとに異なっていました。そのため、分析を再現する際には、チェーン固有の制約を考慮してください。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="common-root-causes-in-hook-math"></span>フック計算における一般的な根本原因

- 丸め方式の不一致：mulDivでは切り捨てる一方、後続の処理では実質的に切り上げている。または、トークンと流動性の変換で異なる丸めが適用されている。
- ティックのアラインメントエラー：一方の処理では丸めていないティックを使い、別の処理ではティック間隔に合わせて丸めている。
- 精算時にint256とuint256を変換する際の、BalanceDeltaの符号やオーバーフローの問題。
- Q64.96（sqrtPriceX96）の変換で生じた精度損失が、逆変換に反映されていない。
- 蓄積経路：スワップごとの剰余をクレジットとして記録し、焼却したりゼロサムにしたりせず、呼び出し元が引き出せるようにしている。

## <span class="translation-source-anchor" id="custom-accounting--delta-amplification"></span>カスタム会計とデルタの増幅

- Uniswap v4のカスタム会計では、フックがデルタを返すことで、呼び出し元が支払う額や受け取る額を直接調整できます。フックがクレジットを内部で追跡する場合、最終的な精算が行われる**前に**、小規模な操作を何度も繰り返すことで丸めの残余が蓄積する可能性があります。<sup>[[4]](#references)</sup>
- フックに互換性のある引き出し経路がある場合、攻撃者は同じPoolManagerのアンロックコールバック内で`swap → withdraw → swap`を交互に実行できます。アンロックが精算されるまで残高が未精算のまま保たれる間に、わずかに異なる状態でフックにデルタを再計算させることができます。<sup>[[4]](#references)[[10]](#references)</sup>
- フックをレビューする際は、BalanceDelta/HookDeltaがどのように生成され、精算されるかを必ず追跡してください。ある分岐でわずかに偏った丸めが行われるだけでも、デルタが繰り返し再計算されるうちに、複利的に増えるクレジットになり得ます。

## <span class="translation-source-anchor" id="defensive-guidance"></span>防御上の指針

- 差分テスト：高精度の有理数演算を使った参照実装とフックの計算を照合し、結果の一致、または常に攻撃者に不利（呼び出し元に有利にならない）な範囲内の誤差を検証します。
- 不変条件／プロパティのテスト：
  - スワップ経路とフックによる調整を通じたデルタ（トークン、流動性）の合計は、手数料分を除いて価値を保たなければなりません。
  - exactInputを繰り返したとき、スワップの開始者に正味のクレジットが生じる経路があってはなりません。
  - exactInputとexactOutputの両方について、±1 weiの入力を使い、しきい値やティック境界付近をテストします。
- 丸めポリシー：丸めヘルパーを一元化し、常にユーザーに不利な方向へ丸めるようにします。一貫性のない型変換や暗黙の切り捨てをなくします。
- 精算先：避けられない丸めの残余はプロトコルのトレジャリーに集めるか、焼却します。msg.senderに割り当ててはいけません。
- レート制限／ガードレール：リバランスをトリガーするスワップの最小サイズを設定し、デルタが1 wei未満の場合はリバランスを無効にし、デルタが想定範囲内か確認します。
- フックのコールバックを全体的にレビューします。beforeSwap/afterSwapと流動性変更のbefore/afterで、ティックのアラインメントとデルタの丸め方式が一致している必要があります。

## <span class="translation-source-anchor" id="case-study-bunni-v2-20250902"></span>事例：Bunni V2（2025-09-02）

- プロトコル：Bunni V2は、流動性密度関数（LDF）を使ってトークン密度と総流動性の推定値を計算するUniswap v4フックです。<sup>[[1]](#references)[[2]](#references)</sup>
- 影響を受けたプール：Ethereum上のUSDC/USDTと、Unichain上のweETH/ETH。合計で約840万ドル。<sup>[[1]](#references)</sup>
- ステップ1（価格の押し上げ）：攻撃者は約300万USDTをフラッシュ借入し、スワップによってティックを約5000まで押し上げ、**アクティブな** USDC残高を約28 weiまで減らしました。<sup>[[1]](#references)</sup>
- ステップ2（丸め誤差を利用した流動性の流出）：44回の微小な引き出しにより、`BunniHubLogic::withdraw()`の切り捨て丸めが悪用され、LPシェアはごく一部しかバーンされなかったにもかかわらず、アクティブなUSDC残高が28 weiから4 weiへ減少した（-85.7%）。流動性全体は約84.4%減少した。<sup>[[1]](#references)[[2]](#references)</sup>
- ステップ3（流動性の反発を利用したサンドイッチ）：大規模なスワップによってティックが約839,189まで動いた（1 USDC ≈ 2.77e36 USDT）。流動性の推定値が反転して約16.8%増加し、攻撃者はサンドイッチ攻撃で価格が水増しされた状態でスワップを戻し、利益を得て撤退した。<sup>[[1]](#references)</sup>
- 事後分析で特定された修正：アイドル残高の更新時に**切り上げ**るよう変更し、微小な引き出しを繰り返してもプールのアクティブ残高が段階的に減少しないようにする。<sup>[[1]](#references)</sup>

脆弱性のある行（簡略版）と事後分析での修正。<sup>[[1]](#references)</sup>
```solidity
// BunniHubLogic::withdraw() idle balance update (simplified)
uint256 newBalance = balance - balance.mulDiv(shares, currentTotalSupply);
// Fix: round up to avoid cumulative underestimation
uint256 newBalance = balance - balance.mulDivUp(shares, currentTotalSupply);
```

## <span class="translation-source-anchor" id="hunting-checklist"></span>調査チェックリスト

- プールはゼロでないフックアドレスを使用しているか？有効になっているコールバックはどれか？
- 独自の計算を用いたスワップごとの再分配／リバランスはあるか？ティックやしきい値に関するロジックはあるか？
- 除算、mulDiv、Q64.96変換、またはSafeCastはどこで使われているか？丸めの仕様は全体で一貫しているか？
- 境界をかろうじて超えるΔinを構成し、有利な丸め分岐を引き起こせるか？両方向とexactInput、exactOutputの両方をテストする。
- フックは後で引き出せる呼び出し元ごとのクレジットや差分を追跡しているか？端数が残らないようにする。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Bunniエクスプロイト事後分析（2025年9月）](https://blog.bunni.xyz/posts/exploit-post-mortem/)
- [2] [Bunni V2エクスプロイト：ハッキングの全容分析](https://www.quillaudits.com/blog/hack-analysis/bunni-v2-exploit)
- [3] [Bunni V2エクスプロイト：流動性の欠陥により830万ドルが流出（概要）](https://quillaudits.medium.com/bunni-v2-exploit-8-3m-drained-50acbdcd9e7b)
- [4] [Uniswap v4コアのホワイトペーパー](https://app.uniswap.org/whitepaper-v4.pdf)
- [5] [Uniswap v4の背景（QuillAuditsの調査）](https://www.quillaudits.com/research/uniswap-development)
- [6] [Uniswap v4コアにおける流動性の仕組み](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/liquidity-mechanics-in-uniswap-v4-core)
- [7] [Uniswap v4コアにおけるスワップの仕組み](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/swap-mechanics-in-uniswap-v4-core)
- [8] [Uniswap v4のフックとセキュリティ上の考慮事項](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/uniswap-v4-hooks-and-security)
- [9] [Uniswap v4コアのPool.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/Pool.sol)
- [10] [Uniswap v4コアのPoolManager.sol](https://github.com/Uniswap/v4-core/blob/main/src/PoolManager.sol)
- [11] [Uniswap v4のSwapParams](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolOperation.sol)
- [12] [Uniswap v4コアのSqrtPriceMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/SqrtPriceMath.sol)
- [13] [Uniswap v4コアのTickMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/TickMath.sol)
- [14] [Uniswap v4のPoolKey](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolKey.sol)

{{#include ../../banners/hacktricks-training.md}}
