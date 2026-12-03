# <span class="translation-source-anchor" id="defiamm-exploitation-uniswap-v4-hook-precisionrounding-abuse"></span>DeFi/AMM 악용: Uniswap v4 훅의 정밀도 및 반올림 악용

{{#include ../../banners/hacktricks-training.md}}

이 페이지에서는 사용자 지정 훅으로 핵심 수학 로직을 확장하는 Uniswap v4 스타일 DEX를 대상으로 한 DeFi/AMM 악용 기법을 설명합니다. Bunni V2 사고는 관련된 실패 사례를 보여 줍니다. 출금 회계의 반올림 방향 버그로 활성 유동성이 실제보다 적게 계산되었고, 이후 스왑에서 이 과소 추정이 수익성 있는 샌드위치 공격으로 이어졌습니다.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

핵심 아이디어: 훅에서 고정소수점 연산, 틱 반올림, 임계값 로직에 의존하는 추가 회계를 구현할 경우, 공격자는 특정 임계값을 넘도록 정확한 입력량의 스왑을 구성해 반올림 오차가 누적되면서 자신에게 유리해지도록 할 수 있습니다. 이 패턴을 반복한 뒤 부풀려진 잔액을 인출하면 수익을 실현할 수 있으며, 이때 플래시 론으로 자금을 조달하는 경우가 많습니다.

## <span class="translation-source-anchor" id="background-uniswap-v4-hooks-and-swap-flow"></span>배경: Uniswap v4 훅과 스왑 흐름

- 훅은 PoolManager가 특정 생명주기 지점(예: beforeSwap/afterSwap, beforeAddLiquidity/afterAddLiquidity, beforeRemoveLiquidity/afterRemoveLiquidity, beforeInitialize/afterInitialize, beforeDonate/afterDonate)에서 호출하는 컨트랙트입니다.<sup>[[4]](#references)</sup>
- 풀은 훅 컨트랙트를 포함하는 PoolKey로 초기화됩니다. 0이 아닌 훅 주소를 지정하면 해당 풀에서 선택한 콜백이 활성화됩니다.<sup>[[4]](#references)[[14]](#references)</sup>
- 훅은 스왑 또는 유동성 작업의 최종 잔액 변화를 수정하는 **사용자 지정 델타**를 반환할 수 있습니다(사용자 지정 회계). 이러한 델타는 호출이 끝날 때 순 잔액으로 정산되므로, 훅 내부 연산의 반올림 오차는 정산 전에 누적됩니다.<sup>[[4]](#references)</sup>
- 핵심 수학 로직은 sqrtPriceX96의 Q64.96과 같은 고정소수점 형식과 1.0001^tick을 사용하는 틱 연산을 활용합니다. 그 위에 추가하는 사용자 지정 연산은 불변량의 변동을 막기 위해 반올림 규칙을 세심하게 맞춰야 합니다.<sup>[[12]](#references)[[13]](#references)</sup>
- 스왑은 정확한 입력량(exactInput) 또는 정확한 출력량(exactOutput)으로 지정할 수 있습니다. v3/v4에서는 가격이 틱을 따라 움직이며, 틱 경계를 넘으면 범위 유동성이 활성화되거나 비활성화될 수 있습니다. 훅은 임계값 또는 틱을 넘을 때 추가 로직을 실행할 수 있습니다.<sup>[[9]](#references)[[11]](#references)</sup>

## <span class="translation-source-anchor" id="vulnerability-archetype-thresholdcrossing-precisionrounding-drift"></span>취약점 유형: 임계값 교차에 따른 정밀도 및 반올림 오차 누적

사용자 지정 훅에서 흔히 볼 수 있는 취약한 패턴:

1. 훅이 정수 나눗셈, mulDiv 또는 고정소수점 변환(예: sqrtPrice와 틱 범위를 사용한 토큰 ↔ 유동성 변환)으로 스왑별 유동성 또는 잔액 델타를 계산합니다.
2. 임계값 로직(예: 리밸런싱, 단계별 재분배 또는 범위별 활성화)은 스왑 규모나 가격 변동이 내부 경계를 넘을 때 실행됩니다.
3. 정방향 계산과 정산 과정에 서로 일관되지 않은 반올림(예: 0 방향 절삭, 내림 또는 올림)이 적용됩니다. 작은 오차가 상쇄되지 않고 호출자에게 이익으로 돌아갑니다.
4. 경계를 넘도록 정확하게 크기를 조정한 정확한 입력량 스왑을 반복하면 양의 반올림 잔여분을 계속 확보할 수 있습니다. 이후 공격자는 누적된 크레딧을 인출합니다.

공격 전제 조건
- 각 스왑에서 추가 연산(예: LDF/리밸런서)을 수행하는 사용자 지정 v4 훅이 적용된 풀. 
- 임계값 교차 시 스왑 개시자에게 반올림 이익이 돌아가는 실행 경로가 하나 이상 존재함.
- 다수의 스왑을 원자적으로 반복할 수 있음(임시 자금을 공급하고 가스 비용을 분산하는 데 플래시 론이 적합함). 

## <span class="translation-source-anchor" id="practical-attack-methodology"></span>실제 공격 방법론

1) 훅이 적용된 후보 풀 식별
- v4 풀을 열거하고 PoolKey.hooks != address(0)인지 확인합니다.
- 콜백을 위한 훅 바이트코드/ABI를 확인합니다. beforeSwap/afterSwap 및 사용자 지정 리밸런싱 메서드를 살펴봅니다.
- 다음과 같은 수학 연산이 있는지 확인합니다. 유동성으로 나누기, 토큰 수량과 유동성 간 변환, 반올림을 적용한 BalanceDelta 집계.

2) 훅의 수학 연산과 임계값을 모델링합니다
- 훅의 유동성/재분배 공식을 재현합니다. 입력에는 일반적으로 sqrtPriceX96, tickLower/Upper, currentTick, 수수료 등급, 순 유동성이 포함됩니다.
- 임계값/단계 함수를 매핑합니다. 틱, 버킷 경계 또는 LDF 변곡점을 살펴봅니다. 각 경계의 어느 쪽에서 델타가 반올림되는지 확인합니다.
- uint256/int256 간 형변환, SafeCast 사용 또는 암묵적 내림을 적용하는 mulDiv 사용이 어디서 이뤄지는지 파악합니다.

3) 경계를 넘도록 정확한 입력량 스왑을 보정합니다
- Foundry/Hardhat 시뮬레이션을 사용해 가격을 경계 바로 너머로 움직이고 훅의 분기를 실행하는 데 필요한 최소 Δin을 계산합니다.
- afterSwap 정산으로 호출자가 비용보다 많은 금액을 받아, 양수 BalanceDelta 또는 훅 회계상의 크레딧이 남는지 확인합니다.
- 스왑을 반복해 크레딧을 쌓은 다음 훅의 출금/정산 경로를 호출합니다.

v4에서는 스왑 루프가 PoolManager 잠금 해제 콜백에서 실행되어야 합니다. 음수 `amountSpecified`는 정확한 입력량을 뜻하며, `sqrtPriceLimitX96`은 유효 범위 안쪽에 있어야 합니다. 가격 제한이 0이면 되돌려지므로, 아래 의사 코드는 zero-for-one 스왑에 하한값을 사용합니다.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Foundry 스타일 테스트 하네스 예시(의사 코드)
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

exactInput 보정
- core TickMath를 사용해 목표값을 계산합니다. 실제 값 기준으로 sqrtP_next = sqrtP_current × 1.0001^(Δtick)이며, Q64.96 결과는 TickMath에 의해 반올림됩니다.<sup>[[13]](#references)</sup>
- Q64.96을 고려한 공식을 사용해 token0(zero-for-one) 입력량을 근사합니다. Δx ≈ L × |ΔsqrtP| × 2^96 / (sqrtP_next × sqrtP_current). core 루틴의 방향별 반올림 방식과 맞춥니다.<sup>[[12]](#references)</sup>
- Δin을 경계에서 ±1 wei만큼 조정해 훅의 반올림이 자신에게 유리하게 적용되는 분기를 찾습니다.

4) 플래시 론으로 규모를 키웁니다
- 큰 명목 금액(예: 3M USDT 또는 2000 WETH)을 빌려 여러 반복을 원자적으로 실행합니다.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>
- 보정된 스왑 루프를 실행한 다음, 플래시 론 콜백 내에서 출금하고 상환합니다.

Aave V3 플래시 론 기본 구조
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

5) 종료 및 크로스체인 재현
- 여러 체인에 훅이 배포되어 있다면 체인별로 동일한 보정을 반복합니다.
- Bunni 사고에서는 플래시 론 유동성과 브리지 경로가 체인마다 달랐으므로, 분석을 재현할 때 체인별 제약을 고려합니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="common-root-causes-in-hook-math"></span>훅 수학에서 흔히 발생하는 근본 원인

- 반올림 방식의 불일치: mulDiv는 내림하지만 이후 경로에서는 사실상 올림하거나, 토큰과 유동성 간 변환에 서로 다른 반올림 방식을 적용합니다.
- 틱 정렬 오류: 한 경로에서는 반올림하지 않은 틱을 사용하고, 다른 경로에서는 틱 간격에 맞춰 반올림합니다.
- 정산 중 int256과 uint256을 변환할 때 BalanceDelta의 부호 또는 오버플로 문제가 발생합니다.
- Q64.96 변환(sqrtPriceX96)에서 발생한 정밀도 손실이 역방향 매핑에는 반영되지 않습니다.
- 누적 경로: 스왑마다 발생하는 나머지를 소각하거나 합계가 0이 되도록 처리하지 않고, 호출자가 인출할 수 있는 크레딧으로 추적합니다.

## <span class="translation-source-anchor" id="custom-accounting--delta-amplification"></span>사용자 지정 회계 및 델타 증폭

- Uniswap v4의 사용자 지정 회계를 사용하면 훅이 델타를 반환해 호출자가 지불하거나 받는 금액을 직접 조정할 수 있습니다. 훅이 내부적으로 크레딧을 추적하는 경우, 최종 정산이 이루어지기 **전에** 여러 소액 작업에 걸쳐 반올림 잔여분이 누적될 수 있습니다.<sup>[[4]](#references)</sup>
- 훅이 호환되는 인출 경로를 제공한다면 공격자는 동일한 PoolManager 잠금 콜백 내에서 `swap → withdraw → swap`을 번갈아 실행할 수 있습니다. 이렇게 하면 잠금이 해제되어 정산될 때까지 잔액은 미결 상태로 남아 있는 동안 훅은 조금씩 달라진 상태를 기준으로 델타를 다시 계산하게 됩니다.<sup>[[4]](#references)[[10]](#references)</sup>
- 훅을 검토할 때는 BalanceDelta/HookDelta가 생성되고 정산되는 과정을 항상 추적하세요. 한 분기에서 발생한 단 한 번의 편향된 반올림도 델타가 반복해서 재계산되면 누적되는 크레딧으로 이어질 수 있습니다.

## <span class="translation-source-anchor" id="defensive-guidance"></span>방어 지침

- 차등 테스트: 훅의 계산을 고정밀 유리수 연산을 사용하는 참조 구현과 대조하고, 결과가 동일하거나 호출자에게 절대 유리하지 않은 방향으로 오차가 제한되는지 검증합니다.
- 불변식/속성 테스트:
  - 스왑 경로와 훅 조정 전반에 걸친 델타(토큰, 유동성)의 합은 수수료를 제외하고 가치를 보존해야 합니다.
  - 반복적인 exactInput 실행에서 어떤 경로도 스왑 개시자에게 순양의 크레딧을 만들어서는 안 됩니다.
  - exactInput 및 exactOutput 모두에서 ±1 wei 입력을 사용해 임계값/틱 경계 테스트를 수행합니다.
- 반올림 정책: 사용자에게 항상 불리한 방향으로 반올림하는 헬퍼를 중앙화하고, 일관되지 않은 형 변환과 암묵적 내림을 제거합니다.
- 정산 잔여분 처리: 불가피한 반올림 잔여분은 프로토콜 재무부에 적립하거나 소각하고, 절대 msg.sender에게 귀속하지 않습니다.
- 속도 제한/보호 장치: 리밸런싱 트리거의 최소 스왑 크기를 설정하고, 델타가 wei 미만이면 리밸런싱을 비활성화하며, 델타가 예상 범위 내에 있는지 확인합니다.
- 훅 콜백을 종합적으로 검토합니다. beforeSwap/afterSwap 및 유동성 변경 전후 콜백에서 틱 정렬과 델타 반올림 방식이 일치해야 합니다.

## <span class="translation-source-anchor" id="case-study-bunni-v2-20250902"></span>사례 연구: Bunni V2 (2025-09-02)

- 프로토콜: Bunni V2는 Uniswap v4 훅으로, 유동성 밀도 함수(LDF)를 사용해 토큰 밀도와 총 유동성 추정치를 계산합니다.<sup>[[1]](#references)[[2]](#references)</sup>
- 영향을 받은 풀: 이더리움의 USDC/USDT 및 Unichain의 weETH/ETH로, 총 규모는 약 840만 달러입니다.<sup>[[1]](#references)</sup>
- 1단계(가격 밀기): 공격자는 약 300만 USDT를 플래시 차입한 뒤 스왑해 틱을 약 5000까지 밀어 올렸고, **활성** USDC 잔액을 약 28 wei까지 줄였습니다.<sup>[[1]](#references)</sup>
- 2단계(반올림으로 잔액 소진): 44회의 소액 출금은 `BunniHubLogic::withdraw()`의 내림 반올림을 악용해 LP 지분을 극히 일부만 소각하면서 활성 USDC 잔액을 28 wei에서 4 wei로 줄였습니다(-85.7%). 총 유동성은 약 84.4% 감소했습니다.<sup>[[1]](#references)[[2]](#references)</sup>
- 3단계(유동성 반등 샌드위치 공격): 대규모 스왑으로 틱이 ~839,189(1 USDC ≈ 2.77e36 USDT)로 이동했습니다. 유동성 추정치가 뒤집히며 약 16.8% 증가했고, 공격자는 이로 인해 샌드위치 공격을 감행해 부풀려진 가격에 다시 스왑한 뒤 이익을 얻고 빠져나갔습니다.<sup>[[1]](#references)</sup>
- 사후 분석에서 확인된 수정 사항: 유휴 잔액 업데이트 시 **올림**하도록 변경해 반복적인 소액 출금으로 풀의 활성 잔액이 계속 줄어드는 현상을 방지합니다.<sup>[[1]](#references)</sup>

취약한 코드 행의 간략한 형태(및 사후 분석에서 제시된 수정 사항).<sup>[[1]](#references)</sup>
```solidity
// BunniHubLogic::withdraw() idle balance update (simplified)
uint256 newBalance = balance - balance.mulDiv(shares, currentTotalSupply);
// Fix: round up to avoid cumulative underestimation
uint256 newBalance = balance - balance.mulDivUp(shares, currentTotalSupply);
```

## <span class="translation-source-anchor" id="hunting-checklist"></span>점검 체크리스트

- 풀에서 0이 아닌 훅 주소를 사용하나요? 어떤 콜백이 활성화되어 있나요?
- 사용자 지정 수학을 이용한 스왑별 재분배/리밸런싱이 있나요? 틱/임계값 로직은 어떤가요?
- 나눗셈/mulDiv, Q64.96 변환 또는 SafeCast는 어디에 사용되나요? 반올림 방식이 전체적으로 일관적인가요?
- 경계를 간신히 넘어서 유리한 반올림 분기를 유도하는 Δin을 구성할 수 있나요? 양방향과 exactInput 및 exactOutput 모두를 테스트하세요.
- 훅이 나중에 출금할 수 있는 호출자별 크레딧이나 델타를 추적하나요? 잔여분이 중립화되도록 하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Bunni 익스플로잇 사후 분석(2025년 9월)](https://blog.bunni.xyz/posts/exploit-post-mortem/)
- [2] [Bunni V2 익스플로잇: 전체 해킹 분석](https://www.quillaudits.com/blog/hack-analysis/bunni-v2-exploit)
- [3] [Bunni V2 익스플로잇: 유동성 결함으로 830만 달러 유출(요약)](https://quillaudits.medium.com/bunni-v2-exploit-8-3m-drained-50acbdcd9e7b)
- [4] [Uniswap v4 핵심 백서](https://app.uniswap.org/whitepaper-v4.pdf)
- [5] [Uniswap v4 배경(QuillAudits 연구)](https://www.quillaudits.com/research/uniswap-development)
- [6] [Uniswap v4 핵심의 유동성 메커니즘](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/liquidity-mechanics-in-uniswap-v4-core)
- [7] [Uniswap v4 핵심의 스왑 메커니즘](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/swap-mechanics-in-uniswap-v4-core)
- [8] [Uniswap v4 훅 및 보안 고려 사항](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/uniswap-v4-hooks-and-security)
- [9] [Uniswap v4 핵심 Pool.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/Pool.sol)
- [10] [Uniswap v4 핵심 PoolManager.sol](https://github.com/Uniswap/v4-core/blob/main/src/PoolManager.sol)
- [11] [유니스왑 v4 스왑 매개변수](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolOperation.sol)
- [12] [Uniswap v4 핵심 SqrtPriceMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/SqrtPriceMath.sol)
- [13] [Uniswap v4 핵심 TickMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/TickMath.sol)
- [14] [유니스왑 v4 풀 키](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolKey.sol)

{{#include ../../banners/hacktricks-training.md}}
