# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>블록체인과 암호화폐

{{#include ../../banners/hacktricks-training.md}}

이 장에서는 블록체인 개념과 온체인 보안을 다룹니다. 외부에 노출된 비트코인 피어라면 [비트코인 P2P 서비스 열거](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md)부터 시작하고, 브라우저 프런트엔드, 지갑 연결 또는 오프체인 백엔드라면 [DApp 침투 테스트](../../pentesting-web/dapps-DecentralizedApplications.md)를 사용하세요. 암호화폐 프라이버시 운영과 그 한계는 [암호화폐 프라이버시 장](../../privacy/cryptocurrency-privacy.md)을 참조하세요.

## <span class="translation-source-anchor" id="basic-concepts"></span>기본 개념

- **스마트 계약**은 특정 조건이 충족되면 블록체인에서 실행되는 프로그램으로 정의되며, 중개자 없이 계약 이행을 자동화합니다.
- **탈중앙화 애플리케이션(dApp)** 은 스마트 계약을 기반으로 구축되며, 사용자 친화적인 프런트엔드와 투명하고 감사 가능한 백엔드를 갖춥니다.
- **토큰과 코인**은 서로 구별됩니다. 코인은 디지털 화폐의 역할을 하는 반면, 토큰은 특정 맥락에서 가치나 소유권을 나타냅니다.
  - **유틸리티 토큰**은 서비스에 대한 접근 권한을 부여하고, **증권형 토큰**은 자산 소유권을 나타냅니다.
- **DeFi**는 탈중앙화 금융(Decentralized Finance)을 뜻하며, 중앙 기관 없이 금융 서비스를 제공합니다.
- **DEX**와 **DAO**는 각각 탈중앙화 거래소 플랫폼과 탈중앙화 자율 조직을 가리킵니다.

암호화폐 시장에서 사용하는 현물 주문, 선물, 레버리지, 옵션 용어는 [투자 용어](investment-terms.md)를 참조하세요. 무기한 프로토콜의 펀딩 비율 악용에 대해서는 [무기한 펀딩 비율 악용](perpetual-funding-rate-exploitation.md)을 참조하세요.

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>합의 메커니즘

합의 메커니즘은 블록체인에서 거래 검증이 안전하고 합의된 방식으로 이루어지도록 합니다.

- **작업 증명(PoW)** 은 거래를 검증할 때 연산 능력에 의존합니다.
- **지분 증명(PoS)** 에서는 검증자가 일정량의 토큰을 보유해야 하며, PoW보다 에너지 소비가 적습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>비트코인 핵심 사항

### <span class="translation-source-anchor" id="transactions"></span>거래

비트코인 거래는 주소 간 자금 이체를 수반합니다. 거래는 디지털 서명으로 검증되므로 개인 키 소유자만 이체를 시작할 수 있습니다.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>주요 구성 요소:

- **다중 서명 거래**는 거래를 승인하기 위해 여러 개의 서명이 필요합니다.<sup>[[3]](#references)</sup>
- 거래는 **입력** (자금 출처), **출력** (목적지), **수수료** (채굴자에게 지급), **스크립트** (거래 규칙)로 구성됩니다.

### <span class="translation-source-anchor" id="lightning-network"></span>라이트닝 네트워크

채널 내에서 여러 거래를 수행하고 최종 상태만 블록체인에 브로드캐스트하여 비트코인의 확장성을 높이는 것을 목표로 합니다.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>비트코인 개인정보 보호 문제

**공통 입력 소유권** 및 **UTXO 거스름돈 주소 탐지**와 같은 개인정보 공격은 거래 패턴을 악용합니다. **믹서** 및 **CoinJoin**과 같은 전략은 사용자 간의 거래 연결을 감춰 익명성을 높입니다.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>비트코인을 익명으로 획득하기

현금 거래, 채굴, 믹서 사용 등의 방법이 있습니다. **CoinJoin**은 여러 거래를 섞어 추적을 어렵게 만들고, **PayJoin**은 CoinJoin을 일반 거래처럼 위장해 개인정보 보호를 강화합니다.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>비트코인 개인정보 공격 요약

비트코인 세계에서는 거래의 개인정보 보호와 사용자의 익명성이 우려의 대상이 되는 경우가 많습니다. 공격자가 비트코인의 개인정보 보호를 침해할 수 있는 몇 가지 일반적인 방법을 간략히 살펴보겠습니다.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**공통 입력 소유권 가정**

복잡한 절차가 필요하기 때문에 서로 다른 사용자의 입력이 하나의 거래에 결합되는 경우는 일반적으로 드뭅니다. 따라서 **같은 거래에 포함된 두 입력 주소는 흔히 동일한 소유자의 것으로 간주됩니다**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**UTXO 거스름돈 주소 탐지**

UTXO, 즉 **미사용 거래 출력**은 거래에서 전액 사용되어야 합니다. 그중 일부만 다른 주소로 보내면 나머지는 새로운 거스름돈 주소로 전송됩니다. 관찰자는 이 새 주소가 송신자에게 속한다고 추정할 수 있으며, 이는 개인정보를 침해할 수 있습니다.

### <span class="translation-source-anchor" id="example"></span>예시

이를 완화하려면 믹싱 서비스를 이용하거나 여러 주소를 사용해 소유 관계를 감출 수 있습니다.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**소셜 네트워크 및 포럼에 노출**

사용자는 때때로 온라인에 비트코인 주소를 공유하며, 이로 인해 **주소와 소유자를 쉽게 연결할 수 있습니다**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**거래 그래프 분석**

거래를 그래프로 나타내면 자금 흐름을 바탕으로 사용자 간의 잠재적 연관성을 드러낼 수 있습니다.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**불필요한 입력 휴리스틱(최적 거스름돈 휴리스틱)**

이 휴리스틱은 입력과 출력이 여러 개인 거래를 분석하여 어떤 출력이 송신자에게 돌아가는 거스름돈인지 추측하는 데 기반합니다.

### <span class="translation-source-anchor" id="example-1"></span>예시

```bash
2 btc --> 4 btc
3 btc     1 btc
```

입력을 더 추가해 거스름돈 출력이 단일 입력보다 커지면 휴리스틱을 혼란스럽게 만들 수 있습니다.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**강제 주소 재사용**

공격자는 이전에 사용된 주소로 소액을 보낼 수 있습니다. 수신자가 향후 거래에서 이 금액을 다른 입력과 합쳐 주소 간의 연결이 드러나기를 기대하는 것입니다.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>올바른 지갑 사용 방식

지갑은 이러한 프라이버시 유출을 방지하기 위해 이미 사용된 빈 주소에서 받은 코인을 사용하지 않아야 합니다.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**기타 블록체인 분석 기법**

- **정확한 결제 금액:** 거스름돈이 없는 거래는 같은 사용자가 소유한 두 주소 간의 거래일 가능성이 높습니다.
- **반올림된 금액:** 거래 금액이 반올림된 수치라면 결제일 가능성이 높으며, 반올림되지 않은 출력은 거스름돈일 가능성이 높습니다.
- **지갑 지문 분석:** 지갑마다 고유한 거래 생성 패턴이 있으므로, 분석가는 사용된 소프트웨어와 거스름돈 주소를 식별할 수 있습니다.
- **금액 및 시간 상관관계:** 거래 시간이나 금액을 공개하면 거래를 추적할 수 있습니다.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**트래픽 분석**

네트워크 트래픽을 모니터링하면 공격자가 거래나 블록을 IP 주소와 연결해 사용자의 프라이버시를 침해할 수 있습니다. 특히 한 주체가 다수의 비트코인 노드를 운영하는 경우 거래 모니터링 능력이 더욱 커집니다.

## <span class="translation-source-anchor" id="more"></span>더 보기

프라이버시 공격 및 방어에 관한 종합적인 목록은 [Bitcoin Wiki의 비트코인 프라이버시](https://en.bitcoin.it/wiki/Privacy)를 참조하세요.

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>익명 비트코인 거래

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>익명으로 비트코인을 얻는 방법

- **현금 거래**: 현금으로 비트코인 구매.
- **현금 대안**: 기프트 카드를 구매한 뒤 온라인에서 비트코인과 교환.
- **채굴**: 비트코인을 얻는 가장 프라이버시를 잘 보호하는 방법은 채굴입니다. 특히 혼자 채굴하는 것이 좋습니다. 채굴 풀은 채굴자의 IP 주소를 알 수도 있기 때문입니다. [채굴 풀 정보](https://en.bitcoin.it/wiki/Pooled_mining)
- **절도**: 이론적으로는 비트코인을 훔치는 것도 익명으로 비트코인을 얻는 방법일 수 있지만, 불법이며 권장하지 않습니다.

## <span class="translation-source-anchor" id="mixing-services"></span>믹싱 서비스

믹싱 서비스를 이용하면 **비트코인을 보내고** **대신 다른 비트코인을 받을** 수 있어 원래 소유자를 추적하기 어렵습니다. 하지만 서비스가 기록을 남기지 않고 실제로 비트코인을 돌려줄 것이라는 신뢰가 필요합니다. 비트코인 카지노도 대안적인 믹싱 방법입니다.

## CoinJoin

**CoinJoin**은 여러 사용자의 거래를 하나로 합쳐 입력과 출력을 서로 연결하기 어렵게 만듭니다. 효과적이기는 하지만 입력과 출력의 크기가 고유한 거래는 여전히 추적될 가능성이 있습니다.

CoinJoin을 사용했을 가능성이 있는 거래의 예로는 `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` 및 `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`가 있습니다.

자세한 내용은 [CoinJoin](https://coinjoin.io/en)을 참조하세요. 입금과 이후 출금을 분리하는 이더리움 스마트 계약 믹서를 알아보려면 [Tornado Cash](https://tornado.cash)를 참조하세요.

## PayJoin

CoinJoin의 변형인 **PayJoin** (또는 P2EP)은 두 당사자(예: 고객과 가맹점) 간의 거래를 일반 거래처럼 위장하며, CoinJoin의 특징인 동일한 금액의 출력은 사용하지 않습니다. 이로 인해 이를 탐지하기가 매우 어려워지며, 거래 감시 기관이 사용하는 공통 입력 소유권 휴리스틱이 무효화될 수 있습니다.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

위와 같은 거래는 PayJoin일 수 있으며, 일반적인 비트코인 거래와 구별되지 않으면서 개인정보 보호를 강화합니다.

**PayJoin의 활용은 기존 감시 방식을 크게 교란할 수 있어**, 거래 프라이버시를 추구하는 데 유망한 발전입니다.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>암호화폐 프라이버시를 위한 모범 사례

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**지갑 동기화 기법**

프라이버시와 보안을 유지하려면 지갑을 블록체인과 동기화하는 것이 중요합니다. 두 가지 방법이 대표적입니다.

- **풀 노드**: 전체 블록체인을 다운로드하면 풀 노드가 최대한의 프라이버시를 보장합니다. 지금까지 발생한 모든 거래가 로컬에 저장되므로, 공격자가 사용자가 어떤 거래나 주소에 관심이 있는지 알아낼 수 없습니다.
- **클라이언트 측 블록 필터링**: 이 방법은 블록체인의 모든 블록에 대한 필터를 생성하여, 네트워크 관찰자에게 구체적인 관심사를 노출하지 않고도 지갑이 관련 거래를 식별할 수 있게 합니다. 경량 지갑은 이러한 필터를 다운로드하고, 사용자의 주소와 일치하는 항목을 찾은 경우에만 전체 블록을 가져옵니다.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**익명성을 위한 Tor 활용**

비트코인은 피어 투 피어 네트워크에서 작동하므로, IP 주소를 숨기고 네트워크와 상호 작용할 때 프라이버시를 강화하려면 Tor를 사용하는 것이 좋습니다.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**주소 재사용 방지**

프라이버시를 지키려면 거래마다 새 주소를 사용하는 것이 중요합니다. 주소를 재사용하면 거래가 동일한 주체와 연결되어 프라이버시가 침해될 수 있습니다. 최신 지갑은 설계상 주소 재사용을 방지합니다.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**거래 프라이버시 전략**

- **여러 거래로 나누기**: 결제를 여러 거래로 나누면 거래 금액을 감출 수 있어 프라이버시 공격을 막을 수 있습니다.
- **잔돈 출력 회피**: 잔돈 출력을 만들지 않는 거래를 선택하면 잔돈 탐지 방식을 교란해 프라이버시를 강화할 수 있습니다.
- **여러 잔돈 출력**: 잔돈을 피할 수 없다면 잔돈 출력을 여러 개 생성하여 프라이버시를 개선할 수 있습니다.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**모네로: 익명성의 등대**

모네로는 거래 프라이버시를 우선시하도록 설계되었습니다.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**이더리움: 가스와 거래**

## <span class="translation-source-anchor" id="understanding-gas"></span>**가스 이해하기**

가스는 이더리움에서 작업을 실행하는 데 필요한 연산량을 측정하는 단위이며, **gwei**로 가격이 책정됩니다. 예를 들어, 2,310,000 gwei(또는 0.00231 ETH)의 비용이 드는 거래에는 가스 한도와 기본 수수료가 적용되며, 검증자가 거래를 포함하도록 유도하는 우선 수수료도 포함됩니다. 사용자는 최대 수수료를 설정해 과도한 비용을 내지 않도록 할 수 있으며, 초과분은 환불됩니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**트랜잭션 실행**

이더리움 트랜잭션에는 발신자와 수신자가 있으며, 둘 다 사용자 주소이거나 스마트 계약 주소일 수 있습니다. 트랜잭션에는 수수료가 필요하며 블록에 포함되어야 합니다. 트랜잭션의 필수 정보에는 수신자, 발신자의 서명, 값, 선택적 데이터, 가스 한도 및 수수료가 포함됩니다. 특히 발신자 주소는 서명으로부터 추론되므로 트랜잭션 데이터에 포함할 필요가 없습니다.<sup>[[4]](#references)</sup>

이러한 관행과 메커니즘은 개인정보 보호와 보안을 우선시하면서 암호화폐를 이용하려는 모든 사람에게 기본이 됩니다.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>가치 중심 Web3 레드팀 테스트

- 가치가 있는 구성 요소(서명자, 오라클, 브리지, 자동화)를 목록화하여 누가 자금을 이동할 수 있고 어떤 방식으로 이동하는지 파악합니다.
- 각 구성 요소를 관련 MITRE AADAPT 전술에 매핑하여 권한 상승 경로를 드러냅니다.
- 플래시 론/오라클/자격 증명/크로스체인 공격 체인을 리허설하여 영향을 검증하고 악용 가능한 사전 조건을 문서화합니다.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Web3 서명 워크플로 손상

- 지갑 UI의 공급망 변조는 서명 직전에 EIP-712 페이로드를 변경해 유효한 서명을 탈취하고, 이를 통해 delegatecall 기반 프록시를 장악할 수 있습니다(예: Safe masterCopy의 슬롯 0 덮어쓰기).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>계정 추상화(ERC-4337)

- 스마트 계정의 일반적인 실패 유형에는 `EntryPoint` 접근 제어 우회, 서명되지 않은 가스 필드, 상태 변경을 수반하는 검증, ERC-1271 재전송 공격, 검증 후 되돌리기를 통한 수수료 탈취가 포함됩니다.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>스마트 계약 보안

- 테스트 스위트의 사각지대를 찾기 위한 변이 테스트:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>ZK 증명 / zkVM 게스트 무결성

증명자가 주장을 입증하기 위해 **zkVM**이나 애플리케이션별 증명 회로를 사용하는 경우, 검증자는 **게스트 프로그램이 작성된 대로 실행되었다는 것**만 알 수 있습니다. 게스트에 **안전하지 않은 역직렬화**, **정의되지 않은 동작** 또는 **의미론적 제약 조건의 누락**이 있다면, 악의적인 증명자는 증명은 검증되지만 **공개 메트릭이나 주장된 불변 조건은 거짓인** 증명을 생성할 수 있습니다.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>증명 게스트 내부의 안전하지 않은 역직렬화

- 증명으로 숨겨져 있더라도 비공개 증인/회로 바이트를 **신뢰할 수 없는 공격자 입력**으로 취급합니다.
- 바이트가 별도의 경로를 통해 이미 검증된 경우가 아니라면 `rkyv::access_unchecked`와 같은 검사 없는 헬퍼를 사용해 역직렬화하지 마세요.
- 신뢰할 수 없는 직렬화 데이터에서 읽은 열거형 판별자, 상대 포인터, 길이 및 인덱스는 제어 흐름이나 메모리 접근에 영향을 주기 전에 검증해야 합니다.

실용적인 감사 패턴:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

`op.kind`와 같은 필드가 열거형이고 공격자가 **범위를 벗어난 판별자**를 주입할 수 있다면, 해당 값을 사용하는 모든 후속 `match`가 의심 대상이 됩니다.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>점프 테이블 / UB 카운터 우회

Rust가 큰 `match`를 **점프 테이블**로 변환하면, 유효하지 않은 enum 판별값으로 인해 **정의되지 않은 제어 흐름**이 발생할 수 있습니다. 위험한 패턴은 다음과 같습니다.<sup>[[7]](#references)[[9]](#references)</sup>

1. 한 `match`는 **보안에 중요한 카운터/제약 조건**을 업데이트합니다.
2. 두 번째 `match`는 **실제 명령어 의미**를 실행합니다.
3. 범위를 벗어난 판별값이 첫 번째 점프 테이블을 지나쳐 인덱싱되어 두 번째 점프 테이블에 연결된 코드에 도달합니다.

결과적으로 연산은 실행되지만 계수 경로는 건너뜁니다. zkVM에서는 이로 인해 더 적은 게이트, 더 적은 고비용 연산 또는 기타 제한된 리소스를 허위로 보고하는 불가능한 지표의 증명을 위조할 수 있습니다.

검토 체크리스트:

- 증인/비공개 입력에서 역직렬화되는 공격자 제어 enum을 찾아보세요.
- 동일한 opcode/kind 필드에 대해 반복되는 `match` 문을 살펴보세요.
- `unsafe` + 검증 없는 역직렬화 + 대규모 opcode 디스패치가 결합된 경우 고위험으로 간주하세요.
- 필요하면 생성된 바이너리를 리버스 엔지니어링하세요. 점프 테이블의 배치가 소스 코드보다 더 중요할 수 있습니다.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>가역/특수화 인터프리터에서의 의미론적 제약 누락

메모리 안전성만 검증하지 말고, 증명으로 강제하려는 **의미론적 규칙**도 검증하세요.

가역/양자 유사 명령어 집합에서는 서로 달라야 하는 피연산자가 실제로 서로 다르도록 제약하세요. Toffoli/CCX 유사 연산이 다음처럼 구현된 경우:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

게스트가 다음을 거부하지 않으면 안전하지 않게 됩니다:

```text
op.q_control1 == op.q_control2 == op.q_target
```

이 경우 전이는 다음과 같이 축약됩니다:

```text
q = q ^ (q & q) = 0
```

이로 인해 **결정적 재설정 프리미티브**가 만들어져 가역성 가정이 깨지고, 의도하지 않은 더 저렴한 계산이 가능해집니다. 리소스 사용량을 증명하는 증명 시스템에서는 공격자가 검증자가 강제한다고 믿는 비용 모델을 우회하면서 기능 검사를 통과할 수 있습니다.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>제약이 부족한 증명자 어드바이스와 모듈러 산술

**어드바이스/증인 스택에서 불러온 값은 증명자가 제어합니다**. 사전 계산된 몫, 나머지, 역원 또는 힌트라고 설명되어 있더라도 마찬가지입니다. 증명은 증인이 구현된 제약 조건을 만족한다는 사실만 확립합니다. 제약 조건에서 타입, 범위 또는 표준 형식 검사를 누락했다면 의도한 계산을 확립하지는 못합니다.<sup>[[13]](#references)</sup>

감소 또는 유클리드 나눗셈 헬퍼를 검토할 때는 최종 뺄셈이나 곱셈만 보지 말고 정수 관계 전체를 감사하세요. `q`와 `r`의 모든 림은 선언된 비트 폭으로 제한되어야 하고, 복원식 `x = q * m + r`은 의도된 정수 표현에서 성립해야 하며, 정규 범위 `0 <= r < m`도 강제되어야 합니다. 값을 더 좁은 `u32`/`u64` 명령어에 전달하기 **전에** 검증하세요. 좁은 연산을 수행해도 원래 필드 원소나 멀티림 값이 기대한 타입이었음이 소급해서 증명되지는 않습니다.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Miden의 `mod_12289` 실패는 이 익스플로잇 패턴을 보여 줍니다. 몫은 2림 64비트 값으로 검사했지만, 어드바이스에서 제공된 나머지는 동등한 검증 없이 `u32overflowing_sub`에 전달되었습니다. 악의적인 증명자는 유효하지 않은 몫/나머지 값을 서로 조정해 구현된 뺄셈 제약은 계속 만족시키면서 절차가 수학적으로 올바르지 않은 나머지를 반환하게 할 수 있었습니다. 이 결과는 Falcon 검증에 사용되므로, 이 건전성 실패는 단순히 잘못된 산술 결과를 내는 데 그치지 않고 위조된 권한 부여 서명으로 이어질 수 있었습니다.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>암묵적 스택을 사용하는 암호화 가상 머신 감사

스택 언어는 피연산자를 드러내지 않으므로, 먼저 각 스택 입력값과 출력값이 출처 정보가 포함된 표현식이 되도록 명령어를 IR로 변환합니다. 그런 다음 보수적인 분석 파이프라인에서 다음을 수행할 수 있습니다.<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. 호출 그래프를 구성하고 프로시저의 입력/출력 스택 효과를 추론합니다.
2. 지원되는 명령어를 기호적으로 실행하고 제어 흐름을 SSA/구조화된 표현식으로 변환합니다.
3. `Unknown`, `ProvenU32`, `Bool` 같은 추상적 사실, 값의 출처 정보, 로컬 변수 초기화 여부를 고정점에 도달할 때까지 전파합니다.
4. 조언에서 파생된 값이 **모든** 진입 경로에서 정제 과정을 거치지 않은 채 형식 지정 산술이나 0이 아닌 값이 필요한 싱크에 도달하면 이를 표시합니다.
5. 선언된 시그니처와 추론된 시그니처를 비교하고, 모든 종료 지점에서 호출자가 소유한 스택 값이 보존되는지 확인합니다.

알 수 없는 시그니처나 지원되지 않는 구문은 정상으로 판정하지 말고 **분석 공백**으로 취급합니다. 동적 호출, 스택 중립적이지 않은 반복문, 스택 효과가 서로 다른 분기는 스택 슬롯을 신뢰성 있게 추적하는 일을 불가능하게 만들 수 있습니다. 더 안전한 디컴파일러는 그럴듯하지만 부정확한 의사 코드를 출력하는 대신 이러한 사례를 거부하거나 표시합니다.<sup>[[10]](#references)[[13]](#references)</sup>

제어 흐름이 합류하는 지점에서는 모든 선행 경로에서 유지되는 속성만 보존합니다(예: `ProvenU32 join Unknown = Unknown`). 또한 고정점 수렴과 반복 횟수 제한 도달을 구분해야 합니다. 진단이 없다는 사실을 모든 표현된 실행이 해당 속성을 만족한다는 증거로 삼을 수 있는 것은 수렴한 건전한 과대 근사 분석뿐입니다.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>증명 의무를 이용해 숨겨진 전제 조건 드러내기

명령어 집합이 작은 경우 프로시저를 실행 가능한 형식 VM 모델로 변환하고 결과와 전체 스택 변환을 모두 증명합니다. 정리는 종료, 형식이 지정된 입력, 예상 출력 접두부, 그리고 변경되지 않은 호출자 스택의 보존을 다뤄야 합니다. 증명만큼 정리의 진술도 세심하게 감사해야 합니다. 커널은 실수로 약화된 주장의 증명도 검증할 수 있습니다.<sup>[[12]](#references)[[13]](#references)</sup>

예상치 못한 가설은 유용한 발견입니다. Miden 검토에서 64비트 오른쪽 회전에 대한 증명에는 `shift mod 32 != 0`이 필요했습니다. 이를 통해 시프트가 32의 배수일 때 큰 입력에서 실패하는 경계 사례가 드러났습니다. 또 다른 증명에서는 256비트 `wrapping_mul`이 호출자가 소유한 스택 값을 버리는 것으로 나타났습니다. 발견한 경계 사례를 테스트에 추가한 다음, 추가 가정을 묵인하지 말고 구현을 수정하거나 공개 전제 조건을 의도적으로 강화합니다.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>ZK 시스템에서 테스트할 항목

- 형식이 잘못된 증인/비공개 입력 인코딩을 사용해 게스트 파서를 모두 퍼즈 테스트합니다.
- 연산 코드 디스패치 전에 열거형 값의 범위를 검사하는지 확인합니다.
- 피연산자 별칭 및 기타 유효하지 않은 명령어 형식에 대한 의미 검사를 추가하세요.
- 모든 조언/증인 소스에서 각 형식 지정 산술 싱크까지의 흐름을 추적하고, 모든 경로에서 검증이 수행되도록 하세요.<sup>[[11]](#references)[[13]](#references)</sup>
- 비정규 림, 범위를 벗어난 나머지 값, 경계 시프트 횟수로 산술 헬퍼를 테스트하세요.<sup>[[12]](#references)[[13]](#references)</sup>
- 모든 반환 지점에서 스택 높이와 프로시저에 선언된 인수 아래에 있는 값의 보존 여부를 검증하세요.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- 보고된/공개 카운터를 독립적인 참조 구현과 비교하세요.
- 게스트 프로그램에 버그가 있으면 유효한 증명으로도 **잘못된 명제**를 증명할 수 있다는 점을 기억하세요.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>상태 종속 권한 부여

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>디파이/AMM 악용

DEX와 AMM의 실제 악용(유니스왑 v4 훅, 반올림/정밀도 악용, 플래시 론으로 임계값을 넘도록 증폭한 스왑)을 조사하는 경우 다음을 확인하세요:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

가상 잔액을 캐시하고 `supply == 0`일 때 오염될 수 있는 다중 자산 가중 풀에 대해서는 다음을 살펴보세요:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [지분 증명 - 위키백과](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [공개 키 및 개인 키 설명 - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [다중 서명 트랜잭션이란 무엇인가요? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [트랜잭션 | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [가스와 수수료 | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [프라이버시 - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Google의 영지식 양자 암호분석 증명을 무력화하다](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [양자 취약점으로부터 타원 곡선 암호화폐 보호: 자원 추정 및 완화책(패치 버전)](https://arxiv.org/abs/2603.28846v2)
- [9] [Trail of Bits 개념 증명 저장소](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [MASM 디컴파일러 아키텍처](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [MASM 정적 분석 엔진](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [MASM-Lean 모델 및 정확성 증명](https://github.com/trailofbits/masm-lean)
- [13] [(충분히 좋은) AI 시대의 감사](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
