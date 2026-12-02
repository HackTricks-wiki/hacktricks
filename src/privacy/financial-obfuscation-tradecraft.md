# <span class="translation-source-anchor" id="금융-난독화-tradecraft"></span><span class="translation-source-anchor" id="financial-obfuscation-tradecraft"></span>금융 거래 난독화 기법

{{#include ../banners/hacktricks-training.md}}

결제 프라이버시는 결제 브랜드의 문제가 아니라 귀속 추적의 문제입니다. 자금이 획득되고, 이동하고, 환전되고, 사용되고, 전달되는 과정에서 작전의 흔적이 남습니다. 공개 블록체인 주소는 가명으로 남을 수 있지만, 거래소, 카드 발급사, 가맹점, 모바일 기기 또는 배송 현장의 카메라가 그 주소를 사용한 사람을 식별할 수 있습니다.

이 페이지에서는 방어자가 금융 난독화 패턴을 알아볼 수 있도록 사이버 범죄 및 국가 연계 작전에서 사용되는 패턴을 설명합니다. **자금 세탁, 제재 회피, 허위 신원 사용 또는 KYC 우회 절차는** 제공하지 않습니다.

## <span class="translation-source-anchor" id="엔드투엔드-가치-그래프"></span><span class="translation-source-anchor" id="the-end-to-end-value-graph"></span>종단 간 자금 흐름 그래프

```text
funding source -> acquisition -> transfer/layering -> conversion -> merchant/host -> delivery/use
      |              |                |                 |             |
 bank/account     KYC/P2P          blockchain         VASP/OTC    service + device
```

행위자는 어느 관찰자도 양쪽 끝을 모두 볼 수 없도록 하려 합니다. 수사관은 반대로 합니다. 각 경계의 기록을 보존하고, 시간/가치/수수료를 정규화한 다음, 서로 다른 페르소나가 동일한 조력자, 기기, 계정, 가맹점 또는 목적지를 재사용하는 **재수렴 지점**을 식별합니다.

## <span class="translation-source-anchor" id="instruments-and-their-real-observers"></span>수단과 실제 관찰자

| 수단 | 가맹점/대중에게 숨겨지는 정보 | 여전히 볼 수 있는 주체 |
|---|---|---|
| 발급사 가상 카드/토큰 | 실제 카드 번호 | 발급사, 네트워크/토큰 제공업체, 지갑, 가맹점 계정 및 배송 시스템 |
| 선불/기프트 가치 | 일반 구매 시의 법적 이름(경우에 따라) | 소매업체/결제 레일, 활성화/사용 서비스, 카메라, 기기 및 배송 |
| 현금 | 공개 원장 및 원격 발급사 | 거래 상대방, 카메라, 해당하는 경우 인출/일련번호 관리 시스템, 수색 현장 |
| Bitcoin/새 주소 | 직접적인 법적 이름 | 모든 블록체인 관찰자, 지갑/네트워크 피어, 취득/현금화 서비스 |
| CoinJoin/PayJoin | 단순한 공통 입력/결제 휴리스틱 | 공개 거래, 코디네이터/피어/네트워크 메타데이터, 이후의 소비 행태 |
| 프라이버시 코인 | 프로토콜에 따라 공개 발신자/수신자/금액 | 취득/현금화, 지갑 엔드포인트, 네트워크 관찰자 및 거래 상대방 |
| 중앙화 믹서 | 직접적인 입금-출금 연결 | 믹서 운영자/로그, 블록체인 입출금 세트 및 거래 상대방 |
| 크로스체인 브리지/스왑 | 한 체인에서의 연속성 | 양쪽 체인, 브리지/스왑 서비스, 타이밍/가치 및 유동성 제약 |
| OTC/P2P 브로커 | 경우에 따라 직접적인 거래소 계정 | 브로커, 통신, 은행/현금 이동, 거래 상대방 및 기기 |

## <span class="translation-source-anchor" id="cards-prepaid-value-nominees-and-mules"></span>카드, 선불 가치, 명의 대여자 및 자금 운반책

### <span class="translation-source-anchor" id="virtual-and-masked-cards"></span>가상 카드 및 마스킹 카드

발급사는 특정 가맹점에만 사용되거나 일회용인 카드 번호를 만들 수 있습니다. 이렇게 하면 가맹점에 노출되는 정보와 여러 가맹점에서 같은 번호를 재사용하는 일을 줄일 수 있습니다. 발급사는 여전히 해당 번호를 고객, 자금 계정, 기기, IP 및 거래에 연결합니다. 청구 내역 표시, 가맹점 계정, 배송 주소 및 브라우저 데이터도 계속 연결될 수 있습니다.

“이름 없는” 카드라는 마케팅 문구가 익명 결제를 의미하지는 않습니다. 규제 대상 발급사와 유통업체는 신원 확인을 하고, 기록을 보관하며, 지역/금액 한도를 부과하고, 법적 절차에 대응할 수 있습니다. 도난된 신원 정보를 사용해 카드를 얻으면 신원 도용이 추가될 뿐, 발급사/기기/가맹점의 텔레메트리가 제거되는 것은 아닙니다.

### <span class="translation-source-anchor" id="prepaid-and-gift-value"></span>선불 및 기프트 가치

선불 카드와 기프트 코드는 이후의 사용과 최초 결제 수단을 분리하지만, 구매, 활성화, 잔액 조회 및 사용 이벤트가 발생하는 번호가 지정된 객체를 만듭니다. 중요한 패턴으로는 대량 구매, 통제 기준액을 약간 밑도는 액면가를 반복적으로 구매하는 행위, 먼 곳에서 빠르게 사용하는 행위, 하나의 기기로 여러 잔액을 확인하는 행위, 또는 여러 카드가 하나의 가맹점/계정으로 모이는 경우가 있습니다.

### <span class="translation-source-anchor" id="nominees-money-mules-and-merchant-fronts"></span>명의 대여자, 자금 운반책 및 위장 가맹점

명의 대여자나 자금 운반책은 운영자와 서비스 사이에 놓이는 계정과 법적 신원을 제공합니다. 네트워크는 모집책, 계정 소유자, 결제 처리업체, 페이퍼 가맹점 및 현금화 브로커를 여러 단계로 연결할 수 있습니다. 이렇게 하면 거리가 생기지만, 각 참여자는 통신 기록, 수수료, 행태상의 불일치, 그리고 수사에 협조할 가능성이 있는 증인을 추가합니다. 위장 회사는 설립, 세금, 은행, 이사, 송장, 호스팅 및 배송 기록을 더합니다.

방어자는 기기/IP 공유, 수취인 재사용, 지리적 위치의 모순, 계정 이력에 맞지 않는 거래 속도, 순환 이체, 서로 무관한 여러 발신자가 한곳으로 모이는 현상, 즉각적인 후속 이동을 조사해야 합니다. 명의가 등록된 계정 소유자가 통제 행위자라고 단정하지 마세요. 역할을 판별해야 하는 노드로 취급하세요.

## <span class="translation-source-anchor" id="public-chain-transaction-obfuscation-patterns"></span>공개 체인 거래 난독화 패턴

### <span class="translation-source-anchor" id="address-rotation-and-coin-control"></span>주소 순환 및 코인 제어

모든 수령마다 새 주소를 만들면 단순한 주소 재사용은 방지할 수 있지만, 공통 입력, 잔돈 식별, 정확한 금액/시간 및 이후의 통합을 통해 거래들이 여전히 같은 소유 주체로 연결될 수 있습니다. **코인 제어**를 사용하면 지갑이 사용할 출력을 선택해 여러 구획을 하나로 연결하지 않도록 할 수 있습니다. 이는 위생을 개선하지만, 이미 공개된 연결을 제거할 수는 없습니다.

### <span class="translation-source-anchor" id="peel-chains"></span>필 체인

필 체인은 큰 잔액을 반복적으로 소비해 더 적은 금액을 외부로 보내고 나머지를 새 주소로 돌려보냅니다:

```text
100 -> payment 3 + change 97
 97 -> payment 4 + change 93
 93 -> payment 2 + change 91 -> ...
```

주소는 매 단계마다 바뀌지만, 가치의 연속성, 거래 간격, 거래 구조를 보면 흔히 식별 가능한 연결 고리가 형성됩니다. 합법적인 거래소의 핫 월렛도 비슷하게 작동할 수 있으므로, 귀속 판단에는 서비스 및 맥락에 관한 증거가 필요합니다. DOJ는 북한 연계 자산 몰수 사건에서 필 체인 분석을 활용한 바 있습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="structuring-및-fan-outfan-in"></span><span class="translation-source-anchor" id="structuring-and-fan-outfan-in"></span>구조화 및 팬아웃/팬인

- **팬아웃:** 조사 업무량을 늘리거나 병렬 환전을 준비하기 위해 하나의 출처에서 여러 주소로 자금을 나눕니다.
- **팬인:** 여러 출처의 자금을 하나의 수집 주소로 통합하여 공동 통제 또는 서비스 이용 정황을 드러냅니다.
- **구조화:** 검토 기준액을 피하거나 일반적인 거래량에 섞이기 위해 반복적으로 소액을 이체합니다.
- **혼합:** 불법 자금과 무관한 자금이 월렛, 풀 또는 서비스에서 함께 섞여 단순 비례 방식의 주장을 신뢰하기 어렵게 만듭니다.

그래프의 형태는 단서이지 증거가 아닙니다. 분석가는 수수료, UTXO/계정 모델, 서비스의 작동 방식, 잔돈 처리 관행을 고려해야 합니다.

### <span class="translation-source-anchor" id="coinjoin-and-payjoin"></span>CoinJoin 및 PayJoin

일반적인 CoinJoin에서는 여러 참여자가 협력적 거래에 입력을 제공하고 출력을 받으며, 출력 금액은 대개 동일한 액면가로 설정됩니다. 이 방식은 한 거래의 모든 입력과 출력에 소유자가 한 명뿐이라는 가정을 깨뜨립니다. 익명성 집합은 참여자 수와 이후의 행위에 따라 제한됩니다. 금액이 다른 잔돈, 오염된 잔돈, 통합 또는 알려진 서비스를 거치는 행위가 있으면 연결 고리가 다시 드러날 수 있습니다.

PayJoin은 일반적인 결제를 수정하여 지급인과 수취인 모두 입력을 제공하도록 하며, 이를 통해 해당 거래에서 흔히 쓰이는 입력 공동 소유 휴리스틱을 직접 무효화합니다. 이는 주로 결제 프라이버시 프로토콜이지, 대량 자금 세탁 서비스가 아닙니다. 탐지 시 모든 입력의 공동 소유를 단정하지 말고, 잘못된 클러스터를 강제로 만들기보다 불확실성을 명시해야 합니다.

### <span class="translation-source-anchor" id="centralized-mixers-및-tumblers"></span><span class="translation-source-anchor" id="centralized-mixers-and-tumblers"></span>중앙화된 믹서 및 텀블러

중앙화된 믹서는 예치금을 받고 수수료와 대기 시간을 적용한 뒤, 풀링된 준비금에서 다른 코인을 지급합니다. 프라이버시는 풀의 규모, 출금 정책, 로그, 운영자의 정직성, 압수에 대한 저항력에 달려 있습니다. 입출금 시점 및 금액 분석, 예치 주소, 서비스 월렛 클러스터링, 기록을 통해 가능한 범위를 좁힐 수 있습니다. 운영자는 자금을 훔치거나 완전한 매핑 정보를 보관할 수 있습니다.

법적 위험은 상당하며 관할권에 따라 다릅니다. ChipMixer, Samourai Wallet, Tornado Cash의 개발자 및 운영자를 상대로 한 DOJ 사건과 변화하는 제재 관련 소송은 프로토콜, 수탁, 통제 및 자금 송금 사실이 중요하다는 점을 보여줍니다. “탈중앙화”와 같은 명칭은 법적 결론이 아닙니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="cross-chain-hopping-swaps-및-bridges"></span><span class="translation-source-anchor" id="cross-chain-hopping-swaps-and-bridges"></span>체인 간 이동, 스왑 및 브리지

체인 간 이동은 자산을 환전하거나 브리지를 통해 이동시킵니다. 이 과정에서 단일 원장에 대한 조회는 끊기지만 경제적 연속성은 유지됩니다:

```text
chain A deposit -> bridge/swap event -> chain B issuance/withdrawal
        t0, amount A                    t1, amount B - fees
```

분석가들은 브리지 컨트랙트/서비스 입금 주소, 거래 순서, 시간 범위, 환율, 수수료, 유동성, 고유 금액을 연계합니다. 반복적인 스왑은 모호성을 키울 수 있지만, 제공업체/API/지갑 텔레메트리도 추가됩니다. FATF는 의심스러운 정황과 결합된 경우 체인 호핑, 믹서, P2P 서비스, 익명성 강화 통화를 위험 지표로 구체적으로 지목합니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="nfts-gambling-and-merchant-purchases"></span>NFT, 도박 및 가맹점 구매

자전거래 또는 공모에 의한 NFT 거래는 자금에 겉보기상 판매 내역을 부여할 수 있고, 도박은 입금을 출금으로 바꿀 수 있으며, 상품은 디지털 가치를 재판매 가능한 재고로 전환할 수 있습니다. 이러한 경로에는 마켓플레이스 계정, 창작자/로열티 연결 관계, 워시 트레이딩 그래프, 배당률/플레이 기록, 기기 로그, 배송 및 재판매 증거가 남습니다. 손실이나 수수료가 발생했다고 해서 자금 출처가 사라졌다는 증거는 아닙니다.

## <span class="translation-source-anchor" id="privacy-preserving-cryptocurrencies"></span>프라이버시 보호 암호화폐

프라이버시 프로토콜은 기술적으로 서로 다릅니다.

- **Monero**는 일회용 주소, 링 서명, 기밀 금액을 사용하여 공개적으로 확인할 수 있는 송신자/수신자/금액 정보를 줄입니다. 네트워크 관찰, 지갑 침해, 취득/환전 경로, 거래 상대방 기록은 이러한 온체인 보호 범위 밖에 남습니다.
- **Zcash의 shielded pool**은 shielded 트랜잭션을 사용할 때 송신자, 수신자, 금액을 숨길 수 있습니다. transparent 주소와 풀 간 전환은 여전히 공개되며, 사용 패턴은 실질적인 익명성 집합에 영향을 줍니다.
- **Bitcoin**은 기본적으로 투명합니다. 새 주소, CoinJoin, PayJoin, Lightning은 특정 연결 관계에 대한 가정을 바꾸지만 모든 계층을 비공개로 만들지는 않습니다.

프라이버시 기술은 정당한 안전 및 상업적 용도로 쓰입니다. 수사 관점에서는 원장이 제공하는 정보가 줄어들수록 엔드포인트, 서비스, 네트워크, 사람에 관한 증거가 더 중요해집니다. 프라이버시 보호 프로토콜을 선택했다는 사실만으로 범죄라고 추정해서는 안 됩니다.

## <span class="translation-source-anchor" id="dprk-multi-layer-case-model"></span>DPRK 다층 사례 모델

공개된 DOJ 혐의 주장과 몰수 조치에는 하나의 수법이 아니라 여러 단계가 결합된 절차가 설명되어 있습니다.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

1. 근로자들은 가짜/도난 신원 자료와 VPN을 이용해 원격 일자리를 얻었습니다.
2. 고용주들은 스테이블코인을 포함한 암호화폐로 대금을 지급했습니다.
3. 자금은 더 작은 금액으로 이동하고, 체인이나 토큰을 넘나들고, NFT를 매입하거나 혼합되었습니다.
4. 다른 도난 자금은 믹서로 유입되었습니다.
5. OTC 트레이더와 페이퍼 컴퍼니는 가치를 법정화폐 지급이나 상품으로 전환했습니다.
6. 반복적으로 등장하는 조력자, 계정, 블록체인 경로를 통해 수사관들은 각 단계를 다시 연결할 수 있었습니다.

재무부는 Lazarus가 Axie Infinity/Ronin 탈취 자금 일부를 처리하는 데 Blender.io를 사용했다고 밝혔으며, FBI는 주소를 공개하고 브리지, 거래소, RPC 운영자, 분석 업체에 이후 TraderTraitor 탈취와 연계된 자금을 차단할 것을 촉구했습니다.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

교훈은 양방향입니다. 국가 행위자들은 일반적인 상업/범죄 서비스를 이용하며, 이름을 처음에는 알 수 없더라도 공개 블록체인을 통해 방어 측은 자금의 흐름을 추적할 수 있습니다.

## <span class="translation-source-anchor" id="detection-workflow"></span>탐지 워크플로

1. **원시 트랜잭션 식별자와 기록을 보존합니다.** 스크린샷과 반올림된 법정화폐 금액만으로는 충분하지 않습니다.
2. **자산과 시간을 표준화합니다.** 체인, 토큰 컨트랙트, 단위, 블록 시간, 서비스 시간대, 수수료, 환율 출처를 기록합니다.
3. **증거의 신뢰도를 표시합니다.** 서비스가 공개한 주소, 결정론적 컨트랙트 이벤트, 클러스터링 휴리스틱, 외부 인텔리전스를 구분합니다.
4. **양방향으로 추적합니다.** 자금 유입 출처, 즉각적인 분산, 재집결, 브리지 출금, 서비스 입금, 지출/배송을 찾습니다.
5. **오프체인 증거를 결합합니다.** 계정 KYC, 기기, IP, 지원 요청, API 키, 은행/결제, 배송, 커뮤니케이션 기록이 모호성을 해소하는 경우가 많습니다.
6. **대안적 설명을 검증합니다.** 거래소, 수탁업체, 급여 지급, 프라이버시 프로토콜은 실소유권이 공통되지 않아도 자금 유입/유출 집중 또는 공동 지출을 초래할 수 있습니다.
7. **성급하게 종결하지 말고 모니터링합니다.** 휴면 상태의 출력값도 나중에 서비스에 도달하면 특정 주체와 연결될 수 있습니다.
8. **변경될 수 있는 제재/AML 의무를 변호사와 함께 적용합니다.** 규칙과 지정 대상은 바뀌므로 과거의 연관성은 현재의 법률 분석을 대신할 수 없습니다.

## <span class="translation-source-anchor" id="safe-red-team-procurement-model"></span>안전한 레드팀 조달 모델

승인된 팀은 참여자에 대한 책임을 유지하는 참여 통제자가 있는 상태에서, 대상 SOC가 호스팅 비용 결제가 훈련과 관련된 것임을 알아차리지 못하게 해야 할 수 있습니다.

- 참여 과제 전용 조직 카드 또는 기록이 남는 기업 지갑을 사용합니다.
- 청구, 세금, 제공업체 기록을 정확하게 유지합니다.
- 운영 담당자와 조달 업무를 분리하고 귀속 관계 맵에 대한 접근을 제한합니다.
- 자금 전달자, 허위 신원, 도난 카드, 제재 회피 수단, 무허가 환전업자를 절대 사용하지 않습니다.
- 자산, 금액, 소유자, 서비스, 날짜, 환불 경로, 해체 증거를 기록합니다.
- 훈련 후 관련 결제/제공업체 지표를 통제자에게 공개합니다.

이를 통해 확보되는 것은 **훈련 참여자를 식별하기 어렵게 하는 것**이지, 법률, 제공업체 또는 거버넌스에 대해 눈을 감게 하는 것이 아닙니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [미국 DOJ — 암호화폐 집행 프레임워크(peel-chain 사례 및 DPRK 수사)](https://www.justice.gov/archives/ag/page/file/1326061/dl?inline=)
- [2] [미국 DOJ — ChipMixer 폐쇄 조치](https://www.justice.gov/archives/opa/pr/justice-department-investigation-leads-takedown-darknet-cryptocurrency-mixer-processed-over-3)
- [3] [FATF — 가상자산 레드 플래그 지표](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [4] [미국 DOJ — 암호화폐 자금세탁 공모 혐의로 기소된 DPRK 대외무역은행 대표](https://www.justice.gov/archives/opa/pr/north-korean-foreign-trade-bank-representative-charged-crypto-laundering-conspiracies)
- [5] [미국 DOJ — DPRK를 위해 자금 774만 달러를 세탁한 혐의에 관한 몰수 소장](https://www.justice.gov/usao-dc/pr/department-files-civil-forfeiture-complaint-against-more-774-million-laundered-behalf-0)
- [6] [미국 재무부 — Blender.io 제재 및 Lazarus 자금](https://home.treasury.gov/news/press-releases/jy0768)
- [7] [FBI — 2025년 Bybit 탈취 사건의 책임은 북한에 있음](https://www.fbi.gov/investigate/cyber/alerts/2025/north-korea-responsible-for-1-5-billion-bybit-hack)
- [8] [FinCEN — 가상화폐 사용자, 관리자 및 환전업자에 대한 규정 적용](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-persons-administering)
{{#include ../banners/hacktricks-training.md}}
