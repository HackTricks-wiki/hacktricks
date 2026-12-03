# <span class="translation-source-anchor" id="investment-terms"></span>투자 용어

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>현물

현물 거래는 자산을 즉시 인도하는 거래입니다. 지정가 주문은 수량과 지정 가격을 명시하며, 시장이 해당 가격 또는 그보다 유리한 가격으로 거래할 수 있을 때만 체결됩니다. 반면 시장가 주문은 당시 가능한 최선의 가격으로 신속하게 체결되도록 하며, 슬리피지가 발생할 수 있습니다.<sup>[[4]](#references)</sup>

스톱 지정가 주문은 스톱 가격에 도달하면 지정가 주문을 활성화합니다. 체결 가격을 제한할 수 있지만, 시장 가격이 지정 가격을 지나 움직이면 체결을 보장하지 않습니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>선물

선물 계약은 지정된 상품이나 금융 상품을 미래의 특정 시점에 매수하거나 매도하기로 하는 표준화된 계약입니다. 예를 들어, 두 당사자가 6개월 후 결제하는 비트코인 1개의 가격을 70,000달러로 합의할 수 있습니다.<sup>[[1]](#references)</sup>

결제 가격이 80,000달러라면, 계약 가격인 70,000달러를 기준으로 매수 측은 이익을 얻고 매도 측은 손실을 봅니다. 가격이 60,000달러라면 그 반대가 됩니다. 실제 거래소에서 거래되는 선물은 시가평가되며, 일반적으로 만기 전에 청산하거나 다음 계약으로 이월합니다. 따라서 이는 단순화한 예시입니다.<sup>[[2]](#references)</sup>

생산자와 소비자는 가격 위험을 헤지하기 위해 선물을 사용하며, 다른 참여자는 수익을 추구하거나 유동성을 공급하기 위해 선물을 사용합니다.<sup>[[1]](#references)</sup>

- **롱 포지션**은 일반적으로 계약 가격이 오르면 이익을 얻습니다.
- **숏 포지션**은 일반적으로 계약 가격이 내리면 이익을 얻습니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>선물을 이용한 헤지

펀드 매니저가 포트폴리오 가치가 하락할 것으로 예상한다면, 상관관계가 충분히 높은 주가지수 선물 계약을 매도할 수 있습니다. 숏 헤지에서 발생한 이익은 포트폴리오 손실의 일부를 상쇄할 수 있지만, 베이시스 위험으로 인해 상쇄 효과가 완벽한 경우는 드뭅니다. 비트코인 선물은 비트코인 익스포저를 헤지할 수 있지만, 주식 포트폴리오를 자동으로 헤지하지는 않습니다.

헤지 대상 시장이 하락하면 숏 선물 포지션에서 이익이 발생하는 한편 보유 자산의 가치는 하락할 수 있습니다. 시장이 상승하면 보유 자산의 가치가 오르는 한편 헤지 포지션에서는 손실이 발생할 수 있습니다. 헤지는 특정 위험을 줄이는 것이지, 수익을 보장하는 것은 아닙니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>무기한 선물

무기한 계약은 만기일이 정해져 있지 않은 파생상품입니다. 암호화폐 거래소에서는 일반적으로 기초자산의 현물 가격에 가깝게 가격을 유지하도록 주기적인 펀딩 지급을 활용하며, 조건은 거래소마다 다릅니다.<sup>[[3]](#references)</sup>

온체인 무기한 프로토콜의 펀딩 비율 악용 테스트는 [무기한 선물 펀딩 비율 악용](perpetual-funding-rate-exploitation.md)을 참조하세요.

손익은 기준 가격의 변동에 따라 달라집니다. 수수료와 펀딩을 고려하지 않으면 가격이 1% 움직일 때 포지션의 명목 가치도 약 1% 변동하지만, 레버리지를 사용하면 증거금 대비 변동률은 훨씬 커질 수 있습니다.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>레버리지를 이용한 선물

**레버리지**를 사용하면 적은 증거금으로 더 큰 명목 가치의 포지션을 운용할 수 있습니다. 손실이 항상 초기 증거금에 한정되는 것은 아닙니다. 청산, 급격한 가격 변동, 수수료, 거래소 규정으로 인해 추가 손실이 발생할 수 있습니다.<sup>[[3]](#references)</sup>

예를 들어 증거금 100달러에 레버리지 50배를 적용하면 5,000달러 규모의 포지션을 운용할 수 있습니다. 수수료, 펀딩, 청산 메커니즘을 무시하면 유리한 방향으로 가격이 1% 움직일 때 50달러의 이익(초기 증거금의 50%)이 발생하고, 불리한 방향으로 1% 움직일 때 50달러의 손실이 발생합니다. 불리한 방향으로 2% 움직이면 100달러의 손실에 해당하지만, 일반적으로 거래소는 증거금이 모두 소진되기 전에 포지션을 청산합니다.

레버리지는 이익과 손실을 모두 확대하며, 비교적 작은 불리한 가격 변동만으로도 청산될 수 있습니다.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>선물과 옵션의 차이점

옵션 매수자는 계약 조건에 따라 권리를 행사할 수 있지만, 행사할 의무는 없습니다. 옵션 매도자는 매수자가 권리를 행사할 경우 그에 상응하는 의무를 집니다. 매수자는 이 권리에 대한 대가로 매도자에게 프리미엄을 지급합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **의무와 권리:**

* **선물:** 선물 계약을 매수하거나 매도하면 미래의 특정 날짜에 정해진 가격으로 자산을 사고팔겠다는 **구속력 있는 계약**을 체결하는 것입니다. 계약이 만료되기 전에 청산하지 않는 한, 매수자와 매도자 모두 만기 시 계약을 이행할 **의무**가 있습니다.
* **옵션:** 옵션은 특정 자산을 특정 가격에 특정 만기일 이전 또는 당일에 매수하거나(이 경우 **콜옵션**) 매도할(이 경우 **풋옵션**) **권리는 있지만 의무는 없습니다**. **매수자**는 권리를 행사할지 선택할 수 있지만, **매도자**는 매수자가 옵션 행사를 결정하면 거래를 이행할 의무가 있습니다.

### <span class="translation-source-anchor" id="2-risk"></span>2. **위험:**

* **선물:** 양측 모두 상당한 손실을 입을 수 있습니다. 손실이 수학적으로 무제한인지 여부는 포지션과 기초자산에 따라 달라집니다. 숏 포지션은 이론상 손실 한도가 없을 수 있지만, 기초자산 가격이 0 아래로 내려갈 수 없다면 롱 포지션의 손실은 명목 가치보다 클 수 없습니다.
* **옵션:** 다른 옵션을 매도하지 않은 매수자가 감수하는 위험은 일반적으로 지급한 프리미엄으로 제한됩니다. 네이키드 콜옵션 매도자는 이론상 무제한 손실을 입을 수 있으며, 다른 옵션 매도 전략은 위험의 상한 여부와 범위가 서로 다릅니다.

### <span class="translation-source-anchor" id="3-cost"></span>3. **비용:**

* **선물:** 매수자와 매도자 모두 거래를 완료할 의무가 있으므로, 포지션을 유지하는 데 필요한 증거금 외에 선불 비용은 없습니다.
* **옵션:** 매수자는 옵션을 행사할 권리에 대한 대가로 **옵션 프리미엄**을 선불로 지급해야 합니다. 이 프리미엄은 사실상 옵션의 비용입니다.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **수익 잠재력:**

* **선물:** 손익은 만기 시 시장 가격과 계약에서 합의한 가격의 차이를 기준으로 산정됩니다.
* **옵션:** 시장 가격이 매수자에게 유리한 방향으로 움직여 행사가를 지급한 프리미엄보다 더 크게 넘어서면 매수자는 수익을 얻습니다. 옵션이 행사되지 않으면 매도자는 프리미엄을 보유해 수익을 얻습니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [CFTC - 선물 시장의 경제적 목적](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC - 선물 시장 기초](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC - 가상화폐 거래의 위험 이해하기](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [CFTC 용어집 - 옵션, 프리미엄 및 행사](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
