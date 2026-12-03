# <span class="translation-source-anchor" id="sub-ghz-rf"></span>서브 GHz RF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>차고 문

차고 문 리모컨은 지역 및 제품에 따라 여러 서브 GHz 대역을 사용합니다. 300, 310, 315, 390, 433.92 MHz 등의 주파수가 사용되지만, 보편적인 “300–190 MHz” 차고 문 대역은 없습니다. 송신하기 전에 대상의 라벨, 규제 지역, 관측된 신호를 확인하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>자동차 문

많은 자동차 키 리모컨은 **315 MHz 또는 433.92 MHz**를 사용하며, 지역별 규정과 차량 설계에 따라 주파수가 달라집니다. 주파수만으로 433 MHz가 315 MHz보다 더 긴 범위를 보장하는 것은 아닙니다. 송신 전력, 안테나 효율, 변조 방식, 수신기 감도, 전파 특성, 지역 규정이 모두 영향을 줍니다. 유럽에서는 일반적으로 433.92 MHz를 사용하고, 북미와 일본에서는 315 MHz를 흔히 사용합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**무차별 대입 공격**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

시연된 고정 코드 시스템에서는 각 코드를 다섯 번이 아니라 한 번씩 보내면 예상 시간이 6분으로 줄어듭니다:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

신호 사이의 2 ms 대기 시간을 없애면 시연 시간이 약 3분으로 줄어듭니다.

De Bruijn 시퀀스를 사용해 후보 비트 문자열을 겹치게 하면, 수신기가 필수 프리앰블이나 프레임 재설정 없이 연속 시퀀스를 받아들일 때 시연된 공격 시간이 약 8초로 줄어듭니다.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame는 호환되는 고정 코드 시스템을 대상으로 이 공격을 구현합니다.<sup>[[5]](#references)</sup>

**프리앰블을 요구하면 De Bruijn 시퀀스** 최적화를 피할 수 있으며, **롤링 코드를 사용하면 이 공격을 막을 수 있습니다** (코드 길이가 무차별 대입으로 알아낼 수 없을 만큼 충분히 길다고 가정할 때).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>서브 GHz 공격

Flipper Zero로 이러한 신호를 공격하려면 다음을 확인하세요:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>롤링 코드 보호

자동 차고 문 개폐기는 일반적으로 차고 문을 열고 닫는 무선 리모컨을 사용합니다. 리모컨은 차고 문 개폐기에 **무선 주파수(RF) 신호를 보냅니다** . 그러면 개폐기가 모터를 작동시켜 문을 열거나 닫습니다.

코드 그래버라는 장치를 사용해 누군가 RF 신호를 가로채 기록해 두었다가 나중에 사용하는 것이 가능합니다. 이를 **재생 공격**이라고 합니다. 이러한 공격을 막기 위해 많은 최신 차고 문 개폐기는 **롤링 코드** 시스템이라는 더 안전한 암호화 방식을 사용합니다.

**RF 신호는 일반적으로 롤링 코드를 사용해 전송됩니다**. 즉, 사용할 때마다 코드가 바뀝니다. 이 방식은 누군가 신호를 **가로채** **사용**해 차고에 **무단**으로 출입하기 **어렵게** 만듭니다.

롤링 코드 시스템에서는 리모컨과 차고 문 개폐기가 **공유 알고리즘**을 사용하여 리모컨을 사용할 때마다 **새 코드를 생성합니다** . 차고 문 개폐기는 **올바른 코드**에만 응답하므로, 코드를 가로채는 것만으로 차고에 무단 침입하기가 훨씬 어려워집니다.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**링크 누락 공격**

기본적으로 버튼 신호를 감지하고, 리모컨이 기기(예: 자동차나 차고)의 **범위 밖에 있을 때 신호를 캡처합니다** . 그런 다음 기기 쪽으로 이동해 **캡처한 코드를 사용해 기기를 엽니다**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>전체 링크 재밍 공격

> [!CAUTION]
> 의도적인 RF 간섭은 많은 관할 지역에서 불법이며 안전과 관련된 시스템을 방해할 수 있습니다. 재밍 테스트는 차폐된 승인 실험실에서 관련 무선 규정을 준수하여 수행해야 합니다.<sup>[[6]](#references)</sup>

공격자는 **차량이나 수신기 근처에서 신호를 재밍**해 수신기가 코드를 디코딩하지 못하게 하고, 차단된 전송을 별도로 캡처한 다음 재밍을 멈추고 캡처한 코드를 재전송할 수 있습니다.<sup>[[2]](#references)</sup>

피해자는 어느 시점에 **차 키로 차를 잠급니다**. 하지만 공격자는 문을 열기 위해 재전송할 수 있는 "문 닫기" 코드를 **충분히 녹음해 두었을 것입니다** (**주파수를 변경해야 할 수도 있습니다** 같은 코드를 열기와 잠그기에 사용하면서 두 명령을 서로 다른 주파수로 수신하는 자동차도 있기 때문입니다).

> [!WARNING]
> **재밍은 효과가 있지만**, 눈에 띌 수 있습니다. **차를 잠근 사람이 문이 잠겼는지 확인하려고 문을 직접 시험해 보면** 차가 잠금 해제된 것을 알아차릴 수 있습니다. 또한 이런 공격을 알고 있다면 ‘잠금’ 버튼을 눌렀을 때 문이 잠겼다는 **소리**가 나지 않거나 차량 **등**이 깜박이지 않는 점을 알아챌 수도 있습니다.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**코드 탈취 공격(일명 ‘RollJam’)**

이는 좀 더 **은밀한 재밍 기법**입니다. 공격자는 신호를 재밍해 피해자가 문을 잠그려 해도 작동하지 않게 하지만, 이때 **해당 코드를 녹음합니다**. 그러면 피해자는 버튼을 눌러 **다시 차를 잠그려 하고** , 차량은 **두 번째 코드를 기록합니다**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
바로 이어서 **공격자는 첫 번째 코드를 전송할 수 있고** , **차량이 잠깁니다** (피해자는 두 번째 버튼 입력으로 차가 잠겼다고 생각합니다). 그런 다음 공격자는 **도난한 두 번째 코드를 전송해** 차를 열 수 있습니다(**"차량 잠금" 코드를 차를 여는 데도 사용할 수 있다고** 가정할 경우). 같은 코드를 열기와 잠그기에 사용하면서 두 명령을 서로 다른 주파수로 수신하는 자동차도 있으므로 주파수를 변경해야 할 수도 있습니다.

RollJam 구현 중 하나는 수신기 대역폭을 이용합니다. 재머는 리모컨 반송파 주파수에 충분히 가까운 곳에서 전송해 차량의 더 넓은 대역폭을 가진 수신기의 감도를 떨어뜨리는 한편, 공격자의 좁은 대역폭 수신기는 리모컨 주파수에 맞춰져 있어 여전히 신호를 녹음할 수 있습니다. 정확한 주파수 오프셋과 대역폭은 대상 하드웨어에 따라 달라집니다.<sup>[[2]](#references)</sup>

> [!WARNING]
> 사양서에서 확인된 다른 구현에서는 **롤링 코드가 전송되는 전체 코드의 일부**임을 보여 줍니다. 즉, 전송되는 코드는 **24비트 키**이며, 처음 **12비트는 롤링 코드**, **다음 8비트는 명령** (잠금 또는 잠금 해제 등), 마지막 4비트는 **체크섬**입니다. 이 유형을 구현한 차량도 공격자가 롤링 코드 구간만 바꾸면 **두 주파수 모두에서 임의의 롤링 코드를 사용할 수** 있으므로 자연스럽게 취약합니다.

> [!CAUTION]
> 피해자가 공격자가 첫 번째 코드를 전송하는 동안 세 번째 코드를 보내면 첫 번째 코드와 두 번째 코드는 무효화된다는 점에 유의하세요.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>경보 작동 유도 재밍 공격

차량에 장착된 애프터마켓 롤링 코드 시스템을 대상으로 테스트한 결과, **같은 코드를 두 번 전송하자** 즉시 **경보와 이모빌라이저가 작동해** 독특한 **서비스 거부** 기회가 생겼습니다. 아이러니하게도 경보와 이모빌라이저를 **비활성화하는 방법은** **리모컨을** **누르는 것**이었으며, 이로써 공격자는 **지속적으로 DoS 공격을 수행할** 수 있었습니다. 또는 피해자가 공격을 최대한 빨리 중단하고 싶어 하므로 이 공격을 **이전 공격과 조합해 더 많은 코드를 얻을** 수도 있습니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Flipper Zero 문서 - 지역별 Sub-GHz 주파수](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [롤링 코드 시스템 우회하기 - Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar - DEF CON 23: 해킹한 것처럼 운전하기 (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [자동차 해킹 방법 - YARD Stick One / RTL-SDR을 이용한 RollJam 재현](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [OpenSesame 소스 코드](https://github.com/samyk/opensesame)
- [6] [FCC 집행 권고 - 재머 단속](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
