# <span class="translation-source-anchor" id="radio"></span>라디오

{{#include ../../banners/hacktricks-training.md}}

신호 식별 후 프로토콜별 작업은 [RFID/NFC, 서브기가헤르츠, 적외선, BLE 및 LoRaWAN 테스트](../radio-hacking/README.md)를 참조하세요.

## SigDigger

[**SigDigger**](https://github.com/BatchDrake/SigDigger)는 GNU/Linux 및 macOS용 무료 디지털 신호 분석기로, 알 수 없는 무선 신호에서 정보를 추출하도록 설계되었습니다. SoapySDR를 통해 SDR 장치를 지원하며 FSK, PSK, ASK, 아날로그 비디오, 버스트 신호 및 아날로그 음성 채널을 위한 실시간 복조 및 분석 도구를 제공합니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-config"></span>기본 구성

설치 후에는 몇 가지 설정을 고려해 볼 수 있습니다.\
설정(두 번째 탭 버튼)에서 **SDR 장치** 또는 입력 파일, 조정할 주파수 및 샘플링 레이트를 선택하세요. 호스트가 지원한다면 최대 2.56 Msps의 레이트를 사용할 수 있습니다.

![SDR 장치, 입력 파일, 주파수 및 샘플링 레이트 옵션을 보여 주는 SigDigger 설정](<../../images/image (245).png>)

GUI 동작 설정에서는 PC가 지원하는 경우 다음 몇 가지 항목을 활성화하는 것이 좋습니다.

![SigDigger - 기본 구성: GUI 동작 설정에서는 PC가 지원하는 경우 몇 가지 항목을 활성화하는 것이 좋습니다](<../../images/image (472).png>)

> [!TIP]
> PC에서 캡처가 되지 않는다면 OpenGL을 비활성화하고 샘플링 레이트를 낮춰 보세요.

### <span class="translation-source-anchor" id="uses"></span>사용 방법

- 신호를 **잠시 캡처해 분석**하려면 필요한 시간 동안 "캡처 시작" 버튼을 누른 상태로 유지하세요.

![기본 구성 - 사용 방법: 신호를 잠시 캡처해 분석하려면 필요한 시간 동안 "캡처 시작" 버튼을 누른 상태로 유지하세요](<../../images/image (960).png>)

- SigDigger의 **튜너**는 **더 나은 신호를 캡처하는 데** 도움이 됩니다(하지만 신호 품질을 저하시킬 수도 있습니다). 이상적으로는 0에서 시작해 **값을 점점 높여** 추가되는 **잡음**이 필요한 **신호 개선**보다 **커지는** 지점을 찾으세요.

![캡처한 무선 신호를 개선하도록 조정한 SigDigger 튜너 제어](<../../images/image (1099).png>)

### <span class="translation-source-anchor" id="synchronize-with-radio-channel"></span>무선 채널에 동기화

[**SigDigger** ](https://github.com/BatchDrake/SigDigger)에서 듣고 싶은 채널에 동기화하고, "베이스밴드 오디오 미리 듣기" 옵션을 설정한 다음, 전송되는 정보를 모두 얻을 수 있도록 대역폭을 설정하세요. 그런 다음 잡음이 눈에 띄게 증가하기 직전 수준으로 튜너를 설정합니다:<sup>[[1]](#references)</sup>

![베이스밴드 오디오 미리 듣기와 대역폭을 설정하고 무선 채널에 동기화한 SigDigger](<../../images/image (585).png>)

## <span class="translation-source-anchor" id="interesting-tricks"></span>유용한 팁

- 장치가 정보를 버스트로 전송할 때는 보통 **첫 부분이 프리앰블**이므로, 그 부분에서 **정보를 찾지 못하거나** **오류가 있더라도** **걱정할** **필요가** 없습니다.
- 정보 프레임에서는 보통 **서로 잘 정렬된 여러 프레임을 찾을 수 있습니다**:

![무선 채널에 동기화 - 유용한 팁: 정보 프레임에서는 보통 서로 잘 정렬된 여러 프레임을 찾을 수 있습니다](<../../images/image (1076).png>)

![무선 채널과 동기화 - 유용한 팁: 정보 프레임에서는 서로 잘 정렬된 여러 프레임을 찾을 수 있습니다](<../../images/image (597).png>)

- **레벨 전이를 복원한 후에는 이를 디코딩해야 할 수 있습니다.** 맨체스터 인코딩에서는 한 방향의 전이가 `0`을, 반대 방향의 전이가 `1`을 나타냅니다. 정확한 극성은 사용 중인 규약에 따라 달라집니다.
- 페이로드에 맨체스터 인코딩을 사용하더라도 프리앰블에는 동일한 샘플링 레벨이 연속해서 나타날 수 있으므로, 디코딩하기 전에 프레임 경계를 식별하세요.

### <span class="translation-source-anchor" id="uncovering-modulation-type-with-iq"></span>IQ로 변조 방식 파악하기

신호에 정보를 저장하는 방식은 3가지입니다. **진폭**, **주파수** 또는 **위상**을 변조하는 것입니다.\
신호를 살펴볼 때 어떤 방식으로 정보를 저장하는지 알아내는 방법은 여러 가지가 있지만(아래에서 더 많은 방법을 살펴봅니다), 좋은 방법 중 하나는 IQ 그래프를 확인하는 것입니다.

![신호가 진폭, 주파수 또는 위상 변조를 사용하는지 식별하는 데 사용되는 SigDigger IQ 그래프](<../../images/image (788).png>)

- **AM 감지**: IQ 그래프에 예를 들어 **원 두 개**가 나타난다면(아마 하나는 0에, 다른 하나는 다른 진폭에 있을 것입니다), AM 신호일 수 있습니다. IQ 그래프에서 0과 원 사이의 거리가 신호의 진폭이므로, 서로 다른 진폭이 사용되는 것을 쉽게 확인할 수 있습니다.
- **PM 감지**: 이전 이미지처럼 서로 연관되지 않은 작은 원들이 보인다면 위상 변조를 사용한다는 뜻일 수 있습니다. IQ 그래프에서 점과 (0,0) 사이의 각도가 신호의 위상이므로, 이는 서로 다른 위상 4개가 사용된다는 의미입니다.
  - 정보가 위상 자체가 아니라 위상이 변한다는 사실에 담겨 있다면, 서로 다른 위상이 명확하게 구분되어 보이지 않는다는 점에 유의하세요.
- **FM 감지**: IQ에는 주파수를 나타내는 축이 없습니다(중심까지의 거리는 진폭이고 각도는 위상입니다).\
  따라서 FM을 식별하려면 이 그래프에서 **기본적으로 원 하나만 보이는지** 확인해야 합니다.\
  또한 주파수 오프셋은 IQ 원을 따라 회전하는 속도를 바꿉니다. 따라서 SigDigger에서 회전 속도나 방향의 변화는 FM을 나타낼 수 있습니다.

## <span class="translation-source-anchor" id="am-example"></span>AM 예시

{{#file}}
sigdigger_20220308_165547Z_2560000_433500000_float32_iq.raw
{{#endfile}}

### <span class="translation-source-anchor" id="uncovering-am"></span>AM 파악하기

#### <span class="translation-source-anchor" id="checking-the-envelope"></span>포락선 확인

[**SigDigger**](https://github.com/BatchDrake/SigDigger)로 AM 데이터를 살펴볼 때 신호의 **포락선**에서 서로 다른 진폭 레벨을 확인할 수 있습니다. 예시 신호는 진폭 변조 펄스로 정보를 전송하며, 펄스 하나는 다음과 같습니다.<sup>[[1]](#references)</sup>

![펄스 진폭 레벨이 뚜렷하게 나타난 SigDigger AM 신호 포락선](<../../images/image (590).png>)

파형에서 심볼 일부가 어떻게 보이는지는 다음과 같습니다.

![AM 파악하기 - 포락선 확인: 파형에서 심볼 일부가 어떻게 보이는지는 다음과 같습니다](<../../images/image (734).png>)

#### <span class="translation-source-anchor" id="checking-the-histogram"></span>히스토그램 확인

정보가 있는 신호 전체를 **선택**하고, **진폭** 모드와 **선택 영역**을 선택한 다음 **히스토그램**을 클릭할 수 있습니다. 뚜렷한 레벨이 2개만 나타나는 것을 확인할 수 있습니다.

![선택한 AM 신호에서 뚜렷한 레벨 두 개를 보여 주는 SigDigger 진폭 히스토그램](<../../images/image (264).png>)

예를 들어, 이 AM 신호에서 진폭 대신 주파수를 선택하면 주파수가 하나만 나타납니다(주파수 변조된 정보가 주파수 하나만 사용한다는 건 말이 안 되죠).

![주파수가 하나임을 보여 주는 AM 신호의 SigDigger 주파수 히스토그램](<../../images/image (732).png>)

주파수가 많이 나타난다면 FM 신호가 아닐 가능성이 큽니다. 채널 때문에 신호 주파수만 바뀌었을 수 있습니다.

#### <span class="translation-source-anchor" id="with-iq"></span>IQ 신호 사용

이 예에서는 **큰 원**이 있지만 **중앙에도 점이 많이 있는 것**을 볼 수 있습니다.

![히스토그램 확인 - IQ 신호 사용: 이 예에서는 큰 원이 있지만 중앙에도 점이 많이 있는 것을 볼 수 있습니다](<../../images/image (222).png>)

### <span class="translation-source-anchor" id="get-symbol-rate"></span>심볼 레이트 구하기

#### <span class="translation-source-anchor" id="with-one-symbol"></span>심볼 하나로 구하기

심볼 하나가 분명히 들어가는 가장 작은 구간을 선택하고 **선택 주파수**를 확인합니다. 이 예에서는 약 1 kHz인 1.013 kHz입니다.

![심볼 레이트 구하기 - 심볼 하나로 구하기: 찾을 수 있는 가장 작은 심볼을 선택하고(정말 하나만 선택되도록) "선택 주파수"를 확인합니다. 이 경우 1.013 kHz(즉, 1 kHz)입니다.](<../../images/image (78).png>)

#### <span class="translation-source-anchor" id="with-a-group-of-symbols"></span>심볼 그룹으로 구하기

선택할 심볼 수를 지정하면 SigDigger가 심볼 하나의 주파수를 계산하도록 할 수도 있습니다(선택한 심볼이 많을수록 대체로 더 정확합니다). 이 예에서는 심볼 10개를 선택했으며 "선택 주파수"는 1.004 kHz입니다:

![선택한 심볼 10개 그룹을 사용한 SigDigger 심볼 레이트 계산](<../../images/image (1008).png>)

### <span class="translation-source-anchor" id="get-bits"></span>비트 구하기

AM을 식별하고 **심볼 레이트**를 추정한 다음, 신호 영역을 선택하고 진폭 샘플링과 판정 레벨을 설정한 뒤 **Gardner 클록 복구**를 선택하고 **샘플링**을 누릅니다:

![AM 샘플링, 심볼 레이트 및 Gardner 클록 복구가 설정된 SigDigger 비트 추출 패널](<../../images/image (965).png>)

- **선택 구간에 동기화**는 앞서 심볼 레이트를 구하기 위해 구간을 선택했다면 해당 심볼 레이트를 사용한다는 뜻입니다.
- **수동**은 지정한 심볼 레이트를 사용한다는 뜻입니다.
- **고정 구간 선택**에서는 선택할 구간 수를 지정하면 이를 바탕으로 심볼 레이트를 계산합니다.
- **Gardner 클록 복구**는 기본값으로 유용하지만, 대략적인 심볼 레이트가 필요합니다.

샘플링을 누르면 다음과 같이 표시됩니다:

![심볼 그룹으로 구하기 - 비트 구하기: 샘플링을 누르면 다음과 같이 표시됩니다](<../../images/image (644).png>)

이제 SigDigger에 정보를 담고 있는 레벨의 **범위가 어디인지** 알려주려면 **낮은 레벨**을 클릭한 채 가장 높은 레벨까지 드래그합니다:

![진폭이 낮은 레벨에서 높은 레벨까지 선택하는 SigDigger 레벨 범위 선택](<../../images/image (439).png>)

예를 들어 **진폭 레벨이 4개**라면 **심볼당 비트를 2**로 설정하고 가장 작은 것부터 가장 큰 것까지 선택해야 합니다.

마지막으로 **확대/축소**를 **높이고** **행 크기를 변경**하면 비트를 볼 수 있습니다(모두 선택하고 복사하면 모든 비트를 가져올 수 있습니다):

![심볼 그룹 사용 - 비트 가져오기: 마지막으로 확대/축소를 확대하고 행 크기를 변경하면 비트를 볼 수 있습니다(모두 선택하고 복사하면 모든 비트를 가져올 수 있음)](<../../images/image (276).png>)

신호에 심볼당 비트가 1개보다 많으면(예: 2개) SigDigger는 어떤 심볼이 00, 01, 10, 11인지 **알 방법이 없으므로** 각 심볼을 나타내는 데 서로 다른 **회색 음영**을 사용합니다(비트를 복사하면 **0부터 3까지의 숫자**를 사용하므로 이를 별도로 처리해야 합니다).

**맨체스터**와 같은 라인 부호화의 경우 유효한 각 전이 쌍(`01` 또는 `10`)을 프로토콜에서 사용하는 규칙에 따라 데이터 비트로 변환합니다.

## <span class="translation-source-anchor" id="fm-example"></span>FM 예시

{{#file}}
sigdigger_20220308_170858Z_2560000_433500000_float32_iq.raw
{{#endfile}}

### <span class="translation-source-anchor" id="uncovering-fm"></span>FM 파악하기

#### <span class="translation-source-anchor" id="checking-the-frequencies-and-waveform"></span>주파수와 파형 확인하기

FM으로 변조된 정보를 전송하는 신호 예시:

![FM 파악하기 - 주파수와 파형 확인하기: FM으로 변조된 정보를 전송하는 신호 예시](<../../images/image (725).png>)

스펙트럼에는 **두 개의 주파수**가 뚜렷하게 나타나지만, 시간 영역 파형에서는 구분하기 어려울 수 있습니다:

![두 주파수를 직접 구분하기 어려운 SigDigger FM 파형](<../../images/image (717).png>)

캡처의 중심 주파수가 두 주파수 사이에 있어 주파수 오프셋의 부호가 거의 반대이기 때문입니다:

![두 주파수가 서로 거의 반대인 것으로 표시된 SigDigger FM 캡처](<../../images/image (942).png>)

동기화된 주파수가 다른 주파수보다 **한쪽 주파수에 더 가까우면** 서로 다른 두 주파수를 쉽게 확인할 수 있습니다:

![FM 파악하기 - 주파수와 파형 확인하기: 동기화된 주파수가 다른 주파수보다 한쪽 주파수에 더 가까우면 서로 다른 두 주파수를 쉽게 확인할 수 있습니다](<../../images/image (422).png>)

![FM 파악하기 - 주파수와 파형 확인하기: 동기화된 주파수가 다른 주파수보다 한쪽 주파수에 더 가까우면 서로 다른 두 주파수를 쉽게 확인할 수 있습니다](<../../images/image (488).png>)

#### <span class="translation-source-anchor" id="checking-the-histogram-1"></span>히스토그램 확인하기

정보가 포함된 신호의 주파수 히스토그램을 확인하면 서로 다른 신호 두 개를 쉽게 볼 수 있습니다:

![주파수와 파형 확인하기 - 히스토그램 확인하기: 정보가 포함된 신호의 주파수 히스토그램을 확인하면 서로 다른 신호 두 개를 쉽게 볼 수 있음](<../../images/image (871).png>)

이 경우 **진폭 히스토그램**을 확인하면 **진폭이 하나뿐**이므로 **AM일 수 없습니다** (진폭이 여러 개라면 채널을 통과하면서 신호 세기가 약해졌기 때문일 수 있습니다):

![단일 진폭 레벨을 보여 주는 SigDigger FM 신호 진폭 히스토그램](<../../images/image (817).png>)

그리고 이것이 위상 히스토그램입니다(신호가 위상 변조되지 않았음을 매우 분명하게 보여 줍니다):

![주파수와 파형 확인하기 - 히스토그램 확인하기: 그리고 이것이 위상 히스토그램입니다(신호가 위상 변조되지 않았음을 매우 분명하게 보여 줍니다)](<../../images/image (996).png>)

#### <span class="translation-source-anchor" id="with-iq-1"></span>IQ 사용

IQ에는 주파수를 식별하는 필드가 없습니다(중심으로부터의 거리는 진폭이고 각도는 위상입니다).\
따라서 FM을 식별하려면 이 그래프에서 **기본적으로 원만 보이면 됩니다** .\
또한 주파수 오프셋은 IQ 원 주위를 도는 회전 속도를 바꿉니다. 따라서 SigDigger에서는 회전 속도나 방향의 변화가 FM을 나타낼 수 있습니다:

![FM 신호가 원 주위를 돌며 가속도가 변하는 SigDigger IQ 그래프](<../../images/image (81).png>)

### <span class="translation-source-anchor" id="get-symbol-rate-1"></span>심볼 레이트 구하기

심볼을 전달하는 주파수를 찾았다면, **AM 예제에서 사용한 것과 같은 방법**으로 심볼 레이트를 구할 수 있습니다.

### <span class="translation-source-anchor" id="get-bits-1"></span>비트 구하기

**신호가 주파수 변조되었음을 확인하고** **심볼 레이트**를 알아낸 뒤, **AM 예제에서 사용한 것과 같은 방법**으로 비트를 구할 수 있습니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [SigDigger - GNU/Linux 및 macOS용 무료 디지털 신호 분석기](https://github.com/BatchDrake/SigDigger)

{{#include ../../banners/hacktricks-training.md}}
