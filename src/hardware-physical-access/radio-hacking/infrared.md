# <span class="translation-source-anchor" id="infrared"></span>적외선

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="how-the-infrared-works"></span>적외선의 작동 원리 <a href="#how-the-infrared-port-works" id="how-the-infrared-port-works"></a>

**적외선은 사람의 눈에 보이지 않습니다**. 적외선의 파장은 **0.7~1000마이크론**입니다. 가정용 리모컨은 데이터 전송에 적외선 신호를 사용하며, 0.75~1.4마이크론의 파장 범위에서 작동합니다. 리모컨의 마이크로컨트롤러는 특정 주파수로 적외선 LED를 깜박이게 하여 디지털 신호를 적외선 신호로 변환합니다.

적외선 신호를 수신할 때는 **광수신기**를 사용합니다. 광수신기는 **적외선을 전압 펄스로 변환하며**, 이 펄스는 이미 **디지털 신호**입니다. 일반적으로 수신기 내부에는 **어두운 색의 광필터**가 있어 **원하는 파장만 통과시키고** 잡음을 차단합니다.<sup>[[1]](#references)</sup>

### 다양한 적외선 프로토콜 <a href="#variety-of-ir-protocols" id="variety-of-ir-protocols"></a>

적외선 프로토콜은 다음 세 가지 요소에서 차이가 납니다.<sup>[[1]](#references)</sup>

- 비트 인코딩 방식
- 데이터 구조
- 반송파 주파수 — 보통 36~38kHz 범위

#### 비트 인코딩 방식 <a href="#bit-encoding-ways" id="bit-encoding-ways"></a>

**1. 펄스 간격 인코딩**

펄스 사이의 간격 길이를 조절해 비트를 인코딩합니다. 펄스 자체의 폭은 일정합니다.

<figure><img src="../../images/image (295).png" alt=""><figcaption></figcaption></figure>

**2. 펄스 폭 인코딩**

펄스 폭을 조절해 비트를 인코딩합니다. 펄스 묶음 뒤의 간격은 일정합니다.

<figure><img src="../../images/image (282).png" alt=""><figcaption></figcaption></figure>

**3. 위상 인코딩**

맨체스터 인코딩이라고도 합니다. 논리값은 펄스 묶음과 간격 사이 전이의 극성으로 결정됩니다. "간격에서 펄스 묶음으로"는 논리 "0"을, "펄스 묶음에서 간격으로"는 논리 "1"을 나타냅니다.

<figure><img src="../../images/image (634).png" alt=""><figcaption></figcaption></figure>

**4. 앞선 방식들의 조합 및 기타 특이한 방식**

> [!TIP]
> 여러 종류의 기기에서 **범용으로 사용되도록 설계된** 적외선 프로토콜도 있습니다. 가장 유명한 것은 RC5와 NEC입니다. 안타깝게도 가장 유명하다고 해서 **가장 널리 사용되는 것은 아닙니다**. 제가 접한 환경에서는 NEC 리모컨은 두 개뿐이었고 RC5 리모컨은 하나도 없었습니다.
>
> 제조업체는 같은 기기 범주(예: TV 박스) 안에서도 자사만의 고유한 적외선 프로토콜을 사용하는 것을 선호합니다. 따라서 회사가 다른 리모컨은 물론, 때로는 같은 회사의 서로 다른 모델의 리모컨도 같은 종류의 다른 기기와 호환되지 않습니다.

### <span class="translation-source-anchor" id="exploring-an-ir-signal"></span>적외선 신호 살펴보기

리모컨의 적외선 신호가 어떻게 보이는지 확인하는 가장 확실한 방법은 오실로스코프를 사용하는 것입니다. 오실로스코프는 수신된 신호를 복조하거나 반전하지 않고, 말 그대로 "있는 그대로" 표시합니다. 이는 테스트와 디버깅에 유용합니다. NEC 적외선 프로토콜을 예로 들어 예상 신호를 보여드리겠습니다.<sup>[[1]](#references)</sup>

<figure><img src="../../images/image (235).png" alt=""><figcaption></figcaption></figure>

일반적으로 인코딩된 패킷의 시작 부분에는 프리앰블이 있습니다. 이를 통해 수신기는 게인과 배경 수준을 판단할 수 있습니다. Sharp처럼 프리앰블이 없는 프로토콜도 있습니다.

그런 다음 데이터가 전송됩니다. 구조, 프리앰블, 비트 인코딩 방식은 특정 프로토콜에 따라 결정됩니다.

**NEC 적외선 프로토콜**에는 짧은 명령과 버튼을 누르고 있는 동안 전송되는 반복 코드가 포함됩니다. 명령과 반복 코드 모두 시작 부분에 동일한 프리앰블이 있습니다.

NEC **명령**은 프리앰블 외에도 주소 바이트와 명령 번호 바이트로 구성되며, 이를 통해 장치는 수행해야 할 작업을 이해합니다. 전송 무결성을 확인하기 위해 주소 바이트와 명령 번호 바이트는 반전된 값으로 복제됩니다. 명령 끝에는 추가 정지 비트가 있습니다.

**반복 코드**에는 프리앰블 뒤에 정지 비트인 "1"이 있습니다.

**논리 "0"과 "1"** 에 NEC는 펄스 거리 인코딩을 사용합니다. 먼저 펄스 버스트가 전송되고 그 뒤에 휴지 구간이 이어지며, 이 구간의 길이가 비트 값을 결정합니다.

### <span class="translation-source-anchor" id="air-conditioners"></span>에어컨

다른 리모컨과 달리 **에어컨은 누른 버튼의 코드만 전송하지 않습니다**. 버튼을 누르면 **모든 정보도 전송하여** **에어컨과 리모컨이 동기화된 상태를 유지하도록 합니다**.\
이렇게 하면 한 리모컨으로 20ºC로 설정된 에어컨의 온도를 21ºC로 올린 뒤, 온도가 여전히 20ºC로 설정된 다른 리모컨으로 온도를 더 올리려고 할 때 온도를 21ºC로 "올리는" 상황(21ºC라고 생각해 22ºC로 올리는 것이 아니라)을 방지할 수 있습니다.<sup>[[1]](#references)</sup>

---

## <span class="translation-source-anchor" id="attacks--offensive-research"></span>공격 및 공격 연구 <a href="#attacks" id="attacks"></a>

Flipper Zero로 적외선 장치를 공격할 수 있습니다:


{{#ref}}
flipper-zero/fz-infrared.md
{{#endref}}

### <span class="translation-source-anchor" id="smart-tv--set-top-box-takeover-evilscreen"></span>스마트 TV / 셋톱박스 탈취(EvilScreen)

최근 학술 연구(EvilScreen, 2022)는 적외선과 Bluetooth 또는 Wi-Fi를 결합한 **다중 채널 리모컨을 악용해 최신 스마트 TV를 완전히 장악할 수 있음**을 입증했습니다. 이 공격은 높은 권한의 적외선 서비스 코드와 인증된 Bluetooth 패킷을 연계해 채널 격리를 우회하고, 물리적으로 접근하지 않고도 임의의 앱을 실행하거나 마이크를 활성화하거나 공장 초기화를 수행할 수 있게 합니다. ISO/IEC 27001 준수를 주장한 Samsung 모델을 포함해 여러 제조사의 주요 TV 8종이 취약한 것으로 확인되었습니다. 이를 완화하려면 제조사의 펌웨어 수정이 필요하며, 사용하지 않는 적외선 수신기를 완전히 비활성화하는 방법도 있습니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="air-gapped-data-exfiltration-via-ir-leds-air-jumper-family"></span>적외선 LED를 이용한 에어갭 데이터 유출(aIR-Jumper 계열)

보안 카메라에는 일반적으로 **야간 투시용 적외선 LED**가 포함되어 있습니다. aIR-Jumper 시제품은 이러한 LED를 제어하는 악성코드가 수십 미터 거리에서 **창문을 통해 비밀 정보를 유출**해 외부 카메라로 전송할 수 있음을 보여 주었습니다. 감시 카메라당 최대 **초당 20비트**의 속도였습니다. 반대 방향으로는 수백 미터에서 수 킬로미터에 이르는 거리에서 **초당 100비트 초과**의 침투를 시연했습니다.<sup>[[3]](#references)</sup> 빛이 가시광선 영역 밖에 있으므로 운영자가 알아채지 못할 수 있습니다. 대응책은 다음과 같습니다:

* 민감 구역의 IR LED를 물리적으로 차폐하거나 제거하세요
* 카메라 LED의 듀티 사이클과 펌웨어 무결성을 모니터링하세요
* 창문과 감시 카메라에 IR 차단 필터를 설치하세요

공격자는 강력한 IR 프로젝터를 사용해 데이터를 보안이 취약한 카메라에 다시 비춰 네트워크에 명령을 **침투**시킬 수도 있습니다. 

### <span class="translation-source-anchor" id="long-range-brute-force--extended-protocols-with-flipper-zero-10"></span>Flipper Zero 1.0을 이용한 장거리 무차별 대입 공격 및 확장 프로토콜

펌웨어 1.0(2024년 9월)에서는 범용 리모컨 라이브러리가 확장되고 microSD에서 적외선 에셋 파일을 동적으로 불러오는 기능이 추가되었습니다.<sup>[[4]](#references)</sup> 학습 및 범용 리모컨 기능으로 주변 TV와 에어컨에 알려진 명령을 재생하거나 시도할 수 있습니다. 도달 거리는 송신기, 광학 장치, 주변광, 수신기에 따라 크게 달라집니다. 외부 IR 하드웨어를 사용하면 도달 거리를 늘릴 수 있지만, 특정 거리를 전제로 해서는 안 됩니다.

---

## <span class="translation-source-anchor" id="tooling--practical-examples"></span>도구 및 실제 활용 예시 <a href="#tooling" id="tooling"></a>

### <span class="translation-source-anchor" id="hardware"></span>하드웨어

* **Flipper Zero** – 학습, 재생, 사전 대입 모드를 지원하는 휴대용 트랜시버(위 내용 참조).
* **Arduino / ESP32** + IR LED / TSOP38xx 수신기 – 저렴한 DIY 분석기/송신기입니다. `Arduino-IRremote` 라이브러리와 함께 사용하세요(v4.x는 40개 이상의 프로토콜을 지원).
* **로직 분석기** (Saleae/FX2) – 프로토콜을 모를 때 원시 타이밍을 캡처합니다.
* **IR 블래스터가 있는 스마트폰** (예: Xiaomi) – 현장 테스트에 유용하지만 도달 거리가 짧습니다.

### <span class="translation-source-anchor" id="software"></span>소프트웨어

* **`Arduino-IRremote`** – 활발히 유지 관리되는 C++ 라이브러리:<sup>[[5]](#references)</sup>
  ```cpp
  #include <IRremote.hpp>
  void setup(){ IrSender.begin(3); }
  void loop(){
    IrSender.sendNEC(0x00, 0x10, 0); // address, command, repeats
    delay(5000);
  }
  ```
* **IRscrutinizer / AnalysIR** – 원시 캡처를 가져와 프로토콜을 자동으로 식별하고 Pronto/Arduino 코드를 생성하는 GUI 디코더입니다.
* **LIRC / ir-keytable(Linux)** – 명령줄에서 IR 신호를 수신하고 주입합니다:
  ```bash
  sudo ir-keytable -p nec,rc5 -t   # live-dump decoded scancodes
  irsend SEND_ONCE samsung KEY_POWER
  ```

---

## <span class="translation-source-anchor" id="defensive-measures"></span>방어 조치 <a href="#defense" id="defense"></a>

* 공공장소에 설치된 기기에서 IR 수신기가 필요하지 않을 때는 비활성화하거나 덮으세요.
* 스마트 TV와 리모컨 간에 *페어링* 또는 암호화 검사를 적용하고, 권한이 높은 “서비스” 코드는 격리하세요.
* 기밀 구역 주변에 IR 차단 필터나 연속파 감지기를 설치해 광학 은닉 채널을 차단하세요.
* 제어 가능한 IR LED를 노출하는 카메라/IoT 가전제품의 펌웨어 무결성을 모니터링하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Flipper Zero 적외선 블로그 게시물](https://blog.flipperzero.one/infrared/)
- [2] [EvilScreen 공격: 다중 채널 리모컨 모방을 통한 스마트 TV 탈취(arXiv:2210.03014)](https://arxiv.org/abs/2210.03014)
- [3] [aIR-Jumper: 보안 카메라와 적외선(IR)을 통한 은밀한 에어갭 데이터 반출/침투 (arXiv:1709.05742)](https://arxiv.org/abs/1709.05742)
- [4] [Flipper Zero 블로그 - 펌웨어 1.0 출시](https://blog.flipper.net/released-firmware-1/)
- [5] [Arduino-IRremote - 사용법 및 프로토콜 문서](https://github.com/Arduino-IRremote/Arduino-IRremote)

{{#include ../../banners/hacktricks-training.md}}
