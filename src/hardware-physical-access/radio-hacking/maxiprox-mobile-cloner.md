# <span class="translation-source-anchor" id="building-a-portable-hid-maxiprox-125-khz-mobile-cloner"></span>휴대용 HID MaxiProx 125 kHz 모바일 복제기 제작

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="goal"></span>목표
상용 전원으로 작동하는 HID MaxiProx 5375 장거리 125 kHz 리더를 현장에서 사용할 수 있는 배터리 구동식 배지 복제기로 개조해, 물리 보안 평가 중 근접 카드를 소리 없이 수집합니다.

여기서 다루는 개조는 TrustedSec의 연구 시리즈 «Let’s Clone a Cloner – Part 3: Putting It All Together»를 기반으로 하며, 기계·전기·RF 관련 고려 사항을 결합해 완성된 장치를 배낭에 넣어 현장에서 바로 사용할 수 있게 합니다.<sup>[[1]](#references)</sup>

> [!warning]
> 상용 전원 장비와 리튬 이온 보조 배터리를 다루는 일은 위험할 수 있습니다. 회로에 전원을 공급하기 **전에** 모든 연결을 확인하고, 리더의 디튜닝을 방지하려면 안테나, 동축 케이블, 접지면을 공장 설계 그대로 유지하세요.

## <span class="translation-source-anchor" id="bill-of-materials-bom"></span>부품 목록(BOM)

* HID MaxiProx 5375 리더(또는 12V HID Prox® 장거리 리더)
* ESP RFID Tool v2.2(ESP32 기반 Wiegand 스니퍼/로거)
* 12V @ ≥3A 협상이 가능한 USB-PD(Power Delivery) 트리거 모듈
* 100W USB-C 보조 배터리(12V PD 프로파일 출력)
* 26 AWG 실리콘 절연 연결선 – 빨간색/흰색
* 패널 장착형 SPST 토글 스위치(부저 차단 스위치용)
* NKK AT4072 스위치 가드/오작동 방지 캡
* 납땜 인두, 납 흡수 심지 및 디솔더링 펌프
* ABS용 수공구: 코핑쏘, 커터칼, 평줄 및 반원줄
* 드릴 비트 1/16″(1.5mm) 및 1/8″(3mm)
* 3M VHB 양면 테이프 및 케이블 타이

## <span class="translation-source-anchor" id="1-power-sub-system"></span>1. 전원 하위 시스템

1. 로직 PCB에 5V를 공급하는 데 사용되는 공장 장착 벅 컨버터 딸림 기판을 납땜 제거해 분리합니다.
2. USB-PD 트리거를 ESP RFID Tool 옆에 장착하고, 트리거의 USB-C 소켓이 외함 바깥으로 나오도록 배선합니다.
3. PD 트리거는 보조 배터리에서 12V를 협상해 MaxiProx에 직접 공급합니다(리더의 기본 입력 전압은 10–14V). 보조 장치에는 ESP 보드에서 끌어온 별도의 5V 전원을 공급합니다.
4. 100W 배터리 팩은 내부 스탠드오프에 밀착해 배치하므로 페라이트 안테나 위로 전원 케이블이 **지나가지 않아** RF 성능을 유지할 수 있습니다.

## <span class="translation-source-anchor" id="2-beeper-kill-switch--silent-operation"></span>2. 부저 차단 스위치 – 무음 작동

1. MaxiProx 로직 보드에서 스피커 패드 두 개를 찾습니다.
2. 패드 *양쪽*을 깨끗하게 닦은 다음, **음극** 패드만 다시 납땜합니다.
3. 26 AWG 전선(흰색 = 음극, 빨간색 = 양극)을 비퍼 패드에 납땜하고, 새로 뚫은 슬롯을 통해 패널 장착형 SPST 스위치까지 연결합니다.
4. 스위치가 열려 있으면 비퍼 회로가 끊겨 리더가 완전히 무음으로 작동합니다. 몰래 출입증 정보를 수집하기에 이상적입니다.
5. 토글 스위치 위에 NKK AT4072 스프링식 안전 캡을 끼웁니다. 캡이 스위치 본체에 걸려 고정될 때까지 실톱과 줄로 구멍을 조심스럽게 넓힙니다. 보호 덮개는 배낭 안에서 실수로 스위치가 켜지는 것을 방지합니다.

## <span class="translation-source-anchor" id="3-enclosure--mechanical-work"></span>3. 케이스 및 기계 가공

• 평면 절단기로 자른 다음 칼과 줄을 사용해 내부 ABS의 “돌출부”를 *제거*하여 대형 USB-C 배터리가 스탠드오프에 평평하게 놓이도록 합니다.
• USB-C 케이블을 넣을 수 있도록 케이스 벽에 평행한 홈 두 개를 파냅니다. 이렇게 하면 배터리가 고정되어 움직임과 진동이 없어집니다.
• 배터리의 **전원** 버튼을 위한 직사각형 구멍을 만듭니다:
  1. 해당 위치에 종이 본을 테이프로 붙입니다.
  2. 네 모서리에 1/16″ 파일럿 구멍을 뚫습니다.
  3. 1/8″ 비트로 구멍을 넓힙니다.
  4. 실톱으로 구멍들을 연결하고 줄로 가장자리를 다듬습니다.  
  ✱  고속 비트가 두꺼운 ABS를 녹여 가장자리를 보기 흉하게 만들기 때문에 회전식 Dremel은 *사용하지 않았습니다* .

## <span class="translation-source-anchor" id="4-final-assembly"></span>4. 최종 조립

1. MaxiProx 로직 보드를 다시 설치하고 SMA 피그테일을 리더 PCB의 접지 패드에 다시 납땜합니다.
2. 3M VHB를 사용해 ESP RFID Tool과 USB-PD 트리거를 고정합니다.
3. 모든 배선을 케이블 타이로 정리하되, 전원선을 안테나 루프에서 **멀리** 둡니다.
4. 배터리가 살짝 눌릴 때까지 케이스 나사를 조입니다. 내부 마찰로 카드 판독 때마다 장치가 반동하더라도 배터리 팩이 움직이지 않습니다.

## <span class="translation-source-anchor" id="5-range--shielding-tests"></span>5. 판독 거리 및 차폐 테스트

* 125 kHz **Pupa** 테스트 카드를 사용한 결과, 휴대용 복제기는 개방된 공간에서 **약 8cm** 거리에서도 안정적으로 판독했습니다. 이는 상용 전원으로 작동할 때와 동일한 성능입니다.<sup>[[1]](#references)</sup>
* 은행 로비의 데스크를 모방해 벽이 얇은 금속 현금함 안에 리더를 넣자 판독 거리가 2cm 이하로 줄어들었습니다. 이는 금속으로 된 상당한 크기의 케이스가 효과적인 RF 차폐물로 작용함을 확인해 줍니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="usage-workflow"></span>사용 절차

1. USB-C 배터리를 충전하고 연결한 다음, 주 전원 스위치를 켭니다.
2. (선택 사항) 작업대에서 테스트할 때는 비퍼 보호 덮개를 열어 소리 피드백을 활성화하고, 몰래 현장에서 사용할 때는 덮개를 잠급니다.
3. 대상자가 출입증을 소지한 채 지나가면 MaxiProx가 카드에 전력을 공급하고 ESP RFID Tool이 Wiegand 스트림을 캡처합니다.
4. 캡처한 인증 정보를 Wi-Fi 또는 USB-UART를 통해 덤프한 뒤 필요에 따라 재생하거나 복제합니다.

## <span class="translation-source-anchor" id="troubleshooting"></span>문제 해결

| 증상 | 가능성 높은 원인 | 해결 방법 |
|---------|--------------|------|
| 카드를 대면 리더기가 재부팅됨 | PD 트리거가 12V가 아닌 9V로 협상됨 | 트리거 점퍼를 확인하고 더 높은 전력을 지원하는 USB-C 케이블을 사용해 보세요 |
| 판독 거리가 나오지 않음 | 배터리 또는 배선이 안테나 *위에* 놓여 있음 | 케이블을 다시 배선하고 페라이트 루프 주변에 2cm의 간격을 유지하세요 |
| 부저가 계속 짧게 울림 | 스위치가 음극이 아닌 양극 선에 연결됨 | 킬 스위치를 옮겨 스피커의 **음극** 트레이스를 차단하세요 |

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [클로너를 복제해 보자 – 3부 (TrustedSec)](https://trustedsec.com/blog/lets-clone-a-cloner-part-3-putting-it-all-together)

{{#include ../../banners/hacktricks-training.md}}