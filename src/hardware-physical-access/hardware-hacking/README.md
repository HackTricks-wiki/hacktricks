# <span class="translation-source-anchor" id="hardware-hacking"></span>하드웨어 해킹

{{#include ../../banners/hacktricks-training.md}}

물리적으로 접근할 수 있는 장치라면, 먼저 보드나 신호에 노출된 인터페이스를 살펴보세요. [UART 시리얼 콘솔](uart.md), [JTAG/SWD 디버그 액세스](jtag.md), [CoreSight 명령 추적](arm-coresight-instruction-tracing.md), [I²C](i2c.md) 및 [SPI 플래시](spi.md) 버스가 있습니다. [사이드 채널 분석](side_channel_analysis.md)과 [결함 주입](fault_injection_attacks.md)은 서로 다른 측정 및 글리칭 작업에 사용되며, [무선 신호 분석](radio.md)은 무선 진입점을 다룹니다. 대상에 특화된 RFID/NFC, 서브 GHz, 적외선, BLE, LoRaWAN 및 iButton 절차는 [무선 해킹 및 근접 인터페이스](../radio-hacking/README.md)를 참조하세요. 도구를 연결하기 전에 대상의 전기적 레벨과 해당 장의 제한 사항을 확인하세요.

## JTAG

JTAG(IEEE 1149.1)은 장치의 I/O 핀 주변에 배치된 셀을 통해 경계 스캔 테스트를 지원합니다. 많은 프로세서는 동일한 테스트 액세스 포트(TAP)를 통해 벤더별 디버그 기능도 제공합니다. 경계 스캔과 CPU 디버깅은 서로 연관된 JTAG 사용 방식이지, 같은 뜻은 아닙니다.<sup>[[1]](#references)</sup>

JTAG 표준은 **경계 스캔을 수행하기 위한 특정 명령**을 정의하며, 여기에는 다음이 포함됩니다.

- **BYPASS**는 1비트 바이패스 레지스터를 선택하므로 스캔 체인의 다른 장치에 최소한의 오버헤드로 접근할 수 있습니다.
- **SAMPLE/PRELOAD**는 정상 작동 중 핀 값을 캡처하고, 다른 명령을 실행하기 전에 경계 스캔 레지스터에 값을 미리 로드할 수 있습니다.
- **EXTEST**는 핀 상태를 설정하고 읽습니다.

다음과 같은 다른 명령도 지원할 수 있습니다.

- 장치를 식별하는 **IDCODE**
- 장치 내부 테스트를 위한 **INTEST**

JTAGulator 같은 도구를 사용할 때 이러한 명령을 접할 수 있습니다.

### <span class="translation-source-anchor" id="the-test-access-port"></span>테스트 액세스 포트

**테스트 액세스 포트(TAP)** 는 구성 요소의 JTAG 테스트 로직에 접근할 수 있게 합니다. `TRST`는 선택 사항이며, 다음 네 가지 신호가 필요합니다.<sup>[[1]](#references)</sup>

- 테스트 클록 입력(**TCK**) TCK는 TAP 컨트롤러가 단일 동작을 수행하는 빈도(즉, 상태 머신에서 다음 상태로 전환하는 빈도)를 정의하는 **클록**입니다.
- 테스트 모드 선택(**TMS**) 입력 TMS는 **유한 상태 머신**을 제어합니다. 클록의 각 박동마다 장치의 JTAG TAP 컨트롤러는 TMS 핀의 전압을 확인합니다. 전압이 특정 임계값보다 낮으면 신호는 로우로 간주되어 0으로 해석되고, 특정 임계값보다 높으면 하이로 간주되어 1로 해석됩니다.
- 테스트 데이터 입력(**TDI**)은 직렬 명령 또는 테스트 데이터를 선택된 TAP 레지스터로 시프트해 넣습니다. IEEE 1149.1은 TAP 전송 동작을 정의하며, 선택적 명령과 디버그 레지스터는 각 벤더가 정의합니다.
- 테스트 데이터 출력(**TDO**) TDO는 **칩 밖으로 데이터를 내보내는** 핀입니다.
- 테스트 리셋(**TRST**) 입력 선택 사항인 TRST는 유한 상태 머신을 **정해진 정상 상태로** 초기화합니다. 또는 TMS를 5회 연속 클록 주기 동안 1로 유지해도 리셋을 실행할 수 있으며, 이는 TRST 핀을 사용하는 것과 같은 방식이므로 TRST는 선택 사항입니다.

때로는 PCB에 표시된 핀을 찾을 수 있습니다. 그렇지 않은 경우에는 **직접 찾아야** 할 수도 있습니다.

### <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAG 핀 식별

JTAG 포트를 빠르게 탐지하도록 설계된 옵션으로는 **JTAGulator**가 있습니다. 비교적 가격이 비싸지만 UART 핀 배열도 식별할 수 있습니다.<sup>[[2]](#references)</sup>

이 장치에는 보드의 테스트 포인트에 연결할 수 있는 **24개 채널**이 있습니다. **IDCODE** 및 **BYPASS** 스캔을 사용해 후보 핀 조합을 열거하고, 감지된 JTAG 신호에 해당하는 채널을 보고합니다.

더 저렴하지만 훨씬 느린 방법은 Arduino 호환 마이크로컨트롤러에 [**JTAGenum**](https://github.com/cyphunk/JTAGenum/)을 올려 JTAG 핀 배열을 식별하는 것입니다.

**JTAGenum**을 사용할 때는 먼저 핀 열거에 사용할 프로빙 마이크로컨트롤러의 핀을 지정합니다. 핀 배열을 확인한 다음, 해당 핀을 대상 보드의 후보 테스트 포인트에 연결합니다.<sup>[[3]](#references)</sup>

JTAG 핀을 식별하는 **세 번째 방법**은 알려진 풋프린트가 있는지 **PCB를 살펴보는** 것입니다. 일부 보드에는 **Tag-Connect** 풋프린트가 있습니다. 다만 Tag-Connect는 JTAG, SWD, UART 또는 다른 인터페이스를 전달할 수 있는 커넥터 시스템이므로, 이것만으로 해당 핀이 JTAG 핀이라고 단정할 수는 없습니다. 그런 다음 부품 데이터시트와 연속성 측정을 통해 실제 신호를 식별할 수 있습니다.<sup>[[5]](#references)</sup>

## SDW

SWD는 Arm의 2핀 패킷 기반 디버그 인터페이스입니다.<sup>[[4]](#references)</sup>

이 인터페이스는 데이터에 양방향 **SWDIO**를, 클록에 **SWCLK**를 사용합니다. 많은 장치는 공유 핀에서 SWD와 JTAG 중 하나를 선택할 수 있도록 하는 **시리얼 와이어/JTAG 디버그 포트(Serial Wire/JTAG Debug Port, SWJ-DP)** 를 구현합니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [IEEE 1149.1 작업 그룹 — JTAG 및 경계 스캔](https://sagroups.ieee.org/1149/1/)
- [2] [JTAGulator 문서](https://github.com/grandideastudio/jtagulator/wiki)
- [3] [JTAGenum — Arduino JTAG 핀 열거](https://github.com/cyphunk/JTAGenum/)
- [4] [Arm — 다중 장치 시스템을 위한 저핀 수 디버그 인터페이스](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [5] [Tag-Connect — 디버그 및 프로그래밍 케이블 풋프린트](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
