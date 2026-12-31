# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG 및 SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG 및 바운더리 스캔

JTAG(IEEE 1149.1)은 장치의 I/O 핀 주변에 배치된 셀을 통해 바운더리 스캔 테스트를 지원합니다. 많은 프로세서는 동일한 Test Access Port(TAP)를 통해 벤더별 디버그 기능도 제공합니다. 바운더리 스캔과 CPU 디버깅은 JTAG의 관련 용도이지, 서로 같은 의미는 아닙니다.<sup>[[7]](#references)</sup>

JTAG 표준은 **경계 스캔을 수행하기 위한 특정 명령**을 정의하며, 여기에는 다음이 포함됩니다.

- **BYPASS**는 1비트 바이패스 레지스터를 선택하므로 스캔 체인의 다른 장치에 최소한의 오버헤드로 접근할 수 있습니다.
- **SAMPLE/PRELOAD**는 정상 작동 중 핀 값을 캡처하고, 다른 명령을 실행하기 전에 경계 스캔 레지스터에 값을 미리 로드할 수 있습니다.
- **EXTEST**는 핀 상태를 설정하고 읽습니다.

다음과 같은 다른 명령도 지원할 수 있습니다.

- 장치를 식별하는 **IDCODE**
- 장치 내부 테스트를 위한 **INTEST**

JTAGulator 같은 도구를 사용할 때 이러한 명령을 접할 수 있습니다.

### <span class="translation-source-anchor" id="the-test-access-port"></span>테스트 액세스 포트

**Test Access Port(TAP)** 는 구성 요소의 JTAG 테스트 로직에 액세스할 수 있게 합니다. 네 개의 신호가 필요하며 `TRST`는 선택 사항입니다.<sup>[[7]](#references)</sup>

- 테스트 클록 입력(**TCK**) TCK는 TAP 컨트롤러가 단일 동작을 수행하는 빈도(즉, 상태 머신에서 다음 상태로 전환하는 빈도)를 정의하는 **클록**입니다.
- 테스트 모드 선택(**TMS**) 입력 TMS는 **유한 상태 머신**을 제어합니다. 클록의 각 박동마다 장치의 JTAG TAP 컨트롤러는 TMS 핀의 전압을 확인합니다. 전압이 특정 임계값보다 낮으면 신호는 로우로 간주되어 0으로 해석되고, 특정 임계값보다 높으면 하이로 간주되어 1로 해석됩니다.
- 테스트 데이터 입력(**TDI**)은 직렬 명령 또는 테스트 데이터를 선택된 TAP 레지스터로 시프트해 넣습니다. IEEE 1149.1은 TAP 전송 동작을 정의하며, 선택적 명령과 디버그 레지스터는 각 벤더가 정의합니다.
- 테스트 데이터 출력(**TDO**) TDO는 **칩 밖으로 데이터를 내보내는** 핀입니다.
- 테스트 리셋(**TRST**) 입력 선택 사항인 TRST는 유한 상태 머신을 **정해진 정상 상태로** 초기화합니다. 또는 TMS를 5회 연속 클록 주기 동안 1로 유지해도 리셋을 실행할 수 있으며, 이는 TRST 핀을 사용하는 것과 같은 방식이므로 TRST는 선택 사항입니다.

때로는 PCB에 표시된 핀을 찾을 수 있습니다. 그렇지 않은 경우에는 **직접 찾아야** 할 수도 있습니다.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Serial Wire Debug(SWD)

SWD는 Arm의 2핀 패킷 기반 디버그 인터페이스입니다.<sup>[[10]](#references)</sup>

이 인터페이스는 데이터를 위한 양방향 **SWDIO**와 클록을 위한 **SWCLK**를 사용합니다. 많은 장치에는 공유 핀에서 SWD와 JTAG 중 하나를 선택할 수 있는 **Serial Wire/JTAG Debug Port(SWJ-DP)** 가 구현되어 있습니다.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>더 안전한 핀 탐색 및 하드웨어 설정

- 먼저 멀티미터로 Vtref와 GND를 확인하세요. 많은 어댑터는 I/O 전압을 설정하는 데 Vtref가 필요합니다.
- 레벨 시프팅: 푸시풀 신호용으로 설계된 양방향 레벨 시프터를 우선 사용하세요(JTAG 라인은 오픈 드레인이 아닙니다). JTAG에는 자동 방향 감지 I2C 시프터를 사용하지 마세요.
- 유용한 어댑터: FT2232H/FT232H 보드(예: Tigard), CMSIS-DAP, J-Link, ST-LINK(벤더별), ESP-USB-JTAG(ESP32-Sx 탑재). 최소한 TCK, TMS, TDI, TDO, GND, Vtref를 연결하고, TRST와 SRST는 선택적으로 연결하세요.

문서화되지 않은 헤더에서는 **대상 장치의 전원이 꺼진 상태에서** 이미 알고 있는 접지면과의 도통 여부를 확인해 GND를 찾으세요. 전압 모드로 전환한 뒤 전원을 켰더라도, 전압이 높은 핀을 모두 Vtref로 판단하지 마세요. 디지털 입력 핀도 멀티미터에서 비슷하게 보일 수 있습니다. 후보 전원 레일이 주변 디커플링 커패시터로 연결되는지 추적하고, 오실로스코프로 전원 투입 및 차단 시 파형을 비교하세요. 커패시터처럼 천천히 상승하거나 하강하는 파형은 전원 또는 기준 전압 네트일 가능성을 보여 주지만, 레벨 시프팅된 프로브를 연결하기 전에 전압과 배선을 확인하세요. PiFex에서는 기본 3.3V 설정 대신 `VCCA_IN`을 통해 더 낮은 전압의 외부 대상 기준 전압을 선택할 수 있습니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAG 핀 식별

JTAG 포트를 탐지하는 빠르고 전용으로 설계된—하지만 비교적 비싼—도구로는 **JTAGulator**가 있으며, UART 핀 배열도 식별할 수 있습니다.<sup>[[8]](#references)</sup>

이 장치에는 보드의 테스트 포인트에 연결할 수 있는 **24개 채널**이 있습니다. **IDCODE** 및 **BYPASS** 스캔을 사용해 후보 핀 조합을 열거하고, 감지된 JTAG 신호에 해당하는 채널을 보고합니다.

더 저렴하지만 훨씬 느린 방법은 Arduino 호환 마이크로컨트롤러에 [**JTAGenum**](https://github.com/cyphunk/JTAGenum/)을 올려 JTAG 핀 배열을 식별하는 것입니다.

**JTAGenum**을 사용할 때는 먼저 열거에 사용할 프로빙 마이크로컨트롤러 핀을 지정하세요. 핀 배열을 확인한 다음 해당 핀을 대상 보드의 후보 테스트 포인트에 연결하세요.<sup>[[9]](#references)</sup>

JTAG 핀을 식별하는 **세 번째 방법**은 알려진 풋프린트가 있는지 **PCB를 살펴보는** 것입니다. 일부 보드에는 **Tag-Connect** 풋프린트가 있습니다. 다만 Tag-Connect는 JTAG, SWD, UART 또는 다른 인터페이스를 전달할 수 있는 커넥터 시스템이므로, 이것만으로 해당 핀이 JTAG 핀이라고 단정할 수는 없습니다. 그런 다음 부품 데이터시트와 도통 측정으로 실제 신호를 식별할 수 있습니다.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum**은 Arduino 호환 MCU 또는 실험적으로 Raspberry Pi에 설치해, 알 수 없는 JTAG 핀 배열을 무차별 대입 방식으로 탐색하고 명령 레지스터를 열거할 수 있는 도구입니다.<sup>[[3]](#references)</sup>

- Arduino: 디지털 핀 D2–D11을 의심되는 JTAG 패드/테스트 포인트 최대 10개에 연결하고, Arduino GND를 대상 장치의 GND에 연결하세요. 전원 레일이 안전하다고 확신하지 못하면 대상 장치에 별도로 전원을 공급하세요. 3.3V 로직(예: Arduino Due)을 우선 사용하거나, 1.8–3.3V 대상 장치를 프로빙할 때는 레벨 시프터/직렬 저항을 사용하세요.
- Raspberry Pi: Pi용 빌드에서는 사용할 수 있는 GPIO가 더 적으므로(스캔 속도가 느려집니다), 현재 핀 맵과 제약 사항은 저장소에서 확인하세요.

플래시한 뒤 115200 baud로 시리얼 모니터를 열고 도움말을 보려면 `h`를 입력하세요. 일반적인 절차는 다음과 같습니다.

- `l` 루프백을 찾아 오탐을 방지합니다.
- `r` 필요하면 내부 풀업을 전환합니다.
- `s` TCK/TMS/TDI/TDO(때로는 TRST/SRST) 스캔
- `y` 문서화되지 않은 opcode를 찾기 위해 IR 무차별 대입
- `x` 경계 스캔으로 핀 상태 스냅샷 확인

![JTAG - JTAGenum: x 경계 스캔으로 핀 상태 스냅샷 확인](<../../images/image (939).png>)

![JTAG - JTAGenum: x 경계 스캔으로 핀 상태 스냅샷 확인](<../../images/image (578).png>)

![JTAG - JTAGenum: x 경계 스캔으로 핀 상태 스냅샷 확인](<../../images/image (774).png>)



유효한 TAP을 찾으면 발견된 핀을 나타내는 `FOUND!`로 시작하는 줄이 표시됩니다.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>JTAGenum 안전 팁

- 항상 접지를 공통으로 연결하고, 알 수 없는 핀에 타깃 Vtref보다 높은 전압을 절대 인가하지 마세요. 확실하지 않다면 후보 핀에 100–470 Ω 직렬 저항을 추가하세요.
- 장치가 4선 JTAG 대신 SWD/SWJ를 사용하면 JTAGenum이 이를 감지하지 못할 수 있습니다. SWD 도구나 SWJ-DP를 지원하는 어댑터를 사용해 보세요.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>go-jtagenum을 사용한 GPIO 핀 탐색

전원이 켜져 있고 공통 접지가 확인되었으며 I/O 전압이 호환되는 타깃에서 `go-jtagenum`은 Raspberry Pi GPIO를 사용해 후보 JTAG 신호를 열거할 수 있습니다. `-pins` JSON은 레이블을 물리적 헤더 위치가 아닌 **GPIO 번호**에 매핑합니다.<sup>[[5]](#references)</sup> SSD 예제에서는 첫 번째 IDCODE 스캔에서 비현실적으로 긴 변동 값 체인도 보고되었습니다. 후보 TDO 라인 하나의 값이 변한다고 해서 유효한 TAP이라는 증거는 아닙니다. 그럴듯한 결과는 BYPASS 스캔으로 다시 확인하세요. 이 스캔은 알려진 비트 패턴을 TDI에서 1비트 바이패스 레지스터를 거쳐 TDO로 이동시킵니다.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

해당 보드에서 BYPASS로 `TCK=10`, `TMS=14`, `TDI=9`, `TDO=15`가 확인되었습니다. 추가 핀은 **가능성 있는** nTRST 후보일 뿐이었습니다. 후보가 모두 0이거나 일관되지 않은 패턴을 반환하면, 해당 핀을 신호로 지정하기 전에 접촉 상태, 타깃 전원, 풀업 저항, 클록/리셋 지연을 확인하세요.<sup>[[4]](#references)[[5]](#references)</sup> 이 도구는 복구한 매핑을 다시 테스트할 때 `-known-pins`와 `test_bypass`도 사용할 수 있습니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>UrJTAG으로 문서화되지 않은 TAP 특성 파악하기

핀 배열을 찾아도 디버깅에 필요한 명령 레지스터(IR) opcode나 데이터 레지스터(DR) 폭은 알 수 없습니다. Raspberry Pi GPIO 케이블을 지원하는 UrJTAG 빌드에서 복구한 매핑을 설정하고 `idcode`, `detect`, `discover` 순서로 실행하세요. SSD 예제에서는 TAP 하나, 4비트 IR, 그리고 IR 값에 따라 서로 다른 DR 폭이 반환되었습니다. DR 길이 `-1` 또는 “TDO가 0에 고정됨”은 사용할 수 있는 레지스터 정의가 아닙니다. 폭을 지정하기보다 타이밍, 배선, 선택한 명령을 확인하세요.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

이는 TAP 정찰이지 자동 CPU 식별이 아닙니다. 결과 IDCODE를 장치 설명서 및 지원되는 OpenOCD 타깃과 비교하세요. UrJTAG의 로컬 제조업체 데이터베이스에서는 유효한 ID도 알 수 없는 항목으로 표시할 수 있습니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>OpenOCD 첫 연결(스캔 및 IDCODE)

OpenOCD는 JTAG/SWD용 사실상의 OSS입니다. 지원되는 어댑터를 사용하면 체인을 스캔하고 IDCODE를 읽을 수 있습니다:<sup>[[1]](#references)</sup>

- J-Link를 사용하는 일반적인 예:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- ESP32-S3 내장 USB-JTAG(외부 프로브 불필요):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>참고

- IDCODE가 "모두 1 또는 0"으로 표시되면 배선, 전원, Vtref, 그리고 퓨즈/옵션 바이트로 포트가 잠겨 있지 않은지 확인하세요.
- 알 수 없는 체인을 처음 설정할 때 수동으로 TAP과 상호작용하려면 OpenOCD의 저수준 `irscan`/`drscan`을 참조하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>문서화되지 않은 타깃을 OpenOCD에 추가하기

TAP ID와 IR 길이를 알게 되면, OpenOCD의 `cpu/`, `target/`, `board/` 스크립트를 살펴 **일치하는 CPU 아키텍처**를 찾고, 그런 다음 어댑터와 타깃 구성을 각각 만드세요.<sup>[[4]](#references)[[6]](#references)</sup> 다음 Pi GPIO 매핑과 ARCv2 타깃은 테스트를 거친 SSD 예시이며, 모든 JTAG 구성에 적용되는 것은 아닙니다. ARC 타깃 선택과 디버그 설정은 이 장치에서 성공한 가정에 기반합니다. 다른 보드에서는 타깃의 측정된 ID, IR 길이, 아키텍처 및 GPIO 번호로 대체하세요.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

`openocd -f raspberrypi-io.cfg -f target.cfg`를 실행하고 메모리를 읽기 전에 TAP 검사가 성공하는지 확인하세요. 이 예에서는 포트 `4444`에서 Telnet을, `3333`에서 GDB 서버를 열었습니다. IDCODE를 인식했다는 사실만으로 선택한 CPU 타깃을 검사하거나 디버깅할 수 있다는 뜻은 아닙니다.<sup>[[4]](#references)</sup> 어댑터가 `adapter gpio` 재매핑을 지원한다면 재매핑할 수 있습니다.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>CPU 중지 및 메모리/플래시 덤프

TAP이 인식되고 타깃 스크립트를 선택했다면 코어를 중지하고 메모리 영역이나 내부 플래시를 덤프할 수 있습니다. 예(타깃, 기본 주소, 크기를 적절히 조정):<sup>[[1]](#references)</sup>

- 초기화 후의 일반 타깃:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC-V SoC(SBA를 사용할 수 있으면 우선 사용):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, OpenOCD 헬퍼를 통해 쓰기 또는 읽기:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>메모리 덤프 팁

- 긴 덤프를 수행하기 전에 `mdw/mdh/mdb`를 사용해 메모리 상태를 간단히 확인하세요.
- 여러 장치가 있는 체인에서는 타깃이 아닌 장치에 BYPASS를 설정하거나 모든 TAP을 정의하는 보드 파일을 사용하세요.

메모리 맵이 문서화되지 않은 경우, SSD 조사에서는 1 MiB 덤프에서 식별 가능한 컨트롤러 문자열을 확인한 다음 OpenOCD를 통해 아키텍처를 지원하는 GDB를 사용해 `$pc`, 디스어셈블리 및 레지스터를 검사했습니다. 이렇게 확인한 실제 주소를 바탕으로 두 번째 영역을 덤프했으며, ARC를 지원하는 Ghidra 빌드에서 일치하는 명령어와 대조했습니다. 문자열만으로는 이미지가 완전하거나 올바르게 매핑되었다고 증명할 수 없으며, 개연성을 확인하는 데 그칩니다.<sup>[[4]](#references)</sup> 더 폭넓은 정적 분석 단계는 [펌웨어 분석](../firmware-analysis/)을 참조하세요.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>경계 스캔 기법(EXTEST/SAMPLE)

CPU 디버그 액세스가 잠겨 있어도 경계 스캔 기능은 노출되어 있을 수 있습니다. UrJTAG/OpenOCD를 사용하면 다음을 할 수 있습니다.<sup>[[1]](#references)</sup>
- 시스템이 실행 중일 때 SAMPLE로 핀 상태를 캡처합니다(버스 활동을 찾고 핀 매핑을 확인).
- EXTEST로 핀을 구동합니다(예: 보드 배선이 허용하면 MCU를 통해 외부 SPI 플래시 라인을 비트뱅잉하여 오프라인에서 읽기).

FT2232x 어댑터를 사용하는 최소한의 UrJTAG 절차:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
경계 레지스터 비트 순서를 확인하려면 장치의 BSDL이 필요합니다. 일부 공급업체는 생산 단계에서 경계 스캔 셀을 잠그므로 주의하세요.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>최신 대상 장치 및 참고 사항

- ESP32-S3/C3에는 기본 USB-JTAG 브리지가 포함되어 있어 OpenOCD가 외부 프로브 없이 USB를 통해 직접 통신할 수 있습니다. 초기 점검과 덤프 작업에 매우 편리합니다.<sup>[[2]](#references)</sup>
- RISC-V 디버그(v0.13+)는 OpenOCD에서 폭넓게 지원됩니다. 코어를 안전하게 정지할 수 없다면 메모리 액세스에 SBA를 사용하는 것이 좋습니다.
- 많은 MCU는 디버그 인증 및 라이프사이클 상태를 구현합니다. 전원이 정상인데도 JTAG가 작동하지 않는다면, 장치가 퓨즈 설정으로 닫힌 상태이거나 인증된 프로브가 필요할 수 있습니다.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>방어 및 보안 강화(실제 장치에서 예상할 사항)

- 생산 단계에서 JTAG/SWD를 영구적으로 비활성화하거나 잠급니다(예: STM32 RDP 레벨 2, PAD JTAG를 비활성화하는 ESP eFuse, NXP/Nordic APPROTECT/DPAP).
- 제조 과정에서의 액세스는 유지하면서 인증된 디버그를 요구합니다(ARMv8.2-A ADIv6 디버그 인증, OEM 관리형 챌린지-응답).
- 접근하기 쉬운 테스트 패드는 배선하지 않습니다. 테스트 비아를 숨기고, TAP을 분리하기 위해 저항을 제거하거나 실장하며, 키 구조가 있는 커넥터나 포고 핀 픽스처를 사용합니다.
- 전원 인가 시 디버그 잠금: 보안 부팅을 강제하는 초기 ROM 뒤에 TAP을 둡니다.

다른 보드 인터페이스 및 신호 분석 작업은 [하드웨어 해킹 개요](README.md)를 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [OpenOCD 사용자 가이드 – JTAG 명령 및 구성](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Espressif ESP32-S3 JTAG 디버깅(USB-JTAG, OpenOCD 사용법)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Arduino 기반 JTAG 핀아웃 스캐너](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Raspberry Pi를 이용한 JTAG 해킹](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — GPIO JTAG 열거](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCD 사용자 가이드 — 디버그 어댑터 구성](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [IEEE 1149.1 작업 그룹 — JTAG 및 경계 스캔](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulator 문서](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Arduino JTAG 핀 열거](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — 다중 장치 시스템을 위한 저핀 수 디버그 인터페이스](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — 디버그 및 프로그래밍 케이블 풋프린트](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
