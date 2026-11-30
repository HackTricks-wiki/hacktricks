# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>macOS 커널 및 시스템 확장

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>XNU 커널

**macOS의 핵심은 XNU입니다**. 이름은 “X is Not Unix”에서 왔습니다. XNU는 Mach, BSD 구성 요소, C++로 작성된 I/O Kit 드라이버 프레임워크를 결합한 하이브리드 커널입니다. Apple은 `osfmk`, `bsd`, `iokit` 하위 시스템을 포함한 XNU 소스 트리를 공개합니다. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

보안 연구자나 Unix 개발자에게 **macOS**는 세련된 GUI와 다양한 전용 애플리케이션을 갖춘 **FreeBSD**와 매우 **유사한** 시스템처럼 보일 수 있습니다. macOS에 Unix 사용자에게 익숙한 명령줄 도구가 들어 있으므로 BSD용으로 개발한 애플리케이션 대부분은 수정 없이 macOS에서 컴파일하고 실행할 수 있습니다. 다만 XNU 커널은 Mach를 포함하므로 macOS와 기존 Unix 계열 시스템 사이에는 중요한 차이가 있습니다. 이런 차이가 문제를 일으킬 수도 있고 고유한 장점을 제공할 수도 있습니다.

XNU 오픈 소스 릴리스는 Apple의 공식 배포 저장소에서 받을 수 있습니다. <sup>[[1]](#references)</sup>

### Mach

Mach는 **UNIX 호환**을 목표로 설계된 **마이크로커널**입니다. 핵심 설계 원칙 중 하나는 **커널** 공간에서 실행되는 **코드**를 **최소화**하고, 파일 시스템, 네트워크, I/O와 같은 일반적인 커널 기능이 **사용자 공간 태스크로 실행되도록 하는 것**이었습니다.

XNU에서 Mach는 프로세서 스케줄링, 멀티태스킹, 가상 메모리 관리처럼 일반적으로 커널이 담당하는 **중요한 저수준 작업을 다수 처리합니다**.

### BSD

XNU **커널**은 **FreeBSD** 프로젝트에서 파생된 상당량의 코드도 **포함합니다**. 이 코드는 같은 주소 공간에서 **Mach와 함께 커널의 일부로 실행됩니다**. Mach와 호환되도록 수정했기 때문에 XNU에 들어 있는 FreeBSD 코드는 원본과 상당히 다를 수 있습니다. FreeBSD는 다음과 같은 커널 기능을 담당합니다.

- 프로세스 관리
- 시그널 처리
- 사용자와 그룹 관리를 포함한 기본 보안 기능
- 시스템 호출 기반 기능
- TCP/IP 스택과 소켓
- 방화벽과 패킷 필터링

BSD와 Mach는 기본 모델이 달라 두 시스템의 상호작용을 이해하기가 까다로울 수 있습니다. BSD는 프로세스를 기본 실행 단위로 삼는 반면 Mach는 스레드를 기준으로 동작합니다. XNU는 **각 BSD 프로세스를 Mach 태스크에 연결**해 이 차이를 조정합니다. 해당 태스크에는 Mach 스레드가 하나 들어 있습니다. BSD의 fork() 시스템 호출이 사용되면 커널의 BSD 코드가 Mach 함수를 호출해 태스크와 스레드 구조체를 생성합니다.

또한 **Mach와 BSD는 서로 다른 보안 모델을 사용합니다**. Mach는 포트 권한을 기준으로 삼고 BSD는 프로세스 자격 증명과 소유권을 고려합니다. 두 모델의 경계에서 생긴 불일치는 과거에 로컬 권한 상승의 원인이 되기도 했습니다. 사용자 공간은 Mach 트랩과 BSD 시스템 호출을 통해 이 계층들과 상호작용합니다. 이러한 요소가 macOS 커널의 하이브리드 아키텍처를 구성합니다.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit와 드라이버

I/O Kit는 XNU의 오픈 소스 객체 지향 장치 드라이버 프레임워크입니다. 기존 커널 확장은 이를 사용해 모듈식 드라이버 코드를 커널에 동적으로 불러왔습니다. 최신 macOS에서는 지원되는 드라이버를 사용자 공간의 DriverKit 확장으로 옮기는 경우가 늘고 있습니다. I/O Kit는 사용자 프로세스가 드라이버와 통신하는 데 쓰는 사용자 클라이언트 인터페이스도 제공합니다. 별도 페이지에서 레지스트리, 매칭 모델, 사용자 클라이언트, 공격 표면을 설명합니다.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-in-macos-architecture"></span><span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span>보조 프로세서와 전용 보안 하드웨어

Apple Silicon 또는 T2 칩이 탑재된 Mac에는 자체 Boot ROM과 AES 엔진을 갖춘 **Secure Enclave**가 있습니다. Secure Enclave는 안전한 키 생성과 저장, 생체 인증 처리, 데이터 보호 기능에 쓰이는 키 계층을 지원합니다. Apple 플랫폼은 지연에 민감한 작업을 주 CPU 코어에서 분리하고 보안상 중요한 기능을 격리하기 위해 다른 보조 프로세서도 사용합니다. 역할과 인터페이스는 모델과 OS 버전에 따라 다릅니다. 저수준 펌웨어 및 메일박스의 세부 사항은 구현에 따라 달라지므로 해당 기기에서 확인해야 합니다. <sup>[[2]](#references)</sup>

보안 검토 시 macOS의 공격 표면이 일반 사용자 프로세스와 XNU 커널 외부로도 이어진다는 점을 고려해야 합니다. 드라이버, 펌웨어 파서, 공유 메모리 인터페이스, I/O Kit나 DriverKit의 사용자 클라이언트는 전용 하드웨어에 대한 접근을 중개할 수 있습니다. 취약점 악용의 영향을 판단하기 전에 구성 요소, 하드웨어 세대, 신뢰 경계를 확인하세요.

다음 표에는 Mac 모델에 따라 적용 범위가 다른 저수준 확인 항목을 정리했습니다. Apple 문서에는 Secure Enclave와 하드웨어 보안 경계가 설명되어 있습니다. Asahi Linux와 `m1n1`은 Apple Silicon 기기와 보조 프로세서 통신에 대한 리버스 엔지니어링 자료를 제공합니다. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| 구성 요소 | 대상 기기에서 확인할 아키텍처 및 공격 표면 | 침해 시 발생할 수 있는 영향 |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | 자체 마이크로커널, Boot ROM, 보안 부팅 체인을 갖춘 전용 ARM 프로세서입니다. 일반적으로 분리된 보안 환경에서 동작한다고 설명되며, 정확한 예외 수준은 SoC에 따라 다릅니다. SEP 펌웨어 업데이트, macOS에서 메일박스와 통신하는 드라이버, `seputil`과 `securityd` 같은 사용자 공간 중개 프로세스를 확인하세요. | 장기 키 자료 노출, 생체 인증 정책 우회, FileVault 또는 Apple Pay 보호 기능 약화. |
| **System Management Controller (SMC)** | 애플리케이션 프로세서의 일반적인 ARM 예외 수준 모델 바깥에 있는 컨트롤러에서 독점 펌웨어가 동작합니다. macOS는 플랫폼 및 I/O Kit 드라이버를 통해 서비스에 접근합니다. USB-C 전원 입력, 팬과 배터리 관리, 센서 인터페이스, 펌웨어 업데이트 경로를 확인하세요. | 온도 제한 우회, 전원 조작, 센서 데이터 위조, 서비스 거부 또는 펌웨어나 NVRAM에 대한 지속성 확보. |
| **T1/T2 보안 칩** | bridgeOS를 실행하고 자체 ARM 실행 환경과 보안 부팅 경로를 갖춘 별도의 Apple SoC입니다. 일반적으로 PCIe나 USB와 유사하다고 설명되는 장치 채널을 사용하며, I/O Kit 드라이버를 통해 macOS와 통신합니다. DFU 및 복원 경로, `tccd` 관련 IPC, 브리지를 거치는 미디어 처리 경로와 입력 서비스를 확인하세요. | 보안 부팅 약화, SSD 키 노출, 카메라나 마이크 접근 제어 악용 또는 HID 입력 에뮬레이션. |
| **Display Coprocessor (DCP)** | 리버스 엔지니어링 자료에 따르면 디스플레이 펌웨어는 공유 디스크립터 버퍼, DCP 서비스 인터페이스, DART IOMMU 보호를 갖춘 격리 환경에서 실행됩니다. `DCPAVService` 관련 인터페이스와 펌웨어 이미지 파서를 확인하세요. 특정 예외 수준을 판단하기 전에 해당 SoC를 확인해야 합니다. | 임의 프레임 삽입, 프레임 버퍼 노출 또는 디스플레이 파이프라인의 서비스 거부. |
| **Apple Neural Engine (ANE)** | 범용 ARM 코어와 구분되는 전용 머신러닝 클러스터입니다. macOS는 Core ML, `ANECompilerService`와 같은 컴파일러 서비스, 컴파일된 `.ane` 모델, I/O Kit 인터페이스, 펌웨어 로더를 통해 접근합니다. | 모델 또는 처리된 오디오·영상 데이터 노출, 추론 결과 변조, 파서나 드라이버 결함을 통한 권한 상승. |
| **AGX GPU** | 펌웨어는 별도 스케줄러가 있는 맞춤형 GPU 코어에서 실행됩니다. EL0 애플리케이션은 커널이 검증하는 인터페이스로 Metal 명령과 공유 버퍼를 전달합니다. 이러한 인터페이스에는 `com.apple.AGXFirmware` 같은 AGX 드라이버 및 펌웨어 구성 요소가 포함됩니다. | DMA를 통해 접근 가능한 메모리 노출, GPU 드라이버를 통한 샌드박스 탈출 또는 펌웨어 침해의 지속. |
| **Apple Video Encoder 및 미디어 엔진** | 리버스 엔지니어링 자료에서는 미디어 펌웨어가 EL1과 유사한 격리 환경에서 실행된다고 설명합니다. 코덱 비트스트림, 매개변수 집합, 사용자가 제어하는 버퍼, VideoToolbox, `AppleAVE2` 같은 드라이버 계열은 파서 검토 시 주요 확인 대상입니다. | 압축되지 않은 프레임 노출, DRM 우회 또는 DMA 엔진에 접근할 수 있는 코드 실행. |
| **Image Signal Processor (ISP)** | 보안 카메라 처리 펌웨어는 미디어 엔진 클러스터와 연결되며, macOS 카메라 드라이버는 애플리케이션 프로세서에서 실행됩니다. 카메라 HAL, 원시 프레임 디스크립터, ISP 설정 큐, I/O Kit 인터페이스, 펌웨어 업데이트가 주요 검토 대상입니다. | 원시 영상의 은밀한 수집, 개인정보 표시등 우회, 이미지 위조 또는 드라이버나 펌웨어 침해. |
| **AMX 행렬 유닛** | 보조 프로세서와 유사한 이 유닛은 생성된 사용자 코드 또는 커널 코드가 사용할 수 있는 아키텍처별 명령으로 접근할 수 있습니다. 커널의 AMX 상태 가상화, 컨텍스트 전환, `thread_set_state`, 사용자 공간 코드 생성을 확인하세요. | 프로세스 간 행렬 레지스터 정보 노출, 워크로드 식별, 커널 상태 관리 손상을 통한 권한 상승. |

이 보조 프로세서들은 플랫폼 신뢰 체인의 일부입니다. Apple 문서는 T2 칩과 Secure Enclave의 별도 보안 부팅 절차, Apple 서명 소프트웨어 업데이트의 승인, 보조 프로세서 펌웨어 무결성 보호를 설명합니다. 리버스 엔지니어링으로 분석한 일부 구성 요소는 인증된 메일박스나 드라이버 프로토콜도 사용할 수 있습니다. 도전-응답 핸드셰이크는 모든 기기에 동일하게 적용된다고 가정하지 말고 해당 하드웨어와 펌웨어에서 확인하세요. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC와 프로세스 간 통신

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>macOS 커널 확장

커널 확장(.kext)의 코드가 높은 권한으로 실행되므로 macOS는 **커널 확장 로드를 엄격하게 제한합니다**. 기본 설정에서는 제한을 우회하지 않는 한 사실상 로드할 수 없습니다.

다음 페이지에서는 macOS가 **커널 캐시**에 로드한 `.kext`를 추출하는 방법도 설명합니다.

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>macOS 시스템 확장

macOS는 여러 보안, 네트워크, 드라이버 구성 요소가 커널 대신 사용자 공간에서 동작하도록 시스템 확장과 DriverKit을 제공합니다. Apple은 필요한 기능을 제공할 수 있다면 이러한 방식을 권장합니다. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="rapid-security-response-rsr"></span><span class="translation-source-anchor" id="cryptexes--rsr-rapid-security-response"></span><span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span>Cryptex 및 신속 보안 대응

**Cryptex**는 암호학적으로 봉인된 확장으로, Apple이 일부 OS 구성 요소를 봉인된 시스템 볼륨과 별도로 배포하고 마운트할 수 있게 하는 봉인된 디스크 이미지입니다. 신속 보안 대응(Rapid Security Responses, RSR)은 이 방식으로 지원되는 OS 버전에서 전체 업데이트 사이에 중요한 수정 사항을 배포했습니다. 정확한 cryptex 배치, 부팅 과정과의 통합 방식, RSR 사용 가능 여부는 버전에 따라 다릅니다. 이전 버전의 구성을 적용하기 전에 대상 시스템에서 확인하세요. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

RSR을 지원하는 Apple 운영체제에 관해 문서화된 구현 세부 사항은 다음과 같습니다.

- 신속 보안 대응을 적용할 수 있는 프레임워크, 공유 라이브러리, 애플리케이션은 Preboot 볼륨에 있는 최적화된 암호학적 봉인 디스크 이미지로 옮겨졌습니다.
- RSR은 전체 시스템 볼륨을 다시 봉인하지 않고도 cryptex의 기반 이미지에 패치를 적용할 수 있습니다.
- Cryptex 내용은 커널이 초기화된 뒤 준비됩니다. 파일 시스템 봉인 정보, 측정값, 신뢰 캐시는 별도의 Image4 티켓에 기록됩니다.
- 실행 중에는 검증된 cryptex 내용이 OS 네임스페이스에 마운트되거나 통합되므로 애플리케이션은 cryptex가 제공하는 버전을 찾을 수 있습니다. 부팅 과정의 기술 자료에는 전체 시스템 서비스를 사용할 수 있게 되기 전에 매니페스트와 루트 해시를 검증하는 절차도 나옵니다.
- RSR을 설치할 때 기기는 Apple 서명 서비스에서 기기에 연결된 Cryptex1 Image4 매니페스트를 요청합니다. 애플리케이션 프로세서의 기존 부팅 티켓은 유지됩니다.
- macOS에서는 Safari의 구성 요소처럼 패치된 일부 애플리케이션 요소가 시스템을 재부팅하지 않고 애플리케이션을 다시 실행하는 것만으로 활성화될 수 있습니다.
- Apple은 문제가 있는 RSR을 제거할 수 있습니다. 사용자도 지원되는 시스템에서 RSR을 제거한 뒤 다시 적용할 수 있습니다.
- 초기 RSR의 기술 자료에서는 롤백 구성 요소를 **antipatch**라고 부릅니다. 이 구성 요소는 cryptex 내용을 기본 OS의 상태로 되돌립니다.
- RSR 다운로드는 일반적으로 전체 OS 업데이트보다 작습니다. 과거에는 최소 배터리 잔량 등 설치 조건도 덜 엄격했지만 이러한 조건은 변경될 수 있습니다.


## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Hardware security overview](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - System Extensions](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple Support - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Apple-silicon platform documentation](https://asahilinux.org/docs/)
- [8] [Asahi Linux - `m1n1` Apple-silicon experimentation tools](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses in Apple operating systems](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Secure software updates](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Operating system integrity](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
