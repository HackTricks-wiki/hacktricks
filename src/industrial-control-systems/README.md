# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>산업 제어 시스템 해킹

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>이 섹션 소개

이 섹션에서는 산업 제어 시스템(ICS)의 구성 요소, 아키텍처, 프로토콜 및 보안 평가 방법을 소개합니다. ICS는 물리적 프로세스를 모니터링하거나 변경을 일으키는 프로그래밍 가능 시스템 및 장치를 포괄하는 더 넓은 운영 기술(OT) 분야의 일부입니다. 일반적인 예로는 감시 제어 및 데이터 수집(SCADA) 시스템, 분산 제어 시스템(DCS), 프로그래머블 로직 컨트롤러(PLC)가 있습니다.<sup>[[1]](#references)</sup>

이러한 환경에서 보안 작업을 수행할 때는 공정 안전, 신뢰성, 가용성, 결정론적 작동, 장비 수명 주기 등 기존 IT와 다른 요구 사항을 고려해야 합니다. 기술적으로 유효한 보안 제어라도 물리적 프로세스를 방해한다면 적절하지 않을 수 있으므로, 테스트와 개선 작업은 시스템 소유자 및 운영 담당자와 조율해야 합니다.<sup>[[1]](#references)</sup>

시스템 침해나 우발적인 교란은 생산 중단, 장비 손상, 위험 물질 유출, 환경 피해, 부상 또는 인명 손실을 초래할 수 있습니다. 물리적 영향이 발생할 수 있으므로 능동적 테스트에 앞서 제어 대상 프로세스와 안전 운전 한계를 이해해야 합니다.<sup>[[1]](#references)</sup>

많은 OT 환경에는 장비의 수명이 길고 변경 시 운영 및 안전 테스트가 필요하기 때문에 레거시 운영 체제, 애플리케이션 및 프로토콜이 여전히 사용됩니다. 일부 프로토콜은 최신 인증이나 암호화 없이 설계되었으며, 공급업체 지원이나 유지보수 시간의 제약으로 패치 적용이 어려울 수 있습니다. 직접 업그레이드가 불가능한 경우에는 네트워크 분할, 접근 제어 및 모니터링으로 보완하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>평가 우선순위

먼저 제어 대상 프로세스, 시스템 경계, 네트워크 토폴로지, 자산, 데이터 흐름, 신뢰 관계 및 외부 연결을 파악합니다. 같은 종류의 장치라도 현장마다 기능이 다를 수 있으므로, 한 환경의 아키텍처나 영향 모델이 다른 환경에도 적용된다고 가정하지 마세요.<sup>[[1]](#references)</sup>

가능하면 수동적 탐색과 기존 엔지니어링 문서를 우선 활용하세요. 능동적 스캔이나 익스플로잇은 안전 제약, 유지보수 시간, 복구 절차 및 중단 조건을 정의한 승인된 테스트 계획에 따라 수행해야 합니다. 발견 사항은 사이버 보안 영향뿐만 아니라 물리적 프로세스에 미칠 수 있는 영향도 고려해 평가해야 합니다.<sup>[[1]](#references)</sup>

이와 같은 아키텍처 지식은 자산 목록 작성, 네트워크 분할, 모니터링, 사고 대응 및 위험 기반 취약점 관리 등의 방어 활동에도 활용됩니다.<sup>[[1]](#references)</sup>

냉장 진열대에 대한 감독 제어의 모델별 예시는 [날짜에서 파생된 유지보수 코드 로그인 및 일괄 구성/제상 히터 악용](supervisory-refrigeration-controller-abuse.md)을 참조하세요.

## <span class="translation-source-anchor" id="protocol-entry-points"></span>프로토콜 진입점

프로토콜별 테스트 장은 네트워크 서비스에 있습니다. 이 OT 평가 개요를 서비스 점검의 대체물로 여기지 말고, 대상에서 관찰된 프로토콜을 선택하세요:

- [DDS/RTPS 검색 및 서비스 사칭](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface)은 로보틱스 및 기타 실시간 시스템에서 참가자, 토픽, 서비스 게이트웨이의 신뢰 경계를 다룹니다.
- [Modbus(TCP 및 직렬 변형)](../network-services-pentesting/pentesting-modbus.md)에서는 기능 코드와 레지스터 액세스를 다룹니다.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md)에서는 MMS 서비스 및 관련 GOOSE/SV 트래픽을 다룹니다.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md)에서는 서비스 열거 및 제어 지점을 다룹니다.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md)에서는 기능 코드와 제어 의미를 다룹니다.
- [EtherNet/IP(CIP)](../network-services-pentesting/44818-ethernetip.md)에서는 장치 식별 및 CIP 열거를 다룹니다.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md)에서는 DCP, RT 및 CM-RPC를 다룹니다.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md)에서는 산업용 데이터 교환 서비스를 다룹니다.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md)은 빌딩 자동화 제어 네트워크를 다룹니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [NIST SP 800-82 Rev. 3 - 운영 기술(OT) 보안 가이드](https://csrc.nist.gov/pubs/sp/800/82/r3/final)

{{#include ../banners/hacktricks-training.md}}
