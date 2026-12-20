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

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>냉동 시스템의 감독 제어기 악용

냉동 시스템 관리자는 압축기 및 케이스 제어기를 조정하지만, 케이스를 직접 냉각하지는 않습니다. 따라서 관리 인터페이스에 접근하면 일반적인 설정 배포를 통해 여러 하위 장치를 제어할 수 있습니다. 이는 온도 조절기 하나의 설정을 변경하거나 압축기를 직접 구동하는 것과는 다릅니다.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>날짜 기반 유지보수 코드 로그인

영향을 받는 Danfoss 시스템 관리자에서는 계정 비밀번호 대신 제어기의 날짜에서 도출된 코드를 허용하는 대체 XML 로그인을 사용할 수 있습니다.<sup>[[2]](#references)[[3]](#references)</sup> SM800 및 SC255에서는 Synacktiv는 `eds_only` 및 `quantum_only` 속성이 `xml_load_file`과 `check_authorize`를 거쳐 `check_code_of_day`로 이어지는 것을 추적했습니다. 이 권고문에는 `read_date_time`을 `xml.cgi`에서 호출하면 인증 없이 컨트롤러의 날짜가 노출된다는 내용도 있습니다.<sup>[[2]](#references)</sup> Claroty는 AK-SM 800A에서도 이에 대응하는 `getauth` 경로를 확인했지만, 트리거 속성은 공개하지 않았습니다. 구형 모델의 속성 이름이 해당 플랫폼에서도 작동한다고 가정해서는 안 됩니다.<sup>[[3]](#references)</sup>

Synacktiv는 인증 없이 날짜를 조회하는 방법을 다음과 같이 설명합니다.<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

이 코드에는 장치별 비밀값이 없습니다. [펌웨어](../hardware-physical-access/firmware-analysis/)에서 알고리즘을 알아내면 동일한 영향을 받는 구현을 사용하는 장치에서 날짜에 유효한 자격 증명을 얻을 수 있습니다.<sup>[[2]](#references)[[3]](#references)</sup> 먼저 모델과 펌웨어를 확인하세요. 날짜 응답만으로는 대체 로그인이 가능하거나 세션이 생성되었다고 단정할 수 없습니다.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>일괄 구성 변경과 제상 히터 악용

관리자 권한을 얻은 뒤 시스템 매니저에 매핑된 케이스 컨트롤러와 구성 배포 기능으로 여러 컨트롤러를 한꺼번에 업데이트할 수 있는지 확인합니다. 케이스의 설정 온도를 변경해도 일반적으로 캐비닛은 실내 온도까지만 따뜻해집니다. 주변 온도보다 더 높이 가열하려면 케이스 컨트롤러의 전기식 증발기 제상 히터를 제어해야 합니다. 제상 시에는 냉각이 중단되고 센서 또는 타이머가 주기를 종료할 때까지 히터가 작동합니다. 대신 제상 방식, 일정, 종료 온도 및 시간 제한을 변경하면 히터를 계속 작동시킬 수 있습니다. 매니저는 이러한 변경 사항을 여러 케이스에 배포하고 관련 경보를 억제할 수 있으므로, 감독 시스템 한 곳의 침해가 매장 전체의 프로세스 변경으로 이어질 수 있습니다.<sup>[[4]](#references)</sup>

이는 물리적 공정에 대한 위험이며, 실제 운영 중인 시스템에서 안전하게 수행할 수 있는 개념 증명이 아닙니다. 열 차단 장치가 있으면 히터 작동을 제한할 수 있지만, 계속 작동하면 기존의 취약한 전기 연결부도 과열될 수 있습니다. 구성 및 영향을 검증할 때는 승인된 실험실을 이용하거나 운영자의 공정 안전 계획을 따르세요.<sup>[[4]](#references)</sup>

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
- [2] [Synacktiv - Danfoss System-Managers SM800 및 SC255의 인증 우회](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - 컨트롤러를 얼리고 식품을 해동하기](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - 냉장고를 데우는 데 국가 차원의 공격자는 필요하지 않습니다](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
