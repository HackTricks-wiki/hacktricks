# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>기본 포렌식 방법론

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>증거 유형별 선택

책 탐색 메뉴에서 **디지털 포렌식** 섹션을 이용하거나, 이미 보유한 증거에 맞는 시작 지점을 선택하세요. 아래 섹션에서는 플랫폼별 아티팩트 및 악성코드 분석으로도 이동할 수 있습니다.

| 증거 또는 작업 | 여기서 시작 |
| --- | --- |
| 확보할 장치 또는 디스크 이미지 | [이미지 확보 및 검증](image-acquisition-and-mount.md#acquisition) |
| 조사를 위해 마운트할 이미지 | [이미지 마운트 및 악성 파일 시스템 처리](image-acquisition-and-mount.md#mount) |
| 라이브 시스템 메모리 획득 | [플랫폼별 메모리 획득 진입점](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| 메모리 이미지 | [메모리 덤프 분석 및 Volatility](memory-dump-analysis/README.md#volatility) |
| 소형 크래시 덤프 | [미니덤프 크래시 보고서 검사](memory-dump-analysis/README.md#mini-dump-crash-report) |
| 네트워크 캡처 | [PCAP 검사 및 정보 추출](pcap-inspection/README.md#extract-information) |
| Zeek 로그 | [Zeek 연결 및 DNS 로그 분석](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Windows 파일 시스템, 애플리케이션 또는 레지스트리 증거 | [Windows 아티팩트 카탈로그](windows-forensics/README.md#choose-by-evidence-type) |
| Windows 이벤트 로그(EVTX) | [로그 위치, 뷰어 및 이벤트 분석](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux 시스템/인증 로그 및 기록 | [Linux 로그 파일 및 기록 아티팩트](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux systemd 저널 또는 감사 기록 | [저널 보존, 오프라인 검사 및 필터링](linux-log-analysis.md#systemd-journal-triage-journalctl); [auditd 귀속 및 키 기반 검색](linux-log-analysis.md#audit-framework-triage-auditd) |
| 파일 변경 또는 기준선 편차 | [파일 무결성 모니터링(FIM) 및 기준선 비교](file-integrity-monitoring.md#baseline) |
| 복구된 애플리케이션 또는 파일 형식 아티팩트 | [소프트웨어 및 파일 유형별 검사](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>이미지 생성 및 마운트


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>악성코드 분석

이미지를 확보한 뒤 가장 먼저 수행해야 하는 단계는 **아닙니다**. 하지만 파일, 파일 시스템 이미지, 메모리 이미지, pcap 등이 있다면 이러한 악성코드 분석 기법을 독립적으로 사용할 수 있으므로, **이러한 작업을 염두에 두는 것이 좋습니다**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>이미지 검사

기기의 **포렌식 이미지**를 받았다면 **파티션과 파일 시스템을 분석**하고, 잠재적으로 **흥미로운 파일**을 **복구**하는 작업을 시작할 수 있습니다(삭제된 파일도 포함). 방법은 다음에서 알아보세요:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

사용된 운영체제와 플랫폼에 따라 찾아야 할 흥미로운 아티팩트가 달라집니다:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

잠금된 Android 기기, 획득 경로 및 메모리 이미징에 대해서는 [Android 포렌식](android-forensics.md)을 참조하세요.

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>특정 파일 형식 및 소프트웨어 심층 검사

매우 **의심스러운** **파일**이 있다면, 해당 파일을 만든 **파일 형식과 소프트웨어에 따라** 여러 **기법**이 유용할 수 있습니다.\
다음 페이지에서 유용한 기법을 알아보세요:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

데이터를 숨기고 있을 가능성이 있는 이미지, 오디오, 문서 또는 기타 복구 파일에는 형식별 추출을 하기 전에 [스테가노그래피 초기 분석 절차](../../stego/workflow/README.md#quick-triage-checklist)를 사용하세요.

특히 다음 페이지를 언급하고 싶습니다:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>메모리 덤프 검사


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap 검사


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**안티 포렌식 기법**

안티 포렌식 기법이 사용될 가능성을 염두에 두세요:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>파일 무결성 모니터링 및 기준선


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>참고 자료

{{#include ../../banners/hacktricks-training.md}}
