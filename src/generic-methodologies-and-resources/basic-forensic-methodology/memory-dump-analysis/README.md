# <span class="translation-source-anchor" id="memory-dump-analysis"></span>메모리 덤프 분석

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>증거 또는 작업에 따라 선택

이미 확보한 증거에 적합한 분석 경로를 선택하거나 플랫폼별 수집 링크를 따르세요. 각 워크플로에는 수집 전제 조건과 제한 사항이 안내되어 있습니다.

| 증거 또는 작업 | 여기서 시작 |
| --- | --- |
| 수집된 시스템 메모리 이미지 | [Volatility 개요](#volatility) 및 [OS 심볼과 프로필](volatility-cheatsheet.md#os-profiles) |
| 소형 크래시 덤프 | [미니덤프 크래시 보고서 검사](#mini-dump-crash-report) |
| 실행 중인 Linux 시스템에서 메모리 수집 | [LiME 수집, 일치하는 커널 헤더 및 출력 형식](../linux-forensics.md#memory-dump) |
| Android 물리 메모리 수집 | [LiME 수집 및 기기/커널 전제 조건](../android-forensics.md#memory) |
| 지원되는 구형 Intel Mac에서 물리 메모리 수집 | [osxpmem 워크플로 및 최신 macOS의 제한 사항](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| macOS 프로세스 코어 덤프 캡처 | [LLDB 프로세스 덤프 및 연결 전제 조건](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| macOS 힙/VM 스냅샷 캡처 또는 검사 | [`.memgraph` 캡처, 오프라인 검사 및 차등 분류](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## <span class="translation-source-anchor" id="volatility"></span>[변동성](volatility-cheatsheet.md)

**Volatility는 메모리 덤프 분석을 위한 오픈 소스 프레임워크입니다**. 이 Python 도구는 외부 소스나 VMware VM에서 가져온 덤프를 분석하고, 덤프의 OS 프로필을 바탕으로 프로세스와 비밀번호 같은 데이터를 식별합니다. 플러그인으로 확장할 수 있어 포렌식 조사에 매우 다용도로 활용할 수 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

[**여기에서 치트시트를 확인하세요**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>미니덤프 크래시 보고서

덤프가 작으면(몇 KB 정도, 많아도 몇 MB) 전체 메모리 덤프가 아니라 미니덤프 크래시 보고서일 수 있습니다.<sup>[[3]](#references)</sup>

![Volatility - 미니덤프 크래시 보고서: Mini DuMP 크래시 보고서로 식별된 작은 덤프 파일](<../../../images/image (532).png>)

Visual Studio가 설치되어 있다면 이 파일을 열어 프로세스 이름, 아키텍처, 예외 세부 정보, 로드된 모듈과 같은 기본 정보를 확인할 수 있습니다.<sup>[[4]](#references)</sup>

![Volatility - 미니덤프 크래시 보고서: Visual Studio가 설치되어 있다면 이 파일을 열어 프로세스 이름, 아키텍처, 예외 정보 등을 확인할 수 있습니다...](<../../../images/image (263).png>)

예외를 살펴보고 모듈의 디스어셈블리도 확인할 수 있습니다.<sup>[[4]](#references)</sup>

![Visual Studio 미니덤프 작업 패널: 네이티브 디버깅 및 심볼 경로 설정 옵션](<../../../images/image (142).png>)

![미니덤프 예외에서 발생한 명령어의 Visual Studio 디스어셈블리](<../../../images/image (610).png>)

어쨌든 Visual Studio는 덤프를 심층 분석하기에 가장 적합한 도구는 아닙니다.

**열어서** **IDA**나 **Radare**로 **심층** 검사하는 것이 좋습니다.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>관련 PCAP 증거

PCAP에서 **악성코드**를 **검색**하기 시작하세요. [**악성코드 분석**](../malware-analysis.md)에서 언급한 **도구**를 사용하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility 사용법](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [미니덤프 파일](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Visual Studio 디버거에서 덤프 파일 사용](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
