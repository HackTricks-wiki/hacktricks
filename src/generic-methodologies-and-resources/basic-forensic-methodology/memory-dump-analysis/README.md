# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Memory dump 분석

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="start"></span>시작

먼저 pcap에서 **악성코드**를 **검색**하세요. [**악성코드 분석**](../malware-analysis.md)에서 소개한 **도구**를 사용하세요.

## [Volatility](volatility-cheatsheet.md)

**Volatility는 메모리 덤프 분석을 위한 오픈 소스 프레임워크입니다**. 이 Python 도구는 외부 소스나 VMware 가상 머신에서 가져온 덤프를 분석하고, 덤프의 OS 프로필을 바탕으로 프로세스와 비밀번호 같은 데이터를 식별합니다. 플러그인으로 기능을 확장할 수 있어 포렌식 조사에 유용합니다.<sup>[[1]](#references)[[2]](#references)</sup>

[**여기에서 명령어 요약표를 확인하세요**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>미니덤프 충돌 보고서

덤프 크기가 몇 KB에서 몇 MB 정도라면 전체 메모리 덤프가 아니라 미니덤프 충돌 보고서일 수 있습니다.<sup>[[3]](#references)</sup>

![Volatility의 미니덤프 충돌 보고서. 미니덤프로 식별된 작은 덤프 파일](<../../../images/image (532).png>)

Visual Studio가 설치되어 있다면 이 파일을 열어 프로세스 이름, 아키텍처, 예외 세부 정보, 로드된 모듈 등 기본 정보를 확인할 수 있습니다.<sup>[[4]](#references)</sup>

![Volatility의 미니덤프 충돌 보고서. Visual Studio에서 확인할 수 있는 프로세스 이름, 아키텍처, 예외 정보](<../../../images/image (263).png>)

예외를 조사하고 모듈의 디스어셈블리도 확인할 수 있습니다.<sup>[[4]](#references)</sup>

![Visual Studio 미니덤프 작업 패널의 네이티브 디버깅 및 기호 경로 설정 옵션](<../../../images/image (142).png>)

![Visual Studio에서 미니덤프 예외 지점의 명령어를 보여 주는 디스어셈블리 화면](<../../../images/image (610).png>)

Visual Studio로도 덤프를 살펴볼 수 있지만, 심층 분석에는 다른 도구가 더 적합합니다.

**IDA** 또는 **Radare**로 파일을 **열어** **심층적으로** 검사하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility 사용법](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Minidump 파일](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Visual Studio 디버거에서 dump 파일 사용](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
