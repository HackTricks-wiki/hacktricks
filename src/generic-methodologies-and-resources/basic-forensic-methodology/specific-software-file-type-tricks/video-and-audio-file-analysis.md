# 비디오 및 오디오 파일 분석

{{#include ../../../banners/hacktricks-training.md}}

**오디오와 비디오 파일 조작**은 **CTF 포렌식 문제**에서 자주 다루는 주제입니다. **스테가노그래피**와 메타데이터 분석을 활용해 비밀 메시지를 숨기거나 찾아냅니다. 파일의 메타데이터를 검사하고 콘텐츠 유형을 식별하려면 **[mediainfo](https://mediaarea.net/en/MediaInfo)** 및 **`exiftool`** 같은 도구가 필수적입니다.<sup>[[1]](#references)</sup>

오디오 문제에서는 **[Audacity](http://www.audacityteam.org/)** 같은 도구로 파형을 살펴보고 스펙트로그램을 분석해 오디오에 인코딩된 텍스트를 찾아낼 수 있습니다. 스펙트로그램을 자세히 분석할 때는 **[Sonic Visualiser](http://www.sonicvisualiser.org/)** 사용을 권장합니다. **Audacity**를 사용하면 트랙을 느리게 하거나 역재생해 숨겨진 메시지를 찾을 수 있습니다. 명령줄 도구인 **[Sox](http://sox.sourceforge.net/)** 도구는 오디오 파일 변환과 편집에 유용합니다.<sup>[[1]](#references)</sup>

**최하위 비트(LSB)** 조작은 오디오와 비디오 스테가노그래피에서 흔히 쓰이는 기법으로, 미디어 파일의 일정한 크기의 블록에 데이터를 숨깁니다. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** 도구는 **DTMF 톤**이나 **모스 부호**로 숨긴 메시지를 해독하는 데 유용합니다.<sup>[[1]](#references)</sup>

비디오 문제에서는 오디오와 비디오 스트림을 묶는 컨테이너 형식이 자주 등장합니다. 이 형식을 분석하고 조작할 때는 스트림을 분리하고 콘텐츠를 재생할 수 있는 **[FFmpeg](http://ffmpeg.org/)** 도구가 널리 쓰입니다. 개발자는 **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** 도구를 통해 Python에서 FFmpeg 기능을 사용하고 복잡한 작업을 스크립트로 처리할 수 있습니다.<sup>[[1]](#references)</sup>

이처럼 다양한 도구가 필요한 이유는 CTF 문제에서 오디오와 비디오 파일에 숨겨진 데이터를 찾으려면 여러 분석 및 조작 기법을 활용해야 하기 때문입니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [비디오 및 오디오 파일 분석 – Trail of Bits CTF Field Guide](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
