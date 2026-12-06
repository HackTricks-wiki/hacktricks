# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>비디오 및 오디오 파일 분석

{{#include ../../../banners/hacktricks-training.md}}

**오디오 및 비디오 파일 조작**은 **CTF 포렌식 과제**의 핵심 요소로, **스테가노그래피**와 메타데이터 분석을 활용해 비밀 메시지를 숨기거나 찾아냅니다. **[mediainfo](https://mediaarea.net/en/MediaInfo)** 및 **`exiftool`** 과 같은 도구는 파일 메타데이터를 검사하고 콘텐츠 유형을 파악하는 데 필수적입니다.<sup>[[1]](#references)</sup>

오디오 과제에서는 파형을 확인하고 스펙트로그램을 분석하는 데 탁월한 도구인 **[Audacity](http://www.audacityteam.org/)** 가 특히 유용하며, 오디오에 인코딩된 텍스트를 찾아내는 데 필수적입니다. 자세한 스펙트로그램 분석에는 **[Sonic Visualiser](http://www.sonicvisualiser.org/)** 를 적극 권장합니다. **Audacity**를 사용하면 트랙의 재생 속도를 낮추거나 역재생하는 등 오디오를 조작해 숨겨진 메시지를 찾아낼 수 있습니다. 명령줄 유틸리티인 **[Sox](http://sox.sourceforge.net/)** 는 오디오 파일 변환과 편집에 탁월합니다.<sup>[[1]](#references)</sup>

**최하위 비트(LSB)** 조작은 오디오 및 비디오 스테가노그래피에서 흔히 쓰이는 기법으로, 미디어 파일의 고정 크기 청크를 활용해 데이터를 은밀하게 삽입합니다. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** 는 **DTMF 톤**이나 **모스 부호**로 숨겨진 메시지를 디코딩하는 데 유용합니다.<sup>[[1]](#references)</sup>

오디오 스펙트로그램, WAV LSB 및 DTMF 추출 절차는 [오디오 스테가노그래피](../../../stego/audio/README.md)를 참조하세요.

비디오 과제에서는 오디오와 비디오 스트림을 함께 담는 컨테이너 형식이 자주 사용됩니다. 이러한 형식을 분석하고 조작할 때는 **[FFmpeg](http://ffmpeg.org/)** 가 대표적인 도구로, 스트림을 역다중화하고 콘텐츠를 재생할 수 있습니다. 개발자는 **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** 를 사용해 FFmpeg 기능을 Python에 통합하고, 스크립트를 통해 고급 작업을 수행할 수 있습니다.<sup>[[1]](#references)</sup>

이처럼 다양한 도구는 CTF 과제에서 요구되는 다재다능함을 보여줍니다. 참가자는 오디오 및 비디오 파일 내에 숨겨진 데이터를 찾아내기 위해 폭넓은 분석 및 조작 기법을 활용해야 합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [비디오 및 오디오 파일 분석 – Trail of Bits CTF 필드 가이드](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
