# <span class="translation-source-anchor" id="stego-workflow"></span>스테가노그래피 분석 흐름

{{#include ../../banners/hacktricks-training.md}}

대부분의 스테가노그래피 문제는 무작위 도구를 시도하는 것보다 체계적으로 분류하는 편이 더 빠르게 해결됩니다.

## <span class="translation-source-anchor" id="core-flow"></span>기본 흐름

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>빠른 초기 점검 목록

다음 두 가지 질문에 효율적으로 답하는 것이 목표입니다.

1. 실제 컨테이너/형식은 무엇인가?
2. 페이로드는 메타데이터, 추가된 바이트, 삽입된 파일, 아니면 콘텐츠 수준의 스테가노그래피에 있는가?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) 컨테이너 식별

```bash
file target
ls -lah target
```

`file` 명령 결과와 확장자가 일치하지 않으면 확장자를 신뢰하지 말고 시그니처를 조사하세요. `file`도 휴리스틱에 의존하므로 형식이 잘못되었거나 폴리글롯인 입력에 혼동될 수 있습니다. 적절한 경우 일반적인 형식을 컨테이너로 취급하세요(예: OOXML 문서는 ZIP 패키지입니다).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) 메타데이터와 명백한 문자열 확인

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

여러 인코딩을 시도하세요.

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) 추가 데이터/삽입된 파일 확인

```bash
binwalk target
binwalk -e target
```

추출에 실패했지만 시그니처가 보고되면 `dd`로 오프셋을 직접 지정해 데이터를 추출한 뒤, 추출한 영역에 `file`을 다시 실행하세요.

시작점이 복구된 파일이 아니라 디스크 이미지라면, 먼저 [포렌식 파일 카빙 및 복구 도구](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md)를 사용해 후보 파일을 복구한 다음, 각 파일에 이 작업 흐름을 적용하세요.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) 이미지인 경우

- 이상 징후 검사: `magick identify -verbose file`
- PNG/BMP라면 비트 평면/LSB를 열거하세요: `zsteg -a file.png`
- PNG 구조 검증: `pngcheck -v file.png`
- 채널/평면 변환으로 내용이 드러날 수 있다면 시각적 필터(Stegsolve / StegoVeritas)를 사용하세요.

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) 오디오인 경우

- 먼저 스펙트로그램을 확인하세요(Sonic Visualiser).
- 스트림 디코딩/검사: `ffmpeg -v info -i file -f null -`
- 오디오가 규칙적인 톤처럼 들리면 DTMF 디코딩을 시도하세요.

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>기본 도구

메타데이터 페이로드, 뒤에 덧붙은 바이트, 확장자로 위장한 임베디드 파일 등 자주 발생하는 컨테이너 수준 사례를 찾아냅니다.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

저장소: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

프로젝트 저장소: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>컨테이너, 덧붙인 데이터, 폴리글롯 트릭

많은 스테가노그래피 문제는 유효한 파일 뒤에 추가 바이트가 있거나, 확장자로 위장한 임베디드 아카이브가 포함되어 있습니다.

#### <span class="translation-source-anchor" id="appended-payloads"></span>덧붙인 페이로드

많은 형식은 끝에 붙은 바이트를 무시합니다. ZIP/PDF/스크립트를 이미지/오디오 컨테이너 뒤에 덧붙일 수 있습니다.

빠른 확인:

```bash
binwalk file
tail -c 200 file | xxd
```

오프셋을 알고 있다면 `dd`로 추출하세요:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>매직 바이트

`file`이 파일 형식을 판별하지 못한다면 `xxd`로 매직 바이트를 확인하고 알려진 시그니처와 비교하세요:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP으로 위장한 파일

확장자가 ZIP이 아니어도 `7z`와 `unzip`을 사용해 보세요:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>스테가노그래피 인근의 특이 사례

스테가노그래피와 함께 자주 등장하는 패턴(QR-from-binary, 점자 등)을 살펴볼 수 있는 빠른 링크입니다.

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>바이너리에서 QR 코드 만들기

데이터 덩어리의 길이가 완전제곱수라면 이미지/QR 코드의 원시 픽셀 데이터일 수 있습니다.

```python
import math
math.isqrt(2500)  # 50
```

바이너리-이미지 변환 도구:

- dCode 이진 이미지 도구.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>점자

- Branah 점자 번역기.<sup>[[6]](#references)</sup>

더 다양한 스테가노그래피 도구 모음과 기법별 자료는 함께 제공되는 stego-toolkit과 0xRick의 엄선 목록을 참조하세요.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [DominicBreuker/stego-toolkit - 가장 많이 쓰이는 스테가노그래피 도구를 한데 묶은 Docker 이미지](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston 외 — ECMA-376 오픈 패키징 규약](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — 이진 이미지](https://www.dcode.fr/binary-image)
- [6] [Branah — 점자 번역기](https://www.branah.com/braille-translator)
- [7] [0xRick - 스테가노그래피 자료](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
