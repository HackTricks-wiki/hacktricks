# <span class="translation-source-anchor" id="zips-tricks"></span>ZIP의 트릭

{{#include ../../../banners/hacktricks-training.md}}

**명령줄 도구**는 **ZIP 파일**을 관리하고 진단, 복구 및 암호 해독하는 데 필수적입니다. 주요 유틸리티는 다음과 같습니다.<sup>[[1]](#references)</sup>

- **`unzip`**: ZIP 파일의 압축이 풀리지 않는 이유를 보여 줍니다.
- **`zipdetails -v`**: ZIP 파일 형식 필드를 자세히 분석합니다.<sup>[[3]](#references)</sup>
- **`zipinfo`**: 압축을 풀지 않고 ZIP 파일의 내용을 나열합니다.
- **`zip -F input.zip --out output.zip`** 및 **`zip -FF input.zip --out output.zip`**: 손상된 ZIP 파일을 복구하려고 시도합니다.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: ZIP 암호에 사전 대입 및 무차별 대입 공격을 수행하는 도구입니다. 공격 가능성은 암호 검색 공간에 따라 달라집니다.<sup>[[15]](#references)</sup>

[Zip 파일 형식 사양](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)에는 ZIP 파일의 구조와 표준에 관한 포괄적인 세부 정보가 담겨 있습니다.<sup>[[4]](#references)</sup>

기존의 암호로 보호되는 ZIP 파일은 일반적으로 파일 이름과 크기를 노출합니다. 이는 RAR 및 7z에서 지원하는 헤더 암호화 방식과 다릅니다. ZipCrypto 알려진 평문 공격은 원래 암호가 아니라 **내부 암호화 키**를 복구합니다. 이 키만으로도 같은 암호로 암호화된 항목을 복호화할 수 있습니다.<sup>[[13]](#references)</sup> 이 공격에는 암호화 **전** 스트림의 알려진 바이트가 필요합니다. 저장 방식으로 압축된 항목의 경우 원본 파일의 바이트가 해당하지만, DEFLATE 방식으로 압축된 항목의 경우 압축된 바이트가 해당합니다. 따라서 압축 결과를 정확히 재현해야 할 수도 있습니다.<sup>[[13]](#references)[[14]](#references)</sup> 실제 작업 절차는 [알려진 평문 ZIP 공격](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack)을 참조하세요. 암호 분석에 대한 배경 정보는 [논문](https://math.ucr.edu/~mike/zipattacks.pdf)과 [설명 자료](https://www.hackthissite.org/articles/read/793)를 참조하세요.<sup>[[11]](#references)[[12]](#references)</sup> 이 ZipCrypto 공격은 AES로 암호화된 ZIP 항목에는 적용되지 않습니다.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>조작된 ZIP 헤더를 이용한 APK의 역공학 방해 트릭

최신 Android 악성코드 드로퍼는 형식이 잘못된 ZIP 메타데이터를 사용해 정적 분석 도구(jadx/apktool/unzip)를 무력화하면서도 APK를 기기에 설치할 수 있는 상태로 유지합니다. 가장 흔한 트릭은 다음과 같습니다.<sup>[[2]](#references)</sup>

- ZIP 일반 용도 비트 플래그(GPBF)의 비트 0을 설정해 암호화된 것처럼 위장
- 파서에 혼란을 주도록 크거나 사용자 지정된 추가 필드 악용
- 실제 아티팩트를 숨기기 위한 파일/디렉터리 이름 충돌(예: 실제 `classes.dex`와 같은 위치에 `classes.dex/`라는 디렉터리를 둠)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) 실제 암호화 없이 암호화된 것처럼 위장(GPBF 비트 0 설정)

Symptoms:
- `jadx-gui`에서 다음과 같은 오류가 발생합니다.
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- 유효한 APK의 `classes*.dex`, `resources.arsc` 또는 `AndroidManifest.xml`은 암호화될 수 없는데도, `unzip`에서 핵심 APK 파일의 암호를 묻습니다.
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

zipdetails로 탐지:

```bash
zipdetails -v sample.apk | less
```

로컬 헤더와 중앙 디렉터리 헤더의 일반 용도 비트 플래그를 확인하세요. 핵심 항목에서도 비트 0(암호화)이 설정된 것이 확실한 단서입니다.

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

휴리스틱: APK가 기기에 설치되어 실행되지만 도구에서 핵심 항목이 "암호화됨"으로 표시된다면 GPBF가 변조된 것입니다.

LFH(로컬 파일 헤더)와 CD(중앙 디렉터리) 항목 모두에서 GPBF 비트 0을 지워 수정합니다. 최소 바이트 패처:

<details>
<summary>최소 GPBF 비트 지우기 패처</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

비트 0만 변경해야 합니다. 예를 들어 `0A09`는 `0A08`이 되어야 하며, `0000`이 되어서는 안 됩니다. 이 최소 패처는 원시 바이트에서 헤더 시그니처를 검색하므로 파일 데이터 안에 시그니처와 비슷한 바이트가 있으면 오탐이 발생할 수 있습니다. 사본을 사용하고, 결과 항목 목록과 헤더를 확인한 뒤 출력을 사용하세요.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) 파서를 깨뜨리는 대용량/사용자 지정 Extra 필드

공격자는 디컴파일러를 교란하기 위해 헤더에 지나치게 큰 Extra 필드와 특이한 ID를 채워 넣습니다. 실제 공격 사례에서는 여기에 사용자 지정 마커(예: `JADXBLOCK` 같은 문자열)가 삽입된 것을 볼 수 있습니다.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

관찰된 예: 대용량 페이로드를 담은 `0xCAFE`("Java Executable") 또는 `0x414A`("JA:")와 같은 알 수 없는 ID입니다.<sup>[[2]](#references)</sup>

DFIR 휴리스틱:
- 핵심 항목(`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`)의 Extra 필드가 비정상적으로 크면 경고합니다.
- 해당 항목에서 알 수 없는 Extra ID가 발견되면 의심스러운 것으로 간주합니다.

실용적인 완화 방법: 아카이브를 다시 만들면(예: 추출한 파일을 다시 압축하면) 악성 Extra 필드가 제거됩니다. 가짜 암호화 때문에 도구가 추출을 거부한다면, 먼저 위와 같이 GPBF 비트 0을 지운 다음 다시 패키징합니다:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) 파일/디렉터리 이름 충돌(실제 아티팩트 숨기기)

ZIP에는 파일 `X`와 디렉터리 `X/`가 함께 들어갈 수 있습니다. 일부 압축 해제 도구와 디컴파일러는 혼동하여 디렉터리 항목으로 실제 파일을 덮어쓰거나 숨길 수 있습니다. `classes.dex` 같은 핵심 APK 이름과 충돌하는 항목에서 이러한 현상이 관찰되었습니다.

초기 분류 및 안전한 추출:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

수정 후 프로그래밍 방식으로 탐지:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

블루팀 탐지 아이디어:
- 로컬 헤더에서 암호화를 표시(GPBF 비트 0 = 1)하지만 설치 및 실행되는 APK에 플래그를 지정합니다.
- 핵심 항목에 대용량/알 수 없는 Extra 필드가 있는 경우 플래그를 지정합니다(`JADXBLOCK` 같은 마커를 확인).
- 특히 `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`에서 경로 충돌(`X`와 `X/`)이 있는 경우 플래그를 지정합니다.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>그 밖의 악성 ZIP 기법(2024~2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>연결된 중앙 디렉터리(다중 EOCD 회피)

2024년 피싱 캠페인에서 공격자들은 실제로 **두 개의 ZIP 파일을 연결한** 단일 바이너리 덩어리를 배포했습니다. 각 파일에는 자체 EOCD(중앙 디렉터리 끝) 레코드와 중앙 디렉터리가 있었습니다. 서로 다른 추출기가 서로 다른 디렉터리를 파싱했습니다(7-Zip은 첫 번째 디렉터리를, WinRAR는 마지막 디렉터리를 읽음). 이로 인해 공격자는 일부 도구에만 표시되는 페이로드를 숨길 수 있었습니다. 디렉터리 하나만 검사하는 스캐너는 다른 아카이브를 놓칠 수 있습니다.<sup>[[5]](#references)[[6]](#references)</sup>

**초기 분류 명령**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

EOCD가 두 개 이상 나타나거나 "페이로드 뒤에 데이터가 있음" 경고가 표시되면, 데이터 덩어리를 나누어 각 부분을 검사합니다:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>인용 중첩 / 중첩 엔트리 폭탄(비재귀형)

인용 중첩 ZIP 폭탄은 작은 **커널** (고도로 압축된 DEFLATE 블록)을 만든 뒤, 중첩되는 엔트리들에서 이를 재사용합니다. 완전 중첩 변형은 여러 중앙 디렉터리 엔트리가 하나의 로컬 헤더를 가리키는 방식이고, 인용 중첩 변형은 DEFLATE 스트림 안에 로컬 헤더를 인용합니다. 공개된 구성 방식은 중첩 아카이브 없이 28M:1을 넘는 비율을 달성합니다.<sup>[[7]](#references)</sup>

**빠른 탐지(LFH 오프셋 중복 확인)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**대응**
- 시험 실행으로 훑어봅니다: `zipdetails -v file.zip | grep -n "Local Header Offset"`를 실행하고 참조된 로컬 헤더 오프셋과 압축 데이터 범위를 비교합니다. 오프셋이 중복되면 완전 중첩 변형일 가능성이 있습니다.<sup>[[7]](#references)[[8]](#references)</sup>
- 파서를 사용해 압축 해제 전에 허용할 총 압축 해제 크기와 엔트리 수를 제한합니다. `zipinfo -t file.zip`은 총계를 보고하지만 안전 한도를 적용하지는 않습니다.<sup>[[8]](#references)</sup>
- 압축을 풀어야 한다면 CPU와 디스크 사용량을 제한한 cgroup/VM 안에서 수행합니다(무제한 압축 해제로 인한 충돌 방지).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>로컬 헤더와 중앙 디렉터리 간의 파서 혼동

최근 차등 파서 연구에 따르면 ZIP의 모호성은 최신 도구 체인에서도 여전히 악용될 수 있습니다. 핵심 원리는 간단합니다. 일부 소프트웨어는 **로컬 파일 헤더(LFH)** 를 신뢰하고 다른 소프트웨어는 **중앙 디렉터리(CD)** 를 신뢰하므로, 하나의 아카이브가 도구마다 서로 다른 파일명, 경로, 주석, 오프셋 또는 엔트리 집합을 보여줄 수 있습니다.<sup>[[9]](#references)</sup>

실제 공격 활용 사례:
- 업로드 필터, 백신 사전 검사기 또는 패키지 검사기에는 CD의 정상 파일이 보이게 하고, 추출기는 다른 LFH 이름/경로를 따르게 합니다.
- 중복 이름, 한쪽 구조에만 존재하는 엔트리 또는 모호한 유니코드 경로 메타데이터(예: Info-ZIP 유니코드 경로 추가 필드 `0x7075`)를 악용해 파서마다 서로 다른 파일 트리를 구성하게 합니다.
- 이를 경로 순회와 결합하면 "무해한" 아카이브로 보이게 하면서 추출 중 파일 쓰기 원시 기능을 얻을 수 있습니다. 추출 과정에 대해서는 [아카이브 추출 경로 순회](../../../generic-hacking/archive-extraction-path-traversal.md)를 참조하세요.

DFIR 초기 분류:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

다음과 함께 활용하세요:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- 보안에 민감한 데이터 수집 과정에서는 LFH/CD 이름이 일치하지 않거나, 파일명이 중복되거나, EOCD 레코드가 여러 개 있거나, 마지막 EOCD 뒤에 바이트가 남아 있는 아카이브를 거부하거나 격리합니다.<sup>[[9]](#references)[[10]](#references)</sup>
- 특이한 유니코드 경로 추가 필드를 사용하거나 주석이 일관되지 않은 ZIP은 도구마다 추출된 파일 트리를 다르게 표시할 경우 의심스러운 것으로 취급합니다.<sup>[[4]](#references)[[9]](#references)</sup>
- 원본 바이트 보존보다 분석이 중요하다면, 샌드박스에서 압축을 푼 뒤 엄격한 파서로 아카이브를 다시 패키징하고 결과 파일 목록을 원본 메타데이터와 비교합니다.

이는 패키지 생태계에만 국한된 문제가 아닙니다. 같은 유형의 모호성을 이용해 메일 게이트웨이, 정적 분석 스캐너, 그리고 다른 추출기가 아카이브를 처리하기 전에 ZIP 내용을 "살펴보는" 맞춤형 데이터 수집 파이프라인에서 페이로드를 숨길 수 있습니다.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [CTF 포렌식 현장 가이드 (Mike's Blog, CTF 카테고리)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – 파트 1 – 다단계 드로퍼 (APK ZIP 안티 리버싱)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (IO::Compress 스크립트)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [ZIP 파일 형식 사양 (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [탐지되지 않도록 악성코드를 숨기는 ZIP 아카이브의 유연한 구조 (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [해커들, 새로운 ZIP 파일 공격에 악성코드 숨겨 — 연결된 ZIP 중앙 디렉터리](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [더 나은 ZIP 폭탄 (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [ZIP 폭탄 이해하기: 중첩/인용 중첩 커널 구성](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [내 ZIP은 당신의 ZIP과 다르다: ZIP 파서 간 의미적 간극 식별 및 악용 (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Python 패키지 설치 프로그램을 겨냥한 ZIP 파서 혼동 공격 방지](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [알려진 평문을 줄인 ZIP 공격 (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: 현실적인 웹 미션, 레벨 15 (알려진 평문 ZIP 공격)](https://www.hackthissite.org/articles/read/793)
- [13] [bkcrack 사용법](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [bkcrack 알려진 평문 튜토리얼](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [fcrackzip 저장소](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
