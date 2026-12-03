# <span class="translation-source-anchor" id="crypto-ctf-workflow"></span>암호 CTF 워크플로

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="triage-checklist"></span>초기 분류 체크리스트

1. 가지고 있는 것이 무엇인지 파악합니다. 인코딩, 암호화, 해시, 서명, MAC 중 무엇인가요?
2. 무엇을 제어할 수 있는지 확인합니다. 평문/암호문, IV/nonce, 키, 오라클(패딩/오류/타이밍), 부분적인 정보 유출 중 무엇인가요?
3. 분류합니다. 대칭키(AES/CTR/GCM), 공개키(RSA/ECC), 해시/MAC(SHA/MD5/HMAC), 고전 암호(Vigenere/XOR).
4. 가능성이 가장 높은 검사부터 적용합니다. 인코딩 계층 디코딩, 알려진 평문 XOR, nonce 재사용, 모드 오용, 오라클 동작 확인.
5. 필요한 경우에만 고급 기법으로 넘어갑니다. 격자(LLL/Coppersmith), SMT/Z3, 부채널 분석.

## <span class="translation-source-anchor" id="online-resources--utilities"></span>온라인 자료 및 유틸리티

과제가 식별과 계층 벗기기인 경우, 또는 가설을 빠르게 확인해야 하는 경우에 유용합니다.

### <span class="translation-source-anchor" id="hash-lookups"></span>해시 조회

- 문제의 해시가 합성되었거나 공개된 것으로 알려진 경우 검색합니다.
- 크랙스테이션.<sup>[[1]](#references)</sup>
- MD5Decrypt.<sup>[[2]](#references)</sup>
- hashes.org 검색.<sup>[[3]](#references)</sup>
- 온라인 해시 크랙.<sup>[[4]](#references)</sup>
- GPUHash.me.<sup>[[5]](#references)</sup>
- 해시 툴킷.<sup>[[6]](#references)</sup>

실제 비밀번호 해시나 기밀 문제 자료를 제3자 조회 서비스에 제출하지 마세요. 정보 공개, 서비스 약관 또는 대회 규정이 우려되는 경우 오프라인 워드리스트/규칙 공격을 사용하세요.

### <span class="translation-source-anchor" id="identification-helpers"></span>식별 도구

- CyberChef (Magic, 디코딩 및 변환).<sup>[[7]](#references)</sup>
- dCode (암호/인코딩 실습 도구).<sup>[[8]](#references)</sup>
- Boxentriq (치환 암호 풀이 도구).<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="practice-platforms--references"></span>실습 플랫폼 및 참고 자료

- CryptoHack (실습형 암호학 문제).<sup>[[10]](#references)</sup>
- Cryptopals(고전적인 현대 암호학의 함정).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="automated-decoding"></span>자동 디코딩

- Ciphey.<sup>[[12]](#references)</sup>
- python-codext(다양한 베이스/인코딩을 시도).<sup>[[13]](#references)</sup>

난해한 프로그래밍 언어의 소스 코드와 사용자 지정 인터프리터 상태는 [Crypto CTF Misc](../ctf-misc/)를 참조하세요.

## <span class="translation-source-anchor" id="encodings--classical-ciphers"></span>인코딩 및 고전 암호

### <span class="translation-source-anchor" id="technique"></span>기법

많은 CTF 암호 문제는 여러 변환이 겹쳐 있습니다. 베이스 인코딩 + 단순 치환 + 압축 같은 식입니다. 목표는 각 계층을 식별하고 안전하게 하나씩 벗겨 내는 것입니다.

### <span class="translation-source-anchor" id="encodings-try-many-bases"></span>인코딩: 다양한 베이스 시도하기

인코딩이 여러 겹일 것 같다면(base64 → base32 → …) 다음을 시도해 보세요.

- CyberChef "매직"
- `codext` (python-codext): `codext <string>`

흔히 나타나는 특징:

- Base64: `A-Za-z0-9+/=`(패딩 `=`이 흔함)
- Base32: `A-Z2-7=`(대개 `=` 패딩이 많이 붙음)
- Ascii85/Base85: 구두점이 빽빽하게 나타나며, 때로는 `<~ ~>`로 감싸짐

### <span class="translation-source-anchor" id="substitution--monoalphabetic"></span>치환 / 단일 알파벳 치환 암호

- Boxentriq 암호문 해독기.<sup>[[9]](#references)</sup>
- quipqiup.<sup>[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="known-plaintext-recovery-of-substituted-base32-filenames"></span>치환된 Base32 파일명의 알려진 평문 복구

난독화된 파일명이 `a-z2-7`만 사용하고, 고정 접미사를 제거한 뒤 길이가 약 `ceil(8 * byte_length / 5)`자이며, 같은 평문이 파일마다 같은 출력으로 변환된다면 **패딩 없는 Base32 뒤에 고정 기호 치환이 적용된 경우**를 시험해 보세요. 이러한 단서만으로는 확정할 수 없습니다. 예측 가능한 파일명과 해당 암호문을 수집하고, 대소문자를 보존한 뒤 각 평문을 Base32로 인코딩하고 기호를 위치별로 맞춰 보세요. 반복되는 모든 평문 기호는 항상 같은 암호문 기호에 대응해야 하며, 역방향 대응도 유일해야 합니다. 한 랜섬웨어 사례에서는 `ntuser.ini`와 `NTUSER.DAT`가 이러한 쌍을 제공했습니다. 이를 통해 파일명은 복구했지만 **파일 내용이나 암호화 키는 복구하지 못했습니다**.<sup>[[28]](#references)</sup>

```python
import base64
pairs = [("ntuser.ini", "zsub5mdlekr37dx4"), ("NTUSER.DAT", "4s5l5tul5kr6kv5t")]
forward, inverse = {}, {}
for name, ciphertext in pairs:
    b32 = base64.b32encode(name.encode("ascii")).decode().lower().rstrip("=")
    assert len(b32) == len(ciphertext)
    for p, c in zip(b32, ciphertext):
        assert forward.get(p, c) == c and inverse.get(c, p) == p
        forward[p], inverse[c] = c, p
target = "4s5l5tul5kr6kv5t"  # Remove the fixed suffix first
b32 = "".join(inverse[c] for c in target)
clear = base64.b32decode(b32.upper() + "=" * (-len(b32) % 8))
assert "".join(forward[c] for c in b32) == target
print(clear.decode("ascii"))
```

대상에 매핑되지 않은 기호가 포함되어 있으면, 알려진 쌍을 더 확보하거나 사용되지 않은 Base32 기호 매핑만 순열로 바꿔 보세요. 패딩을 8자 경계에 맞게 복원하고, 잘못된 Base32와 출력할 수 없는 디코딩된 이름은 거부한 다음, 남은 후보를 다시 인코딩해 원본 암호문의 **전체**와 비교하세요. 반복되는 암호문 블록으로 추가 추측을 할 수 있습니다. 위 사례에서는 `3gpng2wv`가 Base32 `gaydambq`로 되돌아갔고, 이는 ASCII 숫자 0 다섯 개로 디코딩됩니다. 출력 가능한 후보라는 사실만으로는 유일한 증명이 되지 않습니다.<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="caesar--rot--atbash"></span>시저 / ROT / 아트바시

- Nayuki 자동 시저 암호 해독기.<sup>[[15]](#references)</sup>
- Rumkin 아트바시 도구.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="vigenère"></span>비제네르

- dCode 비제네르 도구.<sup>[[8]](#references)</sup>
- Guballa 비제네르 해독기.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="bacon-cipher"></span>베이컨 암호

주로 5비트 또는 5개 문자 단위로 나타납니다:

```
00111 01101 01010 00000 ...
AABBB ABBAB ABABA AAAAA ...
```

### <span class="translation-source-anchor" id="morse"></span>모스 부호

```
.... --- .-.. -.-. .- .-. .- -.-. --- .-.. .-
```

### <span class="translation-source-anchor" id="runes"></span>룬 문자

룬 문자는 흔히 치환 알파벳으로 사용됩니다. "futhark cipher"를 검색하고 매핑 표를 사용해 보세요.

## <span class="translation-source-anchor" id="compression-in-challenges"></span>챌린지에서의 압축

### <span class="translation-source-anchor" id="technique-1"></span>기법

압축은 zlib/deflate/gzip/xz/zstd 같은 추가 계층으로 매우 자주 나타나며, 여러 번 중첩되기도 합니다. 출력이 거의 파싱될 것 같지만 쓰레기 데이터처럼 보인다면 압축을 의심하세요.

### <span class="translation-source-anchor" id="quick-identification"></span>빠른 식별

- `file <blob>`
- 매직 바이트를 찾으세요:
  - gzip: `1f 8b`
  - zlib: 일반적으로 `78 01`, `78 5e`, `78 9c` 또는 `78 da` (두 번째 바이트는 압축 플래그에 따라 달라집니다)
  - zip: `50 4b 03 04`
  - bzip2: `42 5a 68` (`BZh`)
  - xz: `fd 37 7a 58 5a 00`
  - zstd: `28 b5 2f fd`

### <span class="translation-source-anchor" id="raw-deflate"></span>원시 DEFLATE

CyberChef에는 **Raw Deflate/Raw Inflate** 기능이 있습니다. 압축된 것처럼 보이는 데이터에 `zlib`가 실패할 때 이 방법이 가장 빠른 경우가 많습니다.

### <span class="translation-source-anchor" id="useful-cli"></span>유용한 CLI 도구

```bash
python3 - blob.bin <<'PY'
import sys, zlib
data = open(sys.argv[1], 'rb').read()
for wbits in [zlib.MAX_WBITS, -zlib.MAX_WBITS]:
  try:
    print(zlib.decompress(data, wbits=wbits)[:200])
  except Exception:
    pass
PY
```

## <span class="translation-source-anchor" id="common-ctf-crypto-constructs"></span>일반적인 CTF 암호화 구성

### <span class="translation-source-anchor" id="technique-2"></span>기법

이런 구성은 현실에서 개발자가 자주 저지르는 실수이거나, 흔히 사용되는 라이브러리를 잘못 사용하는 경우이기 때문에 자주 등장합니다. 보통은 이를 알아보고 검증된 추출 또는 재구성 절차를 적용하는 것이 목표입니다.

### Fernet

일반적인 힌트: Base64 문자열 두 개(토큰 + 키).

- 디코더/참고 자료: Asecuritysite Fernet 디코더.<sup>[[18]](#references)</sup>
- Python에서는: `from cryptography.fernet import Fernet`

### <span class="translation-source-anchor" id="shamir-secret-sharing"></span>샤미르 비밀 공유

여러 개의 공유값이 있고 임계값 `t`가 언급된다면 샤미르 방식일 가능성이 높습니다.

- 온라인 재구성 도구(민감하지 않은 CTF 공유값에만 사용).<sup>[[19]](#references)</sup>

### <span class="translation-source-anchor" id="openssl-salted-formats"></span>OpenSSL 솔티드 형식

CTF에서는 `openssl enc` 출력이 주어지기도 합니다(헤더는 대개 `Salted__`로 시작합니다).

무차별 대입 도구:

- `bruteforce-salted-openssl`.<sup>[[20]](#references)</sup>
- `easy_BFopensslCTF`.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="general-toolset"></span>일반 도구 모음

- RsaCtfTool.<sup>[[22]](#references)</sup>
- featherduster.<sup>[[23]](#references)</sup>
- cryptovenom.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="recommended-local-setup"></span>권장 로컬 환경

실용적인 CTF 도구 구성:

- 대칭 암호 프리미티브와 빠른 프로토타이핑을 위한 Python 및 `pycryptodome`.<sup>[[25]](#references)</sup>
- 모듈러 연산, CRT, 격자, RSA/ECC 작업을 위한 SageMath.<sup>[[26]](#references)</sup>
- 제약 조건 기반 문제를 위한 Z3(암호 문제가 제약 조건으로 환원되는 경우).<sup>[[27]](#references)</sup>

추천 Python 패키지:

```bash
pip install pycryptodome gmpy2 sympy pwntools z3-solver
```



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [CrackStation](https://crackstation.net/)
- [2] [MD5Decrypt](https://md5decrypt.net/)
- [3] [hashes.org 검색](https://hashes.org/search.php)
- [4] [OnlineHashCrack](https://www.onlinehashcrack.com/)
- [5] [GPUHash.me](https://gpuhash.me/)
- [6] [Hash Toolkit](https://hashtoolkit.com/reverse-hash)
- [7] [GCHQ CyberChef](https://gchq.github.io/CyberChef/)
- [8] [dCode 도구](https://www.dcode.fr/tools-list)
- [9] [Boxentriq 암호 해독 도구](https://www.boxentriq.com/code-breaking)
- [10] [CryptoHack](https://cryptohack.org/)
- [11] [Cryptopals](https://cryptopals.com/)
- [12] [Ciphey](https://github.com/Ciphey/Ciphey)
- [13] [python-codext](https://github.com/dhondta/python-codext)
- [14] [quipqiup](https://quipqiup.com/)
- [15] [Nayuki - 자동 카이사르 암호 해독기](https://www.nayuki.io/page/automatic-caesar-cipher-breaker-javascript)
- [16] [Rumkin - 아트바시 암호](https://rumkin.com/tools/cipher/atbash/)
- [17] [Guballa 비제네르 암호 해독기](https://www.guballa.de/vigenere-solver)
- [18] [Asecuritysite - Fernet 디코더](https://asecuritysite.com/encryption/ferdecode)
- [19] [샤미르 비밀 분산 복원 도구](https://christian.gen.co/secrets/)
- [20] [bruteforce-salted-openssl](https://github.com/glv2/bruteforce-salted-openssl)
- [21] [easy_BFopensslCTF](https://github.com/carlospolop/easy_BFopensslCTF)
- [22] [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
- [23] [featherduster](https://github.com/nccgroup/featherduster)
- [24] [cryptovenom](https://github.com/lockedbyte/cryptovenom)
- [25] [PyCryptodome 문서](https://pycryptodome.readthedocs.io/en/latest/)
- [26] [SageMath](https://www.sagemath.org/)
- [27] [Z3](https://github.com/Z3Prover/z3)
- [28] [Eye Research – 손쉽게 암호 체계를 깨는 방법](https://labs.eye.security/breaking-encryption-schemes-the-lazy-way/)
{{#include ../../banners/hacktricks-training.md}}
