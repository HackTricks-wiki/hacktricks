# <span class="translation-source-anchor" id="synology-patspk-encrypted-archive-decryption"></span>Synology PAT/SPK 암호화 아카이브 복호화

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>개요

여러 Synology 기기(DSM/BSM NAS, BeeStation 등)는 펌웨어와 애플리케이션 패키지를 **암호화된 PAT / SPK 아카이브** 형식으로 배포합니다. 공식 압축 해제 라이브러리에 하드코딩된 키가 내장되어 있어, 공개 다운로드 파일만으로 해당 아카이브를 *오프라인*에서 복호화할 수 있습니다.

이 페이지에서는 암호화된 형식의 작동 방식과 각 패키지에 들어 있는 평문 **TAR**을 완전히 복구하는 방법을 단계별로 설명합니다.  이 절차는 Pwn2Own Ireland 2024에서 수행된 Synacktiv의 연구를 바탕으로 하며, 오픈 소스 도구 [`synodecrypt`](https://github.com/synacktiv/synodecrypt)에 구현되었습니다.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

> ⚠️  `*.pat`(시스템 업데이트) 아카이브와 `*.spk`(애플리케이션) 아카이브는 형식이 완전히 동일하며, 선택되는 하드코딩 키 쌍만 다릅니다.

---

## <span class="translation-source-anchor" id="1-grab-the-archive"></span>1. 아카이브 다운로드

펌웨어/애플리케이션 업데이트는 일반적으로 Synology 공개 포털에서 다운로드할 수 있습니다:

```bash
$ wget https://archive.synology.com/download/Os/BSM/BSM_BST150-4T_65374.pat
```

## <span class="translation-source-anchor" id="2-dump-the-pat-structure-optional"></span>2. PAT 구조 덤프하기(선택 사항)

`*.pat` 이미지는 여러 파일(부트 로더, 커널, 루트 파일 시스템, 패키지 등)이 들어 있는 **cpio 번들**입니다. 무료 유틸리티 [`patology`](https://github.com/sud0woodo/patology)를 사용하면 이 컨테이너를 편리하게 살펴볼 수 있습니다:<sup>[[3]](#references)</sup>

```bash
$ python3 patology.py --dump -i BSM_BST150-4T_65374.pat
[…]
$ ls
DiskCompatibilityDB.tar  hda1.tgz  rd.bin  packages/  …
```

`*.spk`의 경우 바로 3단계로 넘어가면 됩니다.

## <span class="translation-source-anchor" id="3-extract-the-synology-extraction-libraries"></span>3. Synology 압축 해제 라이브러리 추출

실제 복호화 로직은 다음 파일에 있습니다:

* `/usr/syno/sbin/synoarchive`               → 기본 CLI 래퍼
* `/usr/lib/libsynopkg.so.1`                 → DSM UI에서 래퍼 호출
* `libsynocodesign.so`                       → **암호화 구현을 포함**

두 바이너리는 시스템 루트 파일 시스템(`hda1.tgz`)**과** 압축된 init-rd(`rd.bin`) 모두에 있습니다. PAT만 가지고 있다면 다음과 같이 가져올 수 있습니다:

```bash
# rd.bin is LZMA-compressed CPIO
$ lzcat rd.bin | cpio -id 2>/dev/null
$ file usr/lib/libsynocodesign.so
usr/lib/libsynocodesign.so: ELF 64-bit LSB shared object, ARM aarch64, …
```

## <span class="translation-source-anchor" id="4-recover-the-hard-coded-keys-get_keys"></span>4. 하드코딩된 키 복구(`get_keys`)

`libsynocodesign.so`의 `get_keys(int keytype)` 함수는 요청된 아카이브 유형에 해당하는 128비트 전역 변수 두 개를 반환할 뿐입니다:<sup>[[1]](#references)</sup>

```c
case 0:            // PAT (system)
case 10:
case 11:
  signature_key = qword_23A40;
  master_key    = qword_23A68;
  break;

case 3:            // SPK (applications)
  signature_key = qword_23AE0;
  master_key    = qword_23B08;
  break;
```

* **signature_key** → 아카이브 헤더를 검증하는 데 사용되는 Ed25519 공개 키.
* **master_key**    → 아카이브별 암호화 키를 파생하는 데 사용되는 루트 키.

DSM 주요 버전별로 이 두 상수를 한 번만 덤프하면 됩니다.

## <span class="translation-source-anchor" id="5-header-structure--signature-verification"></span>5. 헤더 구조 및 서명 검증

`synoarchive_open()` → `support_format_synoarchive()` → `archive_read_support_format_synoarchive()`는 다음 작업을 수행합니다:<sup>[[1]](#references)</sup>

1. 매직 값(3바이트)을 읽습니다. `0xBFBAAD` **또는** `0xADBEEF`.
2. 리틀 엔디안 32비트 `header_len`을 읽습니다.
3. `header_len`바이트와 그 다음의 **0x40바이트 Ed25519 서명**을 읽습니다.
4. `crypto_sign_verify_detached()`가 성공할 때까지 내장된 모든 공개 키를 순회합니다.
5. 헤더를 **MessagePack**으로 디코딩하여 다음을 얻습니다.

```python
[
  data: bytes,
  entries: [ [size: int, sha256: bytes], … ],
  archive_description: bytes,
  serial_number: [bytes],
  not_valid_before: int
]
```

나중에 `entries`를 사용하면 libarchive가 각 파일을 복호화하면서 무결성을 검사할 수 있습니다.

## <span class="translation-source-anchor" id="6-derive-the-per-archive-sub-key"></span>6. 아카이브별 하위 키 파생

MessagePack 헤더에 포함된 `data` 블롭에서:

* `subkey_id`  = 오프셋 0x10의 리틀 엔디안 `uint64`
* `ctx`        = 오프셋 0x18의 7바이트

32바이트 **스트림 키**는 libsodium을 사용해 얻습니다.

```c
crypto_kdf_derive_from_key(kdf_subkey, 32, subkey_id, ctx, master_key);
```

## <span class="translation-source-anchor" id="7-synologys-custom-libarchive-backend"></span>7. Synology의 맞춤형 **libarchive** 백엔드

Synology는 매직 값이 `0xADBEEF`일 때마다 가짜 "tar" 형식을 등록하는 패치된 libarchive를 번들로 제공합니다.<sup>[[1]](#references)</sup>

```c
register_format(
   "tar", spk_bid, spk_options,
   spk_read_header, spk_read_data, spk_read_data_skip,
   NULL, spk_cleanup, NULL, NULL);
```

### spk_read_header()

```
- Read 0x200 bytes
- nonce  = buf[0:0x18]
- cipher = buf[0x18:0x18+0x193]
- crypto_secretstream_xchacha20poly1305_init_pull(state, nonce, kdf_subkey)
- crypto_secretstream_xchacha20poly1305_pull(state, tar_hdr, …, cipher, 0x193)
```

복호화된 `tar_hdr`는 **전통적인 POSIX TAR 헤더**입니다.

### spk_read_data()

```
while (remaining > 0):
    chunk_len = min(0x400000, remaining) + 0x11   # +tag
    buf   = archive_read_ahead(chunk_len)
    crypto_secretstream_xchacha20poly1305_pull(state, out, …, buf, chunk_len)
    remaining -= chunk_len - 0x11
```

각 **0x18바이트 nonce**는 암호화된 청크 앞에 붙습니다.

모든 항목을 처리하면 libarchive가 완전히 유효한 **`.tar`** 를 생성하며, 이를 표준 도구로 압축 해제할 수 있습니다.

## <span class="translation-source-anchor" id="8-decrypt-everything-with-synodecrypt"></span>8. synodecrypt로 모두 복호화

```bash
$ python3 synodecrypt.py SynologyPhotos-rtd1619b-1.7.0-0794.spk
[+] found matching keys (SPK)
[+] header signature verified
[+] 104 entries
[+] archive successfully decrypted → SynologyPhotos-rtd1619b-1.7.0-0794.tar

$ tar xf SynologyPhotos-rtd1619b-1.7.0-0794.tar
```

`synodecrypt`는 PAT/SPK를 자동으로 감지하고, 올바른 키를 불러온 다음 위에 설명한 전체 체인을 적용합니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="9-common-pitfalls"></span>9. 흔히 발생하는 문제

* `signature_key`와 `master_key`를 **절대** 바꾸지 마세요. 둘은 서로 다른 용도로 사용됩니다.
* 모든 블록(헤더와 데이터)에서 **nonce**는 암호문 *앞에* 옵니다.
* 암호화된 청크의 최대 크기는 **0x400000 + 0x11**입니다(libsodium 태그).
* 한 DSM 세대용으로 생성된 아카이브는 다음 릴리스에서 다른 하드코딩된 키로 전환될 수 있습니다.

## <span class="translation-source-anchor" id="10-additional-tooling"></span>10. 추가 도구

* [`patology`](https://github.com/sud0woodo/patology) – PAT 아카이브를 파싱하고 덤프합니다.<sup>[[3]](#references)</sup>
* [`synodecrypt`](https://github.com/synacktiv/synodecrypt) – PAT/SPK/기타 파일을 복호화합니다.<sup>[[2]](#references)</sup>
* [`libsodium`](https://github.com/jedisct1/libsodium) – XChaCha20-Poly1305 secretstream의 참조 구현입니다.
* [`msgpack`](https://msgpack.org/) – 헤더 직렬화입니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Synology 암호화 아카이브 추출 – Synacktiv (Pwn2Own IE 2024)](https://www.synacktiv.com/publications/extraction-des-archives-chiffrees-synology-pwn2own-irlande-2024.html)
- [2] [GitHub의 synodecrypt](https://github.com/synacktiv/synodecrypt)
- [3] [GitHub의 patology](https://github.com/sud0woodo/patology)

{{#include ../../banners/hacktricks-training.md}}