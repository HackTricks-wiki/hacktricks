# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>파티션/파일 시스템/카빙

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>파티션

디스크에는 여러 **파티션**이 포함될 수 있습니다. 파티션은 물리적으로 분리된 저장 공간이 아니라 블록의 논리적 범위입니다. 파티션의 시작 위치와 길이는 **논리 섹터** 단위로 측정합니다. 모든 이미지가 512바이트 섹터를 사용하는 것은 아니므로 주의하세요. 4096바이트 논리 섹터도 있습니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR(마스터 부트 레코드)

MBR은 첫 번째 논리 섹터(LBA 0)에 위치하며, 16바이트짜리 파티션 항목 4개는 바이트 오프셋 446에서 시작합니다. 앞부분에는 부트 코드가 포함되며 디스크 서명이 포함될 수도 있습니다.<sup>[[4]](#references)</sup>\
최대 **4개의 파티션**을 허용하며(최대 **1개만** 활성/**부팅 가능** 상태로 지정할 수 있습니다). 하지만 파티션이 더 필요하다면 **확장 파티션**을 사용할 수 있습니다. 512바이트 MBR의 마지막 **2바이트**는 부트 서명 **0x55 0xAA**입니다. 활성 파티션으로 표시할 수 있는 파티션은 하나뿐입니다.\
논리 섹터가 512바이트인 경우 MBR의 32비트 섹터 필드로 인해 주소 지정 가능한 용량은 약 **2TiB** (2.2TB)로 제한됩니다.<sup>[[4]](#references)</sup>

![파티션 - MBR(마스터 부트 레코드): MBR의 최대 용량은 2.2TB입니다](<../../../images/image (350).png>)

![파티션 - MBR(마스터 부트 레코드): MBR의 최대 용량은 2.2TB입니다](<../../../images/image (304).png>)

MBR의 **440~443바이트**에서 **Windows 디스크 서명**을 확인할 수 있습니다(Windows를 사용하는 경우). 하드 디스크의 논리 드라이브 문자는 Windows 디스크 서명에 따라 달라집니다. 이 서명을 변경하면 Windows가 부팅되지 않을 수 있습니다(도구: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![파티션 - MBR(마스터 부트 레코드): MBR의 440~443바이트에서 Windows 디스크 서명을 확인할 수 있습니다(Windows를 사용하는 경우). 하드 디스크의 논리 드라이브 문자...](<../../../images/image (310).png>)

**형식**

| 오프셋      | 길이     | 항목                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | 부트 코드           |
| 446 (0x1BE) | 16 (0x10)  | 첫 번째 파티션     |
| 462 (0x1CE) | 16 (0x10)  | 두 번째 파티션    |
| 478 (0x1DE) | 16 (0x10)  | 세 번째 파티션     |
| 494 (0x1EE) | 16 (0x10)  | 네 번째 파티션    |
| 510 (0x1FE) | 2 (0x2)    | 시그니처 0x55 0xAA |

**파티션 레코드 형식**

| 오프셋    | 길이   | 항목                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | 활성 플래그 (0x80 = 부팅 가능)                          |
| 1 (0x01)  | 1 (0x01) | 시작 헤드                                             |
| 2 (0x02)  | 1 (0x01) | 시작 섹터(비트 0~5); 실린더 상위 비트(6~7) |
| 3 (0x03)  | 1 (0x01) | 시작 실린더의 하위 8비트                           |
| 4 (0x04)  | 1 (0x01) | 파티션 유형 코드(0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | 끝 헤드                                               |
| 6 (0x06)  | 1 (0x01) | 끝 섹터(비트 0~5); 실린더 상위 비트(6~7)   |
| 7 (0x07)  | 1 (0x01) | 끝 실린더의 하위 8비트                             |
| 8 (0x08)  | 4 (0x04) | 파티션 앞의 섹터 수(리틀 엔디안)            |
| 12 (0x0C) | 4 (0x04) | 파티션의 섹터 수                                   |

전체 디스크 MBR 이미지에서 파티션을 검사하려면 먼저 시작 LBA와 논리 섹터 크기를 확인하세요. `mount`는 LBA가 아니라 **바이트 오프셋**을 사용합니다. 아래 예는 섹터 크기가 512바이트이고 파티션이 LBA 63에서 시작하는 이미지에만 유효합니다. 신뢰할 수 없는 이미지나 저널링 파일 시스템에는 대신 [이미지 획득 및 마운트](../image-acquisition-and-mount.md)에 설명된 격리된 읽기 전용 작업 절차를 사용하세요.<sup>[[5]](#references)[[11]](#references)</sup>

![파티션 - MBR(마스터 부트 레코드): Linux에서 MBR을 마운트하려면 먼저 시작 오프셋을 구해야 합니다(fdisk를 실행하고 p 명령을 사용할 수 있습니다).](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA(논리 블록 주소 지정)**

**논리 블록 주소 지정** (**LBA**)은 일반적으로 하드 디스크 드라이브와 같은 보조 저장 장치를 비롯한 컴퓨터 저장 장치에 저장된 데이터의 **블록 위치를 지정하는 데** 널리 사용되는 방식입니다. LBA는 특히 단순한 선형 주소 지정 방식입니다. **블록은 정수 인덱스로 위치를 지정하며**, 첫 번째 블록은 LBA 0, 두 번째 블록은 LBA 1, 이런 식으로 이어집니다.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT(GUID 파티션 테이블)

GUID 파티션 테이블(GPT)은 각 파티션에 고유한 GUID를 저장하고 기본 및 백업 메타데이터를 사용합니다. GPT의 레이아웃은 MBR과 다음과 같이 다릅니다.<sup>[[4]](#references)</sup>

- **위치 및 크기**: LBA 0에는 **보호 MBR**이 있습니다. 기본 GPT 헤더는 LBA 1에 있으며 파티션 항목 배열이 그 뒤에 옵니다. 백업 배열과 헤더는 디스크 끝에 있습니다. GPT는 64비트 LBA 필드를 사용하지만 MBR 파티션 항목은 32비트 LBA 필드를 사용합니다.
- **파티션 한도**: 일반적인 16KiB 항목 배열에는 **128바이트 항목 128개**가 들어가지만, 항목 수는 GPT에서 고정하지 않고 헤더에 기록합니다. 주소 지정 가능한 크기는 논리 섹터 크기에도 좌우됩니다(512바이트 섹터 기준 약 **9.4 ZB** ).<sup>[[4]](#references)</sup>
- **파티션 이름**: 파티션에 최대 36자의 유니코드 이름을 지정할 수 있습니다.

**데이터 복원력 및 복구**:

- **중복성**: MBR과 달리 GPT는 파티션 및 부팅 데이터를 한 곳에만 두지 않습니다. 이 데이터를 디스크에 복제하여 데이터 무결성과 복원력을 높입니다.
- **순환 중복 검사(CRC)**: 헤더와 파티션 항목 배열에는 각각 CRC32가 있습니다. CRC는 불일치를 감지하지만 디스크를 지속적으로 모니터링하거나 자체적으로 복구하지는 않습니다. 기본 사본이 유효하지 않다면 작업 사본에서 복구를 시도하기 전에 마지막 LBA에 있는 백업을 검증하세요.<sup>[[4]](#references)</sup>

**보호 MBR(LBA 0)**:

- GPT는 보호 MBR을 통해 하위 호환성을 유지합니다. 이 기능은 레거시 MBR 영역에 있지만, 구형 MBR 기반 유틸리티가 GPT 디스크를 실수로 덮어쓰지 못하게 설계되어 GPT 형식 디스크의 데이터 무결성을 보호합니다.

![보호 MBR, 기본 파티션 테이블, 디스크 끝의 백업 테이블을 보여 주는 GPT 디스크 레이아웃](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [위키미디어 공용](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**하이브리드 MBR(LBA 0 + GPT)**

[위키백과에서](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

EFI가 아닌 BIOS 서비스를 통해 **GPT 기반 부팅을 지원하는** 운영 체제에서는 첫 번째 섹터를 부트로더 코드의 첫 단계를 저장하는 데 계속 사용할 수도 있지만, **부트로더** 코드는 **GPT** **파티션**을 인식하도록 **수정**되어야 합니다. MBR의 부트로더는 섹터 크기가 512바이트라고 가정해서는 안 됩니다.

**파티션 테이블 헤더(LBA 1)**

[위키백과에서](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

파티션 테이블 헤더는 디스크에서 사용할 수 있는 블록을 정의합니다. 또한 파티션 테이블을 구성하는 파티션 항목의 개수와 크기도 정의합니다(테이블의 오프셋 80 및 84).

| 오프셋    | 길이   | 내용                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8바이트  | 서명("EFI PART", 45h 46h 49h 20h 50h 41h 52h 54h 또는 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)리틀 엔디안 시스템의 경우) |
| 8 (0x08)  | 4바이트  | UEFI 2.8의 경우 개정판 1.0 (00h 00h 01h 00h)                                                                                                                                  |
| 12 (0x0C) | 4바이트  | 리틀 엔디안 헤더 크기(바이트 단위, 일반적으로 5Ch 00h 00h 00h 또는 92바이트)                                                                                                 |
| 16 (0x10) | 4바이트  | 헤더의 [CRC32](https://en.wikipedia.org/wiki/CRC32)(오프셋 +0부터 헤더 크기까지)를 리틀 엔디안으로 저장합니다. 계산 시 이 필드는 0으로 설정됩니다.                             |
| 20 (0x14) | 4바이트  | 예약됨. 0이어야 합니다.                                                                                                                                                       |
| 24 (0x18) | 8바이트  | 현재 LBA(이 헤더 사본의 위치)                                                                                                                                   |
| 32 (0x20) | 8바이트  | 백업 LBA(다른 헤더 복사본의 위치)                                                                                                                               |
| 40 (0x28) | 8바이트  | 파티션에 사용할 수 있는 첫 번째 LBA(주 파티션 테이블의 마지막 LBA + 1)                                                                                                       |
| 48 (0x30) | 8바이트  | 파티션에 사용할 수 있는 마지막 LBA(보조 파티션 테이블의 첫 번째 LBA − 1)                                                                                                                    |
| 56 (0x38) | 16바이트 | 혼합 엔디언 형식의 디스크 GUID                                                                                                                                                    |
| 72 (0x48) | 8바이트  | 파티션 항목 배열의 시작 LBA(주 복사본에서는 항상 2)                                                                                                     |
| 80 (0x50) | 4바이트  | 배열의 파티션 항목 수                                                                                                                                         |
| 84 (0x54) | 4바이트  | 단일 파티션 항목의 크기(보통 80h 또는 128)                                                                                                                        |
| 88 (0x58) | 4바이트  | 리틀 엔디언 형식의 파티션 항목 배열 CRC32                                                                                                                            |
| 92 (0x5C) | \*       | 예약됨. 블록의 나머지 부분은 0이어야 합니다(섹터 크기가 512바이트인 경우 420바이트이며, 섹터 크기가 더 크면 더 많을 수 있음)                                      |

**파티션 항목(LBA 2~33)**

| GUID 파티션 항목 형식 |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| 오프셋                      | 길이   | 내용                                                                                                      |
| 0 (0x00)                    | 16바이트 | [파티션 유형 GUID](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (엔디안 혼합) |
| 16 (0x10)                   | 16바이트 | 고유 파티션 GUID (엔디안 혼합)                                                                          |
| 32 (0x20)                   | 8바이트  | 첫 번째 LBA ([리틀 엔디안](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8바이트  | 마지막 LBA (포함, 보통 홀수)                                                                             |
| 48 (0x30)                   | 8바이트  | 속성 플래그 (예: 비트 60은 읽기 전용을 나타냄)                                                               |
| 56 (0x38)                   | 72바이트 | 파티션 이름 (36개의 [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE 코드 단위)                               |

**파티션 유형**

![MBR(마스터 부트 레코드) - GPT(GUID 파티션 테이블): 56(0x38) | 72바이트 | 파티션 이름(UTF-16LE 코드 단위 36개)](<../../../images/image (83).png>)

더 많은 파티션 유형은 [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table)에서 확인하세요.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>검사

[**ArsenalImageMounter**](https://arsenalrecon.com/downloads/)로 포렌식 이미지를 마운트한 후, Windows 도구인 [**Active Disk Editor**](https://www.disk-editor.org/index.html)를 사용해 첫 번째 섹터를 검사할 수 있습니다. 다음 이미지에서 **MBR**이 **섹터 0**에서 감지되어 해석되었습니다:

![GPT(GUID 파티션 테이블) - 검사: ArsenalImageMounter로 포렌식 이미지를 마운트한 후, Windows 도구인 Active Disk Editor를 사용해 첫 번째 섹터를 검사할 수 있습니다. ...](<../../../images/image (354).png>)

GPT의 경우 기본 헤더에서 **LBA 1**에 있는 _EFI PART_ 서명을 찾으세요. LBA 0에는 여전히 보호 MBR이 있습니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>나열된 파티션 외부의 데이터 찾기

삭제된 파티션 항목이나 의도적으로 비워 둔 간격으로 인해 현재 파티션 맵 바깥에 파일 시스템이 남아 있을 수 있습니다. **검증된 원시 작업 사본**에서 할당되지 않은 범위를 나열한 다음, 후보 시작 LBA를 파일 시스템으로 테스트하세요. `mmls`와 `fsstat`은 **섹터 오프셋**을 사용하므로, 실제 논리 섹터 크기를 두 도구 모두에 지정하세요. GPT 메타데이터 섹터를 숨겨진 볼륨으로 오인하지 마세요.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

`fsstat`이 간격의 시작 위치에서 파일 시스템을 식별하지 못하면, TestDisk의 **Analyse → Quick Search**를 사용하고 필요한 경우 **Deeper Search**를 실행하세요. 후보 항목에서 `P`를 눌러 파일을 검사하세요. 증거 이미지에서 **Write**는 선택하지 마세요. GPT 이미지에서 `sgdisk --verify disk.img`는 CRC와 주 헤더/백업 헤더의 일치 여부를 확인하지만, 파티션을 다시 나눈 뒤에는 백업 헤더가 오래된 상태일 수 있으므로, 복구 전에 파일 시스템 구조를 통해 후보 경계를 교차 확인하세요.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>파일 시스템

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Windows 파일 시스템 목록

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

**FAT(File Allocation Table)** 파일 시스템은 핵심 구성 요소인 파일 할당 테이블을 볼륨의 시작 부분에 배치하는 방식으로 설계되었습니다. 볼륨에는 일반적으로 **FAT 사본 두 개**가 있지만, BPB에서는 하나만 허용합니다. FAT12/16은 루트 디렉터리를 고정된 영역에 배치하고, FAT32는 `BPB_RootClus`에 지정된 클러스터가 있는 데이터 영역에 루트 디렉터리를 저장합니다.<sup>[[7]](#references)</sup>

할당 단위는 **클러스터**이며, 크기는 `BPB_BytsPerSec × BPB_SecPerClus`입니다. 반드시 512바이트인 것은 아닙니다. FAT 유형은 부트 섹터의 버전 문자열이 아니라 데이터 클러스터 수로 결정됩니다. 클러스터 수의 경계는 다음과 같습니다.<sup>[[7]](#references)</sup>

- **FAT12**: 데이터 클러스터 4,085개 미만.
- **FAT16**: 데이터 클러스터 4,085~65,524개.
- **FAT32**: 데이터 클러스터가 65,525개 이상이며, 32비트 FAT 항목에서 클러스터 번호에 사용하는 비트는 28개뿐입니다.

32비트 파일 크기 필드로 인해 일반 파일의 최대 크기는 **2³²−1바이트** (4GiB보다 약간 작음)입니다.<sup>[[7]](#references)</sup>

루트 디렉터리의 주요 구성 요소, 특히 FAT12 및 FAT16의 경우 다음과 같습니다.

- **파일/폴더 이름** (최대 8자)
- **속성**
- **생성일, 수정일 및 마지막 액세스 날짜**
- **FAT 테이블 주소** (파일의 시작 클러스터를 나타냄)
- **파일 크기**

### EXT

**Ext2**는 부팅 파티션처럼 **저널링을 사용하지 않는** 파티션(**변경이 많지 않은 파티션**)에서 가장 흔히 사용되는 파일 시스템입니다. **Ext3/4**는 **저널링을 사용하며** , 일반적으로 **나머지 파티션**에 사용됩니다.

## <span class="translation-source-anchor" id="metadata"></span>**메타데이터**

일부 파일에는 메타데이터가 들어 있습니다. 이 정보는 파일의 콘텐츠에 관한 것으로, 파일 유형에 따라 다음과 같은 정보가 포함될 수 있어 분석가에게 유용할 때가 있습니다.

- 제목
- 사용한 MS Office 버전
- 작성자
- 생성일 및 마지막 수정일
- 카메라 모델
- GPS 좌표
- 이미지 정보

[**exiftool**](https://exiftool.org) 및 [**Metadiver**](https://www.easymetadata.com/metadiver-2/)와 같은 도구를 사용하여 파일의 메타데이터를 확인할 수 있습니다.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**삭제된 파일 복구**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>기록된 삭제 파일

앞서 살펴본 것처럼 파일은 "삭제된" 후에도 여러 위치에 계속 저장되어 있습니다. 일반적으로 파일 시스템에서 파일을 삭제해도 삭제된 것으로 표시할 뿐 데이터 자체는 건드리지 않기 때문입니다. 따라서 파일 레지스트리(예: MFT)를 조사해 삭제된 파일을 찾을 수 있습니다.<sup>[[2]](#references)</sup>

또한 운영체제는 파일 시스템의 변경 사항과 백업에 관한 정보를 대량으로 저장하는 경우가 많으므로, 이를 이용해 파일이나 가능한 한 많은 정보를 복구할 수 있습니다.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**파일 카빙**

**파일 카빙**은 **대량의 데이터에서 파일을 찾는** 기법입니다. 이러한 도구가 작동하는 주요 방식은 3가지입니다. **파일 형식의 헤더와 푸터 기반**, 파일 형식의 **구조** 기반, 그리고 **콘텐츠** 자체 기반입니다.

단순한 헤더/푸터 카빙은 데이터 블록이 연속되어 있다고 가정하므로, 파일이 분할된 경우 일부 조각만 반환할 수 있습니다. 이것이 절대적인 한계는 아닙니다. PhotoRec에는 조각난 JPEG 일부를 처리하는 CPU 집약적인 **Paranoid → bruteforce** 옵션이 있으며, 형식에 맞춘 조각 재조립을 통해 다른 지원 형식도 복구할 수 있습니다. 최신 조각 재조립 작업 흐름은 [파일 카빙 및 복구 도구](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving)를 참조하세요.<sup>[[8]](#references)</sup>

검색할 파일 형식을 지정해 파일 카빙에 사용할 수 있는 도구가 여러 가지 있습니다.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>데이터 스트림 **카빙**

데이터 스트림 카빙은 파일 카빙과 비슷하지만, **완전한 파일을 찾는 대신 정보 중 흥미로운 조각을 찾습니다** .\
예를 들어, 기록된 URL이 포함된 전체 파일을 찾는 대신 이 기법은 URL을 검색합니다.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>안전한 삭제

물론 파일과 파일에 관한 로그 일부를 **"안전하게" 삭제하는** 방법도 있습니다. 예를 들어 파일 내용을 쓰레기 데이터로 여러 번 **덮어쓴** 다음, 해당 파일에 관한 **로그**를 **$MFT**와 **$LOGFILE**에서 **삭제**하고, **볼륨 섀도 복사본도 삭제할** 수 있습니다.<sup>[[3]](#references)</sup>\
이렇게 해도 파일의 존재가 계속 기록되어 있는 **다른 곳이 있을 수 있다**는 점을 알아차렸을 수도 있습니다. 실제로 그렇고, 이를 찾아내는 것도 포렌식 전문가의 업무 중 하나입니다.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [GUID 파티션 테이블 - Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [삭제된 파일의 증거를 찾기 위해 NTFS $I30(디렉터리) 항목을 검색하는 방법](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [볼륨 섀도 복사본 서비스(VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [UEFI 사양: GPT 디스크 레이아웃](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [The Sleuth Kit mmls 매뉴얼](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [The Sleuth Kit fsstat 매뉴얼](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Microsoft FAT 사양](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [PhotoRec 복구 옵션](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [TestDisk 삭제된 파티션 복구](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [sgdisk 매뉴얼](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [mount(8) 매뉴얼](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
