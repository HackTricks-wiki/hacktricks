# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>UEFI IFR 및 NVRAM 보안 설정 패치

{{#include ../../banners/hacktricks-training.md}}

설정 암호는 펌웨어 사용자 인터페이스를 보호하지만, SPI 플래시에 저장된 구성 바이트를 반드시 인증하는 것은 아닙니다. 물리적인 쓰기 권한이 있으면 평가자는 숨겨져 있거나 잠긴 UEFI 설정을 해당 설정의 **Human Interface Infrastructure(HII) 내부 폼 표현(IFR)** 에서 기본 NVRAM 변수까지 추적하고, 오프라인에서 값을 패치한 뒤 다시 플래시할 수 있습니다. 영향을 받는 Dell 시스템에서는 이 방법으로 그래픽 설정 화면에 DMA 보호가 활성화된 것으로 표시되는 동안 사전 부팅 IOMMU 상태를 변경했습니다.<sup>[[3]](#references)</sup>

> [!CAUTION]
> 펌웨어에 쓰기 작업을 하면 대상 장치를 영구적으로 사용할 수 없게 될 수 있습니다. 권한이 있고 복구 가능한 테스트 장치에서 작업하고, 원본 이미지를 보관하며, 수정하기 전에 암호화 해시가 일치하는 독립적인 읽기 결과를 최소 세 번 확보하세요.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>펌웨어 이미지 획득

Intel 플래시 디스크립터에서 호스트 액세스를 허용하는 경우 BIOS 영역만 읽거나, 전압이 적절한 외부 프로그래머와 회로 내 클립을 사용하세요. 부팅이 되지 않는 시스템을 복구하려면 일반적으로 외부 프로그래머가 필요합니다.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

벤더 업데이트 캡슐이 칩 내용과 같다고 가정하지 마세요. NVRAM이 누락되거나, 캡슐화된 데이터가 포함되거나, 암호화되어 있을 수 있습니다. [UEFITool](https://github.com/LongSoft/UEFITool)은 원시 UEFI 이미지를 펌웨어 볼륨, 파일 및 섹션으로 구문 분석할 수 있습니다.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>IFR 질문을 NVRAM에 대응시키기

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS)는 HII 폼 패키지를 텍스트로 변환하고 벤더 GUI에서 숨기거나 이름을 바꾸거나 표시하지 않는 설정을 보여 줍니다. 출력에는 질문, 변수 저장소, 바이트 오프셋, 저장 너비, 유효한 값 및 조건부 표시 여부가 나타날 수 있습니다.<sup>[[8]](#references)</sup>

1. 덤프를 UEFITool에서 열고 `Setup`이라는 이름의 펌웨어 파일을 검색한 다음, PE32 이미지 섹션까지 펼쳐 **본문 추출**을 선택합니다.
2. 추출한 EFI/PE32 본문에 IFRExtractor-RS를 실행한 다음, 생성된 텍스트에서 `DMA`, `IOMMU`, `VT-d`, `Secure Boot` 같은 컨트롤이나 벤더가 사용하는 레이블을 검색합니다.
3. `VarStoreId`, `VarOffset`, `Size`, 유효한 옵션 및 질문 ID를 기록합니다. `Flags`만으로 값의 의미를 추론하지 마세요.
4. 일치하는 `VarStore`/`VarStoreEfi` 선언을 찾아 숫자로 된 저장소 ID를 변수의 **이름과 GUID**에 대응시킵니다.
5. 해당 GUID를 UEFITool에서 검색해 대응하는 NVRAM 개체에 도달합니다. **본문 16진수 보기**를 열고 전체 플래시 이미지가 아니라 변수 본문을 기준으로 `VarOffset` 위치로 이동합니다.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

예를 들어 한 Dell 이미지에서는 관련 질문이 `Control Iommu Pre-boot Behavior`로 설명되어 있었고, `VarStoreId: 0x1`, `VarOffset: 0x975`, 8비트 필드가 지정되어 있었습니다. 저장소 `0x1`은 변수 `Setup` 및 GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9`에 대응했습니다. 차분 덤프를 통해 해당 펌웨어에서 `01`은 활성화, `00`은 비활성화를 나타내는 것으로 확인되었습니다.<sup>[[3]](#references)</sup>

> [!WARNING]
> GUID, 오프셋, 구조체 레이아웃, 중복 변수 인스턴스 및 값 인코딩은 모델과 펌웨어 버전에 따라 달라질 수 있습니다. 예시의 오프셋을 모든 Dell 시스템에 적용되는 값으로 재사용하지 마세요.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>차분 덤프로 검증하기

동일한 테스트 장치에서 설정 인터페이스를 사용할 수 있다면, 옵션을 활성화한 상태와 비활성화한 상태에서 각각 덤프를 만듭니다. IFR에서 확인한 변수 본문을 비교하고 예상한 필드만 변경되는지 확인합니다. 이를 통해 실제 인코딩을 파악하고 활성 변수와 오래된 변수, 기본값 사본 또는 복구용 사본을 구분할 수 있습니다. 검증된 원본 이미지의 복사본을 패치하고 UEFITool에서 다시 열어, 다시 플래시하기 전에 수정 사항이 인증되거나 측정되는 코드 범위 밖에 있는지 확인합니다.<sup>[[3]](#references)[[4]](#references)</sup>

대상을 지정해 수정하면 펌웨어 암호를 지우는 것보다 부작용이 적을 수 있습니다. 암호를 지우면 공장 초기화 상태로 전환되거나, 장치별 데이터를 다시 입력해야 하거나, TPM PCR 측정값이 변경될 수 있습니다. 하지만 대상을 지정해 오프라인으로 수정하면 **표시 상태와 실제 적용 상태가 달라지는** 위험도 있습니다. UI와 관리 도구에는 이전 값이 표시되지만, 초기 펌웨어는 패치된 바이트를 사용할 수 있습니다. 시연된 변경은 BitLocker 복구를 요청하지 않았으며, 공급업체 BIOS 업데이트가 변경된 NVRAM 상태를 보존했기 때문에 업데이트 후에도 유지되었습니다.<sup>[[3]](#references)</sup>

작성자의 [Dell UEFI Patcher](https://github.com/craigsblackie/Dell_UEFI_Patcher)는 Intel Boot Guard Initial Boot Block 범위를 찾아내고 해당 범위 안의 일반 쓰기를 거부하는 모델별 패처의 예입니다. `--apply`를 실행하기 전에 분석 모드를 사용하고, 일치 후보를 모두 확인하세요. 기본값은 다른 환경에서 그대로 사용할 수 있는 오프셋이 아니라 예시로 취급하세요.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>NVRAMap으로 매핑 자동화하기

[NVRAMap](https://github.com/PN-Tester/NVRAMap)은 IFR 추출을 자동화하고, 질문의 `VarStoreId`를 NVRAM GUID/이름으로 확인하며, 현재 옵션 값을 표시하고 선택한 필드를 수정할 수 있습니다. 전체 펌웨어 덤프를 사용하거나 EFI와 NVRAM 블롭을 따로 추출해 사용할 수 있습니다.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

자동화하더라도 일치하는 덤프, 복구용 하드웨어, 영역 무결성 확인, 플래시 후 검증은 여전히 필요합니다.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>부팅 전 IOMMU 다운그레이드에서 Windows DMA 접근으로 이어지는 체인

패치된 값으로 ExitBootServices 전에 PCIe DMA가 허용되면, [DMAReaper](https://github.com/PN-Tester/DMAReaper)는 EFI 시스템 테이블에서 시작해 ACPI 루트 테이블을 따라가 `DMAR` 테이블을 찾은 다음 Windows가 이를 파싱하기 전에 덮어쓸 수 있습니다. 사용 가능한 DMAR 데이터가 없으면 Windows가 IOMMU 기반 커널 DMA 보호를 초기화하지 못할 수 있습니다. DMAReaper 자체만으로는 VBS/HVCI를 **비활성화하지 않습니다** .<sup>[[1]](#references)</sup>

시연된 체인에서는 이후 대상 시스템을 안전 모드로 부팅해 남아 있는 VBS 장벽을 제거하고, [PCILeech](https://github.com/ufrisk/pcileech)로 물리 메모리에 고정 키(Sticky Keys) 서명 패치를 적용했습니다.<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

빌드와 호환되는 패치가 성공하면 Windows 로그인 화면에서 고정 키를 호출했을 때 `NT AUTHORITY\SYSTEM` 권한으로 명령 프롬프트가 실행되었습니다. 서명과 접근 가능한 메모리 범위는 대상 시스템, 빌드, 하드웨어에 따라 다릅니다. 일치 항목이 보고되었다고 해서 모든 Windows 버전이 악용 가능하다는 뜻은 아닙니다.<sup>[[2]](#references)[[3]](#references)</sup>

펌웨어 메뉴를 검증 수단으로 믿지 마세요. **시스템 정보(`msinfo32.exe`) → 커널 DMA 보호**를 확인하고, VBS를 별도로 검증하고, OS가 유효한 DMAR 테이블을 받았는지 살펴본 뒤 실제 DMA 접근 가능성을 테스트하세요. Windows는 플랫폼과 펌웨어가 필요한 IOMMU 구성을 지원하는 경우에만 커널 DMA 보호를 보고합니다.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [DMAReaper - 부팅 전 DMAR 덮어쓰기로 커널 DMA 보호 비활성화](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - 직접 메모리 접근 공격 소프트웨어](https://github.com/ufrisk/pcileech)
- [3] [MDSec - 잠긴 BIOS에서 보안 기능 비활성화하기](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Dell UEFI Patcher - IBB 인식 NVRAM 패치](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - EFI 설정을 NVRAM 값에 매핑](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - 커널 DMA 보호](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - UEFI 펌웨어 이미지 뷰어 및 파서](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS - UEFI IFR을 사람이 읽을 수 있는 텍스트로 추출](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [flashrom 설명서 - 프로그래머 및 읽기/쓰기 작업](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
