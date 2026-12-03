# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>MediaTek bl2_ext 보안 부팅 우회(EL3 코드 실행)

{{#include ../../banners/hacktricks-training.md}}

이 페이지에서는 기기의 부트로더 구성(seccfg)이 "잠금 해제" 상태일 때 발생하는 검증 공백을 악용해 여러 MediaTek 플랫폼에서 보안 부팅을 실제로 우회하는 방법을 설명합니다. 이 취약점으로 패치된 bl2_ext를 ARM EL3에서 실행해 후속 서명 검증을 비활성화할 수 있으므로, 신뢰 체인이 무너지고 서명되지 않은 TEE/GZ/LK/커널을 임의로 로드할 수 있습니다.<sup>[[1]](#references)</sup>

> 주의: 초기 부팅 단계에서 패치할 때 오프셋이 잘못되면 기기가 영구적으로 벽돌이 될 수 있습니다. 전체 덤프와 신뢰할 수 있는 복구 방법을 항상 확보하세요.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>영향을 받는 부팅 흐름(MediaTek)

- 정상 경로: BootROM → Preloader → bl2_ext(EL3, 검증됨) → TEE → GenieZone(GZ) → LK/AEE → Linux 커널(EL1)
- 취약한 경로: seccfg가 잠금 해제 상태로 설정되면 Preloader가 bl2_ext 검증을 건너뛸 수 있습니다. Preloader는 여전히 EL3의 bl2_ext로 점프하므로, 조작된 bl2_ext가 이후 검증되지 않은 구성 요소를 로드할 수 있습니다.

주요 신뢰 경계:
- bl2_ext는 EL3에서 실행되며 TEE, GenieZone, LK/AEE 및 커널을 검증합니다. bl2_ext 자체가 인증되지 않으면 나머지 신뢰 체인은 손쉽게 우회됩니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>근본 원인

영향을 받는 기기에서는 seccfg가 "잠금 해제" 상태를 나타낼 때 Preloader가 bl2_ext 파티션의 인증을 강제하지 않습니다. 따라서 공격자가 제어하는 bl2_ext를 플래시해 EL3에서 실행할 수 있습니다.

bl2_ext 내부의 검증 정책 함수를 패치해 검증이 필요하지 않다고 항상 보고하게 하거나 검증이 항상 성공한다고 보고하게 만들면, 부팅 체인이 서명되지 않은 TEE/GZ/LK/커널 이미지를 받아들이게 됩니다. 이 패치는 EL3에서 실행되므로 후속 구성 요소가 자체 검사를 구현하더라도 효과가 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>실제 공격 체인

1. OTA/펌웨어 패키지, EDL/DA 읽기, 하드웨어 덤프를 통해 부트로더 파티션(Preloader, bl2_ext, LK/AEE 등)을 확보합니다.
2. bl2_ext의 검증 루틴을 찾아 항상 검증을 건너뛰거나 통과하도록 패치합니다.
3. 잠금 해제된 기기에서 여전히 허용되는 fastboot, DA 또는 유사한 유지보수 채널을 사용해 수정된 bl2_ext를 플래시합니다.
4. 재부팅하면 Preloader가 EL3의 패치된 bl2_ext로 점프하고, 이 bl2_ext가 서명되지 않은 후속 이미지(패치된 TEE/GZ/LK/커널)를 로드한 뒤 서명 검증을 비활성화합니다.<sup>[[1]](#references)</sup>

기기가 잠금 상태(seccfg locked)로 구성된 경우 Preloader가 bl2_ext를 검증할 것으로 예상됩니다. 이 구성에서는 서명되지 않은 bl2_ext를 로드할 수 있게 하는 다른 취약점이 없는 한 이 공격은 실패합니다.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>분석(expdb 부팅 로그)

- bl2_ext 로드 전후의 boot/expdb 로그를 덤프합니다. `img_auth_required = 0`이고 인증서 검증 시간이 약 0ms라면 검증을 건너뛰었을 가능성이 높습니다.<sup>[[1]](#references)</sup>

로그 발췌 예:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- 일부 기기는 잠금 상태에서도 bl2_ext 검증을 건너뛰며, lk2 보조 부트로더 경로에서도 동일한 공백이 확인되었습니다. OTA 이후 Preloader 로그에 잠금 해제 상태에서 bl2_ext의 `img_auth_required = 1`이 기록된다면 검증이 다시 적용된 것일 가능성이 높습니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>검증 로직 위치

- 관련 검사는 일반적으로 bl2_ext 이미지 내의 `verify_img` 또는 `sec_img_auth`와 비슷한 이름의 함수에 있습니다.
- 패치된 버전은 함수가 성공을 반환하도록 강제하거나 검증 호출을 완전히 건너뜁니다.<sup>[[1]](#references)</sup>

패치 접근 방식 예시(개념):
- TEE, GZ, LK 및 커널 이미지에서 `sec_img_auth`를 호출하는 함수를 찾습니다.
- 해당 함수의 본문을 즉시 성공을 반환하는 스텁으로 바꾸거나, 검증 실패를 처리하는 조건 분기를 덮어씁니다.

패치가 스택/프레임 설정을 유지하고 호출자에게 예상된 상태 코드를 반환하는지 확인합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fenrir PoC 워크플로(Nothing/CMF)

Fenrir는 이 문제를 위한 참조 패치 툴킷입니다(Nothing Phone (2a)은 완전히 지원되며, CMF Phone 1은 부분 지원).<sup>[[1]](#references)</sup> 개요:
- 기기의 부트로더 이미지를 `bin/<device>.bin`로 둡니다.
- bl2_ext 검증 정책을 비활성화하는 패치 이미지를 빌드합니다.
- 생성된 페이로드를 플래시합니다(fastboot 도우미 제공).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

fastboot를 사용할 수 없는 경우 다른 플래싱 채널을 사용합니다.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>EL3 패치 관련 참고 사항

- bl2_ext는 ARM EL3에서 실행됩니다. 이 단계에서 충돌이 발생하면 EDL/DA 또는 테스트 포인트를 통해 다시 플래시할 때까지 기기가 벽돌이 될 수 있습니다.
- 실행 경로를 확인하고 충돌을 진단하려면 보드별 로깅/UART를 사용합니다.
- 수정하는 모든 파티션을 백업하고, 먼저 폐기 가능한 하드웨어에서 테스트합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>영향

- Preloader 이후 EL3 코드 실행이 가능해지고, 이후 부팅 경로의 신뢰 체인이 완전히 무너집니다.
- 서명되지 않은 TEE/GZ/LK/커널을 부팅할 수 있어 보안 부팅/검증 부팅의 기대 사항을 우회하고 지속적인 침해가 가능해집니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>기기 관련 참고 사항

- 지원 확인: Nothing Phone (2a) (Pacman)
- 작동 확인(지원 불완전): CMF Phone 1 (Tetris)
- 관찰 사례: Vivo X80 Pro는 잠금 상태에서도 bl2_ext를 검증하지 않은 것으로 보고되었습니다<sup>[[1]](#references)</sup>
- NothingOS 4 정식 버전(BP2A.250605.031.A3, 2025년 11월)에서 bl2_ext 검증이 다시 활성화되었습니다. fenrir `pacman-v2.0`은 베타 Preloader와 패치된 LK를 조합해 우회 기능을 복원합니다<sup>[[3]](#references)</sup>
- 업계 보도에 따르면 같은 로직 결함을 가진 lk2 기반 공급업체가 추가로 제품을 출시하고 있어, 2024~2025년 MTK 릴리스에서도 유사한 사례가 더 나타날 것으로 예상됩니다.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Penumbra를 이용한 MTK DA 읽기 및 seccfg 조작

Penumbra는 USB를 통해 MTK 프리로더/부트롬과 상호 작용하여 DA 모드 작업을 자동화하는 Rust 크레이트/CLI/TUI입니다. 취약한 핸드셋에 물리적으로 접근할 수 있고(DA 확장이 허용되는 경우), MTK USB 포트를 찾아 Download Agent(DA) 블롭을 로드한 다음 seccfg 잠금 전환 및 파티션 읽기와 같은 권한 있는 명령을 실행할 수 있습니다.<sup>[[5]](#references)</sup>

- **환경/드라이버 설정**: Linux에서는 `libudev`를 설치하고 사용자를 `dialout` 그룹에 추가합니다. 장치 노드에 접근할 수 없는 경우 udev 규칙을 만들거나 `sudo`로 실행합니다. Windows 지원은 불안정합니다. 프로젝트 안내에 따르면, Zadig를 사용해 MTK 드라이버를 WinUSB로 교체한 뒤에만 작동하는 경우도 있습니다.
- **작업 흐름**: DA 페이로드를 읽고(예: `std::fs::read("../DA_penangf.bin")`), `find_mtk_port()`로 MTK 포트를 확인한 다음 `DeviceBuilder::with_mtk_port(...).with_da_data(...)`를 사용해 세션을 만듭니다. `init()`으로 핸드셰이크를 완료하고 장치 정보를 수집한 뒤, `dev_info.target_config()` 비트 필드로 보호 기능을 확인합니다(비트 0이 설정되어 있으면 SBC가 활성화된 상태). DA 모드로 진입한 뒤 `set_seccfg_lock_state(LockFlag::Unlock)`을 시도합니다. 이는 장치가 확장을 허용하는 경우에만 성공합니다. 오프라인 분석이나 패치를 위해 `read_partition("lk_a", &mut progress_cb, &mut writer)`로 파티션을 덤프할 수 있습니다.
- **보안 영향**: seccfg 잠금 해제에 성공하면 서명되지 않은 부팅 이미지의 플래싱 경로가 다시 열리므로, 앞서 설명한 bl2_ext EL3 패치와 같은 지속적인 침해가 가능해집니다. 파티션을 읽어 오면 리버스 엔지니어링 및 수정 이미지 제작에 필요한 펌웨어 산출물을 얻을 수 있습니다.

<details>
<summary>Rust DA 세션 + seccfg 잠금 해제 + 파티션 덤프(Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Fenrir – MediaTek bl2_ext 보안 부팅 우회(PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Nothing Phone 코드 실행 취약점 PoC 익스플로잇 공개](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir pacman-v2.0 릴리스(NothingOS 4 우회 번들)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Fenrir PoC, Nothing Phone 2a/CMF1의 보안 부팅 우회](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – MTK DA 플래시/읽기 및 seccfg 도구](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
