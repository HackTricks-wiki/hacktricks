# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>MediaTek bl2_ext 安全启动绕过（EL3 代码执行）

{{#include ../../banners/hacktricks-training.md}}

本文记录了一种针对多款 MediaTek 平台的实用安全启动绕过方法：利用设备引导加载程序配置（seccfg）处于“解锁”状态时的验证漏洞。该漏洞允许在 ARM EL3 上运行经过修补的 bl2_ext，以禁用后续签名验证，从而破坏信任链，并加载任意未经签名的 TEE/GZ/LK/内核。<sup>[[1]](#references)</sup>

> 注意：早期启动阶段的修补若偏移量有误，可能导致设备永久变砖。务必保留完整转储，并确保有可靠的恢复途径。

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>受影响的启动流程（MediaTek）

- 正常路径：BootROM → Preloader → bl2_ext（EL3，已验证）→ TEE → GenieZone (GZ) → LK/AEE → Linux 内核（EL1）
- 易受攻击的路径：当 seccfg 设置为 unlocked 时，Preloader 可能会跳过对 bl2_ext 的验证。Preloader 仍会跳转到 EL3 上的 bl2_ext，因此经过精心构造的 bl2_ext 随后可以加载未经验证的组件。

关键的信任边界：
- bl2_ext 在 EL3 上执行，负责验证 TEE、GenieZone、LK/AEE 和内核。如果 bl2_ext 本身未经身份验证，整个后续信任链就很容易被绕过。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>根本原因

在受影响的设备上，当 seccfg 表明设备处于“解锁”状态时，Preloader 不会强制验证 bl2_ext 分区。因此，攻击者可以刷入由其控制、并在 EL3 上运行的 bl2_ext。

在 bl2_ext 内，可以修补验证策略函数，使其无条件报告无需验证（或始终验证成功），从而迫使启动链接受未签名的 TEE/GZ/LK/内核映像。由于此修补在 EL3 上运行，即使后续组件实施了自己的检查，它仍然有效。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>实用攻击链

1. 通过 OTA/固件包、EDL/DA 读取或硬件转储等方式，获取引导加载程序分区（Preloader、bl2_ext、LK/AEE 等）。
2. 找到 bl2_ext 验证例程，并修补为始终跳过或接受验证。
3. 通过 fastboot、DA 或其他在已解锁设备上仍可用的维护通道，刷入修改后的 bl2_ext。
4. 重启；Preloader 会跳转到 EL3 上经过修补的 bl2_ext，随后由其加载未签名的后续映像（经过修补的 TEE/GZ/LK/内核），并禁用签名强制验证。<sup>[[1]](#references)</sup>

如果设备配置为锁定状态（seccfg locked），则预期 Preloader 会验证 bl2_ext。在这种配置下，除非存在其他漏洞允许加载未签名的 bl2_ext，否则此攻击会失败。

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>排查（expdb 启动日志）

- 转储 bl2_ext 加载过程前后的 boot/expdb 日志。如果 `img_auth_required = 0` 且证书验证耗时约为 0 毫秒，则很可能跳过了验证。<sup>[[1]](#references)</sup>

日志摘录示例：

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- 部分设备即使在锁定状态下也会跳过 bl2_ext 验证；lk2 次级引导加载程序路径也出现过同样的漏洞。如果 OTA 更新后的 Preloader 日志显示，设备处于解锁状态时 bl2_ext 的 `img_auth_required = 1`，则很可能已恢复强制验证。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>验证逻辑的位置

- 相关检查通常位于 bl2_ext 镜像中，所在函数名称类似于 `verify_img` 或 `sec_img_auth`。
- 打过补丁的版本会强制函数返回成功，或完全绕过验证调用。<sup>[[1]](#references)</sup>

补丁方法示例（概念性）：
- 找到在 TEE、GZ、LK 和内核镜像上调用 `sec_img_auth` 的函数。
- 将其函数体替换为一个立即返回成功的空函数，或覆盖处理验证失败的条件分支。

确保补丁保留栈/栈帧设置，并向调用方返回预期的状态码。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fenrir PoC 工作流程（Nothing/CMF）

Fenrir 是针对该问题的参考补丁工具包（全面支持 Nothing Phone (2a)；部分支持 CMF Phone 1）。<sup>[[1]](#references)</sup>总体步骤：
- 将设备引导加载程序镜像放置于 `bin/<device>.bin`。
- 构建一个禁用 bl2_ext 验证策略的补丁镜像。
- 刷入生成的载荷（提供 fastboot 辅助工具）。

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

如果 fastboot 不可用，请使用其他刷写通道。

## <span class="translation-source-anchor" id="el3-patching-notes"></span>EL3 补丁说明

- bl2_ext 在 ARM EL3 中执行。在此处发生崩溃可能会导致设备变砖，直到通过 EDL/DA 或测试点重新刷写为止。
- 使用特定于主板的日志记录/UART 来验证执行路径并诊断崩溃。
- 备份所有要修改的分区，并先在可弃置的硬件上测试。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>影响

- Preloader 之后即可执行 EL3 代码，后续启动流程的信任链将完全崩溃。
- 能够启动未签名的 TEE/GZ/LK/内核，绕过安全启动/验证启动的预期保护，并使持久性入侵成为可能。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>设备说明

- 确认支持：Nothing Phone (2a) (Pacman)
- 已知可用（支持不完整）：CMF Phone 1 (Tetris)
- 观察结果：据称 Vivo X80 Pro 即使在锁定状态下也不会验证 bl2_ext<sup>[[1]](#references)</sup>
- NothingOS 4 稳定版（BP2A.250605.031.A3，2025 年 11 月）重新启用了 bl2_ext 验证；fenrir `pacman-v2.0` 通过混合使用测试版 Preloader 和打过补丁的 LK 来恢复绕过能力<sup>[[3]](#references)</sup>
- 行业报道指出，还有其他基于 lk2 的供应商也搭载了相同的逻辑缺陷，因此预计 2024–2025 年的 MTK 版本中还会出现更多重叠情况。<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>使用 Penumbra 读取 MTK DA 数据并操纵 seccfg

Penumbra 是一个 Rust crate/CLI/TUI，可通过 USB 自动与 MTK preloader/bootrom 交互，以执行 DA 模式操作。只要能物理接触存在漏洞的手机（且允许 DA 扩展），它就可以发现 MTK USB 端口、加载 Download Agent (DA) 数据块，并发出特权命令，例如切换 seccfg 锁定状态和读取分区。<sup>[[5]](#references)</sup>

- **环境/驱动程序设置**：在 Linux 上安装 `libudev`，将用户添加到 `dialout` 组，并创建 udev 规则；如果无法访问设备节点，则使用 `sudo` 运行。Windows 支持不可靠；有时只有在使用 Zadig 将 MTK 驱动程序替换为 WinUSB 后才能正常工作（请参阅项目指南）。
- **工作流程**：读取 DA 载荷（例如 `std::fs::read("../DA_penangf.bin")`），使用 `find_mtk_port()` 轮询 MTK 端口，并通过 `DeviceBuilder::with_mtk_port(...).with_da_data(...)` 构建会话。`init()` 完成握手并收集设备信息后，通过 `dev_info.target_config()` 位域检查保护状态（位 0 置位 → SBC 已启用）。进入 DA 模式并尝试执行 `set_seccfg_lock_state(LockFlag::Unlock)`——只有设备接受扩展时，此操作才会成功。可以使用 `read_partition("lk_a", &mut progress_cb, &mut writer)` 转储分区，以便离线分析或打补丁。
- **安全影响**：成功解锁 seccfg 后，可重新开放刷入未签名启动映像的途径，从而造成持久性入侵，例如上文所述的 bl2_ext EL3 打补丁。读取分区可获取固件样本，用于逆向工程和制作修改后的映像。

<details>
<summary>Rust DA 会话 + seccfg 解锁 + 分区转储（Penumbra）</summary>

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

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Fenrir – MediaTek bl2_ext 安全启动绕过（概念验证）](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Nothing Phone 代码执行漏洞的 PoC 漏洞利用程序已发布](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir pacman-v2.0 发布（NothingOS 4 绕过工具包）](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Fenrir PoC 破解 Nothing Phone 2a/CMF1 的安全启动](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – MTK DA 刷写/读取与 seccfg 工具](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
