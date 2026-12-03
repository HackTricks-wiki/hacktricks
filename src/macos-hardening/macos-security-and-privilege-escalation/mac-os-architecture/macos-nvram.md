# macOS NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

**NVRAM**（非易失性随机存取存储器）在 macOS 常规文件系统之外存储固件和早期启动状态。其安全影响取决于变量本身以及启动架构：

| 变量 | 用途 / 安全相关性 |
|---|---|
| `boot-args` | 传递给内核的参数。除非启动策略允许，否则调试或降低安全性的参数会被过滤。 |
| `csr-active-config` | Intel Mac 上的 SIP 位掩码。在 Apple 芯片上，对应策略由每个宗卷的 `LocalPolicy` 携带，不会直接信任此变量中的值。 |
| `efi-boot-device` / `efi-boot-device-data` | Intel EFI 启动目标。 |
| `boot-volume` | Apple 芯片的启动宗卷选择状态。 |
| `SystemAudioVolume`, `prev-lang:kbd` | 普通持久化设置示例。 |

重要的区别在于**存储在 NVRAM 中的数据**与**经启动链接受的安全策略**。在 Apple 芯片上，安全隔区会为每个启动宗卷组签署 `LocalPolicy`；安全存储组件中保存的随机数可防止重放。因此，仅更改一个名称相似的 NVRAM 属性，并不会改写已接受的启动策略。<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>从用户空间访问 NVRAM

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>读取与基线采集

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

不要将每个陌生键都判定为恶意。硬件、恢复系统、更新、“查找”和启动故障都会生成因机型和版本而异的变量。将采集结果与**同一台 Mac**较早的基线进行比较，并将意外的二进制数据块、启动选项更改或降低安全性的参数视为线索，而非系统遭入侵的证据。

### <span class="translation-source-anchor" id="writing-nvram"></span>写入 NVRAM

Root 可以创建或更改许多普通变量，但受保护变量还取决于变量命名空间、SIP、针对各变量的内核规则以及受限的 Apple 权限。因此，`sudo` 成功写入无害的自定义键，**并不**能证明该进程可以修改 `boot-args`、SIP 或系统区域变量。

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> 测试时避免使用 `nvram -c`：它会请求删除所有可删除变量，并可能改变启动/恢复行为。有些变量只能由内核操作、受权限保护、读取时隐藏，或只能在重置 NVRAM 时删除。

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM 权限与 `CS_NVRAM_UNRESTRICTED`

在执行程序时，XNU 会将 `com.apple.rootless.restricted-nvram-variables.heritable` 映射到进程标志 **`CS_NVRAM_UNRESTRICTED`**（`0x00008000`）。这不等同于普通的有效用户 ID 0 检查。此外，针对特定变量或操作，还存在范围更窄的私有权限。

检查权限，而不要依赖 `codesign` 打印的通用 flags 行：

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

审计特权辅助程序时，请追踪**实际客户端身份和请求路径**。与直接调用`nvram`相比，具有授权的服务中存在的 confused-deputy 漏洞可能更有利用价值，但 XNU 仍可能限制可访问的变量或操作。

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Intel SIP 状态与 Apple Silicon `LocalPolicy`

### <span class="translation-source-anchor" id="intel-csr-active-config"></span>Intel：`csr-active-config`

在 Intel 上，`csr-active-config` 编码了 `CSR_ALLOW_*` 例外。通常相关的位位置如下：

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

使用 `csrutil status` 读取生效设置；原始 `nvram` 输出可能使用百分号编码的小端字节。有关保护机制及其绕过影响，请参阅 [macOS SIP](../macos-security-protections/macos-sip.md)。

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon：检查已接受的启动策略

在 Apple silicon 上，Secure Enclave 签名的 `LocalPolicy` 中的 `sip0` 保存了此前存储在 NVRAM 中的 SIP 策略位。其他相关策略字段包括 `sip1`（允许 SSV 根哈希验证失败）、`sip2`（不使用 CTRR 锁定内核内存）和 `sip3`（禁用 iBoot 的 `boot-args` 允许列表）。这些字段只能通过配对的 One True recoveryOS（1TR）修改；启用 `sip3` 还需要降级到宽松安全性。<sup>[[4]](#references)</sup>

枚举时仅使用显示操作：

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> 审计期间请勿使用 `bputil` 的策略更改选项。正常的 macOS 入侵不应能够悄然启用上述字段：降级路径明确要求通过实体设备进入配对的 1TR，并进行所有者身份验证。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>安全影响

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args`：入侵后的放大器

内核调试选项、`kcsuffix=development` 或 `amfi_get_out_of_my_way=1` 等参数可能削弱后续启动阶段，但前提是平台接受这些参数。在完整安全性或降低安全性模式下的 Apple silicon 上，iBoot 会过滤降低安全性的参数；不受限制的参数需要进行上述 `sip3` 策略降级。在 Intel 上，SIP 对 NVRAM 的限制同样意味着不能将 root shell 视为可以自动控制 `boot-args`。

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

请参阅 [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) 和 [内核调试](macos-kernel-extensions.md)，不要假设某个历史参数在每个 macOS 版本中的行为都相同。

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>由 NVRAM 驱动的 `rc.trampoline` 执行

近期研究记录了一个具体的 NVRAM 数据使用方：Apple 平台二进制文件 `/System/Library/CoreServices/rc.trampoline`。当 launchd 检测到 `rc.trampoline=1` 启动参数时，此启动任务会从 `IODeviceTree:/options` 读取 `apple-trusted-trampoline` 属性，将其写入临时可执行文件，以挂起状态启动该文件，检查其代码签名状态，解除其链接，然后恢复执行。启动任务会阻塞 launchd，直到子进程退出。<sup>[[5]](#references)</sup>

这是**降级后的持久化原语，而非 SIP 绕过手段**。所展示的路径要求先禁用 SIP，才能运行启动任务并设置 `boot-args`。研究还观察到，值的大小上限约为 390 KB。其价值在于，可执行字节能够存放在常规文件系统之外，并在启动期间实体化，而此时攻击者已经获得了所需的安全降级权限。<sup>[[5]](#references)</sup>

同时搜寻两个必需的工件和 launchd 事件：

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

任意自定义 NVRAM 变量除此之外只是**存储**：除非固件、Apple 启动组件或独立的持久化机制读取并使用它们，否则它们不会执行任何内容。这个区别可避免夸大诸如`nvram attacker-config=...`这样的标记，将其误称为固件代码执行。

## <span class="translation-source-anchor" id="enumeration-script"></span>枚举脚本

<details>
<summary>NVRAM 与 Apple silicon 启动策略审计</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Apple 平台安全指南 — 启动过程](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple 安全性更新 — 与 NVRAM 相关的 CVE](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Apple T2 安全性](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple 平台安全 — 配备 Apple silicon 的 Mac 上 LocalPolicy 文件的内容](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [超越传统 LaunchAgents — 使用 apple-trusted-trampoline 通过 NVRAM 实现持久化](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
