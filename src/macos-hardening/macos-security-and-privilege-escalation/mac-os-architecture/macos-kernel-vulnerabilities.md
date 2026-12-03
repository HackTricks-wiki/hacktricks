# <span class="translation-source-anchor" id="macos-kernel-vulnerabilities"></span>macOS 内核漏洞

{{#include ../../../banners/hacktricks-training.md}}

近期 macOS 内核利用的重点，已不再是“加载一个简单的未签名 kext 就能进入 ring-0”，而是滥用**Mach/MIG 解析器**、**IOKit 用户客户端**、**XNU 内部仅影响数据的竞态条件**，以及**拥有特殊权限的守护进程**——它们仍可能重新打开内核攻击面。若要逆向分析具体接口，也请参阅[**IOKit**](macos-iokit.md)和[**内核扩展 / kernelcache 提取**](macos-kernel-extensions.md)相关页面。

## <span class="translation-source-anchor" id="attack-surfaces-that-still-matter"></span>仍然重要的攻击面

- 系统守护进程和面向内核的服务中的**Mach/MIG 处理程序**：格式错误的描述符、带外（OOL）数据，以及有状态的多消息流程。
- **IOKit 用户客户端**：特定选择器的解析、受权限限制的方法，以及掩盖真实调用图的封装库 / 守护进程。
- **XNU 仅影响数据的原语**：凭据、受 SMR 保护的指针、只读区等方面的竞态，以及其他一些能通过破坏数据来改变策略、而无需先控制 RIP/PC 的情形。
- **第三方 / 辅助内核代码**：旧式 kext 已较为少见，但企业设备群、降低安全性的 Apple Silicon 系统，以及厂商的 `.fs` / 辅助程序包，仍会形成高价值的内核周边攻击路径。

## <span class="translation-source-anchor" id="pwning-ota"></span>[攻破 OTA](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)

[**这份报告**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)结合了多个 OTA / 更新链漏洞，通过滥用软件更新流程和与 rootless 相关的能力，最终攻陷内核。<sup>[[3]](#references)</sup>

[**概念验证**](https://github.com/jhftss/POC/tree/main/CVE-2022-46722)。

---

## <span class="translation-source-anchor" id="2024-in-the-wild-kernel-protection-bypass-chain-cve-2024-23225--cve-2024-23296"></span>2024：野外利用的内核保护绕过漏洞链（CVE-2024-23225 和 CVE-2024-23296）

Apple 的[**2024 年 3 月 macOS 安全更新**](https://support.apple.com/en-us/120895)修复了两个**已遭主动利用**的问题：<sup>[[6]](#references)</sup>

- **CVE-2024-23225 – 内核**：一个内存破坏漏洞，拥有任意内核读写能力的攻击者可借此绕过内核内存保护。
- **CVE-2024-23296 – RTKit**：另一个内存破坏漏洞，其公开的影响描述相同。

公开的根因细节仍然不多，但这两个漏洞很好地提醒我们：现代 Apple 漏洞利用链往往需要**不止是“单纯的”内核读写能力**。后续针对内存保护、协处理器相关代码或次级信任边界的利用，通常才是让整条漏洞链稳定下来的关键。

快速评估补丁：

```bash
sw_vers
uname -v
softwareupdate --history | tail -n 20
```

---

## <span class="translation-source-anchor" id="2025-smr--read-only-credential-race-cve-2025-24118"></span>2025：SMR + 只读凭据竞态（CVE-2025-24118）

Joseph Ravichandran 的[**TRAVERTINE 分析**](https://jprx.io/cve-2025-24118/)是一个很好的现代 XNU 案例研究，因为它**并非**经典的缓冲区溢出：<sup>[[1]](#references)</sup>

- `proc_ro.p_ucred` 是存储在**只读** `proc_ro`对象中的**受 SMR 保护的指针**。
- 写入方必须以**原子方式**更新该指针。
- `kauth_cred_proc_update()` 使用 `zalloc_ro_mut(...)` 修改 `p_ucred`；在 x86_64 上，该路径最终会执行 `memcpy` / `rep movsb`，因此并发读取方可能读到一个**撕裂指针**。
- 该漏洞会演变为**仅通过数据实现的权限提升**：如果损坏后的凭据指针指向另一个有效凭据对象，当前线程就能继承更高权限的状态，而无需先成功劫持明显的控制流。

最简触发模式：

```c
// writer thread: force frequent credential swaps
while (1) {
    setgid(real_gid);
    setgid(saved_or_effective_gid);
}

// reader thread: repeatedly dereference current credentials
while (1) {
    (void)getgid();
}
```

实用的审计经验法则：只要内核路径同时涉及 **SMR 读取者**、**只读区变更**以及**凭证或任务元数据**，就应确认更新使用原子性的 `zalloc_ro_mut_*` 变体，而不是基于复制的辅助函数。

---

## <span class="translation-source-anchor" id="2024-2025-sip-bypass-that-re-opens-kernel-loading-paths-cve-2024-44243"></span>2024–2025：绕过 SIP，重新开启内核加载路径（CVE-2024-44243）

Microsoft 发现，可以滥用 `storagekitd` 来**绕过 SIP**，从而让第三方内核代码在那些原本看似已进入“后 kext”时代的机器上再次发挥作用。核心思路是：<sup>[[2]](#references)</sup>

1. 在 `/Library/Filesystems` 下放置或覆盖恶意的 `.fs` 软件包。
2. 通过“磁盘工具”或 `diskutil` 触发 `storagekitd`。
3. 利用这个拥有特殊权限的守护进程启动软件包可执行文件，**却没有正确降低权限／验证路径**。
4. 利用由此实现的 SIP 绕过来更改受保护的文件系统状态；在 Microsoft 的演示中，他们覆盖了内核扩展排除列表。

对内核研究人员来说，重要的教训是：**用户空间管理守护进程可以重新引入内核攻击面**，即使第三方 kext 的直接加载受到严格限制。

实用的初步排查方法：

```bash
ls -la /Library/Filesystems
find /Library/Filesystems -maxdepth 3 -type f \( -name 'mount_*' -o -name 'fsck_*' -o -name 'newfs_*' \) 2>/dev/null
log stream --style syslog --predicate 'process == "storagekitd" || process == "diskarbitrationd"'
kmutil showloaded --collection aux
```

---

## <span class="translation-source-anchor" id="fuzzing--research-workflow"></span>模糊测试与研究工作流

如果你正在积极寻找此类漏洞，近期公开研究都指向同一个方向：

- [**KextFuzz**](https://www.usenix.org/conference/usenixsecurity23/presentation/yin) 仍是 Apple Silicon 时代内核研究的最佳参考之一。它使用**静态二进制重写**来恢复覆盖率，在测试期间禁用**受权利限制的**路径，并从用户空间封装器推断接口结构。<sup>[[4]](#references)</sup>
- Project Zero 的 [**使用 IDA 和 TinyInst 在用户空间对 macOS 内核扩展进行简单模糊测试**](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)展示了非常实用的工作流，旨在 将 kext／fileset **重定位到用户空间**，从而以快得多的速度对解析器密集型代码进行模糊测试，然后再在设备上复现。<sup>[[5]](#references)</sup>
- 对于以 Mach 为主的目标，应围绕**真实消息布局和多次调用的状态机**构建测试桩，而不只是测试单个 selector 数据块。Project Zero 近期有关 CoreAudio／Mach 的研究，以及名为 **Fuzzing at Mach Speed** 的会议演讲，都说明有状态的消息序列为何能持续带来成效。

你会经常用到的本地快捷命令：

```bash
# Loaded auxiliary / 3rd party kernel code
kmutil showloaded --collection aux

# Fileset entries in the boot kernel collection
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Diffable version info before matching a KDK / symbols pack
sw_vers
uname -a
```

## <span class="translation-source-anchor" id="quick-enumeration-cheatsheet"></span>快速枚举速查表

```bash
uname -a                          # Kernel build
sw_vers                           # ProductVersion / BuildVersion
kmutil showloaded                 # List loaded kernel extensions
kmutil showloaded --collection aux  # Auxiliary / 3rd party collections
kextstat 2>/dev/null | grep -v com.apple
csrutil status                    # Check SIP state
spctl --status                    # Confirm Gatekeeper state
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Joseph Ravichandran - TRAVERTINE：CVE-2025-24118](https://jprx.io/cve-2025-24118/)
- [2] [Microsoft 安全博客 - 分析 CVE-2024-44243：通过内核扩展绕过 macOS 系统完整性保护](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Mickey Jin - Apple OTA 更新的噩梦：绕过签名验证并攻陷内核](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [4] [Tingting Yin 等人 - KextFuzz：利用缓解措施，在 Apple Silicon 上对 macOS 内核扩展进行模糊测试（USENIX Security '23）](https://www.usenix.org/conference/usenixsecurity23/presentation/yin)
- [5] [Ivan Fratric（Project Zero）- 使用 IDA 和 TinyInst 在用户空间对 macOS 内核扩展进行简单模糊测试](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)
- [6] [关于 macOS Sonoma 14.4 的安全性内容 - Apple 支持](https://support.apple.com/en-us/120895)

{{#include ../../../banners/hacktricks-training.md}}
