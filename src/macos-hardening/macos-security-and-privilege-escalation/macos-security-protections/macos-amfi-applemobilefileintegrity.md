# <span class="translation-source-anchor" id="macos---amfi---applemobilefileintegrity"></span>macOS - AMFI - Apple 移动文件完整性

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="applemobilefileintegritykext-and-amfid"></span>AppleMobileFileIntegrity.kext 和 amfid

它专注于强制执行系统上运行代码的完整性，为 XNU 的代码签名验证提供底层逻辑。它还能够检查权限，并处理其他敏感任务，例如允许调试或获取 task port。

此外，对于某些操作，内核扩展更倾向于联系用户空间中运行的守护进程 `/usr/libexec/amfid`。这种信任关系曾在多种越狱中遭到滥用。

在较新的 macOS 版本中，AMFI 不再以独立的磁盘内核扩展形式便捷地提供，因此逆向分析通常需要从 **kernelcache** 或 **KDK** 入手，而不是浏览 `/System/Library/Extensions`。

AMFI 使用 **MACF** 策略，并在启动时立即注册其钩子。此外，阻止其加载或将其卸载可能会触发内核崩溃。不过，有一些启动参数可以削弱 AMFI：

- `amfi_unrestricted_task_for_pid`：允许在没有所需权限的情况下调用 task_for_pid
- `amfi_allow_any_signature`：允许任意代码签名
- `cs_enforcement_disable`：用于禁用全系统代码签名强制执行的参数
- `amfi_prevent_old_entitled_platform_binaries`：使带有权限的平台二进制文件失效
- `amfi_get_out_of_my_way`：完全禁用 amfi

以下是它注册的一些 MACF 策略：<sup>[[1]](#references)</sup>

- **`cred_check_label_update_execve:`**：执行标签更新并返回 1
- **`cred_label_associate`**：使用标签更新 AMFI 的 mac 标签槽
- **`cred_label_destroy`**：移除 AMFI 的 mac 标签槽
- **`cred_label_init`**：将 0 移入 AMFI 的 mac 标签槽
- **`cred_label_update_execve`：** 检查进程的权限，以确定其是否应被允许修改标签。
- **`file_check_mmap`：** 检查 mmap 是否正在获取内存并将其设为可执行。在这种情况下，它会检查是否需要进行库验证；如果需要，则调用库验证函数。
- **`file_check_library_validation`**：调用库验证函数，检查的内容包括平台二进制文件是否正在加载另一个平台二进制文件，以及进程与新加载的文件是否具有相同的 TeamID。某些权限也允许加载任意库。
- **`policy_initbsd`**：设置受信任的 NVRAM 密钥
- **`policy_syscall`**：检查 DYLD 策略，例如二进制文件是否具有不受限制的段、是否应允许环境变量……通过 `amfi_check_dyld_policy_self()` 启动进程时也会调用此函数。
- **`proc_check_inherit_ipc_ports`**：检查进程执行新二进制文件时，其他进程对该进程 task port 拥有 SEND 权限，是否应继续保留这些权限。允许平台二进制文件；具有 `get-task-allow` 权限的程序、具有 `task_for_pid-allow` 权限的程序，以及 TeamID 相同的二进制文件也都允许。
- **`proc_check_expose_task`**：强制执行权限
- **`amfi_exc_action_check_exception_send`**：异常消息会发送给调试器
- **`amfi_exc_action_label_associate & amfi_exc_action_label_copy/populate & amfi_exc_action_label_destroy & amfi_exc_action_label_init & amfi_exc_action_label_update`**：异常处理（调试）期间的标签生命周期
- **`proc_check_get_task`**：检查诸如 `get-task-allow` 之类的权利，该权利允许其他进程获取目标任务端口；以及 `task_for_pid-allow`，该权利允许此进程获取其他进程的任务端口。如果两者都没有，它会调用 `amfid permitunrestricteddebugging`，检查是否允许调试。
- **`proc_check_mprotect`**：如果调用 `mprotect` 时使用了 `VM_PROT_TRUSTED` 标志，则拒绝操作；该标志表示必须将此内存区域视为具有有效代码签名。
- **`vnode_check_exec`**：加载可执行文件到内存时会调用此函数，并设置 `cs_hard | cs_kill`；如果任何页面变为无效，该设置会终止进程<sup>[[2]](#references)</sup>
- **`vnode_check_getextattr`**：macOS：检查 `com.apple.root.installed` 和 `isVnodeQuarantined()`
- **`vnode_check_setextattr`**：与 get 相同，另需 com.apple.private.allow-bless 和 internal-installer-equivalent 权利
- **`vnode_check_signature`**：调用 XNU，使用权利、信任缓存和 `amfid` 检查代码签名的代码<sup>[[3]](#references)</sup>
- **`proc_check_run_cs_invalid`**：拦截 `ptrace()` 调用（`PT_ATTACH` 和 `PT_TRACE_ME`）。检查是否具有 `get-task-allow`、`run-invalid-allow` 和 `run-unsigned-code` 中的任一权利；如果都没有，则检查是否允许调试。
- **`proc_check_map_anon`**：如果调用 mmap 时使用了 **`MAP_JIT`** 标志，AMFI 就会检查 `dynamic-codesigning` 权利。

`AMFI.kext` 还向其他内核扩展提供 API，并且可以通过以下方式查找其依赖项：

```bash
kextstat | grep " 19 " | cut -c2-5,50- | cut -d '(' -f1
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
   8   com.apple.kec.corecrypto
  19   com.apple.driver.AppleMobileFileIntegrity
  22   com.apple.security.sandbox
  24   com.apple.AppleSystemPolicy
  67   com.apple.iokit.IOUSBHostFamily
  70   com.apple.driver.AppleUSBTDM
  71   com.apple.driver.AppleSEPKeyStore
  74   com.apple.iokit.EndpointSecurity
  81   com.apple.iokit.IOUserEthernet
 101   com.apple.iokit.IO80211Family
 102   com.apple.driver.AppleBCMWLANCore
 118   com.apple.driver.AppleEmbeddedUSBHost
 134   com.apple.iokit.IOGPUFamily
 135   com.apple.AGXG13X
 137   com.apple.iokit.IOMobileGraphicsFamily
 138   com.apple.iokit.IOMobileGraphicsFamily-DCP
 162   com.apple.iokit.IONVMeFamily
```

## amfid

这是一个在用户模式下运行的守护进程，`AMFI.kext` 会利用它在用户模式下检查代码签名。\
为了让 `AMFI.kext` 与该守护进程通信，它会通过端口 `HOST_AMFID_PORT` 发送 Mach 消息；该端口是特殊端口 `18`。

请注意，在 macOS 中，root 进程已无法劫持特殊端口，因为这些端口受 `SIP` 保护，只有 launchd 能获取它们。在 iOS 中，系统会检查发送响应的进程是否具有硬编码的 `amfid` CDHash。

可以通过调试 `amfid` 并在 `mach_msg` 处设置断点，查看它何时收到检查二进制文件的请求以及它返回的响应。

通过特殊端口收到消息后，系统会使用 **MIG** 将每个函数分发到它所调用的函数。主要函数已在本书中进行了逆向分析和说明。

### <span class="translation-source-anchor" id="dyld-policy-and-library-validation"></span>DYLD 策略与库验证

近期版本的 `dyld` 会在很早的阶段从 `configureProcessRestrictions()` 调用 `amfi_check_dyld_policy_self()`，询问 AMFI 进程是否可以使用 `DYLD_*` 路径变量、进行插桩、使用回退路径和嵌入式变量，或容忍库插入失败。因此，在排查注入入口时，仅检查 Mach-O 加载命令并不足够：还需要检查权利和运行时标志，因为 AMFI 会将它们转换为 `dyld` 策略。

实用的排查流程如下：

```bash
BIN=/path/to/app/Contents/MacOS/binary

# Interesting AMFI-related entitlements
codesign -d --entitlements :- "$BIN" 2>&1 | \
  egrep "disable-library-validation|clear-library-validation|allow-dyld-environment-variables|allow-jit|allow-unsigned-executable-memory|disable-executable-page-protection|get-task-allow"

# Runtime flags / TeamID / hardened-runtime metadata
codesign -dvvv "$BIN" 2>&1 | egrep "TeamIdentifier=|Runtime Version|flags="
```

在较新的 macOS 上，许多 Apple 二进制文件不再直接携带 `com.apple.security.cs.disable-library-validation`，而是随附 `com.apple.private.security.clear-library-validation`。在这种情况下，库验证不会在 `execve` 时禁用：进程必须对自身调用 `csops(..., CS_OPS_CLEAR_LV, ...)`，而 XNU 仅在进程具有相应权利时才允许调用进程执行此操作。从攻击角度来看，这一点很重要，因为目标可能只有在进入显式清除 LV 的代码路径**之后**才会变得可注入（例如，在加载可选插件之前不久）。<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="provisioning-profiles"></span>配置描述文件

配置描述文件可用于对代码签名。**开发者**描述文件可用于对代码签名并进行测试，而**企业**描述文件可用于所有设备。

App 提交到 Apple Store 后，如果获批，Apple 会为其签名，此时便不再需要配置描述文件。

描述文件通常使用 `.mobileprovision` 或 `.provisionprofile` 扩展名，并且可以使用以下命令转储：

```bash
openssl asn1parse -inform der -in /path/to/profile

# Or

security cms -D -i /path/to/profile
```

虽然有时会被称为证书，但这些配置描述文件包含的内容不止证书：

- **AppIDName：** 应用程序标识符
- **AppleInternalProfile**：表示这是 Apple 内部描述文件
- **ApplicationIdentifierPrefix**：添加在 AppIDName 前面的前缀（与 TeamIdentifier 相同）
- **CreationDate**：日期，格式为 `YYYY-MM-DDTHH:mm:ssZ`
- **DeveloperCertificates**：证书数组（通常只有一个），以 Base64 数据编码
- **Entitlements**：此描述文件允许使用的授权项
- **ExpirationDate**：到期日期，格式为 `YYYY-MM-DDTHH:mm:ssZ`
- **Name**：应用程序名称，与 AppIDName 相同
- **ProvisionedDevices**：一个 UDID 数组（适用于开发者证书），列出此描述文件有效的设备
- **ProvisionsAllDevices**：布尔值（企业证书为 true）
- **TeamIdentifier**：一个字母数字字符串数组（通常只有一个），用于在应用间交互时识别开发者
- **TeamName**：用于识别开发者的易读名称
- **TimeToLive**：证书的有效期（天）
- **UUID**：此描述文件的通用唯一标识符
- **Version**：当前设为 1

请注意，entitlements 条目中只会包含受限的授权项，配置描述文件也只能授予这些特定授权项，以防止授予 Apple 的私有授权项。

请注意，描述文件通常位于 `/var/MobileDeviceProvisioningProfiles`，并且可以使用 **`security cms -D -i /path/to/profile`** 检查。

## **libmis.dylib**

这是外部库，`amfid` 会调用它来询问是否应允许某项操作。越狱过程中曾长期滥用该库，通过运行其被植入后门的版本来允许所有操作。

在 macOS 中，它位于 `MobileDevice.framework` 内。

## <span class="translation-source-anchor" id="amfi-trust-caches"></span>AMFI 信任缓存

信任缓存并非 iOS 独有的概念。在现代 macOS 上，尤其是在 **Apple 芯片**设备上，静态信任缓存和可加载信任缓存都是安全启动链的一部分。如果 Mach-O 的 **CodeDirectory 哈希**存在于其中，AMFI 就可以直接授予它**平台权限**，而无需在启动时进一步检查其真实性。这也意味着 Apple 可以将平台二进制文件锁定到特定的 OS 版本，并防止较旧的 Apple 签名二进制文件在较新的系统上被重放。<sup>[[6]](#references)</sup>

在近期的 macOS 版本中，信任缓存元数据还与**启动约束**相关联，因此，即使复制的系统 App 和从错误父进程或位置启动的二进制文件仍由 Apple 签名，AMFI 也可以拒绝它们。详细的提取与逆向分析流程见：

{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

在 iOS 和越狱研究中，你仍会看到传统的**可加载信任缓存**模型用于将临时签名的二进制文件列入白名单。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [XNU — `security/mac_policy.h`（AMFI 注册的 MACF 策略操作，包括 `mpo_policy_syscall`）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `osfmk/kern/cs_blobs.h`（AMFI 设置的 `CS_*` 代码签名标志）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [3] [XNU — `bsd/kern/ubc_subr.c`（代码签名数据块的解析与验证）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/ubc_subr.c)
- [4] [XNU — `bsd/sys/codesign.h`（`CS_OPS_*` 操作和 `CLEAR_LV_ENTITLEMENT`）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [5] [XNU — `bsd/kern/kern_proc.c`（`csops` / `CS_OPS_CLEAR_LV` 处理程序）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [6] [Apple 平台安全指南 — 信任缓存](https://support.apple.com/guide/security/trust-caches-sec7d38fbf97/web)

{{#include ../../../banners/hacktricks-training.md}}
