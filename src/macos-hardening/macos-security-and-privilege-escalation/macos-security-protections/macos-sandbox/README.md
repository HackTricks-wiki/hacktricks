# <span class="translation-source-anchor" id="macos-sandbox"></span>macOS 沙盒

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

macOS 沙盒（最初称为 Seatbelt）**会限制**在沙盒中运行的应用程序，使其只能执行该应用所用沙盒配置文件中**指定的允许操作**。这有助于确保**应用程序只会访问预期的资源**。

具有 **entitlement（授权）** **`com.apple.security.app-sandbox`** 的任何应用都会在沙盒中执行。**Apple 二进制文件**通常在沙盒中执行，而所有来自 **App Store 的应用都具有该授权**。因此，有多个应用会在沙盒中执行。<sup>[[4]](#references)</sup>

为了控制进程可以或不可以执行的操作，**沙盒会利用** **MACF** 在进程可能尝试的几乎所有操作（包括大多数系统调用）中设置钩子。不过，**取决于**应用的**授权**，沙盒对进程的限制可能会比较宽松。

沙盒的一些重要组件包括：

- **内核扩展** `/System/Library/Extensions/Sandbox.kext`
- **私有框架** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- 在用户空间运行的**守护进程** `/usr/libexec/sandboxd`
- **容器** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>容器

每个沙盒应用都会在 `~/Library/Containers/{CFBundleIdentifier}` 中拥有自己的容器：

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

在每个 bundle id 文件夹中，你可以找到应用的 **plist** 和**数据目录**，其结构仿照主目录：

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> 请注意，即使存在符号链接，可用于“逃出”沙盒并访问其他文件夹，应用仍然需要**具有访问权限**。这些权限记录在 `RedirectablePaths` 中的 **`.plist`** 内。

**`SandboxProfileData`** 是经过 B64 编码的编译后沙盒配置文件 CFData。

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> 沙盒应用创建或修改的所有内容都会带有**隔离属性**。如果沙盒应用尝试使用 **`open`** 执行某项内容，这可能会触发 Gatekeeper，从而阻止沙盒逃逸。

## <span class="translation-source-anchor" id="sandbox-profiles"></span>沙盒配置文件

沙盒配置文件是配置文件，用于指明在该**沙盒**中哪些操作**允许或禁止**。它使用 **沙盒配置文件语言 (SBPL)**，该语言基于 [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>) 编程语言。

这里有一个示例：

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> 查看这项[**研究**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)，**了解更多可能允许或拒绝的操作。**<sup>[[5]](#references)</sup>
>
> 请注意，在配置文件的编译版本中，操作名称会被替换为 dylib 和 kext 已知数组中的条目，因此编译后的版本更短，也更难阅读。

重要的**系统服务**也会在各自定制的**沙盒**中运行，例如 `mdnsresponder` 服务。你可以在以下位置查看这些自定义的**沙盒配置文件**：

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- 其他沙盒配置文件可在 [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles) 中查看。
- 在 iOS 中，平台配置文件位于二进制文件中的沙盒 `.kext` 内的 `_platform_profile_data` 中。

**App Store** 应用使用 **配置文件** **`/System/Library/Sandbox/Profiles/application.sb`**。你可以查看此配置文件，了解诸如 **`com.apple.security.network.server`** 这样的权限如何允许进程使用网络。

此外，某些 **Apple 守护进程服务** 使用位于 `/System/Library/Sandbox/Profiles/*.sb` 或 `/usr/share/sandbox/*.sb` 中的不同配置文件。这些沙盒会在主函数中通过调用 `sandbox_init_XXX` API 应用。<sup>[[3]](#references)</sup>

**SIP** 是一个名为 platform_profile 的沙盒配置文件，位于 `/System/Library/Sandbox/rootless.conf` 中。

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>沙盒配置文件示例

要使用**特定沙盒配置文件**启动应用程序，可以使用：

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> 请注意，在 **Windows** 上运行的 **Apple 编写的** **软件** **没有额外的安全防护措施**，例如应用程序沙盒。

绕过示例：

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)（它们可以在沙盒外写入文件，且文件名以 `~$` 开头）。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>沙盒跟踪

#### <span class="translation-source-anchor" id="via-profile"></span>通过配置文件

可以跟踪沙盒每次检查操作时执行的所有检查。只需创建以下配置文件：

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

然后，只需使用该配置文件执行某个程序：

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

在 `/tmp/trace.out` 中，你可以看到每次调用时执行的每项沙盒检查（因此会有大量重复项）。

也可以使用 **`-t`** 参数跟踪沙盒：`sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>通过 API

由 `libsystem_sandbox.dylib` 导出的函数 `sandbox_set_trace_path` 可用于指定跟踪文件名，沙盒检查结果会写入该文件。\
也可以调用 `sandbox_vtrace_enable()` 执行类似操作，然后调用 `sandbox_vtrace_report()` 从缓冲区获取错误日志。

### <span class="translation-source-anchor" id="sandbox-inspection"></span>沙盒检查

`libsandbox.dylib` 导出了一个名为 sandbox_inspect_pid 的函数，可返回进程沙盒状态的列表（包括扩展）。不过，只有平台二进制文件才能使用此函数。

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>macOS 和 iOS 沙盒配置文件

macOS 将系统沙盒配置文件存储在两个位置：**/usr/share/sandbox/** 和 **/System/Library/Sandbox/Profiles**。

如果第三方应用带有 _**com.apple.security.app-sandbox**_ 权限，系统就会将 **/System/Library/Sandbox/Profiles/application.sb** 配置文件应用于该进程。

在 iOS 中，默认配置文件称为 **container**，而且我们没有它的 SBPL 文本表示形式。在内存中，沙盒会针对其中的每项权限表示为一个允许/拒绝二叉树。

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>App Store 应用中的自定义 SBPL

公司或许可以让自己的应用**使用自定义沙盒配置文件**运行（而不是使用默认配置文件）。它们需要使用授权项 **`com.apple.security.temporary-exception.sbpl`**，并且该授权项须经 Apple 批准。

可以在 **`/System/Library/Sandbox/Profiles/application.sb:`** 中查看此授权项的定义：

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

这会将此授权项后面的字符串作为沙盒配置文件**进行求值**。

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>编译和反编译沙盒配置文件

**`sandbox-exec`** 工具使用 `libsandbox.dylib` 中的 `sandbox_compile_*` 函数。导出的主要函数有：`sandbox_compile_file`（需要文件路径，参数为 `-f`）、`sandbox_compile_string`（需要字符串，参数为 `-p`）、`sandbox_compile_name`（需要容器名称，参数为 `-n`）、`sandbox_compile_entitlements`（需要 entitlements plist）。

这个经逆向分析且[**开源的 sandbox-exec 工具版本**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c)可以让 **`sandbox-exec`** 将编译后的沙盒配置文件写入文件。

此外，要将进程限制在容器内，它可能会调用 `sandbox_spawnattrs_set[container/profilename]`，并传入容器或现有配置文件。

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>调试与绕过沙盒

在 macOS 上，与进程从启动时起就由内核进行沙盒限制的 iOS 不同，**进程必须主动选择进入沙盒**。这意味着在 macOS 上，进程在主动进入沙盒之前不会受到沙盒限制，不过 App Store 应用始终处于沙盒中。

如果进程具有授权项 `com.apple.security.app-sandbox`，那么它从用户态启动时就会自动进入沙盒。有关此过程的详细说明，请参阅：


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**沙盒扩展**

扩展可以为对象授予额外权限，授予方式是调用以下函数之一：

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

扩展存储在 MACF 标签的第二个槽位中，可通过进程凭证访问。以下 **`sbtool`** 可以读取这些信息。

请注意，扩展通常由获准的进程授予。例如，当某个进程尝试访问照片，并在 XPC 消息中获准访问时，`tccd` 会授予扩展令牌 `com.apple.tcc.kTCCServicePhotos`。随后，进程需要使用该扩展令牌，将其添加到自身。\
请注意，扩展令牌是较长的十六进制字符串，其中编码了获授的权限。不过，令牌中没有硬编码允许的 PID，这意味着任何能够访问令牌的进程都可能**被多个进程使用**。

请注意，扩展也与授权项密切相关，因此某些授权项可能会自动授予特定扩展。

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**检查 PID 权限**

[**根据此处**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)，**`sandbox_check`** 函数（它是一个 `__mac_syscall`），可以检查沙盒是否允许某个 PID **执行某项操作**， 也可以通过审计令牌或唯一 ID 进行检查。<sup>[[8]](#references)</sup>

[**工具 sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c)（可[在此处编译](https://newosxbook.com/articles/hitsb.html)）可检查 PID 是否能够执行某些操作：

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[取]消挂起

也可以使用 `sandbox_suspend` 和 `sandbox_unsuspend` 函数（来自 `libsystem_sandbox.dylib`）挂起和恢复沙盒。

请注意，调用挂起函数时会检查一些权利，以授权调用者调用该函数，例如：

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

此系统调用（#381）要求第一个参数为字符串，用于指定要运行的模块；第二个参数为代码，用于指定要运行的函数。第三个参数则取决于所执行的函数。<sup>[[2]](#references)</sup>

函数 `___sandbox_ms` 调用时会包装 `mac_syscall`，并在第一个参数中指定 `"Sandbox"`；这与 `___sandbox_msp` 包装 `mac_set_proc`（#387）的方式相同。接下来，这张表列出了 `___sandbox_ms` 支持的一些代码：

- **set_profile (#0)**：将已编译或命名的配置文件应用于进程。
- **platform_policy (#1)**：执行特定于平台的策略检查（macOS 和 iOS 之间有所不同）。
- **check_sandbox (#2)**：手动检查特定的沙盒操作。
- **note (#3)**：向沙盒添加注释。
- **container (#4)**：向沙盒添加注释，通常用于调试或标识。
- **extension_issue (#5)**：为进程生成新的扩展。
- **extension_consume (#6)**：使用给定的扩展。
- **extension_release (#7)**：释放与已使用扩展关联的内存。
- **extension_update_file (#8)**：修改沙盒中现有文件扩展的参数。
- **extension_twiddle (#9)**：调整或修改现有文件扩展（例如 TextEdit、rtf、rtfd）。
- **suspend (#10)**：暂时挂起所有沙盒检查（需要相应的权利）。
- **unsuspend (#11)**：恢复所有先前挂起的沙盒检查。
- **passthrough_access (#12)**：允许直接访问资源，绕过沙盒检查。
- **set_container_path (#13)**：（仅限 iOS）为应用组或签名 ID 设置容器路径。
- **container_map (#14)**：（仅限 iOS）从 `containermanagerd` 获取容器路径。
- **sandbox_user_state_item_buffer_send (#15)**：（iOS 10 及更高版本）在沙盒中设置用户模式元数据。
- **inspect (#16)**：提供有关沙盒化进程的调试信息。
- **dump (#18)**：（macOS 11）转储沙盒的当前配置文件以供分析。
- **vtrace (#19)**：跟踪沙盒操作，用于监控或调试。
- **builtin_profile_deactivate (#20)**：（macOS < 11）停用指定配置文件（例如 `pe_i_can_has_debugger`）。
- **check_bulk (#21)**：在一次调用中执行多个 `sandbox_check` 操作。
- **reference_retain_by_audit_token (#28)**：为审计令牌创建引用，以便在沙盒检查中使用。
- **reference_release (#29)**：释放先前保留的审计令牌引用。
- **rootless_allows_task_for_pid (#30)**：验证是否允许 `task_for_pid`（类似于 `csr` 检查）。
- **rootless_whitelist_push (#31)**：（macOS）应用系统完整性保护（SIP）清单文件。
- **rootless_whitelist_check (preflight) (#32)**：执行前检查 SIP 清单文件。
- **rootless_protected_volume (#33)**：（macOS）对磁盘或分区应用 SIP 保护。
- **rootless_mkdir_protected (#34)**：对目录创建过程应用 SIP/DataVault 保护。

## Sandbox.kext

请注意，在 iOS 中，内核扩展会在 `__TEXT.__const` 段中**硬编码所有配置文件**，以防止它们被修改。以下是内核扩展中一些值得关注的函数：

- **`hook_policy_init`**：它挂钩 `mpo_policy_init`，并在 `mac_policy_register` 之后调用。它执行沙盒的大部分初始化工作，也会初始化 SIP。
- **`hook_policy_initbsd`**：它通过注册 `security.mac.sandbox.sentinel`、`security.mac.sandbox.audio_active` 和 `security.mac.sandbox.debug_mode` 来设置 sysctl 接口（如果使用 `PE_i_can_has_debugger` 启动）。
- **`hook_policy_syscall`**：它由 `mac_syscall` 调用，第一个参数为“Sandbox”，第二个参数为表示操作的代码。它通过 switch 语句，根据请求的代码来确定要运行的代码。

### <span class="translation-source-anchor" id="macf-hooks"></span>MACF 钩子

**`Sandbox.kext`** 通过 MACF 使用了一百多个钩子。大多数钩子只会检查一些简单情况；如果不符合允许执行该操作的条件， 它们就会调用 **`cred_sb_evalutate`**，并传入 MACF 中的**凭据**、对应要执行的**操作**的编号，以及用于存放输出的**缓冲区**。<sup>[[1]](#references)</sup>

一个很好的例子是函数 **`_mpo_file_check_mmap`**，它挂钩了 **`mmap`**，并会先检查新内存是否可写（如果不可写，则允许执行）， 然后检查它是否用于 dyld 共享缓存；如果是，则允许执行。最后，它会调用 **`sb_evaluate_internal`**（或其某个包装函数）进行进一步的允许性检查。

此外，在 Sandbox 使用的一百多个钩子中，有 3 个尤其值得关注：

- `mpo_proc_check_for`：在需要时应用配置文件（如果此前尚未应用）。
- `mpo_vnode_check_exec`：进程加载关联的二进制文件时调用，随后会检查配置文件，并检查是否存在禁止 SUID/SGID 执行的情况。
- `mpo_cred_label_update_execve`：分配标签时调用。这是最长的一个钩子，因为它在二进制文件完全加载、但尚未执行时调用。它会执行诸如创建沙盒对象、将沙盒结构附加到 kauth 凭据，以及移除对 mach 端口的访问权限等操作……

请注意，**`_cred_sb_evalutate`** 是 **`sb_evaluate_internal`** 的封装函数。该函数会接收传入的凭据，然后使用 **`eval`** 函数执行评估；该函数通常会评估 默认应用于所有进程的 **平台配置文件**，然后评估**特定进程的配置文件**。请注意，平台配置文件是 macOS 中 **SIP** 的主要组成部分之一。

## Sandboxd

Sandbox 还运行着一个用户守护进程，该进程公开 XPC Mach 服务 `com.apple.sandboxd`，并绑定特殊端口 14（`HOST_SEATBELT_PORT`），内核扩展通过它与该进程通信。它使用 MIG 公开了一些函数。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [XNU — `security/mac_policy.h`（Sandbox kext 注册的 MACF 钩子）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c`（`__mac_syscall`，`__sandbox_ms` 背后的入口点）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [`sandbox_init(3)` 手册页](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple 开发者 — App Sandbox](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Apple Sandbox 指南 v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Mac 沙盒逃逸](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Office365 macOS 沙盒逃逸](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG — Apple 沙盒：深入泥沼 — Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
