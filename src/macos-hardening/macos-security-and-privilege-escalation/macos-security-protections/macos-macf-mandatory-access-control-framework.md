# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

**MACF** 是 **强制访问控制框架**（Mandatory Access Control Framework）的缩写，它是操作系统内置的一种安全系统，可帮助保护您的电脑。它通过设定**严格规则，规定谁或什么可以访问系统的特定部分**，例如文件、应用程序和系统资源。MACF 会自动强制执行这些规则，确保只有获得授权的用户和进程才能执行特定操作，从而降低未经授权的访问或恶意活动带来的风险。

请注意，MACF 实际上不会做出任何决定，它只会**拦截**操作；决定权在它调用的**策略模块**（内核扩展）手中，例如 `AppleMobileFileIntegrity.kext`、`Quarantine.kext`、`Sandbox.kext`、`TMSafetyNet.kext` 和 `mcxalr.kext`。

- 策略可以强制执行（在某些操作中返回非零值，而非 0）
- 策略可以进行监控（返回 0，以免提出异议，同时借助钩子执行其他操作）
- MACF 静态策略会在启动时安装，且永远不会被移除
- MACF 动态策略由 KEXT（kextload）安装，理论上可以通过 kextunload 卸载
- iOS 仅允许使用静态策略，而 macOS 允许使用静态和动态策略。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>流程

1. 进程执行系统调用／Mach 陷阱
2. 在内核中调用相关函数
3. 函数调用 MACF
4. MACF 检查策略模块，确认哪些模块在其策略中请求为该函数挂钩
5. MACF 调用相关策略
6. 策略指出是否允许该操作

> [!CAUTION]
> 只有 Apple 可以使用 MAC Framework KPI。

通常，使用 MACF 检查权限的函数会调用宏 `MAC_CHECK`。例如，在创建套接字的系统调用中，会调用函数 `mac_socket_check_create`，该函数会调用 `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`。此外，宏 `MAC_CHECK` 在 security/mac_internal.h 中定义如下：<sup>[[3]](#references)</sup>
```c
Resolver tambien MAC_POLICY_ITERATE, MAC_CHECK_CALL, MAC_CHECK_RSLT


#define MAC_CHECK(check, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {                   \
	            MAC_CHECK_CALL(check, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            MAC_CHECK_RSLT(check, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

将 `check` 替换为 `socket_check_create`，并将 `args...` 替换为 `(cred, domain, type, protocol)`，即可得到：

```c
// Note the "##" just get the param name and append it to the prefix
#define MAC_CHECK(socket_check_create, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_socket_check_create != NULL) {                   \
	            MAC_CHECK_CALL(socket_check_create, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_socket_check_create (args); \
	            MAC_CHECK_RSLT(socket_check_create, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

展开辅助宏即可看到具体的控制流：

```c
do {                                                // MAC_CHECK
    error = 0;
    do {                                            // MAC_POLICY_ITERATE
        struct mac_policy_conf *mpc;
        u_int i;
        for (i = 0; i < mac_policy_list.staticmax; i++) {
            mpc = mac_policy_list.entries[i].mpc;
            if (mpc == NULL) {
                continue;
            }
            if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                DTRACE_MACF3(mac__call__socket_check_create,
                    void *, mpc, int, error, int, MAC_ITERATE_CHECK); // MAC_CHECK_CALL
                int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                DTRACE_MACF2(mac__rslt__socket_check_create,
                    void *, mpc, int, __step_err);                    // MAC_CHECK_RSLT
                error = mac_error_select(__step_err, error);
            }
        }
        if (mac_policy_list_conditional_busy() != 0) {
            for (; i <= mac_policy_list.maxindex; i++) {
                mpc = mac_policy_list.entries[i].mpc;
                if (mpc == NULL) {
                    continue;
                }
                if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                    DTRACE_MACF3(mac__call__socket_check_create,
                        void *, mpc, int, error, int, MAC_ITERATE_CHECK);
                    int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                    DTRACE_MACF2(mac__rslt__socket_check_create,
                        void *, mpc, int, __step_err);
                    error = mac_error_select(__step_err, error);
                }
            }
            mac_policy_list_unbusy();
        }
    } while (0);
} while (0);
```

换句话说，`MAC_CHECK(socket_check_create, ...)` 会先遍历静态策略，有条件地锁定并遍历动态策略，在每个钩子调用前后发出 DTrace 探针，并通过 `mac_error_select()` 将每个钩子的返回码归并为单一的 `error` 结果。


### <span class="translation-source-anchor" id="labels"></span>标签

MACF 使用**标签**，随后策略会使用这些标签来检查是否应授予某种访问权限。标签结构体声明的代码可以[在此处找到](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h)， 随后会在 **`struct ucred`** 中的[**此处**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86)使用，即 **`cr_label`** 部分。该标签包含标志和若干个**槽位**，可供**MACF 策略分配指针**使用。例如，Sandbox 会指向容器配置文件。

## <span class="translation-source-anchor" id="macf-policies"></span>MACF 策略

MACF 策略定义了在特定内核操作中应用的**规则和条件**。

内核扩展可以配置一个 `mac_policy_conf` 结构体，然后调用 `mac_policy_register` 来注册它。[此处](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html)：<sup>[[1]](#references)</sup>

```c
 #define mpc_t	struct mac_policy_conf *

/**
  @brief Mac policy configuration

  This structure specifies the configuration information for a
  MAC policy module.  A policy module developer must supply
  a short unique policy name, a more descriptive full name, a list of label
  namespaces and count, a pointer to the registered entry-point operations,
  any load time flags, and optionally, a pointer to a label slot identifier.

  The Framework will update the runtime flags (mpc_runtime_flags) to
  indicate that the module has been registered.

  If the label slot identifier (mpc_field_off) is NULL, the Framework
  will not provide label storage for the policy.  Otherwise, the
  Framework will store the label location (slot) in this field.

  The mpc_list field is used by the Framework and should not be
  modified by policies.
*/
/* XXX - reorder these for better alignment on 64bit platforms */
struct mac_policy_conf {
	const char		*mpc_name;		/** policy name */
	const char		*mpc_fullname;		/** full name */
	const char		**mpc_labelnames;	/** managed label namespaces */
	unsigned int		 mpc_labelname_count;	/** number of managed label namespaces */
	struct mac_policy_ops	*mpc_ops;		/** operation vector */
	int			 mpc_loadtime_flags;	/** load time flags */
	int			*mpc_field_off;		/** label slot */
	int			 mpc_runtime_flags;	/** run time flags */
	mpc_t			 mpc_list;		/** List reference */
	void			*mpc_data;		/** module data */
};
```

通过检查对 `mac_policy_register` 的调用，可以轻松识别配置这些策略的内核扩展。此外，反汇编扩展也能找到所使用的 `mac_policy_conf` 结构体。

请注意，MACF 策略也可以**动态地**注册和注销。

`mac_policy_conf` 的主要字段之一是 **`mpc_ops`**。该字段指定策略关注哪些操作。这类操作有数百种，因此可以将所有条目清零，然后仅选取策略需要的操作。从[这里](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html)：<sup>[[1]](#references)</sup>

```c
struct mac_policy_ops {
	mpo_audit_check_postselect_t		*mpo_audit_check_postselect;
	mpo_audit_check_preselect_t		*mpo_audit_check_preselect;
	mpo_bpfdesc_label_associate_t		*mpo_bpfdesc_label_associate;
	mpo_bpfdesc_label_destroy_t		*mpo_bpfdesc_label_destroy;
	mpo_bpfdesc_label_init_t		*mpo_bpfdesc_label_init;
	mpo_bpfdesc_check_receive_t		*mpo_bpfdesc_check_receive;
	mpo_cred_check_label_update_execve_t	*mpo_cred_check_label_update_execve;
	mpo_cred_check_label_update_t		*mpo_cred_check_label_update;
[...]
```

当其中某项操作被拦截时，MACF 几乎会回调所有钩子。不过，**`mpo_policy_*`** 钩子是个例外，因为 `mpo_hook_policy_init()` 是在注册时调用的回调（即在 `mac_policy_register()` 之后调用），而 `mpo_hook_policy_initbsd()` 则会在 BSD 子系统正确初始化后、注册后期调用。

此外，任何内核扩展都可以注册 **`mpo_policy_syscall`** 钩子，以提供私有的、类似 **ioctl** 的调用**接口**。随后，用户客户端便可调用 `mac_syscall` (#381)，并将**策略名称**、整数**代码**以及可选的**参数**指定为参数。\
例如，**`Sandbox.kext`** 就经常这样做。

检查内核扩展的 **`__DATA.__const*`**，可以识别注册策略时使用的 `mac_policy_ops` 结构体。之所以能找到它，是因为它的指针位于 `mpo_policy_conf` 内的某个偏移处，而且该区域会有大量 NULL 指针。

此外，还可以从内存中转储结构体 **`_mac_policy_list`**，以获取配置了策略的内核扩展列表；每注册一个策略，该结构体都会更新。

你也可以使用 `xnoop` 工具转储系统中注册的所有策略：

```bash
xnoop offline .

Xn👀p> macp
mac_policy_list(@0xfffffff0447159b8): 3 Mac Policies@0xfffffff0447153f0
	0: 0xfffffff044886f18:
		mpc_name: AppleImage4
		mpc_fullName: AppleImage4 hooks
		mpc_ops: mac_policy_ops@0xfffffff044886f68
	1: 0xfffffff0448d7d40:
		mpc_name: AMFI
		mpc_fullName: Apple Mobile File Integrity
		mpc_ops: mac_policy_ops@0xfffffff0448d72c8
	2: 0xfffffff044b0b950:
		mpc_name: Sandbox
		mpc_fullName: Seatbelt sandbox policy
		mpc_ops: mac_policy_ops@0xfffffff044b0b9b0
Xn👀p> dump mac_policy_opns@0xfffffff0448d72c8
Type 'struct mac_policy_opns' is unrecognized - dumping as raw 64 bytes
Dumping 64 bytes from 0xfffffff0448d72c8 
```

然后使用以下命令转储所有策略检查项：

```bash
Xn👀p> dump mac_policy_ops@0xfffffff044b0b9b0
Dumping 2696 bytes from 0xfffffff044b0b9b0 (as struct mac_policy_ops)

mpo_cred_check_label_update_execve(@0x30): 0xfffffff046d7fb54(PACed)
mpo_cred_check_label_update(@0x38): 0xfffffff046d7348c(PACed)
mpo_cred_label_associate(@0x58): 0xfffffff046d733f0(PACed)
mpo_cred_label_destroy(@0x68): 0xfffffff046d733e4(PACed)
mpo_cred_label_update_execve(@0x90): 0xfffffff046d7fb60(PACed)
mpo_cred_label_update(@0x98): 0xfffffff046d73370(PACed)
mpo_file_check_fcntl(@0xe8): 0xfffffff046d73164(PACed)
mpo_file_check_lock(@0x110): 0xfffffff046d7309c(PACed)
mpo_file_check_mmap(@0x120): 0xfffffff046d72fc4(PACed)
mpo_file_check_set(@0x130): 0xfffffff046d72f2c(PACed)
mpo_reserved08(@0x168): 0xfffffff046d72e3c(PACed)
mpo_reserved09(@0x170): 0xfffffff046d72e34(PACed)
mpo_necp_check_open(@0x1f0): 0xfffffff046d72d9c(PACed)
mpo_necp_check_client_action(@0x1f8): 0xfffffff046d72cf8(PACed)
mpo_vnode_notify_setextattr(@0x218): 0xfffffff046d72ca4(PACed)
mpo_vnode_notify_setflags(@0x220): 0xfffffff046d72c84(PACed)
mpo_proc_check_get_task_special_port(@0x250): 0xfffffff046d72b98(PACed)
mpo_proc_check_set_task_special_port(@0x258): 0xfffffff046d72ab4(PACed)
mpo_vnode_notify_unlink(@0x268): 0xfffffff046d72958(PACed)
mpo_vnode_check_copyfile(@0x290): 0xfffffff046d726c0(PACed)
mpo_mount_check_quotactl(@0x298): 0xfffffff046d725c4(PACed)
...
```

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>XNU 中的 MACF 初始化

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>早期引导与 mac_policy_init()

- MACF 很早就会初始化。在 `bootstrap_thread`（位于 XNU 启动代码中）中，XNU 在调用 `ipc_bootstrap` 后，会调用 `mac_policy_init()`（位于 `mac_base.c` 中）。  
- `mac_policy_init()` 会初始化全局 `mac_policy_list`（策略槽位的数组或列表），并在 XNU 中为 MAC（强制访问控制）建立基础设施。  
- 之后会调用 `mac_policy_initmach()`，负责处理内置或捆绑策略的内核端注册。

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` 与“安全扩展”的加载

- `mac_policy_initmach()` 会检查预加载的内核扩展（kext）（或“策略注入”列表中的扩展），并检查其 Info.plist 中是否含有键 `AppleSecurityExtension`。  
- 在其 Info.plist 中声明 `<key>AppleSecurityExtension</key>`（或 `true`）的 kext 会被视为“安全扩展”——也就是说，它们实现了 MAC 策略，或接入了 MACF 基础设施。  
- 包含该键的 Apple kext 示例有 **ALF.kext**、**AppleMobileFileIntegrity.kext (AMFI)**、**Sandbox.kext**、**Quarantine.kext**、**TMSafetyNet.kext**、**CoreTrust.kext**、**AppleSystemPolicy.kext** 等（正如你之前列出的那样）。  
- 内核会确保这些 kext 尽早加载，然后在启动期间调用它们的注册例程（通过 `mac_policy_register`），将其加入 `mac_policy_list`。

  - 每个策略模块（kext）都会提供一个 `mac_policy_conf` 结构，其中包含用于各种 MAC 操作（vnode 检查、exec 检查、标签更新等）的钩子（`mpc_ops`）。  
  - 加载时标志可能包括 `MPC_LOADTIME_FLAG_NOTLATE`，表示“必须尽早加载”（因此会拒绝延迟注册的尝试）。  
  - 注册后，每个模块都会获得一个句柄，并占据 `mac_policy_list` 中的一个槽位。  
  - 之后调用 MAC 钩子时（例如 vnode 访问、exec 等），MACF 会遍历所有已注册的策略，综合作出决策。

- 具体来说，**AMFI**（Apple Mobile File Integrity）就是这样的安全扩展。它的 Info.plist 中包含 `AppleSecurityExtension`，用于将其标记为安全策略。 
- 作为内核启动过程的一部分，内核加载逻辑会确保“安全策略”（AMFI 等）在许多子系统依赖它之前就已处于活动状态。例如，内核会“为后续任务做好准备，加载……安全策略，包括 AppleMobileFileIntegrity (AMFI)、Sandbox、Quarantine policy。” 

```bash
cd /System/Library/Extensions
find . -name Info.plist | xargs grep AppleSecurityExtension 2>/dev/null

./AppleImage4.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./ALF.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./CoreTrust.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleMobileFileIntegrity.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Quarantine.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Sandbox.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleSystemPolicy.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
```

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>MAC 策略 kext 中的 KPI 依赖与 com.apple.kpi.dsep

编写使用 MAC 框架的 kext（即调用 `mac_policy_register()` 等）的代码时，必须声明对 KPI（内核编程接口）的依赖，以便 kext 链接器（kxld）解析这些符号。因此，要声明 `kext` 依赖 MACF，必须在 `Info.plist` 中通过 `com.apple.kpi.dsep` 指明（`find . Info.plist | grep AppleSecurityExtension`），然后 kext 会引用诸如 `mac_policy_register` 这样的符号， `mac_policy_unregister` 以及 MAC 钩子函数指针。要解析这些符号，必须将 `com.apple.kpi.dsep` 列为依赖项。

Info.plist 片段示例（位于你的 .kext 中）：

```xml
<key>OSBundleLibraries</key>
<dict>
  <key>com.apple.kpi.dsep</key>
  <string>18.0</string>
  <key>com.apple.kpi.libkern</key>
  <string>18.0</string>
  <key>com.apple.kpi.bsd</key>
  <string>18.0</string>
  <key>com.apple.kpi.mach</key>
  <string>18.0</string>
  … (other kpi dependencies as needed)
</dict>
```



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>现代 macOS 版本中的 MACF

在现代 macOS 上，Apple 安全策略通常不适合按松散、独立的 `.kext` 软件包来理解。从 **macOS 11** 起，内核扩展会链接到**内核集合**中；在 **Apple Silicon** 上，没有单独的 **SystemKC**，第三方 kext 只有在构建到 **辅助内核集合 (AuxKC)** 中并重启后才能加载。对于 MACF 研究，这意味着，内置策略如 **Sandbox**、**AMFI**、**AppleSystemPolicy**、**CoreTrust** 或 **Quarantine** 等内置策略。使用 `kmutil` 通常比使用 `kextstat` 等已弃用工具更容易枚举这些策略。

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> 在 Apple Silicon 上，如果某个安全 kext 不在 BootKC 中，接下来应检查 AuxKC。这通常比在 `/System/Library/Extensions` 下寻找独立软件包更有用。

## <span class="translation-source-anchor" id="macf-callouts"></span>MACF 调用点

通常可以在如下代码中找到对 MACF 的调用点：**`#if CONFIG_MAC`** 条件代码块。此外，在这些代码块中还可以找到对 `mac_proc_check*` 的调用；它会调用 MACF 来**检查权限**，以确定是否可以执行特定操作。此外，MACF 调用点的格式为：**`mac_<object>_<opType>_opName`**。

对象包括以下类型之一：`bpfdesc`、`cred`、`file`、`proc`、`vnode`、`mount`、`devfs`、`ifnet`、`inpcb`、`mbuf`、`ipq`、`pipe`、 `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` 通常是 check，用于允许或拒绝该操作。不过，也可能会遇到 `notify`，它会允许 kext 对给定操作作出响应。

你可以在[https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621)中找到一个示例：

<pre class="language-c"><code class="lang-c">int
mmap(proc_t p, struct mmap_args *uap, user_addr_t *retval)
{
[...]
#if CONFIG_MACF
<strong>			error = mac_file_check_mmap(vfs_context_ucred(ctx),
</strong>			    fp->fp_glob, prot, flags, file_pos + pageoff,
			    &maxprot);
			if (error) {
				(void)vnode_put(vp);
				goto bad;
			}
#endif /* MAC */
[...]
</code></pre>

接下来，可以在[https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)中找到 `mac_file_check_mmap` 的代码。

```c
mac_file_check_mmap(struct ucred *cred, struct fileglob *fg, int prot,
    int flags, uint64_t offset, int *maxprot)
{
	int error;
	int maxp;

	maxp = *maxprot;
	MAC_CHECK(file_check_mmap, cred, fg, NULL, prot, flags, offset, &maxp);
	if ((maxp | *maxprot) != *maxprot) {
		panic("file_check_mmap increased max protections");
	}
	*maxprot = maxp;
	return error;
}
```

它会调用 `MAC_CHECK` 宏，其代码可在以下位置找到： [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

```c
/*
 * MAC_CHECK performs the designated check by walking the policy
 * module list and checking with each as to how it feels about the
 * request.  Note that it returns its value via 'error' in the scope
 * of the caller.
 */
#define MAC_CHECK(check, args...) do {                              \
    error = 0;                                                      \
    MAC_POLICY_ITERATE({                                            \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {              \
	            DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_CHECK); \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_err); \
	            error = mac_error_select(__step_err, error);         \
	    }                                                           \
    });                                                             \
} while (0)
```

此宏会遍历已注册的策略，并使用 `mac_error_select()` 汇总各策略的结果。后续检查返回 0 不能覆盖先前的拒绝；如果多个策略拒绝操作，该函数会按优先级选择错误码（例如，`EACCES` 优先于 `EPERM`）。<sup>[[2]](#references)</sup>

> [!TIP]
> 不过请记住，并非所有 MACF 调用点都只用于拒绝操作。例如，`mac_priv_grant` 会调用 [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274) 宏；只要有任一策略返回 0，该宏就会授予所请求的权限：
>
> ```c
> /*
> * MAC_GRANT performs the designated check by walking the policy
> * module list and checking with each as to how it feels about the
> * request.  Unlike MAC_CHECK, it grants if any policies return '0',
> * and otherwise returns EPERM.  Note that it returns its value via
> * 'error' in the scope of the caller.
> */
> #define MAC_GRANT(check, args...) do {                              \
>    error = EPERM;                                                  \
>    MAC_POLICY_ITERATE({                                            \
> 	if (mpc->mpc_ops->mpo_ ## check != NULL) {                  \
> 	        DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_GRANT); \
> 	        int __step_res = mpc->mpc_ops->mpo_ ## check (args); \
> 	        if (__step_res == 0) {                              \
> 	                error = 0;                                  \
> 	        }                                                   \
> 	        DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_res); \
> 	    }                                                           \
>    });                                                             \
> } while (0)
> ```

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check 与 priv_grant

这些调用用于检查并授予在 [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h) 中定义的（数十种）**特权**。\
某些内核代码会使用进程的 KAuth 凭据调用 [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) 中的 `priv_check_cred()`，以及一个特权代码；该代码会调用 `mac_priv_check`，检查是否有策略**拒绝**授予该特权，然后调用 `mac_priv_grant`，检查是否有策略授予该`privilege`。<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

此钩子允许拦截所有系统调用。在 `bsd/dev/[i386|arm]/systemcalls.c` 中，可以看到声明的函数 [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25)，其中包含以下代码：

```c
#if CONFIG_MACF
	if (__improbable(proc_syscall_filter_mask(proc) != NULL && !bitstr_test(proc_syscall_filter_mask(proc), syscode))) {
		error = mac_proc_check_syscall_unix(proc, syscode);
		if (error) {
			goto skip_syscall;
		}
	}
#endif /* CONFIG_MACF */
```

这段代码会检查调用进程的**位掩码**，以确定当前系统调用是否应调用 `mac_proc_check_syscall_unix`。这是因为系统调用非常频繁，因而最好避免每次都调用 `mac_proc_check_syscall_unix`。

请注意，函数 `proc_set_syscall_filter_mask()` 会设置进程中的系统调用位掩码，它由 Sandbox 调用，以便为沙盒进程设置掩码。

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>公开的 MACF 系统调用

可以通过 [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151) 中定义的一些系统调用与 MACF 交互：

```c
/*
 * Extended non-POSIX.1e interfaces that offer additional services
 * available from the userland and kernel MAC frameworks.
 */
#ifdef __APPLE_API_PRIVATE
__BEGIN_DECLS
int      __mac_execve(char *fname, char **argv, char **envv, mac_t _label);
int      __mac_get_fd(int _fd, mac_t _label);
int      __mac_get_file(const char *_path, mac_t _label);
int      __mac_get_link(const char *_path, mac_t _label);
int      __mac_get_pid(pid_t _pid, mac_t _label);
int      __mac_get_proc(mac_t _label);
int      __mac_set_fd(int _fildes, const mac_t _label);
int      __mac_set_file(const char *_path, mac_t _label);
int      __mac_set_link(const char *_path, mac_t _label);
int      __mac_mount(const char *type, const char *path, int flags, void *data,
    struct mac *label);
int      __mac_get_mount(const char *path, struct mac *label);
int      __mac_set_proc(const mac_t _label);
int      __mac_syscall(const char *_policyname, int _call, void *_arg);
__END_DECLS
#endif /*__APPLE_API_PRIVATE*/
```

对于攻击性逆向分析，**`__mac_syscall`** 仍是用户空间最有效的切入点之一。它接收一个**策略名称**（例如 `"Sandbox"` 或 `"AMFI"`）、一个**特定于策略的选择器/代码**，以及一个指向**不透明参数数据块**的指针，该数据块将由 `mpo_policy_syscall` 处理。在用户空间先逆向分析未公开的操作，之后再转向内核实现时，这一点非常有用。Sandbox 通常通过 `__sandbox_ms` 调用它，而 AMFI 则使用相同机制来做出 dyld 策略决策。<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>实用的攻击性研究笔记

近期 macOS 漏洞很少会直接“破坏 MACF”。相反，它们通常会利用 **MACF / Sandbox / TCC 的决策与随后发生的特权操作之间的不同步**。

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>特定策略的生成属性作为 MACF 输入

`posix_spawnattr_setmacpolicyinfo_np()` 会将策略名称和不透明字节附加到 `posix_spawn()` 请求中。XNU 会根据每个已注册策略的 `mpc_name` 查找这些字节，并将其传递给该策略的 exec 标签钩子；启动约束钩子也会读取相应的字节。这是一个独立于 `__mac_syscall`、由攻击者控制的 MACF 输入路径。审查策略是将这些字节视为*额外限制*，还是允许它们替代父进程或可执行文件现有的策略。<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

进行可控测试时，先从受限父进程开始，分别在**不带**和**带有**特定策略属性的情况下生成同一个子进程。比较子进程对父进程无法使用的资源的有效访问权限；仅仅成功生成进程并不能证明越过了边界。<sup>[[12]](#references)[[13]](#references)</sup>

逆向分析策略时，跟踪 `mpo_cred_label_update_execve` 和 `mpo_proc_check_launch_constraints`， 然后检查调用方是否可以提供该属性。<sup>[[10]](#references)[[11]](#references)</sup> AMFI 过去曾接受提供的启动约束，而不是使用内置约束；Sandbox 过去可能会将指定的内置配置文件应用于子进程，而不是保留父进程的限制。<sup>[[13]](#references)[[12]](#references)</sup>这两种行为均已修复，因此不要假定它们在当前系统上仍然存在。<sup>[[13]](#references)[[12]](#references)</sup>

参见 AMFI 相关的[启动约束分析](macos-launch-environment-constraints.md)，以及用于测试子进程有效策略的 [Sandbox 调试](macos-sandbox/macos-sandbox-debug-and-bypass/)。

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>代理路径检查与实际特权操作

一种反复出现的模式是：特权守护进程先对某个路径版本执行**用户空间预检查**（例如 `sandbox_check_by_audit_token()`），随后却使用**不同的或非规范化的、由攻击者控制的路径**执行真正的特权操作。近期对 `diskarbitrationd` / `storagekitd` 的研究就是一个很好的例子：**目录遍历**加上**符号链接替换**，使攻击者得以通过守护进程的沙盒验证，随后将文件系统挂载到 `~/Library/Application Support/com.apple.TCC` 等敏感位置， 使该漏洞演变为**沙盒逃逸**、**本地权限提升**或 **TCC 绕过**，具体取决于所选的挂载点。<sup>[[6]](#references)</sup>

审计可从沙盒访问的 root 代理时，先搜索：

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`、`CFURL*`、路径规范化辅助函数
- 特权操作目标，例如 `mount`、`rename`、`copyfile`、辅助工具的 XPC 方法，或任何之后会以 root 身份处理攻击者可控路径的操作

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>拥有私有 entitlement 的可信代理

另一种实用做法是不直接攻击 MACF 钩子，而是滥用已经具备跨越边界所需权限的**可信进程**。近期有关 Safari/TCC 的研究就是一个很好的例子：有意思的原语并非“在内核中禁用 TCC”， 而是修改本地策略/配置，让带有 **`com.apple.private.tcc.allow`** 的 Apple 签名进程代你执行敏感操作。<sup>[[8]](#references)</sup>在实践中，高价值的审计目标是同时具备以下条件的 Apple 守护进程/应用：

- 拥有**私有 entitlement**或类似 FDA 的访问能力
- 可写的配置文件 / 数据库 / 挂载点 / 策略文件
- 之后由 **Sandbox**、**AMFI**、**TCC** 或其他 MACF 策略中介的敏感操作

如需进行更深入的产品专项逆向分析，请查看关于 [macOS Sandbox](macos-sandbox/README.md) 和 [macOS TCC](macos-tcc/README.md) 的专门页面。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [XNU — `security/mac_policy.h`（完整的 MACF 策略操作向量）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c`（`mac_policy_register`、`__mac_syscall`）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h`（`MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE` 宏）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h`（`priv_check`/`priv_grant` 使用的特权代码）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [AMFI 系统调用（Offensive Security）](https://www.offsec.com/blog/amfi-syscall/)
- [6] [揭示 Apple 漏洞：diskarbitrationd 和 storagekitd 审计（第 2 部分）](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — XNU 交叉引用工具](https://newosxbook.com/xxr/index.php)
- [8] [新的 macOS 漏洞“HM Surf”可能导致未经授权的数据访问（Microsoft 安全博客）](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — posix_spawn 策略属性设置器](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — 特定策略的 exec 标签属性分派](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — 启动约束策略分派](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [通过启动可执行文件逃逸 Apple 沙盒](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [绕过 macOS 启动约束](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
