# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS 库注入

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld 的代码是开源的**，可以在 [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) 找到，也可以使用类似 **这样的 URL** 下载 tar 文件： [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld 进程**

看看 Dyld 如何在二进制文件中加载库：


{{#ref}}
macos-dyld-process.md
{{#endref}}

另请参阅：[反射式 Mach-O 加载](../reflective-mach-o-loading.md)。

## **DYLD_INSERT_LIBRARIES**

这类似于 Linux 上的 [**LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload)。它允许指定一个进程，使其在运行时从某个路径加载特定的库（如果启用了该环境变量）<sup>[[4]](#references)</sup>

这项技术也可以**用作 ASEP 技术**，因为每个已安装的应用程序都有一个名为“Info.plist”的 plist 文件，它允许通过名为 `LSEnvironmental` 的键来**设置环境变量**。

> [!TIP]
> 自 2012 年以来，**Apple 大幅削弱了** **`DYLD_INSERT_LIBRARIES`** 的能力。在以下任一条件成立时，进程会被视为**受限**，此时 `dyld` 会从其环境中删除所有 `DYLD_*` 变量：
>
> - 二进制文件设置了 `setuid/setgid`
> - Mach-O 包含 **`__RESTRICT/__restrict`** 段
> - 二进制文件使用强化运行时签名，但 AMFI 未授予其“path/print variables”权限，也就是说， 缺少 [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - 使用以下命令检查二进制文件的**权利**：`codesign -dv --entitlements :- </path/to/bin>`
>
> 在当前的 `dyld` 中，这不再由 `dyld` 单独决定：`ProcessConfig::Security::Security()` 会通过 `amfi_check_dyld_policy_self()` 向 **AMFI** 发起查询，然后调用 `pruneEnvVars()`。下文的[修剪 `DYLD_*` 环境变量](#prune-dyld_-env-variables)一节将逐步讲解具体代码。

### <span class="translation-source-anchor" id="library-validation"></span>库验证

即使二进制文件允许使用 **`DYLD_INSERT_LIBRARIES`** 环境变量，如果它会验证库的签名，也不会加载自定义库。

要加载自定义库，二进制文件需要具有**以下某项权利**：

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

或者，二进制文件**不应**启用**强化运行时标志**或**库验证标志**。

你可以通过 `codesign --display --verbose <bin>` 检查 **`CodeDirectory`** 中的运行时标志，以确认二进制文件是否启用了**强化运行时**：**`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

如果库**使用与二进制文件相同的证书签名**，也可以加载该库。

在以下内容中查看如何（滥用）此方法以及相关限制的示例：


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>动态库劫持

> [!CAUTION]
> 请记住，**之前的库验证限制同样适用**于动态库劫持攻击。

与 Windows 一样，在 macOS 上，你可以**劫持动态库**，使**应用程序执行任意代码**。使用普通用户账户可能无法做到这一点，因为要在 `.app` 捆绑包内写入文件以劫持库，可能需要 TCC 权限。\
不过，**macOS** 应用程序**加载**库的方式比 Windows **限制更多**。恶意软件开发者仍可利用这种技术实现**隐蔽性**，但利用它来提升权限的可能性要小得多。

首先，**更常见**的情况是，**MacOS 二进制文件会指明要加载库的完整路径**。其次，**MacOS 从不在** **$PATH** 中的文件夹内搜索库。

与此功能相关的**代码**的**主要**部分位于 **`ImageLoader::recursiveLoadLibraries`**（`ImageLoader.cpp`）中。

macho 二进制文件可以使用 **4 种不同的头部命令**来加载库：

- **`LC_LOAD_DYLIB`** 命令是加载动态库的常用命令。
- **`LC_LOAD_WEAK_DYLIB`** 命令的作用与上一个命令相同，但如果找不到动态库，程序会继续执行而不会报错。
- **`LC_REEXPORT_DYLIB`** 命令会代理（或重新导出）另一个库中的符号。
- 当两个库相互依赖时，会使用 **`LC_LOAD_UPWARD_DYLIB`** 命令（这称为 _向上依赖_）。

不过，**动态库劫持有 2 种类型**：

- **缺失弱链接库**：这意味着应用程序会尝试加载一个不存在的库，该库通过 **LC_LOAD_WEAK_DYLIB** 配置。然后，**如果攻击者将动态库放到预期位置，该库就会被加载**。
  - 链接是“弱”链接，意味着即使找不到该库，应用程序也会继续运行。
  - 与此**相关的代码**位于 `ImageLoaderMachO.cpp` 中的 `ImageLoaderMachO::doGetDependentLibraries` 函数里；只有当 `LC_LOAD_WEAK_DYLIB` 为真时，`lib->required`才会是 `false`。
  - 在二进制文件中**查找弱链接库**（后面会举例说明如何创建劫持库）：
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **使用 @rpath 配置**：Mach-O 二进制文件可以包含 **`LC_RPATH`** 和 **`LC_LOAD_DYLIB`** 命令。根据这些命令的**值**，**库**将从**不同目录** **加载**。
  - **`LC_RPATH`** 包含二进制文件用于加载库的若干文件夹路径。
  - **`LC_LOAD_DYLIB`** 包含要加载的特定库的路径。这些路径可以包含 **`@rpath`**，它会被 **`LC_RPATH`** 中的值**替换**。如果 **`LC_RPATH`** 中有多个路径，搜索要加载的库时会逐一使用这些路径。例如：
    - 如果 **`LC_LOAD_DYLIB`** 包含 `@rpath/library.dylib`，且 **`LC_RPATH`** 包含 `/application/app.app/Contents/Framework/v1/` 和 `/application/app.app/Contents/Framework/v2/`。这两个文件夹都会用于加载 `library.dylib`。如果该库在 `[...]/v1/` 中不存在，而攻击者可以将其放在那里，就能劫持对 `[...]/v2/` 中库的加载，因为路径顺序遵循 **`LC_LOAD_DYLIB`** 中的顺序。
  - **在二进制文件中查找 rpath 路径和库**，使用：`otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**：指包含**主可执行文件**的目录**路径**。
>
> **`@loader_path`**：指包含带有该加载命令的 **Mach-O 二进制文件**的**目录** **路径**。
>
> - 在可执行文件中使用时，**`@loader_path`** 实际上与 **`@executable_path`** **相同**。
> - 在 **动态库**中使用时，**`@loader_path`** 给出该**动态库**的**路径**。

滥用此功能来**提升权限**，只会发生在一种罕见情况下：由 **root** **用户**执行的**应用程序**正在**查找**某个 **位于攻击者拥有写入权限的某个文件夹中的库。**

> [!TIP]
> 用于查找应用程序中**缺失库** )的优秀**扫描器**是 [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html)，或者使用 [**命令行版本**](https://github.com/pandazheng/DylibHijack)。\
> 关于此技术的**技术细节报告**可在[**此处**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x)找到。

**示例**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>符号链接的可执行文件与 App Translocation

首次从下载的磁盘映像或 ZIP 文件启动时，[App Translocation](../../macos-security-protections/macos-gatekeeper.md) 通常会从随机生成的只读位置运行应用。因此，无法访问相对于原始应用程序包指定的外部文件。<sup>[[6]](#references)</sup>在 macOS 26 的演示中，打开指向应用可执行文件的**符号链接**（而不是 `.app`）后，应用从磁盘映像的原始路径启动。这使得外部相对 dylib 路径仍可访问，从而为原本有效的劫持提供条件。<sup>[[5]](#references)</sup>

要测试此变体，请先找到一个会相对路径查找外部 dylib 的可信应用，并检查[库验证](#library-validation)条件。保持已签名的应用不变。将候选 dylib 放在加载器先前会搜索的路径，然后在打包测试容器之前，创建指向应用 `Contents/MacOS` 可执行文件的相对符号链接。下载并装载容器后，在 Finder 中打开该符号链接，并检查进程路径和已加载的映像；如果路径位于 `AppTranslocation` 下，则表示绕过未成功。如需匹配的库版本和导出项，请参阅[劫持器构造示例](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example)。<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

这只能解决转移问题。Gatekeeper 评估、公证和库验证仍可能拒绝该应用或 dylib；在 `ps` 中看不到 `AppTranslocation`，并不能证明劫持器已加载。<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen 劫持

> [!CAUTION]
> 请记住，进行 Dlopen 劫持攻击时，**此前的库验证限制同样适用**。

摘自 **`man dlopen`**：

- 当路径**不包含斜杠字符**（即只有叶名称）时，**dlopen() 将进行搜索**。如果启动时设置了 **`$DYLD_LIBRARY_PATH`**，dyld 将首先**在该目录**中查找。接下来，如果调用方的 mach-o 文件或主可执行文件指定了 **`LC_RPATH`**，那么 dyld 将**在这些目录**中查找。接下来，如果进程**不受限制**，dyld 将在**当前工作目录**中搜索。最后，对于旧版二进制文件，dyld 会尝试一些回退路径。如果启动时设置了 **`$DYLD_FALLBACK_LIBRARY_PATH`**，dyld 将在**这些目录**中搜索；否则，dyld 将在 **`/usr/local/lib/`** 中查找（如果进程不受限制）， 然后在 **`/usr/lib/`** 中查找（此信息摘自 **`man dlopen`**）。
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`（不受限制时）
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/`（不受限制时）
  6. `/usr/lib/`

> [!CAUTION]
> 如果名称中没有斜杠，就有两种劫持方式：
>
> - 如果任何 **`LC_RPATH`** 都是**可写的**（但会检查签名，因此还需要二进制文件不受限制）
> - 如果二进制文件**不受限制**，就可以从当前工作目录（CWD）加载内容（或滥用前面提到的某个环境变量）

- 当路径**看起来像框架**路径时（例如 `/stuff/foo.framework/foo`），如果启动时设置了 **`$DYLD_FRAMEWORK_PATH`**，dyld 会首先在该目录中查找**框架部分路径**（例如 `foo.framework/foo`）。接下来，dyld 会尝试**原样使用提供的路径**（相对路径将以当前工作目录为起点）。最后，对于旧版二进制文件，dyld 会尝试一些回退路径。如果启动时设置了 **`$DYLD_FALLBACK_FRAMEWORK_PATH`**，dyld 会搜索这些目录。否则，它会搜索 **`/Library/Frameworks`**（在 macOS 上，进程不受限制时），然后搜索 **`/System/Library/Frameworks`**。
  1. `$DYLD_FRAMEWORK_PATH`
  2. 提供的路径（不受限制时，相对路径以当前工作目录为起点）
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks`（不受限制时）
  5. `/System/Library/Frameworks`

> [!CAUTION]
> 如果是框架路径，劫持方式如下：
>
> - 如果进程**不受限制**，则可利用**相对于当前工作目录的路径**以及前面提到的环境变量（文档没有说明受限进程是否适用，但 DYLD\_\* 环境变量会被移除）

- 当路径**包含斜杠但不是框架路径**时（即 dylib 的完整路径或部分路径），dlopen() 会首先在（如果已设置）**`$DYLD_LIBRARY_PATH`** 中查找（使用路径中的末尾部分）。接下来，dyld 会**尝试使用提供的路径**（相对路径以当前工作目录为起点，但仅适用于不受限制的进程）。最后，对于旧版二进制文件，dyld 会尝试回退路径。如果启动时设置了 **`$DYLD_FALLBACK_LIBRARY_PATH`**，dyld 会在这些目录中搜索；否则，dyld 会查找 **`/usr/local/lib/`**（进程不受限制时），然后查找 **`/usr/lib/`**。
  1. `$DYLD_LIBRARY_PATH`
  2. 提供的路径（不受限制时，相对路径以当前工作目录为起点）
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/`（不受限制时）
  5. `/usr/lib/`

> [!CAUTION]
> 如果名称中有斜杠且不是框架路径，劫持方式如下：
>
> - 如果二进制文件**不受限制**，就可以从当前工作目录或 `/usr/local/lib` 加载内容（或滥用前面提到的某个环境变量）

> [!TIP]
> 注意：**没有**配置文件用于**控制 dlopen 搜索**。
>
> 注意：setuid/setgid 可执行文件或 AMFI 视为受限的其他进程，其 **`DYLD_*` 变量会被清除**，而非所有环境变量。仅凭权利声明并不意味着存在此限制；请分别检查 [AMFI 清除机制](#prune-dyld_-env-variables)和[库验证](#library-validation)。<sup>[[1]](#references)</sup>
>
> 注意：Apple 平台使用“通用”文件来合并 32 位和 64 位库。这意味着**不存在单独的 32 位和 64 位搜索路径**。
>
> 注意：在 Apple 平台上，大多数操作系统 dylib 都**合并到了 dyld 缓存中**，并不实际存在于磁盘上。因此，调用 **`stat()`** 来预先检查操作系统 dylib 是否存在**行不通**。不过，**`dlopen_preflight()`** 使用与 **`dlopen()`** 相同的步骤来查找兼容的 mach-o 文件。

**检查路径**

让我们用以下代码检查所有选项：

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

如果编译并执行它，就能看到**每个库尝试加载失败时搜索过的位置**。此外，你还可以**筛选文件系统日志**：

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>相对路径劫持

如果某个**特权二进制文件/应用**（例如 SUID 程序，或具有强大权限的二进制文件）正在**加载相对路径**的库（例如使用 `@executable_path` 或 `@loader_path`），并且**已禁用库验证**， 就可能将该二进制文件移到攻击者可以**修改通过相对路径加载的库**的位置，并利用它向进程注入代码。

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>清除 `DYLD_*` 环境变量

旧版 `dyld`（`dyld2.cpp`）会在进程内部通过 `issetugid()`、`hasRestrictedSegment()` 和 `csops(CS_OPS_STATUS)` 作出判断。在**当前版本的 `dyld` 中，此判断交由 AMFI 处理**，相关代码位于 `dyld/DyldProcessConfig.cpp` 中的 `ProcessConfig::Security::Security()`：<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

有两点值得注意：

- 仅在 **macOS / Mac Catalyst / DriverKit** 上清除变量；并且只有在 AMFI 未授予 `allowEnvVarsPrint`、`allowEnvVarsPath`、`allowEnvVarsSharedCache` 中**任何一项**权限时才会清除。
- AMFI 查询所使用的是可执行文件自身的属性：

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

其中 `isRestricted()` 实际上就是检查 `__RESTRICT` 段（`mach_o/UnsafeHeader.cpp`）：<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

随后，`pruneEnvVars()` 会移除**所有**名称以 `DYLD_` 开头的变量，并将 `apple[]` 参数向前移动，因此受限进程的子进程也不会继承这些变量：

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> 实际影响：进程受限时，**`DYLD_*` 会被清除**——例如 setuid/setgid、包含 `__RESTRICT/__restrict` 节的进程，或 AMFI 拒绝授予路径/打印标志的强化运行时/带权限二进制文件。如果进程仅启用了**库验证**（`CS_REQUIRE_LV`），这些变量会保留，但注入的 dylib 必须由**相同的 Team ID**（或 Apple）签名；因此，必须具备能够禁用库验证的权限，才能真正注入代码。

由于现在由 AMFI 作出判断，要快速了解特定二进制文件会获得哪些权限，最好的办法是查看 AMFI 所依据的内容——权限和签名标志，而不是直接查看 `dyld`：

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>检查限制

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID 和 SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>段 `__RESTRICT` 与 segment `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>强化运行时

在钥匙串中创建新证书，并用它为二进制文件签名：

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> 请注意，即使某些二进制文件以 **`0x0(none)`** 标志签名，运行时也可能动态获得 **`CS_RESTRICT`** 标志，因此此技术对它们无效。
>
> 你可以使用（[**此处的 csops**](https://github.com/axelexic/CSOps)）检查进程是否具有此标志：
>
> ```bash
> csops -status <pid>
> ```
>
> 然后检查标志 0x800 是否已启用。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [dyld — `dyld/DyldProcessConfig.cpp`（`ProcessConfig::Security`、`getAMFI`、`pruneEnvVars`）](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp`（`isRestricted()` / `__RESTRICT` 检查）](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple 开发者 — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp`（进程启动和库插入）](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — macOS 上的动态库劫持：已死还是仍然有效？](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — 打包 Mac 软件以供分发](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
