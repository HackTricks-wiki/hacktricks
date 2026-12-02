# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS 库注入

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld 的代码是开源的**，可在 [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) 找到，也可以通过 **如下 URL** 下载其 tar 包：[https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld 处理流程**

请查看 Dyld 如何在二进制文件中加载库：


{{#ref}}
macos-dyld-process.md
{{#endref}}

另请参阅：[反射式 Mach-O 加载](../reflective-mach-o-loading.md)。

## **DYLD_INSERT_LIBRARIES**

这类似于 [**Linux 上的 LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload)。它允许指定即将运行的进程从某个路径加载特定的库（如果启用了该环境变量）<sup>[[4]](#references)</sup>

这种技术也可以**用作 ASEP 技术**，因为每个已安装的应用程序都有一个名为 "Info.plist" 的 plist，可通过名为 `LSEnvironmental` 的键**设置环境变量**。

> [!TIP]
> 自 2012 年以来，**Apple 大幅削弱了** **`DYLD_INSERT_LIBRARIES`** 的作用。只要满足以下任一条件，进程就会被视为**受限**，此时 `dyld` 会从其环境中删除所有 `DYLD_*` 变量：
>
> - 二进制文件是 `setuid/setgid`
> - Mach-O 包含 **`__RESTRICT/__restrict`** 节
> - 二进制文件使用 hardened runtime 签名，且 AMFI 未授予其“路径/打印变量”权限，即缺少 [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - 使用以下命令检查二进制文件的 **entitlements**：`codesign -dv --entitlements :- </path/to/bin>`
>
> 在当前的 `dyld` 中，这不再仅由 `dyld` 决定：`ProcessConfig::Security::Security()` 会通过 `amfi_check_dyld_policy_self()` 查询 **AMFI**，然后调用 `pruneEnvVars()`。下文的 [清除 `DYLD_*` 环境变量](#prune-dyld_-env-variables) 详细介绍了相关代码。

### <span class="translation-source-anchor" id="library-validation"></span>库验证

即使二进制文件允许使用 **`DYLD_INSERT_LIBRARIES`** 环境变量，如果它会验证库的签名，也不会加载自定义库。

要加载自定义库，二进制文件需要具有**以下任一 entitlement**：

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

或者该二进制文件 **不应** 具有 **加固运行时标志**或 **库验证标志**。

你可以通过以下方式检查二进制文件是否启用了 **加固运行时** `codesign --display --verbose <bin>` 在以下位置检查 flag runtime：**`CodeDirectory`**例如：**`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

如果某个库**使用与二进制文件相同的证书签名**，你也可以加载它。

请在以下位置查看如何（滥）用这一点的示例及其限制：


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Dylib 劫持

> [!CAUTION]
> 请记住，执行 Dylib 劫持攻击时，**前述 Library Validation 限制同样适用**。

与 Windows 上一样，在 macOS 上，你可以通过**劫持 dylib** 来使**应用程序执行任意代码**。使用普通用户账户时，这可能无法实现，因为要在一个 `.app` 利用 bundle 劫持库可能需要 TCC 权限。\
然而，**macOS** 应用程序**加载**库的方式比 Windows **更加受限**。恶意软件开发者仍可利用这一技术实现**隐蔽性**，但利用它提权的可能性要小得多。

首先，更**常见**的情况是，**MacOS 二进制文件会指明**要加载的库的完整路径。其次，**MacOS 从不在** **$PATH** 中的目录里搜索库。

与此功能相关的**主要**部分**代码**位于 **`ImageLoader::recursiveLoadLibraries`** 中 `ImageLoader.cpp`.

macho 二进制文件可以使用 **4 种不同的头部命令** 来加载库：

- **`LC_LOAD_DYLIB`** 命令是加载 dylib 的常用命令。
- **`LC_LOAD_WEAK_DYLIB`** 命令与前一个命令的作用相同，但如果找不到 dylib，执行仍会继续，且不会报错。
- **`LC_REEXPORT_DYLIB`** 命令，它会代理（或重新导出）来自另一个库的符号。
- **`LC_LOAD_UPWARD_DYLIB`** 命令用于两个库相互依赖的情况（这称为 _向上依赖_）。

不过，**dylib 劫持有两种类型**：

- **缺失的弱链接库**：这意味着应用程序会尝试加载一个不存在的库，该库被配置为通过 **LC_LOAD_WEAK_DYLIB** 加载。此时，**如果攻击者将 dylib 放在预期位置，它就会被加载**。
  - “弱”链接意味着即使找不到该库，应用程序仍会继续运行。
  - 与此**相关的代码**位于函数中 `ImageLoaderMachO::doGetDependentLibraries` 的 `ImageLoaderMachO.cpp` 哪里 `lib->required` 仅限于 `false` 何时 `LC_LOAD_WEAK_DYLIB` 为 true。
  - **查找弱链接库**：在二进制文件中查找（后文会提供如何创建劫持库的示例）：
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **配置了 @rpath**：Mach-O 二进制文件可以包含 **`LC_RPATH`** 和 **`LC_LOAD_DYLIB`** 命令。根据这些命令的 **值**，**库** 会从 **不同目录** **加载**。
  - **`LC_RPATH`** 包含二进制文件用于加载库的一些文件夹的路径。
  - **`LC_LOAD_DYLIB`** 包含要加载的特定库的路径。这些路径可以包含 **`@rpath`**，它会被 **`LC_RPATH`** 中的值 **替换**。如果 **`LC_RPATH`** 中有多个路径，加载库时会搜索其中每一个路径。例如：
    - 如果 **`LC_LOAD_DYLIB`** 包含 `@rpath/library.dylib`，而 **`LC_RPATH`** 包含 `/application/app.app/Contents/Framework/v1/` 和 `/application/app.app/Contents/Framework/v2/`，则会从这两个文件夹尝试加载 `library.dylib`。如果库在 `[...]/v1/` 中不存在，攻击者就可以将其放在那里，从而劫持原本从 `[...]/v2/` 加载库的过程，因为加载时会遵循 **`LC_LOAD_DYLIB`** 中的路径顺序。
  - 使用以下命令在二进制文件中 **查找 rpath 路径和库**：`otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**：包含 **主可执行文件** 的目录的 **路径**。
>
> **`@loader_path`**：包含加载命令的 **Mach-O 二进制文件** 所在 **目录** 的 **路径**。
>
> - 在可执行文件中使用时，**`@loader_path`** 实际上与 **`@executable_path`** **相同**。
> - 在 **dylib** 中使用时，**`@loader_path`** 给出该 **dylib** 的 **路径**。

滥用此功能 **提升权限** 的方式，适用于一种罕见情况：某个 **应用程序** **由** **root** 执行，并且正在某个攻击者拥有写入权限的文件夹中 **查找** **库**。

> [!TIP]
> 一个用于在应用程序中查找 **缺失的库** 的实用 **扫描器** 是 [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html)，另有一个 [**CLI 版本**](https://github.com/pandazheng/DylibHijack)。\
> 关于此技术的 **详细技术报告** 可以在 [**这里**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) 找到。

**示例**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen 劫持

> [!CAUTION]
> 请记住，执行 Dlopen 劫持攻击时，**前述库验证限制同样适用**。

摘自 **`man dlopen`**：

- 当路径 **不包含斜杠字符**（即仅为一个文件名）时，**dlopen() 会执行搜索**。如果在启动时设置了 **`$DYLD_LIBRARY_PATH`**，dyld 会首先 **在该目录中查找**。接下来，如果调用方的 mach-o 文件或主可执行文件指定了 **`LC_RPATH`**，dyld 就会 **在这些目录中查找**。随后，如果进程 **不受限制**，dyld 会在 **当前工作目录** 中搜索。最后，对于旧版二进制文件，dyld 会尝试一些后备路径。如果在启动时设置了 **`$DYLD_FALLBACK_LIBRARY_PATH`**，dyld 会在 **这些目录** 中搜索；否则，dyld 会先在 **`/usr/local/lib/`** 中查找（如果进程不受限制），然后在 **`/usr/lib/`** 中查找（此信息取自 **`man dlopen`**）。
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`（如果不受限制）
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/`（如果不受限制）
  6. `/usr/lib/`

> [!CAUTION]
> 如果名称中没有斜杠，可以通过两种方式进行劫持：
>
> - 如果任一 **`LC_RPATH`** **可写**（但会检查签名，因此要利用这一点，还需要二进制文件不受限制）
> - 如果二进制文件 **不受限制**，就可以从 CWD 加载内容（或滥用前述某个环境变量）

- 当路径 **看起来像 framework 路径** 时（例如 `/stuff/foo.framework/foo`），如果在启动时设置了 **`$DYLD_FRAMEWORK_PATH`**，dyld 会首先在该目录中查找 **framework 部分路径**（例如 `foo.framework/foo`）。接下来，dyld 会尝试 **按原样使用所提供的路径**（对于相对路径，使用当前工作目录）。最后，对于旧版二进制文件，dyld 会尝试一些后备路径。如果在启动时设置了 **`$DYLD_FALLBACK_FRAMEWORK_PATH`**，dyld 会在这些目录中搜索。否则，它会先搜索 **`/Library/Frameworks`**（在 macOS 上，如果进程不受限制），然后搜索 **`/System/Library/Frameworks`**。
  1. `$DYLD_FRAMEWORK_PATH`
  2. 所提供的路径（如果不受限制，对于相对路径使用当前工作目录）
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks`（如果不受限制）
  5. `/System/Library/Frameworks`

> [!CAUTION]
> 如果是 framework 路径，劫持方式如下：
>
> - 如果进程 **不受限制**，可以滥用 **从 CWD 出发的相对路径** 或前述环境变量（虽然文档没有说明，但如果进程受限制，DYLD\_\* 环境变量会被移除）

- 当路径**包含斜杠，但不是 framework 路径**时（即指向 dylib 的完整路径或部分路径），dlopen() 首先会在（如果已设置）**`$DYLD_LIBRARY_PATH`** 中查找（使用路径中的文件名部分）。接下来，dyld 会**尝试给定的路径**（对于相对路径，会使用当前工作目录，但这仅适用于不受限制的进程）。最后，对于较旧的二进制文件，dyld 会尝试回退路径。如果启动时设置了 **`$DYLD_FALLBACK_LIBRARY_PATH`**，dyld 会在这些目录中搜索；否则，dyld 会先在 **`/usr/local/lib/`** 中查找（如果进程不受限制），然后在 **`/usr/lib/`** 中查找。
  1. `$DYLD_LIBRARY_PATH`
  2. 给定的路径（如果进程不受限制，相对路径会使用当前工作目录）
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/`（如果进程不受限制）
  5. `/usr/lib/`

> [!CAUTION]
> 如果名称中包含斜杠且不是 framework，劫持它的方法是：
>
> - 如果二进制文件**不受限制**，就可以从当前工作目录或 `/usr/local/lib` 加载某些内容（也可以利用上述某个环境变量）

> [!TIP]
> 注意：**没有**可用于**控制 dlopen 搜索行为**的配置文件。
>
> 注意：如果主可执行文件是 **set\[ug]id 二进制文件，或经过代码签名且具有 entitlements**，那么**所有环境变量都会被忽略**，并且只能使用完整路径（[查看 DYLD_INSERT_LIBRARIES 的限制](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions)，了解更多详情）
>
> 注意：Apple 平台使用“通用”文件来合并 32 位和 64 位库。这意味着**不存在单独的 32 位和 64 位搜索路径**。
>
> 注意：在 Apple 平台上，大多数操作系统 dylib 都**合并到了 dyld 缓存中**，并不以独立文件的形式存在于磁盘上。因此，调用 **`stat()`** 来预先检查某个操作系统 dylib 是否存在**不会奏效**。不过，**`dlopen_preflight()`** 会使用与 **`dlopen()`** 相同的步骤来查找兼容的 mach-o 文件。

**检查路径**

我们用以下代码检查所有选项：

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

如果你编译并执行它，就可以看到**每个库在哪些位置被查找过但未找到**。此外，你还可以**筛选 FS 日志**：

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>相对路径劫持

如果一个**特权二进制文件/应用程序**（例如 SUID 程序或具有强大 entitlements 的二进制文件）**正在加载相对路径**中的库（例如使用 `@executable_path` 或 `@loader_path`) 且**禁用了 Library Validation**，就可能将该二进制文件移至攻击者能够**修改通过相对路径加载的库**的位置，并借此向该进程注入代码。

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Prune `DYLD_*` 环境变量

较早的 `dyld` 发布版本 (`dyld2.cpp`) 在进程内通过以下方式决定了这一点 `issetugid()`, `hasRestrictedSegment()` 和 `csops(CS_OPS_STATUS)`. 在 **当前 `dyld` 该决定由 AMFI 作出**，代码位于 `ProcessConfig::Security::Security()` 在 `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

从中有两点值得注意：

- 只有在 **macOS / Mac Catalyst / DriverKit** 上，并且 AMFI 没有授予 `allowEnvVarsPrint`、`allowEnvVarsPath`、`allowEnvVarsSharedCache` 中的**任何一项**时，才会进行剔除。
- AMFI 查询使用可执行文件自身的属性作为输入：

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

其中 `isRestricted()` 实际上就是 `__RESTRICT` 段检查 (`mach_o/UnsafeHeader.cpp`)：<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` 随后会移除名称以 `DYLD_` 开头的 **所有** 变量，并将 `apple[]` 参数下移，因此受限进程的子进程也不会继承这些变量：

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
> 实际影响：**当进程受到限制时，`DYLD_*` 会被清除** — 例如进程是 setuid/setgid、包含 `__RESTRICT/__restrict` 节，或是 AMFI 拒绝为其授予路径/打印标志的已启用强化运行时或带有相应授权的二进制文件。如果进程仅受到 **库验证**（`CS_REQUIRE_LV`）约束，这些变量会保留，但注入的 dylib 必须由 **同一 Team ID**（或 Apple）签名，因此你需要具备一项禁用库验证的授权，才能真正注入代码。

由于现在由 AMFI 作出决定，要最快判断某个二进制文件会获得什么，应查看 AMFI 所依据的内容——授权和签名标志——而不是查看 `dyld` 本身：

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>检查限制

### SUID & SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>章节 `__RESTRICT`，包含片段 `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>强化运行时

在“钥匙串”中创建一个新证书，并使用它对二进制文件签名：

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
> 请注意，即使某些二进制文件在签名时带有 **`0x0(none)`** 标志，它们在执行时也可能动态获得 **`CS_RESTRICT`** 标志，因此这种技术对它们不起作用。
>
> 你可以通过以下方式检查进程是否具有此标志（获取 [**此处的 csops**](https://github.com/axelexic/CSOps)）：
>
> ```bash
> csops -status <pid>
> ```
>
> 然后检查标志 0x800 是否已启用。

## <span class="translation-source-anchor" id="参考资料"></span>References

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` 检查)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (进程启动和库插入)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
