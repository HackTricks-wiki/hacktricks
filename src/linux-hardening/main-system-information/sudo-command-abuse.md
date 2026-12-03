# <span class="translation-source-anchor" id="sudo-command-abuse"></span>滥用 Sudo 命令

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sudo-allowed-interpreters"></span>允许通过 Sudo 运行的解释器

如果 `sudo -l` 允许用户以 root 身份运行解释器，应将其视为可直接执行代码。解释器的设计用途就是执行任意代码，因此，允许使用 `python3`、`perl`、`ruby`、`lua`、`node`、或类似二进制文件的规则，通常等同于允许以 root 身份执行命令，除非参数受到严格限制并且 经过验证。<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)[[5]](#references)[[7]](#references)[[9]](#references)[[11]](#references)</sup>

常见的审查流程是：先列出用户的权限，然后使用解释器的 `-c` 选项执行 Python 语句。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```bash
sudo -l
sudo /usr/bin/python3 -c 'import os; os.system("id")'
sudo /usr/bin/python3 -c 'import os; os.system("/bin/sh")'
```

下面列出了其他解释器示例；这些解释器的文档展示了内联代码执行或子进程 API。<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[9]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
sudo /usr/bin/perl -e 'exec "/bin/sh";'
sudo /usr/bin/ruby -e 'exec "/bin/sh"'
sudo /usr/bin/node -e 'require("child_process").spawn("/bin/sh", {stdio: [0,1,2]})'
```

具体路径很重要。如果 sudo 规则允许使用 `/usr/bin/python3`，验证时应使用这个确切路径。<sup>[[2]](#references)</sup>

诸如 `/usr/bin/python*` 这样的 sudo 可执行文件通配符，也可能匹配 Python 2，而脚本原本是为 Python 3 编写的。如果脚本会对调用者控制的文本执行 `input()`，[Python 2 会将该文本作为表达式求值](https://docs.python.org/2/library/functions.html#input)；显式调用解释器会覆盖脚本的 shebang。在将其视为执行路径之前，请确认已安装的匹配二进制文件、有效的 RunAs 和参数策略、拒绝规则，以及可访问的输入。

在具备 root 权限的 sudo 规则中指定固定脚本路径，并不能限制该脚本执行的内容。对于可读取的 Bash 包装脚本，请检查其第一个可执行命令是否在 sudo 允许调用者自行选择参数时，将未加引号的位置参数（例如 `$1`）用作**命令词**。请确认有效的 RunAs 身份、密码和参数策略、后续拒绝规则，以及实际执行的脚本分支；`NOEXEC`、固定的安全参数列表，或会验证命令的包装脚本都可能改变结果。枚举时应对短脚本进行静态检查，而不是通过测试命令调用它。

允许以 root 身份不受限制地运行 `dotnet` 的 sudo 规则，也值得进行解释器审查。安装了 .NET SDK 后，[`dotnet fsi`可交互式运行 F# 代码，也可从脚本运行](https://learn.microsoft.com/en-us/dotnet/fsharp/tools/fsharp-interactive/)；而[`dotnet run`可从源代码执行项目](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-run)。首先确认有效的 RunAs 身份和确切的参数策略：限定为特定安全子命令或受信任应用程序的规则，属于不同类型的授权；而仅安装运行时的环境可能没有 SDK 命令。可执行文件名称只是审查线索，并不能证明能够执行代码。

```bash
sudo /usr/bin/python3 -c 'import os; os.setuid(0); os.setgid(0); os.system("/bin/sh")'
```

## <span class="translation-source-anchor" id="sudo-allowed-tee-arbitrary-privileged-file-write"></span>允许通过 Sudo 使用 `tee`：任意特权文件写入

GNU `tee` 会将标准输入复制到作为文件操作数提供的每个路径。因此，如果 sudo 规则允许以 root 身份运行 `/usr/bin/tee`，且参数由调用者控制，就能任意创建或覆盖 root 文件。添加 `-a` 会将此操作改为追加。`PASSWD:` 标记与 sudo 身份验证有关；单凭它并不能限制目标位置，也不能限制从标准输入读取的字节。<sup>[[2]](#references)[[27]](#references)[[28]](#references)</sup>

先检查具体规则。在获准测试的系统上，只使用可安全创建的临时目标验证这一原语。末尾的 `>/dev/null` 仅会抑制 `tee` 向标准输出复制内容。<sup>[[28]](#references)</sup>

```bash
sudo -l
printf '%s\n' 'controlled-write' | sudo /usr/bin/tee /root/tee-proof >/dev/null
printf '%s\n' 'appended-line' | sudo /usr/bin/tee -a /root/tee-proof >/dev/null
```

在命令的生产者前加上 `sudo`，并不会让后续的 shell 重定向获得更高权限，因为是调用者的 shell 打开目标文件。必须由特权进程负责写入，如上面的管道所示。<sup>[[1]](#references)[[15]](#references)</sup>

确认写入后，从[任意文件写入导致 root 权限](../interesting-files-permissions/write-to-root.md)中选择合适的 root 代码执行落点。曾观察到一条利用链：使用 root 权限运行的 `tee` 在 `/etc/cron.d/` 下创建一个短暂存在的文件，通过用户可控的脚本启动后门，并在执行后删除该 cron 文件。删除 cron 文件可防止其成为长期持久化入口，不过系统日志仍保留了相关活动的证据。<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="sudo-allowed-editors"></span>sudo 允许使用的编辑器

如果 `sudo -l` 允许用户以 root 身份运行交互式编辑器，就应将其视为命令执行面，而不是无害的文件编辑权限。编辑器通常可以执行 shell 命令、读取任意文件、写入任意文件，或在编辑器内部调用外部辅助程序。<sup>[[1]](#references)[[12]](#references)[[13]](#references)[[14]](#references)</sup>

常见审查流程：列出用户的权限，然后通过 sudo 调用每个获准使用的编辑器或分页器。<sup>[[1]](#references)[[12]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
sudo -l
sudo /usr/bin/nano /etc/hosts
sudo /usr/bin/vim /etc/hosts
sudo /usr/bin/less /etc/hosts
```

### <span class="translation-source-anchor" id="nano-command-execution"></span>Nano 命令执行

如果允许通过 sudo 运行 `nano`，就可能通过编辑器界面执行命令。<sup>[[12]](#references)</sup>

```text
Ctrl+R
Ctrl+X
```

然后在 nano 命令提示符中输入诸如 `id` 或 `/bin/sh` 这样的命令。<sup>[[12]](#references)</sup>

```bash
id
/bin/sh
```

如果交互式 shell 没有可用的终端流，这种重定向形式会将其标准输出和标准错误映射到文件描述符 0。<sup>[[15]](#references)</sup>

```bash
reset; /bin/sh 1>&0 2>&0
```

具体按键序列可能因 nano 版本和构建选项而异，但安全问题相同：编辑器以 root 身份运行，并且能够调用外部命令。<sup>[[1]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="other-common-editor-escapes"></span>其他常见的编辑器逃逸方式

Vim 类编辑器通常可通过 `:!` 执行命令。<sup>[[13]](#references)</sup>

```text
:!/bin/sh
```

诸如 `less` 之类的分页器也可能提供 shell 命令执行功能。<sup>[[14]](#references)</sup>

如果 sudo 规则允许以 root 身份运行 `apport-cli`，也应检查其分页器。受影响版本的 Apport 可能会在 `less` 中打开崩溃报告，并允许攻击者调整终端大小；如果满足特定的 sudo 和分页器条件，随后就可能通过分页器获得 root shell。在仅凭版本号认定存在漏洞之前，应检查有效的 sudo 规则、分页器配置以及发行版提供的软件包修复。被动枚举时，应读取软件包和策略元数据，不要生成崩溃，也不要打开特权报告。[Ubuntu 的 CVE 记录](https://ubuntu.com/security/CVE-2023-1326)列出了各发行版对应的已修复软件包版本，其中也包括回移植的修复。

```text
!/bin/sh
```

## <span class="translation-source-anchor" id="other-sudo-and-doas-rule-hazards"></span>其他 sudo 和 doas 规则风险

从 `sudo -l`、`sudo -V` 以及任何适用的 `doas` 策略入手。结合查看允许执行的命令、运行身份、参数、环境和默认设置。即使只允许以非 root 服务账户运行，也可能暴露该账户的文件，或提供通往 root 权限的路径。

即使 sudo 允许运行的是固定的 Python 脚本，只要它会将交互式、由调用者控制的输入拼接到 [`os.system()`](https://docs.python.org/3/library/os.html#os.system) 中，仍可能以其 RunAs 身份执行 shell 命令。仅禁止列表中的 shell 标点并不足以确保安全：[shell 还会识别 `$(...)` 命令替换](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html)。确认允许的参数会进入输入分支、输入未经安全校验便传入 shell 命令，并且有效的 sudo 策略允许指定的 RunAs 用户。脚本路径或对 `os.system()` 的调用本身只能作为审查线索；应检查源代码，不要调用特权脚本。

授予对 `chattr` 的有效 root sudo 权限，可以移除文件的不可变（`i`）属性，但这本身并不会授予写入权限或赋予新的身份。[`chattr` 手册](https://man7.org/linux/man-pages/man1/chattr.1.html)指出，该属性会阻止修改，且只有 root 或具有 `CAP_LINUX_IMMUTABLE` 的进程才能更改它。检查确切的 sudo 参数策略和文件系统支持情况，然后分别验证属性清除后调用者是否能写入该文件，以及更高权限的身份是否会使用该文件。例如，替换登录 shell 还需要目标账户接受所提供的凭据，并且确实通过该 shell 登录。检查策略、文件属性和权限，但在枚举期间不要对其进行更改。

如果 sudo 同时要求输入密码和一次性验证码，请将这些前提条件与命令授权分开考虑。可读取的 `.google_authenticator` 文件包含敏感的种子材料，而旧的应用程序或数据库密码哈希只能作为当前账户密码的候选值；两者都无法证明有效的 PAM 配置会接受另一个认证因素。获得授权后，检查确切的 RunAs 身份和参数：对 RubyGems `gem` 的不受限 root 授权可能会暴露其编辑器命令（[GTFOBins](https://gtfobins.github.io/gtfobins/gem/)），但受限授权或认证失败则不会。被动枚举应报告路径和策略，不要输出种子、破解密码、生成验证码或调用特权命令。

对 Chef 的 `knife` 授予不受限且具备 root 权限的 sudo 授权，值得从解释器层面进行审查：[Chef 文档说明，`knife exec -E` 会在本地执行 Ruby 字符串](https://docs.chef.io/workstation/26/tools/knife/knife_exec/)。验证有效的 sudo 规则是否允许 `exec` 子命令和调用者提供的 `-E` 参数、指定的 RunAs 身份，以及任何匹配的命令拒绝规则或固定参数。已安装的二进制文件，或仅限其他子命令的规则，都只能作为线索。被动枚举应报告规则，不要调用 `knife`。

对交互式 `msfconsole` 的确切 root sudo 授权同样敏感：[GTFOBins 记录了它的 `irb` 控制台](https://gtfobins.org/gtfobins/msfconsole/)，该控制台可能继承 sudo 身份。确认有效的 RunAs 用户、允许的参数列表、命令拒绝规则、`NOEXEC` 或其他限制、已安装控制台的行为，以及调用者能否提供交互式输入。仅仅标出路径只能作为审查线索；被动枚举不应启动控制台。

在 FreeBSD 上，即使 sudo 规则仅限于 root 执行 `pkg update` 和 `pkg install *`，也值得审查软件仓库的可信度。检查调用者是否可以写入 `/etc/hosts`，以及*有效的*已启用软件仓库配置是否使用带有 `signature_type: none` 的 HTTP 主机名。[FreeBSD 的 `pkg.conf` 手册](https://man.freebsd.org/cgi/man.cgi?query=pkg.conf&sektion=5)指出，`none` 会禁用签名检查；仅凭 `pkg+http` 无法得出这一结论。软件包可以包含安装脚本（[FreeBSD Porter's Handbook](https://docs.freebsd.org/en/books/porters-handbook/pkg-files/)），因此，如果调用者确实能控制软件仓库端点并选择软件包，就可能跨越 root 权限边界。在得出结论之前，请验证软件仓库覆盖设置、SRV/镜像解析、有效的 sudo 参数、软件包选择以及脚本执行情况。检查策略和小型本地配置文件，不要重定向名称，也不要在枚举期间运行 `pkg`。

允许以 root 身份运行 `apt-get update` 和 `apt-get upgrade` 的 sudo 授权，如果 sudo 保留了由调用者控制的 `http_proxy`，还需要审查软件源信任。检查生效的 APT 代理配置是否确实使用了该变量，以及它会影响哪些已启用软件源的请求；代理本身无法替换来自由受信任签名密钥认证的归档中的软件包。[APT 的 HTTP 传输手册](https://manpages.debian.org/experimental/apt/apt-transport-http.1.en.html)说明了代理优先级，而 [apt-secure](https://manpages.debian.org/experimental/apt/apt-secure.8.en.html)说明了签名检查、不安全软件源覆盖项，以及对未认证软件包的确认要求。确认确切的 sudo RunAs 和参数、软件源认证策略、是否需要交互式确认，以及所选升级是否会以 root 身份运行软件包脚本。被动检查策略和本地配置；枚举期间不要重定向软件包流量，也不要运行升级。

如果允许调用者选择本地 snap 并使用宽松的安装模式，那么允许以 root 身份运行 `snap install` 的 sudo 规则可能构成从软件包到代码的边界。[Snap 文档说明](https://snapcraft.io/docs/explanation/snap-development/install-modes/)，`--dangerous`会跳过本地 snap 的断言检查，而 `--devmode`会放宽限制；[安装钩子可能会在初次安装时运行](https://snapcraft.io/docs/reference/development/supported-snap-hooks/)。在声称可以访问受保护的主机文件之前，请检查确切的 sudo 参数/RunAs 策略、谁控制 snap 文件、已安装的 snapd 是否接受这些模式，以及钩子的有效身份和限制。仅凭 `snap` 二进制文件或看似通配符的规则，无法证明这条利用链成立。被动枚举不应安装软件包或执行其钩子。

对于精确授权给某个**非 root**账户的自定义凭据读取二进制程序，首先应检查获授权的二进制文件及其文件权限，而不要运行它。嵌入的密码检查可能只有通过宽字符才能看到；[GNU `strings` 文档介绍了 16 位小端序提取](https://sourceware.org/binutils/docs/binutils/strings.html)。看到字符串并不能证明它就是有效密码，也不能证明成功分支会暴露当前凭据。应分别确认二进制程序的行为、目标账户对受保护数据的访问权限、凭据有效性，以及之后是否会切换账户或组。如果该账户属于 `docker` 组，在推断其可获得主机 root 权限之前，应确认套接字访问权限以及守护进程以 rootful 还是 rootless 身份运行；[Docker 文档说明了该组可能带来的 root 级影响](https://docs.docker.com/engine/install/linux-postinstall/)。常规枚举应报告 sudo 规则和组成员身份，而不要执行该二进制程序或转储其中的字符串。

针对应用维护脚本的通配符 sudo 规则，审查范围不能仅限于脚本路径。检查允许的脚本是否接受不受限制的参数，或是否读取可由权限较低的应用账户写入的设置，然后追踪这些值是否会进入 shell 命令或子进程环境。例如，ZoneMinder 的 [`zmupdate.pl`会组装 `mysqldump` 命令，并通过 `qx`执行](https://github.com/ZoneMinder/ZoneMinder/blob/master/scripts/zmupdate.pl.in)， 而 [`zmdc.pl`会将 `ZM_LD_PRELOAD` 设置复制到 `LD_PRELOAD`](https://github.com/ZoneMinder/ZoneMinder/blob/master/scripts/zmdc.pl.in)，然后启动守护进程。如果相应输入可被控制，并且在已安装版本中会传递到相关代码，那么允许以 root 身份运行任一脚本的 sudo 规则就可能跨越信任边界。检查生效的 sudo 规则、应用程序配置权限和脚本源码；通配符或设置本身只是审查线索，并不能证明可执行代码。

- `SETENV`、`env_keep`、`secure_path` 和 `LD_PRELOAD` 可能将原本受限的命令变成导入、库或 PATH 劫持。参见[环境变量指南](../linux-basics/linux-environment-variables.md)和[SUID/链接器滥用](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md)。

如果某个具有 root 权限的精确 `SETENV` 授权允许使用 shell 包装脚本，而该脚本会通过字面量导入语句启动固定的 Python 脚本，也值得进行单跳审查。`secure_path` 限制的是 shell 命令查找， 而不是 Python 的[`PYTHONPATH`模块搜索](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONPATH)；[`-E` 和 `-I`](https://docs.python.org/3/using/cmdline.html#cmdoption-E) 会让 Python 忽略该环境变量。在将此情况视为代码执行之前，先确认生效的 sudo 标签和拒绝规则、包装脚本的分支、解释器选项、导入解析方式，以及调用者是否可写入搜索目录。静态检查短脚本；不要调用特权包装脚本。

即使 sudo 规则精确授权以 root 身份运行 `neofetch ""`，只要适用的 sudo 默认设置保留了由调用者控制的 `XDG_CONFIG_HOME`，仍可能加载 shell 配置。[Neofetch 的配置加载器](https://github.com/dylanaraps/neofetch/blob/master/neofetch)会从该目录下读取 `neofetch/config.conf` 或 `neofetch/config`；空参数列表并不能阻止这种查找。确认已安装的加载器、生效的 RunAs 和参数策略、任何命令拒绝规则、sudo 是否确实为此命令保留所选变量，以及调用者是否控制一个可读取的配置路径。保留了某个变量或安装了 Neofetch 本身都只是审查线索。检查策略和文件元数据，不要调用特权命令或打印配置内容；参见[sudoers 环境处理](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)。

不受限制、可获得 root 权限的 `facter` sudo 规则值得单独审查自定义 fact。[Puppet 文档说明](https://help.puppet.com/core/current/Content/PuppetCore/loading_custom_facts.htm)，`--custom-dir` 会从选定目录加载 Ruby fact 文件。检查精确的 sudo 规则是否允许该选项、已安装的 Facter 是否接受该选项，以及调用者是否控制该目录。固定参数授权、明确的命令拒绝规则或已禁用的自定义 fact 都可能改变结果。被动枚举应报告可能适用的策略，但不要调用 Facter 或读取 fact 内容。

对于精确授权、带有 `SETENV` 且可获得 root 权限的 sudo 脚本规则，请检查 `find` 等不带路径的命令名称，以及经过 sudo 策略和脚本初始化后生效的 `PATH`。被 source 的 Bash 文件也可以运行 `enable -n [`：[此后 Bash 会在 `PATH`](https://www.gnu.org/software/bash/manual/html_node/Bash-Builtins.html) 中搜索外部的 `[`，供脚本稍后调用该命令时使用。确认适用的[sudoers 环境和 `secure_path` 规则](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)、任何 `NOSETENV`/`NOEXEC` 或拒绝规则、脚本及被 source 文件的执行流程，以及是否存在由调用者控制且可执行的搜索目录。可读脚本中包含不带路径的命令只是审查线索，并不能证明可执行特权操作；检查脚本时不要调用该 sudo 规则。
- 通过 `curl` 获取固定 URL 的特权脚本，若适用的 sudo 规则保留了 `http_proxy`，且请求经由该代理发送，仍可能接受调用者选定的响应。如果脚本随后将响应传给会解析外部实体的 XML 解析器，恶意响应就可能泄露特权进程可读取的文件。检查精确的 sudo 环境策略、`no_proxy` 排除项、请求的 URL、解析器配置和输出目标；仅有代理变量或 XML 解析器本身并不构成漏洞。[curl 代理环境文档](https://everything.curl.dev/usingcurl/proxies/env.html)介绍了相关变量的行为。被动枚举期间不要发起网络请求，也不要解析恶意 XML。
- 能够以 root 权限运行的 sudo 脚本会根据调用者可影响的数据生成 PostScript 文件，随后执行 `ps2pdf -dNOSAFER`，因此应单独审查其输入流。Ghostscript 文档说明，此标志会禁用 SAFER，直到调用 `.setsafe` 为止，从而允许 PostScript 在进程的操作系统权限范围内执行文件操作。根据调用者提供的参数拼接出的 SQL 查询，可能会将攻击者可控的行数据传入 PostScript 模板；但仅有查询字符串或 `ps2pdf` 调用，并不能证明这些数据会进入可执行的 PostScript 语法。请确认实际生效的 sudo 规则、从输入到模板的具体路径、是否进行了转义、已安装的 Ghostscript 行为，以及在解释文档之前是否重新启用了 SAFER。被动枚举期间不要调用具有特权的转换操作。参见 [Ghostscript 的 `-dNOSAFER` 文档](https://ghostscript.readthedocs.io/en/master/Use.html)。
- 对于运行 shell 脚本的 sudo 规则，应将保留的环境变量与脚本本身一并检查。诸如 `if $CHECK_CONTENT; then` 的结构会将展开后的值作为命令执行，因此即使脚本路径和参数固定，保留 `CHECK_CONTENT` 也可能允许执行命令。必须针对具体规则检查该分支是否可达，以及环境变量是否确实被保留。<sup>[[2]](#references)[[22]](#references)</sup>
- 允许通过 sudo 运行的 Python 脚本可能会从可写目录或缓存的 `.pyc` 文件中导入代码。[权限提升指南](../linux-basics/linux-privilege-escalation/README.md)详细介绍了缓存这一情况。
- 即使是固定的、获准以 root 身份运行的 Python 脚本，也可能暴露交互式调试器。当调用者能够到达断点或异常处理程序**并控制调试器的输入流**时，诸如 `pdb.set_trace()` 或 `pdb.post_mortem()` 的调用允许在被调试进程的上下文中执行 Python 语句。请检查具体的 sudo RunAs 规则、身份验证和分支条件、异常是否可达、终端及输入流的所有权，以及调试器是否在同一个特权进程中运行。触发异常的套接字请求本身并不会授予访问另一个终端上调试器的权限。[Python 文档介绍了调试器的语句求值和事后分析模式](https://docs.python.org/3/library/pdb.html)；枚举期间应静态检查脚本，而不要触发具有特权的处理程序。
- 固定的、允许通过 sudo 运行的 Python 脚本，也可能从数据库或 Unix 套接字读取个人资料字段，并将其追加到一个字符串中；该字符串随后会成为 **格式字符串**，供 `str.format()` 使用。[替换字段可以跟随属性和映射键](https://docs.python.org/3/library/string.html#format-string-syntax)， 因此，攻击者可控的字段可能检查传递给 `format()` 的对象；如果结果被打印出来，或存储在调用者可以读取的位置，就可能暴露可从这些对象访问的数据。请检查实际生效的 sudo RunAs 身份、对特定记录的写入权限、数据进入格式字符串的流向、传入了哪些对象，以及输出是否可见。这不会自动导致代码执行；使用字面量且可信的格式字符串、仅由攻击者控制*值*，则属于另一种情况。泄露的机密只有在对应账户接受该凭据时，才会使操作系统账户发生切换。无需调用特权操作，即可检查脚本和套接字权限。
- 可通过 root 权限运行的 Python 包装器，可能会将调用者指定的 URL 传递给 GitPython 的 `Repo.clone_from`。如果包装器还启用了 Git 的 `protocol.ext.allow=always`，那么 `ext::` 远程地址就可能调用外部辅助程序。检查确切的 sudo 参数、URL 的来源、GitPython 软件包版本及供应商补丁状态，以及包装器是否明确启用了不安全协议。GitPython 在 3.1.30 版中加入了[默认的不安全协议防护](https://github.com/gitpython-developers/GitPython/commit/2625ed9)；`git` 可执行文件的版本则是另一回事。被动审查只应查看规则和范围受限的源代码，不要调用克隆操作。
- 允许跨用户使用 sudo 执行仓库克隆 CLI，可能带来另一条 shell 字符串注入路径。追踪调用方选择的仓库参数是否传入 Node.js [`child_process.exec`](https://nodejs.org/api/child_process.html#child_processexeccommand-options-callback) 或其他 shell 命令构造器，且未进行安全的参数分离；Node 的 `exec` 会将命令字符串传递给 shell。确认确切的 RunAs 用户、允许的子命令和参数、已安装的包装器代码，以及输入验证。工具的名称或一条不受限制的 sudo 规则，本身并不能证明存在命令注入。枚举期间检查包装器，但不要调用特权克隆操作。
- 自定义的 root 所有包装器可能看起来很安全，因为其二进制文件和脚本不可写；但它是否执行特权操作，可能取决于普通用户能够更改的标志、本地 API 值或服务状态。追踪每个门控条件，确认其输入来源及授权检查。枚举期间，检查配置和权限，但不要更改运行状态；只有当门控条件可能受到影响时，包装器中的 `systemd-run` 调用才相关。
- 允许通过 sudo 以 root 身份运行的备份客户端，可能接受调用方指定的配置文件（例如 `npbackup-cli -c`）。检查确切的运行身份和允许的参数，然后确认调用方是否能控制配置路径、备份源路径，以及仓库或读取/恢复选项。可读配置中的加密仓库密钥仍可能被客户端使用，但仅凭规则无法证明可以访问仓库或泄露 root 文件。验证授权，但不要运行备份或导出其内容。
- [Restic](https://github.com/restic/restic/blob/master/doc/030_preparing_a_new_repo.rst) 支持 `--password-command`，该选项会调用程序来获取仓库密码。如果 sudo 规则允许低权限用户以 root 身份运行 restic，并指定调用方自选的密码命令以及需要密码的子命令，那么该辅助程序可能会以 root 身份运行。审查确切的 sudo 参数和排除项；不要仅为枚举这一条件而调用辅助程序或备份命令。
- 如果 sudo 参数模式允许调用方同时选择源路径，以及其之后能够读取并解密的仓库，那么特权 `restic backup` 授权也可能跨越文件读取边界。[Sudoers 参数通配符可以匹配空白字符和斜杠](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)，因此要检查末尾的通配符，不要以为固定的仓库前缀就能限制源路径。[Restic 可以备份到本地和远程仓库](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html)，但本地仓库可能包含新写入的、仅 root 可访问的对象；请确认实际生效的 sudo 策略、后端访问权限、仓库密码， 以及生成对象的权限，再将其视为信息泄露。备份的 SSH 密钥只有在目标账户接受该密钥时，才能授予访问权限。被动审查期间，不要为了测试而运行备份。
- 不受限制的自定义维护或备份命令可能接受输出路径，或提供自己的作业调度程序。对于文件写入路径，请核实确切的 sudo 规则和运行身份，然后确认调用者是否同时控制数据和目标位置。对于计划命令路径，请核实调度程序的执行身份、命令输入，以及任何额外的密码或授权门槛。仅凭命令名称或 `NOPASSWD`，无法证明存在上述任一路径。另请参阅[写入 root 所有的文件](../interesting-files-permissions/write-to-root.md)和[cron 与 systemd 定时器](../processes-crontab-systemd-dbus/cron-and-systemd-timers.md)。
- 固定的 sudo 命令仍可能从共享的可写目录加载可预测的配置文件。追查调用者能否替换该文件，以及其中的源和目标字段是否会控制特权抓取或复制操作。本地文件 URL 可能暴露只有 sudo RunAs 账户才能读取的数据；由调用者控制的源与受保护的目标搭配，则可能形成写入路径。确认已安装程序对 URL 的处理方式、目标路径检查、实际生效的 sudo 规则，以及输出是否可访问。可写的 `/tmp` 配置路径本身只是审查线索；应检查二进制文件和文件元数据，而不要调用特权传输操作。
- 针对 `git apply` 的 sudo 规则，可能使 RunAs 账户将文件写入调用者控制的补丁所指定的位置。[CVE-2023-23946](https://github.com/git/git/security/advisories/GHSA-r87m-v37r-cwfh)允许精心构造的补丁创建符号链接，随后在工作树之外写入文件， 即使命令不接受 `--unsafe-paths` 也是如此。检查实际生效的 sudo 参数规则、补丁来源、RunAs 账户对工作目录的访问权限，以及已安装的 Git 修复或供应商回移补丁。允许使用 `--unsafe-paths` 的不受限制规则，是另一项明确的选项风险；仅凭 Git 版本或 `git apply` 权限，都不能证明能够更改受保护的文件。被动枚举期间，不要应用不可信的补丁。
- 如果低权限用户可以提供 DMG 映像，且已安装的解析器受[CVE-2023-20052](https://blog.clamav.net/2023/02/clamav-01038-01052-and-101-patch.html)影响，那么具备 root 权限的 `clamscan --debug` 规则就可能跨越读取边界， 从而通过调试输出泄露文件内容。确认确切允许的参数和扫描路径、输入的控制权、实际生效的 RunAs 账户、引擎修复或回移补丁，以及调用者能否看到输出。如果范围更广的规则允许使用 `--file-list`/`-f`，请单独审查其文件列表行为；固定为 `--debug <scan-path>` 的策略不允许使用该选项。枚举期间，应检查策略和软件包元数据，不要扫描精心构造的文件，也不要打印受保护的输出。
- 一条具备 root 权限、可打开调用者选定的加密磁盘映像的 sudo 规则，加上另一条可挂载其生成的映射设备的规则，可能会将调用者控制的文件导入主机的挂载命名空间。确认两条实际生效的规则及其参数、对映像和映射设备名称的控制权、实际挂载目标，以及生成文件的所有者和权限模式。此外，要实现 set-user-ID 转换，还需要可访问的可执行文件、支持该属性的挂载选项（`nosuid` 会阻止它），以及适用的进程或 MAC 策略；仅仅打开或挂载映像只是审查线索。通过现有备份实现的另一条路径，则需要实际密钥，以及其中有用且可读的秘密。被动枚举时检查策略和路径，不要打开或挂载映像。请参阅 [cryptsetup 手册](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc)和[挂载选项](https://man7.org/linux/man-pages/man8/mount.8.html)。
- 如果具有 root 权限的 sudo 规则允许运行 shell 或 Python 脚本，而脚本在调用 `./helper` 前没有先切换到固定目录，就应检查其工作目录。传递给 `subprocess.run` 的 Python 列表（例如 `['./helper']`）也可能具有相同的由调用者选择工作目录的行为。调用者可能能够选择一个可写目录，并在其中放置具有该相对名称的可执行文件；脚本其他位置使用绝对路径并不能保护这次调用。在将其视为代码执行之前，请确认有效规则、`runchdir` 或其他更改目录的策略、脚本流程及分支可达性、目录是否可写且可执行，以及挂载/`NOEXEC` 限制。脚本无法读取时，在通过授权途径检查其源代码之前，其行为仍属未知。静态检查脚本，不要运行 helper。[sudoers 手册](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)介绍了工作目录策略。
- 具有 root 权限的固定 Python 验证器仍可能对调用者指定的数据文件求值。[Python 的 `eval()` 文档警告不要使用不受信任的输入](https://docs.python.org/3/library/functions.html#eval)：输入后缀检查、算术前缀或验证分支都不是沙箱；如果其余表达式最终传入 `eval`，就仍然如此。在将其视为执行路径之前，请确认有效的 sudo 规则、调用者能否选择并控制确切文件、解析器的分支条件和表达式构造方式，以及特权进程的身份。在可读取脚本中发现 `eval` 本身只能作为检查线索；枚举期间应检查源代码和文件权限，不要运行验证器或提交测试表达式。
- 具有 root 权限的 sudo Ruby 包装器若读取相对 YAML 文件名（例如 `YAML.load(File.read("dependencies.yml"))`），就可能从调用者的工作目录读取输入，除非包装器或 sudo 策略固定了该目录。检查确切的许可参数、目录和文件权限，以及已安装的 Psych 行为：较旧的 `YAML.load` 实现可能反序列化任意 Ruby 对象，而较新版本默认会限制类。静态调用点只能作为检查线索；请确认文件确实来自调用者可写的目录，并且已安装的加载器会接受危险类。对于不受信任的输入，优先使用 `safe_load` 并明确指定最小化的类允许列表。请参阅 [Ruby 3.0 Psych 文档](https://docs.ruby-lang.org/en/3.0/Psych.html)和[Ruby 3.1 Psych 文档](https://ruby-doc.org/core-3.1.2/Psych.html)。

- 如果 Go 源代码读取相对路径的 WASM 文件，并可能在检查其结果后运行相对路径的 shell 脚本，那么精确授予 root 权限的 `sudo go run /absolute/file.go` 规则就值得检查工作目录。请确认有效的 RunAs、命令参数及拒绝规则、调用者可写的当前目录、WASM 到分支的数据流，以及该分支是否会调用 helper。固定的 sudo `runchdir`、`os.Chdir` 或 [`exec.Cmd.Dir`](https://pkg.go.dev/os/exec) 都可能改变查找位置。静态共现只能作为候选线索；检查源代码，不要运行 Go、WASM 或 helper。
- `sudoedit` 和参数通配符需要核对确切版本和规则；[检查清单](linux-privilege-escalation-checklist.md)包含 sudoedit 文件编辑问题。对于跨用户的通配符路径 `sudoedit` 授权，请检查有效的 `sudoedit_follow` 或 `FOLLOW` 设置、`sudoedit_checkdir`、解析后的目标，以及谁能够替换每个父目录项。前者可能允许跟随符号链接，而禁用后者会取消对可写目录的检查；这两个设置本身都不能证明可以写入其他用户的文件。在得出结论之前，请确认已安装的 sudo 策略以及实际匹配的参数。参见 [sudoers 选项定义](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)。
- 在 sudoers 命令规则中，参数通配符既能匹配空白字符，也能匹配路径字符。因此，对于允许读取的命令，如果参数类似 `/restricted/*`，那么匹配前缀后再附加一个文件参数也可能被允许。请检查确切的运行身份、命令路径、参数模式以及后续拒绝规则；已证明可以读取文件，并不代表能够执行命令。[sudoers 手册](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)区分了参数通配符和命令路径通配符。
- 看起来像路径的参数通配符也可以匹配 `../`。例如，允许以 root 身份运行的规则 `node /opt/scripts/*.js` 可能允许调用者控制的 JavaScript 文件位于 `/opt/scripts` 之外，只要所提供的路径名仍以 `/opt/scripts/` 开头，并通过父目录片段解析到目标位置。这是一个**参数**通配符；Node 可执行文件的命令路径通配符有不同的斜杠匹配规则。在断定可以执行代码之前，请检查实际生效的规则、后续拒绝规则、路径名解析方式、目标文件的可控性，以及 sudoers 的正则表达式或摘要限制。参见 [sudoers 通配符规则](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)和 [Node 命令行文档](https://nodejs.org/api/cli.html)。
- 归档工具和其他实用程序可能带有执行钩子。请根据确切允许的参数查询 [GTFOBins](https://gtfobins.github.io/)，不要想当然地认为只有 shell 或解释器才能执行命令。
- 不受限制、可由 root 运行的 `qpdf` 规则可能通过 PDF 附件泄露特权文件：qpdf 10.2 及更高版本支持 `--empty` 和 `--add-attachment file ... --`，并可指定输出 PDF。如果特权进程能够读取所选源文件，并将 PDF 写入调用者可访问的路径，那么输出文件就可能包含源文件的字节内容。在断定可能泄露文件之前，请检查实际生效的 sudo 参数和排除项、qpdf 版本、源文件的访问权限以及输出路径。读取 root 的 SSH 密钥只有在该密钥有效且允许通过 SSH 验证 root 身份时，才有助于登录。参见 [qpdf 附件选项](https://qpdf.readthedocs.io/en/stable/cli.html#embedded-files-attachments)。
- sudo 时间戳的复用取决于缓存策略、所属用户、终端/会话以及权限。[权限提升指南](../linux-basics/linux-privilege-escalation/README.md#reusing-sudo-tokens)介绍了相关检查。
- `doas` 有自己的规则和配置。请按照 [doas 章节](../linux-basics/linux-privilege-escalation/README.md#doas)中的说明，检查允许执行的命令和可写的配置路径。

### <span class="translation-source-anchor" id="sudo-run-build-and-package-tools"></span>通过 sudo 运行的构建和软件包工具

即使 RunAs 身份是另一名非 root 用户，无限制地授予 sudo 权限来运行 Foundry 的 `forge` 也可能产生影响。例如，`--use` 等编译器选项可以指定本地可执行文件，而 `forge flatten -o` 可以指定输出文件。在认定这项授权可被利用之前，请检查已安装的 Forge 版本、确切的 sudo 参数、可访问的项目和编译器路径、输出权限以及实际生效的环境。通过 `PATH` 找到的相对路径辅助可执行文件，其可用性取决于版本和环境；不能假定所有 Forge 构建都具有此特性。<sup>[[23]](#references)[[24]](#references)</sup>

不受限制、可作为 root 运行的 `pacman` 授权不只允许查询软件包：`-U` 可接受本地软件包，软件包中可以包含安装脚本，而 `--hookdir` 可指定其他钩子目录。测试前请检查生效的 sudo 规则、参数限制和排除项；被动枚举无需安装软件包或运行钩子。<sup>[[25]](#references)[[26]](#references)</sup>

固定的 sudo shell 包装器也可能安装指定的 npm 依赖项，然后启动 Node 应用程序。请检查确切的 RunAs 规则、软件包是否已安装、生效的 `HOME` 和 npm `userconfig`、项目配置或命令行覆盖项，以及低权限用户是否能控制软件包仓库或该名称对应的软件包。[npm 文档介绍了按用户和按项目查找 `.npmrc` 的方式](https://docs.npmjs.com/cli/v6/configuring-npm/npmrc/)；sudo 的 `HOME` 行为取决于已安装的策略和发行版，因此特权 npm 进程是否会读取用户可写的 `.npmrc` 文件并不确定。如果新安装的软件包被特权应用程序导入，其中的模块代码便可在该应用程序的身份下运行。安装时脚本是另一条路径，其行为取决于版本和配置；[npm 文档介绍了其生命周期和用户处理方式](https://docs.npmjs.com/cli/v6/using-npm/scripts/)。单凭 `.npmrc` 路径或一条 `npm install` 命令，只能作为进一步审查的线索。被动枚举期间，请检查规则、简短包装器、配置路径和软件包来源，不要安装软件包或启动应用程序。

如果调用参数允许选择不可信的源代码发行包，那么可作为 root 运行的 `pip` 或 `pip3 download` 授权也是审查软件包构建行为的线索，即使 URL 模式将范围限制为本地服务和 `.tar.gz` 后缀。`pip download` 接受归档文件 URL 并解析软件包元数据；准备源代码发行包可能会调用其构建后端或旧版 `setup.py` 代码，而不仅仅是保存归档文件。请确认确切的 sudo RunAs 身份和参数规则、调用者能否发布或替换所选归档文件，以及该版本的 pip 是否确实会准备其元数据。固定且可信的归档文件或 wheel 并不能证明存在这条路径。被动枚举期间不要获取或构建不可信的软件包。参见 pip 的[下载命令](https://pip.pypa.io/en/stable/cli/pip_download/)、[构建系统接口](https://pip.pypa.io/en/stable/reference/build-system/)和[安全安装指南](https://pip.pypa.io/en/stable/topics/secure-installs/)。

如果 sudo 规则允许 `pip install` 使用调用者指定的本地项目路径，则会形成更直接的构建边界。[pip 支持本地项目目录](https://pip.pypa.io/en/stable/topics/local-project-installs/)，并会调用其构建系统；[构建后端会运行由项目控制的构建钩子](https://pip.pypa.io/en/stable/reference/build-system/)。在将该规则视为特权代码执行之前，请确认生效的 RunAs 身份、确切的参数限制和拒绝规则、对所选项目的控制权，以及已安装的 pip 和后端的行为。固定且可信的项目，或排除调用者指定路径的规则，并不能证明存在这条途径。被动枚举期间，请检查规则和项目元数据，不要安装软件包。

不受限制、可作为 root 运行的 `easy_install` 授权也是相关的旧版软件包构建线索。[Setuptools 文档说明](https://setuptools.pypa.io/en/stable/deprecated/easy_install.html)，Easy Install 接受本地项目目录并构建源代码发行包；调用者控制的项目可能会在该构建过程中以 sudo 身份执行其 `setup.py`。请确认生效的 RunAs 账户、确切的命令和参数限制（包括后续的拒绝规则）、对所选项目的控制权，以及已安装工具的行为。固定且可信的项目，或不允许调用者指定源代码的策略，并不能证明存在这条路径。检查规则和项目元数据，枚举期间不要安装软件包。

允许通过 sudo 运行的 Python 封装程序使用 `setuptools.package_index.PackageIndex.download` 和调用方指定的 URL，这与 `pip download` 属于不同的审查情形：[setuptools GHSA-5rjg-fvgr-3xxf](https://github.com/pypa/setuptools/security/advisories/GHSA-5rjg-fvgr-3xxf)指出，在受影响的 78.1.1 之前版本中，从 URL 派生的文件名可能逃逸出预期的下载目录，并以进程权限写入文件。确认实际生效的 sudo RunAs 和参数规则、封装程序是否将调用方的 URL 传递给这个确切的 API、已安装的构建版本或供应商回移植补丁，以及最终路径的解析位置。仅凭版本字符串或可写的下载目录，不能证明存在任意写入能力。审查简短的封装程序和软件包元数据，不要在枚举期间获取 URL 或写入文件。

允许通过 sudo 运行、且会将调用方指定的 `.spec` 文件传给 PyInstaller 的构建封装程序，也需要进行相同的信任边界审查。PyInstaller spec 是在**构建**期间执行的 Python 代码，其 `datas` 条目可以将构建身份可读取的文件打包到产物中。确认确切的 RunAs 用户、sudo 参数和拒绝规则、封装程序对路径和分支的处理方式、对所选 spec 文件的控制权，以及对生成产物的访问权限。仅允许输入 `.py` 文件或发现已安装 PyInstaller，并不能证明拥有 spec 文件控制权或能以特权身份执行代码。被动审查只能读取范围受限的封装程序文件和元数据；不得运行构建。参阅 [PyInstaller spec 文件文档](https://pyinstaller.org/en/stable/spec-files.html)。

### <span class="translation-source-anchor" id="sudo-run-preset-and-plugin-loaders"></span>通过 sudo 运行的预设和插件加载器

接受调用方指定的预设或插件目录的 Python 工具，可能会以 sudo 授予的权限导入代码。例如，BBOT 可通过 `-p` 接受预设，其[自定义模块文档](https://www.blacklanternsecurity.com/bbot/Stable/dev/module_howto/#load-modules-from-custom-locations)说明了可用于选择其他 Python 模块目录的 `module_dirs` 条目。如果实际生效的 sudo 规则允许调用方指定预设，且调用方控制所选目录中的模块，那么导入时便可能以特权用户身份执行代码，甚至可能早于工具拒绝无效模块。检查已安装版本、确切的 sudo RunAs 和参数策略，以及预设和模块路径的所有权；枚举期间不要加载模块。

### <span class="translation-source-anchor" id="sudo-run-backdrop-command-line-tool"></span>通过 sudo 运行的 Backdrop 命令行工具

[Bee](https://github.com/backdrop-contrib/bee) 是用于 Backdrop CMS 的 PHP 命令行工具。其 `eval`（`php-eval`）和 `php-script` 命令可以运行调用方提供的 PHP 代码。因此，如果 sudo 规则允许以 root 身份运行 Bee 且不限制参数，那么只要 Bee 能够引导 Backdrop 安装，就可能导致 root 代码执行。在站点目录中运行它，或使用全局 `--root=<directory>` 选项选择站点；仅仅发现 Bee 或 Backdrop 的 `settings.php` 文件，并不能证明存在 sudo 权限、站点可用或引导成功。测试前，审查实际生效的 sudo 规则、任何命令排除项、可执行文件的身份以及对站点的访问权限。被动枚举期间，检查规则和文件路径，不要调用 Bee。请参阅 [Bee 命令变更日志](https://github.com/backdrop-contrib/bee/blob/1.x-1.x/CHANGELOG.md)，了解新增的 PHP 命令。

### <span class="translation-source-anchor" id="sudo-run-terminal-servers"></span>通过 sudo 运行的终端服务器

`mosh-server` 会以调用者身份启动交互式终端服务器。它会选择一个高位 UDP 端口和会话密钥，将两者报告给调用者，并通常在客户端连接时启动该用户的登录 shell。因此，允许不受限制地以 root 身份通过 sudo 运行 `mosh-server`，应视为潜在的 shell 入口，即使该服务器命令本身会脱离终端运行。检查有效的 RunAs 身份、允许的参数及排除项、已安装的二进制文件、shell、客户端是否可用，以及 UDP 访问权限。被动枚举应检查 sudo 规则，但不要启动服务器，也不要输出任何有效会话密钥。请参阅 [Mosh 服务器手册](https://manpages.debian.org/unstable/mosh/mosh-server.1.en.html)和[上游设计说明](https://github.com/mobile-shell/mosh#how-it-works)。

### <span class="translation-source-anchor" id="privileged-backup-wrappers-that-rewrite-a-callers-task-file"></span>会改写调用者任务文件的特权备份包装脚本

以 root 身份运行的 shell 包装脚本可能会接受调用者指定的任务文件，从源路径中删除 `../`，检查每个结果是否以允许的目录开头，改写任务文件，然后将其*路径名*传递给备份程序。在完整规范化解析后检查转换后的路径：单次字符串替换可能会产生新的路径遍历序列，而词法前缀检查却会将其放行。还要检查备份程序读取的是转换后的内存数据，还是会重新打开文件。如果它会重新打开文件，那么改写失败可能会让原始输入文件保留下来。

在 Linux 上，`fs.protected_regular` 可能会阻止对世界可写的粘滞目录中其他用户的普通文件执行带 `O_CREAT` 标志的写入。这种拒绝具有保护作用，但如果 shell 包装脚本忽略写入错误，仍可能继续使用原始任务文件。确认此设置、文件所有者和目录，以及包装脚本是否会在失败时停止。只有在有效的 sudo 规则允许以特权用户身份运行该包装脚本、调用者可控制任务输入和可写的备份目标，并且备份工具确实会包含受保护的源文件时，这条路径才可能用于读取文件。枚举期间应检查这些条件，不要运行备份。

### <span class="translation-source-anchor" id="argument-wildcards-on-privileged-packet-tools"></span>特权网络数据包工具的参数通配符

在针对 `tcpdump` 的 sudo 规则中，**参数模式**里的 `*` 可以匹配空格和斜杠，因此看似限制了路径名的规则仍可能允许附加选项文本。这与命令可执行文件路径中的通配符不同；请检查完整的 RunAs 规则以及后续的任何拒绝规则。如果可以注入选项，则允许的调用方式和已安装的 [`tcpdump` 选项语义](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in)将决定 `-F`、`-V`、`-r`、`-w`， 或 `-Z` 是否能提供有用的读写能力。`-V` 会读取捕获文件名列表，而不是任意通用文件转储。即使 sudo 允许执行命令，AppArmor 或其他 MAC 策略仍可能阻止文件访问；磁盘上的配置文件并不能证明该策略已加载或正在强制执行。在得出结论前，被动检查授权和策略。[sudoers 手册](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf)说明了通配符的区别。

允许以 root 身份运行的 sudo 规则若只列出 `tcpdump` 可执行文件，却不限制参数，也值得审查。[tcpdump 手册](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in)说明，当 `-C` 或 `-G` 轮转已保存的捕获文件时，`-z` 会指定轮转后的命令；在该命令运行前，`-Z` 或编译时默认设置可能会丢弃特权。在将该规则视为提权路径之前，请核实实际生效的 sudo 规则、已安装的构建版本、丢弃特权的行为，以及是否可能发生轮转。突出显示的规则只是一个候选项，并不能证明命令会以 root 身份执行。

### <span class="translation-source-anchor" id="sudo-run-nmap-wrappers"></span>通过 sudo 运行的 Nmap 包装脚本

如果允许通过 sudo 运行的 `nmap` 路径是一个 shell 包装脚本，请检查确切的允许路径以及它转发的每个选项。屏蔽常见的 `--script` 写法并不一定能阻止加载 NSE 代码：Nmap 的 [`--datadir`](https://nmap.org/book/man-misc-options.html) 用于选择数据文件， 启用脚本功能时，NSE 会从所选数据目录[加载 `nse_main.lua`](https://nmap.org/book/nse-implementation.html)。某些已安装的构建版本还接受其他长选项写法，因此应根据该二进制文件的实际解析器核对限制。[`--excludefile`](https://nmap.org/book/man-target-specification.html)是另一个读取文件的入口；解析器错误可能会泄露文本。核实实际生效的 sudo 规则、包装脚本逻辑、Nmap 版本、目录控制和 MAC 策略；枚举期间不要运行扫描。

### <span class="translation-source-anchor" id="sudo-run-mercurial-pull-hooks"></span>通过 sudo 运行的 Mercurial 拉取钩子

在 `sudo hg pull /fixed/source` 中，即使源路径固定，**接收**仓库仍由当前工作目录决定，除非命令通过 `-R` 指定仓库。调用者可控制的接收仓库可以在 `.hg/hgrc` 中定义钩子，而钩子可能以 sudo 的 RunAs 用户身份运行。[Mercurial 会忽略由不受信任的用户或组拥有的仓库配置](https://mercurial-scm.org/help/topics/config)， 因此，在将其视为代码执行之前，请检查 RunAs 账户的受信任用户/组以及确切的工作目录。被动审查只需阅读策略和配置；枚举时不要执行拉取或调用钩子。

### <span class="translation-source-anchor" id="sudo-run-git-pull-hooks"></span>通过 sudo 运行的 Git 拉取钩子

对于确切授予 root 权限的 `sudo git pull` 规则，还要检查由工作目录选定的**接收**仓库。调用者拥有的仓库可以包含可执行的 `post-merge` 钩子；当拉取实际成功完成合并时，该钩子会以 Git 进程的身份运行；[Git 文档介绍了此钩子](https://git-scm.com/docs/githooks)，并说明了[拉取操作中的合并与变基行为](https://git-scm.com/docs/git-pull)。核实实际生效的 sudo 规则和当前工作目录 (CWD)、活动钩子路径及其权限，以及是否可能执行包含新提交的合并。拉取失败、没有产生任何变化或仅执行变基，都不能证明这条钩子路径可行。检查策略和仓库元数据，不要运行具有特权的拉取操作。

### <span class="translation-source-anchor" id="sudo-run-rsync-archive-copies"></span>通过 sudo 运行的 rsync 归档复制

对于 `sudo rsync -a ... /writable/source/* /fixed/destination/`，**sudoers 参数模式**中的 `*` 可以匹配空格，从而允许在源路径与目标路径之间插入额外选项。这与 shell 对文件名的展开不同。如果调用者可以填充源目录，且特权 rsync 进程有权写入目标目录，那么 [`--chown`](https://download.samba.org/pub/rsync/rsync.1) 可以请求更改为特权所有者，而归档模式会保留权限位，因此可能创建一个由特权用户拥有的 SetUID 文件。检查确切的 [sudoers 通配符语义](https://man7.org/linux/man-pages/man5/sudoers.5.html)、rsync 版本、后续拒绝规则、文件系统的 `nosuid` 选项以及 MAC 策略。匹配的规则值得审查，但不能证明特权提升成功。

### <span class="translation-source-anchor" id="sudo-run-packet-filter-rule-export"></span>通过 sudo 导出数据包过滤规则

对 `iptables` 和 `iptables-save`（或对应的 `ip6tables` 命令对）均授予不受限制、可执行 root 权限的许可，值得审查其文件写入风险。`comment` 匹配项接受调用者指定的规则文本，而 `iptables-save -f` 会将序列化后的规则集写入指定路径。<sup>[[20]](#references)[[21]](#references)</sup>有效载荷是否可用，取决于 已安装的后端如何序列化注释，以及目标文件是否接受导出内容中的其他行；单靠 `iptables-save` 并不能提供任意指定的内容。检查确切的 sudo RunAs 身份、参数和排除项、可用的匹配扩展、后端以及目标路径权限。枚举期间，只检查授权规则，不要更改防火墙规则或写入文件。

### <span class="translation-source-anchor" id="privileged-below-logging-directory"></span>特权 Below 日志目录

[CVE-2025-27591](https://github.com/facebookincubator/below/security/advisories/GHSA-9mc5-7qhg-fp3w) 影响了 0.9.0 之前的 Below 版本；这些版本会创建权限对所有用户开放写入的 `/var/log/below` 目录。如果服务或获准通过 sudo 执行的命令以 root 身份运行受影响的版本，那么能写入并遍历非粘滞位日志目录的用户，可能会在特权进程打开日志条目前，将其替换为符号链接。检查已安装软件包的补丁状态、确切的特权执行路径、目录的有效访问权限、粘滞位和 ACL，以及 `/var/log/below/error_root.log` 的元数据。仅凭路径对所有用户开放写入权限或一条 sudo 规则，无法证明完整的利用链成立。粘滞目录或供应商回移植的补丁会改变评估结果。被动枚举只需检查元数据；无需创建链接或运行特权程序。

### <span class="translation-source-anchor" id="privileged-support-bundle-collection-from-writable-inputs"></span>从可写输入中收集特权支持包

获准通过 `sudo` 执行的支持配置脚本，可能会以 root 身份读取固定的日志路径，并将其内容复制到配置文件归档中。检查实际脚本中读取文件的操作，然后确认调用者能否将源路径或任何父目录条目替换为符号链接。如果特权读取会跟随该链接，且调用者可以读取生成的归档，那么受保护文件就可能被泄露。sudo 授权、可写的源路径、特权读取操作以及可读取的输出必须同时存在；仅有可写日志或配置文件名并不足以构成风险。在枚举期间检查有效权限和链接元数据，不要替换文件或生成配置档案。[Nagios XI 支持指南](https://support.nagios.com/forum/viewtopic.php?t=62758)介绍了以 root 身份运行的配置档案脚本及其输出归档， 这说明了此类打包文件为何需要限制输入和输出的访问权限。

### <span class="translation-source-anchor" id="root-run-python-archive-restore-scripts"></span>以 root 身份运行的 Python 归档恢复脚本

即使 sudo 规则严格限定了 Python 恢复脚本的权限，也仍需审查其归档输入。如果调用者能够选择或替换归档，而脚本又以 root 身份使用 `tarfile.extractall(filter="data")` 解压，请在信任该过滤器之前检查解释器的安全更新。CPython 在 3.9.23、3.10.18、3.11.13、3.12.11 和 3.13.4 中修复了多个符号链接和硬链接过滤器绕过漏洞，其中包括 CVE-2025-4517。发行版的回移补丁可能修复较早版本，因此仅凭显示的解释器版本无法证明系统易受攻击。<sup>[[16]](#references)[[17]](#references)</sup>

如需被动审查，请查看准确的 sudo 命令和脚本，追踪哪个参数用于选择归档，并检查当前用户能否写入该归档或其所在目录。分别确认已安装的供应商补丁和解压目标；`filter="data"` 并不能保证所有不可信归档都是安全的。<sup>[[16]](#references)[[17]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-run-machine-learning-model-loaders"></span>通过 sudo 运行的机器学习模型加载器

如果特权脚本将调用者选择的 `.pt`、`.pth` 或 `.ckpt` 文件传递给 [`torch.load`](https://docs.pytorch.org/docs/stable/generated/torch.load.html)、`pickle.load` 或其他基于 pickle 的加载器，则应审查允许此操作的 sudo 规则。检查有效的 RunAs 规则、调用者能否创建或替换所选模型，以及参数经由任何 shell 包装器传入 Python 辅助程序的实际流程。`.pth` 扩展名也用于无关的 Python 站点配置文件，因此仅凭扩展名不能证明加载的是模型。归档扫描或静态 pickle 扫描都不能证明后续加载是安全的；请检查加载器[依版本而异的 `weights_only` 行为](https://docs.pytorch.org/docs/stable/notes/serialization.html)及任何允许列表。参阅[机器学习 pickle 和 Fickling 说明](../../AI/keras-model-deserialization-rce-and-gadget-hunting.md#ml-pickle-import-allowlisting-for-aiml-models-fickling)。被动枚举期间绝不能加载或解包模型。

### <span class="translation-source-anchor" id="sudo-run-expression-parsing-of-stored-input"></span>通过 sudo 运行的存储输入表达式解析

即使是通过 sudo 以 root 身份运行的固定 Python 脚本，也可能会对低权限用户能够存入应用程序数据库的文本求值。在 TensorFlow 中，调用 `preprocess_input_exprs_arg_string(value, safe=False)` 会选择 `eval` 路径；[TensorFlow 的安全公告](https://github.com/tensorflow/tensorflow/security/advisories/GHSA-75c9-jrh4-79mc)介绍了不安全的解析器，以及对其命令行调用方的修复。即使该命令行调用方已打补丁，应用程序中显式调用 `safe=False` 的代码仍需单独审查。检查有效的 sudo 规则、谁能修改确切的输入行、过滤或评分是否会让该行到达此调用，以及已安装函数的行为。TensorFlow 版本、sudo 授权或硬编码的模型文件，单独来看都不能证明这条链路成立。被动检查脚本和数据流；枚举期间不要运行特权辅助程序，也不要提交测试表达式。

### <span class="translation-source-anchor" id="sudo-allowed-needrestart-configuration"></span>sudo 允许的 needrestart 配置

`needrestart -c` 会加载调用者指定的 Perl 配置文件并执行其内容。如果 `sudo -l` 允许以 root 身份运行 `needrestart`，且参数规则允许使用 `-c`，同时调用者能在可写位置选择一个可读取的配置文件，那么这项权限可能导致以 root 身份执行代码。请核对 sudo 规则中确切的运行身份和参数限制；仅允许固定参数列表的规则可能会阻断这条路径。这与 needrestart 的解释器扫描漏洞是两回事：更新软件包或禁用 `interpscan`，并不能使不受限制的 root `-c` 授权变得安全。<sup>[[2]](#references)[[18]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-run-python-imports-under-another-account"></span>以其他账户身份通过 Sudo 运行 Python 导入

固定的 Python 入口点仍可能导入调用者能够编辑或替换的模块，包括 sudo 以**非 root**服务用户身份运行脚本的情况。对于字面上的 `from utils import status`，请检查本地的 `utils/__init__.py` 和 `utils/status.py`，以及软件包目录的权限。在将可写文件视为代码执行路径之前，请确认脚本的导入路径、sudo 允许的确切参数，以及相关操作是否会执行到该导入语句。枚举期间检查文件及权限，但不要导入或运行脚本。<sup>[[2]](#references)[[3]](#references)</sup>

对于针对 `python3 /absolute/script.py` 的精确 sudo 规则，脚本只需可读；不需要有可执行权限或 shebang。也要检查**缺失**的本地模块：如果脚本导入的模块，其文件名可以在调用者可写的脚本目录中创建，Python 可能会以 RunAs 身份加载该文件。请确认实际生效的 sudo 规则、解释器实际使用的[模块搜索路径](https://docs.python.org/3/library/sys_path_init.html)、模块是否为内置或冻结模块，以及是否会执行到该导入语句。直接针对脚本的 sudo 规则，对可执行位和 shebang 的要求不同。如果单独的包装程序会把调用者提供的令牌追加到 `sudo -u account` 之后，也需要审查参数的传递过程：这些令牌中另一个 `-u` 只有在被调用的 sudo 策略允许最终身份时才有影响。仅凭静态字符串无法证明这两种路径中的任何一种。

### <span class="translation-source-anchor" id="sudo-run-apache-with-a-caller-controlled-configuration"></span>以 Sudo 运行 Apache 并使用调用者可控的配置

如果 sudo 规则允许以特权身份调用 `apachectl`、`apache2ctl` 或 `httpd`，并允许使用调用者可控的 `-f` 配置文件，请检查该文件及其父目录的权限。Apache 的 [`LoadModule`](https://httpd.apache.org/docs/2.4/mod/mod_so.html#loadmodule) 指令接受模块名，后接**模块文件名**；[`LoadFile`](https://httpd.apache.org/docs/2.4/mod/mod_so.html#loadfile) 也会加载文件。[`Include` 和 `IncludeOptional`](https://httpd.apache.org/docs/2.4/mod/core.html#include) 可以扩展配置，也可能通过错误信息暴露文件内容。自定义包装程序可能会校验这些路径、降权或限制参数，因此仅发现可写配置文件意味着值得进一步审查，并不能证明可以执行代码。得出结论前，请检查路径规范化、符号链接和指令解析方式。

### <span class="translation-source-anchor" id="sudo-run-nginx-with-a-caller-controlled-configuration"></span>以 Sudo 运行 nginx 并使用调用者可控的配置

不受限制且能够以 root 权限运行的 `nginx` 规则，可能允许使用 [`-c` 选择其他配置](https://nginx.org/en/docs/switches.html)。请检查 sudo 的确切参数和排除项、调用者是否能够提供配置，以及由此产生的主进程或工作进程是否仍能访问受保护路径。选择 `root` 并启用 `autoindex`，可能通过新监听器暴露文件；[`dav_methods PUT`](https://nginx.org/en/docs/http/ngx_http_dav_module.html) 可能提供特权文件写入路径， 但 DAV 模块默认并未构建；必须检查该模块是否存在、监听器是否可访问、文件权限以及临时文件的处理方式。[`error_log` 指令](https://nginx.org/en/docs/ngx_core_module.html#error_log)也可以指定一个文件作为目标；将日志写入敏感配置文件（例如 `/etc/ld.so.preload`）， 在形成提权路径之前，需要有实际具备特权的写入进程，并且日志记录内容可控。`sudo -l` 中突出显示的可执行文件只是审查线索，并不能证明这些路径中的任何一种可行。被动枚举不应启动或重新配置 nginx。

### <span class="translation-source-anchor" id="pattern-comparison-in-privileged-bash-prompts"></span>特权 Bash 提示中的模式比较

当 sudo 允许执行的 Bash 脚本读取调用者提供的值，并使用 `[[ "$expected" == $entered ]]` 对其进行检查时，Bash 会将未加引号的右操作数解释为模式。因此，无需知道预期值，通配符也可能满足该比较。给操作数加引号（`[[ "$expected" == "$entered" ]]`）即可进行字面字符串比较。检查确切的 sudo 规则、提示是否可触达，以及脚本在比较后会执行什么操作；仅凭语法无法证明存在可利用的路径。枚举时避免打印预期值。请参阅 [Bash 条件结构参考](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html)。

### <span class="translation-source-anchor" id="sudo-run-helpers-that-download-and-execute-a-file"></span>通过 sudo 运行、用于下载并执行文件的辅助程序

如果某个自定义辅助程序接受调用者指定的 URL、将响应写入磁盘，随后再用解释器或 shell 执行该文件，那么对其授予不受限制且具备 root 权限的 sudo 权限，就值得进行数据流审查。[Sudoers 允许命令条目未列出参数时传入任意参数](https://man7.org/linux/man-pages/man5/sudoers.5.html)；固定的可执行文件路径并不能限制参数所能指定的内容。确认已安装辅助程序中的实际 URL 验证逻辑、输出路径、成功分支以及后续执行操作。仅有匹配的 libcurl 导入项或可打印字符串，并不能证明这条链路成立。

即使输出文件名固定，只要辅助程序使用**位于调用者可控工作目录中的相对路径**，写入与执行之间仍可能被替换。重命名或替换 root 所有的文件，取决于目录的写入/搜索权限以及任何粘滞位限制，而不只是文件自身的权限模式；请参阅 [`rename(2)`](https://man7.org/linux/man-pages/man2/rename.2.html)。检查辅助程序之后是重新打开该路径，还是使用已打开的文件描述符，以及写入前是否切换到可信目录。被动检查 sudo 策略、辅助程序和目录元数据；枚举期间不要调用特权下载操作，也不要尝试竞态。

以 root 权限通过 sudo 运行的下载辅助程序，在构造类似 `curl <caller input> -o <fixed output>` 的 Bash 命令字符串时，也可能暴露**参数**注入问题。即使过滤器拒绝空白字符，仍然无法防止 [Bash 花括号展开](https://www.gnu.org/software/bash/manual/html_node/Brace-Expansion.html)：未加引号、以逗号分隔的元素可能会变成多个 curl 参数。如果输入在固定的 `-o` 之前传给 curl，那么调用者提供的输出选项可能会指定第一个 URL 的目标位置，且操作身份为辅助程序的身份；[curl 会按顺序将输出选项与 URL 关联](https://curl.se/docs/manpage.html#-o)。确认确切的 shell、引号处理、输入验证、实际生效的 sudo 规则、curl 参数顺序及支持的 URL 方案，以及调用者是否能控制获取到的字节或读取结果。PyInstaller 打包的可执行文件可能包含 Python 应用逻辑，但仅凭其打包标记或 `curl` 字符串，并不能证明存在这条数据流。在获得授权的情况下审查范围有限的离线副本；常规枚举不应运行辅助程序或获取攻击者选择的数据。

一个以 root 身份运行的 sudo shell 脚本调用 [`mktemp -u` / `--dry-run`](https://www.gnu.org/software/coreutils/manual/html_node/mktemp-invocation.html) 时，只会选择一个未使用的名称；它**不会**创建文件。如果脚本随后在其他用户能够影响的目录中创建该名称，接着重新打开该文件，并将其内容追加到受保护的目标位置（例如 root 的 `authorized_keys`），则应检查是否存在临时文件竞争条件。确认确切的 sudo 规则、目录和文件的所有权、创建与重新打开的顺序、内核保护措施，以及特权写入是否确实使用了攻击者控制的字节。单凭 `mktemp -u` 字符串或可写的 `/tmp` 并不能证明存在竞争条件。检查脚本和路径元数据，但不要在枚举期间运行脚本或与其临时文件进行竞争。

## <span class="translation-source-anchor" id="defensive-notes"></span>防御建议

- 避免通过 sudo 授予解释器或交互式编辑器权限。<sup>[[1]](#references)</sup>
- 不要授予 `tee` 等通用文件写入工具不受限制的操作数。应使用由 root 所有的包装程序，指定固定目标并拒绝调用者控制的路径。<sup>[[2]](#references)</sup>
- 优先使用由 root 所有的固定包装程序，只执行一项范围明确的管理操作。<sup>[[1]](#references)[[2]](#references)</sup>
- 如果无法避免使用解释器，应限制确切的脚本路径，并禁止用户控制的参数、可写的导入路径、`PYTHONPATH` 以及不安全的环境变量保留。<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- 如果必须编辑文件，应限制确切的文件路径，并考虑使用 `sudoedit`，同时确保 sudo 版本已打补丁且严格处理环境变量。<sup>[[1]](#references)[[2]](#references)</sup>
- 检查 `SETENV`、`env_keep`、可写的工作目录、可写的模块/导入路径、`NOEXEC`、`use_pty` 和日志记录，但不要将它们视为完整的沙箱。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [sudo(8) — Linux 手册页](https://man7.org/linux/man-pages/man8/sudo.8.html)
- [2] [sudoers(5) — Linux 手册页](https://man7.org/linux/man-pages/man5/sudoers.5.html)
- [3] [命令行与环境 — Python 文档](https://docs.python.org/3/using/cmdline.html)
- [4] [os — 操作系统杂项接口 — Python 文档](https://docs.python.org/3/library/os.html)
- [5] [perlrun — 如何执行 Perl 解释器](https://perldoc.perl.org/perlrun)
- [6] [exec — Perl 文档](https://perldoc.perl.org/functions/exec)
- [7] [Ruby 命令行选项](https://ruby-doc.org/3.4/ruby/options_md.html)
- [8] [Kernel — Ruby 文档](https://ruby-doc.org/3.4/Kernel.html)
- [9] [命令行 API — Node.js 文档](https://nodejs.org/api/cli.html)
- [10] [子进程 — Node.js 文档](https://nodejs.org/api/child_process.html)
- [11] [Lua 5.4 lua 手册页](https://www.lua.org/manual/5.4/lua.html)
- [12] [GNU nano 文本编辑器](https://nano-editor.org/manual.html)
- [13] [Vim：usr_21.txt](https://vimhelp.org/usr_21.txt.html)
- [14] [less(1) — Linux 手册页](https://man7.org/linux/man-pages/man1/less.1.html)
- [15] [重定向 — Bash 参考手册](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [16] [Python 3.9.23–3.13.4 安全版本](https://discuss.python.org/t/python-3-13-4-3-12-11-3-11-13-3-10-18-and-3-9-23-are-now-available/94367)
- [17] [tarfile 解压过滤器 — Python 文档](https://docs.python.org/3/library/tarfile.html#extraction-filters)
- [18] [needrestart 配置选项与评估 — 上游源代码](https://github.com/liske/needrestart/blob/master/needrestart)
- [19] [needrestart 命令行为 — GTFOBins](https://gtfobins.org/gtfobins/needrestart/)
- [20] [iptables-save(8) — netfilter 手册页](https://www.man7.org/linux/man-pages/man8/iptables-save.8.html)
- [21] [iptables-extensions(8)：comment 匹配 — netfilter 手册页](https://www.man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [22] [简单命令展开 — Bash 参考手册](https://www.gnu.org/s/bash/manual/html_node/Simple-Command-Expansion.html)
- [23] [Forge 编译器选项 — Foundry 文档](https://getfoundry.sh/forge/reference/forge-inspect/)
- [24] [Forge 展平 — Foundry 文档](https://getfoundry.sh/forge/reference/forge-flatten/)
- [25] [pacman(8) — Arch 手册页](https://man.archlinux.org/man/pacman.8.en)
- [26] [PKGBUILD(5) 安装脚本 — Arch 手册页](https://man.archlinux.org/man/core/pacman/PKGBUILD.5.en)
- [27] [Volexity — VerdantBamboo：防火墙中的又一个 BRICKSTORM](https://www.volexity.com/blog/2026/06/04/verdantbamboo-just-another-brickstorm-in-the-firewall/)
- [28] [GNU Coreutils — `tee`：将输出重定向到多个文件或进程](https://www.gnu.org/software/coreutils/manual/html_node/tee-invocation.html)

{{#include ../../banners/hacktricks-training.md}}
