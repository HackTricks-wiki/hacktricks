# <span class="translation-source-anchor" id="cron-jobs-and-systemd-timers"></span>Cron 任务与 Systemd 定时器

{{#include ../../banners/hacktricks-training.md}}

计划任务运行时使用的身份和环境可能与当前 shell 不同。枚举 cron、`at`、anacron 和 systemd 定时器，然后沿着每个计划命令检查其脚本、导入项、工作目录和可写输入。

## <span class="translation-source-anchor" id="enumerate-schedules"></span>枚举计划任务

```bash
crontab -l 2>/dev/null
ls -la /etc/crontab /etc/cron.* /var/spool/cron* 2>/dev/null
atq 2>/dev/null
systemctl list-timers --all 2>/dev/null
```

系统 crontab 通常包含用户字段；用户自己的 crontab 则没有。检查实际调度器生效的 PATH 和环境。`run-parts --test /etc/cron.daily` 可显示此主机上会选中哪些文件名。控制字符可能会让条目在粗略查看的输出中隐匿，因此当计划任务看起来可疑时，请使用 `cat -A` 或 `sed -n l`。

## <span class="translation-source-anchor" id="trace-privileged-file-and-command-resolution"></span>追踪特权文件和命令的解析过程

```bash
systemctl cat <name>.timer <name>.service
systemctl show <name>.service -p User -p ExecStart -p EnvironmentFiles -p WorkingDirectory
namei -l /path/to/scheduled/script
```

检查可写脚本链、`EnvironmentFile=` 路径、drop-in 配置、符号链接、相对命令、通配符展开，以及由特权任务复制或执行的二进制文件。定时器可能通过其 `Unit=` 设置激活一个名称不同的服务。[PATH](../linux-basics/linux-environment-variables.md#path)、[通配符](../interesting-files-permissions/wildcards-spare-tricks.md) 和 [文件链接](../main-system-information/filesystem-links-and-file-descriptors.md) 页面介绍了主要原语。

对于由 root 定期运行的 `chkrootkit` 脚本，请检查已安装的源码中是否存在旧版 [slapper 循环引号缺陷 (CVE-2014-0476)](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2014-0476)：在检查 `SLAPPER_FILES` 临时路径后，未加引号的 `file_port=$file_port $i` 可能会执行该文件。核实实际脚本或供应商补丁、root 计划任务、低权限用户对确切临时路径的写入权限、该路径的可执行状态以及挂载策略。仅凭版本字符串或存在 `chkrootkit` 并不能证明这条路径成立；被动审查期间不要创建或运行临时文件。

当定时器的 root 服务运行 `systemctl restart <other>.service` 时，再多追踪一跳单元关系：重启的单元可能会调用一个 shell，而其脚本可被低权限用户写入。确认实际生效的 `User=`、`DynamicUser=`、`RootDirectory=`/`RootImage=`、确切的 `ExecStart=` 参数，以及脚本和其父路径的权限。可写脚本只是一个待查对象，除非定时器和重启后的服务在该执行上下文中处于活动状态；检查单元属性时不要重启任何一个服务。

如果高权限作业通过主机名获取脚本并将响应交给 shell，请检查该主机名的解析由谁控制，以及远程脚本本身。可写的 `/etc/hosts` 文件（包括通过组或 ACL 获得的写入权限）可能会重定向作业在本地解析的名称；只有当实际计划命令运行 `curl` 的响应，且作业使用了受影响的解析器路径时，该响应才会成为跨用户执行路径。核实作业的运行身份、确切 URL 和 shell 管道、生效的代理/DNS 行为，以及文件和父目录的权限。hosts 文件可写本身只是审查线索，并不能证明存在特权使用者。检查计划任务和元数据；枚举期间不要更改映射，也不要获取脚本。

即使下载的内容从未被直接执行，特权计划任务中的 `wget` 获取操作仍然构成独立的文件写入边界。[GNU Wget 1.18 更改了 HTTP 到 FTP 重定向时的默认文件名处理方式，以修复 CVE-2016-4971](https://lists.gnu.org/archive/html/info-gnu/2016-06/msg00004.html)；较早的受影响版本可能会使用重定向后的 FTP 文件名， 而 `--trust-server-names` 会明确请求采用这种行为。如果较低信任级别的一方控制 HTTP 响应和 FTP 资源，请检查任务是否会跟随该重定向、实际使用的 Wget 构建版本或供应商回移补丁、输出选项、运行身份、工作目录， 以及目标文件名是否可能成为启动文件。[Wget 会加载 `WGETRC` 或 `$HOME/.wgetrc`](https://www.gnu.org/software/wget/manual/html_node/Wgetrc-Location.html)， 而[其设置可以指定 POST 数据源或输出路径](https://www.gnu.org/software/wget/manual/html_node/Wgetrc-Commands.html)；后续的特权获取操作是造成任何信息泄露或写入的另一项必要条件。只有当调用方确实能提供任务所请求的 URL 时，通过 `authbind` 访问低位端口才相关。被动检查配置和日志，不要提供重定向，也不要运行任务。[通过 `disk` 组直接访问原始块设备](../user-information/interesting-groups-linux-pe/README.md#disk-group)与此网络获取路径无关。

脚本和数据文件都要追查。计划模拟或编排工具可能会读取定义待启动进程的 YAML 文件；如果低权限用户能够编辑该文件，而任务以另一账户身份运行，那么这些数据就可能变成以任务身份执行的命令。在将可写 YAML 文件视为执行路径之前，请核实确切的计划命令、有效用户、文件路径、解析器语义以及写入权限（包括父目录的权限）。被动排查时，只需读取计划和文件元数据；枚举期间不要运行任务，也不要修改其输入。

如果高权限任务运行 `ssh -F` 并使用低权限用户可替换的文件，那么 SSH 客户端配置也属于可执行输入。OpenSSH 的[`ProxyCommand`](https://man.openbsd.org/ssh_config#ProxyCommand)会通过客户端的 shell 执行本地命令，而 `Host`/`Match` 和更早出现的选项会决定该指令是否生效。在将其认定为跨用户执行路径之前，请核对确切的计划 SSH 调用、运行身份、所选配置路径、目录和文件的写入权限，以及选项的实际生效顺序。检查这些记录时，不要运行任务，也不要以特权账户加载不可信配置。

如果低权限用户控制目标 SSH 服务，那么计划任务先运行 `scp`、再通过 `ssh` 执行已复制脚本的情况，还需要额外审查一次信任边界。如果该服务能将连接转发到另一台主机，特权客户端可能会向非预期端点进行身份验证；[`StrictHostKeyChecking no`](https://man.openbsd.org/ssh_config#StrictHostKeyChecking) 会削弱对主机密钥变更的防护， 但仍受 OpenSSH 其他限制及每个主机的有效选项约束。确认任务的运行身份、实际目标和身份验证方式、远程命令的有效身份，以及被重定向的主机上相同目标路径是否可写或已存在。要执行较旧的文件或攻击者控制的文件，还必须满足复制未能成功或未能覆盖该路径**并且**包装脚本继续执行 SSH 命令这两个条件；[Bash 的 `errexit`](https://www.gnu.org/software/bash/manual/html_node/The-Set-Builtin.html)和显式状态处理会影响这一执行流程。仅凭薄弱的主机密钥设置、可见的 `sshpass` 进程或可写的临时目录，并不能证明存在这条攻击链。检查计划、脚本、SSH 配置和文件元数据；枚举期间不要重定向服务或触发任务。

特权应用调度器可能从数据库行而非可写文件中获取任务。例如，调用 Laravel [`php artisan schedule:run`](https://laravel.com/docs/9.x/scheduling#running-the-scheduler) 的 root 定时任务可以执行会读取任务行的应用程序代码。如果低权限账户可以写入包含本地路径名的行， 且计划回调以 root 身份调用 PHP 的 [`file_get_contents`](https://www.php.net/manual/en/function.file-get-contents.php)，并将返回的内容发送到由该行指定的 webhook，那么这就是一条特权文件泄露路径。核实 cron 任务的运行身份、实际调度回调及从行数据到路径的数据流、数据库写入授权、读取行后的验证，以及出站目标。可读取的应用程序 `.env` 文件只能作为凭据线索；表单验证或单独一个数据库密码，都不能证明对数据行的控制权或数据泄露。被动检查调度配置、代码和凭据文件权限；枚举期间不要查询数据库或调度任务。

事件驱动的 `incron` 任务也应进行同样的审查：[incrontab 条目](https://manpages.debian.org/testing/incron/incrontab.5.en.html)会将受监视路径和事件与命令关联起来，并以表格所有者的身份运行该命令。当应用程序跟随来自可写目录的链接，并将攻击者控制的文本写入受监视目标时，低权限用户可能间接影响受监视文件。核实实际表格所有者、事件、目标及其上级目录的权限、应用程序跟随链接的行为，以及这些文本如何转化为命令参数。尤其是，[GNU Mailutils 的 `mail` 接受 `--exec` 选项](https://mailutils.org/manual/html_node/Invoking-Mail.html)，其[shell 转义命令](https://mailutils.org/manual/html_node/Shell-Escapes.html)可以运行程序；传递给该实现的、不可信且作为独立选项传入的字段，可能导致命令执行。其他 `mail` 实现，或带引号且固定的参数边界，行为可能不同。检查调度配置、应用程序代码和文件元数据；枚举期间不要修改受监视文件或触发任务。

受监视日志也可能通过辅助脚本跨越用户权限边界。如果低权限账户可以写入日志，而 `incron` 所有者从中读取字段并将其放入新的 [`sh -c` 命令字符串](https://pubs.opengroup.org/onlinepubs/9699919799/utilities/sh.html)，那么该字段会在所有者的身份下再次由 shell 解析。检查确切的受监视事件、日志及其父目录权限、辅助脚本路径、日志字段的转换方式，以及是否会执行最终命令。仅凭可写日志和 `incron` 条目不足以证明数据流；被动枚举期间不要写入触发内容或运行辅助脚本。

证书续期任务也可能跨越同样的权限边界。特权辅助程序可能从低权限用户可写目录中的证书读取 X.509 主题，并将其通用名称插入新的 `bash -c` 命令字符串。[OpenSSL 可以显示证书主题并检查其有效期](https://docs.openssl.org/3.3/man1/openssl-x509/)；[Bash 会将 `-c` 字符串解析为 shell 输入](https://www.gnu.org/software/bash/manual/html_node/Invoking-Bash.html)， 因此，在外层脚本中给变量加引号，并不能保护它免受第二次解析。在认定为命令注入之前，先确认调度任务的运行身份、确切输入路径及写入权限、续期分支，以及流向 `bash -c` 的数据流。被动检查脚本和证书元数据；枚举期间不要触发续期。

同样的二次解析也可能发生在特权调度任务从低权限用户的归档文件或软件包中提取名称，并通过管道传给 `xargs -I`，以便将其插入 `sh -c` 命令字符串时。[GNU `xargs -I` 会替换初始参数中的占位符](https://www.gnu.org/software/findutils/manual/html_node/find_html/xargs-options.html)，而 [`sh -c` 会解析其命令字符串](https://pubs.opengroup.org/onlinepubs/9699919799/utilities/sh.html)。即使外层脚本给提取出的名称加了引号，也不能保证之后插入的 shell 程序是安全的。核实任务的运行身份、确切接受的输入路径及写入权限、归档文件的验证方式和分支条件，以及从名称到 shell 的数据流。可写上传目录或 `xargs` 调用本身都只能作为线索；枚举期间检查调度配置、脚本和路径元数据，不要提交软件包或运行任务。

定时字体或图像导入器也可能信任调用方提供的归档文件中的*内部*名称，即使上传文件的外层文件名受到限制。FontForge 已在其[针对 CVE-2024-25081 和 CVE-2024-25082 的上游修复](https://github.com/fontforge/fontforge/pull/5367)中修复了归档成员名称导致的命令注入问题。请确认高权限作业确实会打开来自低权限可写路径的归档文件、作业的运行身份、确切的 FontForge 构建版本或供应商回移补丁，以及归档处理代码路径。仅凭版本字符串或允许的上传后缀，无法证明代码会被执行。检查计划任务、路径权限和构建元数据；枚举期间不要导入不可信归档文件。

当自定义脚本将远程 TLS 证书主题视为本地文件名时，定时网络扫描器可能跨越另一道边界。[Nmap NSE 运行所选脚本时不提供沙箱](https://nmap.org/book/nse-usage.html)， 因此应检查实际脚本，以及它是否会在未进行路径包含性检查的情况下，将不可信的主题字段拼接到数据目录路径中。要泄露文件，必须有扫描器计划扫描的目标、一个解析后指向扫描器运行身份可读取文件的路径，以及一个会交付给低权限读取者的报告或日志。证书字段或已安装的扫描器本身都不能证明这条链路；应检查计划任务、脚本、路径解析和报告目的地，枚举期间不要扫描新目标。

如果高权限 cron 命令将 shell 通配符（例如 `/path/to/tasks/*.yml`）传给 Ansible 运行器，即使现有的所有 playbook 都是只读的，也应检查目录权限。对通配符所匹配目录具有写入和搜索权限的用户，可能能够创建另一个匹配的 playbook。[Ansible playbook 定义了由运行器执行的任务](https://docs.ansible.com/projects/ansible/latest/cli/ansible-playbook.html)， 但自定义包装程序可能会筛选路径或使用不同的身份：在将该目录视为执行路径之前，应核实其行为、实际的 cron 用户、shell 展开、ACL、粘滞位和挂载策略。静态检查元数据和包装程序；枚举期间不要运行计划任务。

高权限 cron 包装程序可能会展开通配符，然后将上传目录中的文件名传给 Perl 辅助程序。Perl 的 [`<>` 菱形运算符使用双参数 `open`](https://perldoc.perl.org/perlop#The-Null-Filehandle)，因此，如果某个匹配的文件名被解释为管道命令，就可能以辅助程序的身份执行；[`<<>>` 会将参数视为字面文件名](https://perldoc.perl.org/perlop#The-Null-Filehandle)。请确认计划任务的运行身份、包装程序的工作目录和通配符、辅助程序实际如何处理 `@ARGV`、文件名限制，以及低权限用户能否通过文件系统权限或经身份验证的上传服务放置匹配的名称。仅有一条 cron 配置、一个 Perl 脚本或一个可写的 FTP 目录，都不足以证明完整的攻击链。检查源代码和元数据；枚举期间不要提交特制文件名，也不要运行该作业。

即使 cron 脚本是只读的，如果计划任务账户按路径名运行该脚本，而低权限用户可以写入并遍历其非粘滞的父目录，该脚本仍可被替换。检查计划任务的运行身份、路径中的每一级、目录粘滞位、ACL 和挂载策略；仅审查元数据，不要移动文件或运行作业。

高权限 PHP cron 包装程序可能会调用一个尚不存在的辅助程序。如果它通过固定的绝对路径调用 PHP [`exec()`](https://www.php.net/manual/en/function.exec.php)，那么能够在该路径的父目录中创建同名文件的低权限用户，可能控制后续运行时执行的内容。请确认 cron 条目确实以更高权限身份运行该包装程序、确切的命令字符串和 PHP 执行策略、辅助程序目录的写入和搜索权限、符号链接和粘滞位行为，以及辅助程序路径是否仍不存在。可写目录或缺失的辅助程序本身只能作为线索；应检查计划任务、源代码和路径元数据，不要创建辅助程序或触发任务。

计划任务也可能使用 `find` 查找输入脚本，并将每个脚本交给解释器。例如，[gnuplot 的 `system()` 函数会调用 shell](https://gnuplot.sourceforge.net/docs_6.0/gnuplot.pdf)，因此，特权任务若对低权限用户可写目录中的每个 `*.plt` 文件运行 `gnuplot`，就可能以该任务的身份执行命令。[目录的读取权限决定能否列出目录内容，而写入和搜索（`x`）权限决定能否创建和访问已知名称](https://www.gnu.org/software/coreutils/manual/html_node/Mode-Structure.html)；即使 `ls` 无法列出目录，也要检查写入和搜索权限。应关联核实确切的调度器身份和命令、解释器的行为、所选文件模式以及目录权限；仅有可写目录或已安装的解释器，并不能证明存在提权途径。私有计划任务和短时运行的任务可能需要经授权观察事件，因为单次进程快照可能会遗漏它们。

对于特权 PHP 任务，应将字面上的 `include`/`require` 语句作为可执行脚本链的一部分进行检查。[PHP 会执行所包含的文件](https://www.php.net/manual/en/function.include.php)， 因此，即使主脚本是只读的，组可写的被包含 `.php` 文件仍可用任务的身份运行代码。核实计划任务的身份、有效的包含路径解析结果、文件和目录权限，以及任务是否实际运行；注释中的示例 cron 行只能作为线索。同样的审查也适用于以 `-S` 和 `-t <document-root>` 启动的 root 所有 PHP [内置服务器](https://www.php.net/commandline.webserver)：即使监听地址仅为环回地址，本地请求仍可能执行应用程序的 PHP 代码。枚举期间检查进程和源代码，不要调用任何一个触发条件。

特权 PHP 任务也可能通过**数据文件**跨越权限边界：如果低权限用户能够更改传递给 [`unserialize()`](https://www.php.net/manual/en/function.unserialize.php) 的确切文件， PHP 在还原对象时可能会调用已加载类的 `__wakeup()` 或 `__unserialize()` 方法。检查任务的有效身份、文件及其上级目录的权限、已加载的类，以及实际的方法副作用，例如由属性指定的文件写入操作。可写日志或单独调用 `unserialize()` 都不足以证明存在可利用的途径。枚举期间检查源代码和元数据，不要写入序列化输入或运行任务。

root 的 cron 任务可能调用 PHP 应用程序的**CLI 页面运行器**，而不是 Web 服务器。沿着运行器选定的文档根目录和 URI，追踪到实际的 PHP 入口点；如果 Web 服务账户可以写入该入口点，那么即使运行器和 cron 包装脚本都是只读的，计划执行的 CLI 请求仍可能以 root 身份运行被篡改的代码。确认调度器身份、URI 到文件的确切解析结果、有效的文件及其上级目录权限，以及入口点本身是否受到完整性检查保护。枚举期间检查源代码和元数据，不要调用运行器或更改页面。

如果计划任务或其他用户从共享工作目录启动了 `ipython` 进程，应检查其启动文件。[IPython 的安全版本说明](https://ipython.readthedocs.io/en/8.25.0/whatsnew/version8.html#ipython-8-0-1-cve-2022-21699)解释称，在修复 CVE-2022-21699 之前，受影响的构建版本会在当前目录中搜索配置文件和配置， 其中包括 `profile_default/startup` 中的代码。应关联核实实际安装的构建版本或供应商补丁、命令的工作目录、高权限进程的身份，以及低权限用户是否能够写入并搜索确切的启动路径。已安装的 `ipython`、可写目录或单独的版本字符串，都不能证明另一个身份会在该处加载文件。检查计划任务和路径元数据，不要启动权限更高的解释器。

对于会调用自定义本机扩展中函数的特权 PHP 服务器，在检查扩展之前，先追踪服务的 PHP SAPI 及其生效的 `php.ini` 和扫描到的 `.ini` 文件。[PHP 会在启动时加载已配置的 `extension` 库](https://www.php.net/manual/en/ini.core.php)，而且[CLI 和 Web SAPI 可能使用不同的配置文件](https://www.php.net/manual/en/configuration.file.php)。因此，可访问的登录表单或本地监听器可能会将用户控制的字符串传入以服务身份运行的编译代码。记录单元的 `User=`、`ExecStart=`、工作目录、实际扩展路径以及调用方可控制的参数；仅仅存在 `.so` 文件或回环套接字，并不能证明存在内存破坏漏洞。应单独分析任何自定义解析器，而不是在被动枚举期间发送探测数据。

如果特权包装程序按路径名对脚本进行哈希计算，随后又再次打开该路径名来执行，那么该摘要只认证首次打开时读取的对象。如果低权限用户能够在两次打开之间替换脚本的目录项，那么即使原始脚本文件归 root 所有，之后执行时也可能解析到另一个对象。FIFO 可以延长检查阶段，但这一攻击路径取决于可替换的父目录权限、是否实际分别打开两次、计划任务的运行身份、粘滞位和挂载规则，以及时机。将包装程序和 `namei -l` 输出作为被动线索进行检查；校验和成功本身并不能证明后续的路径名受到保护。

特权备份任务也可能在不执行攻击者提供的命令的情况下**泄露**数据。追踪低权限用户能否创建任务会读取的控制文件、任务随后是否打开受保护的源（例如 `/etc/shadow`），以及结果是否会发送到攻击者选择的 URL 或可读取的输出位置。在将其认定为泄露路径之前，应确认以上三个环节。同一脚本中的固定 shell 命令本身并不会使该控制文件成为 shell 注入输入。检查脚本和文件权限；枚举期间不要运行任务，也不要植入控制文件。

如果特权计划任务运行 `curl -K FILE` 或 `curl --config FILE`，[curl 会将该文件中的选项视为命令行参数](https://curl.se/docs/manpage.html)。如果低权限用户能在 curl 读取该文件时控制确切的文件内容，就可能影响请求的 URL、本地文件输入或输出路径。在声称存在受保护读写路径之前，应确认任务的有效身份、文件及其祖先目录的写入权限、其他任务替换该文件的时机，以及配置选项与固定命令行选项的交互方式。可写的配置路径或可见的 `-K` 标志本身不能证明所选选项会生效；被动枚举期间应检查计划任务和元数据，不要运行任务或获取 URL。

如果 cron 条目调用辅助脚本，也要检查该辅助脚本的工作目录和归档命令。对其他用户可写目录使用未加引号的通配符，可能会让文件名变成归档程序选项；GNU tar 的 checkpoint 操作就是一个例子。在声称存在跨用户命令执行路径之前，应确认计划任务的运行身份、可写输入目录、确切的归档程序及其选项，以及 `--` 是否终止了选项解析。参见[通配符和 tar 的行为](../interesting-files-permissions/wildcards-spare-tricks.md)。

当特权辅助程序运行 `cd INPUT_DIR; tar ... *`，却不检查 `cd` 是否成功时，可能导致单独的备份文件泄露。如果权限较低的用户可以删除或替换 `INPUT_DIR`，那么 `cd` 失败后，shell 可能仍停留在先前的目录中，后续归档命令便可能读取该目录。核实任务的初始工作目录、实际的 `cd` 失败路径、脚本是否会退出或使用 `&&`、归档工具的确切选项，以及权限较低的用户能否读取输出归档。输入目录可写或归档可读，单独来看都只是调查线索；应检查辅助程序和路径权限，但不要更改正在运行的任务。

定时执行的程序可能只是将 shell 脚本隐藏起来，并未消除信任边界：[SHc](https://github.com/neurobin/shc) 会将加密的脚本文本封装在原生二进制文件中，并在运行时通过 shell 执行。`.sh.x` 后缀或不透明的 ELF 文件只能作为审查线索。要评估文件名选项注入，需确认特权调度任务的身份、辅助程序的实际工作目录和命令、权限较低的用户能否在该目录中创建匹配名称的文件， 以及未加引号的 glob 是否会传递给 `rsync` 等命令，且没有选项边界。只有在使用了确切的命令路径时，[`rsync` 远程 shell 选项](../interesting-files-permissions/wildcards-spare-tricks.md#rsync)才相关。如果 `/proc` 可见性受限或静态解密失败，就无法确定命令；不要仅为对其分类而运行特权辅助程序。

进程命令行文本也是传入特权辅助程序的另一种不可信输入。权限较低的用户可以将进程标题或 `argv[0]` 设为与 `pgrep -f` 匹配的值；名称匹配并不能验证可执行文件或其所有者的身份。如果以 root 身份运行的脚本捕获该文本，将其中一部分改写为 `apache2ctl`/`httpd` 的参数，并在没有固定参数数组的情况下执行结果，攻击者选择的选项就可能指定不同的配置目录或错误日志。Apache 配置解析可能会加载模块或调用已配置的辅助程序，因此枚举时不要以 root 身份验证不可信配置。检查调度任务的所有者、确切的辅助程序、进程身份，以及数据到参数的传递路径；除非另有证据证明可执行 shell 元字符，否则这属于选项/配置注入。

以 root 身份运行的解析器若将不可信文本传入 Bash 算术运算，就可能执行该文本中的命令替换。[权限提升指南](../linux-basics/linux-privilege-escalation/README.md#bash-arithmetic-expansion-injection-in-cron-log-parsers)提供了一个完整示例。在认定所有算术表达式都可被利用之前，先确认输入来源和解析命令。

对于解析应用程序日志的特权任务，应追踪不可信字段在首次解析之后的流向。权限较低的账户可能通过当前进程组写入日志，或影响其中记录的请求字段；日志记录随后可能指定一个图像，而该图像的元数据又会成为用于打开 XML 文件的第二个路径名。检查任务的有效身份、实际日志写入权限、分隔符处理方式、规范路径限制，以及所选 XML 是否由攻击者控制。如果实体扩展后的结果会写入权限较低的用户可读的输出，外部实体扩展就可能使这第二次读取造成特权文件泄露。[Java XML 处理安全指南](https://docs.oracle.com/en/java/javase/17/security/java-api-xml-processing-jaxp-security-guide.html)介绍了控制外部 DTD/实体访问的方法；请检查已安装的解析器及其生效设置。仅凭日志或 XML 文件可写还只是调查线索。应审查代码和元数据，不要在枚举过程中向定时解析器提供输入。

还应检查会从其他用户的 Git 仓库中生成文件的特权任务。脚本可能使用 `git ls-tree` 和 `git cat-file`，而不是 `git checkout`，但在将攻击者控制的树路径与暂存目录拼接时，仍然信任这些路径。绝对路径和 `..` 路径组件可能逃出该目录，除非在写入前对目标路径进行规范化并检查其是否仍位于目录内。`git -c safe.directory=*`允许访问所有权不同的仓库；但它本身不会造成任意写入问题。

以 root 身份运行的数据库备份可能形成另一道所有权边界。PostgreSQL [`pg_basebackup`](https://www.postgresql.org/docs/14/app-pgbasebackup.html) 会复制放置在源数据目录中的其他常规文件，其默认的 plain 格式会将文件作为目录树写入 `-D` 指定的位置。如果权限较低的账户能够创建或修改这些源文件，请检查生成文件的目标所有权和权限模式、其路径是否可遍历和执行，以及挂载是否启用了 `nosuid`。保留了 set-ID 权限的 root 所有副本可能很危险；仅备份为 tar、权限已剥除或目标位置无法访问，则不构成同样的攻击路径。在将备份命令判定为安全问题之前，应追踪定时任务包装脚本及其有效用户。

## <span class="translation-source-anchor" id="observe-short-lived-work"></span>观察短暂运行的任务

单次进程快照可能会漏掉仅运行几毫秒的任务。将定时器/cron 声明与日志进行比对，并在获得授权时使用 `pspy` 或 audit 等进程事件监控工具。关联定时任务的运行用户、确切命令行，以及任务读取或写入的文件。回环地址上的调度器 Web UI 是一个独立接口；请参阅 [Crontab UI 示例](../linux-basics/linux-privilege-escalation/README.md#crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc)。
{{#include ../../banners/hacktricks-training.md}}
