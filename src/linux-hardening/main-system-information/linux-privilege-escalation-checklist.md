# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Linux 权限提升检查清单

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>检查清单 - Linux 权限提升



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**查找 Linux 本地权限提升途径的最佳工具：** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[系统信息](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] 获取**操作系统信息**
- [ ] 检查[**PATH**](../linux-basics/linux-privilege-escalation/index.html#path)，是否有**可写目录**？
- [ ] 检查[**环境变量**](../linux-basics/linux-privilege-escalation/index.html#env-info)，是否包含敏感信息？
- [ ] **使用脚本**搜索[**内核漏洞利用程序**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits)（DirtyCow？）
- [ ] 运行内核 PoC 前，请核实其**实际前置条件**，而不只是检查`uname -r`：架构、所需的`CONFIG_*`选项/模块、命名空间创建能力以及启用的缓解措施。例如，使用`unshare -Urn true`测试用户/网络命名空间是否可用；现代 netfilter 漏洞利用程序可能需要`CONFIG_USER_NS`、非特权用户命名空间和`CONFIG_NF_TABLES`。<sup>[[3]](#references)</sup>
- [ ] **检查** [**sudo 版本是否存在漏洞** ](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg**签名验证失败](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] 检查[**内核模块及模块加载配置错误**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations)：`insmod`、`modinfo`、`lsmod`、`dmesg`、签名强制执行和`modules_disabled`。
- [ ] 检查[**kernel.modprobe / modprobe_path 滥用途径**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks)，确认辅助程序路径是否可修改或触发。
- [ ] 检查[**可写的 /lib/modules 路径**](kernel-modules-and-modprobe.md#writable-libmodules-review)，包括可写的`.ko*`文件和`modules.*`元数据。
- [ ] 更多系统信息枚举（[日期、系统统计信息、CPU 信息、打印机](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration)）
- [ ] [枚举更多防御措施](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[磁盘](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **列出已挂载的**磁盘
- [ ] **是否有未挂载的磁盘？**
- [ ] **fstab 中是否有凭据？**

### <span class="translation-source-anchor" id="installed-software"></span>[**已安装软件**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **检查是否** **已安装**[ **有用的软件**](../linux-basics/linux-privilege-escalation/index.html#useful-software)
- [ ] **检查是否存在** [**易受攻击的软件**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **已安装**
- [ ] 在 Debian/Ubuntu 上，检查是否已安装/启用 **needrestart 解释器扫描**：`dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`。易受攻击的构建版本通过复用攻击者控制的 `PYTHONPATH`/`RUBYLIB`、竞速 `/proc/<pid>/exe`，或在 APT 或 `unattended-upgrades` 以 root 身份调用 needrestart 时扫描攻击者控制的 Perl 路径，跨越了权限边界。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[进程](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] 是否有任何**未知软件正在运行**？
- [ ] 是否有软件以**超出其应有范围的权限**运行？
- [ ] 搜索**针对正在运行的进程的漏洞利用**（尤其是当前运行版本）。
- [ ] 你能对任何正在运行的进程的**二进制文件进行修改**吗？
- [ ] **监控进程**，检查是否有值得关注的进程经常运行。
- [ ] 你能**读取**某些值得关注的**进程内存**（其中可能保存着密码）吗？

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[计划任务/Cron 作业？](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] 是否有某个 cron 修改了 [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)，而且你能向其中**写入**？
- [ ] cron 作业中是否使用了[**通配符** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)？
- [ ] 是否有某个[**可修改的脚本** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)正在被**执行**，或者位于**可修改的文件夹**中？
- [ ] 你是否发现某个**脚本**可能正在或已经被[**执行**得非常**频繁**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs)？（每 1、2 或 5 分钟一次）

### <span class="translation-source-anchor" id="services"></span>[服务](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] 是否有**可写的 .service**文件？
- [ ] 是否有被**服务**执行的**可写二进制文件**？
- [ ] 是否有 root 单元引用的可写**辅助程序、配置文件或环境文件**（`ExecStartPre=`、`ExecStartPost=`、`EnvironmentFile=`）？使用 `systemctl cat <unit>` 检查合并后的单元，并查看[服务/套接字文件滥用](../interesting-files-permissions/write-to-root.md)。
- [ ] 按需运行的特权工作流是否会在低权限的可写目录下运行辅助程序？检查辅助程序及其父目录是否涉及[以 root 身份执行用户可修改的路径](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries)；短暂运行的辅助程序可能只会在工作流运行期间出现。
- [ ] systemd PATH 中是否有**可写文件夹**？
- [ ] `/etc/systemd/system/<unit>.d/*.conf` 中是否有可覆盖 `ExecStart`/`User` 的**可写 systemd 单元 drop-in 配置**？<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[计时器](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] 有任何**可写计时器**吗？

### <span class="translation-source-anchor" id="sockets"></span>[套接字](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] 有任何**可写的 .socket**文件吗？
- [ ] 能否**与任何套接字通信**？
- [ ] 有包含有用信息的**HTTP 套接字**吗？
- [ ] 能否访问诸如 [**容器运行时或节点代理 API**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md)，例如 `docker.sock`、`containerd.sock`、`crio.sock`、`podman.sock`、`buildkitd.sock` 或 kubelet 端点？即使没有通常使用的 CLI，也要测试原始 HTTP/gRPC API。

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] 能否**与任何 D-Bus 通信**？

### <span class="translation-source-anchor" id="network"></span>[网络](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] 枚举网络，了解自己身处何处
- [ ] 在进入机器并获得 shell 之前无法访问的**开放端口**？
- [ ] 能否使用 `tcpdump` **嗅探流量**？

### <span class="translation-source-anchor" id="users"></span>[用户](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] 通用用户/组**枚举**
- [ ] 你的 UID 是否**非常大**？这台**机器**是否**易受攻击**？
- [ ] 能否利用你所属的组来[**提升权限**](../user-information/interesting-groups-linux-pe/index.html)？
- [ ] **剪贴板**数据？
- [ ] 密码策略？
- [ ] 尝试**使用**之前发现的每个**已知密码**，使用每个可能的**用户** **逐一登录**。也尝试不使用密码登录。

### <span class="translation-source-anchor" id="writable-path"></span>[可写 PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] 如果你对 PATH 中的某个文件夹拥有**写入权限**，就可能能够提升权限

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[SUDO 和 SUID 命令](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] 能否使用 **sudo 执行任意命令**？能否以 root 身份读取、写入或执行任何内容？（[**GTFOBins**](https://gtfobins.github.io)）
- [ ] 如果 `sudo -l` 允许使用 `sudoedit`，请检查是否存在 **sudoedit 参数注入**（CVE-2023-22809）：在存在漏洞的版本中（`sudo -V` < 1.9.12p2），可通过 `SUDO_EDITOR`/`VISUAL`/`EDITOR` 编辑任意文件。示例：`SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`。<sup>[[1]](#references)</sup>
- [ ] 是否存在可被利用的 **SUID 二进制文件**？（[**GTFOBins**](https://gtfobins.github.io)）
- [ ] 是否[**sudo**命令受**路径** **限制**？能否**绕过**这些限制](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)？
- [ ] [**未指定路径的 Sudo/SUID 二进制文件**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)？
- [ ] [**指定路径的 SUID 二进制文件**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)？绕过限制
- [ ] [**LD_PRELOAD 漏洞**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**SUID 二进制文件缺少 .so 库**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection)，且所在文件夹可写？
- [ ] [**SUID RPATH/RUNPATH 或可写的库路径**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)？
- [ ] 是否有可用的 [**SUDO 令牌**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)？[**能否创建 SUDO 令牌**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)？
- [ ] 能否[**读取或修改 sudoers 文件**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)？
- [ ] 能否[**修改 /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)？
- [ ] [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas) 命令

### <span class="translation-source-anchor" id="capabilities"></span>[功能（Capabilities）](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] 是否有任何二进制文件具有**意料之外的功能**？

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] 是否有任何文件具有**意料之外的 ACL**？

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[已打开的 Shell 会话](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **屏幕**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**OpenSSL 可预测 PRNG - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**SSH 有趣的配置项**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[有趣的文件](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **配置文件** - 是否能读取敏感数据？能否通过写入实现权限提升？
- [ ] **passwd/shadow 文件** - 是否能读取敏感数据？能否通过写入实现权限提升？
- [ ] **检查常见的有趣目录**，查找敏感数据
- [ ] **异常位置/归属文件，** 你可能有权限访问或修改可执行文件
- [ ] 最近几分钟内**修改过**
- [ ] **SQLite 数据库文件**
- [ ] **隐藏文件**
- [ ] **PATH 中的脚本/二进制文件**
- [ ] **Web 文件**（密码？）
- [ ] **备份**？
- [ ] **已知包含密码的文件**：使用 **Linpeas** 和 **LaZagne**
- [ ] **常规搜索**

### <span class="translation-source-anchor" id="writable-files"></span>[**可写文件**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] 修改 Python 库**以执行任意命令？**
- [ ] 你能**修改日志文件**吗？**Logtotten** 漏洞利用
- [ ] 你能**修改 /etc/sysconfig/network-scripts/** 吗？CentOS/RedHat 漏洞利用
- [ ] 你能[**写入 ini、int.d、systemd 或 rc.d 文件**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)吗？

### <span class="translation-source-anchor" id="other-tricks"></span>[**其他技巧**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] 你能[**利用 NFS 提升权限**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)吗？
- [ ] 你需要[**逃离受限 shell**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)吗？



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Sudo 安全公告：sudoedit 可编辑任意文件](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Oracle Linux 文档：systemd drop-in 配置](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn：CVE-2024-1086 漏洞利用要求与研究](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualys 安全公告：needrestart 中的本地权限提升漏洞](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
