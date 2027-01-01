# <span class="translation-source-anchor" id="linux-forensics"></span>Linux 取证

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>按证据或任务选择

| 证据或任务 | 从这里开始 |
| --- | --- |
| 正在运行的 Linux 主机 | [初步信息收集](#initial-information-gathering) |
| 异常的 BPF 程序或映射 | [eBPF 遥测与 Rootkit 搜寻](#ebpf-telemetry-and-rootkit-hunting) |
| 系统或身份验证日志文件 | [Linux 日志分析](linux-log-analysis.md#system-and-authentication-log-files) |
| 实时或已复制的 systemd 日志 | [日志保全与离线检查](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| 审计记录 | [auditd 归因与键控搜索](linux-log-analysis.md#audit-framework-triage-auditd) |
| 进程系统调用跟踪 | [strace、SQLite 与 FTS5 分诊](#syscall-trace-triage-with-sqlite-and-fts5) |
| 磁盘映像 | [磁盘映像预分析](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>初步信息收集

### <span class="translation-source-anchor" id="basic-information"></span>基本信息

首先，建议准备一个装有**已知良好的二进制文件和库**的 **USB 盘**（你可以直接获取 Ubuntu，并复制 _/bin_、_/sbin_、_/lib,_ 和 _/lib64_ 目录），然后挂载 USB 盘， 并修改环境变量以使用这些二进制文件：

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

将系统配置为使用已知且可靠的二进制文件后，就可以开始**提取一些基本信息**：

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>可疑信息

在获取基本信息时，应检查一些异常情况，例如：

- **Root 进程**通常使用较低的 PID，因此如果发现某个 root 进程的 PID 很大，就可以对此产生怀疑
- 检查没有 shell 的用户在 `/etc/passwd` 中的**已注册登录项**
- 检查没有 shell 的用户在 `/etc/shadow` 中是否有**密码哈希**

### <span class="translation-source-anchor" id="memory-dump"></span>内存转储

要获取正在运行的系统的内存，建议使用 [**LiME**](https://github.com/504ensicsLabs/LiME)。\
要**编译**它，需要使用受害机器正在运行的**相同内核**。

> [!TIP]
> 请记住，**不能在受害机器上安装 LiME 或任何其他东西**，因为这会对其进行多项更改

因此，如果你有一个版本完全相同的 Ubuntu，可以使用 `apt-get install lime-forensics-dkms`\
在其他情况下，你需要从 GitHub 下载 [**LiME**](https://github.com/504ensicsLabs/LiME)，并使用正确的内核头文件进行编译。要获取受害机器的**准确内核头文件**，只需将`/lib/modules/<kernel version>` **该目录复制**到你的机器上，然后使用它们**编译** LiME：

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME 支持 3 种**格式**：

- Raw（将每个片段拼接在一起）
- Padded（与 Raw 相同，但在右侧位补零）
- Lime（推荐格式，包含元数据

LiME 也可以用于**通过网络发送转储文件**，而不是将其存储在系统上，例如使用：`path=tcp:4444`

如需分析获取的系统内存映像，请继续参阅[Volatility 操作系统符号和配置文件](memory-dump-analysis/volatility-cheatsheet.md#os-profiles)。

### <span class="translation-source-anchor" id="disk-imaging"></span>磁盘映像

#### <span class="translation-source-anchor" id="shutting-down"></span>关机

首先，你需要**关闭系统**。但这并非总是可行，因为有时系统是公司无力关停的生产服务器。\
关闭系统有**两种方式**：**正常关机**和 **“拔掉电源插头”式关机**。第一种方式可以让**进程正常终止**，并使**文件系统**得到**同步**，但也会让可能存在的**恶意软件**有机会**销毁证据**。“拔掉电源插头”的方式可能会造成**一些信息丢失**（由于我们已经获取了内存映像，实际不会丢失太多信息），而且**恶意软件将没有任何机会**采取行动。因此，如果你**怀疑**存在**恶意软件**，只需在系统上执行 **`sync`** **命令**，然后拔掉电源插头。

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>制作磁盘映像

请注意，**在将计算机连接到任何与此案件相关的设备之前**，务必确认它将以**只读方式挂载**，以免修改任何信息。

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>磁盘映像预分析

对不含更多数据的磁盘映像进行成像。

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>搜索已知恶意软件

### <span class="translation-source-anchor" id="modified-system-files"></span>已修改的系统文件

Linux 提供了用于确保系统组件完整性的工具，这对于发现可能存在问题的文件至关重要。<sup>[[1]](#references)</sup>

- **基于 RedHat 的系统**：使用 `rpm -Va` 进行全面检查。
- **基于 Debian 的系统**：先使用 `dpkg --verify` 进行初步验证，然后运行 `debsums | grep -v "OK$"`（先通过 `apt-get install debsums` 安装 `debsums`），以查找问题。

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>eBPF 遥测与 rootkit 搜寻

Rootkit 研究已发现基于 eBPF 的植入程序（如 TripleCross），以及基于 BPF 的后门（如 BPFDoor 变体）。将意外出现的 BPF 程序、挂载点或映射视为调查线索，而非遭到入侵的证据。<sup>[[8]](#references)[[9]](#references)</sup>使用 `bpftool` 或 `eBPFmon` 为授权系统建立基线：`bpftool` 可以枚举程序和映射、转储程序指令并查询支持的功能，而 eBPFmon 则通过 TUI 显示这些信息。<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

将 `bpftool` 的输出与预期的 NIC/cgroup 挂载点进行关联；由未获批准的 PID 持有的 `xdp` 或 `kprobe` 程序突然出现，是一条调查线索，但并不能确证存在注入的有效载荷。<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>恶意软件/rootkit 检测工具

阅读以下页面，了解有助于查找恶意软件的工具：


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>搜索已安装的程序

要在 Debian 和 RedHat 系统上有效搜索已安装的程序，可以结合检查系统日志和数据库，并手动检查常见目录。<sup>[[1]](#references)</sup>

- 对于 Debian，检查 _**`/var/lib/dpkg/status`**_ 和 _**`/var/log/dpkg.log`**_，以获取软件包安装详情， 并使用 `grep` 筛选特定信息。
- RedHat 用户可以使用 `rpm -qa --root=/mntpath/var/lib/rpm` 查询 RPM 数据库，列出已安装的软件包。

若要查找手动安装或通过这些软件包管理器以外的方式安装的软件，可检查 _**`/usr/local`**_、_**`/opt`**_、_**`/usr/sbin`**_、_**`/usr/bin`**_、_**`/bin`**_ 和 _**`/sbin`**_ 等目录。结合目录列表和特定于系统的命令，找出未关联到已知软件包的可执行文件，从而更全面地搜索所有已安装的程序。

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>恢复已删除的运行中二进制文件

想象一个进程从 /tmp/exec 执行后又被删除。仍有可能将其提取出来

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>使用 SQLite 和 FTS5 对系统调用跟踪进行分类

如果进程仍在运行，或可以在实验环境中重新执行，**`strace`** 可以快速提供行为跟踪，而无需内核模块或完整的 EDR 遥测数据。对于大型跟踪记录，不要直接读取原始日志，也不要将其粘贴到 LLM 中：将其存储在 **SQLite** 数据库中，并且只查询所需的最小子集。<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> 附加到进程运行 `strace` 会改变进程的时序，可能影响竞态条件或其他脆弱的错误。尽可能在副本/实验系统上复现。

### <span class="translation-source-anchor" id="capture"></span>采集

启动新进程：

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

针对正在运行的进程：

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

实用选项：

- `-ff`：跟踪 fork/线程，并为每个进程保留单独的输出
- `-ttt`：使用纪元时间戳，便于关联时间线
- `-yy`：尽可能将文件描述符解析为对应的路径/套接字
- `-s 4096`：避免长路径和缓冲区参数被截断

### <span class="translation-source-anchor" id="normalize"></span>规范化

一种实用的架构是每个系统调用一行、每个参数一行：

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

这样就不必尝试将结构各异的系统调用行摊平到一个宽表中，也能让分类调查期间的联接操作更可预测。

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>使用 FTS5 为文本量较大的参数建立索引

在大型跟踪记录中，使用 `LIKE "%...%"` 进行简单的路径搜索会非常慢。为参数文本创建 FTS5 索引，然后改用该索引搜索：

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

示例：无需扫描每一行，即可找回 `/tmp` 下的文件活动：

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>高价值调查方向

- **PATH 劫持 / 假 sudo**：搜索 `~/.local/bin/` 下的写入以及 `chmod`/`rename` 活动，然后将其与之后看起来具有特权的名称（如 `sudo`）对应的 `execve` 关联起来。
- **临时文件上的 TOCTOU**：围绕同一个 `/tmp/...` 路径，关联 `stat`、`access`、`openat`、`rename`、`unlink`、`link`， `symlink` 和 `execve`，以识别检查与使用之间的时间差。
- **崩溃根因**：将文件的 `mmap` 与另一个进程对同一 inode/路径的写入或截断操作关联起来，然后检查信号/退出序列中是否出现 `SIGBUS`。
- **网络目的地恢复**：筛选 `connect`、`sendto`、`sendmsg`、`recvfrom` 以及与套接字相关的参数，以提取对端 IP 和端口。

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>借助 LLM 分析跟踪记录

如果希望 LLM 协助分析，请提供一个**只读** SQLite 句柄，并向它提供完整的架构。让它直接执行原始 SQL，而不是通过功能有限的辅助函数访问数据库。对于联接、时间关联和 FTS 查询，这种方式通常效果更好。

实用规则：

- 将数据库设为只读，例如使用 `sqlite3 'file:trace.db?mode=ro'`。
- 向模型提供有效的 `JOIN` 和 `FTS5 MATCH` 查询示例。
- **不要**将原始的数 GB `strace` 日志粘贴到提示中。
- 提出有针对性的问题，例如：
  - “列出此程序写入的持久化文件。”
  - “它是否在用户可控的 PATH 目录中创建或替换了可执行文件？”
  - “解释为什么此跟踪记录以 SIGBUS 结束。”

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>检查自动启动位置

### <span class="translation-source-anchor" id="scheduled-tasks"></span>计划任务

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>排查：通过 0anacron 和可疑存根滥用 Cron/Anacron
攻击者经常编辑每个 /etc/cron.*/ 目录下的 0anacron 存根，以确保定期执行。<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>排查：回滚 SSH 加固设置与后门 shell
漏洞利用后的常见操作包括修改 sshd_config 和系统账户的 shell，以维持访问权限。<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>排查：云端 C2 标记（Dropbox/Cloudflare Tunnel）
- Dropbox API 信标通常通过 HTTPS 使用 api.dropboxapi.com 或 content.dropboxapi.com，并携带 Authorization: Bearer 令牌。
  - 在代理、Zeek 或 NetFlow 中排查服务器意外向 Dropbox 发起的出站连接。
- Cloudflare Tunnel（`cloudflared`）可通过出站 443 端口提供备用 C2 通道。<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>服务

可将恶意软件安装为服务的路径：

- **/etc/inittab**：调用 rc.sysinit 等初始化脚本，进而指向其他启动脚本。
- **/etc/rc.d/** 和 **/etc/rc.boot/**：包含用于启动服务的脚本，后者存在于较旧版本的 Linux 中。
- **/etc/init.d/**：在 Debian 等某些 Linux 版本中用于存放启动脚本。
- 根据 Linux 变体的不同，也可以通过 **/etc/inetd.conf** 或 **/etc/xinetd/** 激活服务。
- **/etc/systemd/system**：用于存放系统和服务管理器脚本的目录。
- **/etc/systemd/system/multi-user.target.wants/**：包含应在多用户运行级别启动的服务链接。
- **/usr/local/etc/rc.d/**：用于存放自定义服务或第三方服务。
- **\~/.config/autostart/**：用于存放用户专属的自动启动应用程序，也可能成为针对用户的恶意软件藏匿处。
- **/lib/systemd/system/**：存放已安装软件包提供的系统级默认单元文件。

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>排查：systemd 定时器和瞬态单元

systemd 持久化机制不仅限于 `.service` 文件。还应检查 `.timer` 单元、用户级单元，以及运行时创建的**瞬态单元**。

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

瞬态单元很容易被忽略，因为 `/run/systemd/transient/` 中的内容**不会持久保存**。如果要采集实时镜像，请在关机前先获取它。

### <span class="translation-source-anchor" id="kernel-modules"></span>内核模块

Linux 内核模块通常被恶意软件用作 rootkit 组件，并在系统启动时加载。与这些模块密切相关的目录和文件包括：

- **/lib/modules/$(uname -r)**：存放当前运行的内核版本对应的模块。
- **/etc/modprobe.d**：包含用于控制模块加载的配置文件。
- **/etc/modprobe** 和 **/etc/modprobe.conf**：用于设置全局模块配置的文件。

### <span class="translation-source-anchor" id="other-autostart-locations"></span>其他自动启动位置

Linux 使用各种文件在用户登录时自动执行程序，这些文件可能藏有恶意软件：

- **/etc/profile.d/**\*、**/etc/profile** 和 **/etc/bash.bashrc**：在任何用户登录时执行。
- **\~/.bashrc**、**\~/.bash_profile**、**\~/.profile** 和 **\~/.config/autostart**：用户专属文件，会在相应用户登录时运行。
- **/etc/rc.local**：在所有系统服务启动后运行，标志着向多用户环境的转换完成。

## <span class="translation-source-anchor" id="examine-logs"></span>检查日志

有关系统和身份验证日志、journald、auditd、命令和应用程序历史记录，以及 USB 事件历史记录，请参阅 [Linux 日志分析](linux-log-analysis.md#system-and-authentication-log-files)。

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>检查用户帐户和登录活动

检查 _**/etc/passwd**_、_**/etc/shadow**_ 和 **安全日志**，查看是否存在异常名称，或是否有账户在已知未授权事件发生前后创建或使用。另外，检查是否存在可疑的 sudo 暴力破解攻击。\
此外，检查 _**/etc/sudoers**_ 和 _**/etc/groups**_ 等文件，查看是否向用户授予了意外权限。\
最后，查找**没有密码**或密码**容易猜到**的账户。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>检查文件系统

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>恶意软件调查中的文件系统结构分析

调查恶意软件事件时，文件系统的结构是至关重要的信息来源，既能揭示事件发生的先后顺序，也能揭示恶意软件的内容。然而，恶意软件作者不断开发阻碍此类分析的技术，例如修改文件时间戳或绕过文件系统存储数据。<sup>[[1]](#references)</sup>

要应对这些反取证方法，必须：

- 使用 **Autopsy** 可视化事件时间线，或使用 **Sleuth Kit 的** `mactime` 获取详细时间线数据，**进行全面的时间线分析**。
- **调查系统 $PATH 中意外出现的脚本**，其中可能包括攻击者使用的 shell 或 PHP 脚本。
- **检查 `/dev` 中是否存在异常文件**；该目录通常包含特殊文件，但也可能藏有与恶意软件相关的文件。
- **搜索隐藏文件或目录**，其名称可能类似于“.. ”（两个点后跟一个空格）或“..^G”（两个点后跟控制字符 G），这些文件或目录可能藏有恶意内容。
- 使用以下命令**查找 setuid root 文件**：`find / -user root -perm -04000 -print` 此命令会查找具有提升权限的文件，攻击者可能会滥用这些文件。
- **检查 inode 表中的删除时间戳**，以发现大量文件删除的情况，这可能表明存在 rootkit 或木马。
- 发现一个恶意文件后，**检查相邻的 inode**，查看附近是否有其他恶意文件，因为它们可能是一起放置的。
- **检查常见的二进制文件目录**（_/bin_、_/sbin_）中是否有最近修改过的文件，因为这些文件可能已被恶意软件篡改。

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> 请注意，**攻击者**可以**修改** **时间**，让**文件看起来** **合法**，但**无法**修改 **inode**。如果发现某个**文件**显示其创建和修改时间与同一文件夹中的其他文件**相同**，但其 **inode** **异常偏大**，那么该**文件的时间戳就被修改过**。

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>快速检查 inode

如果怀疑存在反取证行为，请尽早运行以下针对 inode 的检查：

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

当可疑 inode 位于 EXT 文件系统映像或设备上时，直接检查 inode 元数据：

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

有用字段：
- **链接数**：如果为 `0`，则当前没有目录项引用该 inode。
- **dtime**：inode 取消链接时设置的删除时间戳。
- **ctime/mtime**：有助于将元数据/内容变更与事件时间线关联起来。

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities、扩展属性和基于 preload 的用户态 rootkit

现代 Linux 持久化机制通常会避开显眼的 `setuid` 二进制文件，转而滥用**文件 capabilities**、**扩展属性**和动态加载器。

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

特别留意从 **可写**路径引用的库，例如 `/tmp`、`/dev/shm`、`/var/tmp`，或 `/usr/local/lib` 下不寻常的位置。此外，还要检查正常软件包所有权范围之外带有 capability 的二进制文件，并将它们与软件包验证结果（`rpm -Va`、`dpkg --verify`、`debsums`）进行关联。

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>比较不同版本的文件系统

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>文件系统版本比较摘要

要比较文件系统版本并找出具体变更，我们使用简化的 `git diff` 命令：<sup>[[2]](#references)</sup>

- **查找新增文件**，比较两个目录：

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **查找内容变更**，列出变更并忽略特定行：

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **检测已删除的文件**：

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **筛选选项**（`--diff-filter`）有助于缩小范围，找到新增（`A`）、已删除（`D`）或已修改（`M`）等特定变更。
  - `A`：新增文件
  - `C`：复制的文件
  - `D`：已删除的文件
  - `M`：已修改的文件
  - `R`：已重命名的文件
  - `T`：类型变更（例如，从文件变为符号链接）
  - `U`：未合并的文件
  - `X`：未知文件
  - `B`：损坏的文件

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Linux 系统恶意软件取证实地指南：数字取证实地指南 – 第 3 章](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary——为持久化打补丁：DripDropper Linux 恶意软件如何在云环境中传播](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [向 Pike 问好!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [SQLite FTS5 扩展](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon：用于探索和交互 eBPF 应用的新工具](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 实验室：电信网络中的 BPFdoor](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [BPF 文档 — Linux 内核文档](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
