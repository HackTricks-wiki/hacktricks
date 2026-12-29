# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Linux 日志分析（syslog、journalctl、auditd）

{{#include ../../banners/hacktricks-training.md}}

本章介绍 Linux 系统和身份验证日志、复制的 systemd 日志、审计记录、命令历史记录以及 USB 事件历史记录。若要采集运行中的主机、分析内存和文件系统证据或搜寻 rootkit，请参阅[Linux 取证](linux-forensics.md#initial-information-gathering)。

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>系统日志和身份验证日志文件

Linux 系统通过各种日志文件跟踪用户活动和系统事件。这些日志对于识别未经授权的访问、恶意软件感染和其他安全事件至关重要。<sup>[[1]](#references)</sup>主要日志文件包括：

- **/var/log/syslog**（Debian）或 **/var/log/messages**（RedHat）：记录系统范围的消息和活动。
- **/var/log/auth.log**（Debian）或 **/var/log/secure**（RedHat）：记录身份验证尝试以及成功和失败的登录。
  - 使用 `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`筛选相关身份验证事件。
- **/var/log/boot.log**：包含系统启动消息。
- **/var/log/maillog** 或 **/var/log/mail.log**：记录邮件服务器活动，可用于跟踪与电子邮件相关的服务。
- **/var/log/kern.log**：存储内核消息，包括错误和警告。
- **/var/log/dmesg**：保存设备驱动程序消息。
- **/var/log/faillog**：记录登录失败尝试，有助于调查安全漏洞事件。
- **/var/log/cron**：记录 cron 作业的执行情况。
- **/var/log/daemon.log**：跟踪后台服务活动。
- **/var/log/btmp**：记录登录失败尝试。
- **/var/log/httpd/**：包含 Apache HTTPD 错误日志和访问日志。
- **/var/log/mysqld.log** 或 **/var/log/mysql.log**：记录 MySQL 数据库活动。
- **/var/log/xferlog**：记录 FTP 文件传输。
- **/var/log/**：务必检查此处是否有异常日志。

> [!TIP]
> 在入侵或恶意软件事件中，Linux 系统日志和审计子系统可能会被禁用或删除。由于 Linux 系统日志通常包含有关恶意活动的许多重要信息，入侵者往往会定期删除日志。因此，检查现有日志文件时，务必留意日志是否存在缺失或条目顺序混乱的情况，因为这可能表明日志遭到删除或篡改。

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>systemd 日志初步排查（`journalctl`）

在现代 Linux 主机上，**systemd 日志**通常是获取**服务执行**、**身份验证事件**、**软件包操作**以及**内核/用户空间消息**的最有价值来源。在实时响应期间，尽量保留持久化日志（**`/var/log/journal/`**）和运行时日志（**`/run/log/journal/`**），因为攻击者的短暂活动可能只存在于后者中。<sup>[[2]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

用于初步排查的实用日志字段包括 `_SYSTEMD_UNIT`、`_EXE`、`_COMM`、`_CMDLINE`、`_UID`、`_GID`、`_PID`、`_BOOT_ID` 和 `MESSAGE`。如果 journald 配置为不使用持久化存储，则预计只有 `/run/log/journal/` 下的近期数据。

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>筛选、JSON 导出和日志大小

`journalctl` 从 `systemd-journald` 读取结构化条目，并支持按启动、优先级、单元、UID 和相对时间进行筛选。需要保留或比对证据时，可将这些筛选条件与 JSON 输出结合使用；仅凭筛选无法证明日志未遭篡改。<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

需要更精确的筛选时，可添加 `--grep 'Invalid user' --case-sensitive` 或 `-k`（仅内核消息）；请记住，`_PID`、`_SYSTEMD_UNIT`、`_HOSTNAME` 和 `_TRANSPORT` 选择器可以组合使用，以开展有针对性的排查。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>审计框架初步排查（`auditd`）

如果启用了 `auditd`，在需要追溯文件更改、命令执行、登录活动或软件包安装的**进程归属**时，应优先使用它。<sup>[[3]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

如果部署规则时设置了键，请从这些键入手，而不是对原始日志执行 grep：

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>用户和应用程序历史记录

**Linux 会为每位用户维护命令历史记录**，存储在：

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_历史

此外，`last -Faiwx` 命令会列出用户登录记录。检查其中是否有未知或异常的登录。

检查可能授予额外权限的文件：

- 检查 `/etc/sudoers`，查看是否授予了用户未预期的权限。
- 检查 `/etc/sudoers.d/`，查看是否授予了用户未预期的权限。
- 检查 `/etc/groups`，以识别异常的组成员身份或权限。
- 检查 `/etc/passwd`，以识别异常的组成员身份或权限。

一些应用也会生成自己的日志：

- **SSH**：检查 _\~/.ssh/authorized_keys_ 和 _\~/.ssh/known_hosts_，查找未经授权的远程连接。
- **Gnome 桌面**：查看 _\~/.recently-used.xbel_，了解近期通过 Gnome 应用访问过的文件。
- **Firefox/Chrome**：检查浏览器历史记录和下载记录，在 _\~/.mozilla/firefox_ 或 _\~/.config/google-chrome_ 中查找可疑活动。
- **VIM**：查看 _\~/.viminfo_ 中的使用详情，例如访问过的文件路径和搜索历史记录。
- **Open Office**：检查近期文档访问记录，这可能表明文件已遭入侵。
- **FTP/SFTP**：查看 _\~/.ftp_history_ 或 _\~/.sftp_history_ 中的日志，查找可能未经授权的文件传输。
- **MySQL**：检查 _\~/.mysql_history_ 中执行过的 MySQL 查询，这些记录可能揭示未经授权的数据库活动。
- **Less**：分析 _\~/.lesshst_ 中的使用历史记录，包括查看过的文件和执行过的命令。
- **Git**：检查 _\~/.gitconfig_ 和项目中的 _.git/logs_，查找存储库的变更。

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>USB 事件历史记录（`usbrip`）

[**usbrip**](https://github.com/snovvcrash/usbrip) 是一款完全使用 Python 3 编写的小型软件，可解析 Linux 日志文件（根据发行版不同，为 `/var/log/syslog*` 或 `/var/log/messages*`），以构建 USB 事件历史记录表。

了解**所有曾使用过的 USB 设备**很有意义；如果你有一份授权 USB 设备列表，就能更有效地查找“违规事件”（使用了不在该列表中的 USB 设备）。

### <span class="translation-source-anchor" id="installation"></span>安装

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>示例

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

GitHub 中有更多示例和信息：[https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Linux 日志详解](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Linux 日志的取证分析](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - 系统审计](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [如何使用 journalctl 命令查看 Linux 日志](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — Linux 手册页](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
