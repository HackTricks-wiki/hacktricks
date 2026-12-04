# <span class="translation-source-anchor" id="linux-ptrace-exit-race-pidfd_getfd-fd-theft"></span>Linux ptrace 退出竞态 `pidfd_getfd()` 文件描述符窃取

{{#include ../../../banners/hacktricks-training.md}}

一种实用的**Linux 内核提权模式**是将**ptrace 授权漏洞**转化为从特权进程中**窃取文件描述符**。

在 Qualys 的 `__ptrace_may_access()` 案例研究（CVE-2026-46333）中，攻击者与一个**正在退出或放弃凭据的特权进程**进行竞速，并使用 `pidfd_getfd()` 将一个 FD 复制到攻击者进程中。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="core-idea"></span>核心思路

`pidfd_getfd()` 会从另一个进程复制文件描述符，但首先会针对目标检查 ptrace 式权限。<sup>[[3]](#references)</sup> 如果在**拆除窗口**期间错误地授予了该授权，非特权攻击者就能复制：

- 特权辅助程序已经打开的**敏感文件**的 FD
- 已经以 root 身份授权的**经过身份验证的 IPC 通道**的 FD

这会将内核侧的授权漏洞转化为非常实用的用户空间原语。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-the-primitive-is-dangerous"></span>这种原语为何危险

该攻击**不**需要特权辅助程序自身存在漏洞。辅助程序只需暂时持有有价值的资源：

- `/etc/shadow`
- `/etc/ssh/*_key`
- 特权 D-Bus / systemd 连接
- 任何其他已打开的秘密文件或已授权通道

一旦复制到攻击者进程中，该副本就指向同一个打开文件描述，因此后续读取或 IPC 请求会使用已经打开的 FD，而不是重新打开原始路径或启动新的身份验证流程。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-pattern"></span>利用模式

1. 找出会打开敏感文件或保持有用 IPC 连接的**setuid / setgid / 文件能力二进制程序**或**root 守护进程**。<sup>[[2]](#references)</sup>
2. 建立一种满足目标路径相关 ptrace 策略检查的关系（例如，在宽松的 YAMA 设置下，成为所生成特权子进程的**父进程**）。<sup>[[2]](#references)[[4]](#references)</sup>
3. 趁进程**正在退出**、**放弃凭据**，或以其他方式进入 ptrace 访问本应已不可用的状态时，与之进行竞速。<sup>[[2]](#references)</sup>
4. 使用 `pidfd_open()` + `pidfd_getfd()`，在狭窄的授权窗口期间复制目标 FD。<sup>[[2]](#references)[[3]](#references)[[5]](#references)</sup>
5. 在非特权上下文中重用窃取的 FD。<sup>[[2]](#references)</sup>
   - 从特权文件描述符中用 `read()` 读取机密信息
   - 通过被窃取的经过身份验证的 IPC 通道发送请求，以执行**root 端操作**

最简原语形态。<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

```c
int p = pidfd_open(victim_pid, 0);
int stolen = pidfd_getfd(p, victim_fd, 0);
/* use stolen with read()/write()/sendmsg()/ioctl() depending on target */
```

## <span class="translation-source-anchor" id="practical-targets-to-audit"></span>值得审计的实际目标

优先检查会短暂执行以下任一操作的二进制程序和守护进程：<sup>[[1]](#references)[[2]](#references)</sup>

- 在完成权限转换前打开仅 root 可访问的文件
- 连接到**系统总线**并保留已获授权的通道
- 跨越辅助程序边界传递特权 FD
- 在与`do_exit()`相关的拆除过程中执行安全敏感操作

值得重点排查的候选项：<sup>[[1]](#references)</sup>

- 密码 / 账户管理辅助程序
- SSH 辅助程序
- 由 PolicyKit / D-Bus 介导的辅助程序
- 提供 D-Bus 方法的 root 桌面守护进程

## <span class="translation-source-anchor" id="yama-as-an-exploit-gate"></span>作为漏洞利用关卡的 YAMA

`kernel.yama.ptrace_scope`是 ptrace 系列滥用的一个重要现实关卡：<sup>[[3]](#references)[[4]](#references)</sup>

- `0`：传统的同 UID ptrace 行为
- `1`：通常允许父进程 -> 子进程跟踪，因此某些公开的漏洞利用途径仍可能可用
- `2`：对 attach 式访问要求具备`CAP_SYS_PTRACE`，并会阻止此路径中的非特权`pidfd_getfd()`滥用
- `3`：禁用 ptrace attach，直到重启

对于此技术，`ptrace_scope=2`是一项强有力的**临时缓解措施**，因为它会以`-EPERM`阻断非特权用户使用公开的`pidfd_getfd()`漏洞利用途径。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="detection--review-ideas"></span>检测 / 审查思路

审计特权 Linux 软件时，请留意以下组合：

- **特权子进程** + **攻击者控制的父进程**。<sup>[[2]](#references)[[4]](#references)</sup>
- 临时访问**有价值的已打开文件**
- 临时访问**已通过身份验证的 D-Bus/systemd 通道**。<sup>[[2]](#references)</sup>
- 在经典`ptrace(2)`之外复用**ptrace 式授权**的安全决策
- 能够**复制、继承或重新导出**现有特权 FD 的内核 API

审计内核时，应将任何在**任务拆除**期间执行**等同于 ptrace 的授权**的路径视为高风险，尤其是在成功后可直接访问`task->files`或其他已获授权的进程资源时。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [CVE-2026-46333：Linux 内核 ptrace 路径中的本地 root 权限提升与凭据泄露（Qualys）](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path)
- [2] [Qualys 公告 TXT](https://cdn2.qualys.com/advisory/2026/05/20/cve-2026-46333-ptrace.txt)
- [3] [pidfd_getfd(2) 手册页](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [4] [Linux 内核 Yama 文档](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)
- [5] [pidfd_open(2) 手册页](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)

{{#include ../../../banners/hacktricks-training.md}}
