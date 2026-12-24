# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>文件完整性监控

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>基线

基线是对系统的某些部分创建快照，以便**与未来状态进行比较并突出显示变化**。

例如，你可以计算并存储文件系统中每个文件的哈希值，以便找出哪些文件已被修改。\
这也可以用于已创建的用户帐户、正在运行的进程和服务，以及任何其他不应频繁或根本不应发生变化的对象。

**实用的基线**通常不只存储摘要：权限、所有者、组、时间戳、inode、符号链接目标、ACL，以及选定的扩展属性也值得跟踪。<sup>[[4]](#references)</sup> 从追踪攻击者的角度来看， 这有助于检测**仅针对权限的篡改**、**原子文件替换**以及通过修改服务/单元文件实现的**持久化**，即使内容哈希并非最先发生变化的内容。

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>文件完整性监控

文件完整性监控（FIM）是一种关键的安全技术，通过跟踪文件变化来保护 IT 环境和数据。它通常结合以下机制：<sup>[[1]](#references)[[3]](#references)</sup>

1. **基线比较：** 存储元数据和加密校验和（优先使用 `SHA-256` 或更强算法），以供日后比较。
2. **实时通知：** 订阅操作系统原生文件事件，以了解**哪个文件在何时发生了变化，以及理想情况下是哪个进程/用户操作了它**。
3. **定期重新扫描：** 在重启、事件丢失、代理程序中断或蓄意反取证活动后，重新建立可信度。

在威胁搜寻中，FIM 通常更适合重点监控**高价值路径**，例如：

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd` 单元、cron 目录、SSH 相关文件、PAM 模块、Web 根目录
- Windows 持久化位置、服务二进制文件、计划任务文件、启动文件夹
- 容器可写层以及绑定挂载的机密信息/配置

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>实时后端与盲点

### Linux

采集后端至关重要：<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**：简单且常见，但监视数量可能达到上限，也可能遗漏某些边缘情况。
- **`auditd` / audit 框架**：当你需要了解**是谁更改了文件**时更合适（登录 UID、进程 ID 和进程名称）。
- **`eBPF` / `kprobes`**：现代 FIM 技术栈采用的较新方案，可丰富事件信息，并减轻纯 `inotify` 部署带来的一些运维负担。

一些实际使用中的注意事项：<sup>[[1]](#references)[[5]](#references)</sup>

- 如果程序通过 `write temp -> rename` 来**替换**文件，监视文件本身可能就不再有效。请**监视父目录**，而不只是文件。
- 基于 `inotify` 的采集器可能会在**超大目录树**、**硬链接操作**期间，或**被监视的文件遭删除**后出现遗漏或性能下降。
- 如果递归监控集合非常庞大，而 `fs.inotify.max_user_watches`、`max_user_instances` 或 `max_queued_events` 的值过低，监控可能会悄无声息地失效。
- 基于 `inotify` 的监控存在一个盲区：网络文件系统，因为它们不会报告远程更改。

AIDE 基线与验证示例：<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

专注于攻击者持久化路径的 `osquery` FIM 配置示例：<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

如果你需要的是**进程归因**，而不只是路径级更改，建议使用审计支持的遥测，例如 `osquery` `process_file_events` 或 Wazuh 的 `whodata` 模式。<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`：系统调用遥测不等于 FIM

在现代 Linux 上，监控 `openat(2)`、`write(2)` 或其他系统调用入口，**并不等同于监控最终发生的文件系统操作**。2025 年的 **Curing** 概念验证通过 `io_uring` 排队处理文件和网络请求，因此，仅挂接到相应的逐操作系统调用入口的产品或策略会丢失进程遥测。在同一组测试中，按路径监控的 FIM 组件仍能观察到文件修改，这说明这是**挂钩位置造成的盲区**，而不是权限绕过，也不意味着能够击败所有 FIM 后端。<sup>[[10]](#references)</sup>

验证传感器时，应通过多种途径修改同一个金丝雀文件：普通 `write`、`mmap` + `msync`、`truncate`、`sendfile`/`copy_file_range`、原子替换，以及 `io_uring`。检查的不应只是能否发现最终哈希值的偏移，还要确认事件是否保留了责任进程、容器/cgroup、命名空间可见路径、inode 和重命名前后路径对。如果实时事件缺失，随后周期性扫描又发现不匹配，必须将其视为**遥测丢失**，而不是常规的、原因不明的更改。<sup>[[10]](#references)[[11]](#references)</sup>

对于基于 eBPF 的监控，优先选择常见的内核强制执行点，而不是一串系统调用入口探针。例如，Tetragon 的文件访问策略使用 `security_file_permission` 覆盖常规 I/O、`sendfile`、`copy_file_range`、AIO 和 `io_uring`；同时，它还通过 `security_mmap_file` 单独覆盖内存映射，并通过 `security_path_truncate` 覆盖大小更改。这也说明了为什么单个挂钩很难实现全面覆盖。<sup>[[11]](#references)</sup>

### Windows

在 Windows 上，将**更改日志**与**高信号进程/文件遥测**结合起来，FIM 的效果会更好：<sup>[[6]](#references)[[7]](#references)</sup>

- **NTFS USN 日志**会为每个卷提供一份持久的文件更改记录。
- **Sysmon 事件 ID 11**适用于检测文件创建/覆盖。
- **Sysmon 事件 ID 2**有助于检测**时间戳篡改**。
- **Sysmon 事件 ID 15**适用于检测`Zone.Identifier`等**命名备用数据流（ADS）**，以及隐藏的载荷数据流。

USN 快速分诊示例：<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

关于**时间戳操纵**、**ADS 滥用**和**USN 篡改**等更深入的反取证思路，请参阅[反取证技术](anti-forensic-techniques.md)。

### <span class="translation-source-anchor" id="containers"></span>容器

容器 FIM 经常会错过实际的写入路径。使用 Docker `overlay2` 时，容器文件系统会将只读镜像的 `lowerdir` 层与可写的**上层**（`upperdir`/`diff`）组合在一起，而对镜像文件的写入会复制到该上层。<sup>[[8]](#references)</sup>因此：

- 仅监控短生命周期容器**内部**的路径，可能会错过容器重建后的更改。
- 监控可写层对应的**主机路径**或相关的绑定挂载卷通常更有用。
- 对镜像层进行 FIM 与对运行中的容器文件系统进行 FIM 并不相同。

有关调查期间的快照比较，请参阅 [Docker 容器和镜像修改分析](docker-forensics.md#container-modification)。

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>面向攻击者的狩猎提示

- 应像跟踪二进制文件一样仔细跟踪**服务定义**和**任务调度器**。攻击者往往通过修改单元文件、cron 条目或任务 XML 来实现持久化，而不是修补 `/bin/sshd`。
- 仅靠内容哈希并不足够。许多入侵最先表现为**所有者/模式/扩展属性/ACL 漂移**。
- 如果怀疑发生了较为成熟的入侵，请同时采取两种措施：使用**实时 FIM**检测新近活动，并从可信介质进行**冷基线比对**。
- 如果攻击者已获得 root 权限或内核级执行能力，应将 FIM 代理及其数据库视为不可信。尽可能将日志和基线存储在远程位置或只读介质上。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>工具

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh FIM / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)。<sup>[[3]](#references)</sup>
- [Elastic Auditbeat 文件完整性模块](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [使用 osquery 进行文件完整性监控](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [追踪 Linux：文件完整性监控用例（Elastic）](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuh 文件完整性监控（Syscheck 和 whodata 模式）](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [AIDE 手册 0.16.2 版](https://aide.github.io/doc/)
- [5] [inotify(7) Linux 手册页](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [OverlayFS 存储驱动程序](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Wazuh FIM 高级设置](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uring Rootkit 绕过 Linux 安全工具（ARMO）](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [文件名访问：覆盖同步、异步、映射和截断路径（Tetragon）](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
