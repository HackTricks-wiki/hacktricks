# <span class="translation-source-anchor" id="linux-hardening"></span>Linux 加固

{{#include ../banners/hacktricks-training.md}}

使用本节调查 Linux 主机、了解权限边界，并审查限制本地访问的控制措施。先查看 [Linux 基础知识](linux-basics/README.md)和[权限提升检查清单](main-system-information/linux-privilege-escalation-checklist.md)，进行一般性评估，然后查看下方相关主题。

- [Linux 基础知识](linux-basics/README.md)：权限提升方法、实用命令、环境变量和限制绕过方法。
- [主要系统信息](main-system-information/README.md)：内核、模块、sudo、文件系统行为、隔离环境和权限提升检查清单。
- [用户信息](user-information/README.md)：Linux 身份、组、SSH 代理转发和 Active Directory 集成。
- [有趣的文件和权限](interesting-files-permissions/README.md)：可写路径、功能、SUID 行为、NFS、通配符展开和 SELinux。
- [网络信息](network-information/README.md)：本地服务、套接字和网络相关的利用示例。
- [软件信息](software-information/README.md)：身份验证模块和特定于应用程序的攻击面。
- [进程、crontab、systemd 和 D-Bus](processes-crontab-systemd-dbus/README.md)：计划执行和进程间通信。
- [容器和命名空间](containers-namespaces/README.md)：运行时、隔离边界和容器加固。
- [滥用 AppArmor 策略控制文件](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive)：评估特权辅助程序能否写入由本地用户打开的 AppArmor 控制文件。
- [后渗透](post-exploitation/README.md)：凭据发现、持久化和主机级后续技术。

在受影响的内核上，非特权用户可以成功打开 securityfs 中的 AppArmor 策略控制文件，尽管直接写入会遭到拒绝。如果特权辅助程序将该文件继承为标准输出，其写入操作就可能更改已加载的策略；这是一条不同于单纯发现配置薄弱的容器配置文件的本地攻击路径。测试前，请检查供应商提供的内核和辅助程序修复。<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>事件响应

如需采集活动主机、收集文件系统证据以及分诊系统调用跟踪，请参阅 [Linux 取证](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task)。其中的 [eBPF 遥测与 Rootkit 搜寻](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting)部分介绍 BPF 程序和映射。如需了解 syslog、日志、auditd、命令历史记录和 USB 事件历史记录，请参阅 [Linux 日志分析](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files)。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Qualys CrackArmor 技术公告](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Ubuntu CrackArmor 漏洞知识库](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
