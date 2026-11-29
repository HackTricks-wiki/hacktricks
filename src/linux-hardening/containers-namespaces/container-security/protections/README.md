# <span class="translation-source-anchor" id="container-防护概览"></span><span class="translation-source-anchor" id="container-protections-overview"></span>容器防护概览

{{#include ../../../../banners/hacktricks-training.md}}

容器加固中最重要的一点是：不存在一个名为“容器安全”的单一控制措施。人们所说的容器隔离，实际上是多种 Linux 安全机制和资源管理机制协同作用的结果。如果文档只介绍其中一种机制，读者往往会高估它的防护能力。如果文档罗列了所有机制，却不解释它们如何相互作用，读者得到的就只是一份术语清单，而无法建立真正的安全模型。本节旨在避免这两种问题。

这个模型的核心是 **namespaces**，它们会隔离工作负载所能看到的内容。它们为进程提供私有或部分私有的视图，其中包括文件系统挂载、PID、网络、IPC 对象、主机名、用户/组映射、cgroup 路径以及某些时钟。但仅靠 namespaces 并不能决定进程可以执行哪些操作。接下来要介绍的正是其他防护层。 <sup>[[1]](#references)</sup>

**cgroups** 管理资源使用。它们与 mount 或 PID namespaces 并非同一种意义上的隔离边界，但在运维中至关重要，因为它们会限制内存、CPU、PID、I/O 和设备访问。它们也与安全有关，因为历史上的逃逸技术曾滥用可写的 cgroup 功能，尤其是在 cgroup v1 环境中。 <sup>[[2]](#references)</sup>

**Capabilities** 将过去无所不能的 root 模型拆分成更小的特权单元。这一点对容器至关重要，因为许多工作负载仍以容器内的 UID 0 运行。因此，问题不只是“进程是不是 root？”，而是“哪些 capabilities 被保留了？它们位于哪些 namespaces 中？又受到哪些 seccomp 和 MAC 限制？”这就是为什么一个容器中的 root 进程可能受到相对严格的限制，而另一个容器中的 root 进程在实际操作中却可能与宿主机 root 几乎没有区别。 <sup>[[3]](#references)</sup>

**seccomp** 会过滤系统调用，缩小工作负载暴露给内核的攻击面。如果启用的配置文件拒绝 `unshare`、`mount`、`keyctl` 以及逃逸攻击链中使用的其他系统调用，seccomp 通常就是阻止这些危险调用的机制。即使进程拥有原本足以执行某项操作的 capability，seccomp 仍可能在内核完整处理系统调用路径之前将其阻止。 <sup>[[4]](#references)</sup>

**AppArmor** 和 **SELinux** 会在常规文件系统和特权检查之上增加强制访问控制（MAC）。它们尤其重要，因为即使容器拥有超出预期的 capabilities，这些机制仍然会发挥作用。工作负载可能拥有尝试某项操作所需的理论特权，但如果其标签或配置文件禁止访问相关路径、对象或执行相关操作，它仍可能无法完成该操作。

最后，还有一些受到的关注较少、但在真实攻击中经常发挥作用的额外加固层：`no_new_privs`、被屏蔽的 procfs 路径、只读系统路径、只读根文件系统，以及谨慎设置的运行时默认值。这些机制往往能阻断攻陷过程的“最后一公里”，尤其是在攻击者试图将代码执行转化为更广泛的权限提升时。

本目录的其余内容将更详细地解释这些机制，包括内核原语的实际作用、如何在本地观察它们、常见运行时如何使用它们，以及运维人员如何意外地削弱它们。

## <span class="translation-source-anchor" id="read-next"></span>接下来阅读

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

许多真实的逃逸还取决于挂载到工作负载中的宿主机内容，因此阅读完核心防护措施后，继续阅读以下内容会很有帮助：

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [namespaces(7) - Linux 手册页](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Control Group v2 - Linux 内核文档](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - Linux 手册页](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - Linux 内核文档](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
