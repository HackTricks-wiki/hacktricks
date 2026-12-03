# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述

**seccomp** 是一种机制，可让内核对进程可能调用的系统调用应用筛选器。在容器化环境中，seccomp 通常以筛选模式使用，这样进程就不会只是被模糊地标记为“受限”，而是会受到具体的系统调用策略约束。这很重要，因为许多容器逃逸都需要访问非常特定的内核接口。如果进程无法成功调用相关系统调用，那么在命名空间或能力方面的细节变得相关之前，大量攻击就已经无法实施。

关键的思维模型很简单：命名空间决定**进程能看到什么**，能力决定**进程名义上可以尝试哪些特权操作**， 而 seccomp 决定**内核是否会接受尝试执行该操作时所用的系统调用入口**。因此，seccomp 经常能够阻止那些仅从能力来看似乎可行的攻击。

## <span class="translation-source-anchor" id="security-impact"></span>安全影响

许多危险的内核攻击面只能通过相对少量的系统调用访问。在容器加固中反复值得关注的例子包括 `mount`、`unshare`、带有特定标志的 `clone` 或 `clone3`、`bpf`、`ptrace`、`keyctl` 和 `perf_event_open`。能够调用这些系统调用的攻击者，可能会创建新的命名空间、操纵内核子系统，或接触普通应用容器完全不需要的攻击面。

这就是默认运行时 seccomp 配置文件如此重要的原因。它们不只是“额外防御”。在许多环境中，它们决定了容器究竟能够使用大范围的内核功能，还是只能使用更贴近应用实际需求的系统调用集合。

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>模式与筛选器构造

seccomp 历来提供严格模式，只允许极少数系统调用继续使用；但现代容器运行时所采用的模式是 seccomp 筛选模式，通常称为 **seccomp-bpf**。在这种模型中，内核会评估一个筛选器程序，由它决定是否允许系统调用、以 errno 拒绝、进行陷阱处理、记录日志， 或终止进程。<sup>[[1]](#references)</sup> 容器运行时使用这一机制，因为它既能阻止大类危险系统调用，又足以表达策略，同时仍允许应用正常运行。

两个底层示例有助于具体说明这一机制，而不让它显得神秘。严格模式展示了旧有的“只保留最小系统调用集合”模型：

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

最后的 `open` 会导致进程被终止，因为它不属于严格模式允许的最小集合。

libseccomp 筛选器示例则更清楚地展示了现代策略模型：

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

大多数读者想到运行时 seccomp 配置文件时，应当设想的就是这种策略。

## <span class="translation-source-anchor" id="lab"></span>实验

要确认容器中是否启用了 seccomp，一个简单的方法是：

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

你还可以尝试执行一项通常会被默认配置文件限制的操作：

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

如果容器使用常规的默认 seccomp 配置文件运行，`unshare` 类操作通常会被阻止。这是一个很有用的演示，因为它表明，即使镜像中存在用户空间工具，该工具所需的内核路径仍可能不可用。
如果容器使用常规的默认 seccomp 配置文件运行， `unshare` 类操作通常会被阻止，即使镜像中存在用户空间工具也一样。

若要更全面地检查进程状态，请运行：

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>运行时的使用

Docker 支持默认和自定义 seccomp 配置文件，并允许管理员通过 `--security-opt seccomp=unconfined` 禁用它们。<sup>[[2]](#references)</sup> Podman 也提供类似支持，并且通常会将 seccomp 与 无根执行结合使用，形成非常合理的默认安全配置。Kubernetes 通过工作负载配置提供 seccomp 设置，其中 `RuntimeDefault` 通常是合理的基线，而 `Unconfined` 应视为需要说明理由的例外，而非方便起见的开关。<sup>[[3]](#references)</sup>

在基于 containerd 和 CRI-O 的环境中，具体流程层次更多，但原则相同：由更高层的引擎或编排器决定应采取什么措施，然后由运行时最终为容器进程安装相应的 seccomp 策略。最终结果仍取决于传递给内核的运行时配置。

### <span class="translation-source-anchor" id="custom-policy-example"></span>自定义策略示例

Docker 和类似引擎可以从 JSON 加载自定义 seccomp 配置文件。以下是一个最简示例：拒绝 `chmod`，同时允许其他所有操作：

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

使用以下命令应用：

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

该命令会失败并提示 `Operation not permitted`，这表明限制来自系统调用策略，而不仅仅是常规文件权限。在实际加固中，与带有少量黑名单的宽松默认配置相比，允许列表通常更安全。

## <span class="translation-source-anchor" id="misconfigurations"></span>配置错误

最草率的错误，就是在应用受默认策略限制而无法运行时，将 seccomp 设为 **unconfined**。这在故障排查时很常见，但作为永久解决方案非常危险。过滤器一旦移除，许多基于系统调用的逃逸手段便会再次变得可用；如果同时存在强大的能力或共享主机命名空间，风险尤其大。

另一个常见问题是使用未经仔细审核、从某篇博客或内部变通方案复制而来的**宽松自定义配置文件**。团队有时会保留几乎所有危险的系统调用，只因为配置文件的设计思路是“别让应用出故障”，而不是“只授予应用实际需要的权限”。第三种误解是认为非 root 容器对 seccomp 的需求没那么重要。事实上，即使进程的 UID 不是 0，仍有大量内核攻击面值得关注。

## <span class="translation-source-anchor" id="abuse"></span>滥用

如果 seccomp 缺失或被大幅削弱，攻击者可能能够调用创建命名空间的系统调用，通过 `bpf` 或 `perf_event_open` 扩大可触达的内核攻击面，滥用 `keyctl`， 或将这些系统调用路径与 `CAP_SYS_ADMIN` 等危险能力结合起来。在许多实际攻击中，seccomp 并非唯一缺失的防护措施，但它的缺失会大幅缩短攻击路径，因为这移除了少数几种能够在其他权限控制机制发挥作用之前阻止高风险系统调用的防御手段之一。

最实用的测试方法是尝试默认配置文件通常会阻止的那些系统调用类别。如果它们突然能够正常运行，容器的安全状况就发生了很大变化：

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

如果存在 `CAP_SYS_ADMIN` 或其他强大的能力，请测试 seccomp 是否是阻止基于挂载滥用的唯一屏障：

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

在某些目标上，眼下的价值不在于完全逃逸，而在于收集信息并扩大内核攻击面。以下命令有助于确定是否能够触达特别敏感的系统调用路径：

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

如果 seccomp 缺失，而且容器还存在其他方面的特权，那么此时就适合转向传统容器逃逸页面中已记录的、更具体的逃逸技术。

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>完整示例：seccomp 是阻止 `unshare` 的唯一屏障

在许多目标上，移除 seccomp 的实际影响是创建命名空间或挂载的系统调用突然开始生效。如果容器还具有 `CAP_SYS_ADMIN`，则可能可以执行以下操作序列：

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

这本身还不能实现主机逃逸，但它表明 seccomp 原本是阻止挂载相关漏洞利用的屏障。

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>完整示例：seccomp 已禁用 + cgroup v1 `release_agent`

如果 seccomp 已禁用，而且容器可以挂载 cgroup v1 层级结构，那么 cgroups 章节中的 `release_agent` 技术就可能派上用场：

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

这并非仅利用 seccomp 的漏洞。关键在于，一旦 seccomp 处于不受限制状态，先前遭到阻止的、依赖大量系统调用的逃逸链就可能开始按原样生效。

## <span class="translation-source-anchor" id="checks"></span>检查

这些检查旨在确认 seccomp 是否处于启用状态、是否同时启用了 `no_new_privs`，以及运行时配置是否明确显示 seccomp 已禁用。

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

这里值得关注的是：

- 非零的 `Seccomp` 值表示过滤处于启用状态；`0` 通常表示没有 seccomp 防护。
- 如果运行时安全选项中包含 `seccomp=unconfined`，则该工作负载失去了最有用的系统调用级防御手段之一。
- `NoNewPrivs` 本身并不是 seccomp，但两者同时出现，通常表明安全加固比两者皆无时更为周全。

如果容器已经存在可疑挂载、宽泛的能力权限或共享的主机命名空间，同时 seccomp 也处于不受限制状态，就应将这种组合视为重大提权信号。容器或许仍不能轻易被攻破，但攻击者可用的内核入口点数量已大幅增加。

## <span class="translation-source-anchor" id="runtime-defaults"></span>运行时默认设置

| 运行时 / 平台 | 默认状态 | 默认行为 | 常见的手动弱化方式 |
| --- | --- | --- | --- |
| Docker Engine | 通常默认启用 | 除非另行指定，否则使用 Docker 内置的默认 seccomp 配置文件 | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | 通常默认启用 | 除非另行指定，否则应用运行时默认 seccomp 配置文件 | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **默认情况下不保证启用** | 如果未设置 `securityContext.seccompProfile`，除非 kubelet 启用了 `--seccomp-default`，否则默认值为 `Unconfined`；否则必须显式设置为 `RuntimeDefault` 或 `Localhost` | `securityContext.seccompProfile.type: Unconfined`；对于未启用 `seccompDefault` 的集群，不设置 seccomp；或设置 `privileged: true` |
| Kubernetes 下的 containerd / CRI-O | 遵循 Kubernetes 节点和 Pod 设置 | 当 Kubernetes 请求 `RuntimeDefault` 或启用 kubelet seccomp 默认设置时，将使用运行时配置文件 | 与 Kubernetes 行为相同；直接配置 CRI/OCI 时也可以完全省略 seccomp |

Kubernetes 的行为最容易让运维人员感到意外。在许多集群中，除非 Pod 请求启用 seccomp，或将 kubelet 配置为默认使用 `RuntimeDefault`，否则 seccomp 仍处于未启用状态。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Linux 内核文档：Seccomp BPF（通过过滤器实现安全计算）](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Kubernetes 文档：使用 seccomp 限制容器的系统调用](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
