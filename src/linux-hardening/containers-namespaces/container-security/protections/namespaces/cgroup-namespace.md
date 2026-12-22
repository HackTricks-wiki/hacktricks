# <span class="translation-source-anchor" id="cgroup-namespace"></span>cgroup 命名空间

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述

cgroup 命名空间不会取代 cgroup，也不会自行实施资源限制。相反，它会改变进程**看到的 cgroup 层级结构**。换句话说，它会虚拟化可见的 cgroup 路径信息，使工作负载看到的是容器范围内的视图，而非完整的主机层级结构。

这主要是一项用于控制可见性和减少信息暴露的功能。它有助于营造环境自成一体的假象，并减少主机 cgroup 布局信息的暴露。这听起来或许不算什么，但仍然很重要，因为对主机结构的不必要可见性可能有助于侦察，并简化依赖环境的漏洞利用链。

## <span class="translation-source-anchor" id="operation"></span>工作方式

如果没有私有 cgroup 命名空间，进程可能会看到相对于主机的 cgroup 路径，从而暴露出超出实际需要的机器层级结构信息。使用私有 cgroup 命名空间后，`/proc/self/cgroup` 及相关信息会更贴近容器自身的视图。这对于希望工作负载看到更清晰、较少暴露主机信息的环境的现代运行时堆栈尤其有帮助。

虚拟化也会影响 `/proc/<pid>/mountinfo`，而不仅仅是 `/proc/<pid>/cgroup`。当你从不同的 cgroup 命名空间视角读取另一个进程时，命名空间根目录之外的路径会以 `../` 开头显示。这是一个实用的线索，说明你看到的是委派子树之上的内容。对于实验和利用后的分析，有一点值得注意：新创建的 cgroup 命名空间通常需要**在该命名空间内重新挂载 cgroupfs**，之后 `mountinfo` 才能清晰地反映新的根目录。否则，你可能仍会看到类似 `/..` 的挂载根目录。这意味着，即使命名空间本身已经改变，继承的挂载仍然暴露着以祖先目录为根的视图。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>实验

你可以通过以下方式检查 cgroup 命名空间：

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

如果你希望 `mountinfo` 更清楚地显示新的 cgroup 命名空间根目录，请在新命名空间内重新挂载 cgroup 文件系统，然后再次进行比较：

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

并通过以下方式比较运行时行为：

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

这种变化主要影响进程能够看到什么，而不是 cgroup 是否实施了限制。

## <span class="translation-source-anchor" id="security-impact"></span>安全影响

最好将 cgroup 命名空间理解为一种**强化可见性控制的层**。单靠它无法阻止容器逃逸，尤其是在容器具有可写的 cgroup 挂载、广泛的能力，或处于危险的 cgroup v1 环境时。不过，如果共享了主机的 cgroup 命名空间，进程就能更多地了解系统的组织方式，也可能更容易将相对于主机的 cgroup 路径与其他观察结果对应起来。

在**cgroup v2** 中，由于委派规则更加严格，命名空间会变得稍微重要一些。如果层级以 `nsdelegate` 挂载，内核会将 cgroup 命名空间视为委派边界：祖先控制文件应当位于受委派者的访问范围之外， 并且命名空间根目录处的写入仅限于适合委派的文件，例如 `cgroup.procs`、`cgroup.threads` 和 `cgroup.subtree_control`。<sup>[[2]](#references)</sup>这并不意味着命名空间本身就成了逃逸手段， 但它会改变遭入侵的工作负载可以检查哪些内容，以及可以在哪些位置安全地创建子 cgroup。

因此，虽然在容器逃逸分析中，这种命名空间通常不是焦点，但它仍有助于实现更广泛的目标：尽量减少主机信息泄露，并限制 cgroup 委派。

## <span class="translation-source-anchor" id="abuse"></span>滥用

这种做法的直接滥用价值主要在于侦察。如果共享主机的 cgroup 命名空间，请比较可见路径，并查找能揭示主机层级结构的细节：

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

如果还暴露了可写的 cgroup 路径，就结合这些可见信息，搜索危险的旧式接口：

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

命名空间本身很少能让人立即逃逸，但通常能让人在测试基于 cgroup 的滥用手段之前，更容易摸清环境。

快速核实一下运行时情况，也有助于确定攻击路径的优先级。Docker 提供 `--cgroupns=host|private` 选项，而 Podman 支持 `host`、`private`、`container:<id>` 和 `ns:<path>`。具体来说，Podman 在 **cgroup v1 上通常默认使用 `host`**，在 **cgroup v2 上通常默认使用 `private`**；因此，单是识别 cgroup 版本，就能让你在检查完整的 OCI 配置之前，判断更可能采用哪种命名空间配置。

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>现代 v2 侦察：这是一个已委派的子树吗？

在现代主机上，值得关注的问题通常不是 `release_agent`，而是当前进程是否位于一个已委派的 **cgroup v2** 子树中，并拥有足够的可见性或写入权限来创建嵌套组：

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

解读要点：

- `cgroup2fs` 表示你位于统一的 v2 层级中，因此不应再优先猜测仅适用于 v1 的 `release_agent` 链。
- `cgroup.controllers` 显示父级提供了哪些控制器，从而表明当前子树可能将哪些控制器扩展给子级。
- `cgroup.subtree_control` 显示哪些控制器已实际启用，供后代使用。
- `cgroup.events` 会公开 `populated=0/1` 状态，方便监视子树是否已变为空；但它**不是**像 v1 的 `release_agent` 那样可用于在主机上执行代码的手段。

如果你已经拥有足够权限，可以直接检查另一个进程的命名空间，那么可以用以下命令比较视图：

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>继承的 cgroup v2 迁移文件描述符

由权限更高的进程打开的**可写 `cgroup.procs` 文件描述符**，在凭据变更后仍可能保留其迁移权限；创建私有 cgroup 命名空间不会撤销该描述符。当管理员使用 `nsenter --join-cgroup` 进入攻击者控制的命名空间并在其中运行程序时，应检查这一点：与 `nsenter -C` 不同，`--join-cgroup` 还会将新进程移入目标的 cgroup。在尚未修补的 util-linux 中，即使降低凭据并执行目标程序，这个由高权限进程打开的描述符仍可能保持可用。内核会使用与该描述符一同保存的打开者凭据检查迁移权限，而不只是检查写入者当前的 UID。<sup>[[3]](#references)[[4]](#references)</sup>

从已执行的程序入手，先查找继承的文件描述符，然后用一个**在写入者的 PID 命名空间中可见的临时 PID**进行测试。写入现有文件描述符；重新打开`/proc/self/fd/N`或 cgroup 路径会使用当前凭据，即使继承的文件描述符可用，也可能失败。<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

如果目标位于当前 PID 命名空间之外，则必须由主机侧进程接收该文件描述符（例如通过`SCM_RIGHTS`），并提供主机可见的 PID。迁移成功后，主机进程可能会受到目标 cgroup 的资源或冻结控制；这**不是**主机代码执行，也不是自主提权。这需要特权操作员调用一个会泄露该文件描述符的辅助程序。<sup>[[3]](#references)</sup>

启用`nsdelegate`后，cgroup v2 会拒绝从该命名空间内部跨越 cgroup 命名空间边界进行迁移；要实现所演示的跨边界效果，需要主机侧中继。<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>完整示例：共享 cgroup 命名空间 + 可写的 cgroup v1

仅有 cgroup 命名空间通常不足以实现逃逸。将可揭示主机信息的 cgroup 路径与可写的 cgroup v1 接口结合起来，才会造成实际的权限提升：

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

如果这些文件可访问且可写，请立即转入[cgroups.md](../cgroups.md)中的完整`release_agent`利用流程。其影响是在容器内部执行主机代码。

如果 cgroup 接口不可写，影响通常仅限于侦察。

## <span class="translation-source-anchor" id="checks"></span>检查

这些命令的目的是查看进程是否拥有独立的 cgroup 命名空间视图，或者是否了解了超出实际需要的主机层级结构信息。

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

这里值得关注的是：

- 如果命名空间标识符与一个你关注的主机进程相同，则 cgroup 命名空间可能是共享的。
- 即使无法直接利用，`/proc/self/cgroup`中可揭示主机信息的路径，或`mountinfo`中以祖先为根的条目，也有助于侦察。
- 如果使用的是`cgroup2fs`，应关注委派、可见控制器和可写子树，而不要假定旧版 v1 原语仍然存在。
- 如果 cgroup 挂载点也可写，那么可见性问题就变得重要得多。

应将 cgroup 命名空间视为增强可见性隔离的一层，而不是主要的逃逸防护机制。不必要地暴露主机 cgroup 结构会为攻击者提供额外的侦察价值。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [cgroup_namespaces(7) — Linux 手册页](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [控制组 v2 — Linux 内核文档](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup 泄露了根 cgroup 迁移权限](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter：加入后关闭 cgroup.procs 文件描述符，以防止权限泄露](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
